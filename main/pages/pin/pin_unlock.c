// PIN unlock entry, inline anti-phishing words, and wrong-PIN delay countdown

#include "../../core/pin.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "pin_internal.h"

#include <esp_system.h>
#include <lvgl.h>
#include <stdio.h>
#include <string.h>

static void restart_cb(lv_timer_t *timer) {
  (void)timer;
  esp_restart();
}

static void wrong_pin_dismissed_cb(void) {
  pin_transition_to(PIN_STATE_UNLOCK);
}

static void deferred_verify_cb(lv_timer_t *timer) {
  (void)timer;

  // Concatenate prefix + suffix
  char full_pin[PIN_MAX_LENGTH * 2 + 1];
  int full_len = pin_ctx.prefix_len + pin_ctx.suffix_len;
  memcpy(full_pin, pin_ctx.prefix_buf, pin_ctx.prefix_len);
  memcpy(full_pin + pin_ctx.prefix_len, pin_ctx.suffix_buf, pin_ctx.suffix_len);
  full_pin[full_len] = '\0';
  secure_memzero(pin_ctx.suffix_buf, sizeof(pin_ctx.suffix_buf));
  pin_ctx.suffix_len = 0;

  pin_verify_result_t result = pin_verify(full_pin, full_len);
  secure_memzero(full_pin, sizeof(full_pin));

  pin_dismiss_processing();

  switch (result) {
  case PIN_VERIFY_OK:
    pin_clear_buffers();
    if (pin_ctx.on_complete)
      pin_ctx.on_complete();
    break;
  case PIN_VERIFY_DELAY:
    pin_transition_to(PIN_STATE_DELAY);
    break;
  case PIN_VERIFY_WIPED:
    pin_clear_buffers();
    dialog_show_error_timeout("Device wiped. All data erased.", NULL, 0);
    ui_oneshot_start(&pin_ctx.restart_timer, restart_cb, 3000);
    break;
  default:
    pin_clear_buffers();
    // Defer the rebuild until the dialog dismisses; rebuilding now would
    // add the new keyboard above the error modal and hide the message.
    dialog_show_error_timeout("Wrong PIN", wrong_pin_dismissed_cb, 1500);
    break;
  }
}

void pin_handle_unlock_submit(const char *text, size_t len) {
  memcpy(pin_ctx.prefix_buf, text, len);
  pin_ctx.prefix_buf[len] = '\0';
  pin_ctx.prefix_len = (int)len;
  pin_ctx.suffix_len = 0;
  pin_ctx.suffix_buf[0] = '\0';
  ui_secure_clear_textarea(pin_ctx.text_input.textarea);
  pin_show_processing(deferred_verify_cb);
}

// ---------------------------------------------------------------------------
// Inline anti-phishing words (shown during unlock as user types)
// ---------------------------------------------------------------------------

static void continue_btn_cb(lv_event_t *e) {
  (void)e;
  if (pin_ctx.words_container)
    lv_obj_add_flag(pin_ctx.words_container, LV_OBJ_FLAG_HIDDEN);
  if (pin_ctx.words_warning)
    lv_obj_add_flag(pin_ctx.words_warning, LV_OBJ_FLAG_HIDDEN);
  pin_ctx.words_visible = false;
  // Keep keystroke_cache populated so identical prefix won't retrigger
  if (pin_ctx.continue_btn) {
    lv_obj_delete(pin_ctx.continue_btn);
    pin_ctx.continue_btn = NULL;
  }
  if (pin_ctx.text_input.keyboard)
    lv_obj_clear_flag(pin_ctx.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
  if (pin_ctx.text_input.textarea)
    lv_obj_clear_state(pin_ctx.text_input.textarea, LV_STATE_DISABLED);
}

static void pin_keystroke_cb(lv_event_t *e) {
  (void)e;
  if (!pin_ctx.text_input.textarea)
    return;

  const char *text = lv_textarea_get_text(pin_ctx.text_input.textarea);
  size_t len = text ? strlen(text) : 0;

  if (len >= pin_ctx.split_pos && pin_ctx.split_pos > 0) {
    // Check if prefix portion changed since last computation. The cache is
    // cleared on backspace below threshold, which re-arms first-time display.
    bool prefix_changed =
        pin_ctx.keystroke_cache_len != (int)pin_ctx.split_pos ||
        memcmp(pin_ctx.keystroke_cache, text, pin_ctx.split_pos) != 0;
    if (prefix_changed) {
      const char *word1 = NULL;
      const char *word2 = NULL;
      uint8_t identicon_data[3];
      esp_err_t err = pin_compute_anti_phishing(text, pin_ctx.split_pos, &word1,
                                                &word2, identicon_data);
      if (err == ESP_OK && word1 && word2) {
        // One word per line: side by side overflows narrow displays
        char words_buf[64];
        snprintf(words_buf, sizeof(words_buf), "%s\n%s", word1, word2);
        lv_label_set_text(pin_ctx.words_label, words_buf);
        pin_render_identicon_to(pin_ctx.identicon_canvas,
                                pin_ctx.identicon_draw_buf, identicon_data);
        lv_obj_clear_flag(pin_ctx.words_container, LV_OBJ_FLAG_HIDDEN);
        lv_obj_clear_flag(pin_ctx.words_warning, LV_OBJ_FLAG_HIDDEN);
        pin_ctx.words_visible = true;

        if (theme_is_compact_display()) {
          // Compact display: hide keyboard and require an explicit Continue
          // press so the keyboard does not occlude the identicon and words.
          lv_obj_add_flag(pin_ctx.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
          lv_obj_add_state(pin_ctx.text_input.textarea, LV_STATE_DISABLED);
          if (!pin_ctx.continue_btn) {
            pin_ctx.continue_btn =
                theme_create_button(pin_ctx.page_screen, "Continue", true);
            lv_obj_set_size(pin_ctx.continue_btn, LV_PCT(60),
                            theme_button_height());
            lv_obj_align(pin_ctx.continue_btn, LV_ALIGN_BOTTOM_MID, 0, -20);
            lv_obj_add_event_cb(pin_ctx.continue_btn, continue_btn_cb,
                                LV_EVENT_CLICKED, NULL);
          }
        }

        // Cache prefix for change detection (separate from prefix_buf)
        memcpy(pin_ctx.keystroke_cache, text, pin_ctx.split_pos);
        pin_ctx.keystroke_cache[pin_ctx.split_pos] = '\0';
        pin_ctx.keystroke_cache_len = (int)pin_ctx.split_pos;
      }
    }
  } else if (pin_ctx.words_visible) {
    lv_obj_add_flag(pin_ctx.words_container, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_flag(pin_ctx.words_warning, LV_OBJ_FLAG_HIDDEN);
    pin_ctx.words_visible = false;
    pin_ctx.keystroke_cache_len = 0;
  }
}

void pin_build_unlock_entry_state(void) {
  pin_clear_state();
  pin_build_chrome("Enter PIN");

  ui_text_input_create(&pin_ctx.text_input, pin_ctx.page_screen, "", true,
                       pin_input_ready_cb);
  pin_ctx.text_input_active = true;

  // Anti-phishing row goes in a reserved band below the textarea
  lv_obj_update_layout(pin_ctx.text_input.textarea);
  int32_t words_y = lv_obj_get_y(pin_ctx.text_input.textarea) +
                    lv_obj_get_height(pin_ctx.text_input.textarea) +
                    theme_default_padding();

  pin_ctx.words_container = lv_obj_create(pin_ctx.page_screen);
  lv_obj_remove_style_all(pin_ctx.words_container);
  lv_obj_set_flex_flow(pin_ctx.words_container, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(pin_ctx.words_container, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(pin_ctx.words_container, 12, 0);
  lv_obj_set_size(pin_ctx.words_container, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
  lv_obj_align(pin_ctx.words_container, LV_ALIGN_TOP_MID, 0, words_y);
  lv_obj_add_flag(pin_ctx.words_container, LV_OBJ_FLAG_HIDDEN);

  pin_ctx.identicon_draw_buf =
      lv_draw_buf_create(PIN_IDENTICON_SIZE, PIN_IDENTICON_SIZE,
                         LV_COLOR_FORMAT_RGB565, LV_STRIDE_AUTO);
  if (pin_ctx.identicon_draw_buf) {
    pin_ctx.identicon_canvas = lv_canvas_create(pin_ctx.words_container);
    lv_canvas_set_draw_buf(pin_ctx.identicon_canvas,
                           pin_ctx.identicon_draw_buf);
    lv_obj_set_size(pin_ctx.identicon_canvas, PIN_IDENTICON_SIZE,
                    PIN_IDENTICON_SIZE);
  }

  pin_ctx.words_label = lv_label_create(pin_ctx.words_container);
  lv_label_set_text(pin_ctx.words_label, "");
  lv_obj_set_style_text_font(pin_ctx.words_label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(pin_ctx.words_label, highlight_color(), 0);

  pin_ctx.words_warning = lv_label_create(pin_ctx.page_screen);
  lv_label_set_text(pin_ctx.words_warning,
                    "If image or words don't match, stop!");
  lv_obj_set_style_text_font(pin_ctx.words_warning, theme_font_small(), 0);
  lv_obj_set_style_text_color(pin_ctx.words_warning, error_color(), 0);
  lv_obj_set_style_text_align(pin_ctx.words_warning, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_width(pin_ctx.words_warning, LV_PCT(100));
  lv_obj_align(pin_ctx.words_warning, LV_ALIGN_TOP_MID, 0,
               words_y + PIN_IDENTICON_SIZE + theme_small_padding());
  lv_obj_add_flag(pin_ctx.words_warning, LV_OBJ_FLAG_HIDDEN);

  if (!theme_is_compact_display()) {
    // Size the keyboard below the reserved band up front so it never resizes
    // when the words appear
    int32_t kb_top = words_y + PIN_IDENTICON_SIZE + theme_small_padding() +
                     lv_font_get_line_height(theme_font_small()) +
                     theme_default_padding();
    int32_t kb_h = LV_VER_RES - kb_top;
    if (kb_h > LV_HOR_RES)
      kb_h = LV_HOR_RES;
    lv_obj_set_size(pin_ctx.text_input.keyboard, LV_HOR_RES, kb_h);
    lv_obj_align(pin_ctx.text_input.keyboard, LV_ALIGN_BOTTOM_MID, 0, 0);
  }

  if (pin_has_anti_phishing()) {
    pin_ctx.split_pos = pin_get_split_position();
    lv_obj_add_event_cb(pin_ctx.text_input.keyboard, pin_keystroke_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);
  }
}

// ---------------------------------------------------------------------------
// Delay countdown
// ---------------------------------------------------------------------------

static void format_delay(char *buf, size_t len, uint32_t sec) {
  if (sec >= 3600)
    snprintf(buf, len, "%uh %02um", sec / 3600, (sec % 3600) / 60);
  else if (sec >= 60)
    snprintf(buf, len, "%um %02us", sec / 60, sec % 60);
  else
    snprintf(buf, len, "%us", sec);
}

static void delay_timer_cb(lv_timer_t *timer) {
  (void)timer;
  if (pin_ctx.delay_remaining_sec == 0) {
    lv_timer_delete(pin_ctx.delay_timer);
    pin_ctx.delay_timer = NULL;
    pin_transition_to(PIN_STATE_UNLOCK);
    return;
  }
  pin_ctx.delay_remaining_sec--;
  if (pin_ctx.delay_label) {
    char buf[16];
    format_delay(buf, sizeof(buf), pin_ctx.delay_remaining_sec);
    lv_label_set_text(pin_ctx.delay_label, buf);
  }
  if (pin_ctx.delay_arc)
    lv_arc_set_value(pin_ctx.delay_arc, (int32_t)pin_ctx.delay_remaining_sec);
}

void pin_build_delay_state(void) {
  pin_clear_state();

  uint32_t delay_ms = pin_get_delay_ms();
  pin_ctx.delay_remaining_sec = (delay_ms + 999) / 1000;

  pin_create_back_or_power_button();
  pin_ctx.title_label =
      theme_create_page_title(pin_ctx.page_screen, "Wrong PIN");
  lv_obj_set_style_text_color(pin_ctx.title_label, error_color(), 0);
  lv_obj_set_style_text_font(pin_ctx.title_label, theme_font_medium(), 0);
  lv_obj_update_layout(pin_ctx.title_label);
  lv_obj_set_y(pin_ctx.title_label,
               lv_obj_get_y(pin_ctx.title_label) + theme_min_dim() / 60);

  pin_create_content_area();
  lv_obj_set_flex_align(pin_ctx.content_area, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  uint8_t fail = pin_get_fail_count();
  uint8_t max = pin_get_max_failures();

  int32_t arc_size = theme_screen_width() / 3;
  // Drive both from one value — LVGL's arc width defaults to DPI-based, not
  // screen-scaled, so it wouldn't match the bar otherwise.
  int32_t track_thickness = theme_min_dim() / 60;

  // Guard the range so a 0s delay can't collapse the arc to (0,0)
  int32_t arc_max = pin_ctx.delay_remaining_sec > 0
                        ? (int32_t)pin_ctx.delay_remaining_sec
                        : 1;
  pin_ctx.delay_arc = lv_arc_create(pin_ctx.content_area);
  lv_arc_set_range(pin_ctx.delay_arc, 0, arc_max);
  lv_arc_set_value(pin_ctx.delay_arc, (int32_t)pin_ctx.delay_remaining_sec);
  lv_arc_set_bg_angles(pin_ctx.delay_arc, 0, 360);
  lv_arc_set_rotation(pin_ctx.delay_arc, 270);
  lv_arc_set_mode(pin_ctx.delay_arc, LV_ARC_MODE_REVERSE);
  lv_obj_set_size(pin_ctx.delay_arc, arc_size, arc_size);
  lv_color_t arc_color = (fail * 2 >= max) ? error_color() : highlight_color();
  lv_obj_set_style_arc_color(pin_ctx.delay_arc, arc_color, LV_PART_INDICATOR);
  lv_obj_set_style_arc_color(pin_ctx.delay_arc, disabled_color(), LV_PART_MAIN);
  lv_obj_set_style_arc_width(pin_ctx.delay_arc, track_thickness, LV_PART_MAIN);
  lv_obj_set_style_arc_width(pin_ctx.delay_arc, track_thickness,
                             LV_PART_INDICATOR);
  lv_obj_remove_style(pin_ctx.delay_arc, NULL, LV_PART_KNOB);
  lv_obj_clear_flag(pin_ctx.delay_arc, LV_OBJ_FLAG_CLICKABLE);

  pin_ctx.delay_label = lv_label_create(pin_ctx.delay_arc);
  char buf[16];
  format_delay(buf, sizeof(buf), pin_ctx.delay_remaining_sec);
  lv_label_set_text(pin_ctx.delay_label, buf);
  lv_obj_set_style_text_font(pin_ctx.delay_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(pin_ctx.delay_label, primary_color(), 0);
  lv_obj_center(pin_ctx.delay_label);

  lv_obj_t *attempts = lv_label_create(pin_ctx.content_area);
  char attempts_buf[32];
  snprintf(attempts_buf, sizeof(attempts_buf), "%u of %u attempts used", fail,
           max);
  lv_label_set_text(attempts, attempts_buf);
  lv_obj_set_style_text_font(attempts, theme_font_small(), 0);
  lv_obj_set_style_text_color(attempts, secondary_color(), 0);
  lv_obj_set_style_text_align(attempts, LV_TEXT_ALIGN_CENTER, 0);

  lv_obj_t *bar = lv_bar_create(pin_ctx.content_area);
  lv_bar_set_range(bar, 0, max);
  lv_bar_set_value(bar, fail, LV_ANIM_OFF);
  lv_obj_set_size(bar, LV_PCT(80), track_thickness);
  lv_obj_set_style_bg_color(bar, disabled_color(), LV_PART_MAIN);
  lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_MAIN);
  lv_obj_set_style_bg_color(bar, error_color(), LV_PART_INDICATOR);

  pin_ctx.delay_timer = lv_timer_create(delay_timer_cb, 1000, NULL);
}
