// PIN setup wizard — entry/confirm, split picker, eFuse & NVS encryption flows

#include "../../core/nvs_secure.h"
#include "../../core/pin.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../session_lock.h"
#include "pin_internal.h"

#include <lvgl.h>
#include <string.h>

static void restart_setup_cb(void) {
  pin_transition_to(PIN_STATE_SETUP_FULL_PIN);
}

void pin_handle_setup_pin_submit(const char *text, size_t len) {
  if (len < PIN_MIN_LENGTH) {
    dialog_show_error_timeout("PIN must be at least 6 characters", NULL, 1500);
    return;
  }
  memcpy(pin_ctx.setup_pin, text, len);
  pin_ctx.setup_pin[len] = '\0';
  pin_ctx.setup_pin_len = (int)len;
  ui_secure_clear_textarea(pin_ctx.text_input.textarea);
  pin_transition_to(PIN_STATE_SETUP_CONFIRM_PIN);
}

void pin_handle_setup_confirm_submit(const char *text, size_t len) {
  if ((int)len != pin_ctx.setup_pin_len ||
      secure_memcmp(text, pin_ctx.setup_pin, len) != 0) {
    secure_memzero(pin_ctx.setup_pin, sizeof(pin_ctx.setup_pin));
    pin_ctx.setup_pin_len = 0;
    ui_secure_clear_textarea(pin_ctx.text_input.textarea);
    // Defer the rebuild until the dialog dismisses; rebuilding now would
    // add the new keyboard above the error modal and hide the message.
    dialog_show_error_timeout("PINs don't match", restart_setup_cb, 1500);
    return;
  }
  ui_secure_clear_textarea(pin_ctx.text_input.textarea);
  pin_ctx.split_pos = pin_ctx.setup_pin_len / 2;
  if (pin_ctx.split_pos < 1)
    pin_ctx.split_pos = 1;
  pin_transition_to(PIN_STATE_SETUP_SPLIT);
}

// ---------------------------------------------------------------------------
// Save & NVS-encryption gate
// ---------------------------------------------------------------------------

static void deferred_pin_save(lv_timer_t *timer) {
  (void)timer;
  esp_err_t err =
      pin_setup(pin_ctx.setup_pin, pin_ctx.setup_pin_len, pin_ctx.split_pos);
  pin_clear_buffers();
  pin_dismiss_processing();
  if (err != ESP_OK) {
    dialog_show_error_timeout("Failed to save PIN. Please try again.",
                              restart_setup_cb, 2000);
    return;
  }
  if (pin_ctx.on_complete)
    pin_ctx.on_complete();
}

static void setup_aborted_dismissed_cb(void) {
  pin_clear_buffers();
  if (pin_ctx.on_cancel)
    pin_ctx.on_cancel();
}

// Gate before saving the hash: any setup path that reaches "save" goes
// through the NVS-encryption consent first. A stored PIN implies encrypted
// NVS, so an unusable KEY4 aborts setup instead of saving plaintext. Keys
// off KEY4 presence, not PIN presence.
static void proceed_to_save(void) {
  pin_dismiss_processing();
  if (nvs_secure_is_encrypted()) {
    pin_show_processing(deferred_pin_save);
    return;
  }
  if (nvs_secure_key_check() == NVS_SECURE_KEY_ERROR) {
    dialog_show_error_timeout(
        "Storage encryption unavailable on this device. PIN setup canceled.",
        setup_aborted_dismissed_cb, 3000);
    return;
  }
  pin_transition_to(PIN_STATE_SETUP_NVS_ENC);
}

// The split picker announced the words, so the user is told there are none
static void save_without_words(void) {
  dialog_show_error_timeout("Anti-phishing words are unavailable on this "
                            "device. Continuing without them.",
                            proceed_to_save, 3000);
}

// ---------------------------------------------------------------------------
// Split position picker
// ---------------------------------------------------------------------------

static void update_split_display(void) {
  if (!pin_ctx.split_display_label)
    return;
  // Show PIN characters (or '*') with a | separator at split_pos
  char display[PIN_MAX_LENGTH * 2 + 4];
  int pos = 0;
  for (int i = 0; i < pin_ctx.setup_pin_len; i++) {
    if (i == (int)pin_ctx.split_pos) {
      display[pos++] = ' ';
      display[pos++] = '|';
      display[pos++] = ' ';
    } else if (i > 0) {
      display[pos++] = ' ';
    }
    display[pos++] = pin_ctx.split_revealed ? pin_ctx.setup_pin[i] : '*';
  }
  display[pos] = '\0';
  lv_label_set_text(pin_ctx.split_display_label, display);
  secure_memzero(display, sizeof(display));

  if (pin_ctx.left_btn) {
    if (pin_ctx.split_pos <= 1)
      lv_obj_add_state(pin_ctx.left_btn, LV_STATE_DISABLED);
    else
      lv_obj_remove_state(pin_ctx.left_btn, LV_STATE_DISABLED);
  }
  if (pin_ctx.right_btn) {
    if (pin_ctx.split_pos >= pin_ctx.setup_pin_len - 1)
      lv_obj_add_state(pin_ctx.right_btn, LV_STATE_DISABLED);
    else
      lv_obj_remove_state(pin_ctx.right_btn, LV_STATE_DISABLED);
  }
}

static void split_eye_cb(lv_event_t *e) {
  (void)e;
  pin_ctx.split_revealed = !pin_ctx.split_revealed;
  if (pin_ctx.split_eye_label)
    lv_label_set_text(pin_ctx.split_eye_label, pin_ctx.split_revealed
                                                   ? LV_SYMBOL_EYE_CLOSE
                                                   : LV_SYMBOL_EYE_OPEN);
  update_split_display();
}

static void split_left_cb(lv_event_t *e) {
  (void)e;
  if (pin_ctx.split_pos > 1) {
    pin_ctx.split_pos--;
    update_split_display();
  }
}

static void split_right_cb(lv_event_t *e) {
  (void)e;
  if (pin_ctx.split_pos < pin_ctx.setup_pin_len - 1) {
    pin_ctx.split_pos++;
    update_split_display();
  }
}

static void split_confirm_cb(lv_event_t *e) {
  (void)e;
  pin_efuse_status_t status = pin_efuse_check();
  if (status == PIN_EFUSE_NOT_PROVISIONED)
    pin_transition_to(PIN_STATE_SETUP_EFUSE);
  else if (status == PIN_EFUSE_PROVISIONED)
    pin_transition_to(PIN_STATE_SETUP_SHOW_WORDS);
  else
    save_without_words();
}

void pin_build_split_state(void) {
  pin_clear_state();
  pin_build_chrome("Choose split position");
  pin_create_content_area();

  // Description
  lv_obj_t *desc = lv_label_create(pin_ctx.content_area);
  lv_label_set_text(desc, "Choose where to split your PIN.\n"
                          "After entering the first part, the device "
                          "will show an image and two words to verify "
                          "it hasn't been tampered with.\n"
                          "(prefix|suffix)");
  lv_obj_set_style_text_color(desc, secondary_color(), 0);
  lv_obj_set_style_text_align(desc, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_width(desc, LV_PCT(100));

  // PIN display row: label + eye toggle
  lv_obj_t *display_row = theme_create_flex_row(pin_ctx.content_area);
  lv_obj_set_width(display_row, LV_PCT(80));
  lv_obj_set_flex_align(display_row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);

  pin_ctx.split_display_label = lv_label_create(display_row);
  lv_obj_set_style_text_font(pin_ctx.split_display_label, theme_font_medium(),
                             0);
  lv_obj_set_style_text_color(pin_ctx.split_display_label, highlight_color(),
                              0);
  lv_obj_set_style_text_align(pin_ctx.split_display_label, LV_TEXT_ALIGN_CENTER,
                              0);
  lv_obj_set_flex_grow(pin_ctx.split_display_label, 1);

  pin_ctx.split_eye_btn = lv_btn_create(display_row);
  lv_obj_set_size(pin_ctx.split_eye_btn, theme_min_touch_size(),
                  theme_min_touch_size());
  lv_obj_set_style_bg_opa(pin_ctx.split_eye_btn, LV_OPA_TRANSP, 0);
  lv_obj_set_style_shadow_width(pin_ctx.split_eye_btn, 0, 0);
  lv_obj_set_style_border_width(pin_ctx.split_eye_btn, 0, 0);
  lv_obj_add_event_cb(pin_ctx.split_eye_btn, split_eye_cb, LV_EVENT_CLICKED,
                      NULL);

  pin_ctx.split_eye_label = lv_label_create(pin_ctx.split_eye_btn);
  lv_label_set_text(pin_ctx.split_eye_label, LV_SYMBOL_EYE_OPEN);
  lv_obj_set_style_text_color(pin_ctx.split_eye_label, secondary_color(), 0);
  lv_obj_set_style_text_font(pin_ctx.split_eye_label, theme_font_small(), 0);
  lv_obj_center(pin_ctx.split_eye_label);

  // Arrow buttons row
  lv_obj_t *btn_row = theme_create_flex_row(pin_ctx.content_area);
  lv_obj_set_width(btn_row, LV_PCT(60));
  lv_obj_set_flex_align(btn_row, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  pin_ctx.left_btn = theme_create_button(btn_row, LV_SYMBOL_LEFT, false);
  lv_obj_set_size(pin_ctx.left_btn, theme_button_width(),
                  theme_button_height());
  lv_obj_add_event_cb(pin_ctx.left_btn, split_left_cb, LV_EVENT_CLICKED, NULL);

  pin_ctx.right_btn = theme_create_button(btn_row, LV_SYMBOL_RIGHT, false);
  lv_obj_set_size(pin_ctx.right_btn, theme_button_width(),
                  theme_button_height());
  lv_obj_add_event_cb(pin_ctx.right_btn, split_right_cb, LV_EVENT_CLICKED,
                      NULL);

  // Confirm button
  lv_obj_t *confirm =
      theme_create_button(pin_ctx.content_area, "Confirm", true);
  lv_obj_set_size(confirm, LV_PCT(60), theme_button_height());
  lv_obj_add_event_cb(confirm, split_confirm_cb, LV_EVENT_CLICKED, NULL);

  update_split_display();
}

// ---------------------------------------------------------------------------
// eFuse provisioning dialog
// ---------------------------------------------------------------------------

static void efuse_step_done(void) {
  if (pin_efuse_check() == PIN_EFUSE_PROVISIONED)
    pin_transition_to(PIN_STATE_SETUP_SHOW_WORDS);
  else
    proceed_to_save();
}

static void efuse_confirm_result(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed) {
    lv_obj_t *progress = dialog_show_progress(
        "Provisioning", "Burning eFuse key...", DIALOG_STYLE_OVERLAY);
    esp_err_t err = pin_efuse_provision();
    if (progress)
      lv_obj_delete(progress);

    if (err != ESP_OK) {
      // The next step would cover the message, so it waits for it
      dialog_show_error_timeout("eFuse provisioning failed. "
                                "Anti-phishing will be unavailable.",
                                efuse_step_done, 3000);
      return;
    }
  }
  efuse_step_done();
}

void pin_show_efuse_confirm(void) {
  dialog_show_confirm("Enable anti-phishing protection?\n\n"
                      "This will permanently burn a cryptographic key into the "
                      "device hardware (eFuse).\n\n"
                      "This is IRREVERSIBLE but enables anti-phishing words "
                      "to detect device tampering.",
                      efuse_confirm_result, NULL, DIALOG_STYLE_FULLSCREEN);
}

// ---------------------------------------------------------------------------
// NVS encryption provisioning dialog
// ---------------------------------------------------------------------------

static void nvs_enc_confirm_result(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    // Declining cancels PIN setup: a stored PIN implies encrypted NVS
    pin_clear_buffers();
    if (pin_ctx.on_cancel)
      pin_ctx.on_cancel();
    return;
  }

  lv_obj_t *progress = dialog_show_progress(
      "Provisioning", "Encrypting storage...", DIALOG_STYLE_OVERLAY);
  esp_err_t err = nvs_secure_provision();
  if (progress)
    lv_obj_delete(progress);

  if (err != ESP_OK) {
    // No plaintext fallback: a stored PIN implies encrypted NVS
    dialog_show_error_timeout("Storage encryption failed. PIN setup canceled.",
                              setup_aborted_dismissed_cb, 3000);
    return;
  }

  session_lock_reload_settings();
  pin_show_processing(deferred_pin_save);
}

void pin_show_nvs_enc_confirm(void) {
  dialog_show_confirm(
      "Enable encrypted storage?\n\n"
      "Your PIN and settings will be stored encrypted. This will "
      "permanently burn a cryptographic key into the device hardware "
      "(eFuse) and clear stored settings.\n\n"
      "This is IRREVERSIBLE. Declining cancels PIN setup.",
      nvs_enc_confirm_result, NULL, DIALOG_STYLE_FULLSCREEN);
}

// ---------------------------------------------------------------------------
// Setup: show anti-phishing words after eFuse provisioning
// ---------------------------------------------------------------------------

static void setup_words_confirm_result(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed)
    proceed_to_save();
  // "No" dismisses the dialog, revealing the words and Continue button
}

static void setup_words_continue_cb(lv_event_t *e) {
  (void)e;
  dialog_show_confirm("Have you recorded these words?",
                      setup_words_confirm_result, NULL, DIALOG_STYLE_OVERLAY);
}

static void build_setup_words_deferred(lv_timer_t *timer) {
  (void)timer;

  const char *word1 = NULL;
  const char *word2 = NULL;
  uint8_t identicon_data[3];
  esp_err_t err = pin_compute_anti_phishing(
      pin_ctx.setup_pin, pin_ctx.split_pos, &word1, &word2, identicon_data);

  if (err != ESP_OK || !word1 || !word2) {
    // HMAC failed — skip words, continue via the NVS-encryption gate
    pin_dismiss_processing();
    save_without_words();
    return;
  }

  pin_dismiss_processing();
  pin_build_chrome("Record anti-phishing words");
  pin_create_content_area();
  // Spread description / identicon / button across the page height instead
  // of packing them together below the title
  lv_obj_set_flex_align(pin_ctx.content_area, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  // Description
  lv_obj_t *desc = lv_label_create(pin_ctx.content_area);
  lv_label_set_text(desc, "This icon and words will appear after you "
                          "enter your prefix during unlock. They prove "
                          "this is your device.");
  lv_obj_set_style_text_color(desc, secondary_color(), 0);
  lv_obj_set_style_text_align(desc, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_width(desc, LV_PCT(100));

  // Identicon + words row
  lv_obj_t *setup_row = lv_obj_create(pin_ctx.content_area);
  lv_obj_remove_style_all(setup_row);
  lv_obj_set_flex_flow(setup_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(setup_row, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(setup_row, 12, 0);
  lv_obj_set_size(setup_row, LV_SIZE_CONTENT, LV_SIZE_CONTENT);

  // Setup identicon
  pin_ctx.setup_identicon_draw_buf =
      lv_draw_buf_create(PIN_IDENTICON_SIZE, PIN_IDENTICON_SIZE,
                         LV_COLOR_FORMAT_RGB565, LV_STRIDE_AUTO);
  if (pin_ctx.setup_identicon_draw_buf) {
    lv_obj_t *setup_canvas = lv_canvas_create(setup_row);
    lv_canvas_set_draw_buf(setup_canvas, pin_ctx.setup_identicon_draw_buf);
    lv_obj_set_size(setup_canvas, PIN_IDENTICON_SIZE, PIN_IDENTICON_SIZE);
    pin_render_identicon_to(setup_canvas, pin_ctx.setup_identicon_draw_buf,
                            identicon_data);
  }

  // Words column
  lv_obj_t *words_col = lv_obj_create(setup_row);
  lv_obj_remove_style_all(words_col);
  lv_obj_set_flex_flow(words_col, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(words_col, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_START);
  lv_obj_set_style_pad_gap(words_col, 4, 0);
  lv_obj_set_size(words_col, LV_SIZE_CONTENT, LV_SIZE_CONTENT);

  lv_obj_t *w1 = lv_label_create(words_col);
  lv_label_set_text(w1, word1);
  lv_obj_set_style_text_font(w1, theme_font_medium(), 0);
  lv_obj_set_style_text_color(w1, highlight_color(), 0);

  lv_obj_t *w2 = lv_label_create(words_col);
  lv_label_set_text(w2, word2);
  lv_obj_set_style_text_font(w2, theme_font_medium(), 0);
  lv_obj_set_style_text_color(w2, highlight_color(), 0);

  // Continue button — let user read words before confirming
  lv_obj_t *btn = theme_create_button(pin_ctx.content_area, "Continue", true);
  lv_obj_set_size(btn, LV_PCT(60), theme_button_height());
  lv_obj_add_event_cb(btn, setup_words_continue_cb, LV_EVENT_CLICKED, NULL);
}

void pin_build_setup_words_state(void) {
  pin_clear_state();
  pin_show_processing(build_setup_words_deferred);
}
