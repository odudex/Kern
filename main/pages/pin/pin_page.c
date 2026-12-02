// PIN entry page — lifecycle, shared chrome/identicon helpers, and state router
//
// Uses ui_text_input (textarea + keyboard + eye toggle) for PIN entry,
// matching the KEF encrypt page pattern. PIN can contain letters, digits,
// and symbols.

#include "pin_page.h"
#include "../../core/pin.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "../../ui/power.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "pin_internal.h"

#include <bsp/pmic.h>
#include <lvgl.h>
#include <string.h>

pin_ctx_t pin_ctx;

// ---------------------------------------------------------------------------
// Shared teardown helpers
// ---------------------------------------------------------------------------

static void destroy_text_input(void) {
  if (pin_ctx.text_input_active) {
    ui_text_input_destroy(&pin_ctx.text_input);
    memset(&pin_ctx.text_input, 0, sizeof(pin_ctx.text_input));
    pin_ctx.text_input_active = false;
  }
}

void pin_clear_state(void) {
  if (pin_ctx.delay_timer) {
    lv_timer_delete(pin_ctx.delay_timer);
    pin_ctx.delay_timer = NULL;
  }
  // Destroy text input first (keyboard lives on lv_screen_active)
  destroy_text_input();
  // Free identicon draw buffers before cleaning page_screen
  if (pin_ctx.identicon_draw_buf) {
    lv_draw_buf_destroy(pin_ctx.identicon_draw_buf);
    pin_ctx.identicon_draw_buf = NULL;
  }
  if (pin_ctx.setup_identicon_draw_buf) {
    lv_draw_buf_destroy(pin_ctx.setup_identicon_draw_buf);
    pin_ctx.setup_identicon_draw_buf = NULL;
  }
  pin_ctx.identicon_canvas = NULL;
  // Clean page_screen children (title, back btn, content_area)
  if (pin_ctx.page_screen)
    lv_obj_clean(pin_ctx.page_screen);
  pin_ctx.title_label = NULL;
  pin_ctx.content_area = NULL;
  pin_ctx.delay_label = NULL;
  pin_ctx.delay_arc = NULL;
  pin_ctx.split_display_label = NULL;
  pin_ctx.left_btn = NULL;
  pin_ctx.right_btn = NULL;
  pin_ctx.split_eye_btn = NULL;
  pin_ctx.split_eye_label = NULL;
  pin_ctx.split_revealed = false;
  pin_ctx.words_container = NULL;
  pin_ctx.words_label = NULL;
  pin_ctx.words_warning = NULL;
  pin_ctx.words_visible = false;
  pin_ctx.continue_btn = NULL;
  secure_memzero(pin_ctx.keystroke_cache, sizeof(pin_ctx.keystroke_cache));
  pin_ctx.keystroke_cache_len = 0;
}

void pin_clear_buffers(void) {
  secure_memzero(pin_ctx.setup_pin, sizeof(pin_ctx.setup_pin));
  pin_ctx.setup_pin_len = 0;
  secure_memzero(pin_ctx.prefix_buf, sizeof(pin_ctx.prefix_buf));
  pin_ctx.prefix_len = 0;
  secure_memzero(pin_ctx.suffix_buf, sizeof(pin_ctx.suffix_buf));
  pin_ctx.suffix_len = 0;
}

// ---------------------------------------------------------------------------
// Shared chrome & deferred processing helpers
// ---------------------------------------------------------------------------

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  pin_clear_buffers();
  if (pin_ctx.on_cancel)
    pin_ctx.on_cancel();
}

static void power_btn_cb(lv_event_t *e) {
  (void)e;
  // No key loaded yet at PIN unlock, so nothing to unload (NULL user_data)
  dialog_show_confirm("Power off?", ui_power_off_confirmed_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

// Top-left corner: back button whenever a cancel path exists (setup, change,
// PIN verification from settings). On the boot unlock there is nowhere to go
// back to, so boards that can power off in software get a power-off button
// instead — battery-powered users may have turned the device on by accident.
// Boards without software power-off (e.g. crowpanel) use the physical switch.
void pin_create_back_or_power_button(void) {
  if (pin_ctx.current_mode != PIN_PAGE_UNLOCK || pin_ctx.on_cancel)
    ui_create_back_button(pin_ctx.page_screen, back_btn_cb);
  else if (bsp_pmic_can_power_off())
    ui_create_power_button(pin_ctx.page_screen, power_btn_cb);
}

// Steps of the PIN-construction wizard (choose, confirm, split). Verifying
// the current PIN (change mode) and showing anti-phishing words (deferred
// eFuse epilogue) are uncounted bookends: PIN_STATE_SETUP_SHOW_WORDS only runs
// when eFuse provisioning is accepted and succeeds, so it isn't a guaranteed
// step. PIN_STATE_SETUP_EFUSE and PIN_STATE_SETUP_NVS_ENC are dialog overlays,
// not screens. Adding a setup screen means adding an enum member here and
// re-pointing SETUP_STEP_COUNT at the new last step.
enum {
  SETUP_STEP_FULL_PIN = 1,
  SETUP_STEP_CONFIRM_PIN,
  SETUP_STEP_SPLIT,
  SETUP_STEP_COUNT = SETUP_STEP_SPLIT,
};

static int32_t setup_step_for_state(pin_flow_state_t state) {
  switch (state) {
  case PIN_STATE_SETUP_FULL_PIN:
    return SETUP_STEP_FULL_PIN;
  case PIN_STATE_SETUP_CONFIRM_PIN:
    return SETUP_STEP_CONFIRM_PIN;
  case PIN_STATE_SETUP_SPLIT:
    return SETUP_STEP_SPLIT;
  default:
    return 0;
  }
}

void pin_build_chrome(const char *title_text) {
  pin_create_back_or_power_button();
  pin_ctx.title_label =
      theme_create_page_title(pin_ctx.page_screen, title_text);

  // Unlock, delay, and wipe states all map to 0; only setup screens get a bar.
  int32_t step = setup_step_for_state(pin_ctx.current_state);
  if (step > 0)
    theme_create_progress_bar(pin_ctx.page_screen, pin_ctx.title_label, step,
                              SETUP_STEP_COUNT);
}

void pin_create_content_area(void) {
  pin_ctx.content_area = lv_obj_create(pin_ctx.page_screen);
  lv_obj_remove_style_all(pin_ctx.content_area);
  lv_obj_set_size(pin_ctx.content_area, LV_PCT(100), LV_PCT(85));
  lv_obj_align(pin_ctx.content_area, LV_ALIGN_BOTTOM_MID, 0, 0);
  lv_obj_set_flex_flow(pin_ctx.content_area, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(pin_ctx.content_area, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_all(pin_ctx.content_area, theme_default_padding(), 0);
  lv_obj_set_style_pad_gap(pin_ctx.content_area, 8, 0);
}

void pin_dismiss_processing(void) {
  if (pin_ctx.progress_dialog) {
    lv_obj_delete(pin_ctx.progress_dialog);
    pin_ctx.progress_dialog = NULL;
  }
}

void pin_show_processing(lv_timer_cb_t callback) {
  pin_ctx.progress_dialog =
      dialog_show_progress("PIN", "Processing...", DIALOG_STYLE_OVERLAY);
  ui_oneshot_start(&pin_ctx.processing_timer, callback, 50);
}

void pin_input_ready_cb(lv_event_t *e) {
  (void)e;
  if (!pin_ctx.text_input.textarea)
    return;
  const char *text = lv_textarea_get_text(pin_ctx.text_input.textarea);
  if (!text || text[0] == '\0')
    return;

  size_t len = strlen(text);
  if (len > PIN_MAX_LENGTH)
    len = PIN_MAX_LENGTH;

  switch (pin_ctx.current_state) {
  case PIN_STATE_UNLOCK:
    pin_handle_unlock_submit(text, len);
    break;
  case PIN_STATE_SETUP_FULL_PIN:
    pin_handle_setup_pin_submit(text, len);
    break;
  case PIN_STATE_SETUP_CONFIRM_PIN:
    pin_handle_setup_confirm_submit(text, len);
    break;
  default:
    break;
  }
}

void pin_build_entry_state(const char *title_text) {
  pin_clear_state();
  pin_build_chrome(title_text);

  // Text input: textarea + eye toggle + full keyboard
  ui_text_input_create(&pin_ctx.text_input, pin_ctx.page_screen, "", true,
                       pin_input_ready_cb);
  pin_ctx.text_input_active = true;
}

// ---------------------------------------------------------------------------
// Identicon rendering
// ---------------------------------------------------------------------------

#define IDENTICON_CELLS 5
#define IDENTICON_CELL_PX (PIN_IDENTICON_SIZE / IDENTICON_CELLS) // 24px

// 12 perceptually distinct, nameable colors ("mine is teal" is a stronger
// check than a remembered hue). Part of the recorded anti-phishing
// fingerprint — frozen: changing entries changes existing users' identicons.
static const uint32_t identicon_palette[] = {
    0xEF4444, // red
    0xF97316, // orange
    0xEAB308, // yellow
    0x84CC16, // lime
    0x22C55E, // green
    0x14B8A6, // teal
    0x06B6D4, // cyan
    0x3B82F6, // blue
    0x8B5CF6, // violet
    0xD946EF, // magenta
    0xEC4899, // pink
    0xFFFFFF, // white
};
#define IDENTICON_PALETTE_LEN                                                  \
  (sizeof(identicon_palette) / sizeof(identicon_palette[0]))

void pin_render_identicon_to(lv_obj_t *canvas, lv_draw_buf_t *draw_buf,
                             uint8_t pattern[3]) {
  if (!canvas || !draw_buf)
    return;

  // Extract 15 cell bits from pattern[0..1] (3 independent cols x 5 rows)
  uint16_t bits = ((uint16_t)pattern[0] << 8) | pattern[1];

  lv_color_t fg =
      lv_color_hex(identicon_palette[pattern[2] % IDENTICON_PALETTE_LEN]);
  lv_color_t bg = lv_color_black();

  // Build 5x5 grid with vertical mirror:
  // col 0 = mirror of col 4, col 1 = mirror of col 3, col 2 = center
  bool cells[IDENTICON_CELLS][IDENTICON_CELLS];
  int bit_idx = 0;
  for (int row = 0; row < IDENTICON_CELLS; row++) {
    for (int col = 0; col < 3; col++) {
      bool on = (bits >> (14 - bit_idx)) & 1;
      bit_idx++;
      cells[row][col] = on;
      cells[row][IDENTICON_CELLS - 1 - col] = on; // mirror
    }
  }

  uint32_t stride = draw_buf->header.stride;
  uint8_t *buf = draw_buf->data;

  for (int y = 0; y < PIN_IDENTICON_SIZE; y++) {
    int row = y / IDENTICON_CELL_PX;
    uint16_t *row_ptr = (uint16_t *)(buf + y * stride);

    for (int x = 0; x < PIN_IDENTICON_SIZE; x++) {
      int col = x / IDENTICON_CELL_PX;
      bool on = cells[row][col];
      row_ptr[x] = lv_color_to_u16(on ? fg : bg);
    }
  }

  lv_obj_invalidate(canvas);
}

// ---------------------------------------------------------------------------
// State router
// ---------------------------------------------------------------------------

void pin_transition_to(pin_flow_state_t state) {
  pin_ctx.current_state = state;

  switch (state) {
  case PIN_STATE_UNLOCK:
    pin_build_unlock_entry_state();
    break;
  case PIN_STATE_SETUP_FULL_PIN:
    pin_build_entry_state("Choose your PIN");
    break;
  case PIN_STATE_SETUP_CONFIRM_PIN:
    pin_build_entry_state("Confirm your PIN");
    break;
  case PIN_STATE_SETUP_SPLIT:
    pin_build_split_state();
    break;
  case PIN_STATE_SETUP_EFUSE:
    pin_show_efuse_confirm();
    break;
  case PIN_STATE_SETUP_SHOW_WORDS:
    pin_build_setup_words_state();
    break;
  case PIN_STATE_SETUP_NVS_ENC:
    pin_show_nvs_enc_confirm();
    break;
  case PIN_STATE_DELAY:
    pin_build_delay_state();
    break;
  }
}

// ---------------------------------------------------------------------------
// Public lifecycle
// ---------------------------------------------------------------------------

void pin_page_create(lv_obj_t *parent, pin_page_mode_t mode,
                     pin_page_complete_cb_t complete_cb,
                     pin_page_cancel_cb_t cancel_cb) {
  session_cleanup_register(pin_page_destroy);
  if (!parent)
    return;

  pin_clear_buffers();
  pin_ctx.current_mode = mode;
  pin_ctx.on_complete = complete_cb;
  pin_ctx.on_cancel = cancel_cb;
  pin_ctx.split_pos = 1;

  pin_ctx.page_screen = theme_create_page_container(parent);

  switch (mode) {
  case PIN_PAGE_UNLOCK:
    if (pin_get_delay_ms() > 0)
      pin_transition_to(PIN_STATE_DELAY);
    else
      pin_transition_to(PIN_STATE_UNLOCK);
    break;
  case PIN_PAGE_SETUP:
    pin_transition_to(PIN_STATE_SETUP_FULL_PIN);
    break;
  }
}

void pin_page_show(void) {
  if (pin_ctx.page_screen)
    lv_obj_clear_flag(pin_ctx.page_screen, LV_OBJ_FLAG_HIDDEN);
}

void pin_page_hide(void) {
  if (pin_ctx.page_screen)
    lv_obj_add_flag(pin_ctx.page_screen, LV_OBJ_FLAG_HIDDEN);
}

void pin_page_destroy(void) {
  session_cleanup_unregister(pin_page_destroy);
  ui_oneshot_cancel(&pin_ctx.processing_timer);
  ui_oneshot_cancel(&pin_ctx.restart_timer);
  pin_dismiss_processing();
  pin_clear_state();
  if (pin_ctx.page_screen) {
    lv_obj_delete(pin_ctx.page_screen);
    pin_ctx.page_screen = NULL;
  }
  secure_memzero(&pin_ctx, sizeof(pin_ctx));
}
