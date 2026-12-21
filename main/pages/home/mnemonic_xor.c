#include "mnemonic_xor.h"
#include "../../core/key.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../ui/word_grid.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../load_mnemonic/load_menu.h"
#include "../shared/key_confirmation.h"
#include <lvgl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <wally_core.h>

typedef enum {
  XOR_STATE_ERROR,
  XOR_STATE_PICKING,
  XOR_STATE_SUMMARY,
  XOR_STATE_CONFIRMING,
  XOR_STATE_RESULT,
} xor_state_t;

static struct {
  lv_obj_t *screen;
  void (*return_callback)(void);
  void (*success_callback)(void);
  char *xored_mnemonic;
  char current_fp[9];
  char loaded_fp[9];
  char result_fp[9];
  bool passphrase_ignored;
  xor_state_t state;
} s;

static void clear_xored_secret(void) {
  if (s.xored_mnemonic) {
    wally_free_string(s.xored_mnemonic);
    s.xored_mnemonic = NULL;
  }
}

static void cleanup_screen_content(void) {
  if (s.screen)
    lv_obj_clean(s.screen);
}

static const char *xor_error_message(key_xor_status_t status) {
  switch (status) {
  case KEY_XOR_ERR_LENGTH_MISMATCH:
    return "Mnemonics must have the same length";
  case KEY_XOR_ERR_POOR_ENTROPY_FIRST:
    return "Current mnemonic has poor entropy";
  case KEY_XOR_ERR_POOR_ENTROPY_SECOND:
    return "Second mnemonic has poor entropy";
  case KEY_XOR_ERR_POOR_ENTROPY_RESULT:
    return "Resulting mnemonic has poor entropy";
  case KEY_XOR_ERR_MEMORY:
    return "Not enough internal RAM";
  case KEY_XOR_ERR_INVALID_MNEMONIC:
  default:
    return "Invalid mnemonic";
  }
}

static void create_summary_ui(void);

static void result_back_btn_cb(lv_event_t *e) {
  (void)e;
  clear_xored_secret();
  if (s.return_callback)
    s.return_callback();
}

static void success_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  clear_xored_secret();
  if (s.success_callback)
    s.success_callback();
}

static void return_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  mnemonic_xor_page_show();
}

static void replace_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed || !s.xored_mnemonic)
    return;

  mnemonic_xor_page_hide();
  key_confirmation_page_create(lv_screen_active(),
                               return_from_key_confirmation_cb,
                               success_from_key_confirmation_cb,
                               s.xored_mnemonic, strlen(s.xored_mnemonic));
  key_confirmation_page_show();
}

static void load_btn_cb(lv_event_t *e) {
  (void)e;
  if (!s.xored_mnemonic)
    return;

  key_confirmation_show_replace_dialog(s.result_fp[0] ? s.result_fp : "unknown",
                                       replace_confirm_cb, NULL);
}

static void create_result_ui(void) {
  const char *fingerprint_text = s.result_fp[0] ? s.result_fp : "unknown";

  cleanup_screen_content();
  s.state = XOR_STATE_RESULT;
  ui_show(s.screen);

  theme_create_accent_header(s.screen, "Mnemonic XOR", fingerprint_text);
  ui_create_back_button(s.screen, result_back_btn_cb);

  int32_t top_band = theme_corner_button_height() + 2 * theme_small_padding();
  int32_t bottom_band = theme_min_touch_size() + theme_default_padding();
  int32_t avail_h = theme_screen_height() - top_band - bottom_band;

  lv_obj_t *result_content =
      ui_word_grid_create_from_mnemonic(s.screen, s.xored_mnemonic, avail_h);
  if (!result_content) {
    create_summary_ui();
    dialog_show_error_timeout("Not enough internal RAM for mnemonic", NULL, 0);
    return;
  }
  lv_obj_set_size(result_content, LV_PCT(96), avail_h);
  lv_obj_align(result_content, LV_ALIGN_TOP_MID, 0, top_band);

  int32_t pad = theme_default_padding();
  lv_obj_t *load_btn = theme_create_button(s.screen, "Load", true);
  lv_obj_set_size(load_btn, 140, theme_min_touch_size());
  lv_obj_align(load_btn, LV_ALIGN_BOTTOM_RIGHT, -pad / 3, -pad / 3);
  lv_obj_add_event_cb(load_btn, load_btn_cb, LV_EVENT_CLICKED, NULL);
}

static void reveal_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    s.state = XOR_STATE_SUMMARY;
    return;
  }
  if (!s.xored_mnemonic) {
    if (s.return_callback)
      s.return_callback();
    return;
  }

  create_result_ui();
}

static void summary_continue_btn_cb(lv_event_t *e) {
  (void)e;
  if (!s.xored_mnemonic)
    return;

  s.state = XOR_STATE_CONFIRMING;
  dialog_show_danger_confirm(DIALOG_SENSITIVE_DATA_WARNING, reveal_confirm_cb,
                             NULL, DIALOG_STYLE_OVERLAY);
}

static lv_obj_t *add_fingerprint_label(lv_obj_t *parent, const char *fp,
                                       lv_color_t color) {
  char buf[24];
  snprintf(buf, sizeof(buf), ICON_FINGERPRINT " %s",
           (fp && fp[0]) ? fp : "unknown");
  lv_obj_t *label = theme_create_label(parent, buf, false);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(label, color, 0);
  lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_CENTER, 0);
  return label;
}

static void add_operator_label(lv_obj_t *parent, const char *op) {
  lv_obj_t *label = theme_create_label(parent, op, false);
  lv_obj_set_style_text_font(label, theme_font_small(), 0);
  lv_obj_set_style_text_color(label, accent_color(), 0);
  lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_CENTER, 0);
}

static void create_summary_ui(void) {
  cleanup_screen_content();
  s.state = XOR_STATE_SUMMARY;
  ui_show(s.screen);

  theme_create_page_title(s.screen, "Mnemonic XOR");
  ui_create_back_button(s.screen, result_back_btn_cb);

  int32_t pad = theme_default_padding();
  int32_t btn_w = theme_min_dim() * 3 / 5;
  int32_t btn_h = theme_button_height() * 3 / 2;
  int32_t top_band = theme_corner_button_height() + 2 * theme_small_padding();
  int32_t bottom_band = btn_h + pad;

  lv_obj_t *col = theme_create_flex_column(s.screen);
  lv_obj_set_flex_align(col, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_row(col, theme_small_padding(), 0);
  lv_obj_align(col, LV_ALIGN_CENTER, 0, (top_band - bottom_band) / 2);

  add_fingerprint_label(col, s.current_fp, primary_color());
  if (s.passphrase_ignored) {
    lv_obj_t *note = theme_create_label(col, "(passphrase ignored)", true);
    lv_obj_set_style_text_font(note, theme_font_small(), 0);
  }
  add_operator_label(col, "XOR");
  add_fingerprint_label(col, s.loaded_fp, primary_color());
  add_operator_label(col, "=");
  add_fingerprint_label(col, s.result_fp, highlight_color());

  lv_obj_t *continue_btn = theme_create_button(s.screen, "Continue", true);
  lv_obj_set_size(continue_btn, btn_w, btn_h);
  lv_obj_align(continue_btn, LV_ALIGN_BOTTOM_MID, 0, -pad);
  lv_obj_add_event_cb(continue_btn, summary_continue_btn_cb, LV_EVENT_CLICKED,
                      NULL);
}

static bool get_current_mnemonic_fingerprint(char out[9]) {
  char *current = NULL;
  if (!key_get_mnemonic(&current))
    return false;
  bool ok = key_mnemonic_fingerprint_hex(current, out);
  SECURE_FREE_STRING(current);
  return ok;
}

static bool on_second_mnemonic_selected(const char *second_mnemonic,
                                        void (*retry_cb)(void)) {
  clear_xored_secret();
  key_xor_status_t status =
      key_xor_with_loaded_mnemonic(second_mnemonic, &s.xored_mnemonic);
  if (status != KEY_XOR_OK) {
    dialog_show_error_timeout(xor_error_message(status), retry_cb, 0);
    return false;
  }

  if (!get_current_mnemonic_fingerprint(s.current_fp))
    s.current_fp[0] = '\0';
  char wallet_fp[9];
  s.passphrase_ignored = s.current_fp[0] &&
                         key_get_fingerprint_hex(wallet_fp) &&
                         strcmp(wallet_fp, s.current_fp) != 0;
  if (!key_mnemonic_fingerprint_hex(second_mnemonic, s.loaded_fp))
    s.loaded_fp[0] = '\0';
  if (!key_mnemonic_fingerprint_hex(s.xored_mnemonic, s.result_fp))
    s.result_fp[0] = '\0';

  create_summary_ui();
  return true;
}

void mnemonic_xor_page_create(lv_obj_t *parent, void (*return_cb)(void),
                              void (*success_cb)(void)) {
  session_cleanup_register(mnemonic_xor_page_destroy);
  if (!parent)
    return;

  memset(&s, 0, sizeof(s));
  s.return_callback = return_cb;
  s.success_callback = success_cb;
  s.screen = theme_create_page_container(parent);
  ui_hide(s.screen);

  if (!key_is_loaded()) {
    s.state = XOR_STATE_ERROR;
    dialog_show_error_timeout("No mnemonic loaded", s.return_callback, 0);
    return;
  }

  size_t word_count = 0;
  if (!key_get_mnemonic_word_count(&word_count) || word_count < 12 ||
      word_count > 24 || (word_count % 3) != 0) {
    s.state = XOR_STATE_ERROR;
    dialog_show_error_timeout("Unsupported mnemonic length", s.return_callback,
                              0);
    return;
  }

  if (key_loaded_mnemonic_has_poor_entropy()) {
    s.state = XOR_STATE_ERROR;
    dialog_show_error_timeout(xor_error_message(KEY_XOR_ERR_POOR_ENTROPY_FIRST),
                              s.return_callback, 0);
    return;
  }

  s.state = XOR_STATE_PICKING;
  load_menu_page_create_picker(lv_screen_active(), s.return_callback,
                               "Load 2nd Mnemonic", (int)word_count, "XOR",
                               on_second_mnemonic_selected);
}

void mnemonic_xor_page_show(void) {
  if (s.state == XOR_STATE_PICKING) {
    load_menu_page_show();
  } else if (s.state == XOR_STATE_SUMMARY || s.state == XOR_STATE_CONFIRMING ||
             s.state == XOR_STATE_RESULT) {
    ui_show(s.screen);
  }
}

void mnemonic_xor_page_hide(void) {
  ui_hide(s.screen);
  if (s.state == XOR_STATE_PICKING)
    load_menu_page_hide();
}

void mnemonic_xor_page_destroy(void) {
  session_cleanup_unregister(mnemonic_xor_page_destroy);
  if (s.state == XOR_STATE_PICKING)
    load_menu_page_destroy();
  cleanup_screen_content();
  clear_xored_secret();

  ui_delete_obj(&s.screen);

  memset(&s, 0, sizeof(s));
}
