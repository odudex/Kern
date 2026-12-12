#include "bip85.h"
#include "../../core/key.h"
#include "../../ui/address_label.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/numeric_keypad.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme_widgets.h"
#include "../../ui/word_selector.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../shared/key_confirmation.h"
#include "../shared/qr_viewer.h"
#include "kern_wally.h"
#include "secure_memory.h"
#include <lvgl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>

#define BIP85_INDEX_MAX (BIP32_INITIAL_HARDENED_CHILD - 1)
#define BIP85_PWD_DEFAULT_LEN 21

static lv_obj_t *bip85_screen = NULL;
static void (*return_callback)(void) = NULL;
static void (*success_callback)(void) = NULL;

static bip85_mode_t current_mode = BIP85_MODE_BIP39;
static int selected_word_count = 0;
static uint32_t selected_pwd_len = BIP85_PWD_DEFAULT_LEN;
static uint32_t selected_child_index = 0;
static char *child_mnemonic = NULL;
static char derived_password[KEY_BIP85_PWD_MAX_LEN + 1];

static lv_obj_t *flow_back_btn = NULL;
static ui_numeric_keypad_t *active_keypad = NULL;
static lv_obj_t *result_header = NULL;
static lv_obj_t *result_content = NULL;
static lv_obj_t *load_btn = NULL;

static void create_word_count_menu(void);
static void open_pwd_length_keypad(void);
static void open_index_keypad(void);
static void create_mnemonic_result_ui(void);
static void create_password_result_ui(void);
static void cleanup_flow_ui(void);
static void clear_derived_secrets(void);

static void clear_derived_secrets(void) {
  if (child_mnemonic) {
    wally_free_string(child_mnemonic);
    child_mnemonic = NULL;
  }
  secure_memzero(derived_password, sizeof(derived_password));
}

static void cleanup_flow_ui(void) {
  ui_numeric_keypad_close(&active_keypad);

  if (flow_back_btn) {
    lv_obj_del(flow_back_btn);
    flow_back_btn = NULL;
  }
  if (result_header) {
    lv_obj_del(result_header);
    result_header = NULL;
  }
  if (result_content) {
    lv_obj_del(result_content);
    result_content = NULL;
  }
  if (load_btn) {
    lv_obj_del(load_btn);
    load_btn = NULL;
  }
}

static bool derive_child_mnemonic(void) {
  clear_derived_secrets();
  return key_get_bip85_mnemonic((uint32_t)selected_word_count,
                                selected_child_index, &child_mnemonic);
}

static bool derive_base64_password(void) {
  clear_derived_secrets();
  return key_get_bip85_base64_password(selected_pwd_len, selected_child_index,
                                       derived_password,
                                       sizeof(derived_password));
}

static void append_words_to_buffer(char *out, size_t out_len, char **words,
                                   int start, int end) {
  size_t offset = 0;
  out[0] = '\0';

  for (int i = start; i < end; i++) {
    int written = snprintf(out + offset, out_len - offset, "%s%d. %s",
                           i > start ? "\n" : "", i + 1, words[i]);
    if (written < 0 || offset + (size_t)written >= out_len)
      break;
    offset += (size_t)written;
  }
}

static void create_word_labels(lv_obj_t *parent) {
  const size_t mnemonic_copy_size = strlen(child_mnemonic) + 1;
  char *mnemonic_copy = kern_secret_strdup(child_mnemonic);
  char *words[24] = {0};
  int word_count = 0;
  char word_list[512];

  if (!mnemonic_copy) {
    dialog_show_error_timeout("Not enough internal RAM for mnemonic", NULL, 0);
    return;
  }

  char *token = strtok(mnemonic_copy, " ");
  while (token && word_count < 24) {
    words[word_count++] = token;
    token = strtok(NULL, " ");
  }

  if (word_count == 12) {
    append_words_to_buffer(word_list, sizeof(word_list), words, 0, 12);
    lv_obj_t *label = theme_create_label(parent, word_list, false);
    lv_obj_set_style_text_font(label, theme_font_medium(), 0);
    lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_LEFT, 0);
  } else if (word_count == 24) {
    append_words_to_buffer(word_list, sizeof(word_list), words, 0, 12);
    lv_obj_t *left = theme_create_label(parent, word_list, false);
    lv_obj_set_style_text_font(left, theme_font_medium(), 0);
    lv_obj_set_style_text_align(left, LV_TEXT_ALIGN_LEFT, 0);

    append_words_to_buffer(word_list, sizeof(word_list), words, 12, 24);
    lv_obj_t *right = theme_create_label(parent, word_list, false);
    lv_obj_set_style_text_font(right, theme_font_medium(), 0);
    lv_obj_set_style_text_align(right, LV_TEXT_ALIGN_LEFT, 0);
  }

  secure_memzero(word_list, sizeof(word_list));
  SECURE_FREE_BUFFER(mnemonic_copy, mnemonic_copy_size);
}

static void result_back_btn_cb(lv_event_t *e) {
  (void)e;
  clear_derived_secrets();
  if (return_callback)
    return_callback();
}

static void success_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  clear_derived_secrets();
  if (success_callback)
    success_callback();
}

static void return_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  bip85_page_show();
}

static void replace_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed || !child_mnemonic)
    return;

  bip85_page_hide();
  key_confirmation_page_create(
      lv_screen_active(), return_from_key_confirmation_cb,
      success_from_key_confirmation_cb, child_mnemonic, strlen(child_mnemonic));
  key_confirmation_page_show();
}

static void load_btn_cb(lv_event_t *e) {
  (void)e;
  if (!child_mnemonic)
    return;

  char child_fp[9];
  if (!key_mnemonic_fingerprint_hex(child_mnemonic, child_fp))
    strcpy(child_fp, "unknown");

  key_confirmation_show_replace_dialog(child_fp, replace_confirm_cb, NULL);
}

static void create_result_header(const char *title_text,
                                 const char *accent_text) {
  int32_t reserved = 2 * theme_small_padding() + theme_corner_button_width();
  result_header = theme_create_flex_row(bip85_screen);
  lv_obj_set_size(result_header, LV_HOR_RES - 2 * reserved,
                  theme_corner_button_height());
  lv_obj_set_flex_flow(result_header, LV_FLEX_FLOW_ROW_WRAP);
  lv_obj_set_flex_align(result_header, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_column(result_header, 8, 0);
  lv_obj_set_style_pad_row(result_header, 0, 0);
  lv_obj_align(result_header, LV_ALIGN_TOP_MID, 0, theme_small_padding());

  lv_obj_t *title = theme_create_label(result_header, title_text, true);
  lv_obj_set_style_text_font(title, theme_font_small(), 0);

  if (accent_text && accent_text[0]) {
    lv_obj_t *accent = theme_create_label(result_header, accent_text, false);
    lv_obj_set_style_text_font(accent, theme_font_small(), 0);
    lv_obj_set_style_text_color(accent, highlight_color(), 0);
  }
}

static void create_mnemonic_result_ui(void) {
  char fingerprint_hex[9];
  char fingerprint_text[32];

  cleanup_flow_ui();
  ui_show(bip85_screen);

  if (key_mnemonic_fingerprint_hex(child_mnemonic, fingerprint_hex)) {
    snprintf(fingerprint_text, sizeof(fingerprint_text), "%s", fingerprint_hex);
  } else {
    snprintf(fingerprint_text, sizeof(fingerprint_text), "unknown");
  }

  create_result_header("BIP85>BIP39", fingerprint_text);

  flow_back_btn = ui_create_back_button(bip85_screen, result_back_btn_cb);

  result_content = lv_obj_create(bip85_screen);
  lv_obj_set_size(result_content, LV_PCT(92), LV_SIZE_CONTENT);
  lv_obj_align(result_content, LV_ALIGN_CENTER, 0, 0);
  theme_apply_transparent_container(result_content);
  lv_obj_clear_flag(result_content, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_flex_flow(result_content, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(result_content, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_column(result_content, theme_default_padding(), 0);

  create_word_labels(result_content);

  int32_t pad = theme_default_padding();
  load_btn = theme_create_button(bip85_screen, "Load", true);
  lv_obj_set_size(load_btn, 140, theme_min_touch_size());
  lv_obj_align(load_btn, LV_ALIGN_BOTTOM_RIGHT, -pad / 3, -pad / 3);
  lv_obj_add_event_cb(load_btn, load_btn_cb, LV_EVENT_CLICKED, NULL);
}

static void create_password_result_ui(void) {
  char meta_text[40];
  char qr_title[32];

  cleanup_flow_ui();
  ui_show(bip85_screen);

  int32_t pad = theme_default_padding();
  int32_t scr_w = theme_screen_width();
  int32_t scr_h = theme_screen_height();
  bool landscape = theme_is_landscape();

  snprintf(meta_text, sizeof(meta_text), "#%u (%u chars)",
           (unsigned)selected_child_index, (unsigned)selected_pwd_len);
  create_result_header("BIP85>PWD", meta_text);

  flow_back_btn = ui_create_back_button(bip85_screen, result_back_btn_cb);

  int32_t top_y = theme_corner_button_height() + pad;
  result_content = lv_obj_create(bip85_screen);
  lv_obj_set_size(result_content, LV_PCT(100), scr_h - top_y - pad);
  lv_obj_align(result_content, LV_ALIGN_TOP_MID, 0, top_y);
  theme_apply_transparent_container(result_content);
  lv_obj_set_style_pad_hor(result_content, pad, 0);
  lv_obj_set_style_pad_gap(result_content, pad, 0);
  lv_obj_set_flex_flow(result_content,
                       landscape ? LV_FLEX_FLOW_ROW : LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(result_content, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  int32_t square_size = theme_min_dim() * (landscape ? 48 : 50) / 100;
  int32_t qr_pad = theme_small_padding();
  if (qr_pad < 8)
    qr_pad = 8;

  snprintf(qr_title, sizeof(qr_title), "BIP85 PWD #%u",
           (unsigned)selected_child_index);
  lv_obj_t *qr_container =
      theme_create_qr_container(result_content, square_size, qr_pad);
  qr_create_optimal(qr_container, square_size - 2 * qr_pad, derived_password);
  qr_viewer_attach_fullscreen(qr_container, derived_password, qr_title);

  lv_obj_t *pwd_label = address_label_create(result_content, derived_password);
  if (selected_pwd_len > 48 && theme_is_compact_display())
    lv_obj_set_style_text_font(pwd_label, theme_font_small(), 0);
  if (landscape)
    lv_obj_set_width(pwd_label, scr_w - 2 * pad - square_size - pad);
  else
    lv_obj_set_width(pwd_label, LV_PCT(95));

  secure_memzero(derived_password, sizeof(derived_password));
}

static void derive_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    if (return_callback)
      return_callback();
    return;
  }

  if (current_mode == BIP85_MODE_BASE64_PWD) {
    if (!derive_base64_password()) {
      dialog_show_error_timeout("Failed to derive BIP85 password",
                                return_callback, 0);
      return;
    }
    create_password_result_ui();
    return;
  }

  if (!derive_child_mnemonic()) {
    dialog_show_error_timeout("Failed to derive BIP85 mnemonic",
                              return_callback, 0);
    return;
  }

  create_mnemonic_result_ui();
}

static void request_derivation_confirmation(void) {
  dialog_show_danger_confirm(DIALOG_SENSITIVE_DATA_WARNING, derive_confirm_cb,
                             NULL, DIALOG_STYLE_OVERLAY);
}

static void index_submit_cb(uint32_t value, void *user_data) {
  (void)user_data;
  selected_child_index = value;
  request_derivation_confirmation();
}

static void index_cancel_cb(void *user_data) {
  (void)user_data;
  if (current_mode == BIP85_MODE_BASE64_PWD) {
    open_pwd_length_keypad();
  } else {
    create_word_count_menu();
  }
}

static void open_index_keypad(void) {
  ui_numeric_keypad_config_t config = {
      .title = "Child Index",
      .initial_value = selected_child_index,
      .max_value = BIP85_INDEX_MAX,
      .max_digits = 10,
      .invalid_message = "Invalid child index",
      .submit_cb = index_submit_cb,
      .cancel_cb = index_cancel_cb,
      .user_data = NULL,
  };
  ui_numeric_keypad_open(&active_keypad, &config);
}

static void pwd_len_submit_cb(uint32_t value, void *user_data) {
  (void)user_data;
  selected_pwd_len = value;
  selected_child_index = 0;
  open_index_keypad();
}

static void pwd_len_cancel_cb(void *user_data) {
  (void)user_data;
  if (return_callback)
    return_callback();
}

static void open_pwd_length_keypad(void) {
  ui_hide(bip85_screen);
  ui_numeric_keypad_config_t config = {
      .title = "Length (20-86)",
      .initial_value = selected_pwd_len,
      .min_value = KEY_BIP85_PWD_MIN_LEN,
      .max_value = KEY_BIP85_PWD_MAX_LEN,
      .max_digits = 2,
      .invalid_message = "Length must be 20 to 86",
      .submit_cb = pwd_len_submit_cb,
      .cancel_cb = pwd_len_cancel_cb,
      .user_data = NULL,
  };
  ui_numeric_keypad_open(&active_keypad, &config);
}

static void on_word_count_selected(int word_count) {
  selected_word_count = word_count;
  selected_child_index = 0;
  ui_hide(bip85_screen);
  open_index_keypad();
}

static void word_count_back_cb(void) {
  if (return_callback)
    return_callback();
}

static void create_word_count_menu(void) {
  cleanup_flow_ui();
  ui_show(bip85_screen);
  ui_word_count_selector_create(bip85_screen, word_count_back_cb,
                                on_word_count_selected);
}

void bip85_page_create(lv_obj_t *parent, bip85_mode_t mode,
                       void (*return_cb)(void), void (*success_cb)(void)) {
  session_cleanup_register(bip85_page_destroy);
  if (!parent)
    return;

  current_mode = mode;
  return_callback = return_cb;
  success_callback = success_cb;
  selected_word_count = 0;
  selected_pwd_len = BIP85_PWD_DEFAULT_LEN;
  selected_child_index = 0;
  clear_derived_secrets();

  bip85_screen = theme_create_page_container(parent);
  if (current_mode == BIP85_MODE_BASE64_PWD) {
    open_pwd_length_keypad();
  } else {
    create_word_count_menu();
  }
}

void bip85_page_show(void) {
  if (!active_keypad)
    ui_show(bip85_screen);
}

void bip85_page_hide(void) {
  ui_hide(bip85_screen);
  ui_numeric_keypad_close(&active_keypad);
}

void bip85_page_destroy(void) {
  session_cleanup_unregister(bip85_page_destroy);
  cleanup_flow_ui();
  clear_derived_secrets();

  if (bip85_screen) {
    lv_obj_del(bip85_screen);
    bip85_screen = NULL;
  }

  return_callback = NULL;
  success_callback = NULL;
  current_mode = BIP85_MODE_BIP39;
  selected_word_count = 0;
  selected_pwd_len = BIP85_PWD_DEFAULT_LEN;
  selected_child_index = 0;
}
