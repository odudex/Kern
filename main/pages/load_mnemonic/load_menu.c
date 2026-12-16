// Load Menu Page

#include "load_menu.h"
#include "../../core/kef.h"
#include "../../core/storage.h"
#include "../../qr/seedqr.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../home/home.h"
#include "../shared/kef_decrypt_page.h"
#include "../shared/key_confirmation.h"
#include "../shared/mnemonic_editor.h"
#include "../shared/qr_scanner.h"
#include "load_storage.h"
#include "manual_input.h"
#include "word_numbers_input.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>

static ui_menu_t *load_menu = NULL;
static lv_obj_t *load_menu_screen = NULL;
static ui_menu_t *manual_method_menu = NULL;
static lv_obj_t *manual_method_screen = NULL;
static void (*return_callback)(void) = NULL;
static load_menu_select_cb_t select_callback = NULL;
static int required_word_count = 0;
static const char *action_label = NULL;

static void destroy_manual_method_menu(void);

static bool deliver_selected_mnemonic(const char *mnemonic,
                                      void (*retry_cb)(void)) {
  load_menu_select_cb_t cb = select_callback;
  if (!cb)
    return false;

  bool accepted = cb(mnemonic, retry_cb);
  if (accepted) {
    mnemonic_editor_page_destroy();
    manual_input_page_destroy();
    word_numbers_input_page_destroy();
    load_storage_page_destroy();
    destroy_manual_method_menu();
    load_menu_page_destroy();
  }
  return accepted;
}

static void deliver_raw_mnemonic(const uint8_t *data, size_t len,
                                 void (*retry_cb)(void)) {
  char *mnemonic = mnemonic_qr_to_mnemonic((const char *)data, len, NULL);
  if (!mnemonic) {
    dialog_show_error_timeout(
        "Could not read mnemonic: invalid data or insufficient internal RAM",
        retry_cb, 0);
    return;
  }

  (void)deliver_selected_mnemonic(mnemonic, retry_cb);
  SECURE_FREE_STRING(mnemonic);
}

static void return_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  load_menu_page_show();
}

static void success_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  load_menu_page_destroy();
  home_page_create(lv_screen_active());
  home_page_show();
}

static void return_from_kef_decrypt_cb(void) {
  kef_decrypt_page_destroy();
  load_menu_page_show();
}

static void success_from_kef_decrypt_cb(const uint8_t *data, size_t len) {
  if (select_callback) {
    deliver_raw_mnemonic(data, len, load_menu_page_show);
    kef_decrypt_page_destroy();
    return;
  }
  /* key_confirmation_page_create copies data, so call it before destroy */
  key_confirmation_page_create(
      lv_screen_active(), return_from_key_confirmation_cb,
      success_from_key_confirmation_cb, (const char *)data, len);
  key_confirmation_page_show();
  kef_decrypt_page_destroy();
}

static void return_from_qr_scanner_cb(void) {
  size_t content_len = 0;
  bool scanned = qr_scanner_has_completed_result();
  char *scanned_content =
      qr_scanner_get_completed_content_with_len(&content_len);

  qr_scanner_page_destroy();

  if (scanned_content) {
    size_t envelope_len = 0;
    uint8_t *envelope = kef_envelope_from_bytes(
        (const uint8_t *)scanned_content, content_len, &envelope_len);

    if (envelope) {
      kef_decrypt_page_create(lv_screen_active(), return_from_kef_decrypt_cb,
                              success_from_kef_decrypt_cb, envelope,
                              envelope_len);
      kef_decrypt_page_show();
    } else if (select_callback) {
      deliver_raw_mnemonic((const uint8_t *)scanned_content, content_len,
                           load_menu_page_show);
    } else {
      key_confirmation_page_create(
          lv_screen_active(), return_from_key_confirmation_cb,
          success_from_key_confirmation_cb, scanned_content, content_len);
      key_confirmation_page_show();
    }
    free(envelope);
    SECURE_FREE_BUFFER(scanned_content, content_len);
  } else {
    load_menu_page_show();
    if (scanned)
      dialog_show_error_timeout("Could not read the QR code", NULL, 0);
  }
}

static void show_manual_method_menu(void);

static void return_from_words_input_cb(void) {
  mnemonic_editor_page_destroy();
  manual_input_page_destroy();
  show_manual_method_menu();
}

static void return_from_word_numbers_cb(void) {
  mnemonic_editor_page_destroy();
  word_numbers_input_page_destroy();
  show_manual_method_menu();
}

static void destroy_manual_method_menu(void) {
  if (manual_method_menu) {
    ui_menu_destroy(manual_method_menu);
    manual_method_menu = NULL;
  }
  if (manual_method_screen) {
    lv_obj_del(manual_method_screen);
    manual_method_screen = NULL;
  }
}

static void success_from_manual_input_cb(void) {
  key_confirmation_page_destroy();
  mnemonic_editor_page_destroy();
  manual_input_page_destroy();
  word_numbers_input_page_destroy();
  destroy_manual_method_menu();
  load_menu_page_destroy();
  home_page_create(lv_screen_active());
  home_page_show();
}

static void from_qr_code_cb(void) {
  load_menu_page_hide();
  qr_scanner_page_create(lv_screen_active(), return_from_qr_scanner_cb);
  qr_scanner_page_show();
}

static void start_words_input(int word_count) {
  ui_menu_hide(manual_method_menu);
  if (select_callback) {
    manual_input_page_create_for_selection(
        lv_screen_active(), return_from_words_input_cb,
        deliver_selected_mnemonic, word_count, action_label);
  } else {
    manual_input_page_create_with_word_count(
        lv_screen_active(), return_from_words_input_cb,
        success_from_manual_input_cb, false, word_count);
  }
  manual_input_page_show();
}

static void words_12_input_cb(void) { start_words_input(12); }

static void words_24_input_cb(void) { start_words_input(24); }

static void words_required_input_cb(void) {
  start_words_input(required_word_count);
}

static void word_numbers_input_cb(void) {
  ui_menu_hide(manual_method_menu);
  if (select_callback) {
    word_numbers_input_page_create_for_selection(
        lv_screen_active(), return_from_word_numbers_cb,
        deliver_selected_mnemonic, required_word_count, action_label);
  } else {
    word_numbers_input_page_create(lv_screen_active(),
                                   return_from_word_numbers_cb,
                                   success_from_manual_input_cb);
  }
  word_numbers_input_page_show();
}

static void manual_method_back_cb(void) {
  destroy_manual_method_menu();
  load_menu_page_show();
}

static void show_manual_method_menu(void) {
  if (!manual_method_screen) {
    manual_method_screen = theme_create_page_container(lv_screen_active());
    if (!manual_method_screen) {
      load_menu_page_show();
      return;
    }
    manual_method_menu = ui_menu_create(manual_method_screen, "Manual Input",
                                        manual_method_back_cb);
    if (!manual_method_menu) {
      lv_obj_del(manual_method_screen);
      manual_method_screen = NULL;
      load_menu_page_show();
      return;
    }
    if (select_callback && required_word_count > 0) {
      char words_label[24];
      snprintf(words_label, sizeof(words_label), "%d Words",
               required_word_count);
      ui_menu_add_entry(manual_method_menu, words_label,
                        words_required_input_cb);
      ui_menu_add_entry(manual_method_menu, "Input as Numbers",
                        word_numbers_input_cb);
      ui_menu_set_entry_secondary(manual_method_menu, 1, true);
    } else {
      ui_menu_add_entry(manual_method_menu, "12 Words", words_12_input_cb);
      ui_menu_add_entry(manual_method_menu, "24 Words", words_24_input_cb);
      ui_menu_add_entry(manual_method_menu, "Input as Numbers",
                        word_numbers_input_cb);
      ui_menu_set_entry_secondary(manual_method_menu, 2, true);
    }
  }
  ui_menu_show(manual_method_menu);
}

static void from_manual_input_cb(void) {
  load_menu_page_hide();
  show_manual_method_menu();
}

/* --- Load from Flash / SD --- */

static void return_from_storage_cb(void) {
  load_storage_page_destroy();
  load_menu_page_show();
}

static void success_from_storage_cb(void) {
  load_storage_page_destroy();
  load_menu_page_destroy();
  home_page_create(lv_screen_active());
  home_page_show();
}

static void from_flash_cb(void) {
  load_menu_page_hide();
  if (select_callback) {
    load_storage_page_create_for_selection(lv_screen_active(),
                                           return_from_storage_cb,
                                           deliver_raw_mnemonic, STORAGE_FLASH);
  } else {
    load_storage_page_create(lv_screen_active(), return_from_storage_cb,
                             success_from_storage_cb, STORAGE_FLASH);
  }
  load_storage_page_show();
}

static void from_sd_cb(void) {
  load_menu_page_hide();
  if (select_callback) {
    load_storage_page_create_for_selection(lv_screen_active(),
                                           return_from_storage_cb,
                                           deliver_raw_mnemonic, STORAGE_SD);
  } else {
    load_storage_page_create(lv_screen_active(), return_from_storage_cb,
                             success_from_storage_cb, STORAGE_SD);
  }
  load_storage_page_show();
}

static void back_cb(void) {
  void (*callback)(void) = return_callback;
  load_menu_page_hide();
  load_menu_page_destroy();
  if (callback)
    callback();
}

static void create_load_menu(lv_obj_t *parent, void (*return_cb)(void),
                             const char *title, int word_count,
                             const char *label,
                             load_menu_select_cb_t select_cb) {
  session_cleanup_register(load_menu_page_destroy);
  if (!parent)
    return;

  return_callback = return_cb;
  select_callback = select_cb;
  required_word_count = word_count;
  action_label = label;
  load_menu_screen = theme_create_page_container(parent);

  load_menu = ui_menu_create(load_menu_screen, title ? title : "Load Mnemonic",
                             back_cb);
  if (!load_menu)
    return;

  ui_menu_add_entry_with_icon(load_menu, ICON_QR_CODE, "From QR Code",
                              from_qr_code_cb);
  ui_menu_add_entry_with_icon(load_menu, LV_SYMBOL_KEYBOARD,
                              "From Manual Input", from_manual_input_cb);
  ui_menu_add_entry_with_icon(load_menu, LV_SYMBOL_DRIVE, "From Flash",
                              from_flash_cb);
  ui_menu_add_entry_with_icon(load_menu, ICON_SD_CARD, "From SD Card",
                              from_sd_cb);
  ui_menu_show(load_menu);
}

void load_menu_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  create_load_menu(parent, return_cb, "Load Mnemonic", 0, NULL, NULL);
}

void load_menu_page_create_picker(lv_obj_t *parent, void (*return_cb)(void),
                                  const char *title, int word_count,
                                  const char *label,
                                  load_menu_select_cb_t select_cb) {
  if (!select_cb)
    return;
  if (word_count != 0 &&
      (word_count < 12 || word_count > 24 || (word_count % 3) != 0))
    return;
  create_load_menu(parent, return_cb, title, word_count, label, select_cb);
}

void load_menu_page_show(void) { ui_menu_show(load_menu); }

void load_menu_page_hide(void) { ui_menu_hide(load_menu); }

void load_menu_page_destroy(void) {
  session_cleanup_unregister(load_menu_page_destroy);
  destroy_manual_method_menu();
  if (load_menu) {
    ui_menu_destroy(load_menu);
    load_menu = NULL;
  }
  if (load_menu_screen) {
    lv_obj_del(load_menu_screen);
    load_menu_screen = NULL;
  }
  return_callback = NULL;
  select_callback = NULL;
  required_word_count = 0;
  action_label = NULL;
}
