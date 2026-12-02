// Backup Menu Page

#include "backup_menu.h"
#include "../../../core/storage.h"
#include "../../../ui/assets/icons.h"
#include "../../../ui/dialog.h"
#include "../../../ui/menu.h"
#include "../../../ui/nav.h"
#include "../../../ui/theme_widgets.h"
#include "../../../utils/session_cleanup.h"
#include "../../store_mnemonic.h"
#include "mnemonic_qr.h"
#include "mnemonic_words.h"
#include <lvgl.h>
#include <stdint.h>
#include <string.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  void (*return_callback)(void);
} s;

/* --- Child page adapters --- */

UI_NAV_SIMPLE_OPS(mnemonic_words_ops, mnemonic_words_page);
UI_NAV_SIMPLE_OPS(mnemonic_qr_ops, mnemonic_qr_page);

static void store_mnemonic_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                      void *arg) {
  storage_location_t loc = (storage_location_t)(uintptr_t)arg;
  store_mnemonic_page_create(parent, return_cb, loc);
}
static const ui_page_ops_t store_mnemonic_ops = {
    .create = store_mnemonic_nav_create,
    .show = store_mnemonic_page_show,
    .hide = store_mnemonic_page_hide,
    .destroy = store_mnemonic_page_destroy,
};

/* --- Menu callbacks --- */

static void danger_confirm_cb(bool confirmed, void *user_data) {
  if (!confirmed || !user_data)
    return;
  ui_nav_push((const ui_page_ops_t *)user_data, NULL);
}

static void warn_and_push(const ui_page_ops_t *ops) {
  dialog_show_danger_confirm(DIALOG_SENSITIVE_DATA_WARNING, danger_confirm_cb,
                             (void *)ops, DIALOG_STYLE_OVERLAY);
}

static void menu_words_cb(void) { warn_and_push(&mnemonic_words_ops); }
static void menu_qr_cb(void) { warn_and_push(&mnemonic_qr_ops); }

static void menu_save_flash_cb(void) {
  ui_nav_push(&store_mnemonic_ops, (void *)(uintptr_t)STORAGE_FLASH);
}

static void menu_save_sd_cb(void) {
  ui_nav_push(&store_mnemonic_ops, (void *)(uintptr_t)STORAGE_SD);
}

static void back_cb(void) {
  if (s.return_callback)
    s.return_callback();
}

void backup_menu_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(backup_menu_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);

  s.menu = ui_menu_create(s.screen, "Back Up", back_cb);
  if (!s.menu)
    return;

  ui_menu_add_entry_with_icon(s.menu, LV_SYMBOL_LIST, "Words", menu_words_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_QR_CODE, "QR Code", menu_qr_cb);
  ui_menu_add_entry_with_icon(s.menu, LV_SYMBOL_DRIVE, "Save to Flash",
                              menu_save_flash_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_SD_CARD, "Save to SD",
                              menu_save_sd_cb);
}

void backup_menu_page_show(void) {
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.menu)
    ui_menu_show(s.menu);
}

void backup_menu_page_hide(void) {
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.menu)
    ui_menu_hide(s.menu);
}

void backup_menu_page_destroy(void) {
  session_cleanup_unregister(backup_menu_page_destroy);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
