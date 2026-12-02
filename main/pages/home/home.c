#include "home.h"
#include "../../core/key.h"
#include "../../core/wallet.h"
#include "../../ui/assets/icons.h"
#include "../../ui/battery.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/key_info.h"
#include "../../ui/menu.h"
#include "../../ui/nav.h"
#include "../../ui/power.h"
#include "../../ui/theme_widgets.h"
#include "../load/load.h"
#include "../login/login.h"
#include "../scan/scan.h"
#include "../session_lock.h"
#include "../settings/wallet_settings.h"
#include "addresses.h"
#include "advanced_tools.h"
#include "backup/backup_menu.h"
#include "public_key.h"
#include <bsp/pmic.h>
#include <string.h>

static struct {
  lv_obj_t *parent;
  lv_obj_t *screen;
  lv_obj_t *power_button;
  lv_obj_t *settings_button;
  ui_menu_t *main_menu;
  char saved_fingerprint[9];
} s;

/* --- Child page adapters --- */

UI_NAV_SIMPLE_OPS(backup_menu_ops, backup_menu_page);
UI_NAV_SIMPLE_OPS(public_key_ops, public_key_page);
UI_NAV_SIMPLE_OPS(addresses_ops, addresses_page);
UI_NAV_SIMPLE_OPS(scan_ops, scan_page);
UI_NAV_SIMPLE_OPS(load_ops, load_page);
UI_NAV_SIMPLE_OPS(advanced_tools_ops, advanced_tools_page);
UI_NAV_SIMPLE_OPS(wallet_settings_ops, wallet_settings_page);

/* --- Menu actions --- */

static void menu_backup_cb(void) { ui_nav_push(&backup_menu_ops, NULL); }
static void menu_xpub_cb(void) { ui_nav_push(&public_key_ops, NULL); }
static void menu_addresses_cb(void) { ui_nav_push(&addresses_ops, NULL); }
static void menu_scan_cb(void) { ui_nav_push(&scan_ops, NULL); }
static void menu_load_cb(void) { ui_nav_push(&load_ops, NULL); }
static void menu_advanced_tools_cb(void) {
  ui_nav_push(&advanced_tools_ops, NULL);
}

static void settings_button_cb(lv_event_t *e) {
  (void)e;
  ui_nav_push(&wallet_settings_ops, NULL);
}

static void power_button_cb(lv_event_t *e) {
  (void)e;
  const char *msg =
      bsp_pmic_can_power_off() ? "Power off?" : "Unload key and reboot?";
  // Pass non-NULL user_data to signal "unload key before power-off"
  static const bool unload = true;
  dialog_show_confirm(msg, ui_power_off_confirmed_cb, (void *)&unload,
                      DIALOG_STYLE_OVERLAY);
}

/* --- Home UI lifecycle --- */

static void save_key_snapshot(void) {
  if (!key_get_fingerprint_hex(s.saved_fingerprint))
    s.saved_fingerprint[0] = '\0';
}

static bool key_snapshot_changed(void) {
  char current_fp[9];
  if (!key_get_fingerprint_hex(current_fp))
    current_fp[0] = '\0';
  return strcmp(s.saved_fingerprint, current_fp) != 0;
}

static void home_destroy_widgets(void) {
  if (s.power_button) {
    lv_obj_del(s.power_button);
    s.power_button = NULL;
  }
  if (s.settings_button) {
    lv_obj_del(s.settings_button);
    s.settings_button = NULL;
  }
  if (s.main_menu) {
    ui_menu_destroy(s.main_menu);
    s.main_menu = NULL;
  }
  if (s.screen) {
    lv_obj_del(s.screen);
    s.screen = NULL;
  }
}

static void home_build_widgets(lv_obj_t *parent) {
  if (!parent || !key_is_loaded() || !wallet_is_initialized())
    return;

  save_key_snapshot();
  s.screen = theme_create_page_container(parent);

  s.main_menu = ui_menu_create(s.screen, "", NULL);
  if (!s.main_menu)
    return;

  // Replace empty title with key info header inside the nav bar so the
  // fingerprint/battery row aligns with the power/settings corner buttons.
  ui_menu_set_title_visible(s.main_menu, false);
  lv_obj_t *header = ui_key_info_create(ui_menu_get_nav_bar(s.main_menu));
  ui_battery_create(header);

  ui_menu_add_entry_with_icon(s.main_menu, ICON_QR_CODE, "Scan", menu_scan_cb);
  ui_menu_add_entry_with_icon(s.main_menu, ICON_SD_CARD, "Load", menu_load_cb);
  ui_menu_add_entry_with_icon(s.main_menu, ICON_XPUB, "Extended Public Key",
                              menu_xpub_cb);
  ui_menu_add_entry_with_icon(s.main_menu, LV_SYMBOL_LIST, "Addresses",
                              menu_addresses_cb);
  ui_menu_add_entry_with_icon(s.main_menu, ICON_BOX_ARCHIVE, "Back Up",
                              menu_backup_cb);
  ui_menu_add_entry_with_icon(s.main_menu, ICON_TOOLBOX, "Advanced Tools",
                              menu_advanced_tools_cb);

  // Power button at top-left (power-off on PMIC boards, unload+reboot
  // otherwise)
  s.power_button = ui_create_power_button(s.screen, power_button_cb);

  // Settings button at top-right
  s.settings_button = ui_create_settings_button(s.screen, settings_button_cb);
}

static void home_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                            void *arg) {
  (void)return_cb;
  (void)arg;
  s.parent = parent;
  home_build_widgets(parent);
}

static void home_on_resume(void) {
  bool settings_applied = wallet_settings_were_applied();

  /* A child that failed to reload the key or the wallet leaves nothing home
   * can show or act on, so the session ends here. */
  if (!key_is_loaded() || !wallet_is_initialized()) {
    session_lock_now();
    return;
  }

  if (settings_applied || key_snapshot_changed()) {
    lv_obj_t *parent = s.parent ? s.parent : lv_screen_active();
    home_destroy_widgets();
    home_build_widgets(parent);
  }
}

static void home_nav_destroy(void) {
  home_destroy_widgets();
  memset(&s, 0, sizeof(s));
}

static const ui_page_ops_t home_page_ops = {
    .create = home_nav_create,
    .show = home_page_show,
    .hide = home_page_hide,
    .destroy = home_nav_destroy,
    .on_resume = home_on_resume,
};

void home_page_create(lv_obj_t *parent) {
  if (!parent || !key_is_loaded() || !wallet_is_initialized())
    return;
  /* Reclaim login screen LVGL objects now that a wallet session is active. */
  login_page_destroy();
  ui_nav_replace_root_on(parent, &home_page_ops, NULL);
}

void home_page_show(void) {
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.main_menu)
    ui_menu_show(s.main_menu);
}

void home_page_hide(void) {
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.main_menu)
    ui_menu_hide(s.main_menu);
}
