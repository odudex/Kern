#include "login.h"

#include <lvgl.h>
#include <string.h>

#include "../../project.h"
#include "../../ui/assets/icons.h"
#include "../../ui/assets/kern_logo_lvgl.h"
#include "../../ui/battery.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/menu.h"
#include "../../ui/nav.h"
#include "../../ui/power.h"
#include "../../ui/theme_widgets.h"
#include "../load_mnemonic/load_menu.h"
#include "../new_mnemonic/new_mnemonic_menu.h"
#include "about.h"
#include "login_scan.h"
#include "login_settings.h"
#include <bsp/pmic.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  lv_obj_t *power_button;
  lv_obj_t *about_button;
} s;

/* --- Child page adapters --- */

UI_NAV_SIMPLE_OPS(load_menu_ops, load_menu_page);
UI_NAV_SIMPLE_OPS(new_mnemonic_menu_ops, new_mnemonic_menu_page);
UI_NAV_SIMPLE_OPS(login_settings_ops, login_settings_page);
UI_NAV_SIMPLE_OPS(about_ops, about_page);

static void login_scan_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                  void *arg) {
  (void)parent;
  (void)arg;
  login_scan_start(return_cb);
}
static const ui_page_ops_t login_scan_ops = {
    .create = login_scan_nav_create,
};

/* --- Menu actions --- */

static void power_button_cb(lv_event_t *e) {
  (void)e;
  // Pass NULL user_data to signal "no key to unload"
  dialog_show_confirm("Power off?", ui_power_off_confirmed_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static void load_mnemonic_cb(void) { ui_nav_push(&load_menu_ops, NULL); }
static void scan_cb(void) { ui_nav_push(&login_scan_ops, NULL); }
static void new_mnemonic_cb(void) { ui_nav_push(&new_mnemonic_menu_ops, NULL); }
static void settings_cb(void) { ui_nav_push(&login_settings_ops, NULL); }

static void about_cb(lv_event_t *e) {
  (void)e;
  ui_nav_push(&about_ops, NULL);
}

/* --- Login UI lifecycle --- */

static void login_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                             void *arg) {
  (void)return_cb;
  (void)arg;
  memset(&s, 0, sizeof(s));
  s.screen = theme_create_page_container(parent);

  // Match the brand wordmark exactly: the name in uppercase in the medium
  // font, with a static logo to its left.
  s.menu = ui_menu_create(s.screen, PROJECT_WORDMARK, NULL);
  lv_obj_t *title = ui_menu_get_title_label(s.menu);
  if (title) {
    lv_obj_set_style_text_font(title, theme_font_medium(), 0);
    lv_obj_set_style_text_color(title, primary_color(), 0);
  }
  ui_menu_add_entry_with_icon(s.menu, ICON_QR_CODE, "Scan", scan_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_KEY, "Load Mnemonic",
                              load_mnemonic_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_DICE, "New Mnemonic",
                              new_mnemonic_cb);
  ui_menu_add_entry_with_icon(s.menu, LV_SYMBOL_SETTINGS, "Settings",
                              settings_cb);

  // Visual hierarchy: Load / New Mnemonic are the primary actions (orange
  // outline); everything below is utility, rendered with the secondary style so
  // it recedes against the background.
  for (int i = 2; i < ui_menu_get_entry_count(s.menu); i++)
    ui_menu_set_entry_secondary(s.menu, i, true);
  ui_menu_show(s.menu);

  // Power button at top-left (only useful with PMIC; without it there's
  // no loaded key to unload, so rebooting from login is pointless)
  if (bsp_pmic_can_power_off()) {
    s.power_button = ui_create_power_button(s.screen, power_button_cb);
  }

  // About moved out of the menu into a top-right info button (rarely used, so
  // it doesn't deserve a full-width tile).
  s.about_button = ui_create_info_button(s.screen, about_cb);

  // Static Kern logo to the left of the title, sized to the title cap height.
  if (title) {
    int32_t logo_sz = lv_font_get_line_height(theme_font_medium());
    lv_obj_t *logo = kern_logo_create(s.screen, 0, 0, logo_sz);
    lv_obj_update_layout(s.screen);
    lv_obj_align_to(logo, title, LV_ALIGN_OUT_LEFT_MID, -theme_small_padding(),
                    0);
  }

  // Battery indicator just left of the info button, vertically centered on the
  // title row.
  lv_obj_t *bat = ui_battery_create(s.screen);
  if (bat) {
    lv_obj_update_layout(s.screen);
    lv_obj_align_to(bat, s.about_button, LV_ALIGN_OUT_LEFT_MID,
                    -theme_small_padding(), 0);
  }
}

static void login_nav_destroy(void) {
  if (s.power_button)
    lv_obj_del(s.power_button);
  if (s.about_button)
    lv_obj_del(s.about_button);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}

static const ui_page_ops_t login_page_ops = {
    .create = login_nav_create,
    .show = login_page_show,
    .hide = login_page_hide,
    .destroy = login_nav_destroy,
};

void login_page_create(lv_obj_t *parent) {
  if (!parent)
    return;
  ui_nav_replace_root_on(parent, &login_page_ops, NULL);
}

void login_page_show(void) {
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.menu)
    ui_menu_show(s.menu);
}

void login_page_hide(void) {
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.menu)
    ui_menu_hide(s.menu);
}
