#include "advanced_tools.h"
#include "../../ui/menu.h"
#include "../../ui/nav.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "bip85.h"
#include "mnemonic_xor.h"
#include <lvgl.h>
#include <stdint.h>
#include <string.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  void (*return_callback)(void);
} s;

static void bip85_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                             void *arg) {
  bip85_mode_t mode = (bip85_mode_t)(uintptr_t)arg;
  bip85_page_create(parent, mode, return_cb, ui_nav_pop_to_root);
}

static const ui_page_ops_t bip85_ops = {
    .create = bip85_nav_create,
    .show = bip85_page_show,
    .hide = bip85_page_hide,
    .destroy = bip85_page_destroy,
};

static void mnemonic_xor_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                    void *arg) {
  (void)arg;
  mnemonic_xor_page_create(parent, return_cb, ui_nav_pop_to_root);
}

static const ui_page_ops_t mnemonic_xor_ops = {
    .create = mnemonic_xor_nav_create,
    .show = mnemonic_xor_page_show,
    .hide = mnemonic_xor_page_hide,
    .destroy = mnemonic_xor_page_destroy,
};

static void bip85_bip39_cb(void) {
  ui_nav_push(&bip85_ops, (void *)(uintptr_t)BIP85_MODE_BIP39);
}

static void bip85_pwd_cb(void) {
  ui_nav_push(&bip85_ops, (void *)(uintptr_t)BIP85_MODE_BASE64_PWD);
}

static void mnemonic_xor_cb(void) { ui_nav_push(&mnemonic_xor_ops, NULL); }

static void back_cb(void) {
  void (*callback)(void) = s.return_callback;
  advanced_tools_page_hide();
  if (callback)
    callback();
}

void advanced_tools_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(advanced_tools_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);

  s.menu = ui_menu_create(s.screen, "Advanced Tools", back_cb);
  if (!s.menu) {
    lv_obj_del(s.screen);
    memset(&s, 0, sizeof(s));
    return;
  }

  ui_menu_add_entry(s.menu, "BIP85 > BIP39", bip85_bip39_cb);
  ui_menu_add_entry(s.menu, "BIP85 > Base64 PWD", bip85_pwd_cb);
  ui_menu_add_entry(s.menu, "Mnemonic XOR", mnemonic_xor_cb);
  ui_menu_show(s.menu);
}

void advanced_tools_page_show(void) {
  ui_show(s.screen);
  ui_menu_show(s.menu);
}

void advanced_tools_page_hide(void) {
  ui_hide(s.screen);
  ui_menu_hide(s.menu);
}

void advanced_tools_page_destroy(void) {
  session_cleanup_unregister(advanced_tools_page_destroy);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
