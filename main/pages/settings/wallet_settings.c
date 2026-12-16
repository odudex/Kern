// Wallet Settings Page - Allows changing wallet attributes (passphrase,
// network)

#include "wallet_settings.h"
#include "../../core/key.h"
#include "../../core/registry.h"
#include "../../core/secp_hardening.h"
#include "../../core/settings.h"
#include "../../core/wallet.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/key_info.h"
#include "../../ui/nav.h"
#include "../../ui/settings_row.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../passphrase.h"
#include "../shared/descriptor_loader.h"
#include "descriptor_manager.h"
#include "secure_memory.h"
#include <lvgl.h>
#include <stdio.h>
#include <string.h>

/* Help-modal text shown when the user taps the [?] button on a
 * setting row. Each is a string literal — settings_row_* stores the
 * pointer, doesn't copy. */
static const char *NETWORK_HELP =
    "Mainnet for live Bitcoin; Testnet, which covers Signet, or Regtest for "
    "development and testing. "
    "Wallet attributes (descriptor, addresses) are derived per-network.";
static const char *PERMISSIVE_HELP =
    "Allow signing for unknown derivation paths after on-screen "
    "confirmation. Reduces safety. Default off.";
static const char *PARTIAL_HELP =
    "Allow signing PSBTs where some inputs are not yours (e.g. "
    "CoinJoin). Default off -- safer.";
static const char *EXPECTED_OWNED_HELP =
    "Sign inputs where our fingerprint matches but the script cannot be "
    "re-derived from the keypath. The device trusts the PSBT's keypath "
    "claim without cryptographic verification -- risky if your coordinator "
    "is compromised. Default off -- safer.";
static const char *COMPRESSION_HELP =
    "Compress the response QR codes shown to a coordinator, so they take "
    "fewer frames. Turn off for a coordinator that cannot read compressed "
    "BBQr. Default on.";

static struct {
  lv_obj_t *screen;
  lv_obj_t *back_button;
  lv_obj_t *network_dropdown;
  /* Toggle/button refs aren't held statically — settings_row_* hides
   * the widget construction. Only the network dropdown is referenced
   * later (by refresh_wallet_attributes) so it's the only ref kept
   * alive between calls. */
  lv_obj_t *title_cont;
  void (*return_callback)(void);
  wallet_network_t selected_network;
} s;

/* Cross-lifecycle flag kept outside `s`: read (and cleared) by home.c after
 * wallet_settings_page_destroy() via wallet_settings_were_applied(). */
static bool g_settings_applied = false;

bool wallet_settings_were_applied(void) {
  bool result = g_settings_applied;
  g_settings_applied = false;
  return result;
}

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  if (s.return_callback)
    s.return_callback();
}

/* Rebuild the wallet on the live key for the selected network. With the
 * Apply button gone, network and passphrase edits must take effect at
 * the moment they're made. */
static bool reinit_wallet(void) {
  if (!wallet_init(s.selected_network)) {
    dialog_show_error_timeout("Failed to initialize wallet", s.return_callback,
                              0);
    return false;
  }
  secp_blind_refresh();
  registry_init(s.selected_network != WALLET_NETWORK_MAINNET);
  g_settings_applied = true;
  descriptor_loader_show_rejected_notice();
  return true;
}

/* A new passphrase changes the seed, so the key is re-derived from the
 * mnemonic. NULL means no passphrase. The mnemonic is fetched here and
 * freed before returning, so the page holds no secrets of its own. */
static bool apply_passphrase(const char *passphrase) {
  char *mnemonic = NULL;
  if (!key_get_mnemonic(&mnemonic)) {
    dialog_show_error_timeout("Failed to get mnemonic", s.return_callback, 0);
    return false;
  }
  bool is_testnet = (s.selected_network != WALLET_NETWORK_MAINNET);
  wallet_unload();
  bool loaded = key_load_from_mnemonic(mnemonic, passphrase, is_testnet);
  SECURE_FREE_STRING(mnemonic);
  if (!loaded) {
    dialog_show_error_timeout("Failed to reload key", s.return_callback, 0);
    return false;
  }
  return reinit_wallet();
}

static bool apply_network(void) {
  wallet_cleanup();
  if (!key_set_network(s.selected_network != WALLET_NETWORK_MAINNET)) {
    dialog_show_error_timeout("Failed to change the network", s.return_callback,
                              0);
    return false;
  }
  return reinit_wallet();
}

static void network_dropdown_cb(lv_event_t *e) {
  wallet_network_t new_network =
      (wallet_network_t)lv_dropdown_get_selected(lv_event_get_target(e));
  if (new_network != s.selected_network) {
    s.selected_network = new_network;
    if (apply_network())
      settings_set_network(new_network);
  }
}

/* These settings are read back from NVS when they apply, so a switch left on
 * a value that was not saved would show one the device does not follow. */
static void save_toggle(lv_event_t *e, esp_err_t (*save)(bool on)) {
  lv_obj_t *target = lv_event_get_target(e);
  bool on = lv_obj_has_state(target, LV_STATE_CHECKED);
  if (save(on) == ESP_OK)
    return;
  lv_obj_set_state(target, LV_STATE_CHECKED, !on);
  dialog_show_error_timeout("Could not save the setting", NULL, 0);
}

static void permissive_signing_cb(lv_event_t *e) {
  save_toggle(e, settings_set_permissive_signing);
}

static void expected_owned_signing_cb(lv_event_t *e) {
  save_toggle(e, settings_set_expected_owned_signing);
}

static void partial_signing_cb(lv_event_t *e) {
  save_toggle(e, settings_set_partial_signing);
}

static void response_compression_cb(lv_event_t *e) {
  save_toggle(e, settings_set_response_compression);
}

static void refresh_fingerprint_display(void) {
  if (!s.title_cont)
    return;

  lv_obj_clean(s.title_cont);
  ui_fingerprint_create(s.title_cont, highlight_color());
}

static void passphrase_success_cb(const char *passphrase) {
  char *copy = NULL;
  if (passphrase && passphrase[0] != '\0') {
    copy = kern_secret_strdup(passphrase);
    if (!copy) {
      dialog_show_error_timeout("Not enough internal RAM", NULL, 0);
      return;
    }
  }

  ui_nav_pop();
  apply_passphrase(copy);
  SECURE_FREE_STRING(copy);
  refresh_fingerprint_display();
}

static void passphrase_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                  void *arg) {
  (void)arg;
  passphrase_page_create(parent, return_cb, passphrase_success_cb);
}
static const ui_page_ops_t passphrase_ops = {
    .create = passphrase_nav_create,
    .destroy = passphrase_page_destroy,
};

UI_NAV_SIMPLE_OPS(descriptor_manager_ops, descriptor_manager_page);

static void refresh_wallet_attributes(void) {
  s.selected_network = wallet_get_network();

  if (s.network_dropdown)
    lv_dropdown_set_selected(s.network_dropdown, s.selected_network);
}

static void descriptor_btn_cb(lv_event_t *e) {
  (void)e;
  ui_nav_push(&descriptor_manager_ops, NULL);
}

static void passphrase_btn_cb(lv_event_t *e) {
  (void)e;
  ui_nav_push(&passphrase_ops, NULL);
}

/* Share the column's leftover height across the items instead of
 * leaving it pooled under the last row. Growing also gives each row a
 * resolved height, which is what makes its widget centre vertically —
 * LVGL top-aligns the track of a LV_SIZE_CONTENT row. */
static void distribute_item(lv_obj_t *item) {
  if (!item)
    return;
  lv_obj_set_flex_grow(item, 1);
  lv_obj_set_style_max_height(item, theme_min_touch_size() * 2, 0);
}

void wallet_settings_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(wallet_settings_page_destroy);
  if (!parent || !key_is_loaded() || !wallet_is_initialized())
    return;

  memset(&s, 0, sizeof(s));
  s.return_callback = return_cb;
  s.selected_network = wallet_get_network();

  // Main screen
  s.screen = lv_obj_create(parent);
  lv_obj_set_size(s.screen, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(s.screen);
  lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_style_pad_all(s.screen, theme_default_padding(), 0);
  lv_obj_set_style_pad_top(s.screen, theme_small_padding(), 0);
  lv_obj_set_style_pad_bottom(s.screen, theme_small_padding(), 0);
  lv_obj_set_flex_flow(s.screen, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.screen, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(s.screen, theme_small_padding(), 0);

  // Top nav bar: fingerprint centered in the corner-button band so it
  // aligns with the back button.
  lv_obj_t *nav_bar = lv_obj_create(s.screen);
  lv_obj_set_size(nav_bar, LV_PCT(100), theme_corner_button_height());
  theme_apply_transparent_container(nav_bar);
  lv_obj_set_flex_flow(nav_bar, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(nav_bar, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_clear_flag(nav_bar, LV_OBJ_FLAG_SCROLLABLE);

  // Container for the fingerprint
  s.title_cont = theme_create_flex_row(nav_bar);
  lv_obj_set_style_pad_column(s.title_cont, 8, 0);
  refresh_fingerprint_display();

  // Content below the nav bar — scrollable column of settings rows.
  lv_obj_t *content = lv_obj_create(s.screen);
  lv_obj_set_width(content, LV_PCT(100));
  lv_obj_set_flex_grow(content, 1);
  lv_obj_set_style_bg_opa(content, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(content, 0, 0);
  lv_obj_set_style_pad_all(content, 0, 0);
  /* Vertical scroll as a safety net — uniform [Label][Item][?] rows
   * fit in 320×480 (wave_35) without ever needing to scroll, but
   * this protects against future row additions or theme size changes. */
  lv_obj_add_flag(content, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_scroll_dir(content, LV_DIR_VER);
  lv_obj_set_flex_flow(content, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(content, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(content, theme_small_padding(), 0);

  distribute_item(
      settings_row_action(content, "Passphrase", passphrase_btn_cb));
  distribute_item(
      settings_row_action(content, "Descriptors", descriptor_btn_cb));

  // Options in wallet_network_t order
  lv_obj_t *net_row = settings_row_dropdown(
      content, "Network", "Mainnet\nTestnet\nRegtest", s.selected_network,
      network_dropdown_cb, "Network", NETWORK_HELP);
  distribute_item(net_row);
  s.network_dropdown = settings_row_get_widget(net_row);

  distribute_item(settings_row_toggle(
      content, "Permissive signing", settings_get_permissive_signing(),
      permissive_signing_cb, "Permissive signing", PERMISSIVE_HELP));

  distribute_item(settings_row_toggle(
      content, "Partial signing", settings_get_partial_signing(),
      partial_signing_cb, "Partial signing", PARTIAL_HELP));

  distribute_item(settings_row_toggle(
      content, "Expected-owned signing", settings_get_expected_owned_signing(),
      expected_owned_signing_cb, "Expected-owned signing",
      EXPECTED_OWNED_HELP));

  distribute_item(settings_row_toggle(
      content, "Compress responses", settings_get_response_compression(),
      response_compression_cb, "Compress responses", COMPRESSION_HELP));

  // Back button (on parent for absolute positioning)
  s.back_button = ui_create_back_button(parent, back_btn_cb);
}

void wallet_settings_page_show(void) {
  ui_show(s.screen);
  // Back button is parented to the screen, not s.screen, so its visibility has
  // to be toggled alongside the page.
  ui_show(s.back_button);
}

void wallet_settings_page_hide(void) {
  ui_hide(s.screen);
  ui_hide(s.back_button);
}

void wallet_settings_page_destroy(void) {
  session_cleanup_unregister(wallet_settings_page_destroy);

  if (s.screen)
    lv_obj_del(s.screen);
  // Back button lives on the parent screen, not s.screen, so deleting the
  // screen above doesn't take it down — delete it explicitly.
  if (s.back_button)
    lv_obj_del(s.back_button);

  memset(&s, 0, sizeof(s));
  s.selected_network = WALLET_NETWORK_DEFAULT;
}

static void wallet_settings_nav_create(lv_obj_t *parent,
                                       void (*return_cb)(void), void *arg) {
  (void)arg;
  wallet_settings_page_create(parent, return_cb);
}

static void wallet_settings_on_resume(void) {
  // Descriptor loading can overwrite wallet attributes, in which case pending
  // page edits are no longer meaningful and we must resync from the wallet.
  if (descriptor_manager_was_changed())
    refresh_wallet_attributes();
}

const ui_page_ops_t wallet_settings_page_ops = {
    .create = wallet_settings_nav_create,
    .show = wallet_settings_page_show,
    .hide = wallet_settings_page_hide,
    .destroy = wallet_settings_page_destroy,
    .on_resume = wallet_settings_on_resume,
};
