// Addresses Page - Displays receive and change addresses

#include "addresses.h"
#include "../../core/descriptor_branch.h"
#include "../../core/registry.h"
#include "../../core/ss_whitelist.h"
#include "../../core/storage.h"
#include "../../core/wallet.h"
#include "../../ui/address_label.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/key_info.h"
#include "../../ui/nav.h"
#include "../../ui/qr_widget.h"
#include "../../ui/text_fit.h"
#include "../../ui/theme_widgets.h"
#include "../../ui/wallet_source_picker.h"
#include "../../utils/session_cleanup.h"
#include "../settings/wallet_settings.h"
#include "../shared/address_checker.h"
#include "../shared/qr_scanner.h"
#include "../shared/qr_viewer.h"
#include <lvgl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_core.h>
#include <wally_descriptor.h>

#define NUM_ADDRESSES 8
#define ADDRESS_INDEX_FIT_ALLOWANCE 6

/* One-shot pre-create input for watch-only mode (set by
 * addresses_page_set_descriptor_only() before addresses_page_create()). Kept
 * outside `s` so create() can zero `s` before consuming it. */
static struct {
  bool enabled;
  size_t index;
} pending_descriptor_only;

static struct {
  lv_obj_t *parent;
  lv_obj_t *screen;
  lv_obj_t *prev_button;
  lv_obj_t *next_button;
  lv_obj_t *back_button;
  lv_obj_t *settings_button;
  lv_obj_t *scan_button;
  lv_obj_t *address_list_container;
  lv_obj_t *detail_container;
  lv_obj_t *detail_back_button;
  void (*return_callback)(void);

  wallet_source_picker_t *picker;
  wallet_source_t current_source;
  bool active_descriptor_only;
  bool rebuild_on_resume;
  bool show_change;
  uint32_t address_offset;

  /* The branch copy of the registered descriptor the list last showed, kept
   * while the page lives so paging costs one BIP32 step per key and address. */
  struct wally_descriptor *branch_desc;
  const struct wally_descriptor *branch_of;
  uint32_t branch_multi_index;

  char stored_addresses[NUM_ADDRESSES][128];
  uint32_t stored_indices[NUM_ADDRESSES];
  int stored_count;
} s;

static void refresh_address_list(void);
static void scan_button_cb(lv_event_t *e);
static void return_from_scan_cb(void);
static void show_address_detail(int index);

static void back_button_cb(lv_event_t *e) {
  (void)e;
  if (s.return_callback)
    s.return_callback();
}

static void settings_button_cb(lv_event_t *e) {
  (void)e;
  s.rebuild_on_resume = true;
  ui_nav_push(&wallet_settings_page_ops, NULL);
}

static void picker_changed_cb(const wallet_source_t *src, void *user_data) {
  (void)user_data;
  s.current_source = *src;
  s.address_offset = 0;
  refresh_address_list();
}

static void prev_button_cb(lv_event_t *e) {
  (void)e;
  if (s.address_offset >= NUM_ADDRESSES) {
    s.address_offset -= NUM_ADDRESSES;
    refresh_address_list();
  }
}

static void next_button_cb(lv_event_t *e) {
  (void)e;
  s.address_offset += NUM_ADDRESSES;
  refresh_address_list();
}

static lv_obj_t *create_address_label(lv_obj_t *parent, const char *text,
                                      const lv_font_t *font,
                                      lv_text_align_t align) {
  lv_obj_t *label = lv_label_create(parent);
  lv_label_set_text(label, text);
  lv_label_set_long_mode(label, LV_LABEL_LONG_CLIP);
  lv_obj_set_style_text_align(label, align, 0);
  lv_obj_set_style_text_font(label, font, 0);
  lv_obj_set_style_text_color(label, primary_color(), 0);
  return label;
}

// Detail view back button callback
static void detail_back_cb(lv_event_t *e) {
  (void)e;
  if (s.detail_container)
    lv_obj_add_flag(s.detail_container, LV_OBJ_FLAG_HIDDEN);
  if (s.detail_back_button) {
    lv_obj_del(s.detail_back_button);
    s.detail_back_button = NULL;
  }
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.back_button)
    lv_obj_clear_flag(s.back_button, LV_OBJ_FLAG_HIDDEN);
  if (s.settings_button)
    lv_obj_clear_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);
}

static void show_address_detail(int index) {
  if (index < 0 || index >= s.stored_count)
    return;

  const char *address = s.stored_addresses[index];
  uint32_t addr_idx = s.stored_indices[index];

  // Hide main screen and buttons
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.back_button)
    lv_obj_add_flag(s.back_button, LV_OBJ_FLAG_HIDDEN);
  if (s.settings_button)
    lv_obj_add_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);

  // Recreate detail container each time
  if (s.detail_container) {
    lv_obj_del(s.detail_container);
    s.detail_container = NULL;
  }

  lv_obj_t *parent = lv_screen_active();

  int32_t pad = theme_default_padding();
  int32_t scr_w = theme_screen_width();
  bool landscape = theme_is_landscape();

  s.detail_container = lv_obj_create(parent);
  lv_obj_set_size(s.detail_container, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(s.detail_container);
  lv_obj_set_style_pad_all(s.detail_container, pad, 0);
  lv_obj_set_flex_flow(s.detail_container, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.detail_container, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(s.detail_container, pad, 0);

  // Title
  char title[32];
  snprintf(title, sizeof(title), "%s #%u", s.show_change ? "Change" : "Receive",
           addr_idx);
  lv_obj_t *title_label = theme_create_label(s.detail_container, title, false);
  lv_obj_set_style_text_align(title_label, LV_TEXT_ALIGN_CENTER, 0);

  // QR + address layout: column on portrait/square, row (side-by-side) on
  // landscape so the address text fills the unused horizontal space.
  lv_obj_t *content = lv_obj_create(s.detail_container);
  lv_obj_remove_style_all(content);
  lv_obj_set_size(content, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(content,
                       landscape ? LV_FLEX_FLOW_ROW : LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(content, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(content, pad, 0);
  lv_obj_clear_flag(content, LV_OBJ_FLAG_SCROLLABLE);

  // QR code in white container; bech32 is uppercased in the QR payload to
  // unlock alphanumeric mode (BIP-173), the label keeps the original case.
  char *upper = qr_bech32_to_upper(address);
  const char *qr_payload = upper ? upper : address;
  int32_t square_size = theme_min_dim() * 55 / 100;
  lv_obj_t *qr_container = theme_create_qr_container(content, square_size, 15);
  qr_create_optimal(qr_container, square_size - 30, qr_payload);
  qr_viewer_attach_fullscreen(qr_container, qr_payload, title);
  free(upper);

  lv_obj_t *addr_label = address_label_create(content, address);
  if (landscape)
    lv_obj_set_width(addr_label, scr_w - 2 * pad - square_size - pad);
  else
    lv_obj_set_width(addr_label, LV_PCT(95));

  // Back button
  s.detail_back_button = ui_create_back_button(parent, detail_back_cb);
}

// Address button click handler
static void address_button_cb(lv_event_t *e) {
  int index = (int)(intptr_t)lv_event_get_user_data(e);
  show_address_detail(index);
}

static void branch_cache_clear(void) {
  wally_descriptor_free(s.branch_desc);
  s.branch_desc = NULL;
  s.branch_of = NULL;
}

static void refresh_address_list(void) {
  if (!s.address_list_container)
    return;

  lv_obj_clean(s.address_list_container);
  s.stored_count = 0;

  if (s.address_offset == 0)
    lv_obj_add_state(s.prev_button, LV_STATE_DISABLED);
  else
    lv_obj_clear_state(s.prev_button, LV_STATE_DISABLED);

  bool is_testnet = (wallet_get_network() == WALLET_NETWORK_TESTNET);
  uint32_t chain = s.show_change ? 1 : 0;

  const registry_entry_t *reg_entry = NULL;
  if (s.active_descriptor_only) {
    reg_entry = registry_get((size_t)s.current_source.source);
    if (!reg_entry)
      return;
  } else if (s.current_source.source >= 4) {
    reg_entry = registry_get((size_t)(s.current_source.source - 4));
    if (!reg_entry)
      return;
  }

  uint32_t mp = (reg_entry && reg_entry->num_paths > 1) ? chain : 0;
  if (reg_entry &&
      (s.branch_of != reg_entry->desc || s.branch_multi_index != mp)) {
    branch_cache_clear();
    s.branch_desc = descriptor_branch_alloc(reg_entry->desc, mp);
    s.branch_of = reg_entry->desc;
    s.branch_multi_index = mp;
  }

  ss_chain_t ss_chain = {0};
  if (!reg_entry &&
      !ss_chain_open(wallet_source_picker_script_type(s.current_source.source),
                     s.current_source.account, chain, is_testnet, &ss_chain))
    return;

  for (uint32_t i = 0; i < NUM_ADDRESSES; i++) {
    uint32_t idx = s.address_offset + i;
    char addr_buf[SS_ADDRESS_MAX_LEN];
    char *dynamic_addr = NULL;
    bool success = false;

    if (reg_entry) {
      int ret = s.branch_desc
                    ? wally_descriptor_to_address(s.branch_desc, 0, 0, idx, 0,
                                                  &dynamic_addr)
                    : wally_descriptor_to_address(reg_entry->desc, 0, mp, idx,
                                                  0, &dynamic_addr);
      success = (ret == WALLY_OK) && dynamic_addr;
    } else {
      success = ss_chain_address(&ss_chain, idx, addr_buf, sizeof(addr_buf));
    }

    if (!success)
      continue;

    /* Store address for detail view */
    int si = s.stored_count;
    snprintf(s.stored_addresses[si], sizeof(s.stored_addresses[si]), "%s",
             dynamic_addr ? dynamic_addr : addr_buf);
    s.stored_indices[si] = idx;
    s.stored_count++;

    if (dynamic_addr) {
      wally_free_string(dynamic_addr);
      dynamic_addr = NULL;
    }

    /* Build truncated display label from the stored copy. Cropping by rendered
       width keeps proportional-font rows visually aligned. */
    const lv_font_t *font = theme_font_small();
    char max_index_text[16];
    snprintf(max_index_text, sizeof(max_index_text),
             "%u:", s.address_offset + NUM_ADDRESSES - 1);
    int32_t index_w =
        ui_text_width_px(max_index_text, font) + ADDRESS_INDEX_FIT_ALLOWANCE;
    int32_t usable_w = theme_screen_width() - 2 * theme_default_padding() - 30;
    int32_t address_w = usable_w - index_w - theme_small_padding();
    if (address_w < 1)
      address_w = 1;

    char index_text[16];
    snprintf(index_text, sizeof(index_text), "%u:", idx);

    ui_text_fit_t address_display =
        ui_text_fit_middle(s.stored_addresses[si], font, address_w);

    /* Create clickable button */
    lv_obj_t *btn = lv_btn_create(s.address_list_container);
    lv_obj_set_size(btn, LV_PCT(100), LV_SIZE_CONTENT);
    theme_apply_touch_button(btn, false);
    lv_obj_set_flex_grow(btn, 1);
    lv_obj_set_flex_flow(btn, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(btn, LV_FLEX_ALIGN_SPACE_BETWEEN,
                          LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(btn, theme_small_padding(), 0);

    lv_obj_t *index_label =
        create_address_label(btn, index_text, font, LV_TEXT_ALIGN_RIGHT);
    lv_obj_set_width(index_label, index_w);

    lv_obj_t *address_row = ui_text_fit_row_create(btn, &address_display, font,
                                                   address_w, primary_color());
    lv_obj_set_flex_grow(address_row, 1);

    lv_obj_add_event_cb(btn, address_button_cb, LV_EVENT_CLICKED,
                        (void *)(intptr_t)si);
  }
  ss_chain_close(&ss_chain);
}

static lv_obj_t *create_nav_button(lv_obj_t *parent, const char *text,
                                   lv_coord_t width, lv_event_cb_t cb) {
  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, width, LV_SIZE_CONTENT);
  theme_apply_touch_button(btn, false);
  lv_obj_t *label = lv_label_create(btn);
  lv_label_set_text(label, text);
  lv_obj_center(label);
  theme_apply_button_label(label, false);
  lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, NULL);
  return btn;
}

// --- Scan address flow ---

static void scan_found_cb(void) {
  address_checker_destroy();
  addresses_page_show();
}

static void scan_not_found_cb(void) {
  address_checker_destroy();
  addresses_page_show();
}

static void return_from_scan_cb(void) {
  char *content = qr_scanner_get_completed_content();
  qr_scanner_page_destroy();

  if (!content) {
    addresses_page_show();
    return;
  }

  address_checker_check(content, scan_found_cb, scan_not_found_cb,
                        &s.current_source);
  free(content);
}

static void scan_button_cb(lv_event_t *e) {
  (void)e;
  addresses_page_hide();
  qr_scanner_page_create(NULL, return_from_scan_cb);
  qr_scanner_page_show();
}

void addresses_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(addresses_page_destroy);
  if (!parent || (!wallet_is_initialized() && !wallet_is_watch_only()))
    return;

  memset(&s, 0, sizeof(s));
  s.parent = parent;
  s.return_callback = return_cb;
  // Consume the one-shot input into the page-lifetime flag so prev/next/picker
  // refreshes still resolve the registry slot correctly.
  s.active_descriptor_only = pending_descriptor_only.enabled;
  if (s.active_descriptor_only)
    s.current_source.source = (uint16_t)pending_descriptor_only.index;
  pending_descriptor_only.enabled = false;
  pending_descriptor_only.index = 0;

  // Main screen
  s.screen = lv_obj_create(parent);
  lv_obj_set_size(s.screen, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(s.screen);
  lv_obj_set_style_pad_all(s.screen, theme_default_padding(), 0);
  lv_obj_set_style_pad_top(s.screen, theme_small_padding(), 0);
  lv_obj_set_flex_flow(s.screen, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.screen, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(s.screen, theme_small_padding(), 0);

  // Key info bar at top, aligned with the corner buttons. With no loaded key
  // (watch-only) it self-omits; reserve the same corner-button band with a
  // spacer so the picker stays clear of the absolutely-placed back button.
  if (!ui_key_info_bar_create(s.screen)) {
    lv_obj_t *spacer = lv_obj_create(s.screen);
    lv_obj_set_size(spacer, LV_PCT(100), theme_corner_button_height());
    theme_apply_transparent_container(spacer);
  }

  // Top row: shared source picker (script type / registered descriptor +
  // account).
  lv_obj_t *top_row = lv_obj_create(s.screen);
  lv_obj_set_size(top_row, LV_PCT(100), LV_SIZE_CONTENT);
  theme_apply_transparent_container(top_row);
  lv_obj_set_flex_flow(top_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(top_row, LV_FLEX_ALIGN_SPACE_BETWEEN,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  s.picker = wallet_source_picker_create(
      top_row,
      s.active_descriptor_only ? WALLET_PICKER_DESCRIPTORS_ONLY
                               : WALLET_PICKER_SINGLESIG_WITH_DESCRIPTORS,
      &s.current_source, picker_changed_cb, NULL);

  // Bottom row: prev / next / scan — actions specific to the address list.
  lv_obj_t *nav_row = lv_obj_create(s.screen);
  lv_obj_set_size(nav_row, LV_PCT(100), LV_SIZE_CONTENT);
  theme_apply_transparent_container(nav_row);
  lv_obj_set_flex_flow(nav_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(nav_row, LV_FLEX_ALIGN_SPACE_BETWEEN,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  s.prev_button = create_nav_button(nav_row, "<", LV_PCT(30), prev_button_cb);
  s.next_button = create_nav_button(nav_row, ">", LV_PCT(30), next_button_cb);
  lv_obj_add_state(s.prev_button, LV_STATE_DISABLED);

  // The address-checker scan isn't offered in watch-only mode.
  if (!s.active_descriptor_only) {
    s.scan_button = lv_btn_create(nav_row);
    lv_obj_set_size(s.scan_button, LV_PCT(30), LV_SIZE_CONTENT);
    theme_apply_touch_button(s.scan_button, false);
    lv_obj_t *scan_label = lv_label_create(s.scan_button);
    lv_label_set_text(scan_label, ICON_QRCODE_36);
    lv_obj_set_style_text_font(scan_label, theme_font_medium(), 0);
    lv_obj_center(scan_label);
    lv_obj_add_event_cb(s.scan_button, scan_button_cb, LV_EVENT_CLICKED, NULL);
  }

  // Address list container
  s.address_list_container = lv_obj_create(s.screen);
  lv_obj_set_size(s.address_list_container, LV_PCT(100), LV_PCT(100));
  theme_apply_transparent_container(s.address_list_container);
  lv_obj_set_flex_flow(s.address_list_container, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.address_list_container, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_SPACE_EVENLY, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_flex_grow(s.address_list_container, 1);
  lv_obj_set_style_pad_row(s.address_list_container, theme_small_padding() / 2,
                           0);

  refresh_address_list();

  // Back button (on parent for absolute positioning)
  s.back_button = ui_create_back_button(parent, back_button_cb);

  // Settings button at top-right. Wallet settings require a loaded key, so it's
  // omitted in watch-only mode.
  if (!s.active_descriptor_only)
    s.settings_button = ui_create_settings_button(parent, settings_button_cb);
}

void addresses_page_set_descriptor_only(size_t registry_index) {
  pending_descriptor_only.enabled = true;
  pending_descriptor_only.index = registry_index;
}

void addresses_page_show(void) {
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.back_button)
    lv_obj_clear_flag(s.back_button, LV_OBJ_FLAG_HIDDEN);
  if (s.settings_button)
    lv_obj_clear_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);
}

void addresses_page_hide(void) {
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
  if (s.back_button)
    lv_obj_add_flag(s.back_button, LV_OBJ_FLAG_HIDDEN);
  if (s.settings_button)
    lv_obj_add_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);
}

void addresses_page_destroy(void) {
  session_cleanup_unregister(addresses_page_destroy);
  // Picker first: tears down any open numpad overlay before its parent row
  // (under s.screen) is deleted below.
  wallet_source_picker_destroy(s.picker);

  if (s.detail_back_button)
    lv_obj_del(s.detail_back_button);
  if (s.detail_container)
    lv_obj_del(s.detail_container);
  if (s.back_button)
    lv_obj_del(s.back_button);
  if (s.settings_button)
    lv_obj_del(s.settings_button);
  if (s.screen)
    lv_obj_del(s.screen);

  branch_cache_clear();
  address_checker_destroy();
  pending_descriptor_only.enabled = false;
  pending_descriptor_only.index = 0;
  memset(&s, 0, sizeof(s));
}

static void addresses_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                 void *arg) {
  (void)arg;
  addresses_page_create(parent, return_cb);
}

static void addresses_on_resume(void) {
  if (!s.rebuild_on_resume)
    return;
  lv_obj_t *parent = s.parent ? s.parent : lv_screen_active();
  void (*ret)(void) = s.return_callback;
  addresses_page_destroy();
  addresses_page_create(parent, ret);
}

const ui_page_ops_t addresses_page_ops = {
    .create = addresses_nav_create,
    .show = addresses_page_show,
    .hide = addresses_page_hide,
    .destroy = addresses_page_destroy,
    .on_resume = addresses_on_resume,
};
