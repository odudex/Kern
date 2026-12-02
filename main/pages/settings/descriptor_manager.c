// Descriptor Manager — menu-based hub for load/save/export/delete

#include "descriptor_manager.h"
#include "../../core/descriptor_checksum.h"
#include "../../core/registry.h"
#include "../../core/storage.h"
#include "../../core/wallet.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/menu.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../load_descriptor_storage.h"
#include "../shared/descriptor_loader.h"
#include "../shared/qr_scanner.h"
#include "../store_descriptor.h"
#include "registered_descriptors.h"
#include <bbqr.h>
#include <lvgl.h>
#include <stdlib.h>
#include <string.h>
#include <types/output.h>
#include <ur_encoder.h>

#define MAX_QR_CHARS_PER_FRAME 400
#define ANIMATION_INTERVAL_MS 250
#define UR_MAX_FRAGMENT_LEN ((MAX_QR_CHARS_PER_FRAME - 30) / 2)

typedef enum {
  FORMAT_PLAINTEXT_DESC,
  FORMAT_BBQR_DESC,
  FORMAT_UR_DESC,
} descriptor_qr_format_t;

static struct {
  /* Main screen and menu */
  lv_obj_t *manager_screen;
  ui_menu_t *main_menu;
  void (*return_callback)(void);

  /* QR export child view */
  lv_obj_t *qr_export_screen;
  lv_obj_t *qr_export_back_btn;
  lv_obj_t *qr_type_dropdown;
  lv_obj_t *qr_code;
  lv_obj_t *qr_container;
  lv_obj_t *qr_unavailable_label;

  char *descriptor_string;
  descriptor_qr_format_t current_format;

  /* QR animation state */
  BBQrParts *bbqr_parts;
  char **ur_parts;
  int ur_parts_count;
  lv_timer_t *animation_timer;
  int current_part_index;

  /* Save type selection menu */
  ui_menu_t *save_type_menu;
  storage_location_t pending_save_location;
  int pending_save_descriptor_index;

  /* Menu entry indices (set during build) */
  int idx_registered;
  int idx_load;
} s;

/* Cross-lifecycle flag kept outside `s`: read (and cleared) by callers after
 * descriptor_manager_page_destroy() via descriptor_manager_was_changed(). */
static bool descriptor_changed = false;

bool descriptor_manager_was_changed(void) {
  bool result = descriptor_changed;
  descriptor_changed = false;
  return result;
}

/* Forward declarations */
static void build_main_menu(void);
static void refresh_menu_visibility(void);

/* ---------- QR state cleanup ---------- */

static void cleanup_ur(void) {
  for (int i = 0; i < s.ur_parts_count; i++)
    free(s.ur_parts[i]);
  free(s.ur_parts);
  s.ur_parts = NULL;
  s.ur_parts_count = 0;
}

static void cleanup_qr_state(void) {
  if (s.animation_timer) {
    lv_timer_del(s.animation_timer);
    s.animation_timer = NULL;
  }
  if (s.bbqr_parts) {
    bbqr_parts_free(s.bbqr_parts);
    s.bbqr_parts = NULL;
  }
  cleanup_ur();
  s.current_part_index = 0;
}

/* ---------- QR export view ---------- */

static void animation_timer_cb(lv_timer_t *timer) {
  (void)timer;
  if (!s.qr_code)
    return;

  if (s.bbqr_parts && s.bbqr_parts->count > 1) {
    s.current_part_index = (s.current_part_index + 1) % s.bbqr_parts->count;
    qr_update_optimal(s.qr_code, s.bbqr_parts->parts[s.current_part_index],
                      NULL);
  } else if (s.ur_parts && s.ur_parts_count > 1) {
    s.current_part_index = (s.current_part_index + 1) % s.ur_parts_count;
    qr_update_optimal(s.qr_code, s.ur_parts[s.current_part_index], NULL);
  }
}

static bool encode_bbqr_parts(void) {
  s.bbqr_parts = bbqr_encode((const uint8_t *)s.descriptor_string,
                             strlen(s.descriptor_string), BBQR_TYPE_UNICODE,
                             MAX_QR_CHARS_PER_FRAME);
  return s.bbqr_parts && s.bbqr_parts->count > 0;
}

static bool encode_ur_parts(void) {
  output_data_t *output = output_from_descriptor_string(s.descriptor_string);
  if (!output)
    return false;

  size_t cbor_len = 0;
  uint8_t *cbor_data = output_to_cbor(output, &cbor_len);
  output_free(output);
  if (!cbor_data)
    return false;

  ur_encoder_t *encoder = ur_encoder_new("crypto-output", cbor_data, cbor_len,
                                         UR_MAX_FRAGMENT_LEN, 0, 10);
  free(cbor_data);
  if (!encoder)
    return false;

  size_t seq_len = ur_encoder_seq_len(encoder);
  size_t parts_count = ur_encoder_is_single_part(encoder)
                           ? 1
                           : (seq_len * 2 > 100 ? 100 : seq_len * 2);

  s.ur_parts = calloc(parts_count, sizeof(char *));
  bool ok = s.ur_parts != NULL;
  for (size_t i = 0; ok && i < parts_count; i++) {
    ok = ur_encoder_next_part(encoder, &s.ur_parts[i]);
    if (ok)
      s.ur_parts_count = (int)i + 1;
  }
  ur_encoder_free(encoder);
  if (!ok)
    cleanup_ur();
  return ok;
}

static void update_qr_display(void) {
  if (!s.qr_code || !s.descriptor_string)
    return;

  cleanup_qr_state();

  const char *first = NULL;
  int parts = 1;
  if (s.current_format == FORMAT_PLAINTEXT_DESC) {
    first = s.descriptor_string;
  } else if (s.current_format == FORMAT_BBQR_DESC) {
    if (encode_bbqr_parts()) {
      first = s.bbqr_parts->parts[0];
      parts = s.bbqr_parts->count;
    }
  } else if (encode_ur_parts()) {
    first = s.ur_parts[0];
    parts = s.ur_parts_count;
  }

  if (!first || qr_update_optimal(s.qr_code, first, NULL) != LV_RESULT_OK) {
    cleanup_qr_state();
    lv_obj_add_flag(s.qr_container, LV_OBJ_FLAG_HIDDEN);
    lv_label_set_text(s.qr_unavailable_label,
                      s.current_format == FORMAT_UR_DESC
                          ? "UR not available for this descriptor"
                          : "QR not available for this descriptor");
    lv_obj_clear_flag(s.qr_unavailable_label, LV_OBJ_FLAG_HIDDEN);
    return;
  }

  lv_obj_add_flag(s.qr_unavailable_label, LV_OBJ_FLAG_HIDDEN);
  lv_obj_clear_flag(s.qr_container, LV_OBJ_FLAG_HIDDEN);
  if (parts > 1)
    s.animation_timer =
        lv_timer_create(animation_timer_cb, ANIMATION_INTERVAL_MS, NULL);
}

static void dropdown_cb(lv_event_t *e) {
  uint32_t sel = lv_dropdown_get_selected(lv_event_get_target(e));
  descriptor_qr_format_t new_format = (descriptor_qr_format_t)sel;
  if (new_format != s.current_format) {
    s.current_format = new_format;
    update_qr_display();
  }
}

static void qr_export_back_cb(lv_event_t *e) {
  (void)e;
  cleanup_qr_state();

  if (s.qr_export_back_btn) {
    lv_obj_del(s.qr_export_back_btn);
    s.qr_export_back_btn = NULL;
  }
  if (s.qr_export_screen) {
    lv_obj_del(s.qr_export_screen);
    s.qr_export_screen = NULL;
  }
  s.qr_type_dropdown = NULL;
  s.qr_code = NULL;
  s.qr_container = NULL;
  s.qr_unavailable_label = NULL;
  s.current_format = FORMAT_PLAINTEXT_DESC;

  descriptor_manager_page_show();
}

static void show_qr_export(void) {
  if (!s.descriptor_string)
    return;

  descriptor_manager_page_hide();

  lv_obj_t *parent = lv_screen_active();

  s.qr_export_screen = lv_obj_create(parent);
  lv_obj_set_size(s.qr_export_screen, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(s.qr_export_screen);
  lv_obj_clear_flag(s.qr_export_screen, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_flex_flow(s.qr_export_screen, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.qr_export_screen, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_all(s.qr_export_screen, theme_default_padding(), 0);
  lv_obj_set_style_pad_gap(s.qr_export_screen, theme_default_padding(), 0);

  /* Top bar with format dropdown */
  lv_obj_t *top_bar = lv_obj_create(s.qr_export_screen);
  lv_obj_set_size(top_bar, LV_PCT(100), 60);
  lv_obj_set_style_bg_opa(top_bar, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(top_bar, 0, 0);
  lv_obj_set_style_pad_all(top_bar, 0, 0);
  lv_obj_clear_flag(top_bar, LV_OBJ_FLAG_SCROLLABLE);

  s.qr_type_dropdown = theme_create_dropdown(top_bar, "Plaintext\nBBQr\nUR");
  lv_obj_set_width(s.qr_type_dropdown, LV_PCT(40));
  lv_obj_align(s.qr_type_dropdown, LV_ALIGN_CENTER, 0, 0);
  lv_obj_add_event_cb(s.qr_type_dropdown, dropdown_cb, LV_EVENT_VALUE_CHANGED,
                      NULL);

  /* QR content area */
  lv_obj_t *content_area = lv_obj_create(s.qr_export_screen);
  lv_obj_set_size(content_area, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_style_bg_opa(content_area, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(content_area, 0, 0);
  lv_obj_set_style_pad_all(content_area, 0, 0);
  lv_obj_set_flex_grow(content_area, 1);
  lv_obj_clear_flag(content_area, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_flex_flow(content_area, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(content_area, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  lv_obj_update_layout(content_area);
  int32_t w = lv_obj_get_content_width(content_area);
  int32_t h = lv_obj_get_content_height(content_area);
  int32_t container_size = (w < h ? w : h) * 80 / 100;

  s.qr_container = theme_create_qr_container(content_area, container_size, 10);

  lv_obj_update_layout(s.qr_container);
  int32_t qr_widget_size = lv_obj_get_content_width(s.qr_container);

  s.qr_code = qr_create_optimal(s.qr_container, qr_widget_size, NULL);

  s.qr_unavailable_label = theme_create_label(content_area, "", true);
  lv_obj_set_width(s.qr_unavailable_label, LV_PCT(90));
  lv_obj_set_style_text_align(s.qr_unavailable_label, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_add_flag(s.qr_unavailable_label, LV_OBJ_FLAG_HIDDEN);

  s.current_format = FORMAT_PLAINTEXT_DESC;
  update_qr_display();

  s.qr_export_back_btn = ui_create_back_button(parent, qr_export_back_cb);
}

/* ---------- Load descriptor callbacks ---------- */

static void
descriptor_validation_cb(const descriptor_validation_outcome_t *outcome,
                         void *user_data) {
  (void)user_data;

  if (outcome->result == VALIDATION_SUCCESS) {
    descriptor_changed = true;
    descriptor_loader_show_loaded_menu(outcome->registry_id,
                                       refresh_menu_visibility);
    return;
  }

  descriptor_loader_show_error(outcome);
}

static void return_from_scanner_cb(void) {
  descriptor_loader_process_scanner(descriptor_validation_cb, NULL, NULL);
  descriptor_manager_page_show();
}

static void load_from_qr_cb(void) {
  descriptor_loader_destroy_source_menu();
  descriptor_manager_page_hide();
  qr_scanner_page_create(NULL, return_from_scanner_cb);
  qr_scanner_page_show();
}

static void return_from_load_storage(void) {
  load_descriptor_storage_page_destroy();
  descriptor_manager_page_show();
}

static void success_from_load_storage(void) {
  load_descriptor_storage_page_destroy();
  descriptor_changed = true;
  descriptor_manager_page_show();
  refresh_menu_visibility();
}

static void load_from_flash_cb(void) {
  descriptor_loader_destroy_source_menu();
  descriptor_manager_page_hide();
  load_descriptor_storage_page_create(lv_screen_active(),
                                      return_from_load_storage,
                                      success_from_load_storage, STORAGE_FLASH);
  load_descriptor_storage_page_show();
}

static void load_from_sd_cb(void) {
  descriptor_loader_destroy_source_menu();
  descriptor_manager_page_hide();
  load_descriptor_storage_page_create(lv_screen_active(),
                                      return_from_load_storage,
                                      success_from_load_storage, STORAGE_SD);
  load_descriptor_storage_page_show();
}

static void load_source_back_cb(void) {
  descriptor_loader_destroy_source_menu();
}

static void load_descriptor_cb(void) {
  descriptor_loader_show_source_menu(s.manager_screen, load_from_qr_cb,
                                     load_from_flash_cb, load_from_sd_cb,
                                     load_source_back_cb);
}

/* ---------- Save callbacks ---------- */

static void return_from_store_descriptor(void) {
  store_descriptor_page_destroy();
  s.pending_save_descriptor_index = -1;
  descriptor_manager_page_show();
}

static void save_with_format(storage_descriptor_format_t format) {
  if (s.save_type_menu) {
    ui_menu_destroy(s.save_type_menu);
    s.save_type_menu = NULL;
  }
  const registry_entry_t *entry =
      registry_get((size_t)s.pending_save_descriptor_index);
  if (!entry) {
    dialog_show_error_timeout("No descriptor selected", NULL, 2000);
    descriptor_manager_page_show();
    return;
  }
  descriptor_manager_page_hide();
  store_descriptor_page_create_for_descriptor(
      lv_screen_active(), return_from_store_descriptor, s.pending_save_location,
      format, entry->desc);
  store_descriptor_page_show();
}

static void save_kef_cb(void) { save_with_format(STORAGE_DESCRIPTOR_KEF); }

static void save_bip138_cb(void) {
  save_with_format(STORAGE_DESCRIPTOR_BIP138);
}

static void save_plaintext_cb(void) {
  save_with_format(STORAGE_DESCRIPTOR_TXT);
}

static void save_type_back_cb(void) {
  if (s.save_type_menu) {
    ui_menu_destroy(s.save_type_menu);
    s.save_type_menu = NULL;
  }
  s.pending_save_descriptor_index = -1;
}

static void show_save_type_menu(storage_location_t loc) {
  s.pending_save_location = loc;
  const char *title =
      (loc == STORAGE_FLASH) ? "Save to Flash" : "Save to SD Card";

  s.save_type_menu = ui_menu_create(s.manager_screen, title, save_type_back_cb);
  if (!s.save_type_menu)
    return;

  /* On flash, BIP138 is what registering does; offer it as a plain file only
   * on the card. */
  if (loc == STORAGE_SD)
    ui_menu_add_entry(s.save_type_menu, "Encrypted (BIP138)", save_bip138_cb);
  ui_menu_add_entry(s.save_type_menu, "Encrypted with custom key (KEF)",
                    save_kef_cb);
  ui_menu_add_entry(s.save_type_menu, "Plaintext", save_plaintext_cb);
  ui_menu_show(s.save_type_menu);
}

/* ---------- Main menu ---------- */

static void main_menu_back_cb(void) {
  if (s.return_callback)
    s.return_callback();
}

static void registered_desc_return_cb(void) {
  registered_descriptors_page_destroy();
  descriptor_manager_page_show();
  refresh_menu_visibility();
}

static void registered_desc_action_cb(size_t index,
                                      registered_descriptor_action_t action) {
  const registry_entry_t *entry = registry_get(index);
  if (!entry)
    return;

  if (s.descriptor_string) {
    free(s.descriptor_string);
    s.descriptor_string = NULL;
  }

  registered_descriptors_page_destroy();

  switch (action) {
  case REGISTERED_DESCRIPTOR_ACTION_EXPORT_QR:
    if (!descriptor_string_from_descriptor(entry->desc, &s.descriptor_string)) {
      dialog_show_error_timeout("Failed to export descriptor", NULL, 2000);
      descriptor_manager_page_show();
      return;
    }
    show_qr_export();
    break;
  case REGISTERED_DESCRIPTOR_ACTION_SAVE_FLASH:
    s.pending_save_descriptor_index = (int)index;
    descriptor_manager_page_show();
    show_save_type_menu(STORAGE_FLASH);
    break;
  case REGISTERED_DESCRIPTOR_ACTION_SAVE_SD:
    s.pending_save_descriptor_index = (int)index;
    descriptor_manager_page_show();
    show_save_type_menu(STORAGE_SD);
    break;
  }
}

static void registered_desc_cb(void) {
  descriptor_manager_page_hide();
  registered_descriptors_page_create(
      lv_screen_active(), registered_desc_return_cb, registered_desc_action_cb);
  registered_descriptors_page_show();
}

static void build_main_menu(void) {
  if (s.main_menu) {
    ui_menu_destroy(s.main_menu);
    s.main_menu = NULL;
  }

  s.main_menu =
      ui_menu_create(s.manager_screen, "Descriptor Manager", main_menu_back_cb);
  if (!s.main_menu)
    return;

  bool has_desc = registry_count() > 0;

  ui_menu_add_entry(s.main_menu, "Session Descriptors", registered_desc_cb);
  s.idx_registered = 0;

  ui_menu_add_entry(s.main_menu,
                    has_desc ? "Load Other Descriptor" : "Load Descriptor",
                    load_descriptor_cb);
  s.idx_load = 1;

  /* Disable session descriptor entries when no descriptor is loaded */
  if (!has_desc) {
    ui_menu_set_entry_enabled(s.main_menu, s.idx_registered, false);
  }

  ui_menu_show(s.main_menu);
}

static void refresh_menu_visibility(void) {
  bool has_desc = registry_count() > 0;

  if (s.main_menu) {
    /* Update Load entry label */
    if (s.idx_load >= 0)
      ui_menu_set_entry_label(s.main_menu, s.idx_load,
                              has_desc ? "Load Other Descriptor"
                                       : "Load Descriptor");

    /* Toggle session descriptor actions */
    ui_menu_set_entry_enabled(s.main_menu, s.idx_registered, has_desc);
  }
}

/* ---------- Page lifecycle ---------- */

void descriptor_manager_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(descriptor_manager_page_destroy);
  if (!parent)
    return;

  memset(&s, 0, sizeof(s));
  s.return_callback = return_cb;
  s.current_format = FORMAT_PLAINTEXT_DESC;
  s.idx_registered = -1;
  s.idx_load = -1;
  s.pending_save_descriptor_index = -1;

  s.manager_screen = theme_create_page_container(parent);

  build_main_menu();
}

void descriptor_manager_page_show(void) {
  if (s.manager_screen)
    lv_obj_clear_flag(s.manager_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.main_menu)
    ui_menu_show(s.main_menu);
}

void descriptor_manager_page_hide(void) {
  if (s.manager_screen)
    lv_obj_add_flag(s.manager_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.main_menu)
    ui_menu_hide(s.main_menu);
}

void descriptor_manager_page_destroy(void) {
  session_cleanup_unregister(descriptor_manager_page_destroy);
  cleanup_qr_state();
  descriptor_loader_destroy_source_menu();

  if (s.save_type_menu)
    ui_menu_destroy(s.save_type_menu);
  free(s.descriptor_string);

  if (s.qr_export_back_btn)
    lv_obj_del(s.qr_export_back_btn);
  if (s.qr_export_screen)
    lv_obj_del(s.qr_export_screen);
  if (s.main_menu)
    ui_menu_destroy(s.main_menu);
  if (s.manager_screen)
    lv_obj_del(s.manager_screen);

  memset(&s, 0, sizeof(s));
}
