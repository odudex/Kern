#include "qr_viewer.h"
#include "../../core/settings.h"
#include "../../qr/export.h"
#include "../../qr/progress.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "bbqr.h"
#include <inttypes.h>
#include <lvgl.h>
#include <stdlib.h>
#include <string.h>

#define CONTROLS_HIDE_MS 4000
#define STATUS_INSET 6

typedef struct {
  qr_export_t *source;
  lv_obj_t *layer;
  lv_obj_t *qr;
  lv_obj_t *status;
  lv_obj_t *label;
  lv_obj_t *grid;
  qr_progress_grid_t layout;
  uint32_t index;
  bool sidebar;
} export_view_t;

static struct {
  lv_obj_t *screen;
  export_view_t *view;
  lv_obj_t *settings_overlay;
  lv_obj_t *density_slider;
  lv_obj_t *settings_button;
  lv_obj_t *done_button;
  lv_timer_t *controls_timer;
  lv_timer_t *message_timer;
  lv_timer_t *animation_timer;
  void (*return_callback)(void);
  char *qr_content_copy;
  uint8_t *bbqr_data; // binary data shown as BBQr, re-encoded per density
  size_t bbqr_data_len;
  bool bbqr_hex;
  int bbqr_density_divisor;
  int qr_source_format;
  bool paused;
  uint16_t qr_density;
  uint8_t qr_shade;
  uint8_t qr_fps;
} s;

static void show_controls(void);

static lv_color_t current_light_color(void) {
  uint8_t v = (uint8_t)(255 * s.qr_shade / 100);
  return lv_color_make(v, v, v);
}

static void apply_qr_shade(void) {
  if (s.screen)
    lv_obj_set_style_bg_color(s.screen, current_light_color(), 0);
  if (s.view)
    qr_set_light_color(s.view->qr, current_light_color());
}

static void hide_controls(void) {
  if (s.controls_timer) {
    lv_timer_del(s.controls_timer);
    s.controls_timer = NULL;
  }
  ui_hide(s.settings_button);
  ui_hide(s.done_button);
}

static void controls_timer_cb(lv_timer_t *timer) {
  (void)timer;
  hide_controls();
}

static void position_done_button(void) {
  if (!s.view || !s.done_button)
    return;
  int x = 0, y = 0;
  if (s.view->status) {
    if (s.view->sidebar)
      x = -(lv_obj_get_width(s.view->status) + theme_small_padding()) / 2;
    else
      y = -(lv_obj_get_height(s.view->status) + theme_small_padding());
  }
  lv_obj_align(s.done_button, LV_ALIGN_BOTTOM_MID, x, y);
}

static void show_controls(void) {
  if (s.settings_overlay)
    return;
  if (s.settings_button) {
    lv_obj_clear_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(s.settings_button);
  }
  if (s.done_button) {
    lv_obj_clear_flag(s.done_button, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(s.done_button);
  }
  position_done_button();
  if (s.controls_timer) {
    lv_timer_del(s.controls_timer);
    s.controls_timer = NULL;
  }
  s.controls_timer = lv_timer_create(controls_timer_cb, CONTROLS_HIDE_MS, NULL);
  if (s.controls_timer)
    lv_timer_set_repeat_count(s.controls_timer, 1);
}

static void screen_clicked_cb(lv_event_t *e) {
  (void)e;
  if (s.done_button && !lv_obj_has_flag(s.done_button, LV_OBJ_FLAG_HIDDEN))
    hide_controls();
  else
    show_controls();
}

static void done_button_cb(lv_event_t *e) {
  (void)e;
  if (s.return_callback)
    s.return_callback();
}

static lv_area_t frame_cell(const export_view_t *v, uint32_t index) {
  lv_area_t area;
  lv_obj_get_content_coords(v->grid, &area);
  area.x1 += (index % v->layout.columns) *
             (v->layout.cell_width + QR_PROGRESS_CELL_GAP);
  area.y1 += (index / v->layout.columns) *
             (v->layout.cell_height + QR_PROGRESS_CELL_GAP);
  area.x2 = area.x1 + v->layout.cell_width - 1;
  area.y2 = area.y1 + v->layout.cell_height - 1;
  return area;
}

static void draw_frame_grid(lv_event_t *event) {
  export_view_t *v = lv_event_get_user_data(event);
  lv_layer_t *layer = lv_event_get_layer(event);
  lv_draw_rect_dsc_t rect;
  lv_draw_rect_dsc_init(&rect);
  rect.bg_opa = LV_OPA_COVER;
  for (uint32_t i = 0; i < qr_export_part_count(v->source); i++) {
    lv_area_t cell = frame_cell(v, i);
    const lv_area_t *clip = &layer->_clip_area;
    if (!qr_progress_spans_overlap(cell.x1, cell.x2, clip->x1, clip->x2) ||
        !qr_progress_spans_overlap(cell.y1, cell.y2, clip->y1, clip->y2))
      continue;
    rect.bg_color = i == v->index ? highlight_color() : primary_color();
    lv_draw_rect(layer, &rect, &cell);
  }
}

static void update_status(export_view_t *v, uint32_t old_index) {
  if (!v->label)
    return;
  // "+": a fountain sequence runs on past its part count.
  lv_label_set_text_fmt(v->label, "Frame %" PRIu32 " / %zu%s", v->index + 1,
                        qr_export_part_count(v->source),
                        qr_export_is_fountain(v->source) ? "+" : "");
  if (!v->grid)
    return;
  // Only the old and new cells change. No per-frame widget allocations or
  // restyling every cell in a potentially thousand-frame sequence.
  lv_area_t old = frame_cell(v, old_index);
  lv_area_t current = frame_cell(v, v->index);
  lv_obj_invalidate_area(v->grid, &old);
  lv_obj_invalidate_area(v->grid, &current);
}

static void free_view(export_view_t *v) {
  if (!v)
    return;
  if (v->layer)
    lv_obj_delete(v->layer);
  qr_export_free(v->source);
  free(v);
}

typedef struct {
  int width;
  int height;
  int qr_size;
  qr_progress_grid_t grid;
} status_layout_t;

// The status box beside the QR or below it, and the QR size that leaves.
static status_layout_t status_layout(const qr_export_t *source, int w, int h,
                                     bool sidebar) {
  status_layout_t status = {0};
  // The label wraps onto a second line in the narrow box beside the QR.
  int lines = sidebar ? 2 : 1;
  status.width = sidebar ? LV_MAX(160, w / 5) : w;
  status.height =
      lines * lv_font_get_line_height(theme_font_small()) + 2 * STATUS_INSET;
  if (!qr_export_is_fountain(source)) {
    status.grid = qr_progress_grid_layout(qr_export_part_count(source),
                                          status.width - 2 * STATUS_INSET);
    if (!status.grid.columns)
      return (status_layout_t){0};
    status.height += status.grid.height + 4;
  }
  int pad = theme_small_padding();
  status.qr_size = sidebar ? LV_MIN(w - status.width - pad, h)
                           : LV_MIN(w, h - status.height - pad);
  return status;
}

static BBQrParts *encode_bbqr_data(uint16_t density) {
  int max_chars = LV_MAX(density / s.bbqr_density_divisor, QR_DENSITY_MIN);
  return s.bbqr_hex ? bbqr_encode_hex(s.bbqr_data, s.bbqr_data_len,
                                      BBQR_TYPE_BINARY, max_chars)
                    : bbqr_encode(s.bbqr_data, s.bbqr_data_len,
                                  BBQR_TYPE_BINARY, max_chars);
}

static export_view_t *prepare_view(uint16_t density) {
  export_view_t *v = calloc(1, sizeof(*v));
  if (!v)
    return NULL;
  if (s.bbqr_data)
    v->source = qr_export_from_bbqr(encode_bbqr_data(density));
  else
    v->source =
        qr_export_create(s.qr_source_format, s.qr_content_copy, density);
  if (!v->source)
    goto fail;
  const char *first = qr_export_frame(v->source, 0);
  if (!first)
    goto fail;

  v->layer = lv_obj_create(s.screen);
  lv_obj_remove_style_all(v->layer);
  lv_obj_set_size(v->layer, LV_PCT(100), LV_PCT(100));
  lv_obj_remove_flag(v->layer, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(v->layer, LV_OBJ_FLAG_EVENT_BUBBLE);
  lv_obj_update_layout(v->layer);
  int w = lv_obj_get_width(v->layer), h = lv_obj_get_height(v->layer);
  int pad = theme_small_padding();
  int qr_w = w, qr_h = h;
  if (qr_export_part_count(v->source) > 1) {
    // Whichever leaves the larger QR: beside it on a wide display, below it on
    // a portrait or square one.
    status_layout_t beside = status_layout(v->source, w, h, true);
    status_layout_t below = status_layout(v->source, w, h, false);
    v->sidebar = beside.qr_size > below.qr_size;
    status_layout_t status = v->sidebar ? beside : below;
    if (status.qr_size <= 0)
      goto fail;
    v->layout = status.grid;
    v->status = lv_obj_create(v->layer);
    theme_apply_frame(v->status);
    lv_obj_set_style_pad_all(v->status, STATUS_INSET - 2, 0);
    lv_obj_set_size(v->status, status.width, status.height);
    lv_obj_remove_flag(v->status, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(v->status, LV_OBJ_FLAG_EVENT_BUBBLE);
    lv_obj_align(v->status,
                 v->sidebar ? LV_ALIGN_RIGHT_MID : LV_ALIGN_BOTTOM_MID, 0, 0);
    v->label = theme_create_label(v->status, "", false);
    lv_obj_set_width(v->label, LV_PCT(100));
    lv_obj_set_style_text_align(v->label, LV_TEXT_ALIGN_CENTER, 0);
    lv_obj_align(v->label, LV_ALIGN_CENTER, 0, 0);
    if (!qr_export_is_fountain(v->source)) {
      lv_obj_align(v->label, LV_ALIGN_TOP_MID, 0, 0);
      v->grid = lv_obj_create(v->status);
      lv_obj_remove_style_all(v->grid);
      lv_obj_remove_flag(v->grid,
                         LV_OBJ_FLAG_CLICKABLE | LV_OBJ_FLAG_SCROLLABLE);
      lv_obj_set_size(v->grid, v->layout.width, v->layout.height);
      lv_obj_align(v->grid, LV_ALIGN_BOTTOM_MID, 0, 0);
      lv_obj_add_event_cb(v->grid, draw_frame_grid, LV_EVENT_DRAW_MAIN, v);
    }
    if (v->sidebar)
      qr_w -= status.width + pad;
    else
      qr_h -= status.height + pad;
  }
  int size = LV_MIN(qr_w, qr_h);
  if (size <= 0)
    goto fail;
  v->qr = qr_create_optimal(v->layer, size, first);
  if (!v->qr)
    goto fail;
  // qr_create_optimal() centers the widget, and lv_obj_set_pos() would only
  // offset it from that center: into the status area.
  lv_obj_align(v->qr, LV_ALIGN_TOP_LEFT, (qr_w - size) / 2, (qr_h - size) / 2);
  lv_obj_add_flag(v->qr, LV_OBJ_FLAG_EVENT_BUBBLE);
  qr_set_light_color(v->qr, current_light_color());
  lv_obj_update_layout(v->layer);
  update_status(v, 0);
  return v;
fail:
  free_view(v);
  return NULL;
}

static void set_paused(bool value) {
  s.paused = value;
  if (s.animation_timer) {
    if (s.paused || s.settings_overlay || !s.view ||
        qr_export_part_count(s.view->source) <= 1)
      lv_timer_pause(s.animation_timer);
    else {
      lv_timer_reset(s.animation_timer);
      lv_timer_resume(s.animation_timer);
    }
  }
}

static bool display_frame(uint32_t index) {
  const char *frame = qr_export_frame(s.view->source, index);
  if (!frame || qr_update_optimal(s.view->qr, frame, NULL) != LV_RESULT_OK) {
    set_paused(true);
    show_controls();
    dialog_show_message(
        "QR export paused",
        "Could not display the next frame. Restart the export.");
    return false;
  }
  uint32_t previous = s.view->index;
  s.view->index = index;
  qr_set_light_color(s.view->qr, current_light_color());
  update_status(s.view, previous);
  return true;
}

static void animation_timer_cb(lv_timer_t *timer) {
  (void)timer;
  if (!s.view || s.paused || s.settings_overlay ||
      qr_export_part_count(s.view->source) <= 1)
    return;
  lv_display_trigger_activity(NULL);
  uint32_t next = s.view->index + 1;
  if (!qr_export_is_fountain(s.view->source))
    next %= qr_export_part_count(s.view->source);
  display_frame(next);
}

static bool rebuild_qr(uint16_t density) {
  export_view_t *replacement = prepare_view(density);
  if (!replacement)
    return false;
  export_view_t *old = s.view;
  s.view = replacement;
  free_view(old);
  s.qr_density = density;
  set_paused(false);
  return true;
}

static void destroy_settings_overlay(void) {
  if (!s.settings_overlay)
    return;
  uint16_t new_density = lv_slider_get_value(s.density_slider);
  lv_obj_del(s.settings_overlay);
  s.settings_overlay = NULL;
  s.density_slider = NULL;
  if (new_density != s.qr_density) {
    if (rebuild_qr(new_density)) {
      settings_set_qr_density(s.qr_density);
      dialog_show_message("Density Changed", "Restart the scan on coordinator");
    } else
      dialog_show_message("Density unchanged",
                          "Could not create this QR sequence. Current export "
                          "kept. Try a higher density.");
  }
  settings_set_qr_shade(s.qr_shade);
  settings_set_qr_fps(s.qr_fps);
  set_paused(s.paused);
  show_controls();
}

static void shade_slider_cb(lv_event_t *e) {
  s.qr_shade = lv_slider_get_value(lv_event_get_target(e));
  apply_qr_shade();
}

static void fps_slider_cb(lv_event_t *e) {
  s.qr_fps = lv_slider_get_value(lv_event_get_target(e));
  if (s.animation_timer)
    lv_timer_set_period(s.animation_timer, 1000 / s.qr_fps);
}

static void settings_close_cb(lv_event_t *e) {
  (void)e;
  destroy_settings_overlay();
}

static lv_obj_t *add_settings_slider(lv_obj_t *panel, const char *name,
                                     int32_t min, int32_t max, int32_t value,
                                     lv_event_cb_t cb) {
  lv_obj_t *title = lv_label_create(panel);
  lv_label_set_text(title, name);
  lv_obj_set_style_text_font(title, theme_font_small(), 0);
  lv_obj_set_style_text_color(title, primary_color(), 0);

  lv_obj_t *slider = lv_slider_create(panel);
  lv_slider_set_range(slider, min, max);
  lv_slider_set_value(slider, value, LV_ANIM_OFF);
  lv_obj_set_width(slider, LV_PCT(90));
  theme_apply_slider(slider);
  lv_obj_set_style_margin_ver(slider, theme_slider_knob_pad(), 0);
  if (cb) {
    lv_obj_add_event_cb(slider, cb, LV_EVENT_VALUE_CHANGED, NULL);
  }
  return slider;
}

static void create_settings_overlay(void) {
  if (s.settings_overlay) {
    return;
  }
  hide_controls();
  if (s.animation_timer) {
    lv_timer_pause(s.animation_timer);
  }

  // Full-screen blocker (also swallows tap-to-return)
  s.settings_overlay = lv_obj_create(s.screen);
  lv_obj_remove_style_all(s.settings_overlay);
  lv_obj_set_size(s.settings_overlay, LV_PCT(100), LV_PCT(100));
  lv_obj_set_style_bg_opa(s.settings_overlay, LV_OPA_TRANSP, 0);
  lv_obj_add_flag(s.settings_overlay, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_clear_flag(s.settings_overlay, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *panel = lv_obj_create(s.settings_overlay);
  lv_obj_set_size(panel, LV_PCT(85), LV_SIZE_CONTENT);
  lv_obj_align(panel, LV_ALIGN_BOTTOM_MID, 0, -12);
  theme_apply_frame(panel);
  lv_obj_set_style_bg_opa(panel, LV_OPA_COVER, 0);
  lv_obj_set_flex_flow(panel, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(panel, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_ver(panel, 12, 0);
  lv_obj_set_style_pad_hor(panel, 12, 0);
  lv_obj_set_style_pad_row(panel, 10, 0);
  lv_obj_clear_flag(panel, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(panel, LV_OBJ_FLAG_OVERFLOW_VISIBLE);

  s.density_slider = add_settings_slider(panel, "Density", QR_DENSITY_MIN,
                                         QR_DENSITY_MAX, s.qr_density, NULL);
  add_settings_slider(panel, "Brightness", QR_SHADE_MIN, QR_SHADE_MAX,
                      s.qr_shade, shade_slider_cb);
  add_settings_slider(panel, "Frame rate", QR_FPS_MIN, QR_FPS_MAX, s.qr_fps,
                      fps_slider_cb);

  lv_obj_t *close_btn = theme_create_button(panel, "Close", true);
  lv_obj_set_width(close_btn, LV_PCT(60));
  lv_obj_set_style_bg_opa(close_btn, LV_OPA_COVER, 0);
  lv_obj_set_style_margin_top(close_btn, 16, 0);
  lv_obj_add_event_cb(close_btn, settings_close_cb, LV_EVENT_CLICKED, NULL);
}

static void settings_btn_cb(lv_event_t *e) {
  (void)e;
  create_settings_overlay();
}

static void hide_message_timer_cb(lv_timer_t *timer) {
  lv_obj_del(lv_timer_get_user_data(timer));
  s.message_timer = NULL;
}

static bool setup_qr_viewer_ui(lv_obj_t *parent, const char *title) {
  s.screen = lv_obj_create(parent);
  lv_obj_set_size(s.screen, LV_PCT(100), LV_PCT(100));
  lv_obj_set_style_bg_color(s.screen, current_light_color(), 0);
  lv_obj_set_style_bg_opa(s.screen, LV_OPA_COVER, 0);
  lv_obj_set_style_pad_all(s.screen, 10, 0);
  lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_event_cb(s.screen, screen_clicked_cb, LV_EVENT_CLICKED, NULL);
  // Density is only adjustable from this page, so a saved value too low for
  // this payload must not make the export unreachable.
  s.view = prepare_view(s.qr_density);
  while (!s.view && s.qr_density < QR_DENSITY_MAX) {
    s.qr_density = LV_MIN(s.qr_density + 50, QR_DENSITY_MAX);
    s.view = prepare_view(s.qr_density);
  }
  if (!s.view)
    return false;
  s.animation_timer =
      lv_timer_create(animation_timer_cb, 1000 / s.qr_fps, NULL);
  if (!s.animation_timer)
    return false;
  set_paused(false);
  s.settings_button = ui_create_settings_button(s.screen, settings_btn_cb);
  lv_obj_set_style_bg_opa(s.settings_button, LV_OPA_COVER, 0);
  lv_obj_set_style_bg_color(s.settings_button, bg_color(), 0);
  lv_obj_add_flag(s.settings_button, LV_OBJ_FLAG_HIDDEN);
  s.done_button = theme_create_button(s.screen, "Done", true);
  lv_obj_set_size(s.done_button, theme_min_dim() * 3 / 5,
                  theme_button_height() * 3 / 2);
  lv_obj_set_style_bg_opa(s.done_button, LV_OPA_COVER, 0);
  lv_obj_add_event_cb(s.done_button, done_button_cb, LV_EVENT_CLICKED, NULL);
  lv_obj_add_flag(s.done_button, LV_OBJ_FLAG_HIDDEN);
  position_done_button();
  if (title) {
    lv_obj_t *msgbox = lv_obj_create(s.screen);
    lv_obj_set_size(msgbox, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    theme_apply_frame(msgbox);
    lv_obj_set_style_bg_opa(msgbox, LV_OPA_COVER, 0);
    lv_obj_center(msgbox);
    lv_obj_t *label = theme_create_label(msgbox, title, false);
    lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_CENTER, 0);
    s.message_timer = lv_timer_create(hide_message_timer_cb, 2000, msgbox);
    if (s.message_timer)
      lv_timer_set_repeat_count(s.message_timer, 1);
    else
      lv_obj_delete(msgbox);
  }
  return true;
}

bool qr_viewer_page_create_with_format(lv_obj_t *parent, int qr_format,
                                       const char *content, const char *title,
                                       void (*return_cb)(void)) {
  if (!parent || !content)
    return false;
  // Copy before teardown in case content belongs to the previous viewer.
  char *copy = strdup(content);
  if (!copy)
    return false;
  qr_viewer_page_destroy();
  session_cleanup_register(qr_viewer_page_destroy);
  s.qr_content_copy = copy;
  s.qr_source_format = qr_format;
  s.qr_density = settings_get_qr_density();
  s.qr_shade = settings_get_qr_shade();
  s.qr_fps = settings_get_qr_fps();
  s.return_callback = return_cb;
  if (!setup_qr_viewer_ui(parent, title)) {
    qr_viewer_page_destroy();
    return false;
  }
  return true;
}

bool qr_viewer_page_create_with_binary(lv_obj_t *parent, const uint8_t *data,
                                       size_t len, bool hex,
                                       int density_divisor, const char *title,
                                       void (*return_cb)(void)) {
  if (!parent || !data || !len || density_divisor < 1)
    return false;
  uint8_t *copy = malloc(len);
  if (!copy)
    return false;
  memcpy(copy, data, len);
  qr_viewer_page_destroy();
  session_cleanup_register(qr_viewer_page_destroy);
  s.bbqr_data = copy;
  s.bbqr_data_len = len;
  s.bbqr_hex = hex;
  s.bbqr_density_divisor = density_divisor;
  s.qr_source_format = FORMAT_BBQR;
  s.qr_density = settings_get_qr_density();
  s.qr_shade = settings_get_qr_shade();
  s.qr_fps = settings_get_qr_fps();
  s.return_callback = return_cb;
  if (!setup_qr_viewer_ui(parent, title)) {
    qr_viewer_page_destroy();
    return false;
  }
  return true;
}

void qr_viewer_page_create(lv_obj_t *parent, const char *content,
                           const char *title, void (*return_cb)(void)) {
  if (!qr_viewer_page_create_with_format(parent, FORMAT_NONE, content, title,
                                         return_cb))
    dialog_show_error_timeout("Could not display the QR code", return_cb, 0);
}

typedef struct {
  char *content;
  char *title;
} fullscreen_ctx_t;

static void fullscreen_close_cb(void) { qr_viewer_page_destroy(); }

static void fullscreen_clicked_cb(lv_event_t *e) {
  fullscreen_ctx_t *ctx = lv_event_get_user_data(e);
  if (s.screen)
    return;
  qr_viewer_page_create(lv_screen_active(), ctx->content, ctx->title,
                        fullscreen_close_cb);
}

static void fullscreen_delete_cb(lv_event_t *e) {
  fullscreen_ctx_t *ctx = lv_event_get_user_data(e);
  SECURE_FREE_STRING(ctx->content);
  free(ctx->title);
  free(ctx);
}

void qr_viewer_attach_fullscreen(lv_obj_t *obj, const char *content,
                                 const char *title) {
  if (!obj || !content)
    return;

  fullscreen_ctx_t *ctx = calloc(1, sizeof(*ctx));
  if (!ctx)
    return;
  ctx->content = strdup(content);
  ctx->title = title ? strdup(title) : NULL;
  if (!ctx->content) {
    free(ctx->title);
    free(ctx);
    return;
  }

  lv_obj_add_flag(obj, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_event_cb(obj, fullscreen_clicked_cb, LV_EVENT_CLICKED, ctx);
  lv_obj_add_event_cb(obj, fullscreen_delete_cb, LV_EVENT_DELETE, ctx);
}

void qr_viewer_page_show(void) { ui_show(s.screen); }

void qr_viewer_page_destroy(void) {
  session_cleanup_unregister(qr_viewer_page_destroy);
  if (s.animation_timer)
    lv_timer_del(s.animation_timer);
  if (s.message_timer)
    lv_timer_del(s.message_timer);
  if (s.controls_timer)
    lv_timer_del(s.controls_timer);
  free_view(s.view);
  SECURE_FREE_STRING(s.qr_content_copy);
  SECURE_FREE_BUFFER(s.bbqr_data, s.bbqr_data_len);
  if (s.screen)
    lv_obj_del(s.screen);
  secure_memzero(&s, sizeof(s));
}
