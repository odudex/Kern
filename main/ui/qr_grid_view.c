// Interactive QR Grid View — Standard, Region-Shaded, and Zoomed Pan/Drag

#include "qr_grid_view.h"
#include "../utils/secure_mem.h"
#include "input_helpers.h"
#include "qr_widget.h"
#include "theme_widgets.h"
#include <stdio.h>
#include <stdlib.h>

#define GRID_INTERVAL_DEFAULT 5
#define GRID_INTERVAL_21 7
#define SHADE_OPACITY LV_OPA_70

struct ui_qr_grid_view {
  lv_obj_t *parent;
  lv_obj_t *qr_container;
  lv_obj_t *qr_code;
  lv_obj_t *grid_overlay;
  lv_obj_t *shade_overlay;
  lv_obj_t **col_labels;
  lv_obj_t **row_labels;

  ui_qr_view_mode_t view_mode;
  bool shade_mode_active;
  int32_t qr_widget_size;
  int32_t qr_box_size;
  int32_t qr_pad_grid;
  int32_t qr_pad_plain;
  int32_t qr_pad_zoom;
  int region_index;
  int grid_divisions;

  /* Encoded QR module buffer shared across all three view modes */
  uint8_t *qr_buf;
  int modules;

  /* Zoomed-view overlays and drag state */
  lv_obj_t *zoom_col_strip;
  lv_obj_t *zoom_row_strip;
  lv_obj_t *zoom_grid_clip;
  lv_obj_t *zoom_grid_lines;
  /* Where the sliding sheet of gridlines sits when the region is centred */
  int32_t zoom_grid_origin;
  /* Grid viewport size once a drag opens it out to the whole cell */
  int32_t zoom_grid_open;
  /* Pixels the drawn region is currently slid by, 0 when it sits on centre */
  int32_t zoom_slide_x;
  int32_t zoom_slide_y;
};

static int get_grid_interval(int modules) {
  return (modules == 21) ? GRID_INTERVAL_21 : GRID_INTERVAL_DEFAULT;
}

// Region columns, which equals the number of rows: the grid is always square.
// False when there is no encoded QR to divide.
static bool get_grid_divisions(int modules, int *divisions) {
  if (modules <= 0)
    return false;

  int interval = get_grid_interval(modules);
  *divisions = (modules + interval - 1) / interval;
  return true;
}

static void render_current(ui_qr_grid_view_t *v);
static void render_zoom(ui_qr_grid_view_t *v);

/* ---------- Grid & Shade Overlays ---------- */

static void destroy_grid_overlay(ui_qr_grid_view_t *v) {
  if (v->grid_overlay) {
    lv_obj_del(v->grid_overlay);
    v->grid_overlay = NULL;
  }
  free(v->col_labels);
  v->col_labels = NULL;
  free(v->row_labels);
  v->row_labels = NULL;
  v->grid_divisions = 0;
}

static void update_grid_label_highlight(ui_qr_grid_view_t *v, int highlight_row,
                                        int highlight_col) {
  if (!v->col_labels || !v->row_labels || v->grid_divisions == 0)
    return;

  lv_color_t normal_color = highlight_color();
  lv_color_t active_color = lv_color_hex(0xFFFFFF);

  for (int i = 0; i < v->grid_divisions; i++) {
    if (v->col_labels[i])
      lv_obj_set_style_text_color(
          v->col_labels[i], (i == highlight_col) ? active_color : normal_color,
          0);
    if (v->row_labels[i])
      lv_obj_set_style_text_color(
          v->row_labels[i], (i == highlight_row) ? active_color : normal_color,
          0);
  }
}

static void destroy_shade_overlay(ui_qr_grid_view_t *v) {
  if (v->shade_overlay) {
    lv_obj_del(v->shade_overlay);
    v->shade_overlay = NULL;
  }
}

static void reset_shade_mode(ui_qr_grid_view_t *v) {
  update_grid_label_highlight(v, -1, -1);
  destroy_shade_overlay(v);
  v->shade_mode_active = false;
  v->region_index = 0;
}

static void add_shade_rect(ui_qr_grid_view_t *v, int32_t x, int32_t y,
                           int32_t w, int32_t h) {
  lv_obj_t *rect = lv_obj_create(v->shade_overlay);
  lv_obj_remove_style_all(rect);
  lv_obj_clear_flag(rect, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_set_pos(rect, x, y);
  lv_obj_set_size(rect, w, h);
  lv_obj_set_style_bg_color(rect, lv_color_hex(0x000000), 0);
  lv_obj_set_style_bg_opa(rect, SHADE_OPACITY, 0);
}

static void create_shade_overlay(ui_qr_grid_view_t *v) {
  destroy_shade_overlay(v);

  int divisions;
  if (!get_grid_divisions(v->modules, &divisions))
    return;
  int32_t scale = qr_module_scale(v->qr_code, v->modules);
  if (scale <= 0)
    return;

  int row = v->region_index / divisions;
  int col = v->region_index % divisions;

  int32_t content_size = v->modules * scale;
  int32_t margin = (v->qr_widget_size - content_size) / 2;
  int32_t cell_px = scale * get_grid_interval(v->modules);

  lv_obj_update_layout(v->qr_code);
  lv_area_t qr_coords, container_coords, content_coords;
  lv_obj_get_coords(v->qr_code, &qr_coords);
  lv_obj_get_coords(v->qr_container, &container_coords);
  lv_obj_get_coords(v->parent, &content_coords);

  int32_t qr_x = qr_coords.x1 - content_coords.x1 + margin;
  int32_t qr_y = qr_coords.y1 - content_coords.y1 + margin;
  int32_t cont_x = container_coords.x1 - content_coords.x1;
  int32_t cont_y = container_coords.y1 - content_coords.y1;
  int32_t cont_size = lv_obj_get_width(v->qr_container);

  int32_t win_x = qr_x + col * cell_px;
  int32_t win_y = qr_y + row * cell_px;
  int32_t win_w = cell_px;
  int32_t win_h = cell_px;

  if (win_x + win_w > qr_x + content_size)
    win_w = qr_x + content_size - win_x;
  if (win_y + win_h > qr_y + content_size)
    win_h = qr_y + content_size - win_y;

  v->shade_overlay = lv_obj_create(v->parent);
  lv_obj_remove_style_all(v->shade_overlay);
  lv_obj_set_size(v->shade_overlay, LV_PCT(100), LV_PCT(100));
  lv_obj_clear_flag(v->shade_overlay,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(v->shade_overlay, LV_OBJ_FLAG_IGNORE_LAYOUT);

  if (v->grid_overlay)
    lv_obj_move_foreground(v->grid_overlay);

  if (win_y > cont_y)
    add_shade_rect(v, cont_x, cont_y, cont_size, win_y - cont_y);

  int32_t bottom_y = win_y + win_h;
  if (bottom_y < cont_y + cont_size)
    add_shade_rect(v, cont_x, bottom_y, cont_size,
                   cont_y + cont_size - bottom_y);

  if (win_x > cont_x)
    add_shade_rect(v, cont_x, win_y, win_x - cont_x, win_h);

  int32_t right_x = win_x + win_w;
  if (right_x < cont_x + cont_size)
    add_shade_rect(v, right_x, win_y, cont_x + cont_size - right_x, win_h);

  v->shade_mode_active = true;
  update_grid_label_highlight(v, row, col);
}

static void create_grid_overlay(ui_qr_grid_view_t *v) {
  destroy_grid_overlay(v);

  int divisions;
  if (!get_grid_divisions(v->modules, &divisions))
    return;
  int32_t scale = qr_module_scale(v->qr_code, v->modules);
  if (scale <= 0)
    return;

  int32_t content_size = v->modules * scale;
  int32_t margin = (v->qr_widget_size - content_size) / 2;

  lv_obj_update_layout(v->qr_code);
  lv_area_t qr_coords, content_coords;
  lv_obj_get_coords(v->qr_code, &qr_coords);
  lv_obj_get_coords(v->parent, &content_coords);

  int32_t qr_x = qr_coords.x1 - content_coords.x1 + margin;
  int32_t qr_y = qr_coords.y1 - content_coords.y1 + margin;

  v->grid_overlay = lv_obj_create(v->parent);
  lv_obj_remove_style_all(v->grid_overlay);
  lv_obj_set_size(v->grid_overlay, LV_PCT(100), LV_PCT(100));
  lv_obj_clear_flag(v->grid_overlay,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(v->grid_overlay, LV_OBJ_FLAG_IGNORE_LAYOUT);

  lv_color_t color = highlight_color();
  int grid_interval = get_grid_interval(v->modules);
  int32_t cell_px = scale * grid_interval;
  int32_t label_pad = LV_MAX(theme_small_padding(), 2);

  v->grid_divisions = divisions;
  v->col_labels = calloc(divisions, sizeof(lv_obj_t *));
  v->row_labels = calloc(divisions, sizeof(lv_obj_t *));

  for (int c = 0; c <= divisions; c++) {
    int32_t mod =
        (c * grid_interval > v->modules) ? v->modules : c * grid_interval;
    int32_t x = qr_x + mod * scale;

    lv_obj_t *line = lv_obj_create(v->grid_overlay);
    lv_obj_remove_style_all(line);
    lv_obj_set_size(line, 2, content_size);
    lv_obj_set_pos(line, x - 1, qr_y);
    lv_obj_set_style_bg_color(line, color, 0);
    lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);

    if (c < divisions) {
      char txt[12];
      snprintf(txt, sizeof(txt), "%d", c + 1);
      lv_obj_t *lbl = lv_label_create(v->grid_overlay);
      lv_label_set_text(lbl, txt);
      lv_obj_set_style_text_color(lbl, color, 0);
      lv_obj_set_style_text_font(lbl, theme_font_small(), 0);
      lv_obj_update_layout(lbl);
      lv_obj_set_pos(lbl, x + (cell_px - lv_obj_get_width(lbl)) / 2,
                     qr_y - label_pad - lv_obj_get_height(lbl));
      if (v->col_labels)
        v->col_labels[c] = lbl;
    }
  }

  for (int r = 0; r <= divisions; r++) {
    int32_t mod =
        (r * grid_interval > v->modules) ? v->modules : r * grid_interval;
    int32_t y = qr_y + mod * scale;

    lv_obj_t *line = lv_obj_create(v->grid_overlay);
    lv_obj_remove_style_all(line);
    lv_obj_set_size(line, content_size, 2);
    lv_obj_set_pos(line, qr_x, y - 1);
    lv_obj_set_style_bg_color(line, color, 0);
    lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);

    if (r < divisions) {
      char txt[2] = {(char)('A' + r), '\0'};
      lv_obj_t *lbl = lv_label_create(v->grid_overlay);
      lv_label_set_text(lbl, txt);
      lv_obj_set_style_text_color(lbl, color, 0);
      lv_obj_set_style_text_font(lbl, theme_font_small(), 0);
      lv_obj_update_layout(lbl);
      lv_obj_set_pos(lbl, qr_x - label_pad - lv_obj_get_width(lbl),
                     y + (cell_px - lv_obj_get_height(lbl)) / 2);
      if (v->row_labels)
        v->row_labels[r] = lbl;
    }
  }
}

/* ---------- Zoomed Region Canvas ---------- */

static void destroy_zoom_overlays(ui_qr_grid_view_t *v) {
  if (v->zoom_grid_clip) {
    lv_obj_del(v->zoom_grid_clip);
    v->zoom_grid_clip = NULL;
    v->zoom_grid_lines = NULL;
  }
  if (v->zoom_col_strip) {
    lv_obj_del(v->zoom_col_strip);
    v->zoom_col_strip = NULL;
  }
  if (v->zoom_row_strip) {
    lv_obj_del(v->zoom_row_strip);
    v->zoom_row_strip = NULL;
  }
}

/* A strip holds one label per region: the current one and the neighbours,
 * parked a span away on each side. It clips whatever hangs outside the QR, so
 * sliding the labels brings the next one in as the current one leaves. */
static lv_obj_t *create_zoom_strip(ui_qr_grid_view_t *v, int32_t x, int32_t y,
                                   int32_t w, int32_t h) {
  lv_obj_t *strip = lv_obj_create(v->parent);
  lv_obj_remove_style_all(strip);
  lv_obj_set_pos(strip, x, y);
  lv_obj_set_size(strip, w, h);
  lv_obj_clear_flag(strip, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(strip, LV_OBJ_FLAG_IGNORE_LAYOUT);
  return strip;
}

static lv_obj_t *add_zoom_strip_label(lv_obj_t *strip, const char *txt) {
  lv_obj_t *lbl = lv_label_create(strip);
  lv_label_set_text(lbl, txt);
  lv_obj_set_style_text_color(lbl, highlight_color(), 0);
  lv_obj_set_style_text_font(lbl, theme_font_medium(), 0);
  lv_obj_update_layout(lbl);
  return lbl;
}

static void add_zoom_gridline(lv_obj_t *parent, int32_t x, int32_t y, int32_t w,
                              int32_t h) {
  lv_obj_t *line = lv_obj_create(parent);
  lv_obj_remove_style_all(line);
  lv_obj_set_pos(line, x, y);
  lv_obj_set_size(line, w, h);
  lv_obj_set_style_bg_color(line, highlight_color(), 0);
  lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);
}

/* Three regions of gridlines sit inside a clipped viewport that never moves.
 * At rest it ends with the current region's last module; dragging opens it out
 * to the whole cell, which is all the blit will draw into anyway. */
static void create_zoom_grid(ui_qr_grid_view_t *v, int interval, int32_t scale,
                             int32_t line_w, int32_t margin, int32_t qr_x,
                             int32_t qr_y, int32_t span_w, int32_t span_h) {
  int32_t sheet = 3 * interval * scale;
  int32_t span = interval * scale;
  int32_t line_head = line_w / 2;
  /* The border lines straddle the cell's edges, so the viewport carries half a
   * line on the near side and the other half on the far one. */
  int32_t line_tail = (line_w + 1) / 2;

  v->zoom_grid_open = span + line_head + line_tail;
  v->zoom_grid_clip = create_zoom_strip(
      v, qr_x + margin - line_head, qr_y + margin - line_head,
      span_w + line_head + line_tail, span_h + line_head + line_tail);

  v->zoom_grid_lines = lv_obj_create(v->zoom_grid_clip);
  lv_obj_remove_style_all(v->zoom_grid_lines);
  lv_obj_set_size(v->zoom_grid_lines, sheet, sheet);
  lv_obj_clear_flag(v->zoom_grid_lines,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);

  /* Its middle region covers the drawn one. */
  v->zoom_grid_origin = line_head - span;
  lv_obj_set_pos(v->zoom_grid_lines, v->zoom_grid_origin, v->zoom_grid_origin);

  for (int i = 0; i <= 3 * interval; i++) {
    add_zoom_gridline(v->zoom_grid_lines, i * scale - line_head, 0, line_w,
                      sheet);
    add_zoom_gridline(v->zoom_grid_lines, 0, i * scale - line_head, sheet,
                      line_w);
  }
}

/* Each strip is sized from the labels it ends up holding, so it is built at the
 * QR's own extent first and moved into its margin once they are measured. */
static void create_zoom_labels(ui_qr_grid_view_t *v, int row, int col,
                               int divisions, int32_t qr_x, int32_t qr_y,
                               int32_t qr_w, int32_t qr_h, int32_t span,
                               int32_t label_pad) {
  v->zoom_col_strip = create_zoom_strip(v, qr_x, qr_y, qr_w, 0);
  int32_t strip_h = 0;
  for (int k = -1; k <= 1; k++) {
    if (col + k < 0 || col + k >= divisions)
      continue;
    char txt[12];
    snprintf(txt, sizeof(txt), "%d", col + k + 1);
    lv_obj_t *lbl = add_zoom_strip_label(v->zoom_col_strip, txt);
    lv_obj_set_pos(lbl, k * span + (qr_w - lv_obj_get_width(lbl)) / 2, 0);
    strip_h = LV_MAX(strip_h, lv_obj_get_height(lbl));
  }
  lv_obj_set_pos(v->zoom_col_strip, qr_x, qr_y - label_pad - strip_h);
  lv_obj_set_height(v->zoom_col_strip, strip_h);

  v->zoom_row_strip = create_zoom_strip(v, qr_x, qr_y, qr_w, qr_h);
  int32_t strip_w = 0;
  for (int k = -1; k <= 1; k++) {
    if (row + k < 0 || row + k >= divisions)
      continue;
    char txt[2] = {(char)('A' + row + k), '\0'};
    lv_obj_t *lbl = add_zoom_strip_label(v->zoom_row_strip, txt);
    lv_obj_set_y(lbl, k * span + (qr_h - lv_obj_get_height(lbl)) / 2);
    strip_w = LV_MAX(strip_w, lv_obj_get_width(lbl));
  }
  /* Right-aligned against the QR, as the numbers are centred on it. */
  uint32_t letters = lv_obj_get_child_count(v->zoom_row_strip);
  for (uint32_t i = 0; i < letters; i++) {
    lv_obj_t *lbl = lv_obj_get_child(v->zoom_row_strip, i);
    lv_obj_set_x(lbl, strip_w - lv_obj_get_width(lbl));
  }
  lv_obj_set_pos(v->zoom_row_strip, qr_x - label_pad - strip_w, qr_y);
  lv_obj_set_width(v->zoom_row_strip, strip_w);
}

/* Only the axis being dragged moves: sliding sideways leaves the row letter
 * where it is, and the other way round. The grid follows both. */
static void slide_zoom_overlays(ui_qr_grid_view_t *v, int32_t ofs_x,
                                int32_t ofs_y) {
  if (v->zoom_grid_lines)
    lv_obj_set_pos(v->zoom_grid_lines, v->zoom_grid_origin + ofs_x,
                   v->zoom_grid_origin + ofs_y);

  if (v->zoom_col_strip) {
    uint32_t n = lv_obj_get_child_count(v->zoom_col_strip);
    for (uint32_t i = 0; i < n; i++)
      lv_obj_set_style_translate_x(lv_obj_get_child(v->zoom_col_strip, i),
                                   ofs_x, 0);
  }
  if (v->zoom_row_strip) {
    uint32_t n = lv_obj_get_child_count(v->zoom_row_strip);
    for (uint32_t i = 0; i < n; i++)
      lv_obj_set_style_translate_y(lv_obj_get_child(v->zoom_row_strip, i),
                                   ofs_y, 0);
  }
}

/* Draw the region cursor's cell, slid by (ofs_x, ofs_y) px. The blit gets one
 * region of margin on every side, so a slide brings the neighbours in and the
 * rest is clipped. */
static void draw_zoom_region(ui_qr_grid_view_t *v, int32_t ofs_x,
                             int32_t ofs_y) {
  int divisions;
  if (!v->qr_buf || !get_grid_divisions(v->modules, &divisions))
    return;

  int interval = get_grid_interval(v->modules);
  if (v->region_index < 0 || v->region_index >= divisions * divisions)
    v->region_index = 0;

  int x0 = (v->region_index % divisions) * interval;
  int y0 = (v->region_index / divisions) * interval;
  /* From the canvas, not the widget: a resize reaches the canvas first, and
   * this runs before the layout that would catch the widget up. */
  int32_t scale = qr_module_scale(v->qr_code, interval);

  /* cell == interval keeps a constant module size; edge regions leave blanks.
   * The neighbours ride along for a slide to bring in and are clipped to the
   * cell until one does. */
  qr_draw_region(v->qr_code, v->qr_buf, x0 - interval, y0 - interval,
                 3 * interval, 3 * interval, interval, ofs_x - interval * scale,
                 ofs_y - interval * scale);
}

/* How far the region may slide towards its neighbour: one region at most, and
 * nowhere at all at the edge, where there is no neighbour to bring in. */
static int32_t clamp_zoom_slide(ui_qr_grid_view_t *v, int32_t ofs,
                                bool horizontal) {
  int divisions;
  if (!get_grid_divisions(v->modules, &divisions))
    return 0;

  int interval = get_grid_interval(v->modules);
  int32_t span = qr_module_scale(v->qr_code, interval) * interval;
  int pos =
      horizontal ? v->region_index % divisions : v->region_index / divisions;

  /* Sliding the content towards negative brings in the region after it. */
  if (ofs < 0)
    return (pos + 1 < divisions) ? LV_MAX(ofs, -span) : 0;
  return (pos > 0) ? LV_MIN(ofs, span) : 0;
}

static void render_zoom(ui_qr_grid_view_t *v) {
  int divisions;
  if (!v->qr_buf || !get_grid_divisions(v->modules, &divisions))
    return;

  int interval = get_grid_interval(v->modules);
  int total = divisions * divisions;
  if (v->region_index < 0 || v->region_index >= total)
    v->region_index = 0;

  int row = v->region_index / divisions;
  int col = v->region_index % divisions;
  int x0 = col * interval;
  int y0 = row * interval;
  int w = LV_MIN(interval, v->modules - x0);
  int h = LV_MIN(interval, v->modules - y0);

  v->zoom_slide_x = 0;
  v->zoom_slide_y = 0;
  draw_zoom_region(v, 0, 0);

  destroy_zoom_overlays(v);
  lv_obj_update_layout(v->qr_code);
  lv_area_t qr_coords, content_coords;
  lv_obj_get_coords(v->qr_code, &qr_coords);
  lv_obj_get_coords(v->parent, &content_coords);
  int32_t qr_x = qr_coords.x1 - content_coords.x1;
  int32_t qr_y = qr_coords.y1 - content_coords.y1;
  int32_t qr_w = lv_obj_get_width(v->qr_code);
  int32_t qr_h = lv_obj_get_height(v->qr_code);
  int32_t label_pad = LV_MAX(theme_small_padding(), 2);

  /* Inter-cell grid; same scale/centering as qr_draw_region so lines land on
   * the module boundaries. */
  int32_t scale = qr_module_scale(v->qr_code, interval);
  int32_t margin = (qr_w - interval * scale) / 2;
  int32_t span_w = w * scale;
  int32_t span_h = h * scale;
  /* Two pixels minimum: a hairline reads as an artefact next to the modules on
   * boards whose zoomed cells land under 80 px. */
  int32_t line_w = LV_MAX(2, scale / 40);
  create_zoom_grid(v, interval, scale, line_w, margin, qr_x, qr_y, span_w,
                   span_h);
  create_zoom_labels(v, row, col, divisions, qr_x, qr_y, qr_w, qr_h,
                     interval * scale, label_pad);
}

/* ---------- Tap & Drag Gestures ---------- */

/* Move the region cursor one step per axis. Each axis moves on its own, so the
 * other one never follows: a step past the last column stays on its row. */
static void step_region(ui_qr_grid_view_t *v, int drow, int dcol) {
  int divisions;
  if (!get_grid_divisions(v->modules, &divisions))
    return;

  if (v->region_index < 0 || v->region_index >= divisions * divisions)
    v->region_index = 0;

  int row = v->region_index / divisions;
  int col = v->region_index % divisions;
  if (v->view_mode == UI_QR_VIEW_ZOOMED) {
    /* The drag brings the neighbour in under the finger, and past the last row
     * or column there is none to bring, so the zoomed view stops at the edge
     * instead of wrapping to the far side. */
    row = LV_CLAMP(0, row + drow, divisions - 1);
    col = LV_CLAMP(0, col + dcol, divisions - 1);
  } else {
    row = (row + drow + divisions) % divisions;
    col = (col + dcol + divisions) % divisions;
  }
  v->region_index = row * divisions + col;
}

static void qr_area_tap_cb(lv_event_t *e) {
  ui_qr_grid_view_t *v = lv_obj_get_user_data(lv_event_get_current_target(e));
  if (!v)
    return;

  if (v->view_mode == UI_QR_VIEW_REGIONS) {
    int divisions;
    if (!get_grid_divisions(v->modules, &divisions))
      return;
    int total_regions = divisions * divisions;

    if (!v->shade_mode_active) {
      v->region_index = 0;
      create_shade_overlay(v);
    } else {
      v->region_index++;
      if (v->region_index >= total_regions)
        reset_shade_mode(v);
      else
        create_shade_overlay(v);
    }
  } else if (v->view_mode == UI_QR_VIEW_ZOOMED) {
    v->region_index++; /* render_zoom() wraps past the last region to 0 */
    render_zoom(v);
  }
}

/* Dragging moves the grid under the finger: left brings in the next column, up
 * the next row. The zoomed view follows the finger the whole way, the others
 * step once the touch ends. */
static void qr_area_drag_cb(lv_obj_t *obj, int32_t dx, int32_t dy,
                            bool released) {
  ui_qr_grid_view_t *v = lv_obj_get_user_data(obj);
  if (!v)
    return;

  if (!released) {
    if (v->view_mode != UI_QR_VIEW_ZOOMED)
      return;

    bool horizontal = LV_ABS(dx) >= LV_ABS(dy);
    int32_t slide = clamp_zoom_slide(v, horizontal ? dx : dy, horizontal);
    int32_t slide_x = horizontal ? slide : 0;
    int32_t slide_y = horizontal ? 0 : slide;
    /* A held finger keeps reporting: only a moved one is worth redrawing. */
    if (slide_x == v->zoom_slide_x && slide_y == v->zoom_slide_y)
      return;
    /* Open the viewport to the whole cell so a neighbour can slide in: an edge
     * region rests on fewer modules than a cell holds. */
    if (v->zoom_slide_x == 0 && v->zoom_slide_y == 0 && v->zoom_grid_clip)
      lv_obj_set_size(v->zoom_grid_clip, v->zoom_grid_open, v->zoom_grid_open);
    v->zoom_slide_x = slide_x;
    v->zoom_slide_y = slide_y;

    slide_zoom_overlays(v, slide_x, slide_y);
    draw_zoom_region(v, slide_x, slide_y);
    return;
  }

  int drow = 0, dcol = 0;
  lv_dir_t dir;
  if (ui_drag_is_swipe(dx, dy, &dir)) {
    switch (dir) {
    case LV_DIR_LEFT:
      dcol = 1;
      break;
    case LV_DIR_RIGHT:
      dcol = -1;
      break;
    case LV_DIR_TOP:
      drow = 1;
      break;
    default:
      drow = -1;
      break;
    }
  }

  if (v->view_mode == UI_QR_VIEW_ZOOMED) {
    /* Both steps are no-ops for a drag that fell short, and the render lands
     * the region back on centre either way. */
    step_region(v, drow, dcol);
    render_zoom(v);
  } else if (v->view_mode == UI_QR_VIEW_REGIONS && (drow || dcol)) {
    /* First swipe opens the shade on region A1, like the first tap does. */
    if (v->shade_mode_active)
      step_region(v, drow, dcol);
    else
      v->region_index = 0;
    create_shade_overlay(v);
  }
}

/* ---------- Layout & Rendering ---------- */

static void apply_qr_sizing(ui_qr_grid_view_t *v) {
  if (!v->qr_container || !v->qr_code)
    return;
  int32_t pad = (v->view_mode == UI_QR_VIEW_REGIONS)  ? v->qr_pad_grid
                : (v->view_mode == UI_QR_VIEW_ZOOMED) ? v->qr_pad_zoom
                                                      : v->qr_pad_plain;
  int32_t size = v->qr_box_size - 2 * pad;
  if (size <= 0 || size == v->qr_widget_size)
    return;
  lv_obj_set_style_pad_all(v->qr_container, pad, 0);
  qr_resize(v->qr_code, size);
  v->qr_widget_size = size;
}

static void render_current(ui_qr_grid_view_t *v) {
  if (!v || !v->qr_code || !v->qr_buf || v->modules <= 0)
    return;

  if (v->view_mode == UI_QR_VIEW_ZOOMED) {
    reset_shade_mode(v);
    render_zoom(v);
    return;
  }

  destroy_zoom_overlays(v);
  qr_draw_region(v->qr_code, v->qr_buf, 0, 0, v->modules, v->modules,
                 v->modules, 0, 0);

  reset_shade_mode(v);
  if (v->view_mode == UI_QR_VIEW_REGIONS)
    create_grid_overlay(v);
}

/* ---------- Public API ---------- */

ui_qr_grid_view_t *ui_qr_grid_view_create(lv_obj_t *parent) {
  if (!parent)
    return NULL;

  ui_qr_grid_view_t *v = calloc(1, sizeof(*v));
  if (!v)
    return NULL;

  v->qr_buf = malloc(QR_CODE_BUF_LEN);
  if (!v->qr_buf) {
    free(v);
    return NULL;
  }

  v->parent = parent;
  v->view_mode = UI_QR_VIEW_STANDARD;

  int32_t avail_w = lv_obj_get_content_width(parent);
  int32_t avail_h = lv_obj_get_content_height(parent);
  int32_t container_size = LV_MIN(avail_w, avail_h);
  int32_t ctrl_gap = theme_small_padding();
  int32_t legend = LV_MAX(24, lv_font_get_line_height(theme_font_small()) +
                                  2 * LV_MAX(ctrl_gap, 2));

  // Grid mode reserves `legend` padding for the row/column labels; with the
  // grid hidden only a scanner quiet zone is needed, so the QR grows to fill
  // the reclaimed space and is easier to scan.
  v->qr_box_size = container_size;
  v->qr_pad_grid = legend;
  v->qr_pad_plain = LV_MIN(legend, theme_default_padding());
  // Zoomed view labels the region with the larger medium font; reserve enough
  // top/left padding for it to sit above/left of the magnified region.
  v->qr_pad_zoom = LV_MAX(legend, lv_font_get_line_height(theme_font_medium()) +
                                      2 * LV_MAX(ctrl_gap, 2));

  v->qr_container =
      theme_create_qr_container(parent, container_size, v->qr_pad_plain);
  lv_obj_set_user_data(v->qr_container, v);

  lv_obj_update_layout(v->qr_container);
  v->qr_widget_size = lv_obj_get_content_width(v->qr_container);

  v->qr_code = qr_create_optimal(v->qr_container, v->qr_widget_size, NULL);
  ui_enable_tap_drag(v->qr_container, qr_area_tap_cb, qr_area_drag_cb);

  return v;
}

void ui_qr_grid_view_set_mode(ui_qr_grid_view_t *view, ui_qr_view_mode_t mode) {
  if (!view || mode == view->view_mode)
    return;

  reset_shade_mode(view);
  destroy_grid_overlay(view);
  destroy_zoom_overlays(view);
  view->region_index = 0;

  view->view_mode = mode;
  apply_qr_sizing(view);
  render_current(view);
}

void ui_qr_grid_view_set_text(ui_qr_grid_view_t *view, const char *text) {
  if (!view || !view->qr_buf || !text)
    return;

  view->modules = qr_encode_optimal(text, view->qr_buf);
  view->region_index = 0;
  render_current(view);
}

void ui_qr_grid_view_set_binary(ui_qr_grid_view_t *view, const uint8_t *data,
                                size_t len) {
  if (!view || !view->qr_buf || !data || len == 0)
    return;

  view->modules = qr_encode_binary(data, len, view->qr_buf);
  view->region_index = 0;
  render_current(view);
}

void ui_qr_grid_view_destroy(ui_qr_grid_view_t *view) {
  if (!view)
    return;

  reset_shade_mode(view);
  destroy_grid_overlay(view);
  destroy_zoom_overlays(view);
  SECURE_FREE_BUFFER(view->qr_buf, QR_CODE_BUF_LEN);
  if (view->qr_container)
    lv_obj_del(view->qr_container);

  secure_memzero(view, sizeof(*view));
  free(view);
}
