// Mnemonic QR Code Backup Page

#include "mnemonic_qr.h"
#include "../../../core/base43.h"
#include "../../../core/key.h"
#include "../../../qr/seedqr.h"
#include "../../../ui/dialog.h"
#include "../../../ui/input_helpers.h"
#include "../../../ui/qr_widget.h"
#include "../../../ui/theme_widgets.h"
#include "../../../utils/secure_mem.h"
#include "../../../utils/session_cleanup.h"
#include "../../shared/kef_encrypt_page.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>

#define GRID_INTERVAL_DEFAULT 5
#define GRID_INTERVAL_21 7
#define SHADE_OPACITY LV_OPA_70
#define PORTRAIT_CONTROL_WIDTH_PCT 70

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

typedef enum {
  QR_TYPE_PLAINTEXT = 0,
  QR_TYPE_SEEDQR = 1,
  QR_TYPE_COMPACT_SEEDQR = 2,
  QR_TYPE_ENCRYPTED = 3
} qr_type_t;

typedef enum {
  VIEW_STANDARD = 0,
  VIEW_REGIONS = 1,
  VIEW_ZOOMED = 2
} view_mode_t;

static struct {
  lv_obj_t *screen;
  lv_obj_t *back_button;
  lv_obj_t *qr_type_dropdown;
  lv_obj_t *view_dropdown;
  lv_obj_t *qr_code;
  lv_obj_t *qr_container;
  lv_obj_t *grid_overlay;
  lv_obj_t *content_area;
  lv_obj_t *shade_overlay;
  lv_obj_t **col_labels;
  lv_obj_t **row_labels;
  void (*return_callback)(void);

  char *mnemonic_data;
  char *seedqr_data;
  unsigned char *compact_seedqr_data;
  size_t compact_seedqr_len;
  char *encrypted_qr_data;

  qr_type_t current_qr_type;
  qr_type_t previous_qr_type;
  view_mode_t view_mode;
  bool shade_mode_active;
  int32_t qr_widget_size;
  int32_t qr_box_size;
  int32_t qr_pad_grid;
  int32_t qr_pad_plain;
  int32_t qr_pad_zoom;
  int shade_region_index; /* doubles as the zoomed-region cursor */
  int grid_divisions;
  qr_encode_result_t last_qr_result;

  /* Zoomed-view state: QR encoded once into zoom_qr_buf, regions drawn from it
   */
  uint8_t *zoom_qr_buf;
  int zoom_modules;
  qr_type_t zoom_buf_type;
  bool zoom_buf_valid;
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
} s;

/* Forward declarations */
static void update_qr_code(void);
static void render_zoom(void);
static void draw_zoom_region(int32_t ofs_x, int32_t ofs_y);
static int32_t clamp_zoom_slide(int32_t ofs, bool horizontal);
static int ensure_zoom_encoded(void);
static void destroy_zoom_overlays(void);
static void slide_zoom_overlays(int32_t ofs_x, int32_t ofs_y);

static void back_cb(lv_event_t *e) {
  (void)e;
  if (s.return_callback)
    s.return_callback();
}

static void destroy_grid_overlay(void) {
  if (s.grid_overlay) {
    lv_obj_del(s.grid_overlay);
    s.grid_overlay = NULL;
  }
  free(s.col_labels);
  s.col_labels = NULL;
  free(s.row_labels);
  s.row_labels = NULL;
  s.grid_divisions = 0;
}

static void update_grid_label_highlight(int highlight_row, int highlight_col) {
  if (!s.col_labels || !s.row_labels || s.grid_divisions == 0)
    return;

  lv_color_t normal_color = highlight_color();
  lv_color_t active_color = lv_color_hex(0xFFFFFF);

  for (int i = 0; i < s.grid_divisions; i++) {
    if (s.col_labels[i])
      lv_obj_set_style_text_color(
          s.col_labels[i], (i == highlight_col) ? active_color : normal_color,
          0);
    if (s.row_labels[i])
      lv_obj_set_style_text_color(
          s.row_labels[i], (i == highlight_row) ? active_color : normal_color,
          0);
  }
}

static void destroy_shade_overlay(void) {
  if (s.shade_overlay) {
    lv_obj_del(s.shade_overlay);
    s.shade_overlay = NULL;
  }
}

static void reset_shade_mode(void) {
  update_grid_label_highlight(-1, -1);
  destroy_shade_overlay();
  s.shade_mode_active = false;
  s.shade_region_index = 0;
}

static void add_shade_rect(int32_t x, int32_t y, int32_t w, int32_t h) {
  lv_obj_t *rect = lv_obj_create(s.shade_overlay);
  lv_obj_remove_style_all(rect);
  lv_obj_clear_flag(rect, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_set_pos(rect, x, y);
  lv_obj_set_size(rect, w, h);
  lv_obj_set_style_bg_color(rect, lv_color_hex(0x000000), 0);
  lv_obj_set_style_bg_opa(rect, SHADE_OPACITY, 0);
}

static void create_shade_overlay(void) {
  destroy_shade_overlay();

  int modules = s.last_qr_result.modules;
  int32_t scale = s.last_qr_result.scale;
  int divisions;
  if (scale == 0 || !get_grid_divisions(modules, &divisions))
    return;

  int row = s.shade_region_index / divisions;
  int col = s.shade_region_index % divisions;

  int32_t content_size = modules * scale;
  int32_t margin = (s.qr_widget_size - content_size) / 2;
  int32_t cell_px = scale * get_grid_interval(modules);

  lv_obj_update_layout(s.qr_code);
  lv_area_t qr_coords, container_coords, content_coords;
  lv_obj_get_coords(s.qr_code, &qr_coords);
  lv_obj_get_coords(s.qr_container, &container_coords);
  lv_obj_get_coords(s.content_area, &content_coords);

  int32_t qr_x = qr_coords.x1 - content_coords.x1 + margin;
  int32_t qr_y = qr_coords.y1 - content_coords.y1 + margin;
  int32_t cont_x = container_coords.x1 - content_coords.x1;
  int32_t cont_y = container_coords.y1 - content_coords.y1;
  int32_t cont_size = lv_obj_get_width(s.qr_container);

  int32_t win_x = qr_x + col * cell_px;
  int32_t win_y = qr_y + row * cell_px;
  int32_t win_w = cell_px;
  int32_t win_h = cell_px;

  if (win_x + win_w > qr_x + content_size)
    win_w = qr_x + content_size - win_x;
  if (win_y + win_h > qr_y + content_size)
    win_h = qr_y + content_size - win_y;

  s.shade_overlay = lv_obj_create(s.content_area);
  lv_obj_remove_style_all(s.shade_overlay);
  lv_obj_set_size(s.shade_overlay, LV_PCT(100), LV_PCT(100));
  lv_obj_clear_flag(s.shade_overlay,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(s.shade_overlay, LV_OBJ_FLAG_IGNORE_LAYOUT);

  if (s.grid_overlay)
    lv_obj_move_foreground(s.grid_overlay);

  if (win_y > cont_y)
    add_shade_rect(cont_x, cont_y, cont_size, win_y - cont_y);

  int32_t bottom_y = win_y + win_h;
  if (bottom_y < cont_y + cont_size)
    add_shade_rect(cont_x, bottom_y, cont_size, cont_y + cont_size - bottom_y);

  if (win_x > cont_x)
    add_shade_rect(cont_x, win_y, win_x - cont_x, win_h);

  int32_t right_x = win_x + win_w;
  if (right_x < cont_x + cont_size)
    add_shade_rect(right_x, win_y, cont_x + cont_size - right_x, win_h);

  s.shade_mode_active = true;
  update_grid_label_highlight(row, col);
}

/* Move the region cursor one step per axis. Each axis moves on its own, so the
 * other one never follows: a step past the last column stays on its row. */
static void step_region(int drow, int dcol) {
  /* Zoomed mode draws from its own encode, the other views from the widget's
   * last one. */
  int modules = (s.view_mode == VIEW_ZOOMED) ? ensure_zoom_encoded()
                                             : s.last_qr_result.modules;
  int divisions;
  if (!get_grid_divisions(modules, &divisions))
    return;

  /* The cursor outlives a QR type change, which can shrink the grid. */
  if (s.shade_region_index < 0 || s.shade_region_index >= divisions * divisions)
    s.shade_region_index = 0;

  int row = s.shade_region_index / divisions;
  int col = s.shade_region_index % divisions;
  if (s.view_mode == VIEW_ZOOMED) {
    /* The drag brings the neighbour in under the finger, and past the last row
     * or column there is none to bring, so the zoomed view stops at the edge
     * instead of wrapping to the far side. */
    row = LV_CLAMP(0, row + drow, divisions - 1);
    col = LV_CLAMP(0, col + dcol, divisions - 1);
  } else {
    row = (row + drow + divisions) % divisions;
    col = (col + dcol + divisions) % divisions;
  }
  s.shade_region_index = row * divisions + col;
}

static void qr_area_tap_cb(lv_event_t *e) {
  (void)e;

  if (s.view_mode == VIEW_REGIONS) {
    int divisions;
    if (!get_grid_divisions(s.last_qr_result.modules, &divisions))
      return;
    int total_regions = divisions * divisions;

    if (!s.shade_mode_active) {
      s.shade_region_index = 0;
      create_shade_overlay();
    } else {
      s.shade_region_index++;
      if (s.shade_region_index >= total_regions)
        reset_shade_mode();
      else
        create_shade_overlay();
    }
  } else if (s.view_mode == VIEW_ZOOMED) {
    s.shade_region_index++; /* render_zoom() wraps past the last region to 0 */
    render_zoom();
  }
}

/* Dragging moves the grid under the finger: left brings in the next column, up
 * the next row. The zoomed view follows the finger the whole way, the others
 * step once the touch ends. */
static void qr_area_drag_cb(int32_t dx, int32_t dy, bool released) {
  if (!released) {
    if (s.view_mode != VIEW_ZOOMED)
      return;

    bool horizontal = LV_ABS(dx) >= LV_ABS(dy);
    int32_t slide = clamp_zoom_slide(horizontal ? dx : dy, horizontal);
    int32_t slide_x = horizontal ? slide : 0;
    int32_t slide_y = horizontal ? 0 : slide;
    /* A held finger keeps reporting: only a moved one is worth redrawing. */
    if (slide_x == s.zoom_slide_x && slide_y == s.zoom_slide_y)
      return;
    /* Open the viewport to the whole cell so a neighbour can slide in: an edge
     * region rests on fewer modules than a cell holds. */
    if (s.zoom_slide_x == 0 && s.zoom_slide_y == 0 && s.zoom_grid_clip)
      lv_obj_set_size(s.zoom_grid_clip, s.zoom_grid_open, s.zoom_grid_open);
    s.zoom_slide_x = slide_x;
    s.zoom_slide_y = slide_y;

    slide_zoom_overlays(slide_x, slide_y);
    draw_zoom_region(slide_x, slide_y);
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

  if (s.view_mode == VIEW_ZOOMED) {
    /* Both steps are no-ops for a drag that fell short, and the render lands
     * the region back on centre either way. */
    step_region(drow, dcol);
    render_zoom();
  } else if (s.view_mode == VIEW_REGIONS && (drow || dcol)) {
    /* First swipe opens the shade on region A1, like the first tap does. */
    if (s.shade_mode_active)
      step_region(drow, dcol);
    else
      s.shade_region_index = 0;
    create_shade_overlay();
  }
}

static void create_grid_overlay(void) {
  destroy_grid_overlay();

  int modules = s.last_qr_result.modules;
  int32_t scale = s.last_qr_result.scale;
  int divisions;
  if (scale == 0 || !get_grid_divisions(modules, &divisions))
    return;

  int32_t content_size = modules * scale;
  int32_t margin = (s.qr_widget_size - content_size) / 2;

  lv_obj_update_layout(s.qr_code);
  lv_area_t qr_coords, content_coords;
  lv_obj_get_coords(s.qr_code, &qr_coords);
  lv_obj_get_coords(s.content_area, &content_coords);

  int32_t qr_x = qr_coords.x1 - content_coords.x1 + margin;
  int32_t qr_y = qr_coords.y1 - content_coords.y1 + margin;

  s.grid_overlay = lv_obj_create(s.content_area);
  lv_obj_remove_style_all(s.grid_overlay);
  lv_obj_set_size(s.grid_overlay, LV_PCT(100), LV_PCT(100));
  lv_obj_clear_flag(s.grid_overlay,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_flag(s.grid_overlay, LV_OBJ_FLAG_IGNORE_LAYOUT);

  lv_color_t color = highlight_color();
  int grid_interval = get_grid_interval(modules);
  int32_t cell_px = scale * grid_interval;
  int32_t label_pad = LV_MAX(theme_small_padding(), 2);

  s.grid_divisions = divisions;
  s.col_labels = calloc(divisions, sizeof(lv_obj_t *));
  s.row_labels = calloc(divisions, sizeof(lv_obj_t *));

  for (int c = 0; c <= divisions; c++) {
    int32_t mod = (c * grid_interval > modules) ? modules : c * grid_interval;
    int32_t x = qr_x + mod * scale;

    lv_obj_t *line = lv_obj_create(s.grid_overlay);
    lv_obj_remove_style_all(line);
    lv_obj_set_size(line, 2, content_size);
    lv_obj_set_pos(line, x - 1, qr_y);
    lv_obj_set_style_bg_color(line, color, 0);
    lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);

    if (c < divisions) {
      char txt[12];
      snprintf(txt, sizeof(txt), "%d", c + 1);
      lv_obj_t *lbl = lv_label_create(s.grid_overlay);
      lv_label_set_text(lbl, txt);
      lv_obj_set_style_text_color(lbl, color, 0);
      lv_obj_set_style_text_font(lbl, theme_font_small(), 0);
      lv_obj_update_layout(lbl);
      lv_obj_set_pos(lbl, x + (cell_px - lv_obj_get_width(lbl)) / 2,
                     qr_y - label_pad - lv_obj_get_height(lbl));
      if (s.col_labels)
        s.col_labels[c] = lbl;
    }
  }

  for (int r = 0; r <= divisions; r++) {
    int32_t mod = (r * grid_interval > modules) ? modules : r * grid_interval;
    int32_t y = qr_y + mod * scale;

    lv_obj_t *line = lv_obj_create(s.grid_overlay);
    lv_obj_remove_style_all(line);
    lv_obj_set_size(line, content_size, 2);
    lv_obj_set_pos(line, qr_x, y - 1);
    lv_obj_set_style_bg_color(line, color, 0);
    lv_obj_set_style_bg_opa(line, LV_OPA_COVER, 0);

    if (r < divisions) {
      char txt[2] = {(char)('A' + r), '\0'};
      lv_obj_t *lbl = lv_label_create(s.grid_overlay);
      lv_label_set_text(lbl, txt);
      lv_obj_set_style_text_color(lbl, color, 0);
      lv_obj_set_style_text_font(lbl, theme_font_small(), 0);
      lv_obj_update_layout(lbl);
      lv_obj_set_pos(lbl, qr_x - label_pad - lv_obj_get_width(lbl),
                     y + (cell_px - lv_obj_get_height(lbl)) / 2);
      if (s.row_labels)
        s.row_labels[r] = lbl;
    }
  }
}

static void apply_qr_sizing(void) {
  if (!s.qr_container || !s.qr_code)
    return;
  int32_t pad = (s.view_mode == VIEW_REGIONS)  ? s.qr_pad_grid
                : (s.view_mode == VIEW_ZOOMED) ? s.qr_pad_zoom
                                               : s.qr_pad_plain;
  int32_t size = s.qr_box_size - 2 * pad;
  if (size <= 0 || size == s.qr_widget_size)
    return;
  lv_obj_set_style_pad_all(s.qr_container, pad, 0);
  qr_resize(s.qr_code, size);
  s.qr_widget_size = size;
}

static void view_mode_cb(lv_event_t *e) {
  view_mode_t new_mode =
      (view_mode_t)lv_dropdown_get_selected(lv_event_get_target(e));
  if (new_mode == s.view_mode)
    return;

  reset_shade_mode();
  destroy_grid_overlay();
  destroy_zoom_overlays();
  s.shade_region_index = 0; /* fresh region cursor for grid/zoom */

  s.view_mode = new_mode;
  apply_qr_sizing();
  update_qr_code();
}

/* ---------- Encrypted QR flow (via kef_encrypt_page) ---------- */

static void encrypt_return_cb(void) {
  kef_encrypt_page_destroy();
  s.current_qr_type = s.previous_qr_type;
  lv_dropdown_set_selected(s.qr_type_dropdown, (uint32_t)s.current_qr_type);
}

static void encrypt_success_cb(const char *id, const uint8_t *envelope,
                               size_t len) {
  (void)id;
  char *b43 = NULL;
  size_t b43_len = 0;
  if (!base43_encode(envelope, len, &b43, &b43_len)) {
    kef_encrypt_page_destroy();
    dialog_show_error_timeout("Encoding failed", NULL, 0);
    s.current_qr_type = s.previous_qr_type;
    lv_dropdown_set_selected(s.qr_type_dropdown, (uint32_t)s.current_qr_type);
    return;
  }

  kef_encrypt_page_destroy();
  SECURE_FREE_STRING(s.encrypted_qr_data);
  s.encrypted_qr_data = b43;

  s.current_qr_type = QR_TYPE_ENCRYPTED;
  lv_dropdown_set_selected(s.qr_type_dropdown, 3);
  /* Same type but fresh data (new GCM IV): force the zoom cache to re-encode.
   */
  s.zoom_buf_valid = false;
  s.shade_region_index = 0;
  update_qr_code();
}

static void start_encrypted_flow(void) {
  s.previous_qr_type = s.current_qr_type;

  if (!s.compact_seedqr_data || s.compact_seedqr_len == 0) {
    dialog_show_error_timeout("No data to encrypt", NULL, 0);
    return;
  }

  kef_encrypt_page_create(lv_screen_active(), encrypt_return_cb,
                          encrypt_success_cb, s.compact_seedqr_data,
                          s.compact_seedqr_len, NULL, true);
}

static void destroy_zoom_overlays(void) {
  if (s.zoom_grid_clip) {
    lv_obj_del(s.zoom_grid_clip);
    s.zoom_grid_clip = NULL;
    s.zoom_grid_lines = NULL;
  }
  if (s.zoom_col_strip) {
    lv_obj_del(s.zoom_col_strip);
    s.zoom_col_strip = NULL;
  }
  if (s.zoom_row_strip) {
    lv_obj_del(s.zoom_row_strip);
    s.zoom_row_strip = NULL;
  }
}

/* Encode the current QR into zoom_qr_buf, cached by type. Returns module count.
 */
static int ensure_zoom_encoded(void) {
  if (!s.zoom_qr_buf)
    return 0;
  if (s.zoom_buf_valid && s.zoom_modules > 0 &&
      s.zoom_buf_type == s.current_qr_type)
    return s.zoom_modules;

  int modules = 0;
  if (s.current_qr_type == QR_TYPE_COMPACT_SEEDQR) {
    if (s.compact_seedqr_data && s.compact_seedqr_len > 0)
      modules = qr_encode_binary(s.compact_seedqr_data, s.compact_seedqr_len,
                                 s.zoom_qr_buf);
  } else if (s.current_qr_type == QR_TYPE_ENCRYPTED) {
    if (s.encrypted_qr_data)
      modules = qr_encode_optimal(s.encrypted_qr_data, s.zoom_qr_buf);
  } else {
    const char *data = (s.current_qr_type == QR_TYPE_PLAINTEXT)
                           ? s.mnemonic_data
                       : (s.current_qr_type == QR_TYPE_SEEDQR) ? s.seedqr_data
                                                               : NULL;
    if (data)
      modules = qr_encode_optimal(data, s.zoom_qr_buf);
  }

  s.zoom_modules = modules;
  s.zoom_buf_valid = modules > 0;
  s.zoom_buf_type = s.current_qr_type;
  return modules;
}

/* A strip holds one label per region: the current one and the neighbours,
 * parked a span away on each side. It clips whatever hangs outside the QR, so
 * sliding the labels brings the next one in as the current one leaves. */
static lv_obj_t *create_zoom_strip(int32_t x, int32_t y, int32_t w, int32_t h) {
  lv_obj_t *strip = lv_obj_create(s.content_area);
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
static void create_zoom_grid(int interval, int32_t scale, int32_t line_w,
                             int32_t margin, int32_t qr_x, int32_t qr_y,
                             int32_t span_w, int32_t span_h) {
  int32_t sheet = 3 * interval * scale;
  int32_t span = interval * scale;
  int32_t line_head = line_w / 2;
  /* The border lines straddle the cell's edges, so the viewport carries half a
   * line on the near side and the other half on the far one. */
  int32_t line_tail = (line_w + 1) / 2;

  s.zoom_grid_open = span + line_head + line_tail;
  s.zoom_grid_clip = create_zoom_strip(
      qr_x + margin - line_head, qr_y + margin - line_head,
      span_w + line_head + line_tail, span_h + line_head + line_tail);

  s.zoom_grid_lines = lv_obj_create(s.zoom_grid_clip);
  lv_obj_remove_style_all(s.zoom_grid_lines);
  lv_obj_set_size(s.zoom_grid_lines, sheet, sheet);
  lv_obj_clear_flag(s.zoom_grid_lines,
                    LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);

  /* Its middle region covers the drawn one. */
  s.zoom_grid_origin = line_head - span;
  lv_obj_set_pos(s.zoom_grid_lines, s.zoom_grid_origin, s.zoom_grid_origin);

  for (int i = 0; i <= 3 * interval; i++) {
    add_zoom_gridline(s.zoom_grid_lines, i * scale - line_head, 0, line_w,
                      sheet);
    add_zoom_gridline(s.zoom_grid_lines, 0, i * scale - line_head, sheet,
                      line_w);
  }
}

/* Each strip is sized from the labels it ends up holding, so it is built at the
 * QR's own extent first and moved into its margin once they are measured. */
static void create_zoom_labels(int row, int col, int divisions, int32_t qr_x,
                               int32_t qr_y, int32_t qr_w, int32_t qr_h,
                               int32_t span, int32_t label_pad) {
  s.zoom_col_strip = create_zoom_strip(qr_x, qr_y, qr_w, 0);
  int32_t strip_h = 0;
  for (int k = -1; k <= 1; k++) {
    if (col + k < 0 || col + k >= divisions)
      continue;
    char txt[12];
    snprintf(txt, sizeof(txt), "%d", col + k + 1);
    lv_obj_t *lbl = add_zoom_strip_label(s.zoom_col_strip, txt);
    lv_obj_set_pos(lbl, k * span + (qr_w - lv_obj_get_width(lbl)) / 2, 0);
    strip_h = LV_MAX(strip_h, lv_obj_get_height(lbl));
  }
  lv_obj_set_pos(s.zoom_col_strip, qr_x, qr_y - label_pad - strip_h);
  lv_obj_set_height(s.zoom_col_strip, strip_h);

  s.zoom_row_strip = create_zoom_strip(qr_x, qr_y, qr_w, qr_h);
  int32_t strip_w = 0;
  for (int k = -1; k <= 1; k++) {
    if (row + k < 0 || row + k >= divisions)
      continue;
    char txt[2] = {(char)('A' + row + k), '\0'};
    lv_obj_t *lbl = add_zoom_strip_label(s.zoom_row_strip, txt);
    lv_obj_set_y(lbl, k * span + (qr_h - lv_obj_get_height(lbl)) / 2);
    strip_w = LV_MAX(strip_w, lv_obj_get_width(lbl));
  }
  /* Right-aligned against the QR, as the numbers are centred on it. */
  uint32_t letters = lv_obj_get_child_count(s.zoom_row_strip);
  for (uint32_t i = 0; i < letters; i++) {
    lv_obj_t *lbl = lv_obj_get_child(s.zoom_row_strip, i);
    lv_obj_set_x(lbl, strip_w - lv_obj_get_width(lbl));
  }
  lv_obj_set_pos(s.zoom_row_strip, qr_x - label_pad - strip_w, qr_y);
  lv_obj_set_width(s.zoom_row_strip, strip_w);
}

/* Only the axis being dragged moves: sliding sideways leaves the row letter
 * where it is, and the other way round. The grid follows both. */
static void slide_zoom_overlays(int32_t ofs_x, int32_t ofs_y) {
  if (s.zoom_grid_lines)
    lv_obj_set_pos(s.zoom_grid_lines, s.zoom_grid_origin + ofs_x,
                   s.zoom_grid_origin + ofs_y);

  if (s.zoom_col_strip) {
    uint32_t n = lv_obj_get_child_count(s.zoom_col_strip);
    for (uint32_t i = 0; i < n; i++)
      lv_obj_set_style_translate_x(lv_obj_get_child(s.zoom_col_strip, i), ofs_x,
                                   0);
  }
  if (s.zoom_row_strip) {
    uint32_t n = lv_obj_get_child_count(s.zoom_row_strip);
    for (uint32_t i = 0; i < n; i++)
      lv_obj_set_style_translate_y(lv_obj_get_child(s.zoom_row_strip, i), ofs_y,
                                   0);
  }
}

/* Draw the region cursor's cell, slid by (ofs_x, ofs_y) px. The blit gets one
 * region of margin on every side, so a slide brings the neighbours in and the
 * rest is clipped. */
static void draw_zoom_region(int32_t ofs_x, int32_t ofs_y) {
  int modules = ensure_zoom_encoded();
  int divisions;
  if (!get_grid_divisions(modules, &divisions))
    return;

  int interval = get_grid_interval(modules);
  if (s.shade_region_index < 0 || s.shade_region_index >= divisions * divisions)
    s.shade_region_index = 0;

  int x0 = (s.shade_region_index % divisions) * interval;
  int y0 = (s.shade_region_index / divisions) * interval;
  /* From the canvas, not the widget: a resize reaches the canvas first, and
   * this runs before the layout that would catch the widget up. */
  int32_t scale = qr_module_scale(s.qr_code, interval);

  /* cell == interval keeps a constant module size; edge regions leave blanks.
   * The neighbours ride along for a slide to bring in and are clipped to the
   * cell until one does. */
  qr_draw_region(s.qr_code, s.zoom_qr_buf, x0 - interval, y0 - interval,
                 3 * interval, 3 * interval, interval, ofs_x - interval * scale,
                 ofs_y - interval * scale);
}

/* How far the region may slide towards its neighbour: one region at most, and
 * nowhere at all at the edge, where there is no neighbour to bring in. */
static int32_t clamp_zoom_slide(int32_t ofs, bool horizontal) {
  int modules = ensure_zoom_encoded();
  int divisions;
  if (!get_grid_divisions(modules, &divisions))
    return 0;

  int interval = get_grid_interval(modules);
  int32_t span = qr_module_scale(s.qr_code, interval) * interval;
  int pos = horizontal ? s.shade_region_index % divisions
                       : s.shade_region_index / divisions;

  /* Sliding the content towards negative brings in the region after it. */
  if (ofs < 0)
    return (pos + 1 < divisions) ? LV_MAX(ofs, -span) : 0;
  return (pos > 0) ? LV_MIN(ofs, span) : 0;
}

static void render_zoom(void) {
  int modules = ensure_zoom_encoded();
  int divisions;
  if (!get_grid_divisions(modules, &divisions))
    return;

  int interval = get_grid_interval(modules);
  int total = divisions * divisions;
  if (s.shade_region_index < 0 || s.shade_region_index >= total)
    s.shade_region_index = 0;

  int row = s.shade_region_index / divisions;
  int col = s.shade_region_index % divisions;
  int x0 = col * interval;
  int y0 = row * interval;
  int w = LV_MIN(interval, modules - x0);
  int h = LV_MIN(interval, modules - y0);

  s.zoom_slide_x = 0;
  s.zoom_slide_y = 0;
  draw_zoom_region(0, 0);

  destroy_zoom_overlays();
  lv_obj_update_layout(s.qr_code);
  lv_area_t qr_coords, content_coords;
  lv_obj_get_coords(s.qr_code, &qr_coords);
  lv_obj_get_coords(s.content_area, &content_coords);
  int32_t qr_x = qr_coords.x1 - content_coords.x1;
  int32_t qr_y = qr_coords.y1 - content_coords.y1;
  int32_t qr_w = lv_obj_get_width(s.qr_code);
  int32_t qr_h = lv_obj_get_height(s.qr_code);
  int32_t label_pad = LV_MAX(theme_small_padding(), 2);

  /* Inter-cell grid; same scale/centering as qr_draw_region so lines land on
   * the module boundaries. */
  int32_t scale = qr_module_scale(s.qr_code, interval);
  int32_t margin = (qr_w - interval * scale) / 2;
  int32_t span_w = w * scale;
  int32_t span_h = h * scale;
  /* Two pixels minimum: a hairline reads as an artefact next to the modules on
   * boards whose zoomed cells land under 80 px. */
  int32_t line_w = LV_MAX(2, scale / 40);
  create_zoom_grid(interval, scale, line_w, margin, qr_x, qr_y, span_w, span_h);
  create_zoom_labels(row, col, divisions, qr_x, qr_y, qr_w, qr_h,
                     interval * scale, label_pad);
}

static void update_qr_code(void) {
  if (!s.qr_code)
    return;

  if (s.view_mode == VIEW_ZOOMED) {
    reset_shade_mode();
    render_zoom();
    return;
  }

  destroy_zoom_overlays();
  if (s.current_qr_type == QR_TYPE_COMPACT_SEEDQR) {
    if (s.compact_seedqr_data && s.compact_seedqr_len > 0)
      qr_update_binary(s.qr_code, s.compact_seedqr_data, s.compact_seedqr_len,
                       &s.last_qr_result);
  } else if (s.current_qr_type == QR_TYPE_ENCRYPTED) {
    if (s.encrypted_qr_data)
      qr_update_optimal(s.qr_code, s.encrypted_qr_data, &s.last_qr_result);
  } else {
    const char *data = (s.current_qr_type == QR_TYPE_PLAINTEXT)
                           ? s.mnemonic_data
                       : (s.current_qr_type == QR_TYPE_SEEDQR) ? s.seedqr_data
                                                               : NULL;
    if (data)
      qr_update_optimal(s.qr_code, data, &s.last_qr_result);
  }

  reset_shade_mode();
  if (s.view_mode == VIEW_REGIONS)
    create_grid_overlay();
}

static void dropdown_cb(lv_event_t *e) {
  uint32_t sel = lv_dropdown_get_selected(lv_event_get_target(e));
  if (sel == 3) {
    /* Encrypted: always trigger fresh flow (new GCM IV each time) */
    start_encrypted_flow();
    return;
  }
  qr_type_t new_type = (sel == 0)   ? QR_TYPE_PLAINTEXT
                       : (sel == 1) ? QR_TYPE_SEEDQR
                                    : QR_TYPE_COMPACT_SEEDQR;
  if (new_type != s.current_qr_type) {
    s.current_qr_type = new_type;
    s.shade_region_index = 0; /* region cursor invalid for the new QR */
    update_qr_code();
  }
}

void mnemonic_qr_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(mnemonic_qr_page_destroy);
  if (!parent || !key_is_loaded())
    return;

  secure_memzero(&s, sizeof(s));
  s.return_callback = return_cb;

  if (!key_get_mnemonic(&s.mnemonic_data) || !s.mnemonic_data) {
    dialog_show_error_timeout("Not enough internal RAM for mnemonic", return_cb,
                              0);
    return;
  }

  s.seedqr_data = mnemonic_to_seedqr(s.mnemonic_data);
  s.compact_seedqr_data =
      mnemonic_to_compact_seedqr(s.mnemonic_data, &s.compact_seedqr_len);
  if (!s.seedqr_data || !s.compact_seedqr_data) {
    SECURE_FREE_STRING(s.mnemonic_data);
    SECURE_FREE_STRING(s.seedqr_data);
    SECURE_FREE_BUFFER(s.compact_seedqr_data, s.compact_seedqr_len);
    s.compact_seedqr_len = 0;
    dialog_show_error_timeout("Not enough internal RAM for mnemonic", return_cb,
                              0);
    return;
  }

  s.current_qr_type = QR_TYPE_PLAINTEXT;
  s.view_mode = VIEW_STANDARD;
  s.zoom_qr_buf = malloc(QR_CODE_BUF_LEN);

  s.screen = lv_obj_create(parent);
  lv_obj_set_size(s.screen, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(s.screen);
  lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_flex_flow(s.screen, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.screen, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_all(s.screen, theme_default_padding(), 0);
  lv_obj_set_style_pad_gap(s.screen, theme_default_padding(), 0);
  // Top control row doubles as the page title; pull it up to small_padding so
  // it lines up with the overlaid back button (which sits there on parent).
  lv_obj_set_style_pad_top(s.screen, theme_small_padding(), 0);

  bool portrait = theme_screen_height() > theme_screen_width();
  int32_t ctrl_h = theme_min_touch_size();
  int32_t ctrl_gap = theme_small_padding();
  int32_t ctrl_w_pct = portrait ? PORTRAIT_CONTROL_WIDTH_PCT : 40;

  lv_obj_t *top_bar = lv_obj_create(s.screen);
  lv_obj_set_size(top_bar, LV_PCT(100),
                  portrait ? (ctrl_h * 2 + ctrl_gap) : ctrl_h);
  theme_apply_transparent_container(top_bar);
  lv_obj_set_flex_flow(top_bar,
                       portrait ? LV_FLEX_FLOW_COLUMN : LV_FLEX_FLOW_ROW);
  // Landscape lays the dropdowns in a row; right-align them so they clear the
  // back button overlaid at the top-left rather than centering under it.
  lv_obj_set_flex_align(top_bar,
                        portrait ? LV_FLEX_ALIGN_CENTER : LV_FLEX_ALIGN_END,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(top_bar, ctrl_gap, 0);
  lv_obj_clear_flag(top_bar, LV_OBJ_FLAG_SCROLLABLE);

  s.back_button = ui_create_back_button(parent, back_cb);

  s.qr_type_dropdown = theme_create_dropdown(
      top_bar, "Plaintext\nSeedQR\nCompact SeedQR\nEncrypted");
  lv_obj_set_size(s.qr_type_dropdown, LV_PCT(ctrl_w_pct), ctrl_h);
  lv_obj_add_event_cb(s.qr_type_dropdown, dropdown_cb, LV_EVENT_VALUE_CHANGED,
                      NULL);

  s.view_dropdown = theme_create_dropdown(top_bar, "Standard\nRegions\nZoomed");
  lv_obj_set_size(s.view_dropdown, LV_PCT(ctrl_w_pct), ctrl_h);
  lv_obj_add_event_cb(s.view_dropdown, view_mode_cb, LV_EVENT_VALUE_CHANGED,
                      NULL);

  s.content_area = lv_obj_create(s.screen);
  lv_obj_set_size(s.content_area, LV_PCT(100), LV_PCT(100));
  theme_apply_transparent_container(s.content_area);
  lv_obj_set_flex_grow(s.content_area, 1);
  lv_obj_clear_flag(s.content_area, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_flex_flow(s.content_area, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.content_area, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);

  lv_obj_update_layout(s.screen);
  int32_t avail_w = lv_obj_get_content_width(s.content_area);
  int32_t avail_h = lv_obj_get_content_height(s.content_area);
  int32_t container_size = LV_MIN(avail_w, avail_h);
  int32_t legend = LV_MAX(24, lv_font_get_line_height(theme_font_small()) +
                                  2 * LV_MAX(ctrl_gap, 2));

  // Grid mode reserves `legend` padding for the row/column labels; with the
  // grid hidden only a scanner quiet zone is needed, so the QR grows to fill
  // the reclaimed space and is easier to scan.
  s.qr_box_size = container_size;
  s.qr_pad_grid = legend;
  s.qr_pad_plain = LV_MIN(legend, theme_default_padding());
  // Zoomed view labels the region with the larger medium font; reserve enough
  // top/left padding for it to sit above/left of the magnified region.
  s.qr_pad_zoom = LV_MAX(legend, lv_font_get_line_height(theme_font_medium()) +
                                     2 * LV_MAX(ctrl_gap, 2));

  s.qr_container =
      theme_create_qr_container(s.content_area, container_size, s.qr_pad_plain);

  lv_obj_update_layout(s.qr_container);
  s.qr_widget_size = lv_obj_get_content_width(s.qr_container);

  s.qr_code = qr_create_optimal(s.qr_container, s.qr_widget_size, NULL);

  ui_enable_tap_drag(s.qr_container, qr_area_tap_cb, qr_area_drag_cb);

  update_qr_code();
}

void mnemonic_qr_page_show(void) {
  if (s.screen)
    lv_obj_clear_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
}

void mnemonic_qr_page_hide(void) {
  if (s.screen)
    lv_obj_add_flag(s.screen, LV_OBJ_FLAG_HIDDEN);
}

void mnemonic_qr_page_destroy(void) {
  session_cleanup_unregister(mnemonic_qr_page_destroy);
  kef_encrypt_page_destroy();

  reset_shade_mode();
  destroy_grid_overlay();
  destroy_zoom_overlays();

  if (s.zoom_qr_buf) {
    secure_memzero(s.zoom_qr_buf, QR_CODE_BUF_LEN);
    free(s.zoom_qr_buf);
  }

  SECURE_FREE_STRING(s.mnemonic_data);
  SECURE_FREE_STRING(s.seedqr_data);
  SECURE_FREE_BUFFER(s.compact_seedqr_data, s.compact_seedqr_len);
  SECURE_FREE_STRING(s.encrypted_qr_data);

  if (s.back_button)
    lv_obj_del(s.back_button);
  if (s.screen)
    lv_obj_del(s.screen);

  secure_memzero(&s, sizeof(s));
}
