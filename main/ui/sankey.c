#include "sankey.h"
#include "src/misc/cache/instance/lv_image_cache.h"
#include "theme.h"
#include "theme_widgets.h"
#include <stdlib.h>
#include <string.h>

#define MAX_FLOWS 16
#define MIN_THICKNESS 4
#define THICKNESS_BUDGET_PCT 30

typedef struct {
  uint64_t amount;
  float thickness;
  float y_top;
  lv_color_t color;
} sankey_flow_t;

struct sankey_diagram {
  lv_obj_t *canvas;
  lv_draw_buf_t *draw_buf;
  int32_t width;
  int32_t height;

  sankey_flow_t inputs[MAX_FLOWS];
  size_t input_count;
  size_t input_overflow;

  sankey_flow_t outputs[MAX_FLOWS];
  size_t output_count;
  size_t output_overflow;
};

static inline lv_color_t color_lerp(lv_color_t c1, lv_color_t c2, float t) {
  if (t <= 0.0f)
    return c1;
  if (t >= 1.0f)
    return c2;
  return lv_color_make((uint8_t)(c1.red + t * (c2.red - c1.red)),
                       (uint8_t)(c1.green + t * (c2.green - c1.green)),
                       (uint8_t)(c1.blue + t * (c2.blue - c1.blue)));
}

static inline uint16_t blend_rgb565(uint16_t bg, uint16_t fg, uint8_t alpha) {
  if (alpha >= 255)
    return fg;
  if (alpha == 0)
    return bg;
  uint8_t inv = 255 - alpha;
  return ((((fg >> 11) * alpha + (bg >> 11) * inv) / 255) << 11) |
         (((((fg >> 5) & 0x3F) * alpha + ((bg >> 5) & 0x3F) * inv) / 255)
          << 5) |
         (((fg & 0x1F) * alpha + (bg & 0x1F) * inv) / 255);
}

static void draw_aa_column(sankey_diagram_t *diagram, int32_t x, float y_top_f,
                           float y_bot_f, uint16_t color16) {
  if (x < 0 || x >= diagram->width)
    return;

  int32_t y_top = (int32_t)y_top_f;
  int32_t y_bot = (int32_t)y_bot_f;
  uint8_t *buf = diagram->draw_buf->data;
  uint32_t stride = diagram->draw_buf->header.stride;

  if (y_top >= 0 && y_top < diagram->height) {
    uint16_t *px = (uint16_t *)(buf + y_top * stride) + x;
    *px = blend_rgb565(*px, color16,
                       255 - (uint8_t)((y_top_f - (float)y_top) * 255.0f));
  }

  int32_t fill_start = LV_MAX(y_top + 1, 0);
  int32_t fill_end = LV_MIN(y_bot, diagram->height);
  if (fill_start < fill_end) {
    uint8_t *p = buf + fill_start * stride + (size_t)x * sizeof(uint16_t);
    for (int32_t y = fill_start; y < fill_end; y++) {
      *(uint16_t *)p = color16;
      p += stride;
    }
  }

  if (y_bot > y_top && y_bot >= 0 && y_bot < diagram->height) {
    uint16_t *px = (uint16_t *)(buf + y_bot * stride) + x;
    *px = blend_rgb565(*px, color16,
                       (uint8_t)((y_bot_f - (float)y_bot) * 255.0f));
  }
}

static void draw_solid_rect(sankey_diagram_t *diagram, int32_t x_start,
                            int32_t x_end, float y_top_f, float y_bot_f,
                            uint16_t color16) {
  x_start = LV_MAX(x_start, 0);
  x_end = LV_MIN(x_end, diagram->width);
  if (x_start >= x_end)
    return;

  int32_t y_top = (int32_t)y_top_f;
  int32_t y_bot = (int32_t)y_bot_f;
  uint8_t *buf = diagram->draw_buf->data;
  uint32_t stride = diagram->draw_buf->header.stride;

  if (y_top >= 0 && y_top < diagram->height) {
    uint8_t alpha = 255 - (uint8_t)((y_top_f - (float)y_top) * 255.0f);
    uint16_t *row = (uint16_t *)(buf + y_top * stride);
    for (int32_t x = x_start; x < x_end; x++)
      row[x] = blend_rgb565(row[x], color16, alpha);
  }

  int32_t fill_start = LV_MAX(y_top + 1, 0);
  int32_t fill_end = LV_MIN(y_bot, diagram->height);
  for (int32_t y = fill_start; y < fill_end; y++) {
    uint16_t *row = (uint16_t *)(buf + y * stride);
    for (int32_t x = x_start; x < x_end; x++)
      row[x] = color16;
  }

  if (y_bot > y_top && y_bot >= 0 && y_bot < diagram->height) {
    uint8_t alpha = (uint8_t)((y_bot_f - (float)y_bot) * 255.0f);
    uint16_t *row = (uint16_t *)(buf + y_bot * stride);
    for (int32_t x = x_start; x < x_end; x++)
      row[x] = blend_rgb565(row[x], color16, alpha);
  }
}

static void draw_gradient_rect(sankey_diagram_t *diagram, int32_t x_start,
                               int32_t x_end, float y_top_f, float y_bot_f,
                               lv_color_t left_color, lv_color_t right_color) {
  int32_t span = x_end - x_start;
  if (span <= 0)
    return;

  int32_t cx_start = LV_MAX(x_start, 0);
  int32_t cx_end = LV_MIN(x_end, diagram->width);
  if (cx_start >= cx_end)
    return;

  int32_t y_top = (int32_t)y_top_f;
  int32_t y_bot = (int32_t)y_bot_f;
  uint8_t top_alpha = 255 - (uint8_t)((y_top_f - (float)y_top) * 255.0f);
  uint8_t bot_alpha = (uint8_t)((y_bot_f - (float)y_bot) * 255.0f);
  int32_t fill_start = LV_MAX(y_top + 1, 0);
  int32_t fill_end = LV_MIN(y_bot, diagram->height);
  uint8_t *buf = diagram->draw_buf->data;
  uint32_t stride = diagram->draw_buf->header.stride;
  float inv_denom = (span > 1) ? (1.0f / (float)(span - 1)) : 0.0f;

  uint16_t grad[64];
  for (int32_t cx = cx_start; cx < cx_end; cx += 64) {
    int32_t len = LV_MIN(64, cx_end - cx);
    for (int32_t i = 0; i < len; i++) {
      float t = (span > 1) ? (float)(cx + i - x_start) * inv_denom : 1.0f;
      grad[i] = lv_color_to_u16(color_lerp(left_color, right_color, t));
    }

    if (y_top >= 0 && y_top < diagram->height) {
      uint16_t *row = (uint16_t *)(buf + y_top * stride) + cx;
      for (int32_t i = 0; i < len; i++)
        row[i] = blend_rgb565(row[i], grad[i], top_alpha);
    }

    for (int32_t y = fill_start; y < fill_end; y++) {
      uint16_t *row = (uint16_t *)(buf + y * stride) + cx;
      memcpy(row, grad, (size_t)len * sizeof(uint16_t));
    }

    if (y_bot > y_top && y_bot >= 0 && y_bot < diagram->height) {
      uint16_t *row = (uint16_t *)(buf + y_bot * stride) + cx;
      for (int32_t i = 0; i < len; i++)
        row[i] = blend_rgb565(row[i], grad[i], bot_alpha);
    }
  }
}

static void draw_bezier_ribbon(sankey_diagram_t *diagram, int32_t x_start,
                               int32_t x_end, float y0_top, float y3_top,
                               float thickness, lv_color_t start_color,
                               lv_color_t end_color) {
  int32_t width = x_end - x_start;
  if (width <= 0)
    return;

  float inv_width = 1.0f / (float)width;
  float dy = y3_top - y0_top;
  bool same_color = start_color.red == end_color.red &&
                    start_color.green == end_color.green &&
                    start_color.blue == end_color.blue;
  uint16_t solid16 = same_color ? lv_color_to_u16(start_color) : 0;

  for (int32_t x = x_start; x < x_end; x++) {
    float t = (float)(x - x_start) * inv_width;
    float eased_t = t * t * (3.0f - 2.0f * t);
    float y_top_f = y0_top + dy * eased_t;
    uint16_t color16 =
        same_color ? solid16
                   : lv_color_to_u16(color_lerp(start_color, end_color, t));
    draw_aa_column(diagram, x, y_top_f, y_top_f + thickness, color16);
  }
}

static float calculate_flow_layout(sankey_flow_t *flows, size_t count,
                                   int32_t height) {
  if (count == 0)
    return 0.0f;

  float thickness_budget = height * THICKNESS_BUDGET_PCT / 100.0f;
  float gap = (count > 1)
                  ? height * (100 - THICKNESS_BUDGET_PCT) / 100.0f / (count - 1)
                  : 0.0f;

  // Normalize against the displayed flows on this side so overflowed or
  // mismatched sides still fill thickness_budget and meet the central block
  // seamlessly.
  uint64_t side_total = 0;
  for (size_t i = 0; i < count; i++)
    side_total += flows[i].amount;

  float total_raw = 0.0f;
  float inv_side_total =
      side_total > 0 ? thickness_budget / (float)side_total : 0.0f;
  float equal_thickness = thickness_budget / (float)count;
  for (size_t i = 0; i < count; i++) {
    flows[i].thickness = side_total > 0
                             ? (float)flows[i].amount * inv_side_total
                             : equal_thickness;
    if (flows[i].thickness < MIN_THICKNESS)
      flows[i].thickness = MIN_THICKNESS;
    total_raw += flows[i].thickness;
  }

  if (total_raw > 0.0f) {
    float scale = thickness_budget / total_raw;
    for (size_t i = 0; i < count; i++)
      flows[i].thickness *= scale;
  }

  float y = 0.0f;
  for (size_t i = 0; i < count; i++) {
    flows[i].y_top = y;
    y += flows[i].thickness + gap;
  }
  return thickness_budget;
}

static void set_flows(sankey_flow_t *flows, size_t *out_count,
                      size_t *out_overflow, const uint64_t *amounts,
                      size_t count, const lv_color_t *colors) {
  *out_overflow = (count > MAX_FLOWS) ? (count - MAX_FLOWS) : 0;
  *out_count = (count > MAX_FLOWS) ? MAX_FLOWS : count;

  for (size_t i = 0; i < *out_count; i++) {
    flows[i].amount = amounts[i];
    flows[i].color = colors ? colors[i] : lv_color_hex(0xFFFFFF);
  }
}

sankey_diagram_t *sankey_diagram_create(lv_obj_t *parent, int32_t width,
                                        int32_t height) {
  if (!parent || width <= 0 || height <= 0)
    return NULL;

  sankey_diagram_t *diagram = calloc(1, sizeof(sankey_diagram_t));
  if (!diagram)
    return NULL;

  diagram->width = width;
  diagram->height = height;
  diagram->draw_buf =
      lv_draw_buf_create(width, height, LV_COLOR_FORMAT_RGB565, LV_STRIDE_AUTO);
  if (!diagram->draw_buf) {
    free(diagram);
    return NULL;
  }

  diagram->canvas = lv_canvas_create(parent);
  if (!diagram->canvas) {
    lv_draw_buf_destroy(diagram->draw_buf);
    free(diagram);
    return NULL;
  }

  lv_canvas_set_draw_buf(diagram->canvas, diagram->draw_buf);
  lv_obj_set_size(diagram->canvas, width, height);
  return diagram;
}

void sankey_diagram_destroy(sankey_diagram_t *diagram) {
  if (!diagram)
    return;
  ui_delete_obj(&diagram->canvas);
  if (diagram->draw_buf)
    lv_draw_buf_destroy(diagram->draw_buf);
  free(diagram);
}

void sankey_diagram_set_inputs(sankey_diagram_t *diagram,
                               const uint64_t *amounts, size_t count,
                               const lv_color_t *colors) {
  if (!diagram || !amounts || count == 0)
    return;
  set_flows(diagram->inputs, &diagram->input_count, &diagram->input_overflow,
            amounts, count, colors);
}

void sankey_diagram_set_outputs(sankey_diagram_t *diagram,
                                const uint64_t *amounts, size_t count,
                                const lv_color_t *colors) {
  if (!diagram || !amounts || count == 0)
    return;
  set_flows(diagram->outputs, &diagram->output_count, &diagram->output_overflow,
            amounts, count, colors);
}

void sankey_diagram_render(sankey_diagram_t *diagram) {
  if (!diagram || !diagram->canvas || !diagram->draw_buf)
    return;

  uint8_t *buf = (uint8_t *)diagram->draw_buf->data;
  uint32_t stride = diagram->draw_buf->header.stride;
  lv_color_t bg = bg_color();
  uint16_t bg16 = lv_color_to_u16(bg);

  if (bg16 == 0) {
    lv_draw_buf_clear(diagram->draw_buf, NULL);
  } else {
    for (int32_t y = 0; y < diagram->height; y++) {
      uint16_t *row = (uint16_t *)(buf + y * stride);
      for (int32_t x = 0; x < diagram->width; x++)
        row[x] = bg16;
    }
  }

  if (diagram->input_count == 0 || diagram->output_count == 0) {
    lv_obj_invalidate(diagram->canvas);
    return;
  }

  float stack_height = calculate_flow_layout(
      diagram->inputs, diagram->input_count, diagram->height);
  calculate_flow_layout(diagram->outputs, diagram->output_count,
                        diagram->height);

  float center_y = diagram->height / 2.0f;
  float rect_top = center_y - stack_height / 2.0f;
  float rect_bot = center_y + stack_height / 2.0f;

  // Partition [0, width) into non-overlapping column ranges:
  // [0, x_fade_end) | [x_fade_end, x_rect_left) | [x_rect_left, x_rect_right)
  // | [x_rect_right, x_fade_start) | [x_fade_start, width)
  int32_t x_fade_end = (int32_t)(diagram->width * 0.05f + 0.5f);
  int32_t rect_w = (int32_t)(diagram->width * 0.1f + 0.5f);
  int32_t x_rect_left = (diagram->width - rect_w) / 2;
  int32_t x_rect_right = x_rect_left + rect_w;
  int32_t x_fade_start = diagram->width - x_fade_end;

  lv_color_t white = lv_color_hex(0xFFFFFF);

  float y_pos = rect_top;
  for (size_t i = 0; i < diagram->input_count; i++) {
    float thickness = diagram->inputs[i].thickness;
    draw_gradient_rect(diagram, 0, x_fade_end, diagram->inputs[i].y_top,
                       diagram->inputs[i].y_top + thickness, bg,
                       diagram->inputs[i].color);
    draw_bezier_ribbon(diagram, x_fade_end, x_rect_left,
                       diagram->inputs[i].y_top, y_pos, thickness,
                       diagram->inputs[i].color, white);
    y_pos += thickness;
  }

  y_pos = rect_top;
  for (size_t i = 0; i < diagram->output_count; i++) {
    float thickness = diagram->outputs[i].thickness;
    draw_bezier_ribbon(diagram, x_rect_right, x_fade_start, y_pos,
                       diagram->outputs[i].y_top, thickness, white,
                       diagram->outputs[i].color);
    draw_gradient_rect(
        diagram, x_fade_start, diagram->width, diagram->outputs[i].y_top,
        diagram->outputs[i].y_top + thickness, diagram->outputs[i].color, bg);
    y_pos += thickness;
  }

  draw_solid_rect(diagram, x_rect_left, x_rect_right, rect_top, rect_bot,
                  lv_color_to_u16(white));

  lv_image_cache_drop(diagram->draw_buf);
  lv_obj_invalidate(diagram->canvas);
}

size_t sankey_diagram_get_input_overflow(sankey_diagram_t *diagram) {
  return diagram ? diagram->input_overflow : 0;
}

size_t sankey_diagram_get_output_overflow(sankey_diagram_t *diagram) {
  return diagram ? diagram->output_overflow : 0;
}
