#include "word_grid.h"
#include "../utils/secure_mem.h"
#include "secure_memory.h"
#include "theme.h"
#include "theme_widgets.h"
#include <stdio.h>
#include <string.h>

static lv_obj_t *create_word_column(lv_obj_t *parent) {
  lv_obj_t *col = theme_create_flex_column(parent);
  lv_obj_set_flex_align(col, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_START);
  lv_obj_set_style_pad_row(col, 6, 0);
  lv_obj_add_flag(col, LV_OBJ_FLAG_EVENT_BUBBLE);
  return col;
}

static void add_word_row(lv_obj_t *col, size_t index, const char *word,
                         int32_t num_width) {
  lv_obj_t *row = theme_create_flex_row(col);
  lv_obj_set_flex_align(row, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_START);
  lv_obj_set_style_pad_column(row, 6, 0);
  lv_obj_add_flag(row, LV_OBJ_FLAG_EVENT_BUBBLE);

  char num_buf[12];
  snprintf(num_buf, sizeof(num_buf), "%u.", (unsigned)(index + 1));

  lv_obj_t *num = theme_create_label(row, num_buf, false);
  lv_obj_set_style_text_font(num, theme_font_medium(), 0);
  lv_obj_set_style_text_color(num, secondary_color(), 0);
  lv_label_set_long_mode(num, LV_LABEL_LONG_CLIP);
  lv_obj_set_width(num, num_width);
  lv_obj_set_style_text_align(num, LV_TEXT_ALIGN_RIGHT, 0);

  lv_obj_t *label = theme_create_label(row, word, false);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(label, primary_color(), 0);
}

lv_obj_t *ui_word_grid_create(lv_obj_t *parent, const char *const *words,
                              size_t word_count, int32_t avail_h) {
  if (!parent || !words || word_count == 0)
    return NULL;

  lv_obj_t *grid = lv_obj_create(parent);
  lv_obj_set_size(grid, LV_PCT(100), LV_SIZE_CONTENT);
  theme_apply_transparent_container(grid);
  lv_obj_clear_flag(grid, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_add_flag(grid, LV_OBJ_FLAG_EVENT_BUBBLE);
  lv_obj_set_flex_flow(grid, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(grid, LV_FLEX_ALIGN_SPACE_EVENLY, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);

  // Fixed-width number column so every word starts at the same x. Measure every
  // index and take the widest (a "10." can render wider than "12.") so no
  // number gets clipped; scales with the per-board font.
  int32_t num_width = 0;
  for (size_t i = 0; i < word_count; i++) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%u.", (unsigned)(i + 1));
    lv_point_t sz;
    lv_text_get_size(&sz, buf, theme_font_medium(), 0, 0, LV_COORD_MAX,
                     LV_TEXT_FLAG_NONE);
    if (sz.x > num_width)
      num_width = sz.x;
  }

  // Portrait keeps 1 column (or 2 for >12 words). Wide screens are shorter, so
  // spread into more columns until the rows fit within avail_h.
  size_t columns = (word_count > 12) ? 2 : 1;
  if (theme_is_landscape()) {
    int32_t row_h =
        lv_font_get_line_height(theme_font_medium()) + 6; // + pad_row gap
    size_t max_rows = (avail_h > row_h) ? (size_t)(avail_h / row_h) : 1;
    while ((word_count + columns - 1) / columns > max_rows &&
           columns < word_count)
      columns++;
  }
  size_t per_col = (word_count + columns - 1) / columns;

  lv_obj_t *col = NULL;
  for (size_t i = 0; i < word_count; i++) {
    if (i % per_col == 0)
      col = create_word_column(grid);
    add_word_row(col, i, words[i], num_width);
  }

  return grid;
}

lv_obj_t *ui_word_grid_create_from_mnemonic(lv_obj_t *parent,
                                            const char *mnemonic,
                                            int32_t avail_h) {
  if (!parent || !mnemonic || !mnemonic[0])
    return NULL;

  const size_t copy_size = strlen(mnemonic) + 1;
  char *copy = kern_secret_strdup(mnemonic);
  if (!copy)
    return NULL;

  const char *words[24] = {0};
  size_t word_count = 0;
  char *token = strtok(copy, " ");
  while (token && word_count < 24) {
    words[word_count++] = token;
    token = strtok(NULL, " ");
  }

  lv_obj_t *grid = ui_word_grid_create(parent, words, word_count, avail_h);
  SECURE_FREE_BUFFER(copy, copy_size);
  return grid;
}
