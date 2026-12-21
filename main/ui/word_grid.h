#ifndef WORD_GRID_H
#define WORD_GRID_H

#include <lvgl.h>
#include <stddef.h>
#include <stdint.h>

/* Create a transparent flex-row container populated with numbered BIP39 word
 * columns. On landscape displays, expands the column count until the rows fit
 * within `avail_h`. Sets LV_OBJ_FLAG_EVENT_BUBBLE on the container, columns,
 * and rows so tap-anywhere callers (e.g. mnemonic backup) receive clicks. */
lv_obj_t *ui_word_grid_create(lv_obj_t *parent, const char *const *words,
                              size_t word_count, int32_t avail_h);

/* Same as ui_word_grid_create, tokenizing a space-separated mnemonic through a
 * securely wiped temporary copy. Returns NULL on allocation failure or an
 * empty mnemonic. */
lv_obj_t *ui_word_grid_create_from_mnemonic(lv_obj_t *parent,
                                            const char *mnemonic,
                                            int32_t avail_h);

#endif // WORD_GRID_H
