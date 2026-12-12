/*
 * Load Storage Page
 *
 * Lists stored mnemonics from flash or SD card.
 * Select -> decrypt -> key confirmation -> home.
 * Inline delete via trash icon on each entry.
 */

#ifndef LOAD_STORAGE_H
#define LOAD_STORAGE_H

#include "../../core/storage.h"
#include <lvgl.h>
#include <stddef.h>
#include <stdint.h>

typedef void (*load_storage_data_cb_t)(const uint8_t *data, size_t len,
                                       void (*retry_cb)(void));

/**
 * @param parent     Parent LVGL object
 * @param return_cb  Callback when returning to previous page
 * @param success_cb Callback on successful key load
 * @param location   Flash or SD card
 */
void load_storage_page_create(lv_obj_t *parent, void (*return_cb)(void),
                              void (*success_cb)(void),
                              storage_location_t location);
void load_storage_page_create_for_selection(lv_obj_t *parent,
                                            void (*return_cb)(void),
                                            load_storage_data_cb_t data_cb,
                                            storage_location_t location);
void load_storage_page_show(void);
void load_storage_page_destroy(void);

#endif /* LOAD_STORAGE_H */
