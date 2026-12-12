/*
 * Load Menu Page Header
 * Intermediary menu for loading mnemonic options
 */

#ifndef LOAD_MENU_H
#define LOAD_MENU_H

#include <lvgl.h>
#include <stdbool.h>

/* Callback invoked when load_menu is opened in picker mode (without replacing
 * the active wallet). Return true if accepted (load_menu tears down all picker
 * pages), or false if rejected (caller shows an error dialog and invokes
 * retry_cb when dismissed). */
typedef bool (*load_menu_select_cb_t)(const char *mnemonic,
                                      void (*retry_cb)(void));

/**
 * @brief Create the load menu page
 *
 * @param parent Parent LVGL object where the load menu page will be created
 * @param return_cb Callback function to call when returning to previous page
 */
void load_menu_page_create(lv_obj_t *parent, void (*return_cb)(void));

/**
 * @brief Create the load menu page in picker mode (select existing mnemonic)
 *
 * @param parent Parent LVGL object
 * @param return_cb Callback when user presses Back from the picker menu
 * @param title Menu title (defaults to "Load Mnemonic" if NULL)
 * @param required_word_count Required BIP39 word count for manual entry
 *                            (12/15/18/21/24), or 0 for 12/24 choice
 * @param action_label Button label in the mnemonic editor (e.g. "XOR")
 * @param select_cb Callback receiving the validated BIP39 mnemonic string
 */
void load_menu_page_create_picker(lv_obj_t *parent, void (*return_cb)(void),
                                  const char *title, int required_word_count,
                                  const char *action_label,
                                  load_menu_select_cb_t select_cb);

/**
 * @brief Show the load menu page
 */
void load_menu_page_show(void);

/**
 * @brief Hide the load menu page
 */
void load_menu_page_hide(void);

/**
 * @brief Destroy the load menu page and free resources
 */
void load_menu_page_destroy(void);

#endif // LOAD_MENU_H