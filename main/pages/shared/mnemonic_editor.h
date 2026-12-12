// Mnemonic Editor Page - Review and edit mnemonic words before loading

#ifndef MNEMONIC_EDITOR_H
#define MNEMONIC_EDITOR_H

#include <lvgl.h>
#include <stdbool.h>

/* Callback invoked when the editor confirms a mnemonic in selection mode
 * (without replacing the active wallet). Return true if accepted (caller takes
 * over and tears down the editor), or false if rejected (caller shows an error
 * dialog and invokes retry_cb when dismissed to re-show the editor). */
typedef bool (*mnemonic_editor_select_cb_t)(const char *mnemonic,
                                            void (*retry_cb)(void));

void mnemonic_editor_page_create(lv_obj_t *parent, void (*return_cb)(void),
                                 void (*success_cb)(void), const char *mnemonic,
                                 bool new_mnemonic);
void mnemonic_editor_page_create_for_selection(
    lv_obj_t *parent, void (*return_cb)(void),
    mnemonic_editor_select_cb_t select_cb, const char *mnemonic,
    const char *action_label);
void mnemonic_editor_page_show(void);
void mnemonic_editor_page_hide(void);
void mnemonic_editor_page_destroy(void);
char *
mnemonic_editor_get_mnemonic(void); // Returns edited mnemonic (caller frees)

#endif // MNEMONIC_EDITOR_H
