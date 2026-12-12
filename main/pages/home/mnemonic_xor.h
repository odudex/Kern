#ifndef MNEMONIC_XOR_H
#define MNEMONIC_XOR_H

#include <lvgl.h>

void mnemonic_xor_page_create(lv_obj_t *parent, void (*return_cb)(void),
                              void (*success_cb)(void));
void mnemonic_xor_page_show(void);
void mnemonic_xor_page_hide(void);
void mnemonic_xor_page_destroy(void);

#endif // MNEMONIC_XOR_H
