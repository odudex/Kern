#ifndef BIP85_PAGE_H
#define BIP85_PAGE_H

#include <lvgl.h>

typedef enum {
  BIP85_MODE_BIP39 = 0,
  BIP85_MODE_BASE64_PWD,
} bip85_mode_t;

void bip85_page_create(lv_obj_t *parent, bip85_mode_t mode,
                       void (*return_cb)(void), void (*success_cb)(void));
void bip85_page_show(void);
void bip85_page_hide(void);
void bip85_page_destroy(void);

#endif // BIP85_PAGE_H
