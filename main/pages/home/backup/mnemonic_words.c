// Mnemonic Words Backup Page

#include "mnemonic_words.h"
#include "../../../core/key.h"
#include "../../../ui/dialog.h"
#include "../../../ui/theme.h"
#include "../../../ui/theme_widgets.h"
#include "../../../ui/word_grid.h"
#include "../../../utils/secure_mem.h"
#include "../../../utils/session_cleanup.h"
#include <lvgl.h>
#include <stdlib.h>

static lv_obj_t *mnemonic_screen = NULL;
static void (*return_callback)(void) = NULL;

static void back_cb(lv_event_t *e) {
  (void)e;
  if (return_callback)
    return_callback();
}

void mnemonic_words_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(mnemonic_words_page_destroy);
  if (!parent || !key_is_loaded())
    return;

  return_callback = return_cb;

  char **words = NULL;
  size_t word_count = 0;
  if (!key_get_mnemonic_words(&words, &word_count)) {
    dialog_show_error_timeout("Not enough internal RAM for mnemonic", return_cb,
                              0);
    return;
  }

  mnemonic_screen = theme_create_page_container(parent);
  lv_obj_add_flag(mnemonic_screen, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_event_cb(mnemonic_screen, back_cb, LV_EVENT_CLICKED, NULL);

  theme_create_page_title(mnemonic_screen, "BIP39 Words");

  // content is screen-centered, so reserve the larger of the title and bottom
  // hint bands on both sides to keep the centered block clear of both.
  int32_t top_band = theme_corner_button_height() + theme_small_padding();
  int32_t bottom_band =
      theme_default_padding() + lv_font_get_line_height(theme_font_small());
  int32_t reserve = (top_band > bottom_band) ? top_band : bottom_band;
  int32_t avail_h = theme_screen_height() - 2 * reserve;

  lv_obj_t *content = ui_word_grid_create(
      mnemonic_screen, (const char *const *)words, word_count, avail_h);
  if (content)
    lv_obj_align(content, LV_ALIGN_CENTER, 0, 0);

  for (size_t i = 0; i < word_count; i++)
    SECURE_FREE_STRING(words[i]);
  free(words);

  lv_obj_t *hint = theme_create_label(mnemonic_screen, "Tap to return", true);
  lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(hint, LV_ALIGN_BOTTOM_MID, 0, -theme_default_padding());
}

void mnemonic_words_page_show(void) { ui_show(mnemonic_screen); }

void mnemonic_words_page_hide(void) { ui_hide(mnemonic_screen); }

void mnemonic_words_page_destroy(void) {
  session_cleanup_unregister(mnemonic_words_page_destroy);
  ui_delete_obj(&mnemonic_screen);
  return_callback = NULL;
}
