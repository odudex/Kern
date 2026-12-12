// Mnemonic Editor Page - Review and edit mnemonic words before loading

#include "mnemonic_editor.h"
#include "../../core/key.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/keyboard.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/bip39_filter.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "kern_wally.h"
#include "key_confirmation.h"
#include "secure_memory.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_bip39.h>
#include <wally_core.h>
#include <wally_crypto.h>

#define MAX_MNEMONIC_LEN 256

typedef enum {
  MODE_WORD_GRID,
  MODE_KEYBOARD_INPUT,
  MODE_WORD_SELECT
} editor_mode_t;

static struct {
  lv_obj_t *screen;
  lv_obj_t *word_grid_container;
  lv_obj_t *word_labels[24];
  lv_obj_t *grid_back_btn;
  lv_obj_t *keyboard_back_btn;
  lv_obj_t *load_btn;
  lv_obj_t *load_label;
  lv_obj_t *header_container;
  lv_obj_t *fingerprint_label;
  ui_keyboard_t *keyboard;
  ui_menu_t *current_menu;

  void (*return_callback)(void);
  void (*success_callback)(void);
  mnemonic_editor_select_cb_t select_callback;
  const char *action_label;

  char entered_words[24][16];
  char original_words[24][16];
  int total_words;
  int editing_word_index;

  char current_prefix[BIP39_MAX_PREFIX_LEN + 1];
  int prefix_len;
  const char *filtered_words[BIP39_MAX_FILTERED_WORDS];
  int filtered_count;
  editor_mode_t current_mode;
  char pending_word[16];
  bool is_new_mnemonic;
  /* The fingerprint costs a PBKDF2 run, so it is computed once per word change.
   * An empty string means no fingerprint (invalid checksum). */
  bool fingerprint_cached;
  char cached_fingerprint[9];
} s;

static void create_ui(void);
static void create_word_grid(void);
static void cleanup_editing_ui(void);
static void show_keyboard_for_word(int index);
static void keyboard_callback(char key);
static void update_keyboard_state(void);
static void filter_words_by_prefix(void);
static void create_word_select_menu(void);
static void word_selected_cb(void);
static void back_to_keyboard_cb(void);
static void word_clicked_cb(lv_event_t *e);
static void back_btn_cb(lv_event_t *e);
static void load_btn_cb(lv_event_t *e);
static void show_word_confirmation(const char *word);
static void word_confirmation_cb(bool confirmed, void *user_data);
static void update_word_label(int index);
static bool is_checksum_valid(void);
static bool recalculate_last_word(void);
static void update_checksum_ui(void);

static bool is_checksum_valid(void) {
  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';

  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  bool valid = kern_bip39_mnemonic_validate(NULL, mnemonic) == WALLY_OK;
  secure_memzero(mnemonic, sizeof(mnemonic));
  return valid;
}

static bool get_mnemonic_fingerprint_hex(char *hex_out) {
  if (!hex_out)
    return false;

  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';
  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  bool ok = key_mnemonic_fingerprint_hex(mnemonic, hex_out);
  secure_memzero(mnemonic, sizeof(mnemonic));
  return ok;
}

static bool recalculate_last_word(void) {
  if (!bip39_filter_complete_last_word(s.entered_words, s.total_words))
    return false;
  s.fingerprint_cached = false;
  return true;
}

static void update_fingerprint_display(void) {
  if (!s.fingerprint_label)
    return;

  if (!s.fingerprint_cached) {
    if (!is_checksum_valid() ||
        !get_mnemonic_fingerprint_hex(s.cached_fingerprint))
      secure_memzero(s.cached_fingerprint, sizeof(s.cached_fingerprint));
    s.fingerprint_cached = true;
  }

  if (s.cached_fingerprint[0]) {
    char buf[24];
    snprintf(buf, sizeof(buf), ICON_FINGERPRINT " %s", s.cached_fingerprint);
    lv_label_set_text(s.fingerprint_label, buf);
    lv_obj_clear_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);
  } else {
    lv_obj_add_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);
  }
}

static void update_checksum_ui(void) {
  if (!s.load_btn || !s.load_label)
    return;

  bool valid = is_checksum_valid();

  if (valid) {
    lv_obj_clear_state(s.load_btn, LV_STATE_DISABLED);
    lv_obj_set_style_text_color(s.load_label, primary_color(), 0);
  } else {
    lv_obj_add_state(s.load_btn, LV_STATE_DISABLED);
    lv_obj_set_style_text_color(s.load_label, disabled_color(), 0);
  }

  if (s.total_words > 0 && s.word_labels[s.total_words - 1]) {
    bool changed = strcmp(s.entered_words[s.total_words - 1],
                          s.original_words[s.total_words - 1]) != 0;
    lv_color_t color = !valid    ? error_color()
                       : changed ? highlight_color()
                                 : primary_color();
    lv_obj_set_style_text_color(s.word_labels[s.total_words - 1], color, 0);
  }

  update_fingerprint_display();
}

/* Only for a new mnemonic: in an existing one the wrong word may be another,
 * so its real last word must stay reachable. */
static bool editing_checksum_word(void) {
  return s.is_new_mnemonic && s.editing_word_index == s.total_words - 1;
}

static void filter_words_by_prefix(void) {
  if (editing_checksum_word()) {
    s.filtered_count = bip39_filter_last_word_by_prefix(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len,
        s.filtered_words, BIP39_MAX_FILTERED_WORDS);
  } else {
    s.filtered_count =
        bip39_filter_by_prefix(s.current_prefix, s.prefix_len, s.filtered_words,
                               BIP39_MAX_FILTERED_WORDS);
  }
}

static void parse_mnemonic(const char *mnemonic) {
  s.total_words = 0;
  s.fingerprint_cached = false;
  secure_memzero(s.entered_words, sizeof(s.entered_words));
  secure_memzero(s.original_words, sizeof(s.original_words));

  if (!mnemonic || !*mnemonic)
    return;

  char mnemonic_copy[MAX_MNEMONIC_LEN];
  strncpy(mnemonic_copy, mnemonic, sizeof(mnemonic_copy) - 1);
  mnemonic_copy[sizeof(mnemonic_copy) - 1] = '\0';

  char *token = strtok(mnemonic_copy, " ");
  while (token && s.total_words < 24) {
    strncpy(s.entered_words[s.total_words], token,
            sizeof(s.entered_words[0]) - 1);
    s.entered_words[s.total_words][sizeof(s.entered_words[0]) - 1] = '\0';
    strncpy(s.original_words[s.total_words], token,
            sizeof(s.original_words[0]) - 1);
    s.original_words[s.total_words][sizeof(s.original_words[0]) - 1] = '\0';
    s.total_words++;
    token = strtok(NULL, " ");
  }
  secure_memzero(mnemonic_copy, sizeof(mnemonic_copy));
}

static void cleanup_editing_ui(void) {
  if (s.current_menu) {
    ui_menu_destroy(s.current_menu);
    s.current_menu = NULL;
  }
  if (s.keyboard) {
    ui_keyboard_destroy(s.keyboard);
    s.keyboard = NULL;
  }
  if (s.keyboard_back_btn) {
    lv_obj_del(s.keyboard_back_btn);
    s.keyboard_back_btn = NULL;
  }
}

static void update_word_label(int index) {
  if (index < 0 || index >= s.total_words || !s.word_labels[index])
    return;

  char text[32];
  snprintf(text, sizeof(text), "%2d. %s", index + 1, s.entered_words[index]);
  lv_label_set_text(s.word_labels[index], text);
  secure_memzero(text, sizeof(text));

  bool changed = strcmp(s.entered_words[index], s.original_words[index]) != 0;
  lv_obj_set_style_text_color(s.word_labels[index],
                              changed ? highlight_color() : primary_color(), 0);
}

static void show_word_grid(void) {
  ui_show(s.word_grid_container);
  ui_show(s.grid_back_btn);
  ui_show(s.load_btn);
  ui_show(s.header_container);
  if (s.is_new_mnemonic)
    update_fingerprint_display();
  else
    update_checksum_ui();
}

static void hide_word_grid(void) {
  ui_hide(s.word_grid_container);
  ui_hide(s.grid_back_btn);
  ui_hide(s.header_container);
  ui_hide(s.load_btn);
}

static void return_to_word_grid(void) {
  cleanup_editing_ui();
  s.editing_word_index = -1;
  s.prefix_len = 0;
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.current_mode = MODE_WORD_GRID;
  show_word_grid();
}

static void word_clicked_cb(lv_event_t *e) {
  int index = (int)(intptr_t)lv_event_get_user_data(e);
  if (index < 0 || index >= s.total_words)
    return;

  s.editing_word_index = index;
  bip39_filter_clear_last_word_cache();
  // Start the replacement input empty. Keep the existing word in the grid
  // until the user confirms a new one, but do not make them erase it first.
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.prefix_len = 0;

  hide_word_grid();
  show_keyboard_for_word(index);
}

static void update_keyboard_state(void) {
  if (!s.keyboard)
    return;

  bool checksum_word = editing_checksum_word();
  char title[48];
  snprintf(title, sizeof(title), "Word %d/%d%s", s.editing_word_index + 1,
           s.total_words, checksum_word ? " (checksum)" : "");
  ui_keyboard_set_title(s.keyboard, title);
  ui_keyboard_set_input_text(s.keyboard, s.current_prefix);

  uint32_t valid_letters;
  int match_count;
  if (checksum_word) {
    valid_letters = bip39_filter_get_valid_letters_for_last_word(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len);
    match_count = bip39_filter_count_last_word_matches(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len);
  } else {
    valid_letters =
        bip39_filter_get_valid_letters(s.current_prefix, s.prefix_len);
    match_count = bip39_filter_count_matches(s.current_prefix, s.prefix_len);
  }

  ui_keyboard_set_letters_enabled(s.keyboard, valid_letters);
  ui_keyboard_set_key_enabled(s.keyboard, UI_KB_KEY_BACKSPACE,
                              s.prefix_len > 0);
  ui_keyboard_set_ok_enabled(s.keyboard,
                             s.prefix_len > 0 && match_count > 0 &&
                                 match_count <= BIP39_MAX_FILTERED_WORDS);
}

static void keyboard_back_btn_cb(lv_event_t *e) {
  (void)e;
  return_to_word_grid();
}

static void show_keyboard_for_word(int index) {
  cleanup_editing_ui();
  s.current_mode = MODE_KEYBOARD_INPUT;

  char title[32];
  snprintf(title, sizeof(title), "Word %d/%d", index + 1, s.total_words);

  s.keyboard = ui_keyboard_create(s.screen, title, keyboard_callback);
  if (!s.keyboard) {
    return_to_word_grid();
    return;
  }

  s.keyboard_back_btn = ui_create_back_button(s.screen, keyboard_back_btn_cb);

  update_keyboard_state();
  ui_keyboard_show(s.keyboard);
}

static void show_word_confirmation(const char *word) {
  strncpy(s.pending_word, word, sizeof(s.pending_word) - 1);
  s.pending_word[sizeof(s.pending_word) - 1] = '\0';

  char msg[64];
  snprintf(msg, sizeof(msg), "Word %d: %s", s.editing_word_index + 1, word);

  dialog_show_confirm(msg, word_confirmation_cb, NULL, DIALOG_STYLE_OVERLAY);
  secure_memzero(msg, sizeof(msg));
}

static void word_confirmation_cb(bool confirmed, void *user_data) {
  (void)user_data;

  if (confirmed) {
    snprintf(s.entered_words[s.editing_word_index], sizeof(s.entered_words[0]),
             "%s", s.pending_word);
    secure_memzero(s.pending_word, sizeof(s.pending_word));
    s.fingerprint_cached = false;
    update_word_label(s.editing_word_index);

    if (s.is_new_mnemonic) {
      // Auto-update last word if a different word was edited
      if (s.editing_word_index != s.total_words - 1) {
        if (recalculate_last_word()) {
          update_word_label(s.total_words - 1);
        }
      }
    } else {
      update_checksum_ui();
    }

    return_to_word_grid();
  } else {
    secure_memzero(s.pending_word, sizeof(s.pending_word));
    if (s.current_menu) {
      ui_menu_destroy(s.current_menu);
      s.current_menu = NULL;
    }

    if (s.keyboard) {
      ui_keyboard_show(s.keyboard);
      update_keyboard_state();
    } else {
      show_keyboard_for_word(s.editing_word_index);
    }
  }
}

static void keyboard_callback(char key) {
  if (key >= 'a' && key <= 'z') {
    if (s.prefix_len < BIP39_MAX_PREFIX_LEN) {
      s.current_prefix[s.prefix_len++] = key;
      s.current_prefix[s.prefix_len] = '\0';

      filter_words_by_prefix();
      if (s.filtered_count == 1) {
        show_word_confirmation(s.filtered_words[0]);
      } else {
        update_keyboard_state();
      }
    }
  } else if (key == UI_KB_BACKSPACE) {
    if (s.prefix_len > 0) {
      s.prefix_len--;
      s.current_prefix[s.prefix_len] = '\0';
      update_keyboard_state();
    }
  } else if (key == UI_KB_OK) {
    filter_words_by_prefix();
    if (s.filtered_count > 0)
      create_word_select_menu();
  }
}

static void create_word_select_menu(void) {
  ui_keyboard_hide(s.keyboard);
  s.current_mode = MODE_WORD_SELECT;
  filter_words_by_prefix();

  if (s.filtered_count == 0) {
    ui_keyboard_show(s.keyboard);
    s.current_mode = MODE_KEYBOARD_INPUT;
    return;
  }

  char title[64];
  snprintf(title, sizeof(title), "Select: %s...", s.current_prefix);

  s.current_menu = ui_menu_create(s.screen, title, back_to_keyboard_cb);
  if (!s.current_menu)
    return;

  for (int i = 0; i < s.filtered_count; i++) {
    ui_menu_add_entry(s.current_menu, s.filtered_words[i], word_selected_cb);
  }
  ui_menu_show(s.current_menu);
}

static void word_selected_cb(void) {
  if (!s.current_menu)
    return;

  int selected = ui_menu_get_selected(s.current_menu);
  if (selected < 0 || selected >= s.filtered_count)
    return;

  const char *word = s.filtered_words[selected];
  ui_menu_hide(s.current_menu);
  show_word_confirmation(word);
}

static void back_to_keyboard_cb(void) {
  if (s.current_menu) {
    ui_menu_destroy(s.current_menu);
    s.current_menu = NULL;
  }
  s.current_mode = MODE_KEYBOARD_INPUT;
  if (s.keyboard) {
    ui_keyboard_show(s.keyboard);
    update_keyboard_state();
  } else {
    show_keyboard_for_word(s.editing_word_index);
  }
}

static void back_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed && s.return_callback)
    s.return_callback();
}

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  dialog_show_confirm("Are you sure?", back_confirm_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static void return_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  mnemonic_editor_page_show();
}

static void load_btn_cb(lv_event_t *e) {
  (void)e;

  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';

  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  if (kern_bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK) {
    secure_memzero(mnemonic, sizeof(mnemonic));
    return;
  }

  mnemonic_editor_page_hide();
  if (s.select_callback) {
    mnemonic_editor_select_cb_t cb = s.select_callback;
    (void)cb(mnemonic, mnemonic_editor_page_show);
    secure_memzero(mnemonic, sizeof(mnemonic));
    return;
  }
  key_confirmation_page_create(lv_screen_active(),
                               return_from_key_confirmation_cb,
                               s.success_callback, mnemonic, strlen(mnemonic));
  key_confirmation_page_show();
  secure_memzero(mnemonic, sizeof(mnemonic));
}

static lv_obj_t *create_column(lv_obj_t *parent, int x, int width, int height) {
  lv_obj_t *col = lv_obj_create(parent);
  lv_obj_set_pos(col, x, 0);
  lv_obj_set_size(col, width, height);
  lv_obj_set_style_bg_opa(col, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(col, 0, 0);
  lv_obj_set_style_pad_all(col, 0, 0);
  lv_obj_set_style_pad_row(col, 0, 0);
  lv_obj_set_style_pad_column(col, 0, 0);
  lv_obj_set_style_radius(col, 0, 0);
  lv_obj_set_flex_flow(col, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(col, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_START);
  lv_obj_clear_flag(col, LV_OBJ_FLAG_SCROLLABLE);
  return col;
}

static lv_obj_t *create_word_button(lv_obj_t *parent, int index, int height,
                                    lv_color_t bg) {
  char text[32];
  snprintf(text, sizeof(text), "%2d. %s", index + 1, s.entered_words[index]);

  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, LV_PCT(100), height);
  theme_apply_touch_button(btn, false);
  lv_obj_set_style_radius(btn, 0, LV_STATE_DEFAULT);
  lv_obj_set_style_bg_color(btn, bg, LV_STATE_DEFAULT);
  lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_STATE_DEFAULT);
  lv_obj_add_event_cb(btn, word_clicked_cb, LV_EVENT_CLICKED,
                      (void *)(intptr_t)index);

  lv_obj_t *label = lv_label_create(btn);
  lv_label_set_text(label, text);
  secure_memzero(text, sizeof(text));
  lv_obj_align(label, LV_ALIGN_LEFT_MID, -10, 0);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(label, primary_color(), 0);

  s.word_labels[index] = label;
  return btn;
}

static void create_word_grid(void) {
  bool two_columns = (s.total_words > 12);
  int screen_width = theme_screen_width();
  int screen_height = theme_screen_height();
  int margin_h = theme_small_padding();
  // Clear the corner back button on top and the load button at the bottom,
  // both sized proportionally to the screen, leaving a small gap each side.
  int top_offset = theme_corner_button_height() + 2 * theme_small_padding();
  int bottom_offset = theme_min_touch_size() + theme_default_padding();
  int grid_width = screen_width - (2 * margin_h);
  int grid_height = screen_height - top_offset - bottom_offset;

  s.word_grid_container = lv_obj_create(s.screen);
  lv_obj_set_pos(s.word_grid_container, margin_h, top_offset);
  lv_obj_set_size(s.word_grid_container, grid_width, grid_height);
  lv_obj_set_style_bg_opa(s.word_grid_container, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(s.word_grid_container, 0, 0);
  lv_obj_set_style_pad_all(s.word_grid_container, 0, 0);
  lv_obj_set_style_radius(s.word_grid_container, 0, 0);
  lv_obj_clear_flag(s.word_grid_container, LV_OBJ_FLAG_SCROLLABLE);

  if (two_columns) {
    // Two columns with chess pattern coloring
    int col_width = grid_width / 2;
    int rows = (s.total_words + 1) / 2;
    int btn_height = grid_height / rows;
    lv_obj_t *left_col =
        create_column(s.word_grid_container, 0, col_width, grid_height);
    lv_obj_t *right_col = create_column(s.word_grid_container, grid_width / 2,
                                        col_width, grid_height);

    for (int i = 0; i < s.total_words; i++) {
      int col_idx = i / rows;
      int row_idx = i % rows;
      lv_obj_t *parent_col = col_idx ? right_col : left_col;
      lv_color_t cell_bg =
          ((col_idx + row_idx) % 2 == 0) ? bg_color() : panel_color();
      create_word_button(parent_col, i, btn_height, cell_bg);
    }
  } else {
    int btn_height = grid_height / s.total_words;
    lv_obj_t *col =
        create_column(s.word_grid_container, 0, grid_width, grid_height);

    for (int i = 0; i < s.total_words; i++) {
      lv_color_t cell_bg = (i % 2 == 0) ? bg_color() : panel_color();
      create_word_button(col, i, btn_height, cell_bg);
    }
  }
}

static void create_ui(void) {
  s.header_container = theme_create_flex_row(s.screen);
  lv_obj_set_style_pad_column(s.header_container, 8, 0);
  lv_obj_align(s.header_container, LV_ALIGN_TOP_MID, 0,
               theme_default_padding());

  lv_obj_t *title = lv_label_create(s.header_container);
  lv_label_set_text(title, "Mnemonic");
  lv_obj_set_style_text_font(title, theme_font_small(), 0);
  lv_obj_set_style_text_color(title, primary_color(), 0);

  s.fingerprint_label = lv_label_create(s.header_container);
  lv_label_set_text(s.fingerprint_label, "");
  lv_obj_set_style_text_font(s.fingerprint_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(s.fingerprint_label, highlight_color(), 0);
  lv_obj_add_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);

  update_fingerprint_display();

  s.grid_back_btn = ui_create_back_button(s.screen, back_btn_cb);
  create_word_grid();

  int32_t pad = theme_default_padding();
  s.load_btn = lv_btn_create(s.screen);
  lv_obj_set_size(s.load_btn, 140, theme_min_touch_size());
  lv_obj_align(s.load_btn, LV_ALIGN_BOTTOM_RIGHT, -pad / 3, -pad / 3);
  theme_apply_touch_button(s.load_btn, true);
  lv_obj_add_event_cb(s.load_btn, load_btn_cb, LV_EVENT_CLICKED, NULL);

  s.load_label = lv_label_create(s.load_btn);
  lv_label_set_text(s.load_label, s.action_label ? s.action_label : "Load");
  lv_obj_center(s.load_label);
  theme_apply_button_label(s.load_label, false);

  if (!s.is_new_mnemonic)
    update_checksum_ui();
}

static void create_editor_page(lv_obj_t *parent, void (*return_cb)(void),
                               void (*success_cb)(void),
                               mnemonic_editor_select_cb_t select_cb,
                               const char *mnemonic, bool new_mnemonic,
                               const char *action_label) {
  session_cleanup_register(mnemonic_editor_page_destroy);
  if (!parent)
    return;

  secure_memzero(&s, sizeof(s));
  s.return_callback = return_cb;
  s.success_callback = success_cb;
  s.select_callback = select_cb;
  s.action_label = action_label;
  s.is_new_mnemonic = new_mnemonic;
  s.editing_word_index = -1;

  if (!bip39_filter_init()) {
    dialog_show_error_timeout("Failed to load wordlist", return_cb, 0);
    return;
  }

  parse_mnemonic(mnemonic);

  if (s.total_words == 0) {
    dialog_show_error_timeout("No words in mnemonic", return_cb, 0);
    return;
  }

  s.current_mode = MODE_WORD_GRID;
  s.screen = theme_create_page_container(parent);
  create_ui();
}

void mnemonic_editor_page_create(lv_obj_t *parent, void (*return_cb)(void),
                                 void (*success_cb)(void), const char *mnemonic,
                                 bool new_mnemonic) {
  create_editor_page(parent, return_cb, success_cb, NULL, mnemonic,
                     new_mnemonic, NULL);
}

void mnemonic_editor_page_create_for_selection(
    lv_obj_t *parent, void (*return_cb)(void),
    mnemonic_editor_select_cb_t select_cb, const char *mnemonic,
    const char *action_label) {
  if (!select_cb)
    return;
  create_editor_page(parent, return_cb, NULL, select_cb, mnemonic, false,
                     action_label);
}

void mnemonic_editor_page_show(void) {
  ui_show(s.screen);

  if (s.current_mode == MODE_WORD_GRID) {
    show_word_grid();
  } else if (s.current_mode == MODE_KEYBOARD_INPUT && s.keyboard) {
    ui_keyboard_show(s.keyboard);
  } else if (s.current_menu) {
    ui_menu_show(s.current_menu);
  }
}

void mnemonic_editor_page_hide(void) {
  ui_hide(s.screen);
  ui_keyboard_hide(s.keyboard);
  ui_menu_hide(s.current_menu);
}

void mnemonic_editor_page_destroy(void) {
  session_cleanup_unregister(mnemonic_editor_page_destroy);
  cleanup_editing_ui();

  if (s.screen)
    lv_obj_del(s.screen);

  secure_memzero(&s, sizeof(s));
  bip39_filter_clear_last_word_cache();
}

char *mnemonic_editor_get_mnemonic(void) {
  if (s.total_words == 0)
    return NULL;

  char *mnemonic = kern_secret_alloc(MAX_MNEMONIC_LEN);
  if (!mnemonic)
    return NULL;

  size_t pos = 0;
  for (int i = 0; i < s.total_words && pos < MAX_MNEMONIC_LEN - 1; i++) {
    if (i > 0 && pos < MAX_MNEMONIC_LEN - 1) {
      mnemonic[pos++] = ' ';
    }
    size_t word_len = strlen(s.entered_words[i]);
    size_t copy_len = (pos + word_len < MAX_MNEMONIC_LEN)
                          ? word_len
                          : MAX_MNEMONIC_LEN - 1 - pos;
    memcpy(mnemonic + pos, s.entered_words[i], copy_len);
    pos += copy_len;
  }
  mnemonic[pos] = '\0';

  return mnemonic;
}
