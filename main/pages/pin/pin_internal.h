/*
 * Shared state and cross-file entry points of the PIN page. Private to
 * main/pages/pin; the public page API is pin_page.h.
 */

#ifndef PIN_INTERNAL_H
#define PIN_INTERNAL_H

#include "../../core/pin.h"
#include "../../ui/input_helpers.h"
#include "../../ui/oneshot.h"
#include "pin_page.h"
#include <lvgl.h>
#include <stdbool.h>
#include <stdint.h>

#define PIN_IDENTICON_SIZE 120

typedef enum {
  // Unlock
  PIN_STATE_UNLOCK,
  // Setup
  PIN_STATE_SETUP_FULL_PIN,
  PIN_STATE_SETUP_CONFIRM_PIN,
  PIN_STATE_SETUP_SPLIT,
  PIN_STATE_SETUP_EFUSE,
  PIN_STATE_SETUP_SHOW_WORDS,
  PIN_STATE_SETUP_NVS_ENC,
  // Delay / wipe
  PIN_STATE_DELAY,
} pin_flow_state_t;

typedef struct {
  lv_obj_t *page_screen;
  lv_obj_t *title_label;
  lv_obj_t *content_area;

  /* Text input (password-mode textarea + keyboard + eye toggle) */
  ui_text_input_t text_input;
  bool text_input_active;

  /* Delay countdown */
  lv_timer_t *delay_timer;
  lv_obj_t *delay_label;
  lv_obj_t *delay_arc;
  uint32_t delay_remaining_sec;

  /* Split position picker */
  lv_obj_t *split_display_label;
  lv_obj_t *left_btn;
  lv_obj_t *right_btn;
  lv_obj_t *split_eye_btn;
  lv_obj_t *split_eye_label;
  bool split_revealed;

  pin_page_mode_t current_mode;
  pin_flow_state_t current_state;
  pin_page_complete_cb_t on_complete;
  pin_page_cancel_cb_t on_cancel;

  /* Secret PIN buffers */
  char setup_pin[PIN_MAX_LENGTH + 1];
  int setup_pin_len;
  char prefix_buf[PIN_MAX_LENGTH + 1];
  int prefix_len;
  char suffix_buf[PIN_MAX_LENGTH + 1];
  int suffix_len;
  char keystroke_cache[PIN_MAX_LENGTH + 1];
  int keystroke_cache_len;
  uint8_t split_pos;

  /* Inline anti-phishing words + identicon */
  lv_obj_t *words_container;
  lv_obj_t *identicon_canvas;
  lv_draw_buf_t *identicon_draw_buf;
  lv_draw_buf_t *setup_identicon_draw_buf;
  lv_obj_t *words_label;
  lv_obj_t *words_warning;
  lv_obj_t *continue_btn;
  bool words_visible;

  /* Processing overlay and deferred timers */
  lv_obj_t *progress_dialog;
  ui_oneshot_t processing_timer;
  ui_oneshot_t restart_timer;
} pin_ctx_t;

extern pin_ctx_t pin_ctx;

/* pin_page.c */
void pin_transition_to(pin_flow_state_t state);
void pin_clear_state(void);
void pin_clear_buffers(void);
void pin_create_back_or_power_button(void);
void pin_build_chrome(const char *title_text);
void pin_create_content_area(void);
void pin_build_entry_state(const char *title_text);
void pin_show_processing(lv_timer_cb_t callback);
void pin_dismiss_processing(void);
void pin_render_identicon_to(lv_obj_t *canvas, lv_draw_buf_t *draw_buf,
                             uint8_t pattern[3]);
void pin_input_ready_cb(lv_event_t *e);

/* pin_unlock.c */
void pin_build_unlock_entry_state(void);
void pin_handle_unlock_submit(const char *text, size_t len);
void pin_build_delay_state(void);

/* pin_setup.c */
void pin_handle_setup_pin_submit(const char *text, size_t len);
void pin_handle_setup_confirm_submit(const char *text, size_t len);
void pin_build_split_state(void);
void pin_show_efuse_confirm(void);
void pin_build_setup_words_state(void);
void pin_show_nvs_enc_confirm(void);

#endif // PIN_INTERNAL_H
