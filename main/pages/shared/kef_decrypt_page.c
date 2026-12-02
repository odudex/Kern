/*
 * KEF Decrypt Page
 * Key entry + decryption for KEF-encrypted data.
 * Follows the same pattern as passphrase.c.
 *
 * Decryption (PBKDF2 with 100k+ iterations) runs on a worker task (see
 * utils/worker_task.h) to avoid triggering the watchdog on the LVGL task.
 * An LVGL timer polls for completion and handles the result on the UI thread.
 */

#include "kef_decrypt_page.h"
#include "../../core/kef.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "secure_memory.h"
#include "text_input_scan.h"
#include <stdlib.h>
#include <string.h>

#define DECRYPT_TASK_STACK_SIZE 8192

static struct {
  lv_obj_t *kef_screen;
  lv_obj_t *progress_dialog;
  ui_text_input_t text_input;
  lv_timer_t *poll_timer;

  void (*return_callback)(void);
  kef_decrypt_success_cb_t success_callback;

  uint8_t *envelope_copy;
  size_t envelope_copy_len;
  uint8_t *key_copy;
  size_t key_copy_len;
  uint8_t *decrypted_data;
  size_t decrypted_len;

  /* Shared state between the worker task and the LVGL timer */
  volatile bool decrypt_done;
  kef_error_t decrypt_result;
} s;

static void show_input(void) {
  ui_text_input_show(&s.text_input);
  if (s.progress_dialog) {
    lv_obj_del(s.progress_dialog);
    s.progress_dialog = NULL;
  }
}

static void show_loading(void) {
  ui_text_input_hide(&s.text_input);
  s.progress_dialog =
      dialog_show_progress("KEF", "Decrypting...", DIALOG_STYLE_OVERLAY);
}

/* Runs on the worker task — does NOT touch LVGL */
static void decrypt_work(void) {
  /* Free any previous decrypted data */
  if (s.decrypted_data) {
    SECURE_FREE_BUFFER(s.decrypted_data, s.decrypted_len);
    s.decrypted_len = 0;
  }

  s.decrypt_result =
      kef_decrypt(s.envelope_copy, s.envelope_copy_len, s.key_copy,
                  s.key_copy_len, &s.decrypted_data, &s.decrypted_len);

  /* Zero key immediately after use */
  SECURE_FREE_BUFFER(s.key_copy, s.key_copy_len);
  s.key_copy_len = 0;
}

/* LVGL timer polls for decrypt task completion */
static void poll_timer_cb(lv_timer_t *timer) {
  (void)timer;
  if (!s.decrypt_done)
    return;
  worker_task_wait();

  /* Task finished — stop polling */
  lv_timer_del(s.poll_timer);
  s.poll_timer = NULL;

  if (s.decrypt_result == KEF_OK) {
    if (s.success_callback)
      s.success_callback(s.decrypted_data, s.decrypted_len);
    return;
  }

  /* Show error and let user retry */
  show_input();
  if (s.text_input.textarea)
    ui_secure_clear_textarea(s.text_input.textarea);

  if (s.decrypt_result == KEF_ERR_AUTH) {
    dialog_show_error_timeout("Wrong key", NULL, 0);
  } else {
    dialog_show_error_timeout(kef_error_str(s.decrypt_result), NULL, 0);
  }
}

static void keyboard_ready_cb(lv_event_t *e) {
  (void)e;
  const char *text = lv_textarea_get_text(s.text_input.textarea);
  if (!text || text[0] == '\0')
    return;

  /* Copy key before clearing textarea */
  s.key_copy_len = strlen(text);
  s.key_copy = kern_secret_alloc(s.key_copy_len);
  if (!s.key_copy) {
    s.key_copy_len = 0;
    dialog_show_error_timeout("Not enough internal RAM", NULL, 0);
    return;
  }
  memcpy(s.key_copy, text, s.key_copy_len);

  ui_secure_clear_textarea(s.text_input.textarea);
  show_loading();

  /* Launch decryption on CPU 1 to keep LVGL (CPU 0) responsive */
  s.decrypt_done = false;
  if (!worker_task_start("kef_dec", DECRYPT_TASK_STACK_SIZE, decrypt_work,
                         &s.decrypt_done)) {
    /* Fallback: if task creation fails, clean up and show error */
    SECURE_FREE_BUFFER(s.key_copy, s.key_copy_len);
    s.key_copy_len = 0;
    show_input();
    dialog_show_error_timeout("Task creation failed", NULL, 0);
    return;
  }

  /* Poll every 100ms for task completion */
  s.poll_timer = lv_timer_create(poll_timer_cb, 100, NULL);
}

static void scan_key_cb(void *user_data) {
  (void)user_data;
  text_input_scan_cfg_t cfg = {&s.text_input, kef_decrypt_page_hide,
                               kef_decrypt_page_show, NULL};
  text_input_scan_start(&cfg);
}

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  if (s.return_callback)
    s.return_callback();
}

void kef_decrypt_page_create(lv_obj_t *parent, void (*return_cb)(void),
                             kef_decrypt_success_cb_t success_cb,
                             const uint8_t *envelope, size_t envelope_len) {
  session_cleanup_register(kef_decrypt_page_destroy);
  (void)parent;
  s.return_callback = return_cb;
  s.success_callback = success_cb;

  /* Copy envelope data */
  s.envelope_copy = malloc(envelope_len);
  if (!s.envelope_copy)
    return;
  memcpy(s.envelope_copy, envelope, envelope_len);
  s.envelope_copy_len = envelope_len;

  /* Parse KEF ID for the title */
  const uint8_t *id = NULL;
  size_t id_len = 0;
  uint8_t version;
  uint32_t iterations;
  const char *prefix = "Enter Key for: ";
  char title[64] = "Enter Key";
  if (kef_parse_header(envelope, envelope_len, &id, &id_len, &version,
                       &iterations) == KEF_OK &&
      id_len > 0) {
    size_t prefix_len = strlen(prefix);
    size_t copy_len = id_len < sizeof(title) - prefix_len - 1
                          ? id_len
                          : sizeof(title) - prefix_len - 1;
    memcpy(title, prefix, prefix_len);
    memcpy(title + prefix_len, id, copy_len);
    title[prefix_len + copy_len] = '\0';
  }

  /* Screen */
  s.kef_screen = theme_create_page_container(lv_screen_active());

  /* Title — shows KEF ID if available */
  theme_create_page_title(s.kef_screen, title);

  /* Back button */
  ui_create_back_button(s.kef_screen, back_btn_cb);

  /* Text input (textarea + eye toggle + keyboard) */
  ui_text_input_create(&s.text_input, s.kef_screen, "key", true,
                       keyboard_ready_cb);
  ui_text_input_enable_scan(&s.text_input, scan_key_cb, NULL);

  s.progress_dialog = NULL;
}

void kef_decrypt_page_show(void) {
  if (s.kef_screen)
    lv_obj_clear_flag(s.kef_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.text_input.keyboard)
    lv_obj_clear_flag(s.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
}

void kef_decrypt_page_hide(void) {
  if (s.kef_screen)
    lv_obj_add_flag(s.kef_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.text_input.keyboard)
    lv_obj_add_flag(s.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
}

void kef_decrypt_page_destroy(void) {
  worker_task_wait();
  session_cleanup_unregister(kef_decrypt_page_destroy);
  if (s.poll_timer)
    lv_timer_del(s.poll_timer);
  ui_text_input_destroy(&s.text_input);
  if (s.kef_screen)
    lv_obj_del(s.kef_screen);
  if (s.progress_dialog)
    lv_obj_del(s.progress_dialog);

  SECURE_FREE_BUFFER(s.envelope_copy, s.envelope_copy_len);
  SECURE_FREE_BUFFER(s.key_copy, s.key_copy_len);
  SECURE_FREE_BUFFER(s.decrypted_data, s.decrypted_len);
  secure_memzero(&s, sizeof(s));
}
