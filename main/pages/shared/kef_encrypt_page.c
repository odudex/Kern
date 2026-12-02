/*
 * KEF Encrypt Page
 *
 * Shared encryption flow: fingerprint/custom ID prompt, two-step key
 * confirmation, and background encryption on CPU 1.  On success the
 * caller-supplied callback receives the encrypted KEF envelope.
 *
 * Mirrors the kef_decrypt_page pattern.
 */

#include "kef_encrypt_page.h"
#include "../../core/kef.h"
#include "../../core/key.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "secure_memory.h"
#include "text_input_scan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEF_ITERATIONS 100000
#define ENCRYPT_TASK_STACK_SIZE 8192

static struct {
  lv_obj_t *overlay_screen;
  lv_obj_t *overlay_title;
  lv_obj_t *progress_dialog;
  ui_text_input_t text_input;
  lv_obj_t *strength_label;

  void (*return_callback)(void);
  kef_encrypt_success_cb_t success_callback;

  /* Data to encrypt (copied from caller) */
  uint8_t *data_copy;
  size_t data_copy_len;

  /* KEF ID (suggested, fingerprint, or custom) */
  char kef_id[64];

  /* Background encryption task */
  lv_timer_t *encrypt_poll_timer;
  volatile bool encrypt_done;
  kef_error_t encrypt_result;

  /* Key material */
  uint8_t *encrypt_key_copy;
  size_t encrypt_key_copy_len;
  uint8_t *encrypt_envelope;
  size_t encrypt_envelope_len;

  /* Key confirmation (two-step entry) */
  uint8_t *confirm_key;
  size_t confirm_key_len;
} s;

/* ---------- Forward declarations ---------- */

static void show_password_input(void);

/* ---------- Key strength indicator ---------- */

typedef enum {
  KEY_STRENGTH_NONE,
  KEY_STRENGTH_WEAK,
  KEY_STRENGTH_FAIR,
  KEY_STRENGTH_GOOD,
  KEY_STRENGTH_STRONG,
} key_strength_t;

static key_strength_t calculate_key_strength(const char *text) {
  if (!text || text[0] == '\0')
    return KEY_STRENGTH_NONE;

  size_t len = strlen(text);
  int has_lower = 0, has_upper = 0, has_digit = 0, has_symbol = 0;

  for (size_t i = 0; i < len; i++) {
    char c = text[i];
    if (c >= 'a' && c <= 'z')
      has_lower = 1;
    else if (c >= 'A' && c <= 'Z')
      has_upper = 1;
    else if (c >= '0' && c <= '9')
      has_digit = 1;
    else
      has_symbol = 1;
  }

  int classes = has_lower + has_upper + has_digit + has_symbol;

  if (len < 6)
    return KEY_STRENGTH_WEAK;
  if (len < 8)
    return (classes >= 3) ? KEY_STRENGTH_FAIR : KEY_STRENGTH_WEAK;
  if (len < 12)
    return (classes >= 3) ? KEY_STRENGTH_GOOD : KEY_STRENGTH_FAIR;
  return (classes >= 3) ? KEY_STRENGTH_STRONG : KEY_STRENGTH_GOOD;
}

static const char *strength_text(key_strength_t strength) {
  switch (strength) {
  case KEY_STRENGTH_WEAK:
    return "Weak";
  case KEY_STRENGTH_FAIR:
    return "Fair";
  case KEY_STRENGTH_GOOD:
    return "Good";
  case KEY_STRENGTH_STRONG:
    return "Strong";
  default:
    return "";
  }
}

static lv_color_t strength_color(key_strength_t strength) {
  switch (strength) {
  case KEY_STRENGTH_WEAK:
    return error_color();
  case KEY_STRENGTH_FAIR:
    return highlight_color();
  case KEY_STRENGTH_GOOD:
  case KEY_STRENGTH_STRONG:
    return good_color();
  default:
    return lv_color_white();
  }
}

static void key_changed_cb(lv_event_t *e) {
  (void)e;
  if (!s.strength_label || !s.text_input.textarea)
    return;

  /* Only show strength during first entry, not confirm step */
  if (s.confirm_key) {
    lv_label_set_text(s.strength_label, "");
    return;
  }

  const char *text = lv_textarea_get_text(s.text_input.textarea);
  key_strength_t strength = calculate_key_strength(text);

  if (strength == KEY_STRENGTH_NONE) {
    lv_label_set_text(s.strength_label, "");
  } else {
    lv_label_set_text(s.strength_label, strength_text(strength));
    lv_obj_set_style_text_color(s.strength_label, strength_color(strength), 0);
  }
}

static void refresh_strength(void) { key_changed_cb(NULL); }

static void scan_key_cb(void *user_data) {
  (void)user_data;
  text_input_scan_cfg_t cfg = {&s.text_input, kef_encrypt_page_hide,
                               kef_encrypt_page_show, refresh_strength};
  text_input_scan_start(&cfg);
}

/* ---------- Overlay management ---------- */

static void destroy_overlay(void) {
  worker_task_wait();
  if (s.encrypt_poll_timer) {
    lv_timer_del(s.encrypt_poll_timer);
    s.encrypt_poll_timer = NULL;
  }
  s.encrypt_done = false;
  ui_text_input_destroy(&s.text_input);

  if (s.progress_dialog) {
    lv_obj_del(s.progress_dialog);
    s.progress_dialog = NULL;
  }
  if (s.overlay_screen) {
    lv_obj_del(s.overlay_screen);
    s.overlay_screen = NULL;
  }

  SECURE_FREE_BUFFER(s.encrypt_key_copy, s.encrypt_key_copy_len);
  s.encrypt_key_copy_len = 0;
  SECURE_FREE_BUFFER(s.confirm_key, s.confirm_key_len);
  s.confirm_key_len = 0;
  s.overlay_title = NULL;
  s.strength_label = NULL;
}

static void cancel_cb(lv_event_t *e) {
  (void)e;
  destroy_overlay();
  if (s.return_callback)
    s.return_callback();
}

static void create_overlay(const char *title, const char *placeholder,
                           bool password_mode, lv_event_cb_t ready_cb) {
  destroy_overlay();

  s.overlay_screen = theme_create_page_container(lv_screen_active());

  s.overlay_title = theme_create_page_title(s.overlay_screen, title);
  ui_create_back_button(s.overlay_screen, cancel_cb);

  ui_text_input_create(&s.text_input, s.overlay_screen, placeholder,
                       password_mode, ready_cb);

  if (password_mode) {
    ui_text_input_enable_scan(&s.text_input, scan_key_cb, NULL);
    s.strength_label = lv_label_create(s.overlay_screen);
    lv_label_set_text(s.strength_label, "");
    lv_obj_set_style_text_font(s.strength_label, theme_font_small(), 0);
    lv_obj_align_to(s.strength_label, s.text_input.textarea,
                    LV_ALIGN_OUT_BOTTOM_MID, 0, 5);
    lv_obj_add_event_cb(s.text_input.keyboard, key_changed_cb,
                        LV_EVENT_VALUE_CHANGED, NULL);

    // Shrink the bottom-anchored keyboard if the textarea-keyboard gap can't
    // fit the strength label.
    lv_obj_update_layout(lv_screen_active());
    lv_area_t ta_area, kb_area;
    lv_obj_get_coords(s.text_input.textarea, &ta_area);
    lv_obj_get_coords(s.text_input.keyboard, &kb_area);
    int32_t needed = lv_font_get_line_height(theme_font_small()) + 2 * 5;
    int32_t deficit = needed - (kb_area.y1 - ta_area.y2 - 1);
    if (deficit > 0)
      lv_obj_set_height(s.text_input.keyboard,
                        lv_area_get_height(&kb_area) - deficit);
  }
}

/* ---------- Encryption work (runs on the worker task) ---------- */

static void encrypt_work(void) {
  if (s.encrypt_envelope) {
    SECURE_FREE_BUFFER(s.encrypt_envelope, s.encrypt_envelope_len);
    s.encrypt_envelope_len = 0;
  }

  s.encrypt_result = kef_encrypt(
      (const uint8_t *)s.kef_id, strlen(s.kef_id), KEF_V20_GCM_E4,
      s.encrypt_key_copy, s.encrypt_key_copy_len, KEF_ITERATIONS, s.data_copy,
      s.data_copy_len, &s.encrypt_envelope, &s.encrypt_envelope_len);

  SECURE_FREE_BUFFER(s.encrypt_key_copy, s.encrypt_key_copy_len);
  s.encrypt_key_copy_len = 0;
}

/* ---------- Poll timer ---------- */

static void encrypt_poll_timer_cb(lv_timer_t *timer) {
  (void)timer;
  if (!s.encrypt_done)
    return;
  worker_task_wait();

  lv_timer_del(s.encrypt_poll_timer);
  s.encrypt_poll_timer = NULL;

  if (s.encrypt_result == KEF_OK) {
    destroy_overlay();

    if (s.success_callback)
      s.success_callback(s.kef_id, s.encrypt_envelope, s.encrypt_envelope_len);
    return;
  }

  /* Encryption error — reset to first key entry for retry */
  if (s.progress_dialog) {
    lv_obj_del(s.progress_dialog);
    s.progress_dialog = NULL;
  }
  if (s.overlay_title)
    lv_label_set_text(s.overlay_title, "Encryption Key");
  ui_text_input_show(&s.text_input);
  if (s.text_input.textarea)
    ui_secure_clear_textarea(s.text_input.textarea);
  if (s.strength_label)
    lv_obj_clear_flag(s.strength_label, LV_OBJ_FLAG_HIDDEN);
  dialog_show_error_timeout(kef_error_str(s.encrypt_result), NULL, 0);
}

/* ---------- Password input with confirmation ---------- */

static void password_ready_cb(lv_event_t *e) {
  (void)e;
  const char *text = lv_textarea_get_text(s.text_input.textarea);
  if (!text || text[0] == '\0')
    return;

  size_t len = strlen(text);

  if (!s.confirm_key) {
    /* First entry — save and ask for confirmation */
    s.confirm_key = kern_secret_alloc(len);
    if (!s.confirm_key) {
      dialog_show_error_timeout("Not enough internal RAM", NULL, 0);
      return;
    }
    memcpy(s.confirm_key, text, len);
    s.confirm_key_len = len;
    ui_secure_clear_textarea(s.text_input.textarea);
    if (s.overlay_title)
      lv_label_set_text(s.overlay_title, "Confirm Key");
    if (s.strength_label)
      lv_obj_add_flag(s.strength_label, LV_OBJ_FLAG_HIDDEN);
    return;
  }

  /* Second entry — compare */
  if (len != s.confirm_key_len ||
      secure_memcmp(text, s.confirm_key, len) != 0) {
    SECURE_FREE_BUFFER(s.confirm_key, s.confirm_key_len);
    s.confirm_key_len = 0;
    ui_secure_clear_textarea(s.text_input.textarea);
    if (s.overlay_title)
      lv_label_set_text(s.overlay_title, "Encryption Key");
    if (s.strength_label)
      lv_obj_clear_flag(s.strength_label, LV_OBJ_FLAG_HIDDEN);
    dialog_show_error_timeout("Keys don't match", NULL, 0);
    return;
  }

  /* Match — transfer to encrypt_key_copy and proceed */
  s.encrypt_key_copy = s.confirm_key;
  s.encrypt_key_copy_len = s.confirm_key_len;
  s.confirm_key = NULL;
  s.confirm_key_len = 0;

  ui_secure_clear_textarea(s.text_input.textarea);

  /* Show loading state */
  ui_text_input_hide(&s.text_input);
  s.progress_dialog =
      dialog_show_progress("KEF", "Encrypting...", DIALOG_STYLE_OVERLAY);

  /* Launch encryption on CPU 1 */
  s.encrypt_done = false;
  if (!worker_task_start("kef_enc", ENCRYPT_TASK_STACK_SIZE, encrypt_work,
                         &s.encrypt_done)) {
    SECURE_FREE_BUFFER(s.encrypt_key_copy, s.encrypt_key_copy_len);
    s.encrypt_key_copy_len = 0;
    if (s.progress_dialog) {
      lv_obj_del(s.progress_dialog);
      s.progress_dialog = NULL;
    }
    ui_text_input_show(&s.text_input);
    dialog_show_error_timeout("Task creation failed", NULL, 0);
    return;
  }

  s.encrypt_poll_timer = lv_timer_create(encrypt_poll_timer_cb, 100, NULL);
}

static void show_password_input(void) {
  create_overlay("Encryption Key", "key", true, password_ready_cb);
}

/* ---------- ID input ---------- */

static void id_keyboard_ready_cb(lv_event_t *e) {
  (void)e;
  const char *text = lv_textarea_get_text(s.text_input.textarea);
  if (!text || text[0] == '\0')
    return;

  size_t len = strlen(text);
  if (len >= sizeof(s.kef_id))
    len = sizeof(s.kef_id) - 1;
  memcpy(s.kef_id, text, len);
  s.kef_id[len] = '\0';

  destroy_overlay();
  show_password_input();
}

static void id_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed) {
    show_password_input();
  } else {
    create_overlay("Custom ID", "ID", false, id_keyboard_ready_cb);
  }
}

/* ---------- Page lifecycle ---------- */

void kef_encrypt_page_create(lv_obj_t *parent, void (*return_cb)(void),
                             kef_encrypt_success_cb_t success_cb,
                             const uint8_t *data, size_t data_len,
                             const char *suggested_id, bool mnemonic_data) {
  session_cleanup_register(kef_encrypt_page_destroy);
  (void)parent;
  if (!data || data_len == 0)
    return;

  s.return_callback = return_cb;
  s.success_callback = success_cb;

  /* Copy data to encrypt */
  s.data_copy = mnemonic_data ? kern_secret_alloc(data_len) : malloc(data_len);
  if (!s.data_copy) {
    dialog_show_error_timeout(mnemonic_data ? "Not enough internal RAM"
                                            : "Not enough memory",
                              return_cb, 0);
    return;
  }
  memcpy(s.data_copy, data, data_len);
  s.data_copy_len = data_len;

  char msg[80];

  if (suggested_id && suggested_id[0] != '\0') {
    /* Caller-provided ID (e.g. descriptor checksum) */
    snprintf(s.kef_id, sizeof(s.kef_id), "%s", suggested_id);
    snprintf(msg, sizeof(msg), "Use %s as backup ID?", suggested_id);
  } else {
    /* Fall back to wallet fingerprint */
    char fp_hex[9] = {0};
    if (!key_get_fingerprint_hex(fp_hex)) {
      SECURE_FREE_BUFFER(s.data_copy, s.data_copy_len);
      s.data_copy_len = 0;
      dialog_show_error_timeout("Failed to get fingerprint", return_cb, 0);
      return;
    }
    snprintf(s.kef_id, sizeof(s.kef_id), "%s", fp_hex);
    snprintf(msg, sizeof(msg), "Use fingerprint %s as backup ID?", fp_hex);
  }

  dialog_show_confirm(msg, id_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

void kef_encrypt_page_show(void) {
  if (s.overlay_screen)
    lv_obj_clear_flag(s.overlay_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.text_input.keyboard)
    lv_obj_clear_flag(s.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
}

void kef_encrypt_page_hide(void) {
  if (s.overlay_screen)
    lv_obj_add_flag(s.overlay_screen, LV_OBJ_FLAG_HIDDEN);
  if (s.text_input.keyboard)
    lv_obj_add_flag(s.text_input.keyboard, LV_OBJ_FLAG_HIDDEN);
}

void kef_encrypt_page_destroy(void) {
  session_cleanup_unregister(kef_encrypt_page_destroy);
  destroy_overlay();

  SECURE_FREE_BUFFER(s.data_copy, s.data_copy_len);
  SECURE_FREE_BUFFER(s.encrypt_envelope, s.encrypt_envelope_len);
  secure_memzero(&s, sizeof(s));
}
