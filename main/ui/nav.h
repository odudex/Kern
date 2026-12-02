/*
 * Lightweight LVGL-thread page navigation stack.
 *
 * Manages parent/child hide/create/show/destroy/on_resume ordering and
 * integrates LIFO teardown with session_cleanup so pages do not need
 * repetitive per-child return_from_*_cb glue.
 */

#ifndef UI_NAV_H
#define UI_NAV_H

#include <lvgl.h>
#include <stddef.h>

#define UI_NAV_MAX_DEPTH 8

typedef struct {
  void (*create)(lv_obj_t *parent, void (*return_cb)(void), void *arg);
  void (*show)(void);
  void (*hide)(void);
  void (*destroy)(void);
  /* Optional: called after a child is popped and destroyed, before show().
   * May rebuild the page's widgets in place (e.g. after key/settings changes).
   */
  void (*on_resume)(void);
} ui_page_ops_t;

/* Define a static ui_page_ops_t for a page whose lifecycle follows the
 * standard `<prefix>_create(parent, return_cb)` / `_show` / `_hide` /
 * `_destroy` convention without an extra `arg` parameter. */
#define UI_NAV_SIMPLE_OPS(ops_name, prefix)                                    \
  static void ops_name##_create(lv_obj_t *parent, void (*return_cb)(void),     \
                                void *arg) {                                   \
    (void)arg;                                                                 \
    prefix##_create(parent, return_cb);                                        \
  }                                                                            \
  static const ui_page_ops_t ops_name = {                                      \
      .create = ops_name##_create,                                             \
      .show = prefix##_show,                                                   \
      .hide = prefix##_hide,                                                   \
      .destroy = prefix##_destroy,                                             \
  }

/* Push a new page onto the stack, hiding the current top (if any), creating
 * the new page on `parent` (or lv_screen_active() for ui_nav_push), and
 * showing it. Passing ui_nav_pop as return_cb lets the child return cleanly. */
void ui_nav_push_on(lv_obj_t *parent, const ui_page_ops_t *ops, void *arg);
void ui_nav_push(const ui_page_ops_t *ops, void *arg);

/* Pop and destroy the top page, then resume and show the new top. A no-op on
 * the root page, so a repeated or late return cannot empty the screen. */
void ui_nav_pop(void);

/* Pop and destroy all pages above index 0, then resume and show the root. */
void ui_nav_pop_to_root(void);

/* Clear the stack and push `ops` as the sole root page. */
void ui_nav_replace_root_on(lv_obj_t *parent, const ui_page_ops_t *ops,
                            void *arg);

/* Pop and destroy every page on the stack in LIFO order. Idempotent and safe
 * to invoke from session_cleanup_run(). */
void ui_nav_clear(void);

/* Current number of live frames on the navigation stack. */
size_t ui_nav_depth(void);

#endif // UI_NAV_H
