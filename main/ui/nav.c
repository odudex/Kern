#include "nav.h"
#include "../utils/session_cleanup.h"
#include <stdint.h>
#include <stdlib.h>

typedef struct {
  const ui_page_ops_t *ops;
  uint32_t gen;
} nav_frame_t;

static struct {
  nav_frame_t frames[UI_NAV_MAX_DEPTH];
  size_t depth;
  uint32_t next_gen;
} s;

static void resume_top(void) {
  if (s.depth == 0)
    return;

  const ui_page_ops_t *top = s.frames[s.depth - 1].ops;
  uint32_t gen = s.frames[s.depth - 1].gen;

  if (top->on_resume)
    top->on_resume();

  if (s.depth > 0 && s.frames[s.depth - 1].gen == gen && top->show)
    top->show();
}

void ui_nav_push_on(lv_obj_t *parent, const ui_page_ops_t *ops, void *arg) {
  if (!ops || !ops->create)
    return;

  /* Overflowing the navigation stack would orphan UI state and skip teardown.
   * Fail closed, matching session_cleanup_register(). */
  if (s.depth >= UI_NAV_MAX_DEPTH)
    abort();

  if (s.depth == 0) {
    session_cleanup_register(ui_nav_clear);
  } else if (s.frames[s.depth - 1].ops->hide) {
    s.frames[s.depth - 1].ops->hide();
  }

  uint32_t gen = ++s.next_gen;
  if (gen == 0)
    gen = ++s.next_gen;

  s.frames[s.depth].ops = ops;
  s.frames[s.depth].gen = gen;
  s.depth++;

  ops->create(parent, ui_nav_pop, arg);

  /* Only show if create() did not immediately pop or clear this frame. */
  if (s.depth > 0 && s.frames[s.depth - 1].gen == gen && ops->show)
    ops->show();
}

void ui_nav_push(const ui_page_ops_t *ops, void *arg) {
  ui_nav_push_on(lv_screen_active(), ops, arg);
}

void ui_nav_pop(void) {
  /* Children share this as their return callback, so a repeated or late
   * return lands here with the root on top. Only replace or clear remove it. */
  if (s.depth <= 1)
    return;

  const ui_page_ops_t *popped = s.frames[--s.depth].ops;
  s.frames[s.depth].ops = NULL;
  s.frames[s.depth].gen = 0;

  if (popped && popped->destroy)
    popped->destroy();

  resume_top();
}

void ui_nav_pop_to_root(void) {
  if (s.depth <= 1)
    return;

  while (s.depth > 1) {
    const ui_page_ops_t *popped = s.frames[--s.depth].ops;
    s.frames[s.depth].ops = NULL;
    s.frames[s.depth].gen = 0;
    if (popped && popped->destroy)
      popped->destroy();
  }

  resume_top();
}

void ui_nav_clear(void) {
  session_cleanup_unregister(ui_nav_clear);
  while (s.depth > 0) {
    const ui_page_ops_t *popped = s.frames[--s.depth].ops;
    s.frames[s.depth].ops = NULL;
    s.frames[s.depth].gen = 0;
    if (popped && popped->destroy)
      popped->destroy();
  }
}

void ui_nav_replace_root_on(lv_obj_t *parent, const ui_page_ops_t *ops,
                            void *arg) {
  ui_nav_clear();
  ui_nav_push_on(parent, ops, arg);
}

size_t ui_nav_depth(void) { return s.depth; }
