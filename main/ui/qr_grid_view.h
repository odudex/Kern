/*
 * Interactive QR Grid View
 *
 * Reusable QR display component supporting three viewing modes:
 *   - UI_QR_VIEW_STANDARD: full QR with quiet-zone padding
 *   - UI_QR_VIEW_REGIONS:  grid overlay with row/column labels and tap/swipe
 *                          region shading (for manual transcription)
 *   - UI_QR_VIEW_ZOOMED:   magnified single-region canvas with live drag
 *                          sliding and edge clamping
 */

#ifndef UI_QR_GRID_VIEW_H
#define UI_QR_GRID_VIEW_H

#include <lvgl.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  UI_QR_VIEW_STANDARD = 0,
  UI_QR_VIEW_REGIONS = 1,
  UI_QR_VIEW_ZOOMED = 2,
} ui_qr_view_mode_t;

typedef struct ui_qr_grid_view ui_qr_grid_view_t;

/* Create a QR grid view filling the available square inside `parent`.
 * `parent` should already have its layout computed (lv_obj_update_layout) so
 * its content width and height are known. */
ui_qr_grid_view_t *ui_qr_grid_view_create(lv_obj_t *parent);

/* Switch between Standard, Regions, and Zoomed view modes. */
void ui_qr_grid_view_set_mode(ui_qr_grid_view_t *view, ui_qr_view_mode_t mode);

/* Encode and display a text payload (optimal numeric/alphanumeric/byte mode).
 * Resets the region cursor. Does not retain the `text` pointer. */
void ui_qr_grid_view_set_text(ui_qr_grid_view_t *view, const char *text);

/* Encode and display a binary payload (byte mode). Resets the region cursor.
 * Does not retain the `data` pointer. */
void ui_qr_grid_view_set_binary(ui_qr_grid_view_t *view, const uint8_t *data,
                                size_t len);

/* Tear down overlays/widgets and securely wipe the encoded QR buffer.
 * Safe to call with NULL. */
void ui_qr_grid_view_destroy(ui_qr_grid_view_t *view);

#endif // UI_QR_GRID_VIEW_H
