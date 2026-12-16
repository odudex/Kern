#ifndef DESCRIPTOR_LOADER_H
#define DESCRIPTOR_LOADER_H

#include "../../core/descriptor_validator.h"
#include "../../core/registry.h"
#include <lvgl.h>
#include <stdbool.h>

/**
 * Show error dialog for descriptor validation failures.
 * Returns true if an error was shown, false for non-error results
 * (SUCCESS, USER_DECLINED).
 */
bool descriptor_loader_show_error(
    const descriptor_validation_outcome_t *outcome);

/**
 * After a key load, tell the user if registered descriptors failed
 * verification and were skipped (registry_rejected_count). Shows nothing
 * otherwise; call it once the post-load page is on screen.
 */
void descriptor_loader_show_rejected_notice(void);

/**
 * Extract descriptor from QR scanner, normalize, and validate.
 * Cleans up scanner pages (hide + destroy). Calls validation_cb with result.
 * If extraction fails, shows an error dialog and calls error_cb, when not NULL,
 * once it closes.
 */
void descriptor_loader_process_scanner(validation_complete_cb validation_cb,
                                       void *user_data, void (*error_cb)(void));

/**
 * Process a descriptor from a raw string (e.g. loaded from storage).
 * Runs normalization and validation, same pipeline as process_scanner.
 *
 * @param descriptor_str  The raw descriptor string
 * @param validation_cb   Called with validation result
 * @param user_data       Passed to validation_cb
 */
void descriptor_loader_process_string(const char *descriptor_str,
                                      validation_complete_cb validation_cb,
                                      void *user_data);

/**
 * Process a descriptor with the normal warning and descriptor-info review UI,
 * but register it under a caller-supplied id/location instead of prompting.
 * The exact text is registered: no BlueWallet conversion and no derivation
 * suffix appended.
 */
void descriptor_loader_process_string_with_id(
    const char *descriptor_str, const char *id, storage_location_t loc,
    validation_complete_cb validation_cb, void *user_data);

/**
 * Watch-only (keyless) variant of process_string: normalize, infer the network
 * from the descriptor, enter watch-only mode, and validate/load without a key.
 * Reuses the same "Load?" dialog. validation_cb receives VALIDATION_PARSE_ERROR
 * if the string isn't a parseable descriptor (so the caller can treat it as
 * unidentified content). Used by the login Scan flow.
 */
void descriptor_loader_process_string_watch_only(
    const char *descriptor_str, validation_complete_cb validation_cb,
    void *user_data);

/**
 * After a successful keyed load, offer to keep the descriptor for this session
 * only or to register it as a BIP138 backup on flash or SD card (which asks
 * for a name). done_cb runs once the user is through, whatever they chose.
 */
void descriptor_loader_show_loaded_menu(const char *session_id,
                                        void (*done_cb)(void));

/**
 * Ask whether to unregister `entry`: its alias with the review of its
 * descriptor it was loaded with. False when the review cannot be built;
 * proceed is then never called.
 */
KERN_WARN_UNUSED_RESULT bool descriptor_loader_confirm_unregister(
    const registry_entry_t *entry,
    void (*proceed)(bool confirmed, void *user_data));

/**
 * Show a source selection menu for loading descriptors.
 * Presents QR / Flash / SD Card options.
 *
 * @param parent   Parent LVGL object for the menu
 * @param qr_cb    Called when "From QR Code" is selected
 * @param flash_cb Called when "From Flash" is selected
 * @param sd_cb    Called when "From SD Card" is selected
 * @param back_cb  Called when user dismisses the menu
 */
void descriptor_loader_show_source_menu(lv_obj_t *parent, void (*qr_cb)(void),
                                        void (*flash_cb)(void),
                                        void (*sd_cb)(void),
                                        void (*back_cb)(void));

/**
 * Destroy the source selection menu if it exists.
 */
void descriptor_loader_destroy_source_menu(void);

/**
 * Extract descriptor string from QR scanner results.
 * Handles UR format (crypto-output, crypto-account) and plain text.
 * Must be called after a successful QR scan while scanner state is valid.
 *
 * @return Descriptor string (caller must free), or NULL on failure
 */
char *descriptor_extract_from_scanner(void);

/**
 * Render a miniscript policy (keys already replaced by letter IDs) as an
 * indented tree with semantic colors: logic operators highlighted, timelocks
 * accented with ~duration/date notes, structural plumbing dimmed. Letters in
 * `our_letters` (e.g. "AC", may be NULL/empty) get the highlight color.
 *
 * @return Container with the rendered lines, or NULL if the policy could not
 *         be rendered.
 */
lv_obj_t *descriptor_policy_view_create(lv_obj_t *parent, const char *policy,
                                        const char *our_letters);

#endif // DESCRIPTOR_LOADER_H
