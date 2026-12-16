/*
 * Scan Page
 * Universal QR content detection: PSBT, message, descriptor, address, mnemonic.
 * This file owns the page lifecycle, the shared flow context, and the
 * two-layer content dispatch; the review and signing screens live in the
 * scan_*.c siblings.
 */

#include "scan.h"
#include "../../core/bip138_backup.h"
#include "../../core/bip322.h"
#include "../../core/kef.h"
#include "../../core/key.h"
#include "../../core/message_sign.h"
#include "../../core/payload_classify.h"
#include "../../core/psbt.h"
#include "../../core/wallet.h"
#include "../../qr/parser.h"
#include "../../ui/dialog.h"
#include "../../ui/oneshot.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/text_file.h"
#include "../bip_flow/bip_flow.h"
#include "../load_descriptor_storage.h"
#include "../shared/address_checker.h"
#include "../shared/descriptor_loader.h"
#include "../shared/kef_decrypt_page.h"
#include "../shared/qr_scanner.h"
#include "scan_internal.h"
#include "sd_card.h"
#include "types/bytes_type.h"
#include "types/psbt.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_psbt.h>

scan_ctx_t scan_ctx = {
    .export_dir = SD_CARD_MOUNT_POINT,
    .qr_format = FORMAT_NONE,
};

static ui_oneshot_t deferred_timer;
static uint8_t *pending_bip138 = NULL;
static size_t pending_bip138_len = 0;

// Shows a progress dialog and runs cb from a one-shot timer so LVGL renders
// the dialog before the slow work starts.
void scan_defer_with_progress(const char *title, const char *text,
                              lv_timer_cb_t cb) {
  scan_ctx.progress_dialog =
      dialog_show_progress(title, text, DIALOG_STYLE_OVERLAY);
  ui_oneshot_start(&deferred_timer, cb, 50);
}

static void scan_kef_return_cb(void);
static void scan_kef_success_cb(const uint8_t *data, size_t len);

void scan_dismiss_progress(void) {
  if (scan_ctx.progress_dialog) {
    lv_obj_del(scan_ctx.progress_dialog);
    scan_ctx.progress_dialog = NULL;
  }
}

// Classify an already-assembled blob and route it to the matching review
// screen. Shared by the QR scanner and the SD-card loader, so it must not touch
// any qr_scanner_page_* state — the caller tears the scanner down first. Takes
// ownership of qr_content (frees it). When parse_success is already true on
// entry (a binary PSBT decoded by layer 1), qr_content must be NULL.
static void finish_dispatch(char *qr_content, size_t qr_content_len,
                            bool parse_success, int detected_format) {
  scan_ctx.is_message_sign = false;

  if (!parse_success && qr_content &&
      bip_flow_can_handle((const uint8_t *)qr_content, qr_content_len)) {
    bip_flow_start(lv_screen_active(), (const uint8_t *)qr_content,
                   qr_content_len, scan_ctx.return_cb);
    free(qr_content);
    return;
  }

  // Layer 2: plaintext/binary heuristics — classify in core/payload_classify
  if (!parse_success && qr_content) {
    payload_classification_t c;
    payload_classify_text(qr_content, qr_content_len, &c);

    switch (c.kind) {
    case PAYLOAD_KIND_MESSAGE_SIGN:
      message_sign_free_parsed(&scan_ctx.message);
      scan_ctx.message = c.message;
      memset(&c.message, 0, sizeof(c.message));
      scan_ctx.is_message_sign = true;
      parse_success = true;
      break;

    case PAYLOAD_KIND_INVALID_MESSAGE_SIGN:
      payload_classify_free(&c);
      dialog_show_error_timeout("Invalid message signing request",
                                scan_ctx.return_cb, 0);
      SECURE_FREE_STRING(qr_content);
      return;

    case PAYLOAD_KIND_PSBT:
      scan_psbt_cleanup();
      scan_ctx.psbt = c.psbt;
      c.psbt = NULL;
      scan_ctx.source_base64 = c.psbt_is_base64;
      parse_success = true;
      break;

    case PAYLOAD_KIND_DESCRIPTOR:
      payload_classify_free(&c);
      scan_handle_descriptor(qr_content);
      SECURE_FREE_STRING(qr_content);
      return;

    case PAYLOAD_KIND_ADDRESS: {
      wallet_network_t net = wallet_get_network();
      unsigned on = c.address_network;
      payload_classify_free(&c);
      if (on & (1u << net)) {
        scan_handle_address(qr_content);
      } else {
        wallet_network_t of =
            on & PAYLOAD_ADDRESS_MAINNET   ? WALLET_NETWORK_MAINNET
            : on & PAYLOAD_ADDRESS_TESTNET ? WALLET_NETWORK_TESTNET
                                           : WALLET_NETWORK_REGTEST;
        char msg[64];
        snprintf(msg, sizeof(msg), "Address is for %s, wallet is on %s",
                 wallet_network_name(of), wallet_network_name(net));
        dialog_show_error_timeout(msg, scan_ctx.return_cb, 3000);
      }
      SECURE_FREE_STRING(qr_content);
      return;
    }

    case PAYLOAD_KIND_MNEMONIC:
      payload_classify_free(&c);
      scan_handle_mnemonic(qr_content, qr_content_len);
      SECURE_FREE_STRING(qr_content);
      return;

    case PAYLOAD_KIND_KEF:
      SECURE_FREE_STRING(qr_content);
      kef_decrypt_page_create(lv_screen_active(), scan_kef_return_cb,
                              scan_kef_success_cb, c.kef_envelope,
                              c.kef_envelope_len);
      kef_decrypt_page_show();
      payload_classify_free(&c);
      return;

    case PAYLOAD_KIND_UNKNOWN:
    default:
      break;
    }

    payload_classify_free(&c);
    SECURE_FREE_STRING(qr_content);
  }

  if (parse_success) {
    if (scan_ctx.is_message_sign) {
      scan_message_create_display();
    } else {
      scan_ctx.qr_format = detected_format;

      if (scan_psbt_check_mismatch()) {
        return;
      }

      if (bip322_detect(scan_ctx.psbt)) {
        if (!bip322_parse(scan_ctx.psbt, scan_ctx.is_testnet,
                          &scan_ctx.bip322)) {
          scan_psbt_fail(SCAN_PSBT_INVALID, "Invalid BIP322 message request",
                         scan_ctx.return_cb, 0);
          return;
        }
        scan_ctx.is_bip322 = true;
        scan_bip322_create_display();
        return;
      }

      scan_psbt_resume_review(true);
    }
  } else {
    scan_psbt_fail(SCAN_PSBT_INVALID, "Unrecognized format", scan_ctx.return_cb,
                   0);
  }
}

bool scan_psbt_report_failure(scan_psbt_failure_t failure,
                              const char *message) {
  scan_psbt_failed_cb_t cb = scan_ctx.psbt_failed_cb;
  if (!cb)
    return false;
  void *user_data = scan_ctx.psbt_user_data;
  scan_ctx.psbt_signed_cb = NULL;
  scan_ctx.psbt_failed_cb = NULL;
  scan_ctx.psbt_user_data = NULL;
  scan_page_hide();
  cb(failure, message, user_data);
  return true;
}

void scan_psbt_fail(scan_psbt_failure_t failure, const char *message,
                    void (*local_cb)(void), uint32_t timeout_ms) {
  // Reported first: the caller's answer would cover the dialog
  bool reported = scan_psbt_report_failure(failure, message);
  dialog_show_error_timeout(message, reported ? NULL : local_cb, timeout_ms);
}

// Camera teardown plus payload parsing — for large PSBTs this can take over a
// second, so it runs behind the progress dialog from a one-shot timer.
static void process_scan_result(void) {
  int detected_format = qr_scanner_get_format();

  char *qr_content = NULL;
  size_t qr_content_len = 0;
  bool parse_success = false;

  if (detected_format == FORMAT_UR) {
    const char *ur_type = NULL;
    const uint8_t *cbor_data = NULL;
    size_t cbor_len = 0;

    if (qr_scanner_get_ur_result(&ur_type, &cbor_data, &cbor_len)) {
      // Layer 1: UR type hints
      if (ur_type && strcmp(ur_type, "crypto-psbt") == 0) {
        // PSBT via UR
        psbt_data_t *psbt_data = psbt_from_cbor(cbor_data, cbor_len);
        if (psbt_data) {
          size_t psbt_len;
          const uint8_t *psbt_bytes = psbt_get_data(psbt_data, &psbt_len);
          if (psbt_bytes) {
            scan_psbt_cleanup();
            parse_success =
                psbt_parse_payload(psbt_bytes, psbt_len, &scan_ctx.psbt);
          }
          psbt_free(psbt_data);
        }
      } else if (ur_type && (strcmp(ur_type, "crypto-output") == 0 ||
                             strcmp(ur_type, "crypto-account") == 0)) {
        // Descriptor via UR — extract before destroying scanner
        char *desc = descriptor_extract_from_scanner();
        qr_scanner_page_hide();
        qr_scanner_page_destroy();
        if (desc) {
          scan_handle_descriptor(desc);
          free(desc);
        } else {
          dialog_show_error_timeout("Failed to parse descriptor",
                                    scan_ctx.return_cb, 0);
        }
        return;
      } else if (ur_type && strcmp(ur_type, "bytes") == 0) {
        // UR bytes: decode to string, fall through to Layer 2
        bytes_data_t *bytes = bytes_from_cbor(cbor_data, cbor_len);
        if (bytes) {
          size_t len = 0;
          const uint8_t *data = bytes_get_data(bytes, &len);
          if (data && len > 0) {
            qr_content = strndup((const char *)data, len);
            qr_content_len = len;
          }
          bytes_free(bytes);
        }
      }
    }
  } else if (detected_format == FORMAT_BBQR) {
    /* BBQr can carry any payload type — file_type 'P' for raw PSBT
     * bytes, 'U' for UTF-8 text (descriptor / mnemonic / address /
     * signed-message). Try the binary-PSBT path first; on failure,
     * keep qr_content alive so layer 2's text-mode detectors get a
     * shot at it. The decoded payload from qr_parser_result is
     * NUL-terminated (parser.c:301), so it's safe to treat as a C
     * string in the layer-2 detectors. */
    char bbqr_file_type = qr_scanner_get_bbqr_file_type();
    qr_content = qr_scanner_get_completed_content_with_len(&qr_content_len);
    if (qr_content && qr_content_len > 0) {
      if (bbqr_file_type == 'B' &&
          bip_flow_can_handle((const uint8_t *)qr_content, qr_content_len)) {
        qr_scanner_page_hide();
        qr_scanner_page_destroy();
        bip_flow_start(lv_screen_active(), (const uint8_t *)qr_content,
                       qr_content_len, scan_ctx.return_cb);
        free(qr_content);
        return;
      }
      scan_psbt_cleanup();
      parse_success = psbt_parse_payload((const uint8_t *)qr_content,
                                         qr_content_len, &scan_ctx.psbt);
      if (parse_success) {
        free(qr_content);
        qr_content = NULL;
      } else if (bbqr_file_type == 'P') {
        /* Header explicitly says PSBT — don't let the text detectors (or
         * the KEF prompt) misclassify raw PSBT bytes. */
        free(qr_content);
        qr_scanner_page_hide();
        qr_scanner_page_destroy();
        dialog_show_error_timeout("Invalid PSBT data", scan_ctx.return_cb, 0);
        return;
      }
    }
  } else {
    // Other formats (PMOFN, NONE) — get content with length for binary formats
    qr_content = qr_scanner_get_completed_content_with_len(&qr_content_len);
  }

  qr_scanner_page_hide();
  qr_scanner_page_destroy();

  finish_dispatch(qr_content, qr_content_len, parse_success, detected_format);
}

static void deferred_scan_process_cb(lv_timer_t *timer) {
  (void)timer;
  process_scan_result();
  scan_dismiss_progress();
}

static void return_from_qr_scanner_cb(void) {
  if (!qr_scanner_has_completed_result()) {
    qr_scanner_page_hide();
    qr_scanner_page_destroy();
    if (scan_ctx.return_cb)
      scan_ctx.return_cb();
    return;
  }

  // Parsing large PSBTs can take over a second — show a progress dialog and
  // defer the work to a one-shot timer so LVGL gets to render it first.
  scan_defer_with_progress("Scan", "Processing...", deferred_scan_process_cb);
}

// Resets the signed-PSBT export context. A scanned PSBT has no source folder
// or file name — a saved signature lands at the card root in binary, unless
// layer 2 detects base64 text; a file load passes the folder it came from and
// its name.
static void reset_export_context(const char *save_dir,
                                 const char *source_name) {
  scan_ctx.source_base64 = false;
  snprintf(scan_ctx.export_dir, sizeof(scan_ctx.export_dir), "%s",
           save_dir ? save_dir : SD_CARD_MOUNT_POINT);
  snprintf(scan_ctx.source_name, sizeof(scan_ctx.source_name), "%s",
           source_name ? source_name : "");
}

static void scan_kef_return_cb(void) {
  kef_decrypt_page_destroy();
  if (scan_ctx.return_cb)
    scan_ctx.return_cb();
}

static void scan_kef_success_cb(const uint8_t *data, size_t len) {
  // Copy before destroying the page (data is page-owned) and NUL-terminate so
  // the layer-2 text detectors can treat it as a C string.
  char *content = malloc(len + 1);
  if (content) {
    memcpy(content, data, len);
    content[len] = '\0';
  }
  kef_decrypt_page_destroy();
  if (!content) {
    dialog_show_error_timeout("Out of memory", scan_ctx.return_cb, 0);
    return;
  }
  // The decrypted payload is a descriptor (text) or mnemonic (compact SeedQR
  // bytes) — re-run the layer-2 heuristics on it.
  finish_dispatch(content, len, false, FORMAT_NONE);
}

static void deferred_bip138_cb(lv_timer_t *timer) {
  (void)timer;
  char *descriptor = NULL;
  bool opened = bip138_backup_decrypt_any(pending_bip138, pending_bip138_len,
                                          &descriptor, NULL, NULL);
  free(pending_bip138);
  pending_bip138 = NULL;
  pending_bip138_len = 0;
  scan_dismiss_progress();
  if (!opened) {
    dialog_show_error_timeout("Backup is not addressed to the loaded key",
                              scan_ctx.return_cb, 0);
    return;
  }
  scan_handle_descriptor(descriptor);
  SECURE_FREE_STRING(descriptor);
}

static void scan_handle_bip138(const uint8_t *data, size_t len) {
  free(pending_bip138);
  pending_bip138_len = 0;
  pending_bip138 = malloc(len);
  if (!pending_bip138) {
    dialog_show_error_timeout("Out of memory", scan_ctx.return_cb, 0);
    return;
  }
  memcpy(pending_bip138, data, len);
  pending_bip138_len = len;
  scan_defer_with_progress("Descriptor Backup", "Opening backup...",
                           deferred_bip138_cb);
}

void scan_load_content(lv_obj_t *parent, const uint8_t *data, size_t len,
                       const char *save_dir, const char *source_name,
                       void (*return_cb)(void), void (*complete_cb)(void)) {
  session_cleanup_register(scan_page_destroy);
  if (!parent || !data || len == 0)
    return;

  reset_export_context(save_dir, source_name);
  scan_ctx.return_cb = return_cb;
  scan_ctx.complete_cb = complete_cb;
  scan_ctx.psbt_signed_cb = NULL;
  scan_ctx.psbt_failed_cb = NULL;
  scan_ctx.psbt_user_data = NULL;
  scan_ctx.screen = theme_create_page_container(parent);

  // A file may hold a serialized binary PSBT — try that first (mirroring the
  // BBQr path); otherwise normalize the text for the layer-2 detectors.
  scan_psbt_cleanup();
  bool parse_success = psbt_parse_payload(data, len, &scan_ctx.psbt);

  if (!parse_success && bip138_backup_detect(data, len)) {
    scan_handle_bip138(data, len);
    return;
  }

  char *content = NULL;
  if (!parse_success) {
    content = text_file_normalize(data, len);
    if (!content) {
      dialog_show_error_timeout("No loadable content in file",
                                scan_ctx.return_cb, 0);
      return;
    }
  }

  finish_dispatch(content, content ? strlen(content) : len, parse_success,
                  FORMAT_NONE);
}

void scan_review_psbt(lv_obj_t *parent, const uint8_t *data, size_t len,
                      void (*return_cb)(void), void (*complete_cb)(void),
                      scan_psbt_signed_cb_t signed_cb,
                      scan_psbt_failed_cb_t failed_cb, void *user_data) {
  session_cleanup_register(scan_page_destroy);
  if (!parent)
    return;

  reset_export_context(NULL, NULL);
  scan_ctx.return_cb = return_cb;
  scan_ctx.complete_cb = complete_cb;
  scan_ctx.psbt_signed_cb = signed_cb;
  scan_ctx.psbt_failed_cb = failed_cb;
  scan_ctx.psbt_user_data = user_data;
  // A request the scan page read is reviewed in that page's container
  if (!scan_ctx.screen)
    scan_ctx.screen = theme_create_page_container(parent);
  scan_page_show();

  scan_psbt_cleanup();
  bool parsed = psbt_parse_payload(data, len, &scan_ctx.psbt);
  finish_dispatch(NULL, len, parsed, FORMAT_NONE);
}

void scan_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(scan_page_destroy);
  if (!parent || !key_is_loaded()) {
    return;
  }

  scan_ctx.return_cb = return_cb;
  scan_ctx.complete_cb = NULL;
  scan_ctx.psbt_signed_cb = NULL;
  scan_ctx.psbt_failed_cb = NULL;
  scan_ctx.psbt_user_data = NULL;
  reset_export_context(NULL, NULL);

  scan_ctx.screen = theme_create_page_container(parent);
  qr_scanner_page_create(NULL, return_from_qr_scanner_cb);
  qr_scanner_page_show();
}

void scan_page_show(void) { ui_show(scan_ctx.screen); }

void scan_page_hide(void) { ui_hide(scan_ctx.screen); }

void scan_page_destroy(void) {
  session_cleanup_unregister(scan_page_destroy);
  ui_oneshot_cancel(&deferred_timer);
  scan_dismiss_progress();
  free(pending_bip138);
  pending_bip138 = NULL;
  pending_bip138_len = 0;
  scan_export_destroy_menu();
  qr_scanner_page_destroy();
  load_descriptor_storage_page_destroy();
  descriptor_loader_destroy_source_menu();
  address_checker_destroy();

  scan_psbt_cleanup();

  SECURE_FREE_STRING(scan_ctx.scanned_mnemonic);

  if (scan_ctx.tx_diagram) {
    sankey_diagram_destroy(scan_ctx.tx_diagram);
    scan_ctx.tx_diagram = NULL;
  }

  scan_ctx.info_container = NULL;

  if (scan_ctx.screen) {
    lv_obj_del(scan_ctx.screen);
    scan_ctx.screen = NULL;
  }

  scan_ctx.return_cb = NULL;
  scan_ctx.complete_cb = NULL;
  scan_ctx.psbt_signed_cb = NULL;
  scan_ctx.psbt_failed_cb = NULL;
  scan_ctx.psbt_user_data = NULL;
}
