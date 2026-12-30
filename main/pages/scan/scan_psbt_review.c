/*
 * PSBT review: parse, network check, input/output classification, the review
 * screen, and the on-the-fly descriptor load offered by the sign-policy gate.
 */

#include "../../core/psbt.h"
#include "../../core/psbt_review.h"
#include "../../core/registry.h"
#include "../../core/sp_psbt.h"
#include "../../core/wallet.h"
#include "../../qr/parser.h"
#include "../../ui/dialog.h"
#include "../../ui/sankey.h"
#include "../../ui/theme_widgets.h"
#include "../load_descriptor_storage.h"
#include "../shared/descriptor_loader.h"
#include "../shared/qr_scanner.h"
#include "psbt_sign_policy.h"
#include "scan_internal.h"
#include <inttypes.h>
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_psbt.h>

static void psbt_offer_descriptor_cb(void);
static void psbt_desc_menu_back_cb(void);
static void psbt_desc_qr_cb(void);
static void psbt_desc_flash_cb(void);
static void psbt_desc_sd_cb(void);
static bool create_psbt_info_display(const psbt_owners_t *owners,
                                     bool shares_only);

// Fee share of the inputs at which the review screen stops calling it normal.
#define HIGH_FEE_PERCENT 10u
// Past these counts a section collapses to a single totals row.
#define NONSTANDARD_INPUT_INLINE_THRESHOLD 4
#define SELF_TRANSFER_INLINE_THRESHOLD 4

// Why the policy gate last refused the PSBT
static scan_psbt_failure_t policy_refusal;

static const char *policy_refusal_message(scan_psbt_failure_t refusal) {
  switch (refusal) {
  case SCAN_PSBT_NOTHING_TO_SIGN:
    return "No input matches this wallet's signing policy";
  case SCAN_PSBT_REFUSED:
    return "Refused by a signing setting";
  default:
    return "PSBT cannot be signed safely";
  }
}
static void policy_reject_dismissed_cb(void *user_data) {
  (void)user_data;
  if (scan_psbt_report_failure(policy_refusal,
                               policy_refusal_message(policy_refusal)))
    return;
  if (scan_ctx.return_cb)
    scan_ctx.return_cb();
}

// Re-runs the policy gate against the retained PSBT. With offer_descriptor the
// expected-owned rejection becomes an offer to load a descriptor; without it
// the gate falls back to the plain rejection dialog.
void scan_psbt_resume_review(bool offer_descriptor) {
  psbt_owners_t owners;
  if (!psbt_review_classify_owners(scan_ctx.psbt, scan_ctx.is_testnet,
                                   &owners)) {
    scan_psbt_fail(SCAN_PSBT_INVALID, "Invalid PSBT data", scan_ctx.return_cb,
                   0);
    return;
  }
  if (psbt_sign_policy_allows_review(
          scan_ctx.psbt, &owners, policy_reject_dismissed_cb,
          offer_descriptor ? psbt_offer_descriptor_cb : NULL,
          &policy_refusal) &&
      !create_psbt_info_display(&owners, false))
    scan_psbt_fail(SCAN_PSBT_INVALID, "Invalid PSBT data", scan_ctx.return_cb,
                   0);
  psbt_review_free_owners(&owners);
}

static void psbt_offer_descriptor_cb(void) {
  descriptor_loader_show_source_menu(scan_ctx.screen, psbt_desc_qr_cb,
                                     psbt_desc_flash_cb, psbt_desc_sd_cb,
                                     psbt_desc_menu_back_cb);
}

static void psbt_desc_menu_back_cb(void) {
  descriptor_loader_destroy_source_menu();
  scan_psbt_resume_review(false);
}

static void
psbt_descriptor_validation_cb(const descriptor_validation_outcome_t *outcome,
                              void *user_data) {
  (void)user_data;
  // Resumed first: the review's prompt would cover the error
  scan_psbt_resume_review(true);
  descriptor_loader_show_error(outcome);
}

static void psbt_descriptor_unreadable_cb(void) {
  scan_psbt_resume_review(true);
}

static void return_from_descriptor_scanner_cb(void) {
  if (!qr_scanner_has_completed_result()) {
    qr_scanner_page_hide();
    qr_scanner_page_destroy();
    scan_psbt_resume_review(false);
    return;
  }
  descriptor_loader_process_scanner(psbt_descriptor_validation_cb, NULL,
                                    psbt_descriptor_unreadable_cb);
}

static void psbt_desc_qr_cb(void) {
  descriptor_loader_destroy_source_menu();
  qr_scanner_page_create(NULL, return_from_descriptor_scanner_cb);
  qr_scanner_page_show();
}

static void psbt_desc_storage_return_cb(void) {
  load_descriptor_storage_page_destroy();
  scan_psbt_resume_review(false);
}

static void psbt_desc_storage_success_cb(void) {
  load_descriptor_storage_page_destroy();
  scan_psbt_resume_review(true);
}

static void psbt_desc_flash_cb(void) {
  descriptor_loader_destroy_source_menu();
  load_descriptor_storage_page_create(
      lv_screen_active(), psbt_desc_storage_return_cb,
      psbt_desc_storage_success_cb, STORAGE_FLASH);
  load_descriptor_storage_page_show();
}

static void psbt_desc_sd_cb(void) {
  descriptor_loader_destroy_source_menu();
  load_descriptor_storage_page_create(lv_screen_active(),
                                      psbt_desc_storage_return_cb,
                                      psbt_desc_storage_success_cb, STORAGE_SD);
  load_descriptor_storage_page_show();
}

static void mismatch_dialog_cb(void *user_data) {
  scan_psbt_cleanup();
  if (scan_psbt_report_failure(SCAN_PSBT_NETWORK_MISMATCH,
                               "PSBT is for another network"))
    return;
  if (scan_ctx.return_cb) {
    scan_ctx.return_cb();
  }
}

static scan_psbt_failure_t sp_psbt_failure(sp_psbt_result_t result) {
  switch (result) {
  case SP_PSBT_ERR_KEYS:
  case SP_PSBT_ERR_CRYPTO:
    return SCAN_PSBT_INTERNAL;
  default:
    return SCAN_PSBT_INVALID;
  }
}

// Another signer still owes a share, so no output can be derived and nothing
// may be signed (BIP375): the review offers to send our shares back alone
static void offer_shares_only(bool is_testnet) {
  sp_share_t *shares = NULL;
  size_t count = 0;
  if (!sp_psbt_shares_alloc(scan_ctx.psbt, is_testnet, &shares, &count)) {
    scan_psbt_fail(SCAN_PSBT_INTERNAL, "Silent payment shares unavailable",
                   scan_ctx.return_cb, 0);
    return;
  }
  free(shares);
  if (!count) {
    scan_psbt_fail(SCAN_PSBT_NOTHING_TO_SIGN,
                   sp_psbt_result_message(SP_PSBT_PENDING), scan_ctx.return_cb,
                   0);
    return;
  }
  psbt_owners_t owners;
  if (!psbt_review_classify_owners(scan_ctx.psbt, is_testnet, &owners) ||
      !create_psbt_info_display(&owners, true))
    scan_psbt_fail(SCAN_PSBT_INVALID, "Invalid PSBT data", scan_ctx.return_cb,
                   0);
  psbt_review_free_owners(&owners);
}

bool scan_psbt_complete_silent_payments(void) {
  if (!scan_ctx.psbt || !sp_psbt_has_fields(scan_ctx.psbt))
    return false;
  bool is_testnet = wallet_get_network() != WALLET_NETWORK_MAINNET;
  // The signing policy gates our shares as it gates our signatures. A
  // descriptor loaded from the expected-owned refusal would resume the
  // signature review, not this round, so none is offered.
  psbt_owners_t owners;
  if (!psbt_review_classify_owners(scan_ctx.psbt, is_testnet, &owners)) {
    scan_psbt_fail(SCAN_PSBT_INVALID, "Invalid PSBT data", scan_ctx.return_cb,
                   0);
    return true;
  }
  bool allowed = psbt_sign_policy_allows_review(scan_ctx.psbt, &owners,
                                                policy_reject_dismissed_cb,
                                                NULL, &policy_refusal);
  psbt_review_free_owners(&owners);
  if (!allowed)
    return true;
  sp_psbt_result_t result = sp_psbt_complete(&scan_ctx.psbt, is_testnet);
  if (result == SP_PSBT_OK)
    return false;
  if (result == SP_PSBT_PENDING)
    offer_shares_only(is_testnet);
  else
    scan_psbt_fail(sp_psbt_failure(result), sp_psbt_result_message(result),
                   scan_ctx.return_cb, 0);
  return true;
}

bool scan_psbt_check_mismatch(void) {
  if (!scan_ctx.psbt) {
    return false;
  }

  wallet_network_t wallet_net = wallet_get_network();
  bool wallet_is_testnet = (wallet_net != WALLET_NETWORK_MAINNET);

  // Silent payment fields carry no key origin, so the wallet network applies
  scan_ctx.is_testnet = sp_psbt_has_fields(scan_ctx.psbt)
                            ? wallet_is_testnet
                            : psbt_detect_network(scan_ctx.psbt);

  bool network_mismatch = (scan_ctx.is_testnet != wallet_is_testnet);

  if (!network_mismatch) {
    return false;
  }

  char message[256];
  snprintf(message, sizeof(message),
           "PSBT requires different settings for proper change detection:\n\n"
           "  Network:  %s -> %s\n"
           "\nGo to Settings %s to update\nconfiguration before signing.",
           wallet_network_name(wallet_net),
           scan_ctx.is_testnet ? "Testnet" : "Mainnet", LV_SYMBOL_SETTINGS);

  dialog_show_info("Configuration Mismatch", message, mismatch_dialog_cb, NULL,
                   DIALOG_STYLE_FULLSCREEN);

  return true;
}

/* ---------- widgets shared by the sections ---------- */

static lv_obj_t *section_title(lv_obj_t *parent, const char *text,
                               lv_color_t color, bool spaced) {
  lv_obj_t *title = theme_create_label(parent, text, false);
  theme_apply_label(title, true);
  lv_obj_set_style_text_color(title, color, 0);
  if (spaced)
    lv_obj_set_style_margin_top(title, 15, 0);
  lv_obj_set_width(title, LV_PCT(100));
  return title;
}

static lv_obj_t *indented_amount_row(lv_obj_t *parent, const char *prefix,
                                     uint64_t sats) {
  lv_obj_t *row =
      scan_create_btc_value_row(parent, prefix, sats, primary_color());
  lv_obj_set_width(row, LV_PCT(100));
  lv_obj_set_style_pad_left(row, 20, 0);
  return row;
}

static lv_color_t output_type_color(psbt_output_type_t type) {
  switch (type) {
  case PSBT_OUTPUT_CHANGE:
    return good_color();
  case PSBT_OUTPUT_EXPECTED_OWNED:
    return error_color();
  case PSBT_OUTPUT_SPEND:
    return highlight_color();
  case PSBT_OUTPUT_SELF_TRANSFER:
  case PSBT_OUTPUT_OWNED_UNSAFE:
  default:
    return accent_color();
  }
}

/* ---------- diagram ---------- */

static bool render_diagram(lv_obj_t *parent, const psbt_review_t *d) {
  size_t diagram_outputs = d->num_outputs + (d->fee > 0 ? 1 : 0);
  uint64_t *in_amounts = malloc(d->num_inputs * sizeof(uint64_t));
  lv_color_t *in_colors = malloc(d->num_inputs * sizeof(lv_color_t));
  uint64_t *out_amounts = malloc(diagram_outputs * sizeof(uint64_t));
  lv_color_t *out_colors = malloc(diagram_outputs * sizeof(lv_color_t));
  if (!in_amounts || !in_colors || !out_amounts || !out_colors) {
    free(in_amounts);
    free(in_colors);
    free(out_amounts);
    free(out_colors);
    return false;
  }

  for (size_t i = 0; i < d->num_inputs; i++) {
    in_amounts[i] = d->inputs[i].value;
    in_colors[i] = d->inputs[i].ownership == PSBT_OWNERSHIP_EXTERNAL
                       ? error_color()
                       : primary_color();
  }

  /* Outputs are grouped by kind in the order the sections below use. */
  static const psbt_output_type_t order[] = {
      PSBT_OUTPUT_SELF_TRANSFER, PSBT_OUTPUT_CHANGE, PSBT_OUTPUT_OWNED_UNSAFE,
      PSBT_OUTPUT_EXPECTED_OWNED, PSBT_OUTPUT_SPEND};
  size_t idx = 0;
  for (size_t t = 0; t < sizeof(order) / sizeof(order[0]); t++) {
    for (size_t i = 0; i < d->num_outputs; i++) {
      if (d->outputs[i].type != order[t])
        continue;
      out_amounts[idx] = d->outputs[i].value;
      out_colors[idx] = output_type_color(order[t]);
      idx++;
    }
  }
  if (d->fee > 0) {
    out_amounts[idx] = d->fee;
    out_colors[idx] = error_color();
  }

  lv_obj_update_layout(parent);
  int32_t diagram_width = lv_obj_get_width(scan_ctx.screen) - 20;
  int32_t diagram_height = lv_obj_get_height(scan_ctx.screen) / 4;
  scan_ctx.tx_diagram =
      sankey_diagram_create(parent, diagram_width, diagram_height);
  if (scan_ctx.tx_diagram) {
    sankey_diagram_set_inputs(scan_ctx.tx_diagram, in_amounts, d->num_inputs,
                              in_colors);
    sankey_diagram_set_outputs(scan_ctx.tx_diagram, out_amounts,
                               diagram_outputs, out_colors);
    sankey_diagram_render(scan_ctx.tx_diagram);
  }
  free(in_amounts);
  free(in_colors);
  free(out_amounts);
  free(out_colors);

  size_t input_overflow =
      sankey_diagram_get_input_overflow(scan_ctx.tx_diagram);
  size_t output_overflow =
      sankey_diagram_get_output_overflow(scan_ctx.tx_diagram);
  if (input_overflow == 0 && output_overflow == 0)
    return true;

  lv_obj_t *overflow_row = lv_obj_create(parent);
  lv_obj_set_size(overflow_row, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(overflow_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(overflow_row, LV_FLEX_ALIGN_SPACE_BETWEEN,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_all(overflow_row, 0, 0);
  lv_obj_set_style_bg_opa(overflow_row, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(overflow_row, 0, 0);

  if (input_overflow > 0) {
    char overflow_text[32];
    snprintf(overflow_text, sizeof(overflow_text), "+%zu more", input_overflow);
    lv_obj_t *label = theme_create_label(overflow_row, overflow_text, false);
    lv_obj_set_style_text_color(label, secondary_color(), 0);
  } else {
    lv_obj_t *spacer = lv_obj_create(overflow_row);
    lv_obj_set_size(spacer, 1, 1);
    lv_obj_set_style_bg_opa(spacer, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(spacer, 0, 0);
  }

  if (output_overflow > 0) {
    char overflow_text[32];
    snprintf(overflow_text, sizeof(overflow_text), "+%zu more",
             output_overflow);
    lv_obj_t *label = theme_create_label(overflow_row, overflow_text, false);
    lv_obj_set_style_text_color(label, secondary_color(), 0);
  }
  return true;
}

/* "<amount> from <wallet>" / "<amount> to <wallet>", wrapping under the
 * amount when it does not fit beside it. */
static void append_policy_note(lv_obj_t *row, const char *preposition,
                               const char *policy) {
  lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW_WRAP);
  lv_obj_t *note = lv_label_create(row);
  lv_label_set_text_fmt(note, " %s %s", preposition, policy);
  lv_obj_set_style_text_font(note, theme_font_small(), 0);
  lv_obj_set_style_text_color(note, secondary_color(), 0);
  lv_label_set_long_mode(note, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_max_width(note, LV_PCT(100), 0);
}

/* A script with no address of a kind Kern knows says so above its
 * destination, which is then the address of an unknown witness version or the
 * raw script. */
static void render_destination(lv_obj_t *parent, const char *address,
                               psbt_destination_kind_t kind, size_t script_len,
                               lv_color_t color) {
  if (!address)
    return;
  if (kind == PSBT_DEST_ADDRESS) {
    scan_create_address_label(parent, address, color, ADDRESS_INDENT_PX);
    return;
  }
  char note[64];
  if (kind == PSBT_DEST_UNKNOWN_WITNESS)
    snprintf(note, sizeof(note), "Unknown witness version:");
  else
    snprintf(note, sizeof(note),
             "Non-standard script (%zu bytes):", script_len);
  lv_obj_t *label = theme_create_label(parent, note, false);
  lv_obj_set_style_text_color(label, error_color(), 0);
  lv_obj_set_style_text_font(label, theme_font_small(), 0);
  lv_obj_set_style_pad_left(label, ADDRESS_INDENT_PX, 0);
  scan_create_address_label(parent, address, error_color(), ADDRESS_INDENT_PX);
}

/* ---------- input sections ---------- */

/* One "Inputs(N): <amount> from <policy>" row per distinct signing policy of
 * the owned-safe inputs. The other ownership classes get their own warning
 * sections below, which already carry count, amount and path or address. */
static void render_input_policy_rows(lv_obj_t *parent, const psbt_review_t *d) {
  for (size_t i = 0; i < d->num_inputs; i++) {
    const char *policy = d->inputs[i].policy;
    if (policy[0] == '\0')
      continue;

    bool already = false;
    for (size_t j = 0; j < i; j++) {
      if (strcmp(d->inputs[j].policy, policy) == 0) {
        already = true;
        break;
      }
    }
    if (already)
      continue;

    size_t count = 0;
    uint64_t total = 0;
    for (size_t k = i; k < d->num_inputs; k++) {
      if (strcmp(d->inputs[k].policy, policy) == 0) {
        count++;
        total += d->inputs[k].value;
      }
    }

    char prefix[32];
    snprintf(prefix, sizeof(prefix), "Inputs(%zu): ", count);
    lv_obj_t *row =
        scan_create_btc_value_row(parent, prefix, total, primary_color());
    lv_obj_set_width(row, LV_PCT(100));
    append_policy_note(row, "from", policy);
  }
}

/* Owned inputs on a non-standard path collapse to a totals row when listing
 * them all would scroll-fatigue the review screen. */
static void render_nonstandard_inputs(lv_obj_t *parent,
                                      const psbt_review_t *d) {
  size_t count = 0;
  uint64_t total = 0;
  for (size_t i = 0; i < d->num_inputs; i++) {
    if (d->inputs[i].ownership == PSBT_OWNERSHIP_OWNED_UNSAFE) {
      count++;
      total += d->inputs[i].value;
    }
  }
  if (count == 0)
    return;

  if (count > NONSTANDARD_INPUT_INLINE_THRESHOLD) {
    char title[64];
    snprintf(title, sizeof(title),
             "Owned inputs, non-standard path (%zu): ", count);
    section_title(parent, title, accent_color(), true);
    indented_amount_row(parent, "Total: ", total);
    return;
  }

  section_title(parent, "Owned inputs (non-standard path): ", accent_color(),
                true);
  for (size_t i = 0; i < d->num_inputs; i++) {
    const psbt_review_input_t *in = &d->inputs[i];
    if (in->ownership != PSBT_OWNERSHIP_OWNED_UNSAFE)
      continue;
    char text[128];
    snprintf(text, sizeof(text), "Input %zu (%s): ", in->index,
             in->path[0] ? in->path : "?");
    indented_amount_row(parent, text, in->value);
  }
}

static void render_expected_inputs(lv_obj_t *parent, const psbt_review_t *d) {
  bool titled = false;
  for (size_t i = 0; i < d->num_inputs; i++) {
    const psbt_review_input_t *in = &d->inputs[i];
    if (in->ownership != PSBT_OWNERSHIP_EXPECTED_OWNED)
      continue;
    if (!titled) {
      section_title(parent,
                    "Expected ownership inputs (UNVERIFIED): ", error_color(),
                    true);
      titled = true;
    }
    char text[128];
    snprintf(text, sizeof(text), "Input %zu (%s): ", in->index,
             in->path[0] ? in->path : "?");
    indented_amount_row(parent, text, in->value);
  }
}

/* The Partial-signing gate has already passed, but the user must still see
 * what they are co-signing: we sign our inputs only and leave externals to
 * whoever holds those keys. Each external input's amount and address is
 * shown so a forgery (an attacker slipping their own address in) stands out. */
static void render_external_inputs(lv_obj_t *parent, const psbt_review_t *d) {
  if (d->external_inputs == 0)
    return;

  lv_obj_t *title = section_title(
      parent,
      "External inputs (NOT YOURS) -- you are co-signing:", error_color(),
      true);
  lv_label_set_long_mode(title, LV_LABEL_LONG_WRAP);

  for (size_t i = 0; i < d->num_inputs; i++) {
    const psbt_review_input_t *in = &d->inputs[i];
    if (in->ownership != PSBT_OWNERSHIP_EXTERNAL)
      continue;
    char text[64];
    snprintf(text, sizeof(text), "Input %zu: ", in->index);
    indented_amount_row(parent, text, in->value);
    render_destination(parent, in->address, in->dest_kind, in->script_len,
                       error_color());
  }
}

/* ---------- output sections ---------- */

/* Self-transfers collapse to a totals row past the inline threshold. */
static void render_self_transfers(lv_obj_t *parent, const psbt_review_t *d) {
  size_t count = 0;
  uint64_t total = 0;
  for (size_t i = 0; i < d->num_outputs; i++) {
    if (d->outputs[i].type == PSBT_OUTPUT_SELF_TRANSFER) {
      count++;
      total += d->outputs[i].value;
    }
  }
  if (count == 0)
    return;

  if (count > SELF_TRANSFER_INLINE_THRESHOLD) {
    char title[48];
    snprintf(title, sizeof(title), "Self-Transfer (%zu): ", count);
    section_title(parent, title, accent_color(), false);
    indented_amount_row(parent, "Total: ", total);
    return;
  }

  section_title(parent, "Self-Transfer: ", accent_color(), false);
  for (size_t i = 0; i < d->num_outputs; i++) {
    const psbt_review_output_t *out = &d->outputs[i];
    if (out->type != PSBT_OUTPUT_SELF_TRANSFER)
      continue;
    char text[64];
    if (out->sp_address)
      snprintf(text, sizeof(text), "Output %zu: ", out->index);
    else
      snprintf(text, sizeof(text),
               "%s #%u: ", out->change_chain ? "Change" : "Receive",
               out->address_index);
    lv_obj_t *row = indented_amount_row(parent, text, out->value);
    if (out->policy[0])
      append_policy_note(row, "to", out->policy);
    if (out->sp_address)
      scan_create_address_label(parent, out->sp_address, accent_color(),
                                ADDRESS_INDENT_PX);
    render_destination(parent, out->address, out->dest_kind, out->script_len,
                       accent_color());
  }
}

/* Change is verified-owned (derive reproduces the spk on chain=1, below the
 * index cap) and returns to a wallet the inputs spend from, so the addresses
 * need no review and a single total keeps the screen focused on outgoing
 * spends. Change to any other wallet is listed under Self-Transfer, and
 * outputs that cannot be verified classify as EXPECTED_OWNED and render in
 * their own warning section. */
static void render_change(lv_obj_t *parent, const psbt_review_t *d) {
  uint64_t total = 0;
  size_t count = 0;
  for (size_t i = 0; i < d->num_outputs; i++) {
    if (d->outputs[i].type == PSBT_OUTPUT_CHANGE) {
      total += d->outputs[i].value;
      count++;
    }
  }
  if (count == 0)
    return;
  lv_obj_t *row =
      scan_create_btc_value_row(parent, "Change: ", total, good_color());
  lv_obj_set_width(row, LV_PCT(100));
  lv_obj_set_style_margin_top(row, 15, 0);
}

/* The taproot address a silent payment lands on is derived for this
 * transaction only, so the recipient can vouch for the sp1 address alone. */
static void render_silent_payment_warning(lv_obj_t *parent,
                                          const psbt_review_t *d) {
  for (size_t i = 0; i < d->num_outputs; i++) {
    if (d->outputs[i].type != PSBT_OUTPUT_SPEND || !d->outputs[i].sp_address)
      continue;
    lv_obj_t *title = section_title(
        parent,
        "Verify each sp1 address with its recipient. The taproot address "
        "under it cannot be checked.",
        error_color(), true);
    lv_label_set_long_mode(title, LV_LABEL_LONG_WRAP);
    return;
  }
}

/* A titled list of every output of one kind: amount row plus address, with
 * the derivation path in the row label when the kind carries one. */
static void render_output_group(lv_obj_t *parent, const psbt_review_t *d,
                                psbt_output_type_t type, const char *title,
                                bool with_path) {
  lv_color_t color = output_type_color(type);
  bool titled = false;
  for (size_t i = 0; i < d->num_outputs; i++) {
    const psbt_review_output_t *out = &d->outputs[i];
    if (out->type != type)
      continue;
    if (!titled) {
      section_title(parent, title, color, true);
      titled = true;
    }
    char text[128];
    if (with_path)
      snprintf(text, sizeof(text), "Output %zu (%s): ", out->index,
               out->path[0] ? out->path : "?");
    else
      snprintf(text, sizeof(text), "Output %zu: ", out->index);
    indented_amount_row(parent, text, out->value);
    if (out->sp_address)
      scan_create_address_label(parent, out->sp_address, color,
                                ADDRESS_INDENT_PX);
    render_destination(parent, out->address, out->dest_kind, out->script_len,
                       color);
  }
}

/* ---------- fee and notes ---------- */

static void render_fee_and_notes(lv_obj_t *parent, const psbt_review_t *d) {
  uint32_t fee_percent = psbt_fee_percent(d->fee, d->total_input);

  if (d->fee > 0) {
    theme_create_separator(parent, primary_color());

    lv_obj_t *fee_row =
        scan_create_btc_value_row(parent, "Fee: ", d->fee, error_color());
    lv_obj_set_width(fee_row, LV_PCT(100));
    lv_obj_set_flex_flow(fee_row, LV_FLEX_FLOW_ROW_WRAP);

    lv_obj_t *pct = lv_label_create(fee_row);
    lv_label_set_text_fmt(pct, "(%" PRIu32 "%% of inputs)", fee_percent);
    lv_obj_set_style_text_font(pct, theme_font_small(), 0);
    lv_obj_set_style_text_color(
        pct,
        fee_percent >= HIGH_FEE_PERCENT ? error_color() : secondary_color(), 0);

    /* A fee this large relative to what is being spent is nearly always a
     * mistake or an attack, and it is the one number a compromised coordinator
     * most wants slipped past the review. */
    if (fee_percent >= HIGH_FEE_PERCENT) {
      char note[128];
      snprintf(note, sizeof(note),
               LV_SYMBOL_WARNING " High fee: %" PRIu32
                                 "%% of the inputs is going to miners.",
               fee_percent);
      scan_create_review_note(parent, note, error_color());
    }
  }

  /* The fee is inputs minus outputs, and the outputs are committed to by the
   * sighash. The inputs are only as good as their proof, so say so here rather
   * than let the number read as verified. A single input is exempt: its
   * signature commits to the amount, so a lie there cannot confirm. So is a
   * transaction whose every signed input is taproot, each signature
   * committing to every input's amount. */
  if (!d->fee_trusted) {
    char note[160];
    snprintf(note, sizeof(note),
             LV_SYMBOL_WARNING " Unproven fee: %zu of %zu input amounts are "
                               "not backed by their previous transaction.",
             d->amount_audit.num_inputs - d->amount_audit.proven,
             d->amount_audit.num_inputs);
    scan_create_review_note(parent, note, highlight_color());
  }

  /* The gate refuses a PSBT whose outputs exceed the inputs, so reaching here
   * that way means an input never supplied an amount and was counted as zero.
   * The unproven-fee note above already says the numbers are not backed; name
   * the missing fee too, because no fee row at all otherwise reads as "no
   * fee". */
  if (d->total_output > d->total_input) {
    scan_create_review_note(parent,
                            LV_SYMBOL_WARNING
                            " Fee unknown: the outputs exceed the input "
                            "amounts this PSBT supplied.",
                            error_color());
  }

  /* Below the relay dust threshold an output costs more to spend than it
   * holds, so the transaction is unlikely to propagate at all. */
  if (d->dust_count) {
    char note[192];
    if (d->dust_count == 1)
      snprintf(note, sizeof(note),
               LV_SYMBOL_WARNING " Dust: output %zu holds only %llu sats, "
                                 "below the amount needed to relay.",
               d->first_dust, (unsigned long long)d->first_dust_value);
    else
      snprintf(note, sizeof(note),
               LV_SYMBOL_WARNING " Dust: %zu outputs are below the amount "
                                 "needed to relay.",
               d->dust_count);
    scan_create_review_note(parent, note, highlight_color());
  }

  /* Neither is visible anywhere else on this screen, and both change what
   * signing actually commits to: a future locktime is not broadcastable yet,
   * and an RBF-signalling transaction can be replaced before it confirms. */
  if (d->locktime) {
    char note[160];
    if (d->locktime < 500000000u)
      snprintf(note, sizeof(note),
               LV_SYMBOL_WARNING " Locked until block %" PRIu32
                                 ": not broadcastable before then.",
               d->locktime);
    else
      snprintf(note, sizeof(note),
               LV_SYMBOL_WARNING " Locked until unix time %" PRIu32
                                 ": not broadcastable before then.",
               d->locktime);
    scan_create_review_note(parent, note, highlight_color());
  }

  if (d->signals_rbf) {
    scan_create_review_note(parent,
                            LV_SYMBOL_WARNING
                            " Replaceable (RBF): this transaction can be "
                            "replaced by a different one before it confirms.",
                            secondary_color());
  }
}

static void add_shares_button_cb(lv_event_t *e) {
  (void)e;
  scan_psbt_export_shares();
}

// The review screen, its action adding our silent payment shares instead of
// signing when shares_only
static bool create_psbt_info_display(const psbt_owners_t *owners,
                                     bool shares_only) {
  if (!scan_ctx.screen || !scan_ctx.psbt || !wallet_is_initialized())
    return false;
  if (scan_psbt_check_mismatch())
    return true;

  psbt_review_t data;
  if (!psbt_review_collect(scan_ctx.psbt, scan_ctx.is_testnet, owners, &data))
    return false;

  scan_ctx.info_container = theme_create_scroll_column(scan_ctx.screen, 10, 10);
  lv_obj_t *c = scan_ctx.info_container;

  if (!render_diagram(c, &data)) {
    psbt_review_free(&data);
    return false;
  }

  render_input_policy_rows(c, &data);
  render_nonstandard_inputs(c, &data);
  render_expected_inputs(c, &data);
  render_external_inputs(c, &data);

  lv_obj_t *separator = theme_create_separator(c, primary_color());
  lv_obj_set_style_margin_top(separator, 15, 0);

  render_self_transfers(c, &data);
  render_change(c, &data);
  render_output_group(c, &data, PSBT_OUTPUT_OWNED_UNSAFE,
                      "Owned (non-standard path): ", true);
  render_output_group(c, &data, PSBT_OUTPUT_EXPECTED_OWNED,
                      "Expected ownership (UNVERIFIED): ", true);
  render_silent_payment_warning(c, &data);
  render_output_group(c, &data, PSBT_OUTPUT_SPEND, "Spending: ", false);

  render_fee_and_notes(c, &data);
  psbt_review_free(&data);

  if (shares_only) {
    scan_create_review_note(
        c,
        "Other signers still owe silent payment shares, so the outputs cannot "
        "be derived yet and nothing is signed. Add the shares of the inputs "
        "this wallet holds?",
        highlight_color());
    scan_create_sign_action_row(c, "Add shares", add_shares_button_cb);
  } else {
    scan_create_sign_action_row(c, "Sign", scan_psbt_sign_button_cb);
  }
  return true;
}

void scan_psbt_cleanup(void) {
  if (scan_ctx.psbt) {
    wally_psbt_free(scan_ctx.psbt);
    scan_ctx.psbt = NULL;
  }

  message_sign_free_parsed(&scan_ctx.message);
  scan_ctx.is_message_sign = false;

  bip322_request_free(&scan_ctx.bip322);
  scan_ctx.is_bip322 = false;

  scan_ctx.is_testnet = false;
  scan_ctx.qr_format = FORMAT_NONE;
}
