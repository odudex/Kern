#include "psbt.h"
#include "psbt_internal.h"
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_psbt_members.h>
#include <wally_script.h>
#include <wally_transaction.h>

/* Locate the output a non_witness_utxo claims to fund, after checking that the
 * transaction really is the one this input spends. libwally applies the same
 * txid check when it signs any ECDSA or taproot key-path input that carries a
 * non_witness_utxo, though not for a taproot script path, and never on the
 * path that reports amounts, so the fee could be read off a fabricated
 * previous transaction that signing would later reject. */
static const struct wally_tx_output *
verified_prevout(const struct wally_psbt *psbt, size_t index,
                 const struct wally_tx *prev) {
  unsigned char declared[WALLY_TXHASH_LEN];
  unsigned char actual[WALLY_TXHASH_LEN];
  uint32_t vout = 0;

  if (wally_psbt_get_input_previous_txid(psbt, index, declared,
                                         sizeof(declared)) != WALLY_OK ||
      wally_tx_get_txid(prev, actual, sizeof(actual)) != WALLY_OK ||
      memcmp(declared, actual, sizeof(actual)) != 0)
    return NULL;

  if (wally_psbt_get_input_output_index(psbt, index, &vout) != WALLY_OK ||
      vout >= prev->num_outputs)
    return NULL;

  return &prev->outputs[vout];
}

static bool prevout_matches_witness(const struct wally_tx_output *prevout,
                                    const struct wally_tx_output *witness) {
  return prevout->satoshi == witness->satoshi &&
         prevout->script_len == witness->script_len &&
         (prevout->script_len == 0 ||
          memcmp(prevout->script, witness->script, prevout->script_len) == 0);
}

psbt_input_amount_t psbt_get_input_amount(const struct wally_psbt *psbt,
                                          size_t index) {
  psbt_input_amount_t result = {.status = PSBT_AMOUNT_MISSING, .value = 0};
  if (!psbt || index >= psbt->num_inputs)
    return result;

  /* Read in place: copying a previous transaction costs as much as hashing
   * it, and both happen per input on every review. */
  const struct wally_tx_output *witness = psbt->inputs[index].witness_utxo;
  const struct wally_tx *prev = psbt->inputs[index].utxo;

  if (prev) {
    const struct wally_tx_output *prevout = verified_prevout(psbt, index, prev);
    if (!prevout) {
      /* A previous transaction was supplied but it is not the one being
       * spent. Nothing here is trustworthy; fall back to the witness value
       * only so the review screen still shows the number signing would use. */
      result.status = PSBT_AMOUNT_INVALID;
      result.value = witness ? witness->satoshi : 0;
    } else if (witness && !prevout_matches_witness(prevout, witness)) {
      result.status = PSBT_AMOUNT_INVALID;
      result.value = prevout->satoshi; /* the proven side wins for display */
    } else {
      result.status = PSBT_AMOUNT_PROVEN;
      result.value = prevout->satoshi;
    }
  } else if (witness) {
    result.status = PSBT_AMOUNT_ASSERTED;
    result.value = witness->satoshi;
  }

  return result;
}

void psbt_audit_input_amounts(const struct wally_psbt *psbt,
                              psbt_amount_audit_t *out) {
  psbt_audit_input_values(psbt, out, NULL);
}

void psbt_audit_input_values(const struct wally_psbt *psbt,
                             psbt_amount_audit_t *out, uint64_t *values) {
  if (!out)
    return;

  memset(out, 0, sizeof(*out));
  if (!psbt || wally_psbt_get_num_inputs(psbt, &out->num_inputs) != WALLY_OK)
    out->num_inputs = 0;

  out->first_unproven = out->num_inputs;
  out->first_invalid = out->num_inputs;
  out->first_missing = out->num_inputs;

  for (size_t i = 0; i < out->num_inputs; i++) {
    psbt_input_amount_t amount = psbt_get_input_amount(psbt, i);
    if (values)
      values[i] = amount.value;
    out->total += amount.value;
    switch (amount.status) {
    case PSBT_AMOUNT_PROVEN:
      out->proven++;
      continue;
    case PSBT_AMOUNT_ASSERTED:
      out->asserted++;
      break;
    case PSBT_AMOUNT_INVALID:
      out->invalid++;
      if (out->first_invalid == out->num_inputs)
        out->first_invalid = i;
      break;
    case PSBT_AMOUNT_MISSING:
      out->missing++;
      if (out->first_missing == out->num_inputs)
        out->first_missing = i;
      break;
    }
    if (out->first_unproven == out->num_inputs)
      out->first_unproven = i;
  }
}

bool psbt_input_is_taproot(const struct wally_psbt *psbt, size_t i) {
  uint32_t type = 0;
  return psbt &&
         wally_psbt_get_input_signature_type(psbt, i, &type) == WALLY_OK &&
         type == WALLY_SIGTYPE_SW_V1;
}

bool psbt_fee_is_trusted_for_signing(const struct wally_psbt *psbt,
                                     const psbt_amount_audit_t *audit,
                                     const bool *signing) {
  if (psbt_fee_is_trusted(audit))
    return true;
  if (!psbt || !signing || audit->num_inputs == 0 || audit->invalid ||
      audit->missing)
    return false;
  bool any = false;
  for (size_t i = 0; i < audit->num_inputs; i++) {
    if (!signing[i])
      continue;
    size_t sighash = 0;
    if (wally_psbt_get_input_sighash(psbt, i, &sighash) != WALLY_OK)
      sighash = 0;
    if (!psbt_input_is_taproot(psbt, i) ||
        !psbt_sighash_is_supported((uint32_t)sighash))
      return false;
    any = true;
  }
  return any;
}

uint64_t psbt_get_input_value(const struct wally_psbt *psbt, size_t index) {
  return psbt_get_input_amount(psbt, index).value;
}

/* 21 million BTC. libwally already rejects a transaction whose outputs exceed
 * the supply, so this only backstops a total assembled some other way -- but
 * it is what keeps the sum below from silently wrapping. */
#define PSBT_MAX_SATOSHI (21000000ull * WALLY_SATOSHI_PER_BTC)

bool psbt_total_output_value(const struct wally_psbt *psbt, uint64_t *out) {
  if (!psbt || !out)
    return false;
  *out = 0;

  struct wally_tx *tx = psbt_tx_alloc(psbt);
  if (!tx)
    return false;

  uint64_t total = 0;
  bool ok = true;
  for (size_t i = 0; i < tx->num_outputs && ok; i++) {
    uint64_t value = tx->outputs[i].satoshi;
    if (value > PSBT_MAX_SATOSHI || total > PSBT_MAX_SATOSHI - value)
      ok = false;
    else
      total += value;
  }
  wally_tx_free(tx);

  if (ok)
    *out = total;
  return ok;
}

struct wally_tx *psbt_tx_alloc(const struct wally_psbt *psbt) {
  struct wally_tx *tx = NULL;
  if (!psbt ||
      wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK)
    return NULL;
  return tx;
}

uint64_t psbt_output_dust_threshold(const unsigned char *spk, size_t spk_len) {
  if (!spk || !spk_len || spk[0] == OP_RETURN)
    return 0; /* provably unspendable: never dust */

  /* Core's GetDustThreshold: the serialized output plus the cheapest input
   * that could spend it, priced at the 3000 sat/kvB dust relay fee. The input
   * side is 67 bytes for a witness program (the witness is discounted) and
   * 148 for everything else. Yields the familiar 294 / 330 / 546 thresholds. */
  size_t size = 8 + 1 + spk_len; /* value + script length + script */
  size += psbt_spk_is_witness_program(spk, spk_len) ? 67 : 148;
  return (uint64_t)size * 3000u / 1000u;
}

bool psbt_sighash_is_supported(uint32_t sighash) {
  /* 0 is both the "no PSBT_IN_SIGHASH_TYPE field" encoding and taproot's
   * SIGHASH_DEFAULT; either way libwally signs with ALL semantics. */
  return sighash == 0 || sighash == WALLY_SIGHASH_ALL;
}

const char *psbt_sighash_name(uint32_t sighash) {
  switch (sighash) {
  case 0:
    return "DEFAULT";
  case WALLY_SIGHASH_ALL:
    return "ALL";
  case WALLY_SIGHASH_NONE:
    return "NONE";
  case WALLY_SIGHASH_SINGLE:
    return "SINGLE";
  case WALLY_SIGHASH_ALL | WALLY_SIGHASH_ANYONECANPAY:
    return "ALL|ANYONECANPAY";
  case WALLY_SIGHASH_NONE | WALLY_SIGHASH_ANYONECANPAY:
    return "NONE|ANYONECANPAY";
  case WALLY_SIGHASH_SINGLE | WALLY_SIGHASH_ANYONECANPAY:
    return "SINGLE|ANYONECANPAY";
  default:
    return "unknown";
  }
}

void psbt_audit_sighash(const struct wally_psbt *psbt,
                        psbt_sighash_audit_t *out) {
  if (!out)
    return;

  memset(out, 0, sizeof(*out));
  if (!psbt || wally_psbt_get_num_inputs(psbt, &out->num_inputs) != WALLY_OK)
    out->num_inputs = 0;

  out->first_unsupported = out->num_inputs;

  for (size_t i = 0; i < out->num_inputs; i++) {
    size_t sighash = 0;
    if (wally_psbt_get_input_sighash(psbt, i, &sighash) != WALLY_OK)
      sighash = 0;
    if (psbt_sighash_is_supported((uint32_t)sighash))
      continue;

    if (!out->unsupported) {
      out->first_unsupported = i;
      out->first_sighash = (uint32_t)sighash;
    }
    out->unsupported++;
  }
}

uint32_t psbt_fee_percent(uint64_t fee, uint64_t total_input) {
  if (!total_input)
    return 0;
  return (uint32_t)((fee * 100u) / total_input);
}

bool psbt_input_utxo_script(const struct wally_psbt *psbt, size_t input_i,
                            unsigned char *out, size_t out_cap,
                            size_t *out_len) {
  /* The witness_utxo, else the spent output of the previous transaction. */
  const struct wally_tx_output *utxo = NULL;
  if (wally_psbt_get_input_best_utxo(psbt, input_i, &utxo) != WALLY_OK ||
      !utxo || utxo->script_len > out_cap)
    return false;
  memcpy(out, utxo->script, utxo->script_len);
  *out_len = utxo->script_len;
  return true;
}
