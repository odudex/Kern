#include "bip32_path.h"
#include "key.h"
#include "musig_psbt.h"
#include "psbt.h"
#include "psbt_internal.h"
#include "script_templates.h"
#include "sp_psbt.h"
#include "wallet.h"
#include <string.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>
#include <wally_map.h>
#include <wally_psbt_members.h>
#include <wally_script.h>
#include <wally_transaction.h>

#ifdef PSBT_TESTING
#define PSBT_PRIVATE
#else
#define PSBT_PRIVATE static
#endif

static bool try_match_whitelist(const unsigned char *keypath,
                                size_t keypath_len, bool is_testnet,
                                uint32_t max_index, claim_t *claim_out) {
  if (keypath_len != 4 + 5 * 4)
    return false;

  ss_keypath_t kp;
  if (!ss_keypath_parse(keypath + 4, keypath_len - 4, &kp))
    return false;

  if (!ss_keypath_is_whitelisted(&kp, is_testnet, max_index))
    return false;

  claim_out->kind = CLAIM_WHITELIST;
  claim_out->whitelist.script = kp.script;
  claim_out->whitelist.purpose = kp.purpose;
  claim_out->whitelist.coin = kp.coin;
  claim_out->whitelist.account = kp.account;
  claim_out->whitelist.chain = kp.chain;
  claim_out->whitelist.index = kp.index;

  claim_out->derived_path_len = 5;
  for (size_t i = 0; i < 5; i++)
    claim_out->derived_path[i] = ss_u32_le(keypath + 4 + i * 4);

  return true;
}

static bool try_match_registry(const unsigned char *keypath, size_t keypath_len,
                               registry_match_cursor_t *cursor,
                               claim_t *claim_out) {
  uint32_t multi_index = 0, child_num = 0;
  const registry_entry_t *entry = registry_match_keypath(
      keypath, keypath_len, cursor, &multi_index, &child_num);
  if (!entry)
    return false;

  claim_out->kind = CLAIM_REGISTRY;
  claim_out->registry.entry = entry;
  claim_out->registry.multi_index = multi_index;
  claim_out->registry.child_num = child_num;

  size_t total_depth = (keypath_len - 4) / 4;
  claim_out->derived_path_len = total_depth;
  for (size_t i = 0; i < total_depth; i++)
    claim_out->derived_path[i] = ss_u32_le(keypath + 4 + i * 4);

  return true;
}

/* The scripts a claim stands for. `pubkey` is our key at the claim's path, all
 * a whitelist claim needs; a registry claim comes from its descriptor. */
PSBT_PRIVATE bool claim_regenerate(const claim_t *claim, const uint8_t *pubkey,
                                   expected_scripts_t *out) {
  if (!claim || !out)
    return false;
  memset(out, 0, sizeof(*out));

  if (claim->kind == CLAIM_WHITELIST) {
    script_template_type_t type;
    return script_template_for_purpose(claim->whitelist.purpose, &type) &&
           script_template_from_pubkey(type, pubkey, EC_PUBLIC_KEY_LEN,
                                       out->spk, &out->spk_len, out->redeem,
                                       &out->redeem_len);
  }

  /* CLAIM_REGISTRY: one libwally generation, of the innermost script, then
   * hashed locally into each wrapper above it. libwally reports a too-small
   * buffer as WALLY_OK with written > len and the buffer untouched, hence
   * the explicit written checks. */
  const registry_entry_t *e = claim->registry.entry;
  uint32_t mi = claim->registry.multi_index;
  uint32_t cn = claim->registry.child_num;
  uint32_t depth = registry_wrapper_depth(e->wrapper);
  /* The innermost script lands where it belongs: the witness script for
   * wsh()/sh(wsh()), the redeem script for sh(). With no wrapper the witness
   * buffer is workspace for the scriptPubKey. */
  unsigned char *inner =
      e->wrapper == REGISTRY_WRAP_SH ? out->redeem : out->witness;
  size_t inner_len = 0;
  if (wally_descriptor_to_script(e->desc, depth, 0, 0, mi, cn, 0, inner,
                                 PSBT_MAX_INNER_SCRIPT_LEN,
                                 &inner_len) != WALLY_OK ||
      inner_len > PSBT_MAX_INNER_SCRIPT_LEN)
    return false;

  switch (e->wrapper) {
  case REGISTRY_WRAP_WSH:
    out->witness_len = inner_len;
    return wally_witness_program_from_bytes(
               inner, inner_len, WALLY_SCRIPT_SHA256, out->spk,
               sizeof(out->spk), &out->spk_len) == WALLY_OK;
  case REGISTRY_WRAP_SH_WSH:
    out->witness_len = inner_len;
    return wally_witness_program_from_bytes(
               inner, inner_len, WALLY_SCRIPT_SHA256, out->redeem,
               sizeof(out->redeem), &out->redeem_len) == WALLY_OK &&
           wally_scriptpubkey_p2sh_from_bytes(
               out->redeem, out->redeem_len, WALLY_SCRIPT_HASH160, out->spk,
               sizeof(out->spk), &out->spk_len) == WALLY_OK;
  case REGISTRY_WRAP_SH:
    out->redeem_len = inner_len;
    return wally_scriptpubkey_p2sh_from_bytes(
               inner, inner_len, WALLY_SCRIPT_HASH160, out->spk,
               sizeof(out->spk), &out->spk_len) == WALLY_OK;
  case REGISTRY_WRAP_NONE:
  default:
    /* pkh(), wpkh(), tr(): the generated script is the scriptPubKey, and no
     * inner script is compared. */
    if (inner_len > sizeof(out->spk))
      return false;
    memcpy(out->spk, inner, inner_len);
    out->spk_len = inner_len;
    return true;
  }
}

/* Whether a scriptPubKey can be what `wrapper` produces, before any script is
 * generated for it: most registry entries are ruled out by shape alone. */
static bool wrapper_fits_spk(registry_wrapper_t wrapper,
                             const unsigned char *spk, size_t spk_len) {
  switch (wrapper) {
  case REGISTRY_WRAP_WSH:
    return spk_len == WALLY_SCRIPTPUBKEY_P2WSH_LEN && spk[0] == OP_0;
  case REGISTRY_WRAP_SH:
  case REGISTRY_WRAP_SH_WSH:
    return spk_len == WALLY_SCRIPTPUBKEY_P2SH_LEN && spk[0] == OP_HASH160;
  case REGISTRY_WRAP_NONE:
  default:
    return !(spk_len == WALLY_SCRIPTPUBKEY_P2WSH_LEN && spk[0] == OP_0) &&
           !(spk_len == WALLY_SCRIPTPUBKEY_P2SH_LEN && spk[0] == OP_HASH160);
  }
}

/* Whether the input's script in `field` is exactly `script`; an empty one is
 * not compared. */
static bool input_script_matches(const struct wally_psbt_input *in,
                                 uint32_t field, const uint8_t *script,
                                 size_t len) {
  if (!len)
    return true;
  const struct wally_map_item *item =
      wally_map_get_integer(&in->psbt_fields, field);
  return item && item->value_len == len &&
         memcmp(item->value, script, len) == 0;
}

static bool input_inner_scripts_match(const struct wally_psbt *psbt,
                                      size_t input_i,
                                      const expected_scripts_t *exp) {
  if (input_i >= psbt->num_inputs)
    return false;
  const struct wally_psbt_input *in = &psbt->inputs[input_i];
  return input_script_matches(in, PSBT_IN_REDEEM_SCRIPT, exp->redeem,
                              exp->redeem_len) &&
         input_script_matches(in, PSBT_IN_WITNESS_SCRIPT, exp->witness,
                              exp->witness_len);
}

static bool claim_matches_spk(const claim_t *claim, const uint8_t *pubkey,
                              const unsigned char *target_spk,
                              size_t target_spk_len,
                              const struct wally_psbt *input_psbt,
                              size_t input_i) {
  if (claim->kind == CLAIM_REGISTRY && claim->registry.entry &&
      !wrapper_fits_spk(claim->registry.entry->wrapper, target_spk,
                        target_spk_len))
    return false;
  expected_scripts_t exp; /* zeroed by claim_regenerate */
  if (!claim_regenerate(claim, pubkey, &exp) || exp.spk_len != target_spk_len ||
      memcmp(exp.spk, target_spk, target_spk_len) != 0) {
    return false;
  }

  return !input_psbt || input_inner_scripts_match(input_psbt, input_i, &exp);
}

static bool try_match_claim(const unsigned char *keypath, size_t keypath_len,
                            const uint8_t *pubkey, bool is_testnet,
                            uint32_t max_index, const unsigned char *target_spk,
                            size_t target_spk_len,
                            const struct wally_psbt *input_psbt, size_t input_i,
                            claim_t *claim_out) {
  claim_t claim = {0};
  if (try_match_whitelist(keypath, keypath_len, is_testnet, max_index,
                          &claim) &&
      claim_matches_spk(&claim, pubkey, target_spk, target_spk_len, input_psbt,
                        input_i)) {
    *claim_out = claim;
    return true;
  }

  registry_match_cursor_t cursor = {0};
  while (true) {
    memset(&claim, 0, sizeof(claim));
    if (!try_match_registry(keypath, keypath_len, &cursor, &claim))
      return false;
    if (claim_matches_spk(&claim, pubkey, target_spk, target_spk_len,
                          input_psbt, input_i)) {
      *claim_out = claim;
      return true;
    }
  }
}

static bool keypath_matches_fingerprint(const unsigned char *keypath,
                                        size_t keypath_len,
                                        const unsigned char *fingerprint) {
  return keypath_len >= BIP32_KEY_FINGERPRINT_LEN &&
         memcmp(keypath, fingerprint, BIP32_KEY_FINGERPRINT_LEN) == 0;
}

static void remember_raw_keypath(unsigned char *dst, size_t dst_cap,
                                 size_t *dst_len, const unsigned char *src,
                                 size_t src_len) {
  if (*dst_len != 0 || src_len > dst_cap)
    return;
  memcpy(dst, src, src_len);
  *dst_len = src_len;
}

/* Our public key at the path a keypath map item gives. */
static bool keypath_pubkey(const struct wally_map_item *item,
                           uint8_t pubkey[EC_PUBLIC_KEY_LEN]) {
  uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
  size_t depth = 0;
  struct ext_key *derived = NULL;
  if (!bip32_path_from_keypath(item->value, item->value_len, path, &depth,
                               MAX_KEYPATH_TOTAL_DEPTH) ||
      !key_get_derived_key_components(path, depth, &derived))
    return false;
  memcpy(pubkey, derived->pub_key, EC_PUBLIC_KEY_LEN);
  bip32_key_free(derived);
  return true;
}

/* Whether a keypath map item is listed under `pubkey`, our key at the path it
 * gives (compressed for BIP32 derivations, x-only for taproot ones). libwally
 * signs by public key, so a keypath naming any other key can never be signed
 * for: trying claims for it would only spend script generations, which a PSBT
 * padded with bogus keypaths would multiply. */
static bool item_names_key(const struct wally_map_item *item,
                           const uint8_t *pubkey) {
  return (item->key_len == EC_PUBLIC_KEY_LEN &&
          memcmp(item->key, pubkey, EC_PUBLIC_KEY_LEN) == 0) ||
         (item->key_len == EC_XONLY_PUBLIC_KEY_LEN &&
          memcmp(item->key, pubkey + 1, EC_XONLY_PUBLIC_KEY_LEN) == 0);
}

/* A keypath map value (fingerprint, then path) that names our seed and is
 * short enough to be a path Kern derives. A longer one cannot be ours. */
static bool keypath_is_candidate(const struct wally_map_item *item,
                                 const unsigned char *our_fp) {
  return item->value_len <= MAX_KEYPATH_TOTAL_DEPTH * 4 + 4 &&
         keypath_matches_fingerprint(item->value, item->value_len, our_fp);
}

input_ownership_t psbt_classify_input(const struct wally_psbt *psbt, size_t i,
                                      bool is_testnet) {
  input_ownership_t result = {0};

  if (sp_psbt_input_is_ours(psbt, i, is_testnet)) {
    result.ownership = PSBT_OWNERSHIP_OWNED_SAFE;
    result.claim.kind = CLAIM_SILENT_PAYMENT;
    return result;
  }

  unsigned char utxo_script[34];
  size_t utxo_script_len = 0;
  if (!psbt_input_utxo_script(psbt, i, utxo_script, sizeof(utxo_script),
                              &utxo_script_len))
    return result;

  /* Before the fingerprint match: a participant key's origin is ours but
   * derives no key of the script. */
  if (musig_psbt_claim(&psbt->inputs[i].taproot_leaf_paths, utxo_script,
                       utxo_script_len, &result.claim)) {
    result.ownership = PSBT_OWNERSHIP_OWNED_SAFE;
    return result;
  }

  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  if (!key_get_fingerprint(our_fp))
    return result;

  /* Our key at result.raw_keypath, the first path under our fingerprint. */
  uint8_t first_pubkey[EC_PUBLIC_KEY_LEN];
  bool first_derived = false;

  /* PSBT_IN_BIP32_DERIVATION, then PSBT_IN_TAP_BIP32_DERIVATION: both map a
   * public key to fp(4) | path(4*depth). Only the first carries scripts to
   * check against the claim. */
  const struct wally_map *maps[] = {&psbt->inputs[i].keypaths,
                                    &psbt->inputs[i].taproot_leaf_paths};
  for (size_t m = 0; m < sizeof(maps) / sizeof(maps[0]); m++) {
    for (size_t j = 0; j < maps[m]->num_items; j++) {
      const struct wally_map_item *item = &maps[m]->items[j];
      if (!keypath_is_candidate(item, our_fp))
        continue;

      uint8_t pubkey[EC_PUBLIC_KEY_LEN];
      bool derived = keypath_pubkey(item, pubkey);
      if (derived && result.raw_keypath_len == 0) {
        memcpy(first_pubkey, pubkey, sizeof(first_pubkey));
        first_derived = true;
      }
      remember_raw_keypath(result.raw_keypath, sizeof(result.raw_keypath),
                           &result.raw_keypath_len, item->value,
                           item->value_len);
      claim_t claim = {0};
      if (derived && item_names_key(item, pubkey) &&
          try_match_claim(item->value, item->value_len, pubkey, is_testnet,
                          SS_ADDR_INDEX_UNCAPPED, utxo_script, utxo_script_len,
                          m == 0 ? psbt : NULL, i, &claim)) {
        result.ownership = PSBT_OWNERSHIP_OWNED_SAFE;
        result.claim = claim;
        return result;
      }
    }
  }

  /* fp matched but no whitelist/registry claim verified. Distinguish:
   *   OWNED_UNSAFE   — derive(raw_keypath) reproduces the spk; factually
   *                     ours, just on a non-standard path
   *   EXPECTED_OWNED — derive doesn't (or can't) reproduce the spk;
   *                     harness state. The signing-policy gate uses the
   *                     matching settings to decide whether to allow signing.
   */
  if (result.raw_keypath_len > 0) {
    if (first_derived &&
        script_template_pubkey_matches_spk(first_pubkey, EC_PUBLIC_KEY_LEN,
                                           utxo_script, utxo_script_len))
      result.ownership = PSBT_OWNERSHIP_OWNED_UNSAFE;
    else
      result.ownership = PSBT_OWNERSHIP_EXPECTED_OWNED;
    return result;
  }

  return result;
}

/* The whitelist caps output indexes inside ss_keypath_is_whitelisted. A
 * registry claim has no such check: past the cap the output is still provably
 * ours, but no wallet scanning with a gap limit would find it, so it needs the
 * same Permissive opt-in as single-sig change past the cap. */
static void set_output_claim(output_ownership_t *result, const claim_t *claim,
                             const unsigned char *keypath, size_t keypath_len) {
  result->source = *claim;
  if (claim->kind == CLAIM_REGISTRY &&
      claim->registry.child_num >= SS_MAX_OUT_ADDR_INDEX) {
    result->ownership = PSBT_OWNERSHIP_OWNED_UNSAFE;
    result->raw_keypath_len = 0;
    remember_raw_keypath(result->raw_keypath, sizeof(result->raw_keypath),
                         &result->raw_keypath_len, keypath, keypath_len);
    return;
  }
  result->ownership = PSBT_OWNERSHIP_OWNED_SAFE;
}

/* Output i's scriptPubKey, read in place: v0 keeps it in the global
 * transaction, v2 in the output itself. Extracting the transaction per output
 * made every classification pass cubic in the number of outputs. */
static bool output_script(const struct wally_psbt *psbt, size_t i,
                          const unsigned char **script, size_t *script_len) {
  if (!psbt || i >= psbt->num_outputs)
    return false;
  if (psbt->tx) {
    if (i >= psbt->tx->num_outputs)
      return false;
    *script = psbt->tx->outputs[i].script;
    *script_len = psbt->tx->outputs[i].script_len;
  } else {
    *script = psbt->outputs[i].script;
    *script_len = psbt->outputs[i].script_len;
  }
  return *script && *script_len;
}

// Whose silent payment output `i` is among our account and those of our spend
// key with a scan key not ours
static sp_output_ownership_t sp_output_ownership(const struct wally_psbt *psbt,
                                                 size_t i, bool is_testnet) {
  sp_output_ownership_t ownership =
      sp_psbt_output_ownership(psbt, i, NULL, is_testnet);
  for (size_t pos = 0; ownership == SP_OUTPUT_FOREIGN; pos++) {
    const unsigned char *scan_secret = registry_sp_scan_key_get(pos);
    if (!scan_secret)
      break;
    ownership = sp_psbt_output_ownership(psbt, i, scan_secret, is_testnet);
  }
  return ownership;
}

output_ownership_t psbt_classify_output(const struct wally_psbt *psbt, size_t i,
                                        bool is_testnet) {
  output_ownership_t result = {0};

  sp_output_ownership_t sp_ownership = sp_output_ownership(psbt, i, is_testnet);
  if (sp_ownership != SP_OUTPUT_FOREIGN) {
    result.ownership = PSBT_OWNERSHIP_OWNED_SAFE;
    result.source.kind = CLAIM_SILENT_PAYMENT;
    result.source.silent_payment.is_change = sp_ownership == SP_OUTPUT_CHANGE;
    return result;
  }

  const unsigned char *out_script = NULL;
  size_t out_script_len = 0;
  if (!output_script(psbt, i, &out_script, &out_script_len))
    return result;

  if (musig_psbt_claim(&psbt->outputs[i].taproot_leaf_paths, out_script,
                       out_script_len, &result.source)) {
    result.ownership = PSBT_OWNERSHIP_OWNED_SAFE;
    return result;
  }

  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  if (!key_get_fingerprint(our_fp))
    return result;

  /* Our key at result.raw_keypath, the first path under our fingerprint. */
  uint8_t first_pubkey[EC_PUBLIC_KEY_LEN];
  bool first_derived = false;

  /* PSBT_OUT_BIP32_DERIVATION, then PSBT_OUT_TAP_BIP32_DERIVATION: without
   * the second, taproot change and self-transfers read as external spends. */
  const struct wally_map *maps[] = {&psbt->outputs[i].keypaths,
                                    &psbt->outputs[i].taproot_leaf_paths};
  for (size_t m = 0; m < sizeof(maps) / sizeof(maps[0]); m++) {
    for (size_t j = 0; j < maps[m]->num_items; j++) {
      const struct wally_map_item *item = &maps[m]->items[j];
      if (!keypath_is_candidate(item, our_fp))
        continue;

      uint8_t pubkey[EC_PUBLIC_KEY_LEN];
      bool derived = keypath_pubkey(item, pubkey);
      if (derived && result.raw_keypath_len == 0) {
        memcpy(first_pubkey, pubkey, sizeof(first_pubkey));
        first_derived = true;
      }
      remember_raw_keypath(result.raw_keypath, sizeof(result.raw_keypath),
                           &result.raw_keypath_len, item->value,
                           item->value_len);
      claim_t claim = {0};
      if (derived && item_names_key(item, pubkey) &&
          try_match_claim(item->value, item->value_len, pubkey, is_testnet,
                          SS_MAX_OUT_ADDR_INDEX, out_script, out_script_len,
                          NULL, 0, &claim)) {
        set_output_claim(&result, &claim, item->value, item->value_len);
        return result;
      }
    }
  }

  /* fp matched but no whitelist/registry claim verified. Same harness
   * split as the input classifier: OWNED_UNSAFE if derive verifies,
   * EXPECTED_OWNED otherwise. */
  if (result.raw_keypath_len > 0) {
    if (first_derived &&
        script_template_pubkey_matches_spk(first_pubkey, EC_PUBLIC_KEY_LEN,
                                           out_script, out_script_len))
      result.ownership = PSBT_OWNERSHIP_OWNED_UNSAFE;
    else
      result.ownership = PSBT_OWNERSHIP_EXPECTED_OWNED;
  }

  return result;
}

bool psbt_claims_share_policy(const claim_t *a, const claim_t *b) {
  if (!a || !b || a->kind != b->kind)
    return false;
  if (a->kind == CLAIM_REGISTRY || a->kind == CLAIM_MUSIG)
    return a->registry.entry && a->registry.entry == b->registry.entry;
  if (a->kind == CLAIM_SILENT_PAYMENT)
    return true;
  return a->whitelist.purpose == b->whitelist.purpose &&
         a->whitelist.coin == b->whitelist.coin &&
         a->whitelist.account == b->whitelist.account;
}

// Only a hardened purpose'/coin' prefix names a coin type: a taproot internal
// key derived from an unspendable xpub sits at a bare /0/0, which would read
// as coin 0.
static bool check_keypath_network(const unsigned char *keypath,
                                  size_t keypath_len, bool *is_testnet) {
  if (keypath_len < 12) {
    return false;
  }

  uint32_t purpose = bip32_path_u32_le(keypath + 4);
  uint32_t coin_type = bip32_path_u32_le(keypath + 8);
  if (!bip32_path_is_hardened(purpose) || !bip32_path_is_hardened(coin_type)) {
    return false;
  }

  uint32_t coin_value = bip32_path_unharden(coin_type);
  if (coin_value == 0 || coin_value == 1) {
    *is_testnet = (coin_value == 1);
    return true;
  }

  return false;
}

// Keypaths and taproot_leaf_paths values share the fp(4) | path(4*depth) shape.
static bool map_detect_network(const struct wally_map *keypaths,
                               bool *is_testnet) {
  for (size_t i = 0; i < keypaths->num_items; i++) {
    if (check_keypath_network(keypaths->items[i].value,
                              keypaths->items[i].value_len, is_testnet)) {
      return true;
    }
  }
  return false;
}

bool psbt_detect_network(const struct wally_psbt *psbt) {
  if (!psbt) {
    return false;
  }

  bool is_testnet;

  // Check outputs first
  for (size_t i = 0; i < psbt->num_outputs; i++) {
    if (map_detect_network(&psbt->outputs[i].keypaths, &is_testnet) ||
        map_detect_network(&psbt->outputs[i].taproot_leaf_paths, &is_testnet)) {
      return is_testnet;
    }
  }

  // Check inputs as fallback
  for (size_t i = 0; i < psbt->num_inputs; i++) {
    if (map_detect_network(&psbt->inputs[i].keypaths, &is_testnet) ||
        map_detect_network(&psbt->inputs[i].taproot_leaf_paths, &is_testnet)) {
      return is_testnet;
    }
  }

  return false; // Default to mainnet
}

char *psbt_scriptpubkey_to_address(const unsigned char *script,
                                   size_t script_len, bool is_testnet) {
  return script_template_address_from_spk(script, script_len, is_testnet);
}

char *psbt_output_destination(const unsigned char *spk, size_t spk_len,
                              bool is_testnet, psbt_destination_kind_t *kind) {
  *kind = PSBT_DEST_ADDRESS;
  char *dest = script_template_address_from_spk(spk, spk_len, is_testnet);
  if (dest || !spk || !spk_len)
    return dest;

  *kind = PSBT_DEST_UNKNOWN_WITNESS;
  if (psbt_spk_is_witness_program(spk, spk_len) &&
      wally_addr_segwit_from_bytes(spk, spk_len, wallet_segwit_hrp(is_testnet),
                                   0, &dest) == WALLY_OK)
    return dest;

  *kind = PSBT_DEST_SCRIPT;
  if (wally_hex_from_bytes(spk, spk_len, &dest) != WALLY_OK)
    return NULL;
  return dest;
}

bool psbt_format_keypath(const unsigned char *raw_keypath,
                         size_t raw_keypath_len, char *buf, size_t buf_size) {
  return bip32_path_format_keypath(raw_keypath, raw_keypath_len, buf, buf_size,
                                   MAX_KEYPATH_TOTAL_DEPTH);
}
