#include "bip32_path.h"
#include "key.h"
#include "musig_psbt.h"
#include "psbt.h"
#include "psbt_internal.h"
#include "sp_psbt.h"
#include <esp_log.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt_members.h>
#include <wally_script.h>

static const char *TAG = "PSBT";

/* PSBT_IN_MUSIG2_PUB_NONCE and PSBT_IN_MUSIG2_PARTIAL_SIG entries of input
 * `i`. */
static size_t input_musig_count(const struct wally_psbt *psbt, size_t i) {
  return psbt->inputs[i].musig2_pubnonces.num_items +
         psbt->inputs[i].musig2_partial_sigs.num_items;
}

/* Every place libwally can park a signature for one input: the ECDSA map, the
 * taproot key-path field, the taproot script-path leaf map, and the MuSig2
 * public nonce and partial signature maps. Counted before and after an input
 * is signed so `signed_ok` reflects signatures that actually landed, not calls
 * that merely returned WALLY_OK. */
static bool tap_key_sig_present(const struct wally_psbt *psbt, size_t i) {
  size_t n = 0;
  return wally_psbt_get_input_taproot_signature_len(psbt, i, &n) == WALLY_OK &&
         n;
}

static size_t input_signature_count(const struct wally_psbt *psbt, size_t i) {
  size_t count = 0;
  size_t n = 0;

  if (wally_psbt_get_input_signatures_size(psbt, i, &n) == WALLY_OK)
    count += n;
  if (tap_key_sig_present(psbt, i))
    count++;
  count += psbt->inputs[i].taproot_leaf_signatures.num_items;
  count += input_musig_count(psbt, i);

  return count;
}

/* wally_psbt_sign_bip32() signs every input whose key origins name the key it
 * is handed, whatever the policy said about that input. It finds an input's
 * keys only through the two maps below, so every input's are held here while
 * signing and put back for one input at a time, in its own turn. */
typedef struct {
  input_ownership_t owner;
  bool denied;      /* policy refused this input */
  bool sighash_set; /* set_sighash_all gave it SIGHASH_ALL for the pass */
  /* Refused, yet it lists a key another input is signed with. */
  bool lists_signing_key;
  bool has_musig; /* a MuSig2 signature of ours is asked for */
  /* input_signature_count and input_musig_count before the pass */
  size_t sig_baseline;
  size_t musig_baseline;
  struct wally_map keypaths;
  struct wally_map leaf_paths;
} input_plan_t;

static void swap_maps(struct wally_map *a, struct wally_map *b) {
  struct wally_map tmp = *a;
  *a = *b;
  *b = tmp;
}

/* Exchanges an input's key origins with the plan's. Allocates nothing, so it
 * cannot fail. */
static void swap_key_origins(struct wally_psbt_input *inp, input_plan_t *plan) {
  swap_maps(&inp->keypaths, &plan->keypaths);
  swap_maps(&inp->taproot_leaf_paths, &plan->leaf_paths);
}

/* BIP375: beside silent payment outputs an input naming no sighash type is
 * signed with SIGHASH_ALL, not taproot's SIGHASH_DEFAULT. Only the inputs we
 * sign get the field, for the signing pass only: psbt_sign removes it after,
 * but from inputs given a MuSig2 nonce or partial signature. */
static bool set_sighash_all(struct wally_psbt *psbt, input_plan_t *plan,
                            size_t num_inputs) {
  for (size_t i = 0; i < num_inputs; i++) {
    if (plan[i].denied || psbt->inputs[i].sighash)
      continue;
    if (wally_psbt_set_input_sighash(psbt, i, WALLY_SIGHASH_ALL) != WALLY_OK)
      return false;
    plan[i].sighash_set = true;
  }
  return true;
}

typedef struct {
  uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
  size_t len;
} signing_path_t;

static bool add_signing_path(signing_path_t *paths, size_t *count,
                             const uint32_t *path, size_t len) {
  if (*count >= REGISTRY_MAX_OWN_KEYS || len > MAX_KEYPATH_TOTAL_DEPTH)
    return false;
  for (size_t i = 0; i < *count; i++)
    if (paths[i].len == len &&
        memcmp(paths[i].path, path, len * sizeof(uint32_t)) == 0)
      return false;
  memcpy(paths[*count].path, path, len * sizeof(uint32_t));
  paths[*count].len = len;
  (*count)++;
  return true;
}

/* The keys to sign an input with. A registry claim proves every own key of
 * its descriptor at the claim's (multi_index, child_num), not only the one
 * whose keypath matched: when one seed holds keys in two multipath groups
 * (a primary <0;1> and a recovery <2;3> path), both are in the script. Keys
 * the PSBT merely lists are never signed with. */
static size_t input_signing_paths(const input_ownership_t *own,
                                  signing_path_t *paths) {
  size_t count = 0;
  if (own->ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    /* OWNED_UNSAFE / EXPECTED_OWNED: the policy already vetted the raw path
     * supplied in the PSBT. */
    uint32_t raw[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (bip32_path_from_keypath(own->raw_keypath, own->raw_keypath_len, raw,
                                &len, MAX_KEYPATH_TOTAL_DEPTH))
      add_signing_path(paths, &count, raw, len);
    return count;
  }

  /* A CLAIM_MUSIG names no key of its own: its participant keys are signed
   * by musig_psbt.c, and only the descriptor's other own keys here. */
  if (own->claim.kind != CLAIM_MUSIG)
    add_signing_path(paths, &count, own->claim.derived_path,
                     own->claim.derived_path_len);
  if ((own->claim.kind != CLAIM_REGISTRY && own->claim.kind != CLAIM_MUSIG) ||
      !own->claim.registry.entry)
    return count;
  const registry_entry_t *e = own->claim.registry.entry;
  for (size_t k = 0; k < e->num_own_keys; k++) {
    uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (registry_own_key_path(&e->own_keys[k], own->claim.registry.multi_index,
                              own->claim.registry.child_num, path, &len))
      add_signing_path(paths, &count, path, len);
  }
  return count;
}

static bool map_has_key(const struct wally_map *map, const unsigned char *key,
                        size_t key_len) {
  size_t idx = 0;
  return wally_map_find(map, key, key_len, &idx) == WALLY_OK && idx != 0;
}

/* As libwally looks for a signing key: compressed, x-only or uncompressed. */
static bool map_lists_key(const struct wally_map *map,
                          const struct ext_key *key) {
  size_t idx = 0;
  return wally_map_find_bip32_public_key_from(map, 0, key, &idx) == WALLY_OK &&
         idx != 0;
}

/* Marks the refused inputs that list `key`, about to sign another one. With no
 * utxo an input could not be signed by anyone, so it is left out. */
static void mark_refused_listing(const struct wally_psbt *psbt,
                                 input_plan_t *plan,
                                 const struct ext_key *key) {
  for (size_t i = 0; i < psbt->num_inputs; i++) {
    const struct wally_psbt_input *inp = &psbt->inputs[i];
    if (plan[i].denied && (inp->witness_utxo || inp->utxo) &&
        (map_lists_key(&plan[i].keypaths, key) ||
         map_lists_key(&plan[i].leaf_paths, key)))
      plan[i].lists_signing_key = true;
  }
}

static bool leaf_signed_by(const struct wally_psbt_input *inp,
                           const unsigned char *xonly) {
  const struct wally_map *sigs = &inp->taproot_leaf_signatures;
  for (size_t i = 0; i < sigs->num_items; i++)
    if (sigs->items[i].key_len > EC_XONLY_PUBLIC_KEY_LEN &&
        memcmp(sigs->items[i].key, xonly, EC_XONLY_PUBLIC_KEY_LEN) == 0)
      return true;
  return false;
}

/* Whether every key this input was signed with that the PSBT also lists for
 * it now has a signature there. A listed key left unsigned means part of the
 * policy, a second multipath group say, could not be signed. */
static bool input_signed_by_listed_keys(const struct wally_psbt *psbt, size_t i,
                                        struct ext_key *const *keys,
                                        size_t num_keys) {
  const struct wally_psbt_input *inp = &psbt->inputs[i];
  unsigned char internal[EC_XONLY_PUBLIC_KEY_LEN];
  size_t internal_len = 0;
  bool has_internal =
      wally_psbt_get_input_taproot_internal_key(
          psbt, i, internal, sizeof(internal), &internal_len) == WALLY_OK &&
      internal_len == sizeof(internal);
  for (size_t k = 0; k < num_keys; k++) {
    if (!keys[k])
      continue;
    const unsigned char *pub = keys[k]->pub_key;
    const unsigned char *xonly = pub + 1;
    if (map_has_key(&inp->keypaths, pub, EC_PUBLIC_KEY_LEN) &&
        !map_has_key(&inp->signatures, pub, EC_PUBLIC_KEY_LEN))
      return false;
    if (map_has_key(&inp->taproot_leaf_paths, xonly, EC_XONLY_PUBLIC_KEY_LEN) &&
        !leaf_signed_by(inp, xonly) &&
        !(has_internal && memcmp(internal, xonly, sizeof(internal)) == 0 &&
          tap_key_sig_present(psbt, i)))
      return false;
  }
  return true;
}

/* True when `policy` clears this input for signing. */
static bool input_is_signable(const struct wally_psbt *psbt, size_t i,
                              psbt_ownership_t ownership,
                              psbt_sign_policy_t policy) {
  if (ownership == PSBT_OWNERSHIP_EXTERNAL)
    return false;

  /* libwally honours whatever sighash byte the PSBT declares. Under anything
   * but ALL/DEFAULT the signature outlives the transaction that was reviewed,
   * so refuse here as well as in the UI gate. */
  size_t sighash = 0;
  if (wally_psbt_get_input_sighash(psbt, i, &sighash) != WALLY_OK)
    sighash = 0;
  if (!psbt_sighash_is_supported((uint32_t)sighash)) {
    ESP_LOGW(TAG, "Skipping input %zu: unsupported sighash 0x%02x", i,
             (unsigned)sighash);
    return false;
  }

  /* A witness_utxo that contradicts the verified previous transaction beside
   * it carries an amount the review never showed. libwally refuses it only by
   * aborting the signing pass there, and signs a taproot script path from it
   * regardless, so it is refused here as well as in the UI gate. */
  if (psbt_get_input_amount(psbt, i).status == PSBT_AMOUNT_INVALID) {
    ESP_LOGW(TAG, "Skipping input %zu: utxo data contradicts the prevout", i);
    return false;
  }

  if (ownership == PSBT_OWNERSHIP_OWNED_UNSAFE && !policy.allow_unsafe) {
    ESP_LOGW(TAG, "Skipping input %zu: OWNED_UNSAFE without permissive policy",
             i);
    return false;
  }
  if (ownership == PSBT_OWNERSHIP_EXPECTED_OWNED &&
      !policy.allow_expected_owned) {
    ESP_LOGW(TAG,
             "Skipping input %zu: EXPECTED_OWNED without expected-owned policy",
             i);
    return false;
  }
  return true;
}

/* BIP-370 signer rules: a signature under ALL, the only sighash signed, pins
 * the input and output sets. libwally's signer clears both tx-modifiable flags
 * for each signature it stores, but a MuSig2 partial signature is stored
 * beside it, so they are cleared here. */
static void pin_after_partial_sigs(struct wally_psbt *psbt) {
  size_t version = 0, flags = 0;
  if (wally_psbt_get_version(psbt, &version) != WALLY_OK ||
      version != WALLY_PSBT_VERSION_2 ||
      wally_psbt_get_tx_modifiable_flags(psbt, &flags) != WALLY_OK)
    return;
  uint32_t pinned = (uint32_t)flags & ~(uint32_t)(WALLY_PSBT_TXMOD_INPUTS |
                                                  WALLY_PSBT_TXMOD_OUTPUTS);
  if (pinned != (uint32_t)flags &&
      wally_psbt_set_tx_modifiable_flags(psbt, pinned) != WALLY_OK)
    ESP_LOGW(TAG, "Failed to clear tx-modifiable flags after signing");
}

/* Our MuSig2 signatures on the inputs the policy cleared (musig_psbt.c). */
static bool plan_musig(const struct wally_psbt *psbt, const input_plan_t *plan,
                       size_t num_inputs, musig_plan_t *musig) {
  bool *signable = calloc(num_inputs, sizeof(*signable));
  if (!signable)
    return false;
  for (size_t i = 0; i < num_inputs; i++)
    signable[i] = !plan[i].denied;
  bool ok = musig_psbt_plan(psbt, signable, musig) == MUSIG_PSBT_OK;
  free(signable);
  return ok;
}

static size_t sign_musig_inputs(struct wally_psbt *psbt, input_plan_t *plan,
                                const musig_plan_t *musig) {
  size_t added = 0;
  for (size_t s = 0; s < musig->num_slots; s++)
    plan[musig->slots[s].input_index].has_musig = true;
  if (musig_psbt_sign(psbt, musig, &added) != MUSIG_PSBT_OK)
    ESP_LOGE(TAG, "MuSig2 signing failed");
  return added;
}

size_t psbt_sign(struct wally_psbt *psbt, bool is_testnet,
                 psbt_sign_policy_t policy, psbt_sign_result_t *result) {
  if (result)
    memset(result, 0, sizeof(*result));

  if (!psbt) {
    ESP_LOGE(TAG, "Invalid PSBT");
    return 0;
  }

  size_t num_inputs = 0;
  if (wally_psbt_get_num_inputs(psbt, &num_inputs) != WALLY_OK || !num_inputs) {
    ESP_LOGE(TAG, "Failed to get number of inputs");
    return 0;
  }

  input_plan_t *plan = calloc(num_inputs, sizeof(*plan));
  if (!plan) {
    ESP_LOGE(TAG, "Out of memory classifying %zu inputs", num_inputs);
    return 0;
  }

  size_t signatures_added = 0;
  musig_plan_t musig = {0};
  bool signable_any = false;
  for (size_t i = 0; i < num_inputs; i++) {
    plan[i].owner = psbt_classify_input(psbt, i, is_testnet);
    plan[i].denied =
        !input_is_signable(psbt, i, plan[i].owner.ownership, policy);
    signable_any = signable_any || !plan[i].denied;
    plan[i].sig_baseline = input_signature_count(psbt, i);
    plan[i].musig_baseline = input_musig_count(psbt, i);
  }

  if (!signable_any)
    goto cleanup;

  if (sp_psbt_has_outputs(psbt) && !set_sighash_all(psbt, plan, num_inputs))
    goto cleanup;

  /* Reads the key origins, so before they are swapped out */
  if (!plan_musig(psbt, plan, num_inputs, &musig)) {
    ESP_LOGE(TAG, "Invalid MuSig2 inputs; refusing to sign");
    goto cleanup;
  }

  for (size_t i = 0; i < num_inputs; i++)
    swap_key_origins(&psbt->inputs[i], &plan[i]);

  /* Cache shared sighash midstates so per-input signing is O(n), not O(n^2). */
  wally_psbt_signing_cache_enable(psbt, 0);

  size_t musig_added = sign_musig_inputs(psbt, plan, &musig);
  signatures_added += musig_added;
  /* Round 1 of MuSig2 answers with public nonces and no signature of any
   * kind. */
  bool nonces_only = musig.step == MUSIG_STEP_PUB_NONCES;

  for (size_t i = 0; i < num_inputs; i++) {
    if (plan[i].denied || (nonces_only && !plan[i].has_musig))
      continue;

    if (plan[i].owner.claim.kind == CLAIM_SILENT_PAYMENT) {
      bool signed_ok = sp_psbt_sign_input(psbt, i, is_testnet);
      if (signed_ok)
        signatures_added++;
      else
        ESP_LOGE(TAG, "Failed to sign silent payment input %zu", i);
      if (result) {
        result->attempted++;
        result->signed_ok += signed_ok;
      }
      continue;
    }

    signing_path_t paths[REGISTRY_MAX_OWN_KEYS];
    size_t num_paths =
        nonces_only ? 0 : input_signing_paths(&plan[i].owner, paths);
    /* A musig() key of ours is signed by musig_psbt.c, so a MuSig2 input may
     * hold no other key of ours. */
    if (!num_paths && plan[i].owner.claim.kind != CLAIM_MUSIG)
      ESP_LOGE(TAG, "Invalid signing path for input %zu", i);

    struct ext_key *keys[REGISTRY_MAX_OWN_KEYS] = {0};
    bool attempted = plan[i].has_musig;
    for (size_t p = 0; p < num_paths; p++) {
      if (!key_get_signing_key(paths[p].path, paths[p].len, &keys[p])) {
        ESP_LOGE(TAG, "Failed to derive key %zu for input %zu", p, i);
        continue;
      }
      attempted = true;
      mark_refused_listing(psbt, plan, keys[p]);
    }

    swap_key_origins(&psbt->inputs[i], &plan[i]);
    for (size_t p = 0; p < num_paths; p++) {
      if (!keys[p])
        continue;
      /* With no chain code libwally matches the key by its public key, as
       * wally_psbt_sign does, without recomputing that public key. */
      memset(keys[p]->chain_code, 0, sizeof(keys[p]->chain_code));
      int ret = wally_psbt_sign_bip32(psbt, keys[p], EC_FLAG_GRIND_R);
      if (ret == WALLY_OK)
        signatures_added++;
      else
        ESP_LOGE(TAG, "Failed to sign input %zu: %d", i, ret);
    }

    /* What matters is whether an input we cleared ended up holding a new
     * signature, by every key of ours it lists. */
    if (result && attempted) {
      result->attempted++;
      if (input_signature_count(psbt, i) > plan[i].sig_baseline) {
        if (input_signed_by_listed_keys(psbt, i, keys, num_paths))
          result->signed_ok++;
        else
          result->missing_keys++;
      }
    }
    swap_key_origins(&psbt->inputs[i], &plan[i]);
    for (size_t p = 0; p < num_paths; p++)
      bip32_key_free(keys[p]);
  }

  wally_psbt_signing_cache_disable(psbt);

  for (size_t i = 0; i < num_inputs; i++) {
    swap_key_origins(&psbt->inputs[i], &plan[i]);
    if (plan[i].lists_signing_key) {
      ESP_LOGW(TAG, "Policy-denied input %zu lists a key signed with", i);
      if (result)
        result->blocked++;
    }
  }

  /* A public nonce commits to nothing in the transaction */
  if (musig_added && !nonces_only)
    pin_after_partial_sigs(psbt);

cleanup:
  musig_plan_free(&musig);
  /* A full signature carries its SIGHASH_ALL byte; a MuSig2 nonce or partial
   * signature does not, so the aggregator needs the field. */
  for (size_t i = 0; i < num_inputs; i++)
    if (plan[i].sighash_set &&
        input_musig_count(psbt, i) == plan[i].musig_baseline)
      wally_psbt_set_input_sighash(psbt, i, 0);
  free(plan);

  return signatures_added;
}

/* A key hash as miniscript's pk_h compiles it: OP_DUP OP_HASH160 <20 bytes>
 * OP_EQUALVERIFY. A match inside other pushed data only keeps key origins
 * that were not needed. */
static bool script_has_key_hash(const unsigned char *script, size_t len) {
  static const unsigned char prefix[] = {OP_DUP, OP_HASH160, HASH160_LEN};
  const size_t pattern_len = sizeof(prefix) + HASH160_LEN + 1;
  for (size_t i = 0; i + pattern_len <= len; i++)
    if (memcmp(script + i, prefix, sizeof(prefix)) == 0 &&
        script[i + pattern_len - 1] == OP_EQUALVERIFY)
      return true;
  return false;
}

static bool input_has_key_hash(const struct wally_psbt_input *in) {
  static const uint32_t script_fields[] = {PSBT_IN_REDEEM_SCRIPT,
                                           PSBT_IN_WITNESS_SCRIPT};
  for (size_t i = 0; i < sizeof(script_fields) / sizeof(script_fields[0]);
       i++) {
    const struct wally_map_item *script =
        wally_map_get_integer(&in->psbt_fields, script_fields[i]);
    if (script && script_has_key_hash(script->value, script->value_len))
      return true;
  }
  for (size_t i = 0; i < in->taproot_leaf_scripts.num_items; i++) {
    const struct wally_map_item *leaf = &in->taproot_leaf_scripts.items[i];
    if (script_has_key_hash(leaf->value, leaf->value_len))
      return true;
  }
  return false;
}

/* Trimmed in place of what only a signer needs and the coordinator still holds:
 * previous transactions, key origins, taproot internal keys, output scripts and
 * unknown fields, the silent payment ones aside. What a finalizer needs stays,
 * so the result finalizes on its own as well as combined with the PSBT that was
 * sent: a previous transaction that is the only record of the script and amount
 * an input spends, leaf scripts under a script-path signature, and key origins
 * beside a key hash, where a finalizer finds the public key it stands for. The
 * transaction stays in the version the PSBT came in: a v2 PSBT carries it in
 * its inputs and outputs, sequences and required locktimes included, and its
 * tx-modifiable flags as the signer rules left them. */
bool psbt_trim(struct wally_psbt *psbt) {
  if (!psbt)
    return false;

  wally_map_clear(&psbt->global_xpubs);

  for (size_t i = 0; i < psbt->num_inputs; i++) {
    struct wally_psbt_input *in = &psbt->inputs[i];
    if (in->witness_utxo)
      wally_psbt_input_set_utxo(in, NULL);
    wally_psbt_input_set_taproot_internal_key(in, NULL, 0);
    if (!in->taproot_leaf_signatures.num_items)
      wally_map_clear(&in->taproot_leaf_scripts);
    if (!input_has_key_hash(in)) {
      wally_map_clear(&in->keypaths);
      wally_map_clear(&in->taproot_leaf_hashes);
      wally_map_clear(&in->taproot_leaf_paths);
    }
  }

  for (size_t i = 0; i < psbt->num_outputs; i++) {
    struct wally_psbt_output *out = &psbt->outputs[i];
    wally_psbt_output_set_redeem_script(out, NULL, 0);
    wally_psbt_output_set_witness_script(out, NULL, 0);
    wally_psbt_output_set_taproot_internal_key(out, NULL, 0);
    wally_map_clear(&out->keypaths);
    wally_map_clear(&out->taproot_leaf_hashes);
    wally_map_clear(&out->taproot_leaf_paths);
    wally_map_clear(&out->taproot_tree);
  }
  return sp_psbt_trim_unknowns(psbt);
}
