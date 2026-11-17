#include "script_templates.h"
#include "wallet.h"

#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_script.h>

static bool p2wpkh_from_pubkey(const uint8_t *pubkey, size_t pubkey_len,
                               uint8_t *out, size_t *out_len) {
  return wally_witness_program_from_bytes(pubkey, pubkey_len,
                                          WALLY_SCRIPT_HASH160, out, 22,
                                          out_len) == WALLY_OK;
}

static bool p2sh_p2wpkh_from_pubkey(const uint8_t *pubkey, size_t pubkey_len,
                                    uint8_t *spk_out, size_t *spk_len,
                                    uint8_t *redeem_out, size_t *redeem_len) {
  uint8_t redeem[SCRIPT_TEMPLATE_P2SH_P2WPKH_REDEEM_LEN];
  size_t len = 0;
  if (!p2wpkh_from_pubkey(pubkey, pubkey_len, redeem, &len) ||
      wally_scriptpubkey_p2sh_from_bytes(redeem, len, WALLY_SCRIPT_HASH160,
                                         spk_out, WALLY_SCRIPTPUBKEY_P2SH_LEN,
                                         spk_len) != WALLY_OK)
    return false;

  if (redeem_out && redeem_len) {
    memcpy(redeem_out, redeem, len);
    *redeem_len = len;
  }
  return true;
}

bool script_template_for_purpose(uint32_t purpose,
                                 script_template_type_t *out) {
  switch (purpose) {
  case 44:
    *out = SCRIPT_TEMPLATE_P2PKH;
    return true;
  case 49:
    *out = SCRIPT_TEMPLATE_P2SH_P2WPKH;
    return true;
  case 84:
    *out = SCRIPT_TEMPLATE_P2WPKH;
    return true;
  case 86:
    *out = SCRIPT_TEMPLATE_P2TR;
    return true;
  default:
    return false;
  }
}

bool script_template_from_pubkey(script_template_type_t type,
                                 const uint8_t *pubkey, size_t pubkey_len,
                                 uint8_t *spk_out, size_t *spk_len,
                                 uint8_t *redeem_out, size_t *redeem_len) {
  if (!pubkey || !spk_out || !spk_len)
    return false;
  if (redeem_len)
    *redeem_len = 0;

  switch (type) {
  case SCRIPT_TEMPLATE_P2PKH:
    return wally_scriptpubkey_p2pkh_from_bytes(
               pubkey, pubkey_len, WALLY_SCRIPT_HASH160, spk_out,
               WALLY_SCRIPTPUBKEY_P2PKH_LEN, spk_len) == WALLY_OK;
  case SCRIPT_TEMPLATE_P2SH_P2WPKH:
    return p2sh_p2wpkh_from_pubkey(pubkey, pubkey_len, spk_out, spk_len,
                                   redeem_out, redeem_len);
  case SCRIPT_TEMPLATE_P2WPKH:
    return p2wpkh_from_pubkey(pubkey, pubkey_len, spk_out, spk_len);
  case SCRIPT_TEMPLATE_P2TR:
    /* libwally takes an x-only key as already tweaked. */
    return pubkey_len == EC_PUBLIC_KEY_LEN &&
           wally_scriptpubkey_p2tr_from_bytes(pubkey, pubkey_len, 0, spk_out,
                                              WALLY_SCRIPTPUBKEY_P2TR_LEN,
                                              spk_len) == WALLY_OK;
  }

  return false;
}

bool script_template_pubkey_matches_spk(const uint8_t *pubkey,
                                        size_t pubkey_len,
                                        const uint8_t *target_spk,
                                        size_t target_spk_len) {
  if (!pubkey || !target_spk || target_spk_len == 0)
    return false;

  static const script_template_type_t types[] = {
      SCRIPT_TEMPLATE_P2WPKH,
      SCRIPT_TEMPLATE_P2TR,
      SCRIPT_TEMPLATE_P2PKH,
      SCRIPT_TEMPLATE_P2SH_P2WPKH,
  };

  uint8_t candidate[SCRIPT_TEMPLATE_MAX_SPK_LEN];
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    size_t candidate_len = 0;
    if (script_template_from_pubkey(types[i], pubkey, pubkey_len, candidate,
                                    &candidate_len, NULL, NULL) &&
        candidate_len == target_spk_len &&
        memcmp(candidate, target_spk, candidate_len) == 0) {
      return true;
    }
  }

  return false;
}

bool script_template_pushes_key(const uint8_t *script, size_t script_len,
                                const uint8_t *key, size_t key_len) {
  for (size_t i = 0; i + 1 + key_len <= script_len; i++) {
    if (script[i] == key_len && memcmp(script + i + 1, key, key_len) == 0)
      return true;
  }
  return false;
}

char *script_template_address_from_spk(const unsigned char *script,
                                       size_t script_len, bool is_testnet) {
  if (!script || script_len == 0)
    return NULL;

  size_t script_type = 0;
  if (wally_scriptpubkey_get_type(script, script_len, &script_type) != WALLY_OK)
    return NULL;

  char *address = NULL;
  const char *hrp = wallet_segwit_hrp(is_testnet);
  uint32_t network = is_testnet ? WALLY_NETWORK_BITCOIN_TESTNET
                                : WALLY_NETWORK_BITCOIN_MAINNET;

  if (script_type == WALLY_SCRIPT_TYPE_P2WPKH ||
      script_type == WALLY_SCRIPT_TYPE_P2WSH ||
      script_type == WALLY_SCRIPT_TYPE_P2TR) {
    if (wally_addr_segwit_from_bytes(script, script_len, hrp, 0, &address) !=
        WALLY_OK)
      return NULL;
  } else if (script_type == WALLY_SCRIPT_TYPE_P2PKH ||
             script_type == WALLY_SCRIPT_TYPE_P2SH) {
    if (wally_scriptpubkey_to_address(script, script_len, network, &address) !=
        WALLY_OK)
      return NULL;
  } else if (script_type == WALLY_SCRIPT_TYPE_OP_RETURN) {
    address = wally_strdup("OP_RETURN");
  }

  return address;
}
