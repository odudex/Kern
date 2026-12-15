#include "address_match.h"
#include "descriptor_branch.h"
#include "psbt_internal.h"
#include "wallet.h"
#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_core.h>
#include <wally_descriptor.h>

bool address_match_decode(const char *address, bool is_testnet, uint8_t *spk,
                          size_t spk_cap, size_t *spk_len) {
  if (!address || !spk || !spk_len)
    return false;
  size_t written = 0;
  if (wally_addr_segwit_to_bytes(address, wallet_segwit_hrp(is_testnet), 0, spk,
                                 spk_cap, &written) != WALLY_OK &&
      wally_address_to_scriptpubkey(address,
                                    is_testnet ? WALLY_NETWORK_BITCOIN_TESTNET
                                               : WALLY_NETWORK_BITCOIN_MAINNET,
                                    spk, spk_cap, &written) != WALLY_OK)
    return false;
  if (written == 0 || written > spk_cap)
    return false;
  *spk_len = written;
  return true;
}

#define REGTEST_HRP "bcrt"

bool address_match_decode_regtest(const char *address, uint8_t *spk,
                                  size_t spk_cap, size_t *spk_len) {
  size_t written = 0;
  if (!address || !spk || !spk_len ||
      wally_addr_segwit_to_bytes(address, REGTEST_HRP, 0, spk, spk_cap,
                                 &written) != WALLY_OK ||
      written == 0 || written > spk_cap)
    return false;
  *spk_len = written;
  return true;
}

bool address_match_regtest_alloc(const char *address, char **out) {
  uint8_t spk[ADDRESS_MATCH_SPK_MAX];
  size_t len = 0;
  char *encoded = NULL;
  if (!out)
    return false;
  *out = NULL;
  if (!address ||
      wally_addr_segwit_to_bytes(address, "tb", 0, spk, sizeof(spk), &len) !=
          WALLY_OK ||
      wally_addr_segwit_from_bytes(spk, len, REGTEST_HRP, 0, &encoded) !=
          WALLY_OK)
    return false;
  *out = strdup(encoded);
  wally_free_string(encoded);
  return *out != NULL;
}

static bool spk_equal(const uint8_t *a, size_t a_len, const uint8_t *b,
                      size_t b_len) {
  return a_len == b_len && memcmp(a, b, a_len) == 0;
}

bool address_match_singlesig(ss_script_type_t script, uint32_t account,
                             bool is_testnet, const uint8_t *spk,
                             size_t spk_len, uint32_t start, uint32_t limit,
                             address_match_t *out) {
  if (!spk || !out)
    return false;
  for (uint32_t chain = 0; chain <= 1; chain++) {
    ss_chain_t c;
    if (!ss_chain_open(script, account, chain, is_testnet, &c))
      return false;
    for (uint32_t i = start; i < limit; i++) {
      uint8_t candidate[34];
      size_t len = 0;
      if (ss_chain_scriptpubkey(&c, i, candidate, &len) &&
          spk_equal(candidate, len, spk, spk_len)) {
        ss_chain_close(&c);
        out->chain = chain;
        out->index = i;
        return true;
      }
    }
    ss_chain_close(&c);
  }
  return false;
}

bool address_match_descriptor(const struct wally_descriptor *desc,
                              size_t num_paths, const uint8_t *spk,
                              size_t spk_len, uint32_t start, uint32_t limit,
                              address_match_t *out) {
  if (!desc || !spk || !out)
    return false;
  uint32_t chains = num_paths <= 1 ? 1 : 2;
  for (uint32_t chain = 0; chain < chains; chain++) {
    struct wally_descriptor *branch = descriptor_branch_alloc(desc, chain);
    const struct wally_descriptor *gen = branch ? branch : desc;
    uint32_t multi_index = branch ? 0 : chain;
    bool found = false;
    for (uint32_t i = start; i < limit && !found; i++) {
      /* Depth 0 builds the inner script in this buffer before hashing it, so
       * it must hold the largest script a registered descriptor generates. */
      uint8_t candidate[PSBT_MAX_INNER_SCRIPT_LEN];
      size_t len = 0;
      if (wally_descriptor_to_script(gen, 0, 0, 0, multi_index, i, 0, candidate,
                                     sizeof(candidate), &len) == WALLY_OK &&
          len <= sizeof(candidate) && spk_equal(candidate, len, spk, spk_len)) {
        out->chain = chain;
        out->index = i;
        found = true;
      }
    }
    wally_descriptor_free(branch);
    if (found)
      return true;
  }
  return false;
}
