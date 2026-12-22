#ifndef PSBT_INTERNAL_H
#define PSBT_INTERNAL_H

#include "../utils/attributes.h"
#include "psbt.h"
#include <wally_script.h>

/* Largest redeem/witness script the wallet regenerates and compares: the
 * 520-byte sh() bound (MAX_SCRIPT_ELEMENT_SIZE), which Kern also applies to
 * wsh() witness scripts although libwally generates them up to the 3600-byte
 * P2WSH standardness limit. Descriptor validation trial-generates scripts at
 * load time against this limit, so anything registered is regenerable here. */
#define PSBT_MAX_INNER_SCRIPT_LEN WALLY_SCRIPTSIG_MAX_LEN

/* BIP-174 input field types, the keys of wally_psbt_input's psbt_fields. */
#define PSBT_IN_REDEEM_SCRIPT 0x04
#define PSBT_IN_WITNESS_SCRIPT 0x05

typedef struct {
  uint8_t spk[34];
  size_t spk_len;
  uint8_t redeem[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t redeem_len;
  uint8_t witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t witness_len;
} expected_scripts_t;

/* Bitcoin Core's IsWitnessProgram: OP_0 or OP_1..OP_16, then a single push of
 * 2..40 bytes making up the whole script. */
static inline bool psbt_spk_is_witness_program(const unsigned char *spk,
                                               size_t spk_len) {
  if (spk_len < 4 || spk_len > 42)
    return false;
  if (spk[0] != OP_0 && (spk[0] < OP_1 || spk[0] > OP_16))
    return false;
  return (size_t)spk[1] + 2 == spk_len;
}

#ifdef PSBT_TESTING
KERN_WARN_UNUSED_RESULT bool claim_regenerate(const claim_t *claim,
                                              const uint8_t *pubkey,
                                              expected_scripts_t *out);
#endif

#endif // PSBT_INTERNAL_H
