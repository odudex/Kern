#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Wally types needed by stubs */
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_script.h>
#include <wally_transaction.h>

/* Project headers for stub type declarations */
#include "core/crypto_init.h"
#include "core/key.h"
#include "core/psbt.h"
#include "core/psbt_gate.h"
#include "core/psbt_internal.h"
#include "core/registry.h"
#include "core/sp_psbt.h"
#include "core/storage.h"
#include "core/wallet.h"
#include "descriptor_helpers.h"
#include "sp_fixture.h"

/* --- Storage stubs (registry.c persist=false path never calls these) --- */
esp_err_t storage_save_descriptor(storage_location_t loc, const char *id,
                                  const uint8_t *data, size_t len,
                                  storage_descriptor_format_t format) {
  (void)loc;
  (void)id;
  (void)data;
  (void)len;
  (void)format;
  return ESP_OK;
}
esp_err_t storage_delete_descriptor(storage_location_t loc,
                                    const char *filename) {
  (void)loc;
  (void)filename;
  return ESP_OK;
}
esp_err_t storage_list_descriptors(storage_location_t loc,
                                   char ***filenames_out, int *count_out) {
  (void)loc;
  if (filenames_out)
    *filenames_out = NULL;
  if (count_out)
    *count_out = 0;
  return ESP_OK;
}
esp_err_t storage_load_descriptor(storage_location_t loc, const char *filename,
                                  uint8_t **data_out, size_t *len_out,
                                  storage_descriptor_format_t *format_out) {
  (void)loc;
  (void)filename;
  if (data_out)
    *data_out = NULL;
  if (len_out)
    *len_out = 0;
  if (format_out)
    *format_out = STORAGE_DESCRIPTOR_TXT;
  return -1;
}
void storage_free_file_list(char **files, int count) {
  (void)files;
  (void)count;
}

/* --- Wallet stubs --- */
wallet_network_t wallet_get_network(void) { return WALLET_NETWORK_MAINNET; }

/* --- Settings stub: permissive signing disabled in tests --- */
#include "core/settings.h"
bool settings_get_permissive_signing(void) { return false; }

/* 00000000 unless a test sets another, which keeps stale or truncated
 * buffers from matching by accident. */
static unsigned char stub_fp[BIP32_KEY_FINGERPRINT_LEN];

bool key_get_fingerprint(unsigned char *fp) {
  if (fp)
    memcpy(fp, stub_fp, BIP32_KEY_FINGERPRINT_LEN);
  return true;
}

/* ------------------------------------------------------------------ */

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("Testing: %s... ", name)
#define PASS()                                                                 \
  do {                                                                         \
    printf("PASS\n");                                                          \
    tests_passed++;                                                            \
  } while (0)
#define FAIL(msg)                                                              \
  do {                                                                         \
    printf("FAIL: %s\n", msg);                                                 \
    tests_failed++;                                                            \
  } while (0)

/* ================================================================
 * Whitelist tests
 * ================================================================ */

static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";

static const uint8_t REF_SPK_P2PKH[] = {
    0x76, 0xa9, 0x14, 0xd9, 0x86, 0xed, 0x01, 0xb7, 0xa2,
    0x22, 0x25, 0xa7, 0x0e, 0xdb, 0xf2, 0xba, 0x7c, 0xfb,
    0x63, 0xa1, 0x5c, 0xb3, 0xaa, 0x88, 0xac};

static const uint8_t REF_SPK_P2SH_P2WPKH[] = {
    0xa9, 0x14, 0x3f, 0xb6, 0xe9, 0x58, 0x12, 0xe5, 0x7b, 0xb4, 0x69, 0x1f,
    0x9a, 0x4a, 0x62, 0x88, 0x62, 0xa6, 0x1a, 0x4f, 0x76, 0x9b, 0x87};

static const uint8_t REF_SPK_P2WPKH[] = {
    0x00, 0x14, 0xc0, 0xce, 0xbc, 0xd6, 0xc3, 0xd3, 0xca, 0x8c, 0x75,
    0xdc, 0x5e, 0xc6, 0x2e, 0xbe, 0x55, 0x33, 0x0e, 0xf9, 0x10, 0xe2};

static const uint8_t REF_SPK_P2TR[] = {
    0x51, 0x20, 0xa6, 0x08, 0x69, 0xf0, 0xdb, 0xcf, 0x1d, 0xc6, 0x59, 0xc9,
    0xce, 0xcb, 0xaf, 0x80, 0x50, 0x13, 0x5e, 0xa9, 0xe8, 0xcd, 0xc4, 0x87,
    0x05, 0x3f, 0x1d, 0xc6, 0x88, 0x09, 0x49, 0xdc, 0x68, 0x4c};

static void test_whitelist_claim(const char *name, ss_script_type_t script,
                                 uint32_t purpose, const uint8_t *ref_spk,
                                 size_t ref_spk_len, bool expect_redeem) {
  TEST(name);
  claim_t claim = {0};
  claim.kind = CLAIM_WHITELIST;
  claim.whitelist.script = script;
  claim.whitelist.purpose = purpose;
  claim.whitelist.coin = 0;
  claim.whitelist.account = 0;
  claim.whitelist.chain = 0;
  claim.whitelist.index = 0;

  char path[32];
  snprintf(path, sizeof(path), "m/%u'/0'/0'/0/0", (unsigned)purpose);
  struct ext_key *derived = NULL;
  if (!key_get_derived_key(path, &derived)) {
    FAIL("key derivation failed");
    return;
  }

  expected_scripts_t out = {0};
  bool regenerated = claim_regenerate(&claim, derived->pub_key, &out);
  bip32_key_free(derived);
  if (!regenerated) {
    FAIL("claim_regenerate returned false");
    return;
  }
  if (out.spk_len != ref_spk_len) {
    FAIL("wrong spk_len");
    return;
  }
  if (memcmp(out.spk, ref_spk, ref_spk_len) != 0) {
    FAIL("spk bytes mismatch");
    return;
  }
  if (expect_redeem &&
      out.redeem_len != SCRIPT_TEMPLATE_P2SH_P2WPKH_REDEEM_LEN) {
    FAIL("wrong redeem_len for P2SH-P2WPKH");
    return;
  }
  if (!expect_redeem && out.redeem_len != 0) {
    FAIL("non-zero redeem_len for non-P2SH type");
    return;
  }
  if (expect_redeem && (out.redeem[0] != 0x00 || out.redeem[1] != 0x14)) {
    FAIL("redeem script does not start OP_0 <20>");
    return;
  }
  if (out.witness_len != 0) {
    FAIL("witness_len should be 0");
    return;
  }
  PASS();
}

/* ================================================================
 * Registry tests
 * ================================================================ */

#define XPUB_84                                                                \
  "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvP"               \
  "EbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
#define XPUB_86                                                                \
  "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWc"                \
  "LteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"

/* --- Reference bytes (captured from print-mode run) --- */

/* wsh(sortedmulti(2-of-2)): P2WSH SPK, no redeem, sortedmulti witness */
static const uint8_t REF_WSH_SPK[] = {
    0x00, 0x20, 0xdc, 0x66, 0x81, 0xe3, 0x4b, 0x91, 0xcd, 0xf6, 0x3f, 0x40,
    0x08, 0xdb, 0x1f, 0x8b, 0xb0, 0x2d, 0x62, 0xf0, 0x06, 0xa1, 0xd7, 0x46,
    0x39, 0xc6, 0x56, 0xdf, 0x52, 0x61, 0x96, 0x7f, 0xc2, 0xb1};
static const uint8_t REF_WSH_WITNESS[] = {
    0x52, 0x21, 0x03, 0x30, 0xd5, 0x4f, 0xd0, 0xdd, 0x42, 0x0a, 0x6e, 0x5f,
    0x8d, 0x36, 0x24, 0xf5, 0xf3, 0x48, 0x2c, 0xae, 0x35, 0x0f, 0x79, 0xd5,
    0xf0, 0x75, 0x3b, 0xf5, 0xbe, 0xef, 0x9c, 0x2d, 0x91, 0xaf, 0x3c, 0x21,
    0x03, 0xcc, 0x8a, 0x4b, 0xc6, 0x4d, 0x89, 0x7b, 0xdd, 0xc5, 0xfb, 0xc2,
    0xf6, 0x70, 0xf7, 0xa8, 0xba, 0x0b, 0x38, 0x67, 0x79, 0x10, 0x6c, 0xf1,
    0x22, 0x3c, 0x6f, 0xc5, 0xd7, 0xcd, 0x6f, 0xc1, 0x15, 0x52, 0xae};

/* sh(wsh(sortedmulti(2-of-2))): P2SH SPK, P2WSH redeem, same witness */
static const uint8_t REF_SHWSH_SPK[] = {
    0xa9, 0x14, 0x87, 0xbb, 0xc7, 0x92, 0xae, 0x98, 0xf0, 0x87, 0x4a, 0x1c,
    0x2e, 0xc9, 0x99, 0xc4, 0x55, 0x73, 0x6d, 0x9d, 0x2b, 0xba, 0x87};
/* REF_SHWSH_REDEEM is the P2WSH program — identical to REF_WSH_SPK */
static const uint8_t REF_SHWSH_WITNESS[] = {
    0x52, 0x21, 0x03, 0x30, 0xd5, 0x4f, 0xd0, 0xdd, 0x42, 0x0a, 0x6e, 0x5f,
    0x8d, 0x36, 0x24, 0xf5, 0xf3, 0x48, 0x2c, 0xae, 0x35, 0x0f, 0x79, 0xd5,
    0xf0, 0x75, 0x3b, 0xf5, 0xbe, 0xef, 0x9c, 0x2d, 0x91, 0xaf, 0x3c, 0x21,
    0x03, 0xcc, 0x8a, 0x4b, 0xc6, 0x4d, 0x89, 0x7b, 0xdd, 0xc5, 0xfb, 0xc2,
    0xf6, 0x70, 0xf7, 0xa8, 0xba, 0x0b, 0x38, 0x67, 0x79, 0x10, 0x6c, 0xf1,
    0x22, 0x3c, 0x6f, 0xc5, 0xd7, 0xcd, 0x6f, 0xc1, 0x15, 0x52, 0xae};

/* sh(multi(2-of-2)): P2SH SPK, raw multi redeem, no witness */
static const uint8_t REF_SHMU_SPK[] = {
    0xa9, 0x14, 0x7d, 0xbf, 0x87, 0xe7, 0x0c, 0x23, 0x27, 0x49, 0x95, 0x78,
    0xd6, 0xfb, 0xa1, 0xe4, 0x8a, 0x1f, 0xe8, 0xd1, 0xe3, 0x44, 0x87};
static const uint8_t REF_SHMU_REDEEM[] = {
    0x52, 0x21, 0x03, 0x30, 0xd5, 0x4f, 0xd0, 0xdd, 0x42, 0x0a, 0x6e, 0x5f,
    0x8d, 0x36, 0x24, 0xf5, 0xf3, 0x48, 0x2c, 0xae, 0x35, 0x0f, 0x79, 0xd5,
    0xf0, 0x75, 0x3b, 0xf5, 0xbe, 0xef, 0x9c, 0x2d, 0x91, 0xaf, 0x3c, 0x21,
    0x03, 0xcc, 0x8a, 0x4b, 0xc6, 0x4d, 0x89, 0x7b, 0xdd, 0xc5, 0xfb, 0xc2,
    0xf6, 0x70, 0xf7, 0xa8, 0xba, 0x0b, 0x38, 0x67, 0x79, 0x10, 0x6c, 0xf1,
    0x22, 0x3c, 0x6f, 0xc5, 0xd7, 0xcd, 0x6f, 0xc1, 0x15, 0x52, 0xae};

/* wsh(or_d(pk(key0),and_v(v:pkh(key1),older(65535)))) miniscript:
 * P2WSH SPK, no redeem, miniscript witness */
static const uint8_t REF_MS_SPK[] = {
    0x00, 0x20, 0xdc, 0x3f, 0x0c, 0xa5, 0x22, 0xe9, 0x88, 0x49, 0xdb, 0xcf,
    0xa3, 0xc8, 0x40, 0x88, 0xe1, 0x57, 0x2d, 0xa4, 0x5d, 0xbe, 0xaa, 0x9f,
    0x69, 0x1a, 0x2e, 0x37, 0xac, 0xb1, 0xae, 0x73, 0xbf, 0xc9};
static const uint8_t REF_MS_WITNESS[] = {
    0x21, 0x03, 0x30, 0xd5, 0x4f, 0xd0, 0xdd, 0x42, 0x0a, 0x6e, 0x5f, 0x8d,
    0x36, 0x24, 0xf5, 0xf3, 0x48, 0x2c, 0xae, 0x35, 0x0f, 0x79, 0xd5, 0xf0,
    0x75, 0x3b, 0xf5, 0xbe, 0xef, 0x9c, 0x2d, 0x91, 0xaf, 0x3c, 0xac, 0x73,
    0x64, 0x76, 0xa9, 0x14, 0xef, 0xdd, 0xfd, 0xb4, 0xcd, 0x52, 0x11, 0xcc,
    0xd5, 0x45, 0x7e, 0x6c, 0x23, 0x7c, 0xab, 0xca, 0xd1, 0x4d, 0x4f, 0x39,
    0x88, 0xad, 0x03, 0xff, 0xff, 0x00, 0xb2, 0x68};

/* tr([00000000/86'/0'/0']XPUB_86/0/ *) child_num=0: P2TR SPK, no redeem, no
 * witness */
static const uint8_t REF_TR_SPK[] = {
    0x51, 0x20, 0xa6, 0x08, 0x69, 0xf0, 0xdb, 0xcf, 0x1d, 0xc6, 0x59, 0xc9,
    0xce, 0xcb, 0xaf, 0x80, 0x50, 0x13, 0x5e, 0xa9, 0xe8, 0xcd, 0xc4, 0x87,
    0x05, 0x3f, 0x1d, 0xc6, 0x88, 0x09, 0x49, 0xdc, 0x68, 0x4c};

/* sh(wsh(pkh([00000000/49'/0'/0']XPUB_84/0/ *))) child_num=0:
 * P2SH SPK, P2WSH redeem, P2PKH witness script.
 * wsh(wpkh()) is rejected by this libwally build (BUILD_MINIMAL);
 * sh(wsh(pkh())) exercises the identical claim_regenerate code path. */
static const uint8_t REF_SHWSH_PKH_SPK[] = {
    0xa9, 0x14, 0xfe, 0x3b, 0x8d, 0xe9, 0xe4, 0xda, 0xda, 0x6f, 0x6e, 0x11,
    0x27, 0xb0, 0xae, 0xf0, 0x44, 0x40, 0x41, 0x9d, 0x36, 0xeb, 0x87};
static const uint8_t REF_SHWSH_PKH_REDEEM[] = {
    0x00, 0x20, 0xd5, 0x23, 0x5c, 0x05, 0xc4, 0xfa, 0xe0, 0x21, 0x87, 0xdf,
    0xe8, 0x5b, 0xfc, 0x3f, 0x4c, 0x8e, 0x4d, 0x1f, 0x34, 0x7e, 0xce, 0x42,
    0x34, 0xe3, 0x6d, 0x13, 0x96, 0x57, 0x8e, 0x21, 0xe8, 0xbb};
static const uint8_t REF_SHWSH_PKH_WITNESS[] = {
    0x76, 0xa9, 0x14, 0xc0, 0xce, 0xbc, 0xd6, 0xc3, 0xd3,
    0xca, 0x8c, 0x75, 0xdc, 0x5e, 0xc6, 0x2e, 0xbe, 0x55,
    0x33, 0x0e, 0xf9, 0x10, 0xe2, 0x88, 0xac};

/* ------------------------------------------------------------------ */

static struct wally_psbt *
make_test_psbt(const uint8_t *utxo_script, size_t utxo_script_len,
               const uint8_t *pubkey, size_t pubkey_len,
               const uint8_t *kp_value, size_t kp_value_len) {
  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK)
    return NULL;

  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  uint8_t op_return[] = {0x6a};
  wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);

  struct wally_psbt *psbt = NULL;
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    return NULL;
  }
  wally_tx_free(tx);

  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(100000, utxo_script, utxo_script_len, &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);

  wally_map_add(&psbt->inputs[0].keypaths, pubkey, pubkey_len, kp_value,
                kp_value_len);

  return psbt;
}

static void test_psbt_classify_fixture_a(void) {
  TEST("psbt_classify_input: fixture A (BIP84 verified-owned)");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0   */
      0x00, 0x00, 0x00, 0x00, /* 0   */
  };

  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE");
    return;
  }
  if (r.claim.kind != CLAIM_WHITELIST) {
    FAIL("expected CLAIM_WHITELIST");
    return;
  }
  if (r.claim.whitelist.script != SS_SCRIPT_P2WPKH) {
    FAIL("wrong script type");
    return;
  }
  if (r.claim.whitelist.account != 0) {
    FAIL("expected account 0");
    return;
  }
  if (r.claim.whitelist.chain != 0) {
    FAIL("expected chain 0");
    return;
  }
  if (r.claim.whitelist.index != 0) {
    FAIL("expected index 0");
    return;
  }
  PASS();
}

static void test_psbt_classify_fixture_a_p2sh_p2wpkh(void) {
  TEST("psbt_classify_input: P2SH-P2WPKH BIP49 verified-owned");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/49'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  /* The redeem script for P2SH-P2WPKH is the P2WPKH witness program of the
   * same key: OP_0 <hash160(pubkey)>, 22 bytes. The classifier byte-compares
   * this against the PSBT input's redeem_script. */
  uint8_t redeem[22];
  size_t redeem_len = 0;
  if (wally_witness_program_from_bytes(
          derived->pub_key, EC_PUBLIC_KEY_LEN, WALLY_SCRIPT_HASH160, redeem,
          sizeof(redeem), &redeem_len) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("redeem build");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint */
      0x31, 0x00, 0x00, 0x80, /* 49' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0   */
      0x00, 0x00, 0x00, 0x00, /* 0   */
  };

  struct wally_psbt *psbt = make_test_psbt(
      REF_SPK_P2SH_P2WPKH, sizeof(REF_SPK_P2SH_P2WPKH), derived->pub_key,
      sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }
  if (wally_psbt_set_input_redeem_script(psbt, 0, redeem, redeem_len) !=
      WALLY_OK) {
    wally_psbt_free(psbt);
    FAIL("set redeem_script");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);

  /* A redeem script that is altered, a byte short or missing is not the one
   * the scriptPubKey commits to. */
  bool bad_accepted = false;
  redeem[5] ^= 0xff;
  int ret = wally_psbt_set_input_redeem_script(psbt, 0, redeem, redeem_len);
  bad_accepted |= psbt_classify_input(psbt, 0, false).ownership ==
                  PSBT_OWNERSHIP_OWNED_SAFE;
  redeem[5] ^= 0xff;
  ret |= wally_psbt_set_input_redeem_script(psbt, 0, redeem, redeem_len - 1);
  bad_accepted |= psbt_classify_input(psbt, 0, false).ownership ==
                  PSBT_OWNERSHIP_OWNED_SAFE;
  ret |= wally_psbt_set_input_redeem_script(psbt, 0, NULL, 0);
  bad_accepted |= psbt_classify_input(psbt, 0, false).ownership ==
                  PSBT_OWNERSHIP_OWNED_SAFE;
  wally_psbt_free(psbt);

  if (ret != WALLY_OK) {
    FAIL("set a bad redeem_script");
    return;
  }
  if (bad_accepted) {
    FAIL("accepted a wrong redeem script");
    return;
  }
  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE");
    return;
  }
  if (r.claim.kind != CLAIM_WHITELIST) {
    FAIL("expected CLAIM_WHITELIST");
    return;
  }
  if (r.claim.whitelist.script != SS_SCRIPT_P2SH_P2WPKH) {
    FAIL("wrong script type");
    return;
  }
  if (r.claim.whitelist.purpose != 49) {
    FAIL("wrong purpose");
    return;
  }
  PASS();
}

/* Build a P2WPKH PSBT for the testnet keypath m/84'/1'/0'/0/0 and classify it
 * with is_testnet=true. Catches the d49f923-class regression where a stale
 * is_testnet flag would cause the whitelist (coin pinned to network) to
 * reject a legitimately owned testnet input. */
static void test_psbt_classify_fixture_a_testnet(void) {
  TEST("psbt_classify_input: BIP84 testnet verified-owned (is_testnet=true)");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/1'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t spk[22];
  size_t spk_len = 0;
  if (wally_witness_program_from_bytes(derived->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("witness program build");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint     */
      0x54, 0x00, 0x00, 0x80, /* 84'             */
      0x01, 0x00, 0x00, 0x80, /* 1' (testnet)    */
      0x00, 0x00, 0x00, 0x80, /* 0'              */
      0x00, 0x00, 0x00, 0x00, /* 0               */
      0x00, 0x00, 0x00, 0x00, /* 0               */
  };

  struct wally_psbt *psbt =
      make_test_psbt(spk, spk_len, derived->pub_key, sizeof(derived->pub_key),
                     kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, true);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE on testnet keypath");
    return;
  }
  if (r.claim.kind != CLAIM_WHITELIST) {
    FAIL("expected CLAIM_WHITELIST");
    return;
  }
  if (r.claim.whitelist.coin != 1) {
    FAIL("expected whitelist coin == 1");
    return;
  }
  PASS();
}

/* Same testnet PSBT as above but classify with is_testnet=false. The
 * whitelist must reject (coin=1 vs expected coin=0); derive→spk still
 * succeeds against the keypath-supplied path so the result drops from
 * OWNED_SAFE to OWNED_UNSAFE -- the user must now opt into permissive
 * signing instead of getting a silent OWNED_SAFE pass. */
static void test_psbt_classify_adv_testnet_flag_mismatch(void) {
  TEST("psbt_classify_input: testnet keypath classified as mainnet -> "
       "OWNED_UNSAFE");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/1'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t spk[22];
  size_t spk_len = 0;
  if (wally_witness_program_from_bytes(derived->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("witness program build");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };

  struct wally_psbt *psbt =
      make_test_psbt(spk, spk_len, derived->pub_key, sizeof(derived->pub_key),
                     kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  /* Classify as mainnet -- the whitelist coin (0) won't match the testnet
   * keypath's coin (1), so the whitelist rejects. derive→spk still succeeds
   * against the path the PSBT supplied (84'/1'/0'/0/0), so the result is
   * OWNED_UNSAFE rather than the safer OWNED_SAFE. */
  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_OWNED_UNSAFE) {
    FAIL("expected OWNED_UNSAFE on testnet keypath read as mainnet");
    return;
  }
  PASS();
}

static void test_psbt_classify_fixture_d(void) {
  TEST(
      "psbt_classify_input: fixture D (attack -- correct keypath, wrong UTXO)");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };

  /* Attacker swaps the UTXO to a P2PKH output — same keypath, wrong script */
  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2PKH, sizeof(REF_SPK_P2PKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  /* Attacker swapped the spk to REF_SPK_P2PKH which is hash of
   * derive(m/44'/0'/0'/0/0).pub_key — a different key than the one at
   * m/84'/0'/0'/0/0 advertised in the keypath. derive→spk fails for
   * every shape → EXPECTED_OWNED (the harness state that prevents
   * silently signing for an attacker's key). */
  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("must be EXPECTED_OWNED (derive doesn't reach the swapped spk)");
    return;
  }
  PASS();
}

static void test_psbt_classify_fixture_e(void) {
  TEST("psbt_classify_input: fixture E (fp match, unknown path, derive "
       "mismatch)");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  /* Path uses purpose 99' (0x80000063) — not in whitelist, not in registry */
  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint = 00000000 (matches stub) */
      0x63, 0x00, 0x00, 0x80, /* 99' = 0x80000063 LE                   */
      0x00, 0x00, 0x00, 0x80, /* 0'                                    */
      0x00, 0x00, 0x00, 0x80, /* 0'                                    */
      0x00, 0x00, 0x00, 0x00, /* 0                                     */
      0x00, 0x00, 0x00, 0x00, /* 0                                     */
  };

  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  /* fp matches but the path (99') derives to a pubkey other than the
   * one whose p2wpkh produced REF_SPK_P2WPKH, so derive→spk fails →
   * EXPECTED_OWNED (harness state). */
  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("must be EXPECTED_OWNED (fp matches, derive doesn't reach spk)");
    return;
  }
  PASS();
}

static void test_psbt_classify_fixture_f(void) {
  TEST("psbt_classify_input: fixture F (fp + non-standard path, derive "
       "verifies)");

  /* Path m/9999'/0'/0'/0/0 — purpose 9999 isn't on the whitelist and
   * isn't in the registry, but the spk in the PSBT IS the p2wpkh of
   * derive(that path). Classifier should return OWNED_UNSAFE. */
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/9999'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t spk[22];
  size_t spk_len = 0;
  if (wally_witness_program_from_bytes(derived->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("witness program build");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint = 00000000 (matches stub) */
      0x0F, 0x27, 0x00, 0x80, /* 9999' = 0x8000270F LE                 */
      0x00, 0x00, 0x00, 0x80, /* 0'                                    */
      0x00, 0x00, 0x00, 0x80, /* 0'                                    */
      0x00, 0x00, 0x00, 0x00, /* 0                                     */
      0x00, 0x00, 0x00, 0x00, /* 0                                     */
  };

  struct wally_psbt *psbt =
      make_test_psbt(spk, spk_len, derived->pub_key, sizeof(derived->pub_key),
                     kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_OWNED_UNSAFE) {
    FAIL("must be OWNED_UNSAFE (fp + derive verifies on non-whitelisted path)");
    return;
  }
  PASS();
}

static void test_psbt_classify_fixture_b(void) {
  TEST("psbt_classify_output: fixture B (BIP86 taproot owned + external)");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/86'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint = 00000000 (stub) */
      0x56, 0x00, 0x00, 0x80, /* 86' = 0x80000056 */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (chain) */
      0x00, 0x00, 0x00, 0x00, /* 0 (index) */
  };

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 2, &tx) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("wally_tx_init_alloc");
    return;
  }
  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_output(tx, 50000, REF_SPK_P2TR, sizeof(REF_SPK_P2TR),
                          0); /* output 0: ours */
  wally_tx_add_raw_output(tx, 49000, REF_SPK_P2PKH, sizeof(REF_SPK_P2PKH),
                          0); /* output 1: external */

  struct wally_psbt *psbt = NULL;
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    bip32_key_free(derived);
    FAIL("wally_psbt_from_tx");
    return;
  }
  wally_tx_free(tx);

  uint8_t op_return[] = {0x6a};
  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(100000, op_return, sizeof(op_return), &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);

  wally_map_add(&psbt->outputs[0].keypaths, derived->pub_key,
                sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  /* output 1: no keypath added — external destination */

  output_ownership_t r0 = psbt_classify_output(psbt, 0, false);
  if (r0.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("output 0: expected OWNED_SAFE");
    wally_psbt_free(psbt);
    return;
  }
  if (r0.source.kind != CLAIM_WHITELIST) {
    FAIL("output 0: expected CLAIM_WHITELIST");
    wally_psbt_free(psbt);
    return;
  }
  if (r0.source.whitelist.script != SS_SCRIPT_P2TR) {
    FAIL("output 0: wrong script type");
    wally_psbt_free(psbt);
    return;
  }
  if (r0.source.whitelist.account != 0) {
    FAIL("output 0: wrong account");
    wally_psbt_free(psbt);
    return;
  }

  output_ownership_t r1 = psbt_classify_output(psbt, 1, false);
  if (r1.ownership != PSBT_OWNERSHIP_EXTERNAL) {
    FAIL("output 1: must be EXTERNAL");
    wally_psbt_free(psbt);
    return;
  }

  wally_psbt_free(psbt);
  PASS();
}

static void test_psbt_classify_fixture_c(void) {
  TEST("psbt_classify_output: fixture C (WSH sortedmulti registry)");

  registry_clear();
  if (!registry_add_from_string("u",
                                "wsh(sortedmulti(2,"
                                "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
                                "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"
                                "))#6nfc46dh",
                                STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fingerprint = 00000000 (stub) */
      0x30, 0x00, 0x00, 0x80, /* 48' = 0x80000030 */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x02, 0x00, 0x00, 0x80, /* 2'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (multi_index) */
      0x00, 0x00, 0x00, 0x00, /* 0 (child_num) */
  };

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/48'/0'/0'/2'/0/0", &derived)) {
    FAIL("key derivation failed");
    registry_clear();
    return;
  }

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK) {
    bip32_key_free(derived);
    registry_clear();
    FAIL("wally_tx_init_alloc");
    return;
  }
  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_output(tx, 50000, REF_WSH_SPK, sizeof(REF_WSH_SPK), 0);

  struct wally_psbt *psbt = NULL;
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    bip32_key_free(derived);
    registry_clear();
    FAIL("wally_psbt_from_tx");
    return;
  }
  wally_tx_free(tx);

  uint8_t op_return[] = {0x6a};
  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(100000, op_return, sizeof(op_return), &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);

  wally_map_add(&psbt->outputs[0].keypaths, derived->pub_key,
                sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);

  output_ownership_t r = psbt_classify_output(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE");
    return;
  }
  if (r.source.kind != CLAIM_REGISTRY) {
    FAIL("expected CLAIM_REGISTRY");
    return;
  }
  if (r.source.registry.multi_index != 0) {
    FAIL("wrong multi_index");
    return;
  }
  if (r.source.registry.child_num != 0) {
    FAIL("wrong child_num");
    return;
  }
  PASS();
}

/* ================================================================
 * Adversarial classifier tests
 * ================================================================ */

static void test_psbt_classify_adv_fp_mismatch(void) {
  TEST("psbt_classify_input: foreign fingerprint -> EXTERNAL");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  /* Same path/spk as fixture A, but fp = deadbeef does not match the
   * stub fingerprint 00000000. */
  uint8_t kp_val[] = {
      0xde, 0xad, 0xbe, 0xef, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_EXTERNAL) {
    FAIL("expected EXTERNAL for foreign fingerprint");
    return;
  }
  PASS();
}

static void test_psbt_classify_adv_keypath_truncated(void) {
  TEST("psbt_classify_input: keypath shorter than fingerprint -> EXTERNAL");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  /* 3 bytes — below fingerprint length, classifier must skip. */
  uint8_t kp_val[] = {0x00, 0x00, 0x00};
  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_EXTERNAL) {
    FAIL("expected EXTERNAL for sub-fingerprint keypath");
    return;
  }
  PASS();
}

static void test_psbt_classify_adv_keypath_fp_only(void) {
  TEST(
      "psbt_classify_input: fp-only keypath (no derivation) -> EXPECTED_OWNED");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  /* 4 bytes: fingerprint matches but no derivation components. fp-match
   * marks the input as ours, but derive→spk has nothing to derive →
   * EXPECTED_OWNED (harness state). */
  uint8_t kp_val[] = {0x00, 0x00, 0x00, 0x00};
  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("expected EXPECTED_OWNED for fp-only keypath");
    return;
  }
  PASS();
}

static void test_psbt_classify_adv_mixed_script(void) {
  TEST("psbt_classify_input: 84' path + P2PKH(same key) -> OWNED_UNSAFE");

  /* Attack: declare a whitelist-shaped path (84') but supply a P2PKH
   * UTXO derived from the same pubkey. The whitelist match fails
   * (script-type mismatch on regenerate), but the fallback tries
   * all four standard shapes and finds P2PKH(pubkey) matches → falls
   * through to OWNED_UNSAFE. Locks in: this shape is gated by
   * permissive_signing, never auto-OWNED_SAFE. */
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  uint8_t pkh20[HASH160_LEN];
  if (wally_hash160(derived->pub_key, EC_PUBLIC_KEY_LEN, pkh20, HASH160_LEN) !=
      WALLY_OK) {
    bip32_key_free(derived);
    FAIL("hash160");
    return;
  }
  uint8_t spk[25] = {0x76, 0xa9, 0x14};
  memcpy(spk + 3, pkh20, 20);
  spk[23] = 0x88;
  spk[24] = 0xac;

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  struct wally_psbt *psbt =
      make_test_psbt(spk, sizeof(spk), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_OWNED_UNSAFE) {
    FAIL("expected OWNED_UNSAFE (whitelist rejects, derive matches P2PKH)");
    return;
  }
  PASS();
}

static void test_psbt_classify_adv_registry_depth_mismatch(void) {
  TEST("psbt_classify_input: registered desc, keypath missing tail -> "
       "EXPECTED_OWNED");

  /* Register a 4-deep origin (48'/0'/0'/2') multisig descriptor, then
   * supply a keypath whose total depth equals the origin (no tail) —
   * registry_match_keypath requires exactly origin+2 components, so it
   * must reject. fp matches but our key at that path against the WSH spk
   * does not match any of the four singlesig shapes → EXPECTED_OWNED. */
  registry_clear();
  if (!registry_add_from_string("u",
                                "wsh(sortedmulti(2,"
                                "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
                                "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"
                                "))#6nfc46dh",
                                STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/48'/0'/0'/2'", &derived)) {
    registry_clear();
    FAIL("key derivation failed");
    return;
  }

  /* No tail components — only fp + 4 origin components. */
  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp */
      0x30, 0x00, 0x00, 0x80, /* 48' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x02, 0x00, 0x00, 0x80, /* 2' */
  };

  struct wally_psbt *psbt =
      make_test_psbt(REF_WSH_SPK, sizeof(REF_WSH_SPK), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    registry_clear();
    FAIL("make_test_psbt");
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("expected EXPECTED_OWNED (registry must reject depth mismatch)");
    return;
  }
  PASS();
}

static void test_psbt_classify_adv_taproot_foreign_fp(void) {
  TEST("psbt_classify_input: taproot leaf path with foreign fp -> EXTERNAL");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/86'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK) {
    bip32_key_free(derived);
    FAIL("tx alloc");
    return;
  }
  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  uint8_t op_return[] = {0x6a};
  wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);

  struct wally_psbt *psbt = NULL;
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    bip32_key_free(derived);
    FAIL("psbt from tx");
    return;
  }
  wally_tx_free(tx);

  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(50000, REF_SPK_P2TR, sizeof(REF_SPK_P2TR), &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);

  /* Foreign fp in the taproot_leaf_paths entry. */
  uint8_t kp_val[] = {
      0xde, 0xad, 0xbe, 0xef, 0x56, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  /* xonly = drop leading 02/03 byte of the compressed pubkey */
  wally_map_add(&psbt->inputs[0].taproot_leaf_paths, derived->pub_key + 1,
                EC_PUBLIC_KEY_LEN - 1, kp_val, sizeof(kp_val));
  bip32_key_free(derived);

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);

  if (r.ownership != PSBT_OWNERSHIP_EXTERNAL) {
    FAIL("expected EXTERNAL for foreign fp in taproot_leaf_paths");
    return;
  }
  PASS();
}

/* Nunchuk's taproot multisig PSBTs carry the unspendable internal key at a
 * bare /0/0 ahead of the cosigners' 48'/1'/... leaf keys. */
static void test_detect_network_skips_unhardened_internal_key(void) {
  TEST("psbt_detect_network: taproot internal key at /0/0 is not a coin type");

  struct ext_key *internal = NULL, *leaf = NULL;
  if (!key_get_derived_key("m/0/0", &internal) ||
      !key_get_derived_key("m/48'/1'/0'/3'/0/0", &leaf)) {
    bip32_key_free(internal);
    FAIL("key derivation failed");
    return;
  }

  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  uint8_t txid[32] = {0};
  uint8_t op_return[] = {0x6a};
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK ||
      wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0,
                             NULL, 0) != WALLY_OK ||
      wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0) !=
          WALLY_OK ||
      wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    bip32_key_free(internal);
    bip32_key_free(leaf);
    FAIL("psbt alloc");
    return;
  }
  wally_tx_free(tx);

  const uint8_t internal_path[] = {0x7c, 0x46, 0x1e, 0x5d, 0x00, 0x00,
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  const uint8_t leaf_path[] = {
      0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x80, 0x01, 0x00,
      0x00, 0x80, 0x00, 0x00, 0x00, 0x80, 0x03, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  struct wally_map *tp = &psbt->inputs[0].taproot_leaf_paths;
  wally_map_add(tp, internal->pub_key + 1, EC_PUBLIC_KEY_LEN - 1, internal_path,
                sizeof(internal_path));
  wally_map_add(tp, leaf->pub_key + 1, EC_PUBLIC_KEY_LEN - 1, leaf_path,
                sizeof(leaf_path));
  bip32_key_free(internal);
  bip32_key_free(leaf);

  bool ok =
      tp->num_items == 2 && tp->items[0].value_len == sizeof(internal_path);
  bool is_testnet = psbt_detect_network(psbt);
  wally_psbt_free(psbt);

  if (!ok) {
    FAIL("fixture: internal key entry is not first");
    return;
  }
  if (!is_testnet) {
    FAIL("expected testnet from the 48'/1' leaf key");
    return;
  }
  PASS();
}

/* ================================================================
 * Input amount provenance tests
 *
 * The fee is inputs minus outputs. Outputs are committed to by the sighash,
 * inputs are not (BIP143 commits only to the input's own amount, and the
 * legacy sighash commits to nothing), so an amount is only trustworthy when
 * the previous transaction that funds it is present and hashes to the
 * outpoint being spent.
 * ================================================================ */

/* Build a single-input PSBT that genuinely spends `prev_value` from `spk`.
 * The prevout txid is derived from the previous transaction, so attaching
 * `*prev_out` as the non_witness_utxo verifies. Caller frees `*prev_out`. */
static struct wally_psbt *make_amount_psbt(const uint8_t *spk, size_t spk_len,
                                           uint64_t prev_value,
                                           struct wally_tx **prev_out) {
  *prev_out = NULL;

  struct wally_tx *prev = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &prev) != WALLY_OK)
    return NULL;
  uint8_t funding_txid[32] = {0};
  funding_txid[0] = 0xaa;
  wally_tx_add_raw_input(prev, funding_txid, sizeof(funding_txid), 0,
                         0xffffffff, NULL, 0, NULL, 0);
  wally_tx_add_raw_output(prev, prev_value, spk, spk_len, 0);

  uint8_t txid[32];
  if (wally_tx_get_txid(prev, txid, sizeof(txid)) != WALLY_OK) {
    wally_tx_free(prev);
    return NULL;
  }

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK) {
    wally_tx_free(prev);
    return NULL;
  }
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  uint8_t op_return[] = {0x6a};
  wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);

  struct wally_psbt *psbt = NULL;
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK) {
    wally_tx_free(prev);
    return NULL;
  }

  *prev_out = prev;
  return psbt;
}

static void set_witness_value(struct wally_psbt *psbt, uint64_t satoshi) {
  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(satoshi, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                             &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);
}

/* libwally's setters and parser refuse a previous transaction that does not
 * hash to the prevout. Kern's own checks must hold without them, so a forged
 * one goes straight into the input. */
static void set_unchecked_utxo(struct wally_psbt *psbt, size_t index,
                               const struct wally_tx *prev) {
  wally_tx_free(psbt->inputs[index].utxo);
  psbt->inputs[index].utxo = NULL;
  wally_tx_clone_alloc(prev, 0, &psbt->inputs[index].utxo);
}

static void test_amount_missing(void) {
  TEST("psbt_get_input_amount: no utxo data -> MISSING");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }

  psbt_input_amount_t a = psbt_get_input_amount(psbt, 0);
  if (a.status != PSBT_AMOUNT_MISSING || a.value != 0)
    FAIL("expected MISSING/0");
  else
    PASS();

  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_amount_witness_only_asserted(void) {
  TEST("psbt_get_input_amount: witness_utxo only -> ASSERTED");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }
  set_witness_value(psbt, 100000);

  psbt_input_amount_t a = psbt_get_input_amount(psbt, 0);
  if (a.status != PSBT_AMOUNT_ASSERTED || a.value != 100000)
    FAIL("expected ASSERTED/100000");
  else
    PASS();

  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_amount_prev_tx_proven(void) {
  TEST("psbt_get_input_amount: matching non_witness_utxo -> PROVEN");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }
  wally_psbt_set_input_utxo(psbt, 0, prev);

  psbt_input_amount_t a = psbt_get_input_amount(psbt, 0);
  if (a.status != PSBT_AMOUNT_PROVEN || a.value != 100000)
    FAIL("expected PROVEN/100000");
  else
    PASS();

  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_amount_fabricated_prev_tx(void) {
  TEST("psbt_get_input_amount: non_witness_utxo for a different tx -> INVALID");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }

  /* Same script, understated value: a plausible-looking previous transaction
   * that hashes to a different txid than the one being spent. */
  struct wally_tx *forged = NULL;
  wally_tx_init_alloc(2, 0, 1, 1, &forged);
  uint8_t funding_txid[32] = {0};
  funding_txid[0] = 0xaa;
  wally_tx_add_raw_input(forged, funding_txid, sizeof(funding_txid), 0,
                         0xffffffff, NULL, 0, NULL, 0);
  wally_tx_add_raw_output(forged, 1000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                          0);
  set_unchecked_utxo(psbt, 0, forged);

  psbt_input_amount_t a = psbt_get_input_amount(psbt, 0);
  if (a.status != PSBT_AMOUNT_INVALID)
    FAIL("forged previous transaction accepted");
  else
    PASS();

  wally_tx_free(forged);
  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_amount_understated_witness_loses(void) {
  TEST("psbt_get_input_amount: understated witness_utxo -> INVALID, proven "
       "value wins");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }
  wally_psbt_set_input_utxo(psbt, 0, prev);
  set_witness_value(psbt, 1000); /* the lie the review screen used to show */

  psbt_input_amount_t a = psbt_get_input_amount(psbt, 0);
  if (a.status != PSBT_AMOUNT_INVALID)
    FAIL("disagreeing amounts accepted");
  else if (a.value != 100000)
    FAIL("reported the understated value");
  else
    PASS();

  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_amount_audit_mixed(void) {
  TEST("psbt_audit_input_amounts: proven input 0, asserted input 1");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }
  wally_psbt_set_input_utxo(psbt, 0, prev);

  psbt_amount_audit_t audit;
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (!psbt_amounts_are_proven(&audit)) {
    FAIL("single proven input not reported as proven");
    wally_psbt_free(psbt);
    wally_tx_free(prev);
    return;
  }

  /* Add a second input backed only by a witness_utxo. */
  struct wally_tx *tx = NULL;
  wally_psbt_get_global_tx_alloc(psbt, &tx);
  uint8_t other_txid[32] = {0};
  other_txid[0] = 0x77;
  wally_tx_add_raw_input(tx, other_txid, sizeof(other_txid), 0, 0xffffffff,
                         NULL, 0, NULL, 0);
  struct wally_psbt *two = NULL;
  wally_psbt_from_tx(tx, 0, 0, &two);
  wally_tx_free(tx);
  if (!two) {
    FAIL("two-input rebuild");
    wally_psbt_free(psbt);
    wally_tx_free(prev);
    return;
  }
  wally_psbt_set_input_utxo(two, 0, prev);
  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(50000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                             &utxo);
  wally_psbt_set_input_witness_utxo(two, 1, utxo);
  wally_tx_output_free(utxo);

  psbt_audit_input_amounts(two, &audit, NULL);
  if (audit.num_inputs != 2 || audit.proven != 1 || audit.asserted != 1)
    FAIL("wrong audit counts");
  else if (psbt_amounts_are_proven(&audit))
    FAIL("mixed audit reported as proven");
  else if (audit.first_unproven != 1)
    FAIL("wrong first_unproven index");
  else
    PASS();

  wally_psbt_free(two);
  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_fee_trust_by_input_count(void) {
  TEST("psbt_fee_is_trusted: one asserted input trusted, two not, invalid "
       "never");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }

  psbt_amount_audit_t audit;
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (psbt_fee_is_trusted(&audit)) {
    FAIL("single missing input trusted");
    goto done;
  }

  set_witness_value(psbt, 100000);
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (audit.asserted != 1 || !psbt_fee_is_trusted(&audit)) {
    FAIL("single asserted input not trusted");
    goto done;
  }

  struct wally_tx *tx = NULL;
  wally_psbt_get_global_tx_alloc(psbt, &tx);
  uint8_t other_txid[32] = {0};
  other_txid[0] = 0x77;
  wally_tx_add_raw_input(tx, other_txid, sizeof(other_txid), 0, 0xffffffff,
                         NULL, 0, NULL, 0);
  struct wally_psbt *two = NULL;
  wally_psbt_from_tx(tx, 0, 0, &two);
  wally_tx_free(tx);
  if (!two) {
    FAIL("two-input rebuild");
    goto done;
  }
  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(100000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                             &utxo);
  wally_psbt_set_input_witness_utxo(two, 0, utxo);
  wally_psbt_set_input_witness_utxo(two, 1, utxo);
  wally_tx_output_free(utxo);

  psbt_audit_input_amounts(two, &audit, NULL);
  if (audit.asserted != 2 || psbt_fee_is_trusted(&audit)) {
    FAIL("two asserted inputs trusted");
    wally_psbt_free(two);
    goto done;
  }

  wally_psbt_set_input_utxo(two, 0, prev);
  psbt_audit_input_amounts(two, &audit, NULL);
  if (audit.proven != 1 || psbt_fee_is_trusted(&audit)) {
    FAIL("one proven of two trusted");
    wally_psbt_free(two);
    goto done;
  }
  wally_psbt_free(two);

  wally_psbt_set_input_utxo(psbt, 0, prev);
  set_witness_value(psbt, 1000);
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (audit.invalid != 1 || psbt_fee_is_trusted(&audit))
    FAIL("single invalid input trusted");
  else
    PASS();

done:
  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static struct wally_psbt *
make_two_input_psbt(const uint8_t *spk1, size_t spk1_len, const uint8_t *pk1,
                    size_t pk1_len, const uint8_t *kp1, size_t kp1_len,
                    const uint8_t *spk2, size_t spk2_len, const uint8_t *pk2,
                    size_t pk2_len, const uint8_t *kp2, size_t kp2_len);

/* BIP341: a taproot signature commits to every input's amount, so when only
 * taproot inputs are signed a lied amount can only invalidate them. */
static void test_fee_trust_taproot_signing(void) {
  const uint8_t pk[EC_PUBLIC_KEY_LEN] = {0x02, 0x01};
  const uint8_t kp[4] = {0};
  const bool both[2] = {true, true};
  const bool first[2] = {true, false};
  psbt_amount_audit_t audit;

  TEST("fee trust: two asserted taproot inputs, both signed");
  struct wally_psbt *psbt = make_two_input_psbt(
      REF_SPK_P2TR, sizeof(REF_SPK_P2TR), pk, sizeof(pk), kp, sizeof(kp),
      REF_SPK_P2TR, sizeof(REF_SPK_P2TR), pk, sizeof(pk), kp, sizeof(kp));
  if (!psbt) {
    FAIL("fixture");
    return;
  }
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (psbt_fee_is_trusted(&audit))
    FAIL("count-based trust should still refuse two asserted inputs");
  else if (!psbt_fee_is_trusted_for_signing(psbt, &audit, both))
    FAIL("expected trust when every signed input is taproot");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("fee trust: a signed P2WPKH input next to a taproot one");
  psbt = make_two_input_psbt(
      REF_SPK_P2TR, sizeof(REF_SPK_P2TR), pk, sizeof(pk), kp, sizeof(kp),
      REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), pk, sizeof(pk), kp, sizeof(kp));
  if (!psbt) {
    FAIL("fixture");
    return;
  }
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (psbt_fee_is_trusted_for_signing(psbt, &audit, both))
    FAIL("a BIP143 signature commits to its own amount only");
  else if (!psbt_fee_is_trusted_for_signing(psbt, &audit, first))
    FAIL("signing only the taproot input should be trusted");
  else
    PASS();

  TEST("fee trust: a taproot input next to a missing amount");
  wally_psbt_input_set_witness_utxo(&psbt->inputs[1], NULL);
  psbt_audit_input_amounts(psbt, &audit, NULL);
  if (audit.missing != 1 || audit.first_missing != 1 ||
      psbt_fee_is_trusted_for_signing(psbt, &audit, first))
    FAIL("a missing amount is never trusted");
  else
    PASS();
  wally_psbt_free(psbt);
}

/* An input whose witness_utxo disagrees with its verified previous
 * transaction is refused by psbt_sign itself, not only by the UI gate. */
static void test_sign_refuses_invalid_amount(void) {
  const uint64_t witness_values[] = {1000, 500000, 100000};
  for (size_t k = 0; k < 3; k++) {
    char name[96];
    snprintf(name, sizeof(name),
             "psbt_sign: previous tx of 100000, witness_utxo of %llu",
             (unsigned long long)witness_values[k]);
    TEST(name);
    struct wally_tx *prev = NULL;
    struct ext_key *derived = NULL;
    struct wally_psbt *psbt =
        make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
    const uint8_t kp[24] = {0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80,
                            0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80};
    if (!psbt || !key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
      FAIL("fixture");
    } else {
      wally_psbt_set_input_utxo(psbt, 0, prev);
      set_witness_value(psbt, witness_values[k]);
      wally_map_add(&psbt->inputs[0].keypaths, derived->pub_key,
                    EC_PUBLIC_KEY_LEN, kp, sizeof(kp));
      psbt_sign_policy_t policy = {0};
      size_t n = psbt_sign(psbt, false, policy, NULL);
      bool consistent = witness_values[k] == 100000;
      if (consistent ? n != 1 : n != 0)
        FAIL(consistent ? "a consistent pair should sign"
                        : "a contradicting witness_utxo must not be signed");
      else
        PASS();
    }
    bip32_key_free(derived);
    wally_psbt_free(psbt);
    wally_tx_free(prev);
  }
}

/* ================================================================
 * Sighash and fee-percentage tests
 * ================================================================ */

static struct wally_psbt *make_unsafe_psbt(void);

static void test_sighash_supported_set(void) {
  TEST("psbt_sighash_is_supported: only unset and ALL");

  if (!psbt_sighash_is_supported(0))
    FAIL("unset/DEFAULT rejected");
  else if (!psbt_sighash_is_supported(WALLY_SIGHASH_ALL))
    FAIL("ALL rejected");
  else if (psbt_sighash_is_supported(WALLY_SIGHASH_NONE) ||
           psbt_sighash_is_supported(WALLY_SIGHASH_SINGLE) ||
           psbt_sighash_is_supported(WALLY_SIGHASH_ALL |
                                     WALLY_SIGHASH_ANYONECANPAY))
    FAIL("non-ALL flag accepted");
  else
    PASS();
}

static void test_sighash_audit_flags_input(void) {
  TEST("psbt_audit_sighash: SIGHASH_NONE input is reported");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }

  psbt_sighash_audit_t audit;
  psbt_audit_sighash(psbt, &audit);
  if (audit.unsupported != 0) {
    FAIL("clean PSBT flagged");
    wally_psbt_free(psbt);
    wally_tx_free(prev);
    return;
  }

  wally_psbt_set_input_sighash(psbt, 0, WALLY_SIGHASH_NONE);
  psbt_audit_sighash(psbt, &audit);
  if (audit.unsupported != 1)
    FAIL("SIGHASH_NONE not flagged");
  else if (audit.first_unsupported != 0)
    FAIL("wrong input index");
  else if (strcmp(psbt_sighash_name(audit.first_sighash), "NONE") != 0)
    FAIL("wrong sighash name");
  else
    PASS();

  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

static void test_sign_refuses_unsupported_sighash(void) {
  TEST("psbt_sign: input asking for SIGHASH_NONE is skipped");

  struct wally_psbt *psbt = make_unsafe_psbt();
  if (!psbt) {
    FAIL("make_unsafe_psbt");
    return;
  }
  wally_psbt_set_input_sighash(psbt, 0, WALLY_SIGHASH_NONE);

  psbt_sign_policy_t policy = {.allow_unsafe = true,
                               .allow_expected_owned = true};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);

  if (n != 0)
    FAIL("signed an input with an unsupported sighash");
  else
    PASS();
}

/* Every output has something to show: its address, the address of a witness
 * version Kern does not use, or the raw script. */
static void check_destination(const char *name, const uint8_t *spk,
                              size_t spk_len, psbt_destination_kind_t want,
                              const char *prefix) {
  TEST(name);
  psbt_destination_kind_t kind = PSBT_DEST_ADDRESS;
  char *dest = psbt_output_destination(spk, spk_len, false, &kind);
  char *hex = NULL;
  if (want == PSBT_DEST_SCRIPT &&
      wally_hex_from_bytes(spk, spk_len, &hex) != WALLY_OK)
    hex = NULL;
  if (!dest)
    FAIL("no destination");
  else if (kind != want)
    FAIL("wrong kind");
  else if (want == PSBT_DEST_SCRIPT && (!hex || strcmp(dest, hex) != 0))
    FAIL("script should be shown as hex");
  else if (prefix && strncmp(dest, prefix, strlen(prefix)) != 0)
    FAIL("unexpected address prefix");
  else
    PASS();
  wally_free_string(hex);
  wally_free_string(dest);
}

static void test_output_destination(void) {
  uint8_t p2pk[35] = {0x21, 0x02};
  p2pk[34] = OP_CHECKSIG;
  uint8_t p2pk_u[67] = {0x41, 0x04};
  p2pk_u[66] = OP_CHECKSIG;
  uint8_t bare_ms[37] = {OP_1, 0x21, 0x02};
  bare_ms[35] = OP_1;
  bare_ms[36] = OP_CHECKMULTISIG;
  const uint8_t p2a[] = {OP_1, 0x02, 0x4e, 0x73};
  uint8_t v2_32[34] = {OP_2, 0x20, 0x11};
  uint8_t v1_20[22] = {OP_1, 0x14, 0x22};
  uint8_t v16_40[42] = {OP_16, 0x28, 0x33};
  uint8_t v0_16[18] = {OP_0, 0x10, 0x44};
  const uint8_t op1_equal[] = {OP_1, OP_EQUAL};

  check_destination("destination: P2WPKH is an address", REF_SPK_P2WPKH,
                    sizeof(REF_SPK_P2WPKH), PSBT_DEST_ADDRESS, "bc1q");
  check_destination("destination: P2PK shows its script", p2pk, sizeof(p2pk),
                    PSBT_DEST_SCRIPT, NULL);
  check_destination("destination: uncompressed P2PK shows its script", p2pk_u,
                    sizeof(p2pk_u), PSBT_DEST_SCRIPT, NULL);
  check_destination("destination: bare 1-of-1 multisig shows its script",
                    bare_ms, sizeof(bare_ms), PSBT_DEST_SCRIPT, NULL);
  check_destination("destination: P2A is an unknown witness program", p2a,
                    sizeof(p2a), PSBT_DEST_UNKNOWN_WITNESS, "bc1pfeessrawgf");
  check_destination("destination: v2 32-byte program", v2_32, sizeof(v2_32),
                    PSBT_DEST_UNKNOWN_WITNESS, "bc1z");
  check_destination("destination: v1 20-byte program", v1_20, sizeof(v1_20),
                    PSBT_DEST_UNKNOWN_WITNESS, "bc1p");
  check_destination("destination: v16 40-byte program", v16_40, sizeof(v16_40),
                    PSBT_DEST_UNKNOWN_WITNESS, "bc1s");
  check_destination("destination: malformed v0 program shows its script", v0_16,
                    sizeof(v0_16), PSBT_DEST_SCRIPT, NULL);
  check_destination("destination: OP_1 OP_EQUAL shows its script", op1_equal,
                    sizeof(op1_equal), PSBT_DEST_SCRIPT, NULL);
}

static void test_fee_percent(void) {
  TEST("psbt_fee_percent: integer percentage of inputs");

  if (psbt_fee_percent(1000, 0) != 0)
    FAIL("zero inputs should give 0");
  else if (psbt_fee_percent(10000, 100000) != 10)
    FAIL("10% miscomputed");
  else if (psbt_fee_percent(9999, 100000) != 9)
    FAIL("truncation wrong");
  else if (psbt_fee_percent(2100000000000000ULL, 2100000000000000ULL) != 100)
    FAIL("full-supply case overflowed");
  else
    PASS();
}

static void test_dust_threshold(void) {
  TEST("psbt_output_dust_threshold: Core's per-script-type values");

  const uint8_t p2wpkh[22] = {0x00, 0x14};
  const uint8_t p2wsh[34] = {0x00, 0x20};
  const uint8_t p2tr[34] = {0x51, 0x20};
  const uint8_t p2pkh[25] = {0x76, 0xa9, 0x14};
  const uint8_t p2sh[23] = {0xa9, 0x14};
  const uint8_t op_return[] = {0x6a, 0x02, 0xde, 0xad};

  if (psbt_output_dust_threshold(p2wpkh, sizeof(p2wpkh)) != 294)
    FAIL("p2wpkh should be 294");
  else if (psbt_output_dust_threshold(p2wsh, sizeof(p2wsh)) != 330)
    FAIL("p2wsh should be 330");
  else if (psbt_output_dust_threshold(p2tr, sizeof(p2tr)) != 330)
    FAIL("p2tr should be 330");
  else if (psbt_output_dust_threshold(p2pkh, sizeof(p2pkh)) != 546)
    FAIL("p2pkh should be 546");
  else if (psbt_output_dust_threshold(p2sh, sizeof(p2sh)) != 540)
    FAIL("p2sh should be 540");
  else if (psbt_output_dust_threshold(op_return, sizeof(op_return)) != 0)
    FAIL("OP_RETURN is unspendable, never dust");
  else if (psbt_output_dust_threshold(NULL, 0) != 0)
    FAIL("no script should be 0");
  else
    PASS();
}

/* An OWNED_SAFE single-sig fixture: p2wpkh input on the whitelisted BIP84
 * path, so the signing policy clears it with no opt-in. */
static struct wally_psbt *make_safe_psbt(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived))
    return NULL;

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 (stub) */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (chain) */
      0x00, 0x00, 0x00, 0x00, /* 0 (index) */
  };

  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return psbt;
}

/* Same wallet, but the owned key is on an output so psbt_classify_output has
 * something to recognise. */
static struct wally_psbt *make_owned_output_psbt(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived))
    return NULL;

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 (stub) */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (chain) */
      0x00, 0x00, 0x00, 0x00, /* 0 (index) */
  };

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK) {
    bip32_key_free(derived);
    return NULL;
  }
  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_output(tx, 50000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 0);

  struct wally_psbt *psbt = NULL;
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK) {
    bip32_key_free(derived);
    return NULL;
  }

  wally_map_add(&psbt->outputs[0].keypaths, derived->pub_key, EC_PUBLIC_KEY_LEN,
                kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return psbt;
}

/* A v2 PSBT holds no global transaction: outputs live in per-output fields.
 * Classification has to see through that, or every output of a v2 PSBT reads
 * as somebody else's. */
static void test_classify_output_psbt_v2(void) {
  TEST("psbt_classify_output: works on a v2 PSBT");

  struct wally_psbt *psbt = make_owned_output_psbt();
  if (!psbt) {
    FAIL("make_owned_output_psbt");
    return;
  }

  output_ownership_t v0 = psbt_classify_output(psbt, 0, false);
  if (v0.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("fixture should classify OWNED_SAFE at v0");
    wally_psbt_free(psbt);
    return;
  }

  if (wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK)
    FAIL("could not convert the fixture to v2");
  else {
    output_ownership_t v2 = psbt_classify_output(psbt, 0, false);
    if (v2.ownership != PSBT_OWNERSHIP_OWNED_SAFE)
      FAIL("v2 output should classify the same as v0");
    else if (v2.source.kind != v0.source.kind ||
             v2.source.whitelist.index != v0.source.whitelist.index)
      FAIL("v2 claim differs from the v0 one");
    else
      PASS();
  }

  wally_psbt_free(psbt);
}

#define WSH_MULTIPATH_DESC                                                     \
  "wsh(sortedmulti(2,"                                                         \
  "[00000000/48'/0'/0'/2']" XPUB_84 "/<0;1>/*,"                                \
  "[11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*"                                 \
  "))"

/* One output paying entry `e` at (multi_index, child_num), with our keypath
 * 48'/0'/0'/2'/<chain>/<child_num> and our key at that path on it. */
static struct wally_psbt *
make_registry_output_psbt_at(const registry_entry_t *e, uint32_t multi_index,
                             uint32_t chain, uint32_t child_num) {
  uint8_t spk[34];
  uint8_t work[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t written = 0;
  if (wally_descriptor_to_script(e->desc, 0, 0, 0, multi_index, child_num, 0,
                                 work, sizeof(work), &written) != WALLY_OK ||
      written > sizeof(spk))
    return NULL;
  memcpy(spk, work, written);

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK)
    return NULL;
  uint8_t txid[32] = {0};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_output(tx, 50000, spk, written, 0);
  struct wally_psbt *psbt = NULL;
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK)
    return NULL;

  uint8_t kp_val[4 + 6 * 4] = {0};
  const uint32_t path[] = {0x80000030, 0x80000000, 0x80000000,
                           0x80000002, chain,      child_num};
  for (size_t i = 0; i < 6; i++)
    for (size_t b = 0; b < 4; b++)
      kp_val[4 + i * 4 + b] = (uint8_t)(path[i] >> (8 * b));

  struct ext_key *derived = NULL;
  if (!key_get_derived_key_components(path, 6, &derived)) {
    wally_psbt_free(psbt);
    return NULL;
  }
  wally_map_add(&psbt->outputs[0].keypaths, derived->pub_key, EC_PUBLIC_KEY_LEN,
                kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return psbt;
}

static struct wally_psbt *make_registry_output_psbt(const registry_entry_t *e,
                                                    uint32_t multi_index,
                                                    uint32_t child_num) {
  return make_registry_output_psbt_at(e, multi_index, multi_index, child_num);
}

static output_ownership_t classify_registry_output(const registry_entry_t *e,
                                                   uint32_t multi_index,
                                                   uint32_t child_num,
                                                   bool *built) {
  output_ownership_t r = {0};
  struct wally_psbt *psbt =
      make_registry_output_psbt(e, multi_index, child_num);
  *built = psbt != NULL;
  if (psbt) {
    r = psbt_classify_output(psbt, 0, false);
    wally_psbt_free(psbt);
  }
  return r;
}

/* Change past the output cap is still ours, but no gap-limited wallet scan
 * would find it: the same hidden-funds case the whitelist cap exists for. */
static void test_registry_change_index_cap(void) {
  registry_clear();
  if (!registry_add_from_string("t", WSH_MULTIPATH_DESC, STORAGE_FLASH,
                                false)) {
    TEST("registry change cap: setup");
    FAIL("registry_add_from_string");
    return;
  }
  const registry_entry_t *e = registry_find_by_id("t");
  bool built = false;

  TEST("psbt_classify_output: registry change at /1/999 -> OWNED_SAFE");
  output_ownership_t r =
      classify_registry_output(e, 1, SS_MAX_OUT_ADDR_INDEX - 1, &built);
  if (!built)
    FAIL("fixture");
  else if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
           r.source.kind != CLAIM_REGISTRY || r.source.registry.entry != e)
    FAIL("expected an OWNED_SAFE registry claim");
  else
    PASS();

  TEST("psbt_classify_output: registry change at /1/1000 -> OWNED_UNSAFE");
  r = classify_registry_output(e, 1, SS_MAX_OUT_ADDR_INDEX, &built);
  char path[80];
  if (!built)
    FAIL("fixture");
  else if (r.ownership != PSBT_OWNERSHIP_OWNED_UNSAFE)
    FAIL("expected OWNED_UNSAFE");
  else if (!psbt_format_keypath(r.raw_keypath, r.raw_keypath_len, path,
                                sizeof(path)) ||
           strcmp(path, "m/48'/0'/0'/2'/1/1000") != 0)
    FAIL("raw keypath should name the capped path");
  else
    PASS();

  TEST("psbt_classify_output: registry receive at /0/2000000000 capped too");
  r = classify_registry_output(e, 0, 2000000000u, &built);
  if (!built)
    FAIL("fixture");
  else if (r.ownership != PSBT_OWNERSHIP_OWNED_UNSAFE)
    FAIL("expected OWNED_UNSAFE");
  else
    PASS();

  registry_clear();
}

/* ================================================================
 * Taproot fixtures, built by libwally from tr() descriptors and taken
 * through serialize + parse, so every taproot field Kern reads directly
 * (taproot_leaf_paths, taproot_leaf_signatures, TAP_KEY_SIG in psbt_fields)
 * is where libwally's own parser puts it.
 * ================================================================ */

#define NUMS_H                                                                 \
  "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
#define TR_BIP86_OURS "tr([00000000/86'/0'/0']" XPUB_86 "/<0;1>/*)"
#define TR_BIP86_FOREIGN "tr([deadbeef/86'/0'/0']" XPUB_86 "/<0;1>/*)"
#define TR_LEAF_OURS "tr(" NUMS_H ",pk([00000000/86'/0'/0']" XPUB_86 "/0/*))"
#define TR_LEAF_FOREIGN "tr(" NUMS_H ",pk([deadbeef/86'/0'/0']" XPUB_86 "/0/*))"

static const uint32_t PSBT_VERSIONS[] = {WALLY_PSBT_VERSION_0,
                                         WALLY_PSBT_VERSION_2};

static struct wally_descriptor *parse_mainnet(const char *desc) {
  struct wally_descriptor *d = NULL;
  if (wallet_descriptor_parse(desc, NULL, WALLY_NETWORK_BITCOIN_MAINNET, &d) !=
      WALLY_OK)
    return NULL;
  return d;
}

/* Re-encode at `version` and parse back; frees `psbt`. */
static struct wally_psbt *psbt_roundtrip(struct wally_psbt *psbt,
                                         uint32_t version) {
  struct wally_psbt *out = NULL;
  size_t len = 0, written = 0;
  unsigned char *bytes = NULL;
  if (psbt && wally_psbt_set_version(psbt, 0, version) == WALLY_OK &&
      wally_psbt_get_length(psbt, 0, &len) == WALLY_OK &&
      (bytes = malloc(len)) != NULL &&
      wally_psbt_to_bytes(psbt, 0, bytes, len, &written) == WALLY_OK &&
      written == len)
    wally_psbt_from_bytes(bytes, len, 0, &out);
  free(bytes);
  wally_psbt_free(psbt);
  return out;
}

/* psbt_trim() works in place: the tests trim a copy to compare it with. */
static struct wally_psbt *trimmed_copy(const struct wally_psbt *psbt) {
  struct wally_psbt *copy = NULL;
  if (wally_psbt_clone_alloc(psbt, 0, &copy) != WALLY_OK)
    return NULL;
  psbt_trim(copy);
  return copy;
}

/* One input per descriptor, each on its own prevout, funded with the
 * descriptor's script at (multi_index, child_num) and populated from it by
 * libwally; one OP_RETURN output. */
static struct wally_psbt *make_tr_psbt(const char *const *descs, size_t n,
                                       uint32_t multi_index, uint32_t child_num,
                                       uint32_t version) {
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  uint8_t op_return[] = {0x6a};
  if (wally_tx_init_alloc(2, 0, n, 1, &tx) != WALLY_OK)
    return NULL;
  for (size_t i = 0; i < n; i++) {
    uint8_t txid[32] = {0};
    txid[0] = (uint8_t)(i + 1);
    wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xfffffffd, NULL, 0, NULL,
                           0);
  }
  wally_tx_add_raw_output(tx, 1000, op_return, sizeof(op_return), 0);
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK)
    return NULL;

  for (size_t i = 0; i < n; i++) {
    struct wally_descriptor *d = parse_mainnet(descs[i]);
    uint8_t spk[34];
    size_t spk_len = 0;
    struct wally_tx_output *utxo = NULL;
    bool ok =
        d &&
        wally_descriptor_to_script(d, 0, 0, 0, multi_index, child_num, 0, spk,
                                   sizeof(spk), &spk_len) == WALLY_OK &&
        spk_len == sizeof(spk) &&
        wally_tx_output_init_alloc(100000, spk, spk_len, &utxo) == WALLY_OK &&
        wally_psbt_set_input_witness_utxo(psbt, i, utxo) == WALLY_OK &&
        wally_psbt_input_populate_taproot_from_descriptor(
            psbt, i, d, multi_index, child_num, 0) == WALLY_OK;
    wally_tx_output_free(utxo);
    /* An origin-less key (the NUMS internal key) is listed with a bare
     * 00000000 fingerprint, which is the test key's stub fingerprint. */
    struct wally_map *paths = &psbt->inputs[i].taproot_leaf_paths;
    for (size_t j = paths->num_items; ok && j-- > 0;)
      if (paths->items[j].value_len == BIP32_KEY_FINGERPRINT_LEN)
        ok = wally_map_remove(paths, paths->items[j].key,
                              paths->items[j].key_len) == WALLY_OK;
    wally_descriptor_free(d);
    if (!ok) {
      wally_psbt_free(psbt);
      return NULL;
    }
  }
  return psbt_roundtrip(psbt, version);
}

static size_t tap_key_sig_len(const struct wally_psbt *psbt, size_t i) {
  size_t len = 0;
  if (wally_psbt_get_input_taproot_signature_len(psbt, i, &len) != WALLY_OK)
    return 0;
  return len;
}

static void test_tr_bip86_input_owned(void) {
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    snprintf(name, sizeof(name),
             "taproot v%u: BIP86 input is OWNED_SAFE whitelist",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    const char *descs[] = {TR_BIP86_OURS};
    struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 0, PSBT_VERSIONS[v]);
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    input_ownership_t r = psbt_classify_input(psbt, 0, false);
    if (psbt->inputs[0].keypaths.num_items != 0 ||
        psbt->inputs[0].taproot_leaf_paths.num_items != 1)
      FAIL("derivation should be in the taproot map only");
    else if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
             r.claim.kind != CLAIM_WHITELIST ||
             r.claim.whitelist.script != SS_SCRIPT_P2TR)
      FAIL("expected an OWNED_SAFE BIP86 whitelist claim");
    else
      PASS();
    wally_psbt_free(psbt);
  }

  TEST("taproot: BIP86 derivation that lists a leaf hash still matches");
  struct ext_key *derived = NULL;
  const char *descs[] = {TR_BIP86_OURS};
  struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 0, WALLY_PSBT_VERSION_0);
  const uint32_t path[] = {0x80000056, 0x80000000, 0x80000000, 0, 0};
  const uint8_t fp[4] = {0};
  uint8_t leaf_hash[32];
  memset(leaf_hash, 0x5a, sizeof(leaf_hash));
  if (!psbt || !key_get_derived_key("m/86'/0'/0'/0/0", &derived)) {
    FAIL("fixture");
  } else {
    wally_map_clear(&psbt->inputs[0].taproot_leaf_hashes);
    wally_map_clear(&psbt->inputs[0].taproot_leaf_paths);
    if (wally_psbt_add_input_taproot_keypath(
            psbt, 0, 0, derived->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN,
            leaf_hash, sizeof(leaf_hash), fp, sizeof(fp), path, 5) != WALLY_OK)
      FAIL("add keypath");
    else if (psbt_classify_input(psbt, 0, false).ownership !=
             PSBT_OWNERSHIP_OWNED_SAFE)
      FAIL("expected OWNED_SAFE");
    else
      PASS();
  }
  bip32_key_free(derived);
  wally_psbt_free(psbt);
}

/* Two inputs on the same key; input 1 claims another seed's fingerprint, so
 * the policy refuses it, but its key origin names the key input 0 signs with.
 */
static void test_tr_keypath_denied_input(void) {
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    snprintf(name, sizeof(name),
             "taproot v%u: a denied input gets no key-path sig",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    const char *descs[] = {TR_BIP86_OURS, TR_BIP86_FOREIGN};
    struct wally_psbt *psbt = make_tr_psbt(descs, 2, 0, 0, PSBT_VERSIONS[v]);
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    psbt_sign_policy_t policy = {0};
    psbt_sign_result_t res;
    size_t n = psbt_sign(psbt, false, policy, &res);
    if (n != 1 || res.attempted != 1 || res.signed_ok != 1 || res.blocked != 1)
      FAIL("expected one signed input and one blocked");
    else if (tap_key_sig_len(psbt, 0) != 64)
      FAIL("input 0 should hold a 64-byte TAP_KEY_SIG");
    else if (tap_key_sig_len(psbt, 1) != 0)
      FAIL("input 1 kept a signature");
    else
      PASS();

    if (PSBT_VERSIONS[v] == WALLY_PSBT_VERSION_0) {
      TEST("taproot v0: psbt_trim keeps the TAP_KEY_SIG");
      struct wally_psbt *trimmed = trimmed_copy(psbt);
      if (!trimmed)
        FAIL("psbt_trim");
      else if (tap_key_sig_len(trimmed, 0) != 64 ||
               tap_key_sig_len(trimmed, 1) != 0)
        FAIL("trimmed PSBT lost or gained a key-path signature");
      else
        PASS();
      wally_psbt_free(trimmed);
    }
    wally_psbt_free(psbt);
  }
}

static void test_tr_change_output_owned(void) {
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    snprintf(name, sizeof(name),
             "taproot v%u: P2TR change with TAP_BIP32_DERIVATION is owned",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    struct wally_descriptor *d = parse_mainnet(TR_BIP86_OURS);
    struct wally_tx *tx = NULL;
    struct wally_psbt *psbt = NULL;
    uint8_t spk[34];
    size_t spk_len = 0;
    uint8_t txid[32] = {1}; /* v2 refuses to serialize an all-zero txid */
    if (d &&
        wally_descriptor_to_script(d, 0, 0, 0, 1, 0, 0, spk, sizeof(spk),
                                   &spk_len) == WALLY_OK &&
        wally_tx_init_alloc(2, 0, 1, 1, &tx) == WALLY_OK &&
        wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xfffffffd, NULL, 0,
                               NULL, 0) == WALLY_OK &&
        wally_tx_add_raw_output(tx, 5000, spk, spk_len, 0) == WALLY_OK &&
        wally_psbt_from_tx(tx, 0, 0, &psbt) == WALLY_OK &&
        wally_psbt_output_populate_taproot_from_descriptor(psbt, 0, d, 1, 0,
                                                           0) == WALLY_OK)
      psbt = psbt_roundtrip(psbt, PSBT_VERSIONS[v]);
    else {
      wally_psbt_free(psbt);
      psbt = NULL;
    }
    wally_tx_free(tx);
    wally_descriptor_free(d);
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    output_ownership_t r = psbt_classify_output(psbt, 0, false);
    if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
        r.source.kind != CLAIM_WHITELIST || r.source.whitelist.chain != 1)
      FAIL("expected OWNED_SAFE change on chain 1");
    else
      PASS();
    wally_psbt_free(psbt);
  }
}

/* Script path: input 0 spends our registered tr(NUMS,pk(ours)) leaf; input 1
 * the same leaf under another seed's fingerprint, so it is denied. */
static void test_tr_script_path_denied_input(void) {
  registry_clear();
  if (!registry_add_from_string("leaf", TR_LEAF_OURS, STORAGE_FLASH, false)) {
    TEST("taproot script path: setup");
    FAIL("registry_add_from_string");
    return;
  }
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    snprintf(name, sizeof(name),
             "taproot v%u: a denied input gets no script-path sig",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    const char *descs[] = {TR_LEAF_OURS, TR_LEAF_FOREIGN};
    struct wally_psbt *psbt = make_tr_psbt(descs, 2, 0, 0, PSBT_VERSIONS[v]);
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    input_ownership_t r0 = psbt_classify_input(psbt, 0, false);
    input_ownership_t r1 = psbt_classify_input(psbt, 1, false);
    psbt_sign_policy_t policy = {0};
    psbt_sign_result_t res;
    size_t n = psbt_sign(psbt, false, policy, &res);
    if (r0.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
        r0.claim.kind != CLAIM_REGISTRY)
      FAIL("input 0 should be an OWNED_SAFE registry claim");
    else if (r1.ownership != PSBT_OWNERSHIP_EXTERNAL)
      FAIL("input 1 should be EXTERNAL");
    else if (n != 1 || res.signed_ok != 1 || res.blocked != 1)
      FAIL("expected one signed input and one blocked");
    else if (tap_key_sig_len(psbt, 0) != 0 || tap_key_sig_len(psbt, 1) != 0)
      FAIL("a NUMS internal key must never get a key-path signature");
    else if (psbt->inputs[0].taproot_leaf_signatures.num_items != 1 ||
             psbt->inputs[1].taproot_leaf_signatures.num_items != 0)
      FAIL("expected leaf signature counts 1 and 0");
    else
      PASS();
    wally_psbt_free(psbt);
  }
  registry_clear();
}

/* BIP371 PSBT_IN_TAP_MERKLE_ROOT */
#define TAP_MERKLE_ROOT_FIELD 0x18
#define TR_OURS_WITH_TREE                                                      \
  "tr([00000000/86'/0'/0']" XPUB_86 "/0/*,pk([11111111/86'/0'/0']" XPUB_84     \
  "/0/*))"
#define TR_OURS_INTERNAL_AND_LEAF                                              \
  "tr([00000000/86'/0'/0']" XPUB_86 "/0/*,pk([00000000/86'/0'/0']" XPUB_86     \
  "/1/*))"

static bool sign_one(struct wally_psbt *psbt, psbt_sign_result_t *res) {
  psbt_sign_policy_t policy = {0};
  return psbt_sign(psbt, false, policy, res) > 0;
}

/* The key-path key is tweaked from the PSBT's own taproot fields. libwally
 * signs only when that reaches the output key being spent, so wrong fields
 * leave the key path unsigned. */
static void test_tr_key_path_verified(void) {
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    uint8_t junk[32];
    memset(junk, 0x42, sizeof(junk));
    psbt_sign_result_t res;

    snprintf(name, sizeof(name), "key path v%u: BIP86 signature verifies",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    const char *bip86[] = {TR_BIP86_OURS};
    struct wally_psbt *psbt = make_tr_psbt(bip86, 1, 0, 0, PSBT_VERSIONS[v]);
    if (!psbt || !sign_one(psbt, &res))
      FAIL("signing failed");
    else if (res.signed_ok != 1 || tap_key_sig_len(psbt, 0) != 64)
      FAIL("expected one valid key-path signature");
    else
      PASS();
    wally_psbt_free(psbt);

    snprintf(name, sizeof(name),
             "key path v%u: BIP86 with a stray merkle root is not signed",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    psbt = make_tr_psbt(bip86, 1, 0, 0, PSBT_VERSIONS[v]);
    if (psbt)
      wally_map_add_integer(&psbt->inputs[0].psbt_fields, TAP_MERKLE_ROOT_FIELD,
                            junk, sizeof(junk));
    if (!psbt)
      FAIL("fixture");
    else if (sign_one(psbt, &res),
             res.signed_ok != 0 || tap_key_sig_len(psbt, 0) != 0)
      FAIL("expected no key-path signature and nothing signed");
    else
      PASS();
    wally_psbt_free(psbt);
  }

  registry_clear();
  psbt_sign_result_t res;
  if (!registry_add_from_string("tree", TR_OURS_WITH_TREE, STORAGE_FLASH,
                                false) ||
      !registry_add_from_string("both", TR_OURS_INTERNAL_AND_LEAF,
                                STORAGE_FLASH, false) ||
      !registry_add_from_string("leaf", TR_LEAF_OURS, STORAGE_FLASH, false)) {
    TEST("key path: registry setup");
    FAIL("registry_add_from_string");
    registry_clear();
    return;
  }

  TEST("key path: tr(ours,tree) with its merkle root signs");
  const char *tree[] = {TR_OURS_WITH_TREE};
  struct wally_psbt *psbt = make_tr_psbt(tree, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (!psbt || !sign_one(psbt, &res) || res.signed_ok != 1 ||
      tap_key_sig_len(psbt, 0) != 64)
    FAIL("expected one valid key-path signature");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("key path: tr(ours,tree) with the merkle root dropped");
  psbt = make_tr_psbt(tree, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (psbt)
    wally_map_remove_integer(&psbt->inputs[0].psbt_fields,
                             TAP_MERKLE_ROOT_FIELD);
  if (!psbt)
    FAIL("fixture");
  else if (sign_one(psbt, &res), tap_key_sig_len(psbt, 0) != 0)
    FAIL("expected no key-path signature");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("key path: tr(ours,tree) with a bogus merkle root");
  psbt = make_tr_psbt(tree, 1, 0, 0, WALLY_PSBT_VERSION_0);
  uint8_t bogus[32];
  memset(bogus, 0x5c, sizeof(bogus));
  if (psbt) {
    wally_map_remove_integer(&psbt->inputs[0].psbt_fields,
                             TAP_MERKLE_ROOT_FIELD);
    wally_map_add_integer(&psbt->inputs[0].psbt_fields, TAP_MERKLE_ROOT_FIELD,
                          bogus, sizeof(bogus));
  }
  if (!psbt)
    FAIL("fixture");
  else if (sign_one(psbt, &res),
           tap_key_sig_len(psbt, 0) != 0 || res.signed_ok != 0)
    FAIL("expected no key-path signature and nothing signed");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("key path: leaf key listed with no leaf hash and no internal key");
  const char *leaf[] = {TR_LEAF_OURS};
  psbt = make_tr_psbt(leaf, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (psbt) {
    wally_psbt_set_input_taproot_internal_key(psbt, 0, NULL, 0);
    wally_map_clear(&psbt->inputs[0].taproot_leaf_hashes);
  }
  if (!psbt)
    FAIL("fixture");
  else if (sign_one(psbt, &res),
           tap_key_sig_len(psbt, 0) != 0 || res.signed_ok != 0)
    FAIL("expected no key-path signature and nothing signed");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("key path: internal and leaf key both sign");
  const char *both_ok[] = {TR_OURS_INTERNAL_AND_LEAF};
  psbt = make_tr_psbt(both_ok, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (!psbt || !sign_one(psbt, &res) || res.signed_ok != 1 ||
      tap_key_sig_len(psbt, 0) != 64 ||
      psbt->inputs[0].taproot_leaf_signatures.num_items != 1)
    FAIL("expected a key-path and a leaf signature");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("key path: internal and leaf key, root dropped, leaf signature kept");
  const char *both[] = {TR_OURS_INTERNAL_AND_LEAF};
  psbt = make_tr_psbt(both, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (psbt)
    wally_map_remove_integer(&psbt->inputs[0].psbt_fields,
                             TAP_MERKLE_ROOT_FIELD);
  if (!psbt)
    FAIL("fixture");
  else if (sign_one(psbt, &res),
           tap_key_sig_len(psbt, 0) != 0 ||
               psbt->inputs[0].taproot_leaf_signatures.num_items != 1)
    FAIL("expected no key-path signature and the leaf one kept");
  else
    PASS();
  wally_psbt_free(psbt);
  registry_clear();
}

/* Out of memory once signing is done: giving the inputs their key origins back
 * must not need an allocation, or the exported PSBT loses them. */
static bool fail_mallocs;
static bool fail_after_signing;
/* Allocations to let through before a single one fails; -1 for none. */
static int fail_malloc_at = -1;
void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size) {
  if (fail_malloc_at >= 0 && fail_malloc_at-- == 0)
    return NULL;
  return fail_mallocs ? NULL : __real_malloc(size);
}
int __real_wally_psbt_signing_cache_disable(struct wally_psbt *psbt);
int __wrap_wally_psbt_signing_cache_disable(struct wally_psbt *psbt) {
  int ret = __real_wally_psbt_signing_cache_disable(psbt);
  if (fail_after_signing)
    fail_mallocs = true;
  return ret;
}

static size_t sign_out_of_memory_after_signing(struct wally_psbt *psbt,
                                               psbt_sign_result_t *res) {
  psbt_sign_policy_t policy = {0};
  fail_after_signing = true;
  size_t n = psbt_sign(psbt, false, policy, res);
  fail_mallocs = false;
  fail_after_signing = false;
  return n;
}

static void test_restore_without_memory(void) {
  TEST("restore under OOM: ECDSA denied input keeps only the cosigner sig");
  struct ext_key *ours = NULL, *cosigner = NULL;
  struct wally_psbt *psbt = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &ours) ||
      !key_get_derived_key("m/84'/0'/0'/0/1", &cosigner)) {
    FAIL("key derivation failed");
  } else {
    uint8_t kp_ours[24] = {0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80,
                           0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80};
    uint8_t kp_foreign[24];
    memcpy(kp_foreign, kp_ours, sizeof(kp_foreign));
    kp_foreign[0] = 0xde;
    psbt = make_two_input_psbt(
        REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), ours->pub_key,
        EC_PUBLIC_KEY_LEN, kp_ours, sizeof(kp_ours), REF_SPK_P2WPKH,
        sizeof(REF_SPK_P2WPKH), ours->pub_key, EC_PUBLIC_KEY_LEN, kp_foreign,
        sizeof(kp_foreign));
    uint8_t hash[32] = {1}, sig[EC_SIGNATURE_LEN];
    uint8_t der[EC_SIGNATURE_DER_MAX_LEN + 1];
    size_t der_len = 0;
    psbt_sign_result_t res = {0};
    if (!psbt ||
        wally_ec_sig_from_bytes(cosigner->priv_key + 1, EC_PRIVATE_KEY_LEN,
                                hash, sizeof(hash), EC_FLAG_ECDSA, sig,
                                sizeof(sig)) != WALLY_OK ||
        wally_ec_sig_to_der(sig, sizeof(sig), der, sizeof(der) - 1, &der_len) !=
            WALLY_OK) {
      FAIL("fixture");
    } else {
      der[der_len++] = WALLY_SIGHASH_ALL;
      wally_psbt_add_input_signature(psbt, 1, cosigner->pub_key,
                                     EC_PUBLIC_KEY_LEN, der, der_len);
      sign_out_of_memory_after_signing(psbt, &res);
      size_t idx = 0;
      bool ours_left =
          wally_map_find(&psbt->inputs[1].signatures, ours->pub_key,
                         EC_PUBLIC_KEY_LEN, &idx) == WALLY_OK &&
          idx != 0;
      if (res.blocked != 1 || ours_left ||
          psbt->inputs[1].signatures.num_items != 1)
        FAIL("our signature leaked onto the denied input");
      else if (psbt->inputs[0].keypaths.num_items != 1 ||
               psbt->inputs[1].keypaths.num_items != 1)
        FAIL("an input lost its key origin");
      else
        PASS();
    }
  }
  wally_psbt_free(psbt);
  bip32_key_free(ours);
  bip32_key_free(cosigner);

  TEST("restore under OOM: taproot denied input keeps no key-path sig");
  const char *descs[] = {TR_BIP86_OURS, TR_BIP86_FOREIGN};
  psbt = make_tr_psbt(descs, 2, 0, 0, WALLY_PSBT_VERSION_0);
  psbt_sign_result_t res = {0};
  size_t internal_len = 0;
  if (!psbt) {
    FAIL("fixture");
  } else {
    sign_out_of_memory_after_signing(psbt, &res);
    if (res.blocked != 1 || tap_key_sig_len(psbt, 1) != 0)
      FAIL("our signature leaked onto the denied input");
    else if (wally_psbt_get_input_taproot_internal_key_len(
                 psbt, 1, &internal_len) != WALLY_OK ||
             internal_len != EC_XONLY_PUBLIC_KEY_LEN)
      FAIL("the denied input lost its internal key");
    else if (psbt->inputs[0].taproot_leaf_paths.num_items != 1 ||
             psbt->inputs[1].taproot_leaf_paths.num_items != 1)
      FAIL("an input lost its key origin");
    else
      PASS();
  }
  wally_psbt_free(psbt);
}

/* Known-answer signatures. libwally signs deterministically, as on the device
 * (RFC6979, and BIP340 with no aux randomness), so these pin BIP143 and BIP341
 * sighashes and signing end to end, whichever hashing backend is built. The
 * P2WPKH one is Bitcoin Core's (CKey::Sign: RFC6979, low-R grinding, low-S),
 * checked with an independent reimplementation; its first nonce has a high R,
 * so it pins the grinding too. The two taproot ones were checked once against
 * an independent pure-Python BIP340/341/342 implementation: valid, and the
 * leaf commits to the output key. */
static void hex_of(const unsigned char *b, size_t n, char *out) {
  for (size_t i = 0; i < n; i++)
    sprintf(out + 2 * i, "%02x", b[i]);
}

static void expect_signature(const char *name, const unsigned char *sig,
                             size_t len, const char *want) {
  char hex[2 * 80 + 1];
  TEST(name);
  if (!sig || len > 80) {
    FAIL("no signature");
    return;
  }
  hex_of(sig, len, hex);
  if (strcmp(hex, want) == 0)
    PASS();
  else
    FAIL(hex);
}

static void test_known_answer_signatures(void) {
  psbt_sign_policy_t policy = {0};

  struct wally_psbt *psbt = make_safe_psbt();
  const struct wally_map_item *it = NULL;
  if (psbt && psbt_sign(psbt, false, policy, NULL) == 1 &&
      psbt->inputs[0].signatures.num_items == 1)
    it = &psbt->inputs[0].signatures.items[0];
  expect_signature(
      "KAT: P2WPKH (BIP143) signature", it ? it->value : NULL,
      it ? it->value_len : 0,
      "3044022072639180bbbaec17bee9427d14c7d8a6ae218700b04a2fb248503d44bf07f6"
      "c902207da0d3365fe76f44bb0a2b6b4f639f07fb34194cb691225633c873b7bb95902c"
      "01");
  wally_psbt_free(psbt);

  const char *bip86[] = {TR_BIP86_OURS};
  psbt = make_tr_psbt(bip86, 1, 0, 0, WALLY_PSBT_VERSION_0);
  unsigned char sig[65];
  size_t n = 0;
  bool signed_kp = psbt && psbt_sign(psbt, false, policy, NULL) == 1 &&
                   wally_psbt_get_input_taproot_signature(
                       psbt, 0, sig, sizeof(sig), &n) == WALLY_OK;
  expect_signature(
      "KAT: taproot key-path (BIP341) signature", signed_kp ? sig : NULL, n,
      "abfdae8f79070b7ffafe4a8c2b25734df93b0ab465ae73b533d904ef93ed3fe76ddf98"
      "f68d637e9e95cae8d71337b502ea3913b23bf54e6cce5c499d64f8cbe7");
  wally_psbt_free(psbt);

  registry_clear();
  it = NULL;
  psbt = NULL;
  const char *leaf[] = {TR_LEAF_OURS};
  if (registry_add_from_string("leaf", TR_LEAF_OURS, STORAGE_FLASH, false) &&
      (psbt = make_tr_psbt(leaf, 1, 0, 0, WALLY_PSBT_VERSION_0)) &&
      psbt_sign(psbt, false, policy, NULL) == 1 &&
      psbt->inputs[0].taproot_leaf_signatures.num_items == 1)
    it = &psbt->inputs[0].taproot_leaf_signatures.items[0];
  expect_signature(
      "KAT: taproot script-path (BIP342) signature", it ? it->value : NULL,
      it ? it->value_len : 0,
      "b374394027acae385967663d3c47e6d2b5fc34ba0820b7a2cd4bfebb9dd11fb12e6afb"
      "0fb45ae35556e4b0e8e73ad11aabd513f416099beee95e1de860208f27");
  wally_psbt_free(psbt);
  registry_clear();
}

/* What the coordinator needs back from a taproot spend survives the trim, in
 * both PSBT versions: key-path and script-path signatures alike, and the leaf
 * script a script-path one is spent with. */
static void test_trim_keeps_taproot_signatures(void) {
  psbt_sign_policy_t policy = {0};
  registry_clear();
  if (!registry_add_from_string("leaf", TR_LEAF_OURS, STORAGE_FLASH, false)) {
    TEST("trim taproot: setup");
    FAIL("registry_add_from_string");
    return;
  }
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    const char *bip86[] = {TR_BIP86_OURS};
    const char *leaf[] = {TR_LEAF_OURS};
    struct wally_psbt *kp = make_tr_psbt(bip86, 1, 0, 0, PSBT_VERSIONS[v]);
    struct wally_psbt *sp = make_tr_psbt(leaf, 1, 0, 0, PSBT_VERSIONS[v]);
    struct wally_psbt *kp_trim = NULL, *sp_trim = NULL;
    if (kp && psbt_sign(kp, false, policy, NULL) == 1)
      kp_trim = trimmed_copy(kp);
    if (sp && psbt_sign(sp, false, policy, NULL) == 1)
      sp_trim = trimmed_copy(sp);

    snprintf(name, sizeof(name), "trim v%u: TAP_KEY_SIG survives",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    if (kp_trim && tap_key_sig_len(kp_trim, 0) == 64 &&
        kp_trim->inputs[0].taproot_leaf_paths.num_items == 0)
      PASS();
    else
      FAIL("key-path signature lost, or derivations kept");

    snprintf(name, sizeof(name), "trim v%u: TAP_SCRIPT_SIG survives",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    if (sp_trim && sp_trim->inputs[0].taproot_leaf_signatures.num_items == 1 &&
        sp_trim->inputs[0].taproot_leaf_scripts.num_items == 1)
      PASS();
    else
      FAIL("script-path signature or its leaf script lost");

    wally_psbt_free(kp_trim);
    wally_psbt_free(sp_trim);
    wally_psbt_free(kp);
    wally_psbt_free(sp);
  }
  registry_clear();
}

/* One seed in two multipath groups of one policy: a primary <0;1> key and a
 * recovery <2;3> key, the Liana same-signer layout. Every own key of the
 * claimed descriptor at the input's index must sign, and an input still
 * missing one of them is not complete. */
static char k48_xpub[128];

static const char *two_group_desc(char *buf, size_t len, bool taproot) {
  if (taproot)
    snprintf(buf, len,
             "tr(" NUMS_H ",{and_v(v:pk([00000000/48'/0'/0'/2']%s/<0;1>/*),"
             "pk([11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*)),"
             "and_v(v:pk([00000000/48'/0'/0'/2']%s/<2;3>/*),older(144))})",
             k48_xpub, k48_xpub);
  else
    snprintf(buf, len,
             "wsh(or_d(multi(2,[00000000/48'/0'/0'/2']%s/<0;1>/*,"
             "[11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*),"
             "and_v(v:pkh([00000000/48'/0'/0'/2']%s/<2;3>/*),older(144))))",
             k48_xpub, k48_xpub);
  return buf;
}

static bool load_k48_xpub(void) {
  char *xpub = NULL;
  if (!key_get_xpub("m/48'/0'/0'/2'", &xpub))
    return false;
  snprintf(k48_xpub, sizeof(k48_xpub), "%s", xpub);
  wally_free_string(xpub);
  return true;
}

static void k48_pubkey(uint32_t chain, uint32_t index,
                       unsigned char out[EC_PUBLIC_KEY_LEN]) {
  char path[64];
  struct ext_key *k = NULL;
  snprintf(path, sizeof(path), "m/48'/0'/0'/2'/%u/%u", (unsigned)chain,
           (unsigned)index);
  memset(out, 0, EC_PUBLIC_KEY_LEN);
  if (key_get_derived_key(path, &k)) {
    memcpy(out, k->pub_key, EC_PUBLIC_KEY_LEN);
    bip32_key_free(k);
  }
}

static void add_k48_keypath(struct wally_psbt *psbt, uint32_t chain,
                            uint32_t index) {
  unsigned char pub[EC_PUBLIC_KEY_LEN];
  const uint32_t path[] = {0x80000030, 0x80000000, 0x80000000,
                           0x80000002, chain,      index};
  const unsigned char fp[4] = {0};
  k48_pubkey(chain, index, pub);
  wally_psbt_add_input_keypath(psbt, 0, pub, sizeof(pub), fp, sizeof(fp), path,
                               6);
}

/* One input on the wsh two-group policy at (0, 3), listing our key at the
 * given chains only. */
static struct wally_psbt *make_two_group_wsh_psbt(const registry_entry_t *e,
                                                  const uint32_t *chains,
                                                  size_t num_chains) {
  uint8_t spk[34], witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t spk_len = 0, witness_len = 0;
  if (wally_descriptor_to_script(e->desc, 1, 0, 0, 0, 3, 0, witness,
                                 sizeof(witness), &witness_len) != WALLY_OK ||
      witness_len > sizeof(witness) ||
      wally_witness_program_from_bytes(witness, witness_len,
                                       WALLY_SCRIPT_SHA256, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK)
    return NULL;
  struct wally_psbt *psbt = make_test_psbt(spk, spk_len, NULL, 0, NULL, 0);
  if (!psbt)
    return NULL;
  wally_map_clear(&psbt->inputs[0].keypaths);
  if (wally_psbt_set_input_witness_script(psbt, 0, witness, witness_len) !=
      WALLY_OK) {
    wally_psbt_free(psbt);
    return NULL;
  }
  for (size_t i = 0; i < num_chains; i++)
    add_k48_keypath(psbt, chains[i], 3);
  return psbt;
}

static bool has_partial_sig(const struct wally_psbt *psbt, uint32_t chain) {
  unsigned char pub[EC_PUBLIC_KEY_LEN];
  size_t idx = 0;
  k48_pubkey(chain, 3, pub);
  return wally_map_find(&psbt->inputs[0].signatures, pub, sizeof(pub), &idx) ==
             WALLY_OK &&
         idx != 0;
}

static void test_sign_every_own_key_wsh(void) {
  char desc[1024];
  registry_clear();
  if (!registry_add_from_string("liana",
                                two_group_desc(desc, sizeof(desc), false),
                                STORAGE_FLASH, false)) {
    TEST("two-group wsh: setup");
    FAIL("registry_add_from_string");
    return;
  }
  const registry_entry_t *e = registry_find_by_id("liana");

  TEST("two-group wsh: both own keys sign");
  const uint32_t both[] = {0, 2};
  struct wally_psbt *psbt = make_two_group_wsh_psbt(e, both, 2);
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  if (!psbt)
    FAIL("fixture");
  else if (psbt_classify_input(psbt, 0, false).ownership !=
           PSBT_OWNERSHIP_OWNED_SAFE)
    FAIL("expected OWNED_SAFE");
  else if (psbt_sign(psbt, false, policy, &res) == 0 || res.signed_ok != 1 ||
           res.missing_keys != 0)
    FAIL("expected a complete input");
  else if (!has_partial_sig(psbt, 0) || !has_partial_sig(psbt, 2))
    FAIL("expected partial signatures by K/0/3 and K/2/3");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("two-group wsh: PSBT pruned to the recovery key signs it");
  const uint32_t recovery[] = {2};
  psbt = make_two_group_wsh_psbt(e, recovery, 1);
  input_ownership_t own = {0};
  if (psbt)
    own = psbt_classify_input(psbt, 0, false);
  if (!psbt)
    FAIL("fixture");
  else if (own.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
           own.claim.registry.multi_index != 0 ||
           own.claim.registry.child_num != 3)
    FAIL("expected an OWNED_SAFE claim at group 0, index 3");
  else if (psbt_sign(psbt, false, policy, &res) == 0 || res.signed_ok != 1)
    FAIL("expected a complete input");
  else if (!has_partial_sig(psbt, 2) ||
           psbt->inputs[0].signatures.num_items != 1)
    FAIL("expected only the K/2/3 signature");
  else
    PASS();
  wally_psbt_free(psbt);
  registry_clear();
}

static void test_sign_every_own_key_tr(void) {
  char desc[1024];
  registry_clear();
  two_group_desc(desc, sizeof(desc), true);
  if (!registry_add_from_string("liana", desc, STORAGE_FLASH, false)) {
    TEST("two-group tr: setup");
    FAIL("registry_add_from_string");
    return;
  }
  for (size_t v = 0; v < 2; v++) {
    char name[96];
    snprintf(name, sizeof(name), "two-group tr v%u: both leaves signed",
             (unsigned)PSBT_VERSIONS[v]);
    TEST(name);
    const char *descs[] = {desc};
    struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 3, PSBT_VERSIONS[v]);
    psbt_sign_policy_t policy = {0};
    psbt_sign_result_t res;
    if (!psbt)
      FAIL("fixture");
    else if (psbt_sign(psbt, false, policy, &res) == 0 || res.signed_ok != 1 ||
             res.missing_keys != 0)
      FAIL("expected a complete input");
    else if (psbt->inputs[0].taproot_leaf_signatures.num_items != 2)
      FAIL("expected a TAP_SCRIPT_SIG on each leaf");
    else
      PASS();
    wally_psbt_free(psbt);
  }

  /* Our key both as the internal key and in a leaf: libwally ignores an
   * input's taproot keys once it holds a key-path signature, so the leaf key
   * must sign first. */
  TEST("two-group tr: internal and leaf key of ours both sign");
  const char *both[] = {"tr([00000000/86'/0'/0']" XPUB_86
                        "/0/*,pk([00000000/86'/0'/0']" XPUB_86 "/1/*))"};
  registry_clear();
  struct wally_psbt *bpsbt = NULL;
  psbt_sign_policy_t bpolicy = {0};
  psbt_sign_result_t bres;
  if (!registry_add_from_string("both", both[0], STORAGE_FLASH, false) ||
      !(bpsbt = make_tr_psbt(both, 1, 0, 0, WALLY_PSBT_VERSION_0)))
    FAIL("fixture");
  else if (psbt_sign(bpsbt, false, bpolicy, &bres) == 0 ||
           bres.signed_ok != 1 || tap_key_sig_len(bpsbt, 0) != 64 ||
           bpsbt->inputs[0].taproot_leaf_signatures.num_items != 1)
    FAIL("expected a key-path and a leaf signature");
  else
    PASS();
  wally_psbt_free(bpsbt);
  registry_clear();
  if (!registry_add_from_string("liana", desc, STORAGE_FLASH, false)) {
    FAIL("re-register two-group policy");
    return;
  }

  /* Without the recovery leaf's script libwally cannot sign it, though the
   * PSBT lists our recovery key: the input is not complete. */
  TEST("two-group tr: an unsignable listed key leaves the input incomplete");
  const char *descs[] = {desc};
  struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 3, WALLY_PSBT_VERSION_0);
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  if (!psbt || psbt->inputs[0].taproot_leaf_scripts.num_items != 2) {
    FAIL("fixture");
  } else {
    /* Drop the leaf whose script ends in OP_CSV (older(144)). */
    struct wally_map *leaves = &psbt->inputs[0].taproot_leaf_scripts;
    for (size_t j = 0; j < leaves->num_items; j++) {
      const struct wally_map_item *it = &leaves->items[j];
      if (it->value_len &&
          it->value[it->value_len - 1] == OP_CHECKSEQUENCEVERIFY) {
        wally_map_remove(leaves, it->key, it->key_len);
        break;
      }
    }
    if (leaves->num_items != 1)
      FAIL("fixture: recovery leaf not found");
    else if (psbt_sign(psbt, false, policy, &res) == 0 || res.attempted != 1 ||
             res.signed_ok != 0 || res.missing_keys != 1)
      FAIL("expected one input missing a key");
    else
      PASS();
  }
  wally_psbt_free(psbt);
  registry_clear();
}

/* A segwit input may carry only its previous transaction. The pinned fork
 * signs it with the BIP143 sighash; upstream libwally used the
 * legacy one there, an invalid signature counted as signed. */
static void test_sign_non_witness_utxo_only_segwit(void) {
  TEST("psbt_sign: P2WPKH with only non_witness_utxo signs BIP143");

  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }
  const uint64_t amount = 100000;
  struct wally_tx *prev = NULL;
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  const char *err = NULL;

  uint8_t zero_txid[32] = {0};
  uint8_t prev_txid[32];
  uint8_t op_return[] = {0x6a};
  if (wally_tx_init_alloc(2, 0, 1, 1, &prev) != WALLY_OK ||
      wally_tx_add_raw_input(prev, zero_txid, sizeof(zero_txid), 0, 0xffffffff,
                             NULL, 0, NULL, 0) != WALLY_OK ||
      wally_tx_add_raw_output(prev, amount, REF_SPK_P2WPKH,
                              sizeof(REF_SPK_P2WPKH), 0) != WALLY_OK ||
      wally_tx_get_txid(prev, prev_txid, sizeof(prev_txid)) != WALLY_OK ||
      wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK ||
      wally_tx_add_raw_input(tx, prev_txid, sizeof(prev_txid), 0, 0xfffffffd,
                             NULL, 0, NULL, 0) != WALLY_OK ||
      wally_tx_add_raw_output(tx, 90000, op_return, sizeof(op_return), 0) !=
          WALLY_OK ||
      wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK ||
      wally_psbt_set_input_utxo(psbt, 0, prev) != WALLY_OK) {
    err = "fixture";
    goto done;
  }

  const uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  wally_map_add(&psbt->inputs[0].keypaths, derived->pub_key, EC_PUBLIC_KEY_LEN,
                kp_val, sizeof(kp_val));

  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t result;
  if (psbt_sign(psbt, false, policy, &result) != 1 || result.signed_ok != 1) {
    err = "expected one signature";
    goto done;
  }

  const struct wally_map *sigs = &psbt->inputs[0].signatures;
  if (sigs->num_items != 1 || sigs->items[0].value_len < 2) {
    err = "no partial signature";
    goto done;
  }
  const struct wally_map_item *sig = &sigs->items[0];
  uint8_t compact[EC_SIGNATURE_LEN];
  if (sig->value[sig->value_len - 1] != WALLY_SIGHASH_ALL ||
      wally_ec_sig_from_der(sig->value, sig->value_len - 1, compact,
                            sizeof(compact)) != WALLY_OK) {
    err = "signature does not decode";
    goto done;
  }

  /* BIP143 scriptCode of P2WPKH: the P2PKH script of the same key hash. */
  uint8_t script_code[25] = {0x76, 0xa9, 0x14};
  memcpy(script_code + 3, REF_SPK_P2WPKH + 2, 20);
  script_code[23] = 0x88;
  script_code[24] = 0xac;
  uint8_t bip143[SHA256_LEN], legacy[SHA256_LEN];
  if (wally_tx_get_btc_signature_hash(
          tx, 0, script_code, sizeof(script_code), amount, WALLY_SIGHASH_ALL,
          WALLY_TX_FLAG_USE_WITNESS, bip143, sizeof(bip143)) != WALLY_OK ||
      wally_tx_get_btc_signature_hash(tx, 0, script_code, sizeof(script_code),
                                      amount, WALLY_SIGHASH_ALL, 0, legacy,
                                      sizeof(legacy)) != WALLY_OK) {
    err = "sighash";
    goto done;
  }
  if (wally_ec_sig_verify(derived->pub_key, EC_PUBLIC_KEY_LEN, bip143,
                          sizeof(bip143), EC_FLAG_ECDSA, compact,
                          sizeof(compact)) != WALLY_OK)
    err = "signature does not verify against the BIP143 sighash";
  else if (wally_ec_sig_verify(derived->pub_key, EC_PUBLIC_KEY_LEN, legacy,
                               sizeof(legacy), EC_FLAG_ECDSA, compact,
                               sizeof(compact)) == WALLY_OK)
    err = "signature verifies against the legacy sighash";

done:
  if (err)
    FAIL(err);
  else
    PASS();
  wally_psbt_free(psbt);
  wally_tx_free(tx);
  wally_tx_free(prev);
  bip32_key_free(derived);
}

/* The group a keypath belongs to is a position in the <a;b> tuple, not the
 * path value: with <1;0> receive sits at /1, with <2;3> change at /3. */
static void test_registry_claim_tuple_position(void) {
  static const struct {
    const char *name;
    const char *tuple;
    uint32_t multi_index;
    uint32_t chain;
  } cases[] = {
      {"registry claim: <1;0> receive at /1 regenerates group 0", "<1;0>", 0,
       1},
      {"registry claim: <2;3> change at /3 regenerates group 1", "<2;3>", 1, 3},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char desc[512];
    snprintf(desc, sizeof(desc),
             "wsh(sortedmulti(2,[00000000/48'/0'/0'/2']" XPUB_84 "/%s/*,"
             "[11111111/48'/0'/0'/2']" XPUB_86 "/%s/*))",
             cases[i].tuple, cases[i].tuple);
    TEST(cases[i].name);
    registry_clear();
    if (!registry_add_from_string("t", desc, STORAGE_FLASH, false)) {
      FAIL("registry_add_from_string");
      continue;
    }
    const registry_entry_t *e = registry_find_by_id("t");
    struct wally_psbt *psbt = make_registry_output_psbt_at(
        e, cases[i].multi_index, cases[i].chain, 12);
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    output_ownership_t r = psbt_classify_output(psbt, 0, false);
    wally_psbt_free(psbt);
    if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
        r.source.registry.multi_index != cases[i].multi_index ||
        r.source.registry.child_num != 12)
      FAIL("expected an OWNED_SAFE claim at the tuple position");
    else
      PASS();
  }
  registry_clear();
}

/* Change is only change when it returns to the wallet the inputs spend from:
 * any other provably-owned output is a transfer between wallets. */
static void test_claims_share_policy(void) {
  claim_t a = {.kind = CLAIM_WHITELIST,
               .whitelist = {.script = SS_SCRIPT_P2WPKH,
                             .purpose = 84,
                             .coin = 0,
                             .account = 0,
                             .chain = 0,
                             .index = 5}};
  claim_t b = a;
  b.whitelist.chain = 1;
  b.whitelist.index = 17;

  TEST("psbt_claims_share_policy: same single-sig account, other chain");
  if (psbt_claims_share_policy(&a, &b))
    PASS();
  else
    FAIL("expected a shared policy");

  TEST("psbt_claims_share_policy: other account is another wallet");
  b.whitelist.account = 1;
  if (!psbt_claims_share_policy(&a, &b))
    PASS();
  else
    FAIL("account 0 and account 1 must not share a policy");

  TEST("psbt_claims_share_policy: other script type is another wallet");
  b.whitelist.account = 0;
  b.whitelist.script = SS_SCRIPT_P2TR;
  b.whitelist.purpose = 86;
  if (!psbt_claims_share_policy(&a, &b))
    PASS();
  else
    FAIL("BIP84 and BIP86 must not share a policy");

  registry_clear();
  if (!registry_add_from_string("a", WSH_MULTIPATH_DESC, STORAGE_FLASH,
                                false) ||
      !registry_add_from_string("b",
                                "wsh(sortedmulti(2,"
                                "[00000000/48'/0'/0'/2']" XPUB_84 "/<0;1>/*,"
                                "[22222222/48'/0'/0'/2']" XPUB_86 "/<0;1>/*))",
                                STORAGE_FLASH, false)) {
    TEST("psbt_claims_share_policy: registry setup");
    FAIL("registry_add_from_string");
    registry_clear();
    return;
  }
  claim_t ra = {.kind = CLAIM_REGISTRY,
                .registry = {.entry = registry_find_by_id("a"),
                             .multi_index = 0,
                             .child_num = 3}};
  claim_t ra_change = ra;
  ra_change.registry.multi_index = 1;
  claim_t rb = {.kind = CLAIM_REGISTRY,
                .registry = {.entry = registry_find_by_id("b"),
                             .multi_index = 1,
                             .child_num = 3}};

  TEST("psbt_claims_share_policy: same registered descriptor");
  if (psbt_claims_share_policy(&ra, &ra_change))
    PASS();
  else
    FAIL("expected a shared policy");

  TEST("psbt_claims_share_policy: other registered descriptor");
  if (!psbt_claims_share_policy(&ra, &rb))
    PASS();
  else
    FAIL("entries a and b must not share a policy");

  TEST("psbt_claims_share_policy: registry vs single-sig");
  if (!psbt_claims_share_policy(&ra, &a))
    PASS();
  else
    FAIL("a registry claim and a whitelist claim must not share a policy");

  registry_clear();
}

/* Two inputs spending the same address: one key, two UTXOs. Every field is
 * identical except the prevout txid, which is what address reuse looks like
 * on the wire. */
static struct wally_psbt *make_reused_address_psbt(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived))
    return NULL;

  const uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 (stub) */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (chain) */
      0x00, 0x00, 0x00, 0x00, /* 0 (index) */
  };

  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 2, 1, &tx) != WALLY_OK) {
    bip32_key_free(derived);
    return NULL;
  }
  uint8_t txid_a[32] = {0xa1};
  uint8_t txid_b[32] = {0xb2};
  wally_tx_add_raw_input(tx, txid_a, sizeof(txid_a), 0, 0xffffffff, NULL, 0,
                         NULL, 0);
  wally_tx_add_raw_input(tx, txid_b, sizeof(txid_b), 2, 0xffffffff, NULL, 0,
                         NULL, 0);
  const uint8_t op_return[] = {0x6a};
  wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);

  struct wally_psbt *psbt = NULL;
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK) {
    bip32_key_free(derived);
    return NULL;
  }

  for (size_t i = 0; i < 2; i++) {
    struct wally_tx_output *utxo = NULL;
    wally_tx_output_init_alloc(100000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                               &utxo);
    wally_psbt_set_input_witness_utxo(psbt, i, utxo);
    wally_tx_output_free(utxo);
    wally_map_add(&psbt->inputs[i].keypaths, derived->pub_key,
                  sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  }

  bip32_key_free(derived);
  return psbt;
}

/* Regression: signing input 0 used to sign input 1 as well when both sit on the
 * same address. Input 1 then gained nothing on its own turn and was reported
 * unsigned, warning the user that a fully signed PSBT was incomplete. */
static void test_sign_counts_reused_address(void) {
  TEST("psbt_sign: both inputs on a reused address count as signed");

  struct wally_psbt *psbt = make_reused_address_psbt();
  if (!psbt) {
    FAIL("make_reused_address_psbt");
    return;
  }

  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t result;
  const size_t added = psbt_sign(psbt, false, policy, &result);

  size_t sigs0 = 0, sigs1 = 0;
  wally_psbt_get_input_signatures_size(psbt, 0, &sigs0);
  wally_psbt_get_input_signatures_size(psbt, 1, &sigs1);

  if (!added)
    FAIL("the signing pass did nothing");
  else if (!sigs0 || !sigs1)
    FAIL("both inputs on the shared address should be signed");
  else if (result.attempted != 2)
    FAIL("both inputs should have been attempted");
  else if (result.signed_ok != 2)
    FAIL("both inputs are signed, so both must be counted");
  else if (result.blocked)
    FAIL("nothing was policy-denied here");
  else
    PASS();

  wally_psbt_free(psbt);
}

/* BIP-370: once a non-ANYONECANPAY / non-NONE signature is present the input
 * and output sets are pinned. libwally does not do this on its signing path,
 * so psbt_sign() has to. */
static void test_sign_clears_tx_modifiable(void) {
  TEST("psbt_sign: clears BIP-370 tx-modifiable flags on a v2 PSBT");

  struct wally_psbt *psbt = make_safe_psbt();
  if (!psbt) {
    FAIL("make_safe_psbt");
    return;
  }
  if (wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK) {
    FAIL("could not convert the fixture to v2");
    wally_psbt_free(psbt);
    return;
  }

  size_t before = 0;
  if (wally_psbt_get_tx_modifiable_flags(psbt, &before) != WALLY_OK ||
      !(before & (WALLY_PSBT_TXMOD_INPUTS | WALLY_PSBT_TXMOD_OUTPUTS))) {
    FAIL("upgrade should have left the PSBT marked modifiable");
    wally_psbt_free(psbt);
    return;
  }

  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t result;
  size_t added = psbt_sign(psbt, false, policy, &result);

  size_t after = 0;
  if (!added || !result.signed_ok)
    FAIL("v2 PSBT should still sign");
  else if (wally_psbt_get_tx_modifiable_flags(psbt, &after) != WALLY_OK)
    FAIL("flags unreadable after signing");
  else if (after & WALLY_PSBT_TXMOD_INPUTS)
    FAIL("Inputs Modifiable must be cleared after a non-ACP signature");
  else if (after & WALLY_PSBT_TXMOD_OUTPUTS)
    FAIL("Outputs Modifiable must be cleared after a non-NONE signature");
  else
    PASS();

  wally_psbt_free(psbt);
}

/* A v2 PSBT can hold per-output amounts that no valid transaction could
 * carry. psbt_tx_alloc must fail rather than hand the review screen a
 * transaction built from them. */
static void test_tx_alloc_rejects_bad_amount(void) {
  TEST("psbt_tx_alloc: refuses a v2 PSBT with an out-of-range amount");

  struct wally_psbt *psbt = make_owned_output_psbt();
  if (!psbt) {
    FAIL("make_owned_output_psbt");
    return;
  }
  if (wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK) {
    FAIL("could not convert the fixture to v2");
    wally_psbt_free(psbt);
    return;
  }

  struct wally_tx *ok = psbt_tx_alloc(psbt);
  if (!ok) {
    FAIL("the untampered v2 fixture should build");
    wally_psbt_free(psbt);
    return;
  }
  wally_tx_free(ok);

  psbt->outputs[0].amount = UINT64_MAX;
  struct wally_tx *bad = psbt_tx_alloc(psbt);
  if (bad) {
    FAIL("an out-of-range amount must not build a transaction");
    wally_tx_free(bad);
  } else
    PASS();

  wally_psbt_free(psbt);
}

/* The previous transactions are what a PSBT weighs, and the coordinator that
 * sent them needs none back for an input that has its witness_utxo. */
static void test_trim_leaves_out_previous_transactions(void) {
  TEST("psbt_trim: previous transactions are not sent back");

  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt) {
    FAIL("make_amount_psbt");
    return;
  }
  wally_psbt_set_input_utxo(psbt, 0, prev);
  set_witness_value(psbt, 100000);

  struct wally_psbt *trimmed = trimmed_copy(psbt);
  struct wally_tx *utxo = NULL;
  struct wally_tx_output *witness_utxo = NULL;
  size_t full_len = 0, trimmed_len = 0, prev_len = 0;
  if (trimmed) {
    wally_psbt_get_input_utxo_alloc(trimmed, 0, &utxo);
    wally_psbt_get_input_witness_utxo_alloc(trimmed, 0, &witness_utxo);
    wally_psbt_get_length(psbt, 0, &full_len);
    wally_psbt_get_length(trimmed, 0, &trimmed_len);
    wally_tx_get_length(prev, WALLY_TX_FLAG_USE_WITNESS, &prev_len);
  }

  if (!trimmed)
    FAIL("psbt_trim");
  else if (utxo)
    FAIL("the previous transaction came back");
  else if (!witness_utxo || witness_utxo->satoshi != 100000)
    FAIL("the witness_utxo did not");
  else if (prev_len == 0 || trimmed_len + prev_len > full_len)
    FAIL("the payload did not shrink by the previous transaction");
  else
    PASS();

  wally_tx_free(utxo);
  wally_tx_output_free(witness_utxo);
  wally_psbt_free(trimmed);
  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

/* A v0 PSBT is trimmed like a v2 one: every signature, final field and
 * witness_utxo survives, whatever its sighash byte. */
static void test_trim_v0_keeps_signatures(void) {
  TEST("psbt_trim v0: signatures, final fields and witness_utxo survive");
  struct ext_key *ours = NULL, *cosigner = NULL;
  struct wally_tx *prev = NULL;
  struct wally_psbt *psbt = NULL, *trimmed = NULL, *reparsed = NULL;
  const char *err = NULL;
  uint8_t funding_txid[32] = {0xaa};
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &ours) ||
      !key_get_derived_key("m/84'/0'/0'/0/1", &cosigner) ||
      !(psbt = make_reused_address_psbt()) ||
      wally_tx_init_alloc(2, 0, 1, 1, &prev) != WALLY_OK ||
      wally_tx_add_raw_input(prev, funding_txid, sizeof(funding_txid), 0,
                             0xffffffff, NULL, 0, NULL, 0) != WALLY_OK ||
      wally_tx_add_raw_output(prev, 100000, REF_SPK_P2WPKH,
                              sizeof(REF_SPK_P2WPKH), 0) != WALLY_OK) {
    err = "fixture";
    goto done;
  }
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  if (psbt_sign(psbt, false, policy, &res) == 0) {
    err = "signing";
    goto done;
  }
  /* Added after signing, which would refuse its txid: trim drops it. */
  set_unchecked_utxo(psbt, 0, prev);
  uint8_t hash[32] = {2}, sig[EC_SIGNATURE_LEN];
  uint8_t der[EC_SIGNATURE_DER_MAX_LEN + 1];
  size_t der_len = 0;
  if (wally_ec_sig_from_bytes(cosigner->priv_key + 1, EC_PRIVATE_KEY_LEN, hash,
                              sizeof(hash), EC_FLAG_ECDSA, sig,
                              sizeof(sig)) != WALLY_OK ||
      wally_ec_sig_to_der(sig, sizeof(sig), der, sizeof(der) - 1, &der_len) !=
          WALLY_OK) {
    err = "cosigner signature";
    goto done;
  }
  /* A sighash byte of 0: libwally parses it but its setter refuses it, and
   * the old rebuild dropped it through that setter. */
  der[der_len++] = 0x00;
  if (wally_map_add(&psbt->inputs[0].signatures, cosigner->pub_key,
                    EC_PUBLIC_KEY_LEN, der, der_len) != WALLY_OK) {
    err = "cosigner signature map";
    goto done;
  }
  struct wally_tx_witness_stack *stack = NULL;
  wally_tx_witness_stack_init_alloc(2, &stack);
  wally_tx_witness_stack_add(stack, der, der_len);
  wally_tx_witness_stack_add(stack, cosigner->pub_key, EC_PUBLIC_KEY_LEN);
  wally_psbt_set_input_final_witness(psbt, 1, stack);
  wally_tx_witness_stack_free(stack);

  size_t full_len = 0, trimmed_len = 0, written = 0, version = 0;
  unsigned char *bytes = NULL;
  if (!(trimmed = trimmed_copy(psbt)) ||
      wally_psbt_get_length(psbt, 0, &full_len) != WALLY_OK ||
      wally_psbt_get_length(trimmed, 0, &trimmed_len) != WALLY_OK ||
      !(bytes = malloc(trimmed_len)) ||
      wally_psbt_to_bytes(trimmed, 0, bytes, trimmed_len, &written) !=
          WALLY_OK ||
      wally_psbt_from_bytes(bytes, written, 0, &reparsed) != WALLY_OK) {
    free(bytes);
    err = "trim or reparse";
    goto done;
  }
  free(bytes);
  size_t idx_ours = 0, idx_cos = 0, final_len = 0;
  wally_map_find(&reparsed->inputs[0].signatures, ours->pub_key,
                 EC_PUBLIC_KEY_LEN, &idx_ours);
  wally_map_find(&reparsed->inputs[0].signatures, cosigner->pub_key,
                 EC_PUBLIC_KEY_LEN, &idx_cos);
  if (reparsed->inputs[1].final_witness)
    final_len = reparsed->inputs[1].final_witness->num_items;
  wally_psbt_get_version(reparsed, &version);
  if (version != WALLY_PSBT_VERSION_0)
    err = "version changed";
  else if (!idx_ours || !idx_cos)
    err = "a partial signature was lost";
  else if (final_len != 2)
    err = "the final witness was lost";
  else if (!reparsed->inputs[0].witness_utxo)
    err = "the witness_utxo was lost";
  else if (reparsed->inputs[0].utxo)
    err = "the previous transaction came back";
  else if (reparsed->inputs[0].keypaths.num_items ||
           reparsed->inputs[1].keypaths.num_items)
    err = "keypaths came back";
  else if (trimmed_len >= full_len)
    err = "the payload did not shrink";

done:
  if (err)
    FAIL(err);
  else
    PASS();
  wally_psbt_free(reparsed);
  wally_psbt_free(trimmed);
  wally_psbt_free(psbt);
  wally_tx_free(prev);
  bip32_key_free(ours);
  bip32_key_free(cosigner);
}

static struct wally_psbt *parse_silent_payment_psbt(const char *hex) {
  unsigned char bytes[1024];
  size_t written = 0;
  struct wally_psbt *psbt = NULL;
  if (wally_hex_to_bytes(hex, bytes, sizeof(bytes), &written) != WALLY_OK ||
      wally_psbt_from_bytes(bytes, written,
                            WALLY_PSBT_PARSE_FLAG_LOOSE |
                                WALLY_PSBT_PARSE_FLAG_COMPLETE,
                            &psbt) != WALLY_OK)
    return NULL;
  return psbt;
}

/* The bwk-built silent payment PSBT, with its output scripts derived */
static struct wally_psbt *make_silent_payment_psbt(void) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(UNSIGNED_PSBT);
  if (!psbt)
    return NULL;
  if (sp_psbt_complete(&psbt, false) == SP_PSBT_OK)
    return psbt;
  wally_psbt_free(psbt);
  return NULL;
}

static void test_silent_payment_classify(void) {
  struct wally_psbt *psbt = make_silent_payment_psbt();

  TEST("psbt_classify_input: our silent payment input is owned safe");
  input_ownership_t in =
      psbt ? psbt_classify_input(psbt, 0, false) : (input_ownership_t){0};
  if (in.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
      in.claim.kind == CLAIM_SILENT_PAYMENT)
    PASS();
  else
    FAIL("silent payment input not owned");

  TEST("psbt_classify_output: our silent payment change is owned safe, the "
       "recipient external");
  output_ownership_t change =
      psbt ? psbt_classify_output(psbt, 1, false) : (output_ownership_t){0};
  output_ownership_t recipient =
      psbt ? psbt_classify_output(psbt, 0, false) : (output_ownership_t){0};
  if (change.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
      change.source.kind == CLAIM_SILENT_PAYMENT &&
      change.source.silent_payment.is_change &&
      recipient.ownership == PSBT_OWNERSHIP_EXTERNAL)
    PASS();
  else
    FAIL("silent payment outputs misclassified");
  wally_psbt_free(psbt);
}

/* Output 1 of the silent payment PSBT paying our spend key labeled with
 * m = 0 under the BIP352 receiving vectors' scan key, not ours */
static bool pay_change_to_scan_key_not_ours(struct wally_psbt *psbt) {
  static const char scan[] =
      "0220bcfac5b99e04ad1a06ddfb016ee13582609d60b6291e98d01a9bc9a16c96d4";
  static const char spend_label_0[] =
      "02e673195a3b1a0c7cdfdde5649e6e13be05d01791be238329bb58fdb3ea386f56";
  unsigned char info_key = PSBT_OUT_SP_V0_INFO,
                label_key = PSBT_OUT_SP_V0_LABEL;
  unsigned char info[66];
  size_t written = 0;
  struct wally_map *unknowns = &psbt->outputs[1].unknowns;
  return wally_hex_to_bytes(scan, info, 33, &written) == WALLY_OK &&
         wally_hex_to_bytes(spend_label_0, info + 33, 33, &written) ==
             WALLY_OK &&
         wally_map_replace(unknowns, &info_key, 1, info, sizeof(info)) ==
             WALLY_OK &&
         wally_map_remove(unknowns, &label_key, 1) == WALLY_OK;
}

static void test_silent_payment_scan_key_not_ours(void) {
  static const char scan_secret_hex[] =
      "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c";
  unsigned char scan_secret[32];
  size_t written = 0;
  struct wally_psbt *psbt = make_silent_payment_psbt();
  bool ready = psbt && pay_change_to_scan_key_not_ours(psbt) &&
               wally_hex_to_bytes(scan_secret_hex, scan_secret,
                                  sizeof(scan_secret), &written) == WALLY_OK;

  TEST("psbt_classify_output: change under a scan key not ours is external "
       "until a request names that scan key");
  output_ownership_t unnamed =
      ready ? psbt_classify_output(psbt, 1, false) : (output_ownership_t){0};
  bool named = ready && registry_sp_name_scan_key(scan_secret);
  output_ownership_t change =
      named ? psbt_classify_output(psbt, 1, false) : (output_ownership_t){0};
  output_ownership_t recipient =
      named ? psbt_classify_output(psbt, 0, false) : (output_ownership_t){0};
  registry_sp_clear_named_scan_keys();
  output_ownership_t cleared =
      ready ? psbt_classify_output(psbt, 1, false) : (output_ownership_t){0};
  if (unnamed.ownership == PSBT_OWNERSHIP_EXTERNAL &&
      change.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
      change.source.kind == CLAIM_SILENT_PAYMENT &&
      change.source.silent_payment.is_change &&
      recipient.ownership == PSBT_OWNERSHIP_EXTERNAL &&
      cleared.ownership == PSBT_OWNERSHIP_EXTERNAL)
    PASS();
  else
    FAIL("change under a named scan key misclassified");
  wally_psbt_free(psbt);
}

static void test_sign_silent_payment_input(void) {
  struct wally_psbt *psbt = make_silent_payment_psbt();
  psbt_sign_policy_t policy = {0};
  unsigned char sig[65];
  size_t sig_len = 0, sighash = 0;

  TEST("psbt_sign: signs our silent payment input with SIGHASH_ALL (BIP375) "
       "and adds no PSBT_IN_SIGHASH_TYPE");
  if (psbt && psbt_sign(psbt, false, policy, NULL) == 1 &&
      wally_psbt_get_input_taproot_signature(psbt, 0, sig, sizeof(sig),
                                             &sig_len) == WALLY_OK &&
      sig_len == 65 && sig[64] == WALLY_SIGHASH_ALL &&
      wally_psbt_get_input_sighash(psbt, 0, &sighash) == WALLY_OK &&
      sighash == 0)
    PASS();
  else
    FAIL("silent payment input not signed, or its sighash type left set");

  unsigned char share_key[1 + 33];
  size_t index = 0;
  TEST("psbt_trim: keeps the ECDH shares of a silent payment PSBT");
  share_key[0] = PSBT_GLOBAL_SP_ECDH_SHARE;
  if (psbt && psbt_trim(psbt) &&
      wally_hex_to_bytes(OUR_SCAN, share_key + 1, 33, &index) == WALLY_OK &&
      wally_map_find(&psbt->unknowns, share_key, sizeof(share_key), &index) ==
          WALLY_OK &&
      index && sp_psbt_has_outputs(psbt))
    PASS();
  else
    FAIL("BIP375 fields trimmed away");
  wally_psbt_free(psbt);
}

static void test_sign_silent_payment_keeps_sighash_all(void) {
  struct wally_psbt *psbt = make_silent_payment_psbt();
  psbt_sign_policy_t policy = {0};
  unsigned char sig[65];
  size_t sig_len = 0, sighash = 0;

  TEST("psbt_sign: a silent payment input naming SIGHASH_ALL keeps it");
  if (psbt &&
      wally_psbt_set_input_sighash(psbt, 0, WALLY_SIGHASH_ALL) == WALLY_OK &&
      psbt_sign(psbt, false, policy, NULL) == 1 &&
      wally_psbt_get_input_taproot_signature(psbt, 0, sig, sizeof(sig),
                                             &sig_len) == WALLY_OK &&
      sig_len == 65 && sig[64] == WALLY_SIGHASH_ALL &&
      wally_psbt_get_input_sighash(psbt, 0, &sighash) == WALLY_OK &&
      sighash == WALLY_SIGHASH_ALL)
    PASS();
  else
    FAIL("silent payment input not signed, or its sighash type removed");
  wally_psbt_free(psbt);
}

static bool has_input_share(const struct wally_psbt *psbt, size_t i) {
  for (size_t j = 0; j < psbt->inputs[i].unknowns.num_items; j++) {
    const struct wally_map_item *item = &psbt->inputs[i].unknowns.items[j];
    if (item->key_len && item->key[0] == PSBT_IN_SP_ECDH_SHARE)
      return true;
  }
  return false;
}

static bool has_global_share(const struct wally_psbt *psbt) {
  for (size_t j = 0; j < psbt->unknowns.num_items; j++) {
    const struct wally_map_item *item = &psbt->unknowns.items[j];
    if (item->key_len && item->key[0] == PSBT_GLOBAL_SP_ECDH_SHARE)
      return true;
  }
  return false;
}

/* The pre-review gate over a fresh classification of `psbt`, as the scan flow
 * runs it before a silent payment share round */
static psbt_gate_t share_round_gate(struct wally_psbt *psbt,
                                    psbt_gate_settings_t settings,
                                    psbt_gate_report_t *report) {
  psbt_owners_t owners = {.num_inputs = psbt->num_inputs,
                          .num_outputs = psbt->num_outputs};
  owners.inputs = calloc(psbt->num_inputs, sizeof(*owners.inputs));
  owners.outputs = calloc(psbt->num_outputs, sizeof(*owners.outputs));
  psbt_gate_t gate = PSBT_GATE_NOTHING_SIGNABLE;
  if (owners.inputs && owners.outputs) {
    for (size_t i = 0; i < psbt->num_inputs; i++)
      owners.inputs[i] = psbt_classify_input(psbt, i, false);
    for (size_t i = 0; i < psbt->num_outputs; i++)
      owners.outputs[i] = psbt_classify_output(psbt, i, false);
    psbt_audit_input_amounts(psbt, &owners.amounts, NULL);
    gate = psbt_gate_check(psbt, &owners, &settings, report);
  }
  free(owners.inputs);
  free(owners.outputs);
  return gate;
}

/* TWO_SIGNER_PSBT: input 0 ours, input 1 another signer's. Partial signing off
 * refuses it before the share round, so no share is made. */
static void test_partial_signing_refuses_share_round(void) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(TWO_SIGNER_PSBT);
  psbt_gate_settings_t settings = {.partial = false};
  psbt_gate_report_t report;

  TEST("psbt_gate_check: Partial signing off, a share round with another "
       "signer's input is refused, input 1 listed, no share made");
  if (psbt && share_round_gate(psbt, settings, &report) == PSBT_GATE_PARTIAL &&
      report.external_count == 1 && report.external_inputs[0] == 1 &&
      !has_input_share(psbt, 0) && !has_input_share(psbt, 1))
    PASS();
  else
    FAIL("share round with a foreign input not refused");
  wally_psbt_free(psbt);
}

static void test_partial_signing_allows_share_round(void) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(TWO_SIGNER_PSBT);
  psbt_gate_settings_t settings = {.partial = true};
  psbt_gate_report_t report;
  sp_share_t *shares = NULL;
  size_t count = 0;

  TEST("psbt_gate_check: Partial signing on, the share round gives the "
       "per-input shares of input 0 only");
  if (psbt && share_round_gate(psbt, settings, &report) == PSBT_GATE_ALLOW &&
      sp_psbt_complete(&psbt, false) == SP_PSBT_PENDING &&
      sp_psbt_shares_alloc(psbt, false, &shares, &count) && count == 2 &&
      !shares[0].global && shares[0].input_index == 0 && !shares[1].global &&
      shares[1].input_index == 0 && !has_input_share(psbt, 1))
    PASS();
  else
    FAIL("per-input shares of our input not made");
  free(shares);
  wally_psbt_free(psbt);
}

/* UNSIGNED_PSBT holds input 0 only, ours */
static void test_partial_signing_own_inputs(bool partial_signing) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(UNSIGNED_PSBT);
  psbt_gate_settings_t settings = {.partial = partial_signing};
  psbt_gate_report_t report;
  sp_share_t *shares = NULL;
  size_t count = 0;

  TEST(partial_signing ? "psbt_gate_check: Partial signing on, every input "
                         "ours, global shares made"
                       : "psbt_gate_check: Partial signing off, every input "
                         "ours, global shares made");
  if (psbt && share_round_gate(psbt, settings, &report) == PSBT_GATE_ALLOW &&
      report.external_count == 0 &&
      sp_psbt_complete(&psbt, false) == SP_PSBT_OK &&
      sp_psbt_shares_alloc(psbt, false, &shares, &count) && count == 2 &&
      shares[0].global && shares[1].global)
    PASS();
  else
    FAIL("shares of a PSBT owning every input not made");
  free(shares);
  wally_psbt_free(psbt);
}

/* TWO_SIGNER_PSBT without our input 0: nothing to sign, not Partial signing,
 * refuses it */
static void test_partial_signing_no_own_input(void) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(TWO_SIGNER_PSBT);
  psbt_gate_settings_t settings = {.partial = false};
  psbt_gate_report_t report;

  TEST("psbt_gate_check: Partial signing off, a PSBT owning no input is left "
       "to the nothing to sign refusal");
  if (psbt &&
      wally_psbt_set_tx_modifiable_flags(psbt, WALLY_PSBT_TXMOD_INPUTS) ==
          WALLY_OK &&
      wally_psbt_remove_input(psbt, 0) == WALLY_OK &&
      share_round_gate(psbt, settings, &report) == PSBT_GATE_NOTHING_SIGNABLE &&
      report.external_count == 1 && report.external_inputs[0] == 0)
    PASS();
  else
    FAIL("a PSBT owning no input refused by Partial signing");
  wally_psbt_free(psbt);
}

/* UNSIGNED_PSBT with a P2WPKH input 1 of 50000 sats at outpoint 0x55..55:0,
 * spending `spk` and naming `pubkey` at the key origin `origin` */
static struct wally_psbt *add_p2wpkh_input(const uint8_t *spk, size_t spk_len,
                                           const unsigned char *pubkey,
                                           const uint8_t *origin,
                                           size_t origin_len) {
  struct wally_psbt *psbt = parse_silent_payment_psbt(UNSIGNED_PSBT);
  unsigned char txid[32];
  struct wally_tx_input *txin = NULL;
  struct wally_tx_output *utxo = NULL;
  size_t flags = 0;
  memset(txid, 0x55, sizeof(txid));
  bool ok =
      psbt && wally_psbt_get_tx_modifiable_flags(psbt, &flags) == WALLY_OK &&
      wally_psbt_set_tx_modifiable_flags(psbt, WALLY_PSBT_TXMOD_INPUTS) ==
          WALLY_OK &&
      wally_tx_input_init_alloc(txid, sizeof(txid), 0, 0xffffffff, NULL, 0,
                                NULL, &txin) == WALLY_OK &&
      wally_psbt_add_tx_input_at(psbt, 1, 0, txin) == WALLY_OK &&
      wally_psbt_set_tx_modifiable_flags(psbt, (uint32_t)flags) == WALLY_OK &&
      wally_tx_output_init_alloc(50000, spk, spk_len, &utxo) == WALLY_OK &&
      wally_psbt_set_input_witness_utxo(psbt, 1, utxo) == WALLY_OK &&
      wally_map_add(&psbt->inputs[1].keypaths, pubkey, EC_PUBLIC_KEY_LEN,
                    origin, origin_len) == WALLY_OK;
  wally_tx_input_free(txin);
  wally_tx_output_free(utxo);
  if (ok)
    return psbt;
  wally_psbt_free(psbt);
  return NULL;
}

/* Input 1 ours on the non-standard path m/9999'/0'/0'/0/0: Permissive signing
 * off refuses the share round before any share, on gives the global shares of
 * a PSBT owning every input */
static void test_permissive_signing_share_round(bool permissive_signing) {
  struct ext_key *derived = NULL;
  uint8_t spk[22];
  size_t spk_len = 0;
  uint8_t origin[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 */
      0x0F, 0x27, 0x00, 0x80, /* 9999' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x00, /* 0 */
      0x00, 0x00, 0x00, 0x00, /* 0 */
  };
  struct wally_psbt *psbt = NULL;
  if (key_get_derived_key("m/9999'/0'/0'/0/0", &derived) &&
      wally_witness_program_from_bytes(derived->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) == WALLY_OK)
    psbt = add_p2wpkh_input(spk, spk_len, derived->pub_key, origin,
                            sizeof(origin));
  bip32_key_free(derived);

  psbt_gate_settings_t settings = {.permissive = permissive_signing};
  psbt_gate_report_t report;
  sp_share_t *shares = NULL;
  size_t count = 0;

  if (!permissive_signing) {
    TEST("psbt_gate_check: Permissive signing off, a share round with our "
         "input on a non-standard path is refused, input 1 flagged, no share "
         "made");
    if (psbt &&
        share_round_gate(psbt, settings, &report) == PSBT_GATE_PERMISSIVE &&
        report.flagged_is_input && report.flagged_index == 1 &&
        strcmp(report.flagged_path, "m/9999'/0'/0'/0/0") == 0 &&
        !has_global_share(psbt) && !has_input_share(psbt, 0) &&
        !has_input_share(psbt, 1))
      PASS();
    else
      FAIL("share round with an input on a non-standard path not refused");
  } else {
    TEST("psbt_gate_check: Permissive signing on, a share round with our "
         "input on a non-standard path gives the global shares");
    if (psbt && share_round_gate(psbt, settings, &report) == PSBT_GATE_ALLOW &&
        sp_psbt_complete(&psbt, false) == SP_PSBT_OK &&
        sp_psbt_shares_alloc(psbt, false, &shares, &count) && count == 2 &&
        shares[0].global && shares[1].global)
      PASS();
    else
      FAIL("global shares of a PSBT owning every input not made");
  }
  free(shares);
  wally_psbt_free(psbt);
}

/* Input 1 names our m/84'/0'/0'/0/0 key at the origin m/99'/0'/0'/0/0, which
 * does not derive it: Expected-owned signing off refuses the share round
 * before any share, on gives the per-input shares of input 0, input 1 left to
 * the other signer */
static void
test_expected_owned_signing_share_round(bool expected_owned_signing) {
  struct ext_key *derived = NULL;
  uint8_t origin[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 */
      0x63, 0x00, 0x00, 0x80, /* 99' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x00, /* 0 */
      0x00, 0x00, 0x00, 0x00, /* 0 */
  };
  struct wally_psbt *psbt = NULL;
  if (key_get_derived_key("m/84'/0'/0'/0/0", &derived))
    psbt = add_p2wpkh_input(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                            derived->pub_key, origin, sizeof(origin));
  bip32_key_free(derived);

  psbt_gate_settings_t settings = {.expected_owned = expected_owned_signing};
  psbt_gate_report_t report;
  sp_share_t *shares = NULL;
  size_t count = 0;

  if (!expected_owned_signing) {
    TEST("psbt_gate_check: Expected-owned signing off, a share round with an "
         "input its key origin cannot re-derive is refused, input 1 flagged, "
         "no share made");
    if (psbt &&
        share_round_gate(psbt, settings, &report) == PSBT_GATE_EXPECTED_OWNED &&
        report.flagged_is_input && report.flagged_index == 1 &&
        strcmp(report.flagged_path, "m/99'/0'/0'/0/0") == 0 &&
        !has_global_share(psbt) && !has_input_share(psbt, 0) &&
        !has_input_share(psbt, 1))
      PASS();
    else
      FAIL("share round with an expected owned input not refused");
  } else {
    TEST("psbt_gate_check: Expected-owned signing on, a share round with an "
         "input its key origin cannot re-derive gives the per-input shares of "
         "input 0 only");
    if (psbt && share_round_gate(psbt, settings, &report) == PSBT_GATE_ALLOW &&
        sp_psbt_complete(&psbt, false) == SP_PSBT_PENDING &&
        sp_psbt_shares_alloc(psbt, false, &shares, &count) && count == 2 &&
        !shares[0].global && shares[0].input_index == 0 && !shares[1].global &&
        shares[1].input_index == 0 && !has_input_share(psbt, 1))
      PASS();
    else
      FAIL("per-input shares of our input not made");
  }
  free(shares);
  wally_psbt_free(psbt);
}

/* A v2 PSBT cannot be rebuilt from a transaction, so it is trimmed as it is.
 * It must stay v2, keep the flags the signer set and every signature, and
 * still describe the same transaction, or the coordinator cannot merge it. */
static void test_trim_psbt_v2_in_place(void) {
  TEST("psbt_trim: a v2 PSBT is trimmed in place");

  /* An input as a coordinator sends it: both UTXO forms and the key's origin.
   * v2 needs a real previous txid, which make_safe_psbt() does not have. */
  struct wally_tx *prev = NULL;
  struct ext_key *derived = NULL;
  struct wally_psbt *psbt =
      make_amount_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), 100000, &prev);
  if (!psbt || !key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("fixture");
    wally_psbt_free(psbt);
    wally_tx_free(prev);
    return;
  }
  uint8_t origin[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 (stub) */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0 (chain) */
      0x00, 0x00, 0x00, 0x00, /* 0 (index) */
  };
  uint8_t internal_key[32] = {0x02};
  wally_psbt_set_input_utxo(psbt, 0, prev);
  set_witness_value(psbt, 100000);
  wally_map_add(&psbt->inputs[0].keypaths, derived->pub_key,
                sizeof(derived->pub_key), origin, sizeof(origin));
  wally_psbt_set_input_taproot_internal_key(psbt, 0, internal_key,
                                            sizeof(internal_key));
  bip32_key_free(derived);

  if (wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK) {
    FAIL("could not convert the fixture to v2");
    wally_psbt_free(psbt);
    wally_tx_free(prev);
    return;
  }
  psbt_sign_policy_t policy = {0};
  size_t added = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_set_tx_modifiable_flags(psbt, WALLY_PSBT_TXMOD_INPUTS);

  struct wally_psbt *trimmed = trimmed_copy(psbt);
  struct wally_psbt *reparsed = NULL;
  char *base64 = NULL;
  uint8_t id[32] = {0}, trimmed_id[32] = {1};
  size_t version = 0, flags = 0, key_len = 1;
  size_t full_len = 0, trimmed_len = 0, prev_len = 0;
  if (trimmed) {
    wally_psbt_get_version(trimmed, &version);
    wally_psbt_get_tx_modifiable_flags(trimmed, &flags);
    wally_psbt_get_id(psbt, 0, id, sizeof(id));
    wally_psbt_get_id(trimmed, 0, trimmed_id, sizeof(trimmed_id));
    wally_psbt_get_input_taproot_internal_key_len(trimmed, 0, &key_len);
    wally_psbt_get_length(psbt, 0, &full_len);
    wally_psbt_get_length(trimmed, 0, &trimmed_len);
    wally_tx_get_length(prev, WALLY_TX_FLAG_USE_WITNESS, &prev_len);
    if (wally_psbt_to_base64(trimmed, 0, &base64) == WALLY_OK)
      wally_psbt_from_base64(base64, 0, &reparsed);
  }

  if (added == 0)
    FAIL("the fixture did not sign");
  else if (!trimmed)
    FAIL("a v2 PSBT must trim");
  else if (version != WALLY_PSBT_VERSION_2)
    FAIL("the export was downgraded");
  else if (flags != WALLY_PSBT_TXMOD_INPUTS)
    FAIL("the tx-modifiable flags were rewritten");
  else if (memcmp(id, trimmed_id, sizeof(id)) != 0)
    FAIL("it no longer describes the same transaction");
  else if (trimmed->inputs[0].signatures.num_items !=
               psbt->inputs[0].signatures.num_items ||
           trimmed->inputs[0].signatures.num_items == 0)
    FAIL("a signature was lost");
  else if (!trimmed->inputs[0].witness_utxo)
    FAIL("the witness_utxo was lost");
  else if (trimmed->inputs[0].utxo)
    FAIL("the previous transaction came back");
  else if (trimmed->inputs[0].keypaths.num_items != 0 || key_len != 0)
    FAIL("key origins came back");
  else if (prev_len == 0 || trimmed_len + prev_len > full_len)
    FAIL("the payload did not shrink by the previous transaction");
  else if (!reparsed)
    FAIL("the trimmed PSBT does not parse");
  else
    PASS();

  wally_psbt_free(reparsed);
  wally_free_string(base64);
  wally_psbt_free(trimmed);
  wally_psbt_free(psbt);
  wally_tx_free(prev);
}

/* ================================================================
 * psbt_trim finalize tests
 *
 * The trimmed PSBT is what the QR export sends back. It has to finalize on
 * its own into the transaction the full signed PSBT gives, and to combine
 * into the PSBT the coordinator kept, giving the full signed one back.
 * ================================================================ */

#define TRIM_KEY_A "[00000000/84'/0'/0']" XPUB_84 "/0/*"
#define TRIM_KEY_B "[11111111/86'/0'/0']" XPUB_86 "/0/*"
#define TRIM_WSH_MULTI "wsh(sortedmulti(2," TRIM_KEY_A "," TRIM_KEY_B "))"
/* Signed by A alone, the witness still carries B's public key. */
#define TRIM_WSH_OR_B "wsh(or_b(pk(" TRIM_KEY_A "),a:pkh(" TRIM_KEY_B ")))"
/* Signed by A alone, the pkh branch is not executed. */
#define TRIM_WSH_OR_D                                                          \
  "wsh(or_d(pk(" TRIM_KEY_A "),and_v(v:pkh(" TRIM_KEY_B "),older(10))))"
#define TR_PKH_LEAF_OURS                                                       \
  "tr(" NUMS_H ",pkh([00000000/86'/0'/0']" XPUB_86 "/0/*))"

typedef struct {
  const uint8_t *spk;
  size_t spk_len;
  bool prev_tx;
  bool witness_utxo;
} trim_input_t;

/* One input per entry, each spending a previous transaction built for its
 * script and attached in the forms asked for; one OP_RETURN output. */
static struct wally_psbt *make_spend_psbt(const trim_input_t *ins, size_t n) {
  struct wally_tx *tx = NULL, *prevs[2] = {NULL, NULL};
  struct wally_psbt *psbt = NULL;
  uint8_t op_return[] = {0x6a};
  bool ok = n <= 2 && wally_tx_init_alloc(2, 0, n, 1, &tx) == WALLY_OK;
  for (size_t i = 0; ok && i < n; i++) {
    uint8_t funding[32] = {0xaa, (uint8_t)i}, txid[32];
    ok = wally_tx_init_alloc(2, 0, 1, 1, &prevs[i]) == WALLY_OK &&
         wally_tx_add_raw_input(prevs[i], funding, sizeof(funding), 0,
                                0xffffffff, NULL, 0, NULL, 0) == WALLY_OK &&
         wally_tx_add_raw_output(prevs[i], 100000, ins[i].spk, ins[i].spk_len,
                                 0) == WALLY_OK &&
         wally_tx_get_txid(prevs[i], txid, sizeof(txid)) == WALLY_OK &&
         wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xfffffffd, NULL, 0,
                                NULL, 0) == WALLY_OK;
  }
  ok = ok &&
       wally_tx_add_raw_output(tx, 1000, op_return, sizeof(op_return), 0) ==
           WALLY_OK &&
       wally_psbt_from_tx(tx, 0, 0, &psbt) == WALLY_OK;
  for (size_t i = 0; ok && i < n; i++) {
    if (ins[i].prev_tx)
      ok = wally_psbt_set_input_utxo(psbt, i, prevs[i]) == WALLY_OK;
    if (ok && ins[i].witness_utxo)
      ok = wally_psbt_set_input_witness_utxo(psbt, i, &prevs[i]->outputs[0]) ==
           WALLY_OK;
  }
  wally_tx_free(tx);
  wally_tx_free(prevs[0]);
  wally_tx_free(prevs[1]);
  if (!ok) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt;
}

/* Lists the seed's key at m/purpose'/0'/0'/0/0 on input `i`, under a
 * fingerprint of four `fp` bytes: 00000000 is ours. */
static bool add_trim_origin(struct wally_psbt *psbt, size_t i, uint32_t purpose,
                            uint8_t fp) {
  char derivation[32];
  struct ext_key *key = NULL;
  const uint32_t path[] = {0x80000000 | purpose, 0x80000000, 0x80000000, 0, 0};
  const unsigned char fingerprint[BIP32_KEY_FINGERPRINT_LEN] = {fp, fp, fp, fp};
  snprintf(derivation, sizeof(derivation), "m/%u'/0'/0'/0/0",
           (unsigned)purpose);
  if (!psbt || !key_get_derived_key(derivation, &key))
    return false;
  bool ok = wally_psbt_add_input_keypath(
                psbt, i, key->pub_key, EC_PUBLIC_KEY_LEN, fingerprint,
                sizeof(fingerprint), path, 5) == WALLY_OK;
  bip32_key_free(key);
  return ok;
}

/* One or two single-key inputs of ours, each on the purpose its script is
 * whitelisted for. */
static struct wally_psbt *make_trim_single_sig_psbt(const trim_input_t *ins,
                                                    const uint32_t *purposes,
                                                    size_t n,
                                                    uint32_t version) {
  struct wally_psbt *psbt = make_spend_psbt(ins, n);
  bool ok = psbt != NULL;
  for (size_t i = 0; ok && i < n; i++) {
    ok = add_trim_origin(psbt, i, purposes[i], 0x00);
    if (ok && purposes[i] == 49) {
      uint8_t redeem[WALLY_SCRIPTPUBKEY_P2WPKH_LEN];
      size_t redeem_len = 0;
      ok = wally_witness_program_from_bytes(
               psbt->inputs[i].keypaths.items[0].key, EC_PUBLIC_KEY_LEN,
               WALLY_SCRIPT_HASH160, redeem, sizeof(redeem),
               &redeem_len) == WALLY_OK &&
           wally_psbt_set_input_redeem_script(psbt, i, redeem, redeem_len) ==
               WALLY_OK;
    }
  }
  if (!ok) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt_roundtrip(psbt, version);
}

/* One input spending the wsh descriptor of keys A and B at child 0, listing
 * both. `cosigned` has B sign first, as a cosigner that went before us. */
static struct wally_psbt *make_trim_wsh_psbt(const char *desc, bool cosigned,
                                             uint32_t version) {
  struct wally_descriptor *d = parse_mainnet(desc);
  struct wally_psbt *psbt = NULL;
  struct ext_key *cosigner = NULL;
  uint8_t spk[WALLY_SCRIPTPUBKEY_P2WSH_LEN], witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t spk_len = 0, witness_len = 0;
  bool ok =
      d &&
      wally_descriptor_to_script(d, 1, 0, 0, 0, 0, 0, witness, sizeof(witness),
                                 &witness_len) == WALLY_OK &&
      witness_len <= sizeof(witness) &&
      wally_witness_program_from_bytes(witness, witness_len,
                                       WALLY_SCRIPT_SHA256, spk, sizeof(spk),
                                       &spk_len) == WALLY_OK;
  if (ok) {
    const trim_input_t in = {spk, spk_len, false, true};
    psbt = make_spend_psbt(&in, 1);
  }
  ok = ok && psbt &&
       wally_psbt_set_input_witness_script(psbt, 0, witness, witness_len) ==
           WALLY_OK &&
       add_trim_origin(psbt, 0, 84, 0x00) && add_trim_origin(psbt, 0, 86, 0x11);
  if (ok && cosigned)
    ok = key_get_derived_key("m/86'/0'/0'/0/0", &cosigner) &&
         wally_psbt_sign(psbt, cosigner->priv_key + 1, EC_PRIVATE_KEY_LEN,
                         EC_FLAG_GRIND_R) == WALLY_OK &&
         psbt->inputs[0].signatures.num_items == 1;
  bip32_key_free(cosigner);
  wally_descriptor_free(d);
  if (!ok) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt_roundtrip(psbt, version);
}

static unsigned char *psbt_to_bytes(const struct wally_psbt *psbt,
                                    size_t *len) {
  unsigned char *bytes = NULL;
  size_t written = 0;
  if (wally_psbt_get_length(psbt, 0, len) != WALLY_OK ||
      !(bytes = malloc(*len)) ||
      wally_psbt_to_bytes(psbt, 0, bytes, *len, &written) != WALLY_OK ||
      written != *len) {
    free(bytes);
    return NULL;
  }
  return bytes;
}

/* The transaction a copy of `psbt` finalizes to, NULL when an input cannot be
 * finalized. */
static unsigned char *finalized_tx(const struct wally_psbt *psbt, size_t *len) {
  struct wally_psbt *copy = NULL;
  struct wally_tx *tx = NULL;
  unsigned char *bytes = NULL;
  size_t written = 0;
  if (wally_psbt_clone_alloc(psbt, 0, &copy) == WALLY_OK &&
      wally_psbt_finalize(copy, 0) == WALLY_OK &&
      wally_psbt_extract(copy, WALLY_PSBT_EXTRACT_FINAL, &tx) == WALLY_OK &&
      wally_tx_get_length(tx, WALLY_TX_FLAG_USE_WITNESS, len) == WALLY_OK &&
      (bytes = malloc(*len)) != NULL &&
      (wally_tx_to_bytes(tx, WALLY_TX_FLAG_USE_WITNESS, bytes, *len,
                         &written) != WALLY_OK ||
       written != *len)) {
    free(bytes);
    bytes = NULL;
  }
  wally_tx_free(tx);
  wally_psbt_free(copy);
  return bytes;
}

/* What the trim leaves on an input besides its scripts and signatures. */
enum { KEEPS_PREV_TX = 1, KEEPS_ORIGINS = 2, KEEPS_LEAF_SCRIPTS = 4 };

static const char *trim_kept_mismatch(const struct wally_psbt *trimmed,
                                      const unsigned *keeps) {
  for (size_t i = 0; i < trimmed->num_inputs; i++) {
    const struct wally_psbt_input *in = &trimmed->inputs[i];
    size_t internal_key_len = 0;
    wally_psbt_get_input_taproot_internal_key_len(trimmed, i,
                                                  &internal_key_len);
    bool origins = in->keypaths.num_items || in->taproot_leaf_paths.num_items ||
                   in->taproot_leaf_hashes.num_items;
    /* libwally finalizes some inputs from their scripts alone; other
     * finalizers need the output being spent. */
    if (!in->utxo && !in->witness_utxo)
      return "no record of the output spent";
    if ((in->utxo != NULL) != !!(keeps[i] & KEEPS_PREV_TX))
      return "previous transaction kept or left out against the rule";
    if (origins != !!(keeps[i] & KEEPS_ORIGINS))
      return "key origins kept or left out against the rule";
    if ((in->taproot_leaf_scripts.num_items != 0) !=
        !!(keeps[i] & KEEPS_LEAF_SCRIPTS))
      return "leaf scripts kept or left out against the rule";
    if (internal_key_len)
      return "taproot internal key kept";
  }
  return NULL;
}

/* Signs `psbt`, which it frees, with `desc` registered when the inputs need
 * a registered policy. `keeps` has one entry per input. */
static void check_trim_finalizes(const char *what, const char *desc,
                                 struct wally_psbt *psbt,
                                 const unsigned *keeps) {
  char name[128];
  size_t version = 0;
  struct wally_psbt *unsigned_psbt = NULL, *trimmed = NULL;
  unsigned char *full_tx = NULL, *trimmed_tx = NULL;
  unsigned char *full = NULL, *combined = NULL;
  size_t full_tx_len = 0, trimmed_tx_len = 0, full_len = 0, combined_len = 0;
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  const char *err = NULL;

  if (psbt)
    wally_psbt_get_version(psbt, &version);
  snprintf(name, sizeof(name), "trim v%u: %s finalizes", (unsigned)version,
           what);
  TEST(name);

  registry_clear();
  if (!psbt ||
      (desc && !registry_add_from_string("trim", desc, STORAGE_FLASH, false)) ||
      wally_psbt_clone_alloc(psbt, 0, &unsigned_psbt) != WALLY_OK)
    err = "fixture";
  else if (psbt_sign(psbt, false, policy, &res) == 0 ||
           res.signed_ok != psbt->num_inputs)
    err = "signing";
  else if (!(full_tx = finalized_tx(psbt, &full_tx_len)))
    err = "the full PSBT does not finalize";
  else if (!(trimmed = psbt_roundtrip(trimmed_copy(psbt), version)))
    err = "trim or reparse";
  else if (!(trimmed_tx = finalized_tx(trimmed, &trimmed_tx_len)))
    err = "the trimmed PSBT does not finalize";
  else if (trimmed_tx_len != full_tx_len ||
           memcmp(trimmed_tx, full_tx, full_tx_len) != 0)
    err = "the trimmed PSBT finalizes to another transaction";
  else if (wally_psbt_combine(unsigned_psbt, trimmed) != WALLY_OK ||
           !(combined = psbt_to_bytes(unsigned_psbt, &combined_len)) ||
           !(full = psbt_to_bytes(psbt, &full_len)))
    err = "combine";
  else if (combined_len != full_len || memcmp(combined, full, full_len) != 0)
    err = "combined with the unsigned PSBT it is not the signed one";
  else
    err = trim_kept_mismatch(trimmed, keeps);

  if (err)
    FAIL(err);
  else
    PASS();
  free(full_tx);
  free(trimmed_tx);
  free(full);
  free(combined);
  wally_psbt_free(trimmed);
  wally_psbt_free(unsigned_psbt);
  wally_psbt_free(psbt);
  registry_clear();
}

static void test_trim_finalizes(void) {
  const unsigned none[] = {0, 0};
  const unsigned prev_tx[] = {KEEPS_PREV_TX};
  const unsigned origins[] = {KEEPS_ORIGINS};
  const unsigned leaf[] = {KEEPS_LEAF_SCRIPTS};
  const unsigned leaf_and_origins[] = {KEEPS_LEAF_SCRIPTS | KEEPS_ORIGINS};
  const unsigned second_prev_tx[] = {0, KEEPS_PREV_TX};

  for (size_t v = 0; v < 2; v++) {
    const uint32_t ver = PSBT_VERSIONS[v];
    const trim_input_t wpkh_both = {REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                                    true, true};
    const trim_input_t wpkh_prev = {REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                                    true, false};
    const trim_input_t sh_wpkh = {REF_SPK_P2SH_P2WPKH,
                                  sizeof(REF_SPK_P2SH_P2WPKH), false, true};
    const trim_input_t pkh = {REF_SPK_P2PKH, sizeof(REF_SPK_P2PKH), true,
                              false};
    const trim_input_t mixed[] = {wpkh_both, pkh};
    const uint32_t p84[] = {84}, p49[] = {49}, p44[] = {44},
                   p84_44[] = {84, 44};

    check_trim_finalizes("P2WPKH with both utxo forms", NULL,
                         make_trim_single_sig_psbt(&wpkh_both, p84, 1, ver),
                         none);
    check_trim_finalizes("P2SH-P2WPKH", NULL,
                         make_trim_single_sig_psbt(&sh_wpkh, p49, 1, ver),
                         none);
    check_trim_finalizes("P2WPKH with only its previous transaction", NULL,
                         make_trim_single_sig_psbt(&wpkh_prev, p84, 1, ver),
                         prev_tx);
    check_trim_finalizes("P2PKH", NULL,
                         make_trim_single_sig_psbt(&pkh, p44, 1, ver), prev_tx);
    check_trim_finalizes("P2WPKH and P2PKH inputs", NULL,
                         make_trim_single_sig_psbt(mixed, p84_44, 2, ver),
                         second_prev_tx);

    check_trim_finalizes("wsh(sortedmulti)", TRIM_WSH_MULTI,
                         make_trim_wsh_psbt(TRIM_WSH_MULTI, true, ver), none);
    check_trim_finalizes("wsh with an executed pkh", TRIM_WSH_OR_B,
                         make_trim_wsh_psbt(TRIM_WSH_OR_B, false, ver),
                         origins);
    check_trim_finalizes("wsh with a pkh not executed", TRIM_WSH_OR_D,
                         make_trim_wsh_psbt(TRIM_WSH_OR_D, false, ver),
                         origins);

    const char *bip86[] = {TR_BIP86_OURS};
    const char *tree[] = {TR_OURS_WITH_TREE};
    const char *both[] = {TR_OURS_INTERNAL_AND_LEAF};
    const char *pk_leaf[] = {TR_LEAF_OURS};
    const char *pkh_leaf[] = {TR_PKH_LEAF_OURS};
    check_trim_finalizes("P2TR key path", NULL,
                         make_tr_psbt(bip86, 1, 0, 0, ver), none);
    check_trim_finalizes("P2TR key path of a script tree", TR_OURS_WITH_TREE,
                         make_tr_psbt(tree, 1, 0, 0, ver), none);
    check_trim_finalizes("P2TR key path and leaf signed",
                         TR_OURS_INTERNAL_AND_LEAF,
                         make_tr_psbt(both, 1, 0, 0, ver), leaf);
    check_trim_finalizes("P2TR script path, pk leaf", TR_LEAF_OURS,
                         make_tr_psbt(pk_leaf, 1, 0, 0, ver), leaf);
    check_trim_finalizes("P2TR script path, pkh leaf", TR_PKH_LEAF_OURS,
                         make_tr_psbt(pkh_leaf, 1, 0, 0, ver),
                         leaf_and_origins);
  }
}

/* ================================================================
 * psbt_sign policy-gate tests
 *
 * Verify that psbt_sign() refuses to produce signatures for
 * OWNED_UNSAFE / EXPECTED_OWNED inputs unless the corresponding policy
 * bit is set, even when libwally signing would succeed.
 * ================================================================ */

/* Build a single-input PSBT whose input is OWNED_UNSAFE (fp matches,
 * derive(path) reproduces the spk, but path is not whitelisted).
 * Mirrors fixture F. */
static struct wally_psbt *make_unsafe_psbt(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/9999'/0'/0'/0/0", &derived))
    return NULL;

  uint8_t spk[22];
  size_t spk_len = 0;
  if (wally_witness_program_from_bytes(derived->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK) {
    bip32_key_free(derived);
    return NULL;
  }

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 */
      0x0F, 0x27, 0x00, 0x80, /* 9999' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x00, /* 0 */
      0x00, 0x00, 0x00, 0x00, /* 0 */
  };

  struct wally_psbt *psbt =
      make_test_psbt(spk, spk_len, derived->pub_key, sizeof(derived->pub_key),
                     kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return psbt;
}

/* EXPECTED_OWNED: fp matches but derive doesn't reproduce the spk
 * (here the path is unknown purpose 99'). Mirrors fixture E. */
static struct wally_psbt *make_expected_owned_psbt(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived))
    return NULL;

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 */
      0x63, 0x00, 0x00, 0x80, /* 99' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x80, /* 0' */
      0x00, 0x00, 0x00, 0x00, /* 0 */
      0x00, 0x00, 0x00, 0x00, /* 0 */
  };

  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return psbt;
}

static void test_psbt_sign_gate_unsafe_blocked(void) {
  TEST("psbt_sign: OWNED_UNSAFE blocked when allow_unsafe=false");

  struct wally_psbt *psbt = make_unsafe_psbt();
  if (!psbt) {
    FAIL("make_unsafe_psbt");
    return;
  }

  psbt_sign_policy_t policy = {.allow_unsafe = false,
                               .allow_expected_owned = false};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);

  if (n != 0) {
    FAIL("expected 0 signatures (policy gate should block)");
    return;
  }
  PASS();
}

static void test_psbt_sign_gate_unsafe_allowed(void) {
  TEST("psbt_sign: OWNED_UNSAFE signed when allow_unsafe=true");

  struct wally_psbt *psbt = make_unsafe_psbt();
  if (!psbt) {
    FAIL("make_unsafe_psbt");
    return;
  }

  psbt_sign_policy_t policy = {.allow_unsafe = true,
                               .allow_expected_owned = false};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);

  if (n != 1) {
    FAIL("expected 1 signature when policy allows OWNED_UNSAFE");
    return;
  }
  PASS();
}

static void test_psbt_sign_gate_expected_blocked(void) {
  TEST("psbt_sign: EXPECTED_OWNED blocked when allow_expected_owned=false");

  struct wally_psbt *psbt = make_expected_owned_psbt();
  if (!psbt) {
    FAIL("make_expected_owned_psbt");
    return;
  }

  psbt_sign_policy_t policy = {.allow_unsafe = false,
                               .allow_expected_owned = false};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);

  if (n != 0) {
    FAIL("expected 0 signatures (policy gate should block)");
    return;
  }
  PASS();
}

static void test_psbt_sign_gate_external_always_skipped(void) {
  TEST("psbt_sign: EXTERNAL skipped even with all policy bits true");

  /* fp=deadbeef will not match key_get_fingerprint stub (00000000) →
   * EXTERNAL. Even with both policy bits on, no signatures should be
   * produced. */
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    FAIL("key derivation failed");
    return;
  }
  uint8_t kp_val[] = {
      0xde, 0xad, 0xbe, 0xef, /* foreign fp */
      0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
      0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  struct wally_psbt *psbt =
      make_test_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
                     sizeof(derived->pub_key), kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_test_psbt");
    return;
  }

  psbt_sign_policy_t policy = {.allow_unsafe = true,
                               .allow_expected_owned = true};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);

  if (n != 0) {
    FAIL("EXTERNAL must never be signed");
    return;
  }
  PASS();
}

/* Two-input PSBT helper. Each input gets a witness_utxo + a single keypath
 * entry. Distinct prev-tx txids prevent the inputs from being treated as
 * duplicates. */
static struct wally_psbt *
make_two_input_psbt(const uint8_t *spk1, size_t spk1_len, const uint8_t *pk1,
                    size_t pk1_len, const uint8_t *kp1, size_t kp1_len,
                    const uint8_t *spk2, size_t spk2_len, const uint8_t *pk2,
                    size_t pk2_len, const uint8_t *kp2, size_t kp2_len) {
  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 2, 1, &tx) != WALLY_OK)
    return NULL;

  uint8_t txid_a[32] = {0};
  uint8_t txid_b[32] = {0};
  txid_b[0] = 0x01; /* distinct prevout */
  wally_tx_add_raw_input(tx, txid_a, sizeof(txid_a), 0, 0xffffffff, NULL, 0,
                         NULL, 0);
  wally_tx_add_raw_input(tx, txid_b, sizeof(txid_b), 0, 0xffffffff, NULL, 0,
                         NULL, 0);
  uint8_t op_return[] = {0x6a};
  wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);

  struct wally_psbt *psbt = NULL;
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK) {
    wally_tx_free(tx);
    return NULL;
  }
  wally_tx_free(tx);

  struct wally_tx_output *u1 = NULL;
  wally_tx_output_init_alloc(100000, spk1, spk1_len, &u1);
  wally_psbt_set_input_witness_utxo(psbt, 0, u1);
  wally_tx_output_free(u1);
  wally_map_add(&psbt->inputs[0].keypaths, pk1, pk1_len, kp1, kp1_len);

  struct wally_tx_output *u2 = NULL;
  wally_tx_output_init_alloc(50000, spk2, spk2_len, &u2);
  wally_psbt_set_input_witness_utxo(psbt, 1, u2);
  wally_tx_output_free(u2);
  wally_map_add(&psbt->inputs[1].keypaths, pk2, pk2_len, kp2, kp2_len);

  return psbt;
}

#define WSH_REGISTRY_DESC                                                      \
  "wsh(sortedmulti(2,"                                                         \
  "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"                                    \
  "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"                                     \
  "))#6nfc46dh"

#define MS_REGISTRY_DESC                                                       \
  "wsh(or_d(pk([00000000/48'/0'/0'/2']" XPUB_84 "/0/*),"                       \
  "and_v(v:pkh([11111111/48'/0'/0'/2']" XPUB_86 "/0/*),"                       \
  "older(65535))))#xqs0xj7k"

/* Build a PSBT input that matches a registered wsh descriptor with origin
 * 48'/0'/0'/2' at multi_index=0, child_num=0. The returned PSBT has the
 * given spk + witness_script wired in; caller is responsible for any
 * tampering before classification. */
static struct wally_psbt *make_wsh_registry_psbt(const uint8_t *spk,
                                                 size_t spk_len,
                                                 const uint8_t *witness_script,
                                                 size_t witness_script_len) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/48'/0'/0'/2'/0/0", &derived))
    return NULL;

  uint8_t kp_val[] = {
      0x00, 0x00, 0x00, 0x00, /* fp = 00000000 (matches stub) */
      0x30, 0x00, 0x00, 0x80, /* 48' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x02, 0x00, 0x00, 0x80, /* 2'  */
      0x00, 0x00, 0x00, 0x00, /* chain 0 */
      0x00, 0x00, 0x00, 0x00, /* index 0 */
  };

  struct wally_psbt *psbt =
      make_test_psbt(spk, spk_len, derived->pub_key, sizeof(derived->pub_key),
                     kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  if (!psbt)
    return NULL;
  if (wally_psbt_set_input_witness_script(psbt, 0, witness_script,
                                          witness_script_len) != WALLY_OK) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt;
}

/* Positive case for the wsh(sortedmulti) registry path: SPK matches,
 * witness_script matches -> OWNED_SAFE via CLAIM_REGISTRY. */
static void test_psbt_classify_registry_wsh_owned(void) {
  TEST("psbt_classify_input: wsh(sortedmulti) registry-matched -> OWNED_SAFE");

  registry_clear();
  if (!registry_add_from_string("t", WSH_REGISTRY_DESC, STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  struct wally_psbt *psbt =
      make_wsh_registry_psbt(REF_WSH_SPK, sizeof(REF_WSH_SPK), REF_WSH_WITNESS,
                             sizeof(REF_WSH_WITNESS));
  if (!psbt) {
    FAIL("make_wsh_registry_psbt");
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE");
    return;
  }
  if (r.claim.kind != CLAIM_REGISTRY) {
    FAIL("expected CLAIM_REGISTRY");
    return;
  }
  PASS();
}

/* Tamper the wsh sortedmulti witness_script: SPK still matches (so the
 * registry entry's regen spk passes), but the byte-compare against the
 * provided witness_script fails. The classifier must reject SAFE and fall
 * through; no other claim shape matches the wsh spk for our key, so we land
 * on EXPECTED_OWNED -- the user can no longer unsafely-sign without first
 * also enabling expected-owned signing. */
static void test_psbt_classify_registry_wsh_tampered_witness(void) {
  TEST("psbt_classify_input: wsh(sortedmulti) tampered witness -> "
       "EXPECTED_OWNED");

  registry_clear();
  if (!registry_add_from_string("t", WSH_REGISTRY_DESC, STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  uint8_t bad_witness[sizeof(REF_WSH_WITNESS)];
  memcpy(bad_witness, REF_WSH_WITNESS, sizeof(REF_WSH_WITNESS));
  bad_witness[3] ^= 0xff; /* flip a pubkey byte inside the multisig script */

  struct wally_psbt *psbt = make_wsh_registry_psbt(
      REF_WSH_SPK, sizeof(REF_WSH_SPK), bad_witness, sizeof(bad_witness));
  if (!psbt) {
    FAIL("make_wsh_registry_psbt");
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("expected EXPECTED_OWNED on tampered witness");
    return;
  }
  PASS();
}

/* Positive case for the wsh(miniscript) registry path: same shape as the
 * sortedmulti case but the witness script is an or_d/and_v/older miniscript
 * compilation. SPK matches, witness_script matches -> OWNED_SAFE. */
static void test_psbt_classify_registry_miniscript_owned(void) {
  TEST("psbt_classify_input: wsh(miniscript) registry-matched -> OWNED_SAFE");

  registry_clear();
  if (!registry_add_from_string("t", MS_REGISTRY_DESC, STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  struct wally_psbt *psbt = make_wsh_registry_psbt(
      REF_MS_SPK, sizeof(REF_MS_SPK), REF_MS_WITNESS, sizeof(REF_MS_WITNESS));
  if (!psbt) {
    FAIL("make_wsh_registry_psbt");
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    FAIL("expected OWNED_SAFE");
    return;
  }
  if (r.claim.kind != CLAIM_REGISTRY) {
    FAIL("expected CLAIM_REGISTRY");
    return;
  }
  PASS();
}

/* Tampered wsh(miniscript) witness: SPK matches but the witness byte-compare
 * fails -> EXPECTED_OWNED, same as the sortedmulti tamper case. */
static void test_psbt_classify_registry_miniscript_tampered(void) {
  TEST("psbt_classify_input: wsh(miniscript) tampered witness -> "
       "EXPECTED_OWNED");

  registry_clear();
  if (!registry_add_from_string("t", MS_REGISTRY_DESC, STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }

  uint8_t bad_witness[sizeof(REF_MS_WITNESS)];
  memcpy(bad_witness, REF_MS_WITNESS, sizeof(REF_MS_WITNESS));
  bad_witness[3] ^= 0xff; /* flip a pubkey byte inside the miniscript */

  struct wally_psbt *psbt = make_wsh_registry_psbt(
      REF_MS_SPK, sizeof(REF_MS_SPK), bad_witness, sizeof(bad_witness));
  if (!psbt) {
    FAIL("make_wsh_registry_psbt");
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED) {
    FAIL("expected EXPECTED_OWNED on tampered witness");
    return;
  }
  PASS();
}

/* A keypath of nine components is longer than any path Kern derives. libwally
 * reports it as WALLY_OK without copying it into a too-small buffer, so it
 * used to be classified from whatever that buffer held, typically the keypath
 * of the input classified just before. */
static void test_overlong_keypaths_skipped(void) {
  static const unsigned char fp[4] = {0x12, 0x34, 0x56, 0x78};
  memcpy(stub_fp, fp, sizeof(fp));
  struct ext_key *derived = NULL;
  struct wally_psbt *psbt = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    TEST("overlong keypaths: setup");
    FAIL("key derivation failed");
    memset(stub_fp, 0, sizeof(stub_fp));
    return;
  }
  uint8_t kp_owned[24] = {0x12, 0x34, 0x56, 0x78, 0x54, 0x00, 0x00, 0x80,
                          0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80};
  uint8_t kp_deep_foreign[4 + 9 * 4] = {0xde, 0xad, 0xbe, 0xef};
  uint8_t kp_deep_ours[4 + 9 * 4] = {0x12, 0x34, 0x56, 0x78};
  uint8_t other_pub[EC_PUBLIC_KEY_LEN];
  memcpy(other_pub, derived->pub_key, sizeof(other_pub));
  other_pub[0] = derived->pub_key[0] == 0x02 ? 0x03 : 0x02;
  psbt = make_two_input_psbt(
      REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
      EC_PUBLIC_KEY_LEN, kp_owned, sizeof(kp_owned), REF_SPK_P2WPKH,
      sizeof(REF_SPK_P2WPKH), other_pub, sizeof(other_pub), kp_deep_foreign,
      sizeof(kp_deep_foreign));

  TEST("overlong keypaths: owned input, then a 9-deep foreign one");
  if (!psbt) {
    FAIL("fixture");
  } else {
    input_ownership_t r0 = psbt_classify_input(psbt, 0, false);
    input_ownership_t r1 = psbt_classify_input(psbt, 1, false);
    if (r0.ownership != PSBT_OWNERSHIP_OWNED_SAFE)
      FAIL("input 0 should be OWNED_SAFE");
    else if (r1.ownership != PSBT_OWNERSHIP_EXTERNAL)
      FAIL("a 9-deep foreign keypath must classify EXTERNAL");
    else
      PASS();

    TEST("overlong keypaths: 9-deep foreign output keypath");
    wally_map_add(&psbt->outputs[0].keypaths, other_pub, sizeof(other_pub),
                  kp_deep_foreign, sizeof(kp_deep_foreign));
    if (psbt_classify_output(psbt, 0, false).ownership !=
        PSBT_OWNERSHIP_EXTERNAL)
      FAIL("expected EXTERNAL");
    else
      PASS();

    TEST("overlong keypaths: 9-deep taproot path of ours is not truncated");
    wally_map_clear(&psbt->inputs[1].keypaths);
    wally_map_add(&psbt->inputs[1].taproot_leaf_paths, other_pub + 1,
                  EC_XONLY_PUBLIC_KEY_LEN, kp_deep_ours, sizeof(kp_deep_ours));
    r1 = psbt_classify_input(psbt, 1, false);
    if (r1.ownership != PSBT_OWNERSHIP_EXTERNAL || r1.raw_keypath_len != 0)
      FAIL("expected EXTERNAL with no remembered keypath");
    else
      PASS();
  }
  wally_psbt_free(psbt);
  bip32_key_free(derived);
  memset(stub_fp, 0, sizeof(stub_fp));
}

/* Liana shape: our key on <0;1> in the primary path and on <2;3> in the
 * recovery path. */
#define LIANA_REGISTRY_DESC                                                    \
  "wsh(or_d(multi(2,[00000000/84'/0'/0']" XPUB_84 "/<0;1>/*,"                  \
  "[11111111/86'/0'/0']" XPUB_86 "/<0;1>/*),"                                  \
  "and_v(v:multi(1,[00000000/84'/0'/0']" XPUB_84 "/<2;3>/*,"                   \
  "[11111111/86'/0'/0']" XPUB_86 "/<2;3>/*),older(1008))))"

/* Our key on m/84'/0'/0'/<chain>/5 and its keypath value. */
static bool liana_key(uint8_t chain, unsigned char *pub_out,
                      uint8_t kp_out[24]) {
  const uint8_t kp_val[24] = {
      0x00,  0x00, 0x00, 0x00, /* fp = 00000000 (stub) */
      0x54,  0x00, 0x00, 0x80, /* 84' */
      0x00,  0x00, 0x00, 0x80, /* 0'  */
      0x00,  0x00, 0x00, 0x80, /* 0'  */
      chain, 0x00, 0x00, 0x00, /* chain */
      0x05,  0x00, 0x00, 0x00, /* index 5 */
  };
  char path[32];
  snprintf(path, sizeof(path), "m/84'/0'/0'/%u/5", (unsigned)chain);
  struct ext_key *derived = NULL;
  if (!key_get_derived_key(path, &derived))
    return false;
  memcpy(pub_out, derived->pub_key, EC_PUBLIC_KEY_LEN);
  memcpy(kp_out, kp_val, sizeof(kp_val));
  bip32_key_free(derived);
  return true;
}

/* The P2WSH script pubkey and witness script of the registered
 * LIANA_REGISTRY_DESC at multipath index `k`, child 5. libwally needs room for
 * the witness script to build the script pubkey. */
static bool liana_scripts(uint32_t k, unsigned char *spk,
                          unsigned char *witness, size_t *witness_len) {
  const struct wally_descriptor *desc = registry_get(0)->desc;
  unsigned char work[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t spk_len = 0;
  if (wally_descriptor_to_script(desc, 0, 0, 0, k, 5, 0, work, sizeof(work),
                                 &spk_len) != WALLY_OK ||
      spk_len != WALLY_SCRIPTPUBKEY_P2WSH_LEN ||
      wally_descriptor_to_script(desc, 1, 0, 0, k, 5, 0, witness,
                                 PSBT_MAX_INNER_SCRIPT_LEN,
                                 witness_len) != WALLY_OK ||
      *witness_len > PSBT_MAX_INNER_SCRIPT_LEN)
    return false;
  memcpy(spk, work, spk_len);
  return true;
}

/* Spends LIANA_REGISTRY_DESC at multipath index `k`, child 5. The keypaths name
 * our primary key (chain k), our recovery key (chain 2 + k) and our key on the
 * other primary chain, which the script does not hold: the first two sign, the
 * third never does. */
static void test_psbt_sign_registry_recovery_keys(uint32_t k) {
  TEST(k ? "psbt_sign: liana change spend signs with both our keys"
         : "psbt_sign: liana receive spend signs with both our keys");

  registry_clear();
  if (!registry_add_from_string("l", LIANA_REGISTRY_DESC, STORAGE_FLASH,
                                false)) {
    FAIL("registry_add_from_string");
    return;
  }

  unsigned char spk[WALLY_SCRIPTPUBKEY_P2WSH_LEN],
      witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t witness_len = 0;
  if (!liana_scripts(k, spk, witness, &witness_len)) {
    FAIL("script generation");
    registry_clear();
    return;
  }

  unsigned char primary[EC_PUBLIC_KEY_LEN], recovery[EC_PUBLIC_KEY_LEN],
      other[EC_PUBLIC_KEY_LEN];
  uint8_t kp_primary[24], kp_recovery[24], kp_other[24];
  if (!liana_key(k, primary, kp_primary) ||
      !liana_key(2 + k, recovery, kp_recovery) ||
      !liana_key(1 - k, other, kp_other)) {
    FAIL("key derivation");
    registry_clear();
    return;
  }

  /* The key the script does not hold comes first, so it is the one the
   * input classifies on. */
  struct wally_psbt *psbt = make_test_psbt(
      spk, sizeof(spk), other, sizeof(other), kp_other, sizeof(kp_other));
  if (!psbt ||
      wally_psbt_set_input_witness_script(psbt, 0, witness, witness_len) !=
          WALLY_OK ||
      wally_map_add(&psbt->inputs[0].keypaths, recovery, sizeof(recovery),
                    kp_recovery, sizeof(kp_recovery)) != WALLY_OK ||
      wally_map_add(&psbt->inputs[0].keypaths, primary, sizeof(primary),
                    kp_primary, sizeof(kp_primary)) != WALLY_OK) {
    FAIL("PSBT construction");
    wally_psbt_free(psbt);
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  (void)psbt_sign(psbt, false, policy, &res);

  const struct wally_map *sigs = &psbt->inputs[0].signatures;
  size_t primary_ix = 0, recovery_ix = 0, other_ix = 0;
  wally_map_find(sigs, primary, sizeof(primary), &primary_ix);
  wally_map_find(sigs, recovery, sizeof(recovery), &recovery_ix);
  wally_map_find(sigs, other, sizeof(other), &other_ix);
  size_t num_sigs = sigs->num_items;
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_OWNED_SAFE ||
      r.claim.kind != CLAIM_REGISTRY)
    FAIL("expected OWNED_SAFE via CLAIM_REGISTRY");
  else if (r.claim.registry.multi_index != k || r.claim.registry.child_num != 5)
    FAIL("wrong multi_index or child_num");
  else if (!primary_ix)
    FAIL("primary key did not sign");
  else if (!recovery_ix)
    FAIL("recovery key did not sign");
  else if (other_ix)
    FAIL("signed with a key the script does not hold");
  else if (num_sigs != 2)
    FAIL("expected exactly two signatures");
  else if (res.attempted != 1 || res.signed_ok != 1)
    FAIL("input not tallied as signed");
  else
    PASS();
}

/* A keypath on the other primary chain names our key at tuple position 1, so
 * it cannot claim the script generated at position 0, though the descriptor
 * generates it. */
static void test_psbt_classify_registry_other_chain_refused(void) {
  TEST("psbt_classify_input: keypath on chain 1 does not claim the chain 0 "
       "script -> EXPECTED_OWNED");

  registry_clear();
  if (!registry_add_from_string("l", LIANA_REGISTRY_DESC, STORAGE_FLASH,
                                false)) {
    FAIL("registry_add_from_string");
    return;
  }

  unsigned char spk[WALLY_SCRIPTPUBKEY_P2WSH_LEN],
      witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t witness_len = 0;
  unsigned char other[EC_PUBLIC_KEY_LEN];
  uint8_t kp_other[24];
  if (!liana_scripts(0, spk, witness, &witness_len) ||
      !liana_key(1, other, kp_other)) {
    FAIL("script generation or key derivation");
    registry_clear();
    return;
  }

  struct wally_psbt *psbt = make_test_psbt(
      spk, sizeof(spk), other, sizeof(other), kp_other, sizeof(kp_other));
  if (!psbt || wally_psbt_set_input_witness_script(psbt, 0, witness,
                                                   witness_len) != WALLY_OK) {
    FAIL("PSBT construction");
    wally_psbt_free(psbt);
    registry_clear();
    return;
  }

  input_ownership_t r = psbt_classify_input(psbt, 0, false);
  wally_psbt_free(psbt);
  registry_clear();

  if (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED)
    FAIL("expected EXPECTED_OWNED");
  else
    PASS();
}

/* Mixed two-input PSBT: input 0 is OWNED_SAFE (BIP84 verified), input 1 is
 * EXTERNAL (foreign fp). Verifies each input is classified independently and
 * that the per-input policy gate in psbt_sign signs exactly one of them. */
static void test_psbt_classify_multi_input_mixed(void) {
  struct ext_key *derived = NULL;
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived)) {
    TEST("psbt_classify_multi_input: setup");
    FAIL("key derivation failed");
    return;
  }

  uint8_t kp_owned[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  uint8_t kp_external[] = {
      0xde, 0xad, 0xbe, 0xef, /* foreign fp -> EXTERNAL */
      0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
      0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };

  /* Use a distinct external pubkey (just the derived pubkey reversed in the
   * leading byte) so the second input's keypath/pubkey pair doesn't collide
   * with the first. The fp mismatch is the real EXTERNAL signal. */
  uint8_t ext_pubkey[EC_PUBLIC_KEY_LEN];
  memcpy(ext_pubkey, derived->pub_key, sizeof(ext_pubkey));
  ext_pubkey[0] = (derived->pub_key[0] == 0x02) ? 0x03 : 0x02;

  struct wally_psbt *psbt = make_two_input_psbt(
      REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
      sizeof(derived->pub_key), kp_owned, sizeof(kp_owned), REF_SPK_P2PKH,
      sizeof(REF_SPK_P2PKH), ext_pubkey, sizeof(ext_pubkey), kp_external,
      sizeof(kp_external));
  bip32_key_free(derived);
  if (!psbt) {
    TEST("psbt_classify_multi_input: setup");
    FAIL("make_two_input_psbt");
    return;
  }

  TEST("psbt_classify_multi_input: input 0 -> OWNED_SAFE");
  input_ownership_t r0 = psbt_classify_input(psbt, 0, false);
  if (r0.ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    wally_psbt_free(psbt);
    FAIL("input 0 should classify as OWNED_SAFE");
    return;
  }
  PASS();

  TEST("psbt_classify_multi_input: input 1 -> EXTERNAL");
  input_ownership_t r1 = psbt_classify_input(psbt, 1, false);
  if (r1.ownership != PSBT_OWNERSHIP_EXTERNAL) {
    wally_psbt_free(psbt);
    FAIL("input 1 should classify as EXTERNAL");
    return;
  }
  PASS();

  TEST("psbt_sign multi-input: permissive policy signs exactly the owned "
       "input");
  psbt_sign_policy_t policy = {.allow_unsafe = true,
                               .allow_expected_owned = true};
  size_t n = psbt_sign(psbt, false, policy, NULL);
  wally_psbt_free(psbt);
  if (n != 1) {
    FAIL("expected exactly 1 signature on the mixed PSBT");
    return;
  }
  PASS();
}

/* ================================================================
 * Taptree signing
 *
 * A tr() whose internal key is spendable and whose leaves also name our keys
 * gets a PSBT_IN_TAP_BIP32_DERIVATION entry per key, which is the coordinator
 * asking for a signature from each. The internal key signs the key path, a
 * leaf key signs its leaves.
 * ================================================================ */

/* Internal key on m/86'/0'/0', one leaf key on m/84'/0'/0'. Two different
 * keys, so no reuse between the internal key and the leaf. */
#define DESC_TAPTREE                                                           \
  "tr([00000000/86'/0'/0']" XPUB_86 "/0/*,"                                    \
  "pk([00000000/84'/0'/0']" XPUB_84 "/0/*))"

/* Add one PSBT_IN_TAP_BIP32_DERIVATION entry: the keypath in taproot_leaf_paths
 * and the tapleaf hashes it covers in taproot_leaf_hashes, both keyed by the
 * x-only pubkey. An empty hash list marks the internal key. */
static bool add_taproot_key(struct wally_psbt *psbt, const unsigned char *xonly,
                            const uint8_t *keypath, size_t keypath_len,
                            const unsigned char *leaf_hashes,
                            size_t leaf_hashes_len) {
  return wally_map_add(&psbt->inputs[0].taproot_leaf_paths, xonly,
                       EC_XONLY_PUBLIC_KEY_LEN, keypath,
                       keypath_len) == WALLY_OK &&
         wally_map_merkle_path_add(&psbt->inputs[0].taproot_leaf_hashes, xonly,
                                   EC_XONLY_PUBLIC_KEY_LEN, leaf_hashes,
                                   leaf_hashes_len) == WALLY_OK;
}

/* Build a single-input PSBT spending DESC_TAPTREE at child 0, populated the
 * way a coordinator would: internal key, merkle root, leaf script with its
 * control block, and a taproot keypath per key we are asked to sign with.
 * `leaf_first` puts the leaf key ahead of the internal key in the derivation
 * map, which is what a single-key signer would have picked. */
static struct wally_psbt *make_taptree_psbt(bool leaf_first) {
  struct wally_descriptor *desc = NULL;
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  struct wally_tx_output *utxo = NULL;
  struct ext_key *internal = NULL, *leaf = NULL;
  unsigned char spk[64], merkle[32], leaf_hash[32];
  unsigned char script[128], control[128];
  unsigned char txid[32];
  size_t spk_len = 0, script_len = 0, control_len = 0;
  /* fp(4) then little-endian path components, as PSBT keypath values are
   * serialized: m/86'/0'/0'/0/0 and m/84'/0'/0'/0/0 under our fingerprint. */
  const uint8_t kp_internal[] = {
      0x00, 0x00, 0x00, 0x00, 0x56, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  const uint8_t kp_leaf[] = {
      0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
      0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };

  if (wally_descriptor_parse(DESC_TAPTREE, NULL, WALLY_NETWORK_BITCOIN_MAINNET,
                             0, &desc) != WALLY_OK)
    return NULL;

  if (wally_descriptor_to_script(desc, 0, 0, 0, 0, 0, 0, spk, sizeof(spk),
                                 &spk_len) != WALLY_OK ||
      wally_descriptor_get_taproot_merkle_root(desc, 0, 0, 0, merkle,
                                               sizeof(merkle)) != WALLY_OK ||
      wally_descriptor_get_taproot_leaf_hash(desc, 0, 0, 0, 0, leaf_hash,
                                             sizeof(leaf_hash)) != WALLY_OK ||
      wally_descriptor_get_taproot_leaf_script(
          desc, 0, 0, 0, 0, script, sizeof(script), &script_len) != WALLY_OK ||
      wally_descriptor_get_taproot_control_block(
          desc, 0, 0, 0, 0, control, sizeof(control), &control_len) != WALLY_OK)
    goto fail;

  if (!key_get_derived_key("m/86'/0'/0'/0/0", &internal) ||
      !key_get_derived_key("m/84'/0'/0'/0/0", &leaf))
    goto fail;

  memset(txid, 0xab, sizeof(txid));
  if (wally_tx_init_alloc(2, 0, 1, 1, &tx) != WALLY_OK)
    goto fail;
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  {
    unsigned char op_return[] = {0x6a};
    wally_tx_add_raw_output(tx, 0, op_return, sizeof(op_return), 0);
  }
  if (wally_psbt_from_tx(tx, 0, 0, &psbt) != WALLY_OK)
    goto fail;

  if (wally_tx_output_init_alloc(100000, spk, spk_len, &utxo) != WALLY_OK ||
      wally_psbt_set_input_witness_utxo(psbt, 0, utxo) != WALLY_OK)
    goto fail;

  if (wally_psbt_input_set_taproot_internal_key(
          &psbt->inputs[0], internal->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN) !=
          WALLY_OK ||
      wally_psbt_input_add_taproot_leaf_script(&psbt->inputs[0], control,
                                               control_len, script,
                                               script_len) != WALLY_OK)
    goto fail;
  if (wally_map_add_integer(&psbt->inputs[0].psbt_fields,
                            0x18 /* merkle root */, merkle,
                            sizeof(merkle)) != WALLY_OK)
    goto fail;

  /* An empty tapleaf hash list marks the internal key; the leaf key lists the
   * leaf it can spend. */
  if (leaf_first &&
      !add_taproot_key(psbt, leaf->pub_key + 1, kp_leaf, sizeof(kp_leaf),
                       leaf_hash, sizeof(leaf_hash)))
    goto fail;
  if (!add_taproot_key(psbt, internal->pub_key + 1, kp_internal,
                       sizeof(kp_internal), NULL, 0))
    goto fail;
  if (!leaf_first &&
      !add_taproot_key(psbt, leaf->pub_key + 1, kp_leaf, sizeof(kp_leaf),
                       leaf_hash, sizeof(leaf_hash)))
    goto fail;

  wally_tx_output_free(utxo);
  wally_tx_free(tx);
  bip32_key_free(internal);
  bip32_key_free(leaf);
  wally_descriptor_free(desc);
  return psbt;

fail:
  if (utxo)
    wally_tx_output_free(utxo);
  if (tx)
    wally_tx_free(tx);
  if (psbt)
    wally_psbt_free(psbt);
  if (internal)
    bip32_key_free(internal);
  if (leaf)
    bip32_key_free(leaf);
  if (desc)
    wally_descriptor_free(desc);
  return NULL;
}

/* Registers DESC_TAPTREE so the input classifies against it, runs psbt_sign,
 * and reports the signature counts. */
static const char *sign_taptree(bool leaf_first, size_t *key_sig_len,
                                size_t *leaf_sigs, psbt_sign_result_t *res) {
  struct wally_psbt *psbt = make_taptree_psbt(leaf_first);
  if (!psbt)
    return "make_taptree_psbt";

  registry_clear();
  if (!registry_add_from_string("tt", DESC_TAPTREE, STORAGE_FLASH, false)) {
    wally_psbt_free(psbt);
    return "registry_add_from_string";
  }

  if (psbt_classify_input(psbt, 0, false).ownership !=
      PSBT_OWNERSHIP_OWNED_SAFE) {
    wally_psbt_free(psbt);
    registry_clear();
    return "taptree input did not classify OWNED_SAFE";
  }

  psbt_sign_policy_t policy = {0};
  (void)psbt_sign(psbt, false, policy, res);

  *key_sig_len = 0;
  wally_psbt_get_input_taproot_signature_len(psbt, 0, key_sig_len);
  *leaf_sigs = psbt->inputs[0].taproot_leaf_signatures.num_items;

  wally_psbt_free(psbt);
  registry_clear();
  return NULL;
}

static void test_psbt_sign_taptree_signs_every_listed_key(void) {
  TEST("psbt_sign: taptree input signs both the internal key and the leaf");

  size_t key_sig_len = 0, leaf_sigs = 0;
  psbt_sign_result_t res;
  const char *err = sign_taptree(false, &key_sig_len, &leaf_sigs, &res);
  if (err) {
    FAIL(err);
    return;
  }

  if (!key_sig_len)
    FAIL("no key-path signature from the internal key");
  else if (leaf_sigs != 1)
    FAIL("expected exactly one leaf signature");
  else if (res.attempted != 1 || res.signed_ok != 1)
    FAIL("input not tallied as signed");
  else
    PASS();
}

static void test_psbt_sign_taptree_order_independent(void) {
  TEST("psbt_sign: taptree signs both keys whichever is listed first");

  size_t key_sig_len = 0, leaf_sigs = 0;
  psbt_sign_result_t res;
  const char *err = sign_taptree(true, &key_sig_len, &leaf_sigs, &res);
  if (err) {
    FAIL(err);
    return;
  }

  if (!key_sig_len || leaf_sigs != 1)
    FAIL("leaf-first ordering lost a signature");
  else
    PASS();
}

/* A second signing pass over an input whose key path is already signed must
 * still add the leaf signature: the key-path signature does not make the leaf
 * key's signature unwanted. */
static void test_psbt_sign_taptree_leaf_after_key_path(void) {
  TEST("psbt_sign: taptree leaf is signed when the key path already is");

  struct wally_psbt *psbt = make_taptree_psbt(false);
  if (!psbt) {
    FAIL("make_taptree_psbt");
    return;
  }

  registry_clear();
  if (!registry_add_from_string("tt", DESC_TAPTREE, STORAGE_FLASH, false)) {
    wally_psbt_free(psbt);
    FAIL("registry_add_from_string");
    return;
  }

  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  (void)psbt_sign(psbt, false, policy, &res);

  size_t key_sig_len = 0;
  wally_psbt_get_input_taproot_signature_len(psbt, 0, &key_sig_len);
  if (!key_sig_len || psbt->inputs[0].taproot_leaf_signatures.num_items != 1) {
    wally_psbt_free(psbt);
    registry_clear();
    FAIL("first pass did not sign both keys");
    return;
  }

  /* Keep the key-path signature, drop the leaf one, and sign again */
  wally_map_clear(&psbt->inputs[0].taproot_leaf_signatures);
  (void)psbt_sign(psbt, false, policy, &res);

  key_sig_len = 0;
  wally_psbt_get_input_taproot_signature_len(psbt, 0, &key_sig_len);
  size_t leaf_sigs = psbt->inputs[0].taproot_leaf_signatures.num_items;
  wally_psbt_free(psbt);
  registry_clear();

  if (!key_sig_len)
    FAIL("the key-path signature was lost");
  else if (leaf_sigs != 1)
    FAIL("no leaf signature beside the existing key-path signature");
  else
    PASS();
}

/* The signing gate is only real if libwally, which signs a whole PSBT at once,
 * cannot get past it. Input 1 here is a second UTXO at an address we own,
 * labelled with someone else's fingerprint so it classifies EXTERNAL; its
 * keypath still names the key input 0 signs with. */
static void test_psbt_sign_denied_input_keeps_no_signature(bool uncompressed) {
  TEST(uncompressed
           ? "psbt_sign: denied input naming our uncompressed key is reported"
           : "psbt_sign: denied input naming our key keeps no signature");

  struct ext_key *derived = NULL;
  uint8_t full[EC_PUBLIC_KEY_UNCOMPRESSED_LEN];
  if (!key_get_derived_key("m/84'/0'/0'/0/0", &derived) ||
      wally_ec_public_key_decompress(derived->pub_key, EC_PUBLIC_KEY_LEN, full,
                                     sizeof(full)) != WALLY_OK) {
    FAIL("key derivation failed");
    bip32_key_free(derived);
    return;
  }

  uint8_t kp_ours[] = {
      0x00, 0x00, 0x00, 0x00, /* our fingerprint */
      0x54, 0x00, 0x00, 0x80, /* 84' */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x80, /* 0'  */
      0x00, 0x00, 0x00, 0x00, /* 0   */
      0x00, 0x00, 0x00, 0x00, /* 0   */
  };
  uint8_t kp_foreign[sizeof(kp_ours)];
  memcpy(kp_foreign, kp_ours, sizeof(kp_ours));
  kp_foreign[0] = 0xDE; /* someone else's fingerprint, same key below */
  kp_foreign[1] = 0xAD;
  kp_foreign[2] = 0xBE;
  kp_foreign[3] = 0xEF;

  struct wally_psbt *psbt = make_two_input_psbt(
      REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), derived->pub_key,
      sizeof(derived->pub_key), kp_ours, sizeof(kp_ours), REF_SPK_P2WPKH,
      sizeof(REF_SPK_P2WPKH), uncompressed ? full : derived->pub_key,
      uncompressed ? sizeof(full) : sizeof(derived->pub_key), kp_foreign,
      sizeof(kp_foreign));
  bip32_key_free(derived);
  if (!psbt) {
    FAIL("make_two_input_psbt");
    return;
  }

  if (psbt_classify_input(psbt, 1, false).ownership !=
      PSBT_OWNERSHIP_EXTERNAL) {
    wally_psbt_free(psbt);
    FAIL("input 1 should classify as EXTERNAL");
    return;
  }

  psbt_sign_policy_t policy = {.allow_unsafe = true,
                               .allow_expected_owned = true};
  psbt_sign_result_t res;
  psbt_sign(psbt, false, policy, &res);

  size_t sigs0 = 0, sigs1 = 0;
  wally_psbt_get_input_signatures_size(psbt, 0, &sigs0);
  wally_psbt_get_input_signatures_size(psbt, 1, &sigs1);
  wally_psbt_free(psbt);

  if (sigs0 != 1)
    FAIL("owned input was not signed");
  else if (sigs1 != 0)
    FAIL("denied input kept a signature");
  else if (res.blocked != 1)
    FAIL("refused input listing our key not reported");
  else
    PASS();
}

/* Counts the signing calls and the most inputs any of them could sign: those
 * whose key origins are in the PSBT at the time. */
static size_t sign_calls, most_signable;
int __real_wally_psbt_sign_bip32(struct wally_psbt *psbt,
                                 const struct ext_key *hdkey, uint32_t flags);
int __wrap_wally_psbt_sign_bip32(struct wally_psbt *psbt,
                                 const struct ext_key *hdkey, uint32_t flags) {
  size_t signable = 0;
  for (size_t i = 0; i < psbt->num_inputs; i++)
    signable += psbt->inputs[i].keypaths.num_items ||
                psbt->inputs[i].taproot_leaf_paths.num_items;
  sign_calls++;
  if (signable > most_signable)
    most_signable = signable;
  return __real_wally_psbt_sign_bip32(psbt, hdkey, flags);
}

/* Inputs on one address all list the key each of them is signed with, so
 * signing them together would sign each once per input. */
static void test_psbt_sign_one_input_at_a_time(void) {
  registry_clear();
  bool registered =
      registry_add_from_string("leaf", TR_LEAF_OURS, STORAGE_FLASH, false);
  for (int taproot = 0; taproot <= 1; taproot++) {
    TEST(taproot ? "psbt_sign: taproot leaf inputs are signed one at a time"
                 : "psbt_sign: P2WPKH inputs are signed one at a time");
    const char *descs[] = {TR_LEAF_OURS, TR_LEAF_OURS, TR_LEAF_OURS};
    struct wally_psbt *psbt =
        taproot ? make_tr_psbt(descs, 3, 0, 0, WALLY_PSBT_VERSION_0)
                : make_reused_address_psbt();
    if (!psbt || !registered) {
      FAIL("fixture");
      wally_psbt_free(psbt);
      continue;
    }
    psbt_sign_policy_t policy = {0};
    psbt_sign_result_t res;
    sign_calls = most_signable = 0;
    size_t n = psbt_sign(psbt, false, policy, &res);
    bool complete = true;
    for (size_t i = 0; i < psbt->num_inputs; i++) {
      const struct wally_psbt_input *in = &psbt->inputs[i];
      complete =
          complete && (taproot ? in->taproot_leaf_signatures.num_items == 1 &&
                                     in->taproot_leaf_paths.num_items == 1
                               : in->signatures.num_items == 1 &&
                                     in->keypaths.num_items == 1);
    }
    if (n != psbt->num_inputs || res.signed_ok != psbt->num_inputs ||
        res.blocked)
      FAIL("every input should be signed");
    else if (!complete)
      FAIL("expected one signature and the key origin on every input");
    else if (sign_calls != psbt->num_inputs || most_signable != 1)
      FAIL("a signing call could reach another input");
    else
      PASS();
    wally_psbt_free(psbt);
  }
  registry_clear();
}

/* Input 1 is ours, at m/84'/0'/0'/0/1. Input 0 is on the same address. */
static struct wally_psbt *make_second_key_psbt(const uint8_t *fp0,
                                               struct ext_key **key_out) {
  uint8_t kp0[24] = {0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x80,
                     0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80,
                     0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
  uint8_t kp1[24], spk[22];
  size_t spk_len = 0;
  memcpy(kp1, kp0, sizeof(kp1));
  memcpy(kp0, fp0, BIP32_KEY_FINGERPRINT_LEN);
  if (!key_get_derived_key("m/84'/0'/0'/0/1", key_out) ||
      wally_witness_program_from_bytes((*key_out)->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, spk, sizeof(spk),
                                       &spk_len) != WALLY_OK)
    return NULL;
  return make_two_input_psbt(
      spk, spk_len, (*key_out)->pub_key, EC_PUBLIC_KEY_LEN, kp0, sizeof(kp0),
      spk, spk_len, (*key_out)->pub_key, EC_PUBLIC_KEY_LEN, kp1, sizeof(kp1));
}

static void test_psbt_sign_refused_input_without_utxo(void) {
  TEST("psbt_sign: a refused input with no utxo does not stop ours");
  const uint8_t foreign[BIP32_KEY_FINGERPRINT_LEN] = {0xde, 0xad, 0xbe, 0xef};
  struct ext_key *key = NULL;
  struct wally_psbt *psbt = make_second_key_psbt(foreign, &key);
  if (!psbt) {
    FAIL("fixture");
    bip32_key_free(key);
    return;
  }
  wally_psbt_input_set_witness_utxo(&psbt->inputs[0], NULL);
  psbt_sign_policy_t policy = {0};
  psbt_sign_result_t res;
  size_t n = psbt_sign(psbt, false, policy, &res);
  if (n != 1 || res.attempted != 1 || res.signed_ok != 1 ||
      psbt->inputs[1].signatures.num_items != 1)
    FAIL("our input was not signed");
  else if (psbt->inputs[0].signatures.num_items != 0)
    FAIL("the refused input was signed");
  else if (res.blocked)
    FAIL("an input nothing could sign was reported as refused a signature");
  else
    PASS();
  wally_psbt_free(psbt);
  bip32_key_free(key);
}

/* Both inputs are cleared, but input 1 also lists the key of input 0, which is
 * not in its script. */
static void test_psbt_sign_ignores_other_listed_keys(void) {
  TEST("psbt_sign: an input is not signed with another input's key");
  const uint8_t ours[BIP32_KEY_FINGERPRINT_LEN] = {0};
  struct ext_key *key = NULL, *first = NULL;
  struct wally_psbt *psbt = make_second_key_psbt(ours, &key);
  struct wally_tx_output *utxo = NULL;
  if (!psbt || !key_get_derived_key("m/84'/0'/0'/0/0", &first) ||
      wally_tx_output_init_alloc(100000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                                 &utxo) != WALLY_OK) {
    FAIL("fixture");
  } else {
    const uint32_t path[] = {0x80000054, 0x80000000, 0x80000000, 0, 0};
    wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
    wally_map_clear(&psbt->inputs[0].keypaths);
    for (size_t i = 0; i < 2; i++)
      wally_psbt_add_input_keypath(psbt, (uint32_t)i, first->pub_key,
                                   EC_PUBLIC_KEY_LEN, ours, sizeof(ours), path,
                                   5);
    psbt_sign_policy_t policy = {0};
    psbt_sign_result_t res;
    size_t n = psbt_sign(psbt, false, policy, &res);
    size_t idx = 0;
    if (n != 2 || res.signed_ok != 2)
      FAIL("both inputs should be signed");
    else if (psbt->inputs[1].signatures.num_items != 1 ||
             wally_map_find(&psbt->inputs[1].signatures, key->pub_key,
                            EC_PUBLIC_KEY_LEN, &idx) != WALLY_OK ||
             !idx)
      FAIL("input 1 should hold the signature of its own key only");
    else
      PASS();
  }
  wally_tx_output_free(utxo);
  wally_psbt_free(psbt);
  bip32_key_free(first);
  bip32_key_free(key);
}

/* ------------------------------------------------------------------ */

/* Register desc_str and regenerate its scripts into *out.
 * Returns NULL on success, or the name of the failing step. */
static const char *regen_registry_scripts(const char *desc_str,
                                          uint32_t multi_index,
                                          uint32_t child_num,
                                          expected_scripts_t *out) {
  registry_clear();
  if (!registry_add_from_string("t", desc_str, STORAGE_FLASH, false))
    return "registry_add_from_string";
  const registry_entry_t *e = registry_find_by_id("t");
  if (!e)
    return "entry not found";

  claim_t claim = {0};
  claim.kind = CLAIM_REGISTRY;
  claim.registry.entry = e;
  claim.registry.multi_index = multi_index;
  claim.registry.child_num = child_num;

  if (!claim_regenerate(&claim, NULL, out))
    return "claim_regenerate returned false";
  return NULL;
}

static void test_registry_claim(const char *test_name, const char *desc_str,
                                uint32_t multi_index, uint32_t child_num,
                                const uint8_t *ref_spk, size_t ref_spk_len,
                                const uint8_t *ref_redeem,
                                size_t ref_redeem_len,
                                const uint8_t *ref_witness,
                                size_t ref_witness_len) {
  TEST(test_name);
  expected_scripts_t out = {0};
  const char *err =
      regen_registry_scripts(desc_str, multi_index, child_num, &out);
  if (err) {
    FAIL(err);
    return;
  }

  if (out.spk_len != ref_spk_len) {
    FAIL("spk_len mismatch");
    return;
  }
  if (memcmp(out.spk, ref_spk, ref_spk_len) != 0) {
    FAIL("spk bytes mismatch");
    return;
  }
  if (out.redeem_len != ref_redeem_len) {
    FAIL("redeem_len mismatch");
    return;
  }
  if (ref_redeem_len > 0 &&
      memcmp(out.redeem, ref_redeem, ref_redeem_len) != 0) {
    FAIL("redeem mismatch");
    return;
  }
  if (out.witness_len != ref_witness_len) {
    FAIL("witness_len mismatch");
    return;
  }
  if (ref_witness_len > 0 &&
      memcmp(out.witness, ref_witness, ref_witness_len) != 0) {
    FAIL("witness mismatch");
    return;
  }
  PASS();
}

/* Counts libwally script generations, to pin how much work a claim costs. */
static size_t to_script_calls;
int __real_wally_descriptor_to_script(const struct wally_descriptor *desc,
                                      uint32_t depth, uint32_t index,
                                      uint32_t variant, uint32_t multi_index,
                                      uint32_t child_num, uint32_t flags,
                                      unsigned char *bytes_out, size_t len,
                                      size_t *written);
int __wrap_wally_descriptor_to_script(const struct wally_descriptor *desc,
                                      uint32_t depth, uint32_t index,
                                      uint32_t variant, uint32_t multi_index,
                                      uint32_t child_num, uint32_t flags,
                                      unsigned char *bytes_out, size_t len,
                                      size_t *written) {
  to_script_calls++;
  return __real_wally_descriptor_to_script(desc, depth, index, variant,
                                           multi_index, child_num, flags,
                                           bytes_out, len, written);
}

/* A claim is one generation of the innermost script, hashed locally into
 * each wrapper; the result must be the scriptPubKey libwally builds itself. */
static void test_claim_local_wrap(void) {
  static const char *const descs[] = {
      "wsh(sortedmulti(2,[00000000/48'/0'/0'/2']" XPUB_84 "/<0;1>/*,"
      "[11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*))",
      "sh(multi(1,[00000000/48'/0'/0'/1']" XPUB_84 "/<0;1>/*,"
      "[11111111/48'/0'/0'/1']" XPUB_86 "/<0;1>/*))",
      "sh(wsh(sortedmulti(1,[00000000/48'/0'/0'/1']" XPUB_84 "/<0;1>/*,"
      "[11111111/48'/0'/0'/1']" XPUB_86 "/<0;1>/*)))",
      "wsh(or_d(pk([00000000/48'/0'/0'/2']" XPUB_84 "/<0;1>/*),"
      "and_v(v:pkh([11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*),older(144))))",
  };
  for (size_t i = 0; i < sizeof(descs) / sizeof(descs[0]); i++) {
    char name[64];
    snprintf(name, sizeof(name), "claim: local wrap matches libwally (%zu)", i);
    TEST(name);
    expected_scripts_t out = {0};
    uint8_t ref[PSBT_MAX_INNER_SCRIPT_LEN];
    size_t ref_len = 0;
    registry_clear();
    bool added = registry_add_from_string("t", descs[i], STORAGE_FLASH, false);
    const registry_entry_t *e = registry_find_by_id("t");
    claim_t claim = {
        .kind = CLAIM_REGISTRY,
        .registry = {.entry = e, .multi_index = 1, .child_num = 7}};
    to_script_calls = 0;
    bool regenerated = added && e && claim_regenerate(&claim, NULL, &out);
    size_t calls = to_script_calls;
    if (!regenerated)
      FAIL("claim_regenerate failed");
    else if (wally_descriptor_to_script(e->desc, 0, 0, 0, 1, 7, 0, ref,
                                        sizeof(ref), &ref_len) != WALLY_OK ||
             ref_len != out.spk_len || memcmp(ref, out.spk, ref_len) != 0)
      FAIL("scriptPubKey differs from libwally's");
    else if (calls != 1)
      FAIL("expected a single generation per claim");
    else
      PASS();
  }
  registry_clear();
}

/* A P2TR scriptPubKey cannot come from a wsh() entry: no script is generated
 * to find that out. */
static void test_claim_shape_prefilter(void) {
  TEST("claim: a P2TR output never generates a wsh() entry's scripts");
  registry_clear();
  if (!registry_add_from_string("w",
                                "wsh(sortedmulti(2,[00000000/87'/0'/0']" XPUB_84
                                "/<0;1>/*,"
                                "[11111111/87'/0'/0']" XPUB_86 "/<0;1>/*))",
                                STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }
  const char *descs[] = {"tr([00000000/87'/0'/0']" XPUB_86 "/<0;1>/*)"};
  struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 0, WALLY_PSBT_VERSION_0);
  to_script_calls = 0;
  input_ownership_t r = {0};
  if (psbt)
    r = psbt_classify_input(psbt, 0, false);
  if (!psbt)
    FAIL("fixture");
  else if (to_script_calls != 0)
    FAIL("the wsh() entry's scripts were generated");
  else if (r.ownership == PSBT_OWNERSHIP_OWNED_SAFE)
    FAIL("a wsh() entry cannot claim a P2TR input");
  else
    PASS();
  wally_psbt_free(psbt);
  registry_clear();
}

/* Counts private derivations made outside key.c. */
static size_t derivations;
bool __real_key_get_derived_key_components(const uint32_t *path,
                                           size_t path_depth,
                                           struct ext_key **key_out);
bool __wrap_key_get_derived_key_components(const uint32_t *path,
                                           size_t path_depth,
                                           struct ext_key **key_out) {
  derivations++;
  return __real_key_get_derived_key_components(path, path_depth, key_out);
}

static void test_classify_derives_once(void) {
  static const struct {
    const char *name;
    struct wally_psbt *(*make)(void);
    bool output;
    psbt_ownership_t ownership;
  } cases[] = {
      {"classify: an OWNED_SAFE input costs one derivation", make_safe_psbt,
       false, PSBT_OWNERSHIP_OWNED_SAFE},
      {"classify: an OWNED_UNSAFE input costs one derivation", make_unsafe_psbt,
       false, PSBT_OWNERSHIP_OWNED_UNSAFE},
      {"classify: an EXPECTED_OWNED input costs one derivation",
       make_expected_owned_psbt, false, PSBT_OWNERSHIP_EXPECTED_OWNED},
      {"classify: an OWNED_SAFE output costs one derivation",
       make_owned_output_psbt, true, PSBT_OWNERSHIP_OWNED_SAFE},
  };
  registry_clear();
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    TEST(cases[i].name);
    struct wally_psbt *psbt = cases[i].make();
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    derivations = 0;
    psbt_ownership_t ownership =
        cases[i].output ? psbt_classify_output(psbt, 0, false).ownership
                        : psbt_classify_input(psbt, 0, false).ownership;
    if (ownership != cases[i].ownership)
      FAIL("wrong ownership");
    else if (derivations != 1)
      FAIL("the key at the keypath was derived again");
    else
      PASS();
    wally_psbt_free(psbt);
  }
}

/* Keypaths that claim our fingerprint but list another key cannot be signed
 * for, so they cost no claim attempt: a PSBT padded with them must not
 * multiply derivations and script generations. */
static void test_bogus_keypaths_cost_nothing(void) {
  registry_clear();
  if (!registry_add_from_string("t", WSH_REGISTRY_DESC, STORAGE_FLASH, false) ||
      !registry_add_from_string("tr",
                                "tr([00000000/87'/0'/0']" XPUB_86 "/<0;1>/*)",
                                STORAGE_FLASH, false)) {
    TEST("bogus keypaths: setup");
    FAIL("registry_add_from_string");
    return;
  }
  for (int with_genuine = 0; with_genuine <= 1; with_genuine++) {
    TEST(with_genuine ? "bogus keypaths next to the genuine one: OWNED_SAFE"
                      : "40 bogus keypaths: no script generated");
    struct wally_psbt *psbt =
        make_wsh_registry_psbt(REF_WSH_SPK, sizeof(REF_WSH_SPK),
                               REF_WSH_WITNESS, sizeof(REF_WSH_WITNESS));
    if (!psbt) {
      FAIL("fixture");
      continue;
    }
    if (!with_genuine)
      wally_map_clear(&psbt->inputs[0].keypaths);
    for (uint32_t k = 0; k < 40; k++) {
      /* Path .../0/k, but the key at .../1/k. */
      const uint32_t listed[] = {0x80000030, 0x80000000, 0x80000000,
                                 0x80000002, 0,          k};
      const uint32_t real[] = {0x80000030, 0x80000000, 0x80000000,
                               0x80000002, 1,          k};
      const unsigned char fp[4] = {0};
      struct ext_key *other = NULL;
      if (key_get_derived_key_components(real, 6, &other)) {
        wally_psbt_add_input_keypath(psbt, 0, other->pub_key, EC_PUBLIC_KEY_LEN,
                                     fp, sizeof(fp), listed, 6);
        bip32_key_free(other);
      }
    }
    to_script_calls = 0;
    input_ownership_t r = psbt_classify_input(psbt, 0, false);
    if (with_genuine ? r.ownership != PSBT_OWNERSHIP_OWNED_SAFE
                     : (r.ownership != PSBT_OWNERSHIP_EXPECTED_OWNED ||
                        to_script_calls != 0))
      FAIL(with_genuine ? "the genuine keypath no longer claims"
                        : "bogus keypaths were tried as claims");
    else
      PASS();
    wally_psbt_free(psbt);
  }

  TEST("bogus taproot keypaths: no script generated");
  const char *descs[] = {"tr([00000000/87'/0'/0']" XPUB_86 "/<0;1>/*)"};
  struct wally_psbt *psbt = make_tr_psbt(descs, 1, 0, 0, WALLY_PSBT_VERSION_0);
  if (!psbt) {
    FAIL("fixture");
  } else {
    wally_map_clear(&psbt->inputs[0].taproot_leaf_paths);
    wally_map_clear(&psbt->inputs[0].taproot_leaf_hashes);
    for (uint32_t k = 0; k < 40; k++) {
      const uint32_t listed[] = {0x80000057, 0x80000000, 0x80000000, 0, k};
      const uint32_t real[] = {0x80000057, 0x80000000, 0x80000000, 1, k};
      const unsigned char fp[4] = {0};
      struct ext_key *other = NULL;
      if (key_get_derived_key_components(real, 5, &other)) {
        wally_psbt_add_input_taproot_keypath(psbt, 0, 0, other->pub_key + 1,
                                             EC_XONLY_PUBLIC_KEY_LEN, NULL, 0,
                                             fp, sizeof(fp), listed, 5);
        bip32_key_free(other);
      }
    }
    to_script_calls = 0;
    input_ownership_t r = psbt_classify_input(psbt, 0, false);
    if (r.ownership == PSBT_OWNERSHIP_OWNED_SAFE || to_script_calls != 0)
      FAIL("bogus taproot keypaths were tried as claims");
    else
      PASS();
    wally_psbt_free(psbt);
  }
  registry_clear();
}

/* Golden scriptPubKeys computed independently of libwally (BIP341 by hand),
 * not captured from a libwally run: they catch a wrong tweak or leaf hash in
 * the code that builds receive addresses. Origins do not affect scripts. */
#define GOLDEN_NUMS                                                            \
  "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
#define GOLDEN_K84 "[00000000/84'/0'/0']" XPUB_84 "/<0;1>/*"
#define GOLDEN_K86 "[00000000/86'/0'/0']" XPUB_86 "/<0;1>/*"

static void test_golden_spk(const char *name, const char *desc,
                            uint32_t multi_index, uint32_t child_num,
                            const char *spk_hex) {
  uint8_t want[34];
  size_t want_len = 0;
  expected_scripts_t out = {0};
  if (wally_hex_to_bytes(spk_hex, want, sizeof(want), &want_len) != WALLY_OK) {
    TEST(name);
    FAIL("bad reference hex");
    return;
  }
  TEST(name);
  const char *err = regen_registry_scripts(desc, multi_index, child_num, &out);
  if (err)
    FAIL(err);
  else if (out.spk_len != want_len || memcmp(out.spk, want, want_len) != 0)
    FAIL("scriptPubKey differs from the independent value");
  else
    PASS();
}

static void test_golden_taproot_vectors(void) {
  const char *tree =
      "tr(" GOLDEN_NUMS ",{pk(" GOLDEN_K84 "),pk(" GOLDEN_K86 ")})";
  test_golden_spk("golden: tr(NUMS,{pk,pk}) receive 0", tree, 0, 0,
                  "512076134a01924170a8367a71bb2a41b567b5785d8b5be34c4cbc7bca2"
                  "b0abc6db3");
  test_golden_spk("golden: tr(NUMS,{pk,pk}) receive 1", tree, 0, 1,
                  "51206a0df9393b4d618fe3441b0d4342020c677b0f29a5567c02fd3157e"
                  "30cd74d0e");
  test_golden_spk(
      "golden: tr(NUMS,multi_a(2,...)) receive 1",
      "tr(" GOLDEN_NUMS ",multi_a(2," GOLDEN_K84 "," GOLDEN_K86 "))", 0, 1,
      "51209d35535e8a054a170d3fce7c7fe26649b500bfcc168cf57a655028716d4055e1");
  test_golden_spk(
      "golden: tr(NUMS,sortedmulti_a(2,...)) receive 1",
      "tr(" GOLDEN_NUMS ",sortedmulti_a(2," GOLDEN_K84 "," GOLDEN_K86 "))", 0,
      1,
      "5120adbd03c553f26e7cc2e84f8aeec66043eeefe406d9e55a252bf5d891e310e4e6");
  test_golden_spk(
      "golden: tr(NUMS,{and_v(v:pk,older(144)),pk}) receive 0",
      "tr(" GOLDEN_NUMS ",{and_v(v:pk(" GOLDEN_K84
      "),older(144)),pk(" GOLDEN_K86 ")})",
      0, 0,
      "5120540a6ecccac18ed07d0114c39a24e28a9ff102fac60974379cbd411d4c40215a");
  registry_clear();
}

/* sortedmulti witness script size: 3 + 34 * num_keys. 15 keys (513 bytes) is
 * libwally's generation maximum: CHECKMULTISIG is capped at 15 keys and
 * sh()/wsh() inner scripts at 520 bytes (PSBT_MAX_INNER_SCRIPT_LEN). */
#define MS_15_KEYS                                                             \
  "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"                                    \
  "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*,"                                    \
  "[22222222/48'/0'/0'/2']" XPUB_84 "/1/*,"                                    \
  "[33333333/48'/0'/0'/2']" XPUB_86 "/1/*,"                                    \
  "[44444444/48'/0'/0'/2']" XPUB_84 "/2/*,"                                    \
  "[55555555/48'/0'/0'/2']" XPUB_86 "/2/*,"                                    \
  "[66666666/48'/0'/0'/2']" XPUB_84 "/3/*,"                                    \
  "[77777777/48'/0'/0'/2']" XPUB_86 "/3/*,"                                    \
  "[88888888/48'/0'/0'/2']" XPUB_84 "/4/*,"                                    \
  "[99999999/48'/0'/0'/2']" XPUB_86 "/4/*,"                                    \
  "[aaaaaaaa/48'/0'/0'/2']" XPUB_84 "/5/*,"                                    \
  "[bbbbbbbb/48'/0'/0'/2']" XPUB_86 "/5/*,"                                    \
  "[cccccccc/48'/0'/0'/2']" XPUB_84 "/6/*,"                                    \
  "[dddddddd/48'/0'/0'/2']" XPUB_86 "/6/*,"                                    \
  "[eeeeeeee/48'/0'/0'/2']" XPUB_84 "/7/*"

static void test_registry_claim_wsh_witness_size(const char *test_name,
                                                 const char *desc_str,
                                                 size_t expected_witness_len) {
  TEST(test_name);
  expected_scripts_t out = {0};
  const char *err = regen_registry_scripts(desc_str, 0, 0, &out);
  if (err) {
    FAIL(err);
    return;
  }
  if (out.witness_len != expected_witness_len) {
    FAIL("witness_len mismatch");
    return;
  }
  PASS();
}

static void test_registry_claim_oversize_wsh_fails(void) {
  TEST("wsh(sortedmulti 8-of-16): regeneration fails cleanly");
  /* 16 keys parse (libwally allows up to 20) but cannot generate; descriptor
   * validation rejects these at load time (VALIDATION_UNSUPPORTED_SCRIPT). */
  const char *desc = "wsh(sortedmulti(8," MS_15_KEYS
                     ",[ffffffff/48'/0'/0'/2']" XPUB_86 "/7/*))";
  expected_scripts_t out = {0};
  const char *err = regen_registry_scripts(desc, 0, 0, &out);
  if (!err) {
    FAIL("expected claim_regenerate to fail");
    return;
  }
  if (strcmp(err, "claim_regenerate returned false") != 0) {
    FAIL(err);
    return;
  }
  PASS();
}

/* ------------------------------------------------------------------ */

/* ================================================================
 * Pre-review gate order
 * ================================================================ */

/* Two inputs (60000 and 50000 sats, witness_utxo of `spk0` and P2WPKH) paying
 * 100000 to one P2WPKH output. */
static struct wally_psbt *make_gate_psbt(const uint8_t *spk0, size_t spk0_len) {
  struct wally_tx *tx = NULL;
  if (wally_tx_init_alloc(2, 0, 2, 1, &tx) != WALLY_OK)
    return NULL;
  uint8_t txid[32] = {0xbb};
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_input(tx, txid, sizeof(txid), 1, 0xffffffff, NULL, 0, NULL,
                         0);
  wally_tx_add_raw_output(tx, 100000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                          0);
  struct wally_psbt *psbt = NULL;
  int ret = wally_psbt_from_tx(tx, 0, 0, &psbt);
  wally_tx_free(tx);
  if (ret != WALLY_OK)
    return NULL;

  struct wally_tx_output *utxo = NULL;
  wally_tx_output_init_alloc(60000, spk0, spk0_len, &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 0, utxo);
  wally_tx_output_free(utxo);
  wally_tx_output_init_alloc(50000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                             &utxo);
  wally_psbt_set_input_witness_utxo(psbt, 1, utxo);
  wally_tx_output_free(utxo);
  return psbt;
}

static void gate_add_output(struct wally_psbt *psbt, uint64_t satoshi,
                            const uint8_t *spk, size_t spk_len) {
  struct wally_tx_output out = {0};
  out.satoshi = satoshi;
  out.script = (unsigned char *)spk;
  out.script_len = spk_len;
  wally_psbt_add_tx_output_at(psbt, (uint32_t)psbt->num_outputs, 0, &out);
}

typedef struct {
  input_ownership_t inputs[3];
  output_ownership_t outputs[3];
  psbt_gate_settings_t settings;
} gate_case_t;

static void gate_case_init(gate_case_t *c) {
  memset(c, 0, sizeof(*c));
  for (size_t i = 0; i < 3; i++) {
    c->inputs[i].ownership = PSBT_OWNERSHIP_OWNED_SAFE;
    c->outputs[i].ownership = PSBT_OWNERSHIP_EXTERNAL;
  }
}

static psbt_gate_t gate_run(struct wally_psbt *psbt, const gate_case_t *c,
                            psbt_gate_report_t *report) {
  psbt_owners_t owners = {.inputs = (input_ownership_t *)c->inputs,
                          .outputs = (output_ownership_t *)c->outputs,
                          .num_inputs = psbt->num_inputs,
                          .num_outputs = psbt->num_outputs};
  psbt_audit_input_amounts(psbt, &owners.amounts, NULL);
  return psbt_gate_check(psbt, &owners, &c->settings, report);
}

static void test_gate_order(void) {
  TEST("psbt_gate_check: each gate fires in order, the first one reported");

  struct wally_psbt *psbt =
      make_gate_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  if (!psbt) {
    FAIL("make_gate_psbt");
    return;
  }
  gate_case_t c;
  psbt_gate_report_t r;
  const char *err = NULL;

  gate_case_init(&c);
  if (gate_run(psbt, &c, &r) != PSBT_GATE_ALLOW)
    err = "a clean PSBT should pass";

  /* Each lower gate is armed with every one above it, then the one above is
   * cleared: partial < permissive < expected-owned. */
  gate_case_init(&c);
  c.inputs[1].ownership = PSBT_OWNERSHIP_EXTERNAL;
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_PARTIAL ||
               r.external_count != 1 || r.external_inputs[0] != 1))
    err = "an external input should need partial signing";
  c.settings.partial = true;
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_ALLOW)
    err = "partial signing should lift the external input";

  gate_case_init(&c);
  c.inputs[0].ownership = PSBT_OWNERSHIP_OWNED_UNSAFE;
  c.inputs[1].ownership = PSBT_OWNERSHIP_EXTERNAL;
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_PERMISSIVE ||
               !r.flagged_is_input || r.flagged_index != 0))
    err = "permissive should outrank partial and name input 0";
  c.settings.permissive = true;
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_PARTIAL)
    err = "with permissive on, partial should fire next";

  gate_case_init(&c);
  c.inputs[0].ownership = PSBT_OWNERSHIP_OWNED_UNSAFE;
  c.outputs[0].ownership = PSBT_OWNERSHIP_EXPECTED_OWNED;
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_EXPECTED_OWNED ||
               r.flagged_is_input || r.flagged_index != 0))
    err = "expected-owned should outrank permissive and name output 0";
  c.settings.expected_owned = true;
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_PERMISSIVE)
    err = "with expected-owned on, permissive should fire next";

  /* Every input external: nothing else is worth reporting. */
  gate_case_init(&c);
  c.inputs[0].ownership = PSBT_OWNERSHIP_EXTERNAL;
  c.inputs[1].ownership = PSBT_OWNERSHIP_EXTERNAL;
  wally_psbt_set_input_sighash(psbt, 0, WALLY_SIGHASH_NONE);
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_NOTHING_SIGNABLE)
    err = "no signable input should be reported first";

  gate_case_init(&c);
  c.outputs[0].ownership = PSBT_OWNERSHIP_EXPECTED_OWNED;
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_UNSUPPORTED_SIGHASH ||
               r.sighash.first_unsupported != 0))
    err = "an unsupported sighash should outrank expected-owned";
  wally_psbt_set_input_sighash(psbt, 0, 0);

  /* Outputs above inputs, then an input whose amounts disagree. */
  gate_add_output(psbt, 20000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_IMPOSSIBLE_FEE ||
               r.amounts.total != 110000 || r.total_output != 120000))
    err = "a negative fee should outrank expected-owned";

  struct wally_tx *forged = NULL;
  wally_tx_init_alloc(2, 0, 1, 1, &forged);
  uint8_t funding_txid[32] = {0xcc};
  wally_tx_add_raw_input(forged, funding_txid, sizeof(funding_txid), 0,
                         0xffffffff, NULL, 0, NULL, 0);
  wally_tx_add_raw_output(forged, 1000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH),
                          0);
  set_unchecked_utxo(psbt, 1, forged);
  wally_tx_free(forged);
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_INVALID_AMOUNT ||
               r.amounts.first_invalid != 1))
    err = "a contradicted amount should outrank the negative fee";

  wally_psbt_set_input_sighash(psbt, 0, WALLY_SIGHASH_SINGLE);
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_UNSUPPORTED_SIGHASH)
    err = "an unsupported sighash should outrank a contradicted amount";

  uint8_t long_script[PSBT_MAX_SHOWN_SCRIPT_LEN + 1];
  memset(long_script, 0x51, sizeof(long_script));
  gate_add_output(psbt, 0, long_script, sizeof(long_script));
  if (!err && (gate_run(psbt, &c, &r) != PSBT_GATE_UNSHOWABLE_OUTPUT ||
               r.unshowable_index != 2 ||
               r.unshowable_script_len != sizeof(long_script)))
    err = "an unshowable output should outrank an unsupported sighash";

  if (!err && wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK)
    err = "could not convert the fixture to v2";
  if (!err) {
    psbt->outputs[0].amount = UINT64_MAX;
    if (gate_run(psbt, &c, &r) != PSBT_GATE_UNBUILDABLE_TX)
      err = "an unbuildable transaction should outrank an unshowable output";
  }

  if (err)
    FAIL(err);
  else
    PASS();
  wally_psbt_free(psbt);
}

static void test_gate_total_output(void) {
  TEST("psbt_gate_check: totals the outputs at either PSBT version");

  struct wally_psbt *psbt =
      make_gate_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  if (!psbt) {
    FAIL("make_gate_psbt");
    return;
  }
  gate_add_output(psbt, 5000, REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  gate_case_t c;
  gate_case_init(&c);
  psbt_gate_report_t r;

  if (gate_run(psbt, &c, &r) != PSBT_GATE_ALLOW || r.total_output != 105000)
    FAIL("wrong v0 total");
  else if (wally_psbt_set_version(psbt, 0, WALLY_PSBT_VERSION_2) != WALLY_OK)
    FAIL("could not convert the fixture to v2");
  else if (gate_run(psbt, &c, &r) != PSBT_GATE_ALLOW ||
           r.total_output != 105000)
    FAIL("v2 total should match v0");
  else
    PASS();
  wally_psbt_free(psbt);
}

/* Whichever allocation fails, an output too long to show is never let through
 * to the review. */
static void test_gate_unshowable_output_out_of_memory(uint32_t version) {
  char name[96];
  snprintf(name, sizeof(name),
           "psbt_gate_check v%u: an unshowable output is refused when memory "
           "runs out",
           (unsigned)version);
  TEST(name);

  struct wally_psbt *psbt =
      make_gate_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  if (!psbt) {
    FAIL("make_gate_psbt");
    return;
  }
  if (wally_psbt_set_version(psbt, 0, version) != WALLY_OK) {
    FAIL("set_version");
    wally_psbt_free(psbt);
    return;
  }
  uint8_t long_script[PSBT_MAX_SHOWN_SCRIPT_LEN + 1];
  memset(long_script, 0x51, sizeof(long_script));
  gate_add_output(psbt, 0, long_script, sizeof(long_script));

  gate_case_t c;
  gate_case_init(&c);
  psbt_gate_report_t r;
  psbt_gate_t gate = PSBT_GATE_ALLOW;
  int failures = 0;
  bool allowed = false, failed = true;
  while (failed) {
    fail_malloc_at = failures;
    gate = gate_run(psbt, &c, &r);
    failed = fail_malloc_at < 0;
    fail_malloc_at = -1;
    failures += failed;
    allowed = allowed || gate == PSBT_GATE_ALLOW;
  }

  if (!failures)
    FAIL("no allocation was made to fail");
  else if (allowed)
    FAIL("a failed allocation let the output through");
  else if (gate != PSBT_GATE_UNSHOWABLE_OUTPUT)
    FAIL("expected PSBT_GATE_UNSHOWABLE_OUTPUT with memory available");
  else
    PASS();
  wally_psbt_free(psbt);
}

static void test_gate_taproot_missing_amount(void) {
  TEST("psbt_gate_check: a taproot input refuses a missing amount before the "
       "settings gates");

  struct wally_psbt *psbt = make_gate_psbt(REF_SPK_P2TR, sizeof(REF_SPK_P2TR));
  struct wally_psbt *segwit =
      make_gate_psbt(REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH));
  if (!psbt || !segwit) {
    FAIL("make_gate_psbt");
    wally_psbt_free(psbt);
    wally_psbt_free(segwit);
    return;
  }
  wally_psbt_set_input_witness_utxo(psbt, 1, NULL);
  wally_psbt_set_input_witness_utxo(segwit, 1, NULL);

  gate_case_t c;
  gate_case_init(&c);
  c.inputs[1].ownership = PSBT_OWNERSHIP_EXTERNAL;
  psbt_gate_report_t r;
  const char *err = NULL;
  if (gate_run(psbt, &c, &r) != PSBT_GATE_TAPROOT_MISSING_AMOUNT ||
      r.amounts.first_missing != 1)
    err = "taproot with a missing amount should outrank partial";
  else if (gate_run(segwit, &c, &r) != PSBT_GATE_PARTIAL)
    err = "a missing amount alone should not block a segwit v0 input";

  c.inputs[0].ownership = PSBT_OWNERSHIP_EXTERNAL;
  c.inputs[1].ownership = PSBT_OWNERSHIP_OWNED_SAFE;
  if (!err && gate_run(psbt, &c, &r) != PSBT_GATE_PARTIAL)
    err = "an external taproot input is not ours to sign";

  if (err)
    FAIL(err);
  else
    PASS();
  wally_psbt_free(psbt);
  wally_psbt_free(segwit);
}

/* ================================================================
 * BIP352 key gate: a coordinator that holds our exported scan key can list it
 * as one of ours in a wallet it spends alone (the Krux scan key co-signing
 * attack). Under m/352' only the spend key signs, whatever claim cleared the
 * input.
 * ================================================================ */

#define SCAN_KEY_PATH "m/352'/0'/0'/1'/0"
#define SPEND_KEY_PATH "m/352'/0'/0'/0'/0"

static const psbt_sign_policy_t PERMISSIVE = {.allow_unsafe = true,
                                              .allow_expected_owned = true};

/* A foreign co-signer's key: the secp256k1 generator */
static const uint8_t FOREIGN_PUBKEY[EC_PUBLIC_KEY_LEN] = {
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
    0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
    0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};

static bool own_key_at(const char *path, uint32_t *comps, size_t *depth,
                       unsigned char pub[EC_PUBLIC_KEY_LEN]) {
  struct ext_key *k = NULL;
  if (!bip32_path_parse(path, comps, depth, KEY_MAX_DERIVATION_DEPTH) ||
      !key_get_derived_key(path, &k))
    return false;
  memcpy(pub, k->pub_key, EC_PUBLIC_KEY_LEN);
  bip32_key_free(k);
  return true;
}

/* A 2-of-2 P2WSH input of our key at `path` and FOREIGN_PUBKEY, our key
 * listed under our fingerprint, as the PoC's malicious multisig. */
static struct wally_psbt *make_352_multisig_psbt(const char *path,
                                                 unsigned char *pub) {
  uint32_t comps[KEY_MAX_DERIVATION_DEPTH];
  size_t depth = 0;
  uint8_t witness[3 + 2 * (1 + EC_PUBLIC_KEY_LEN)], spk[34];
  size_t spk_len = 0;
  const unsigned char fp[4] = {0};
  if (!own_key_at(path, comps, &depth, pub))
    return NULL;
  size_t n = 0;
  witness[n++] = OP_2;
  witness[n++] = EC_PUBLIC_KEY_LEN;
  memcpy(witness + n, pub, EC_PUBLIC_KEY_LEN);
  n += EC_PUBLIC_KEY_LEN;
  witness[n++] = EC_PUBLIC_KEY_LEN;
  memcpy(witness + n, FOREIGN_PUBKEY, EC_PUBLIC_KEY_LEN);
  n += EC_PUBLIC_KEY_LEN;
  witness[n++] = OP_2;
  witness[n++] = OP_CHECKMULTISIG;
  if (wally_witness_program_from_bytes(witness, n, WALLY_SCRIPT_SHA256, spk,
                                       sizeof(spk), &spk_len) != WALLY_OK)
    return NULL;
  struct wally_psbt *psbt = make_test_psbt(spk, spk_len, NULL, 0, NULL, 0);
  if (!psbt)
    return NULL;
  wally_map_clear(&psbt->inputs[0].keypaths);
  if (wally_psbt_set_input_witness_script(psbt, 0, witness, n) != WALLY_OK ||
      wally_psbt_add_input_keypath(psbt, 0, pub, EC_PUBLIC_KEY_LEN, fp,
                                   sizeof(fp), comps, depth) != WALLY_OK) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt;
}

/* A P2TR key-path input whose internal key is our key at `path`, as the PoC's
 * taproot variant. */
static struct wally_psbt *make_352_taproot_psbt(const char *path) {
  uint32_t comps[KEY_MAX_DERIVATION_DEPTH];
  size_t depth = 0;
  unsigned char pub[EC_PUBLIC_KEY_LEN], tweaked[EC_PUBLIC_KEY_LEN];
  uint8_t spk[34];
  const unsigned char fp[4] = {0};
  if (!own_key_at(path, comps, &depth, pub) ||
      wally_ec_public_key_bip341_tweak(pub, sizeof(pub), NULL, 0, 0, tweaked,
                                       sizeof(tweaked)) != WALLY_OK)
    return NULL;
  spk[0] = OP_1;
  spk[1] = EC_XONLY_PUBLIC_KEY_LEN;
  memcpy(spk + 2, tweaked + 1, EC_XONLY_PUBLIC_KEY_LEN);
  struct wally_psbt *psbt = make_test_psbt(spk, sizeof(spk), NULL, 0, NULL, 0);
  if (!psbt)
    return NULL;
  wally_map_clear(&psbt->inputs[0].keypaths);
  if (wally_psbt_set_input_taproot_internal_key(
          psbt, 0, pub + 1, EC_XONLY_PUBLIC_KEY_LEN) != WALLY_OK ||
      wally_psbt_add_input_taproot_keypath(
          psbt, 0, 0, pub + 1, EC_XONLY_PUBLIC_KEY_LEN, NULL, 0, fp, sizeof(fp),
          comps, depth) != WALLY_OK) {
    wally_psbt_free(psbt);
    return NULL;
  }
  return psbt;
}

static bool signed_by(const struct wally_psbt *psbt, const unsigned char *pub) {
  size_t idx = 0;
  return wally_map_find(&psbt->inputs[0].signatures, pub, EC_PUBLIC_KEY_LEN,
                        &idx) == WALLY_OK &&
         idx != 0;
}

static void test_scan_key_multisig_not_signed(void) {
  unsigned char pub[EC_PUBLIC_KEY_LEN];

  TEST("bip352 gate: the scan key in a 2-of-2 multisig signs nothing");
  struct wally_psbt *psbt = make_352_multisig_psbt(SCAN_KEY_PATH, pub);
  psbt_sign_result_t res;
  if (!psbt)
    FAIL("fixture");
  else if (psbt_classify_input(psbt, 0, false).ownership ==
           PSBT_OWNERSHIP_EXTERNAL)
    FAIL("the policy should clear the input, leaving the key gate to refuse");
  else if (psbt_sign(psbt, false, PERMISSIVE, &res) != 0 ||
           res.signed_ok != 0 || signed_by(psbt, pub) ||
           psbt->inputs[0].signatures.num_items != 0)
    FAIL("signed with the scan key");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("bip352 gate: the spend key in a 2-of-2 multisig signs");
  psbt = make_352_multisig_psbt(SPEND_KEY_PATH, pub);
  if (!psbt)
    FAIL("fixture");
  else if (psbt_sign(psbt, false, PERMISSIVE, &res) != 1 ||
           !signed_by(psbt, pub))
    FAIL("expected a signature by the spend key");
  else
    PASS();
  wally_psbt_free(psbt);
}

static void test_scan_key_taproot_not_signed(void) {
  TEST("bip352 gate: the scan key as a taproot internal key signs nothing");
  struct wally_psbt *psbt = make_352_taproot_psbt(SCAN_KEY_PATH);
  if (!psbt)
    FAIL("fixture");
  else if (psbt_classify_input(psbt, 0, false).ownership ==
           PSBT_OWNERSHIP_EXTERNAL)
    FAIL("the policy should clear the input, leaving the key gate to refuse");
  else if (psbt_sign(psbt, false, PERMISSIVE, NULL) != 0 ||
           tap_key_sig_len(psbt, 0) != 0)
    FAIL("key-path signed with the scan key");
  else
    PASS();
  wally_psbt_free(psbt);

  TEST("bip352 gate: the spend key as a taproot internal key signs");
  psbt = make_352_taproot_psbt(SPEND_KEY_PATH);
  if (!psbt)
    FAIL("fixture");
  else if (psbt_sign(psbt, false, PERMISSIVE, NULL) != 1 ||
           tap_key_sig_len(psbt, 0) != 64)
    FAIL("expected a key-path signature by the spend key");
  else
    PASS();
  wally_psbt_free(psbt);
}

/* The registered-wallet form: a descriptor naming our scan branch xpub as a
 * key of ours clears the input as OWNED_SAFE, and still signs nothing. */
static void test_scan_key_registry_not_signed(void) {
  char *xpub = NULL, desc[512];
  registry_clear();
  TEST("bip352 gate: a registered wallet on the scan branch signs nothing");
  if (!key_get_xpub("m/352'/0'/0'/1'", &xpub)) {
    FAIL("key_get_xpub");
    return;
  }
  snprintf(desc, sizeof(desc),
           "wsh(multi(2,[00000000/352'/0'/0'/1']%s/<0;1>/*,"
           "[11111111/48'/0'/0'/2']" XPUB_86 "/<0;1>/*))",
           xpub);
  wally_free_string(xpub);
  if (!registry_add_from_string("scan", desc, STORAGE_FLASH, false)) {
    FAIL("registry_add_from_string");
    return;
  }
  const registry_entry_t *e = registry_find_by_id("scan");
  uint8_t spk[34], witness[PSBT_MAX_INNER_SCRIPT_LEN];
  size_t spk_len = 0, witness_len = 0;
  unsigned char pub[EC_PUBLIC_KEY_LEN];
  uint32_t comps[KEY_MAX_DERIVATION_DEPTH];
  size_t depth = 0;
  const unsigned char fp[4] = {0};
  struct wally_psbt *psbt = NULL;
  if (e &&
      wally_descriptor_to_script(e->desc, 1, 0, 0, 0, 3, 0, witness,
                                 sizeof(witness), &witness_len) == WALLY_OK &&
      witness_len <= sizeof(witness) &&
      wally_witness_program_from_bytes(witness, witness_len,
                                       WALLY_SCRIPT_SHA256, spk, sizeof(spk),
                                       &spk_len) == WALLY_OK &&
      own_key_at("m/352'/0'/0'/1'/0/3", comps, &depth, pub))
    psbt = make_test_psbt(spk, spk_len, NULL, 0, NULL, 0);
  if (psbt) {
    wally_map_clear(&psbt->inputs[0].keypaths);
    if (wally_psbt_set_input_witness_script(psbt, 0, witness, witness_len) !=
            WALLY_OK ||
        wally_psbt_add_input_keypath(psbt, 0, pub, sizeof(pub), fp, sizeof(fp),
                                     comps, depth) != WALLY_OK) {
      wally_psbt_free(psbt);
      psbt = NULL;
    }
  }
  psbt_sign_result_t res;
  if (!psbt)
    FAIL("fixture");
  else if (psbt_classify_input(psbt, 0, false).ownership !=
           PSBT_OWNERSHIP_OWNED_SAFE)
    FAIL("expected OWNED_SAFE");
  else if (psbt_sign(psbt, false, (psbt_sign_policy_t){0}, &res) != 0 ||
           res.signed_ok != 0 || psbt->inputs[0].signatures.num_items != 0)
    FAIL("signed with a scan branch key");
  else
    PASS();
  wally_psbt_free(psbt);
  registry_clear();
}

int main(void) {
  /* Set up libwally as the firmware does, hooks included. */
  if (!crypto_init()) {
    printf("ABORT: crypto_init failed\n");
    return 1;
  }
  printf("=== claim_regenerate whitelist tests ===\n\n");

  TEST("key_load_from_mnemonic");
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false)) {
    FAIL("failed to load mnemonic");
    printf("\n=== ABORT ===\n");
    return 1;
  }
  PASS();

  test_whitelist_claim("P2PKH spk+redeem", SS_SCRIPT_P2PKH, 44, REF_SPK_P2PKH,
                       sizeof(REF_SPK_P2PKH), false);
  test_whitelist_claim("P2SH-P2WPKH spk+redeem", SS_SCRIPT_P2SH_P2WPKH, 49,
                       REF_SPK_P2SH_P2WPKH, sizeof(REF_SPK_P2SH_P2WPKH), true);
  test_whitelist_claim("P2WPKH spk+redeem", SS_SCRIPT_P2WPKH, 84,
                       REF_SPK_P2WPKH, sizeof(REF_SPK_P2WPKH), false);
  test_whitelist_claim("P2TR spk+redeem", SS_SCRIPT_P2TR, 86, REF_SPK_P2TR,
                       sizeof(REF_SPK_P2TR), false);

  key_unload();

  printf("\n=== claim_regenerate registry tests ===\n\n");

  test_registry_claim("wsh(sortedmulti 2-of-2)",
                      "wsh(sortedmulti(2,"
                      "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
                      "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"
                      "))#6nfc46dh",
                      0, 0, REF_WSH_SPK, sizeof(REF_WSH_SPK), NULL, 0,
                      REF_WSH_WITNESS, sizeof(REF_WSH_WITNESS));

  test_registry_claim("sh(wsh(sortedmulti 2-of-2))",
                      "sh(wsh(sortedmulti(2,"
                      "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
                      "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"
                      ")))",
                      0, 0, REF_SHWSH_SPK, sizeof(REF_SHWSH_SPK), REF_WSH_SPK,
                      sizeof(REF_WSH_SPK), /* P2WSH redeem == WSH SPK */
                      REF_SHWSH_WITNESS, sizeof(REF_SHWSH_WITNESS));

  test_registry_claim("sh(multi(2-of-2))",
                      "sh(multi(2,"
                      "[00000000/48'/0'/0'/1']" XPUB_84 "/0/*,"
                      "[11111111/48'/0'/0'/1']" XPUB_86 "/0/*"
                      "))",
                      0, 0, REF_SHMU_SPK, sizeof(REF_SHMU_SPK), REF_SHMU_REDEEM,
                      sizeof(REF_SHMU_REDEEM), NULL, 0);

  test_registry_claim("tr([00000000/86'/0'/0']xpub/0/*)",
                      "tr([00000000/86'/0'/0']" XPUB_86 "/0/*)", 0, 0,
                      REF_TR_SPK, sizeof(REF_TR_SPK), NULL, 0, NULL, 0);

  test_registry_claim("wsh(or_d(pk(A),and_v(v:pkh(B),older(65535))))",
                      MS_REGISTRY_DESC, 0, 0, REF_MS_SPK, sizeof(REF_MS_SPK),
                      NULL, 0, REF_MS_WITNESS, sizeof(REF_MS_WITNESS));

  test_registry_claim("sh(wsh(pkh([00000000/49'/0'/0']xpub/0/*)))",
                      "sh(wsh(pkh([00000000/49'/0'/0']" XPUB_84 "/0/*)))", 0, 0,
                      REF_SHWSH_PKH_SPK, sizeof(REF_SHWSH_PKH_SPK),
                      REF_SHWSH_PKH_REDEEM, sizeof(REF_SHWSH_PKH_REDEEM),
                      REF_SHWSH_PKH_WITNESS, sizeof(REF_SHWSH_PKH_WITNESS));
  test_registry_claim_wsh_witness_size(
      "wsh(sortedmulti 5-of-8): 275-byte witness regenerates",
      "wsh(sortedmulti(5,"
      "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
      "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*,"
      "[22222222/48'/0'/0'/2']" XPUB_84 "/1/*,"
      "[33333333/48'/0'/0'/2']" XPUB_86 "/1/*,"
      "[44444444/48'/0'/0'/2']" XPUB_84 "/2/*,"
      "[55555555/48'/0'/0'/2']" XPUB_86 "/2/*,"
      "[66666666/48'/0'/0'/2']" XPUB_84 "/3/*,"
      "[77777777/48'/0'/0'/2']" XPUB_86 "/3/*"
      "))",
      275);
  test_registry_claim_wsh_witness_size(
      "wsh(sortedmulti 8-of-15): 513-byte witness regenerates (max)",
      "wsh(sortedmulti(8," MS_15_KEYS "))", 513);
  test_registry_claim_oversize_wsh_fails();
  test_golden_taproot_vectors();
  test_claim_local_wrap();

  printf("\n=== psbt_classify_input tests ===\n\n");

  TEST("key_load_from_mnemonic (for psbt_classify)");
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false)) {
    FAIL("failed to load mnemonic");
    printf("\n=== ABORT ===\n");
    return 1;
  }
  PASS();

  test_psbt_classify_fixture_a();
  test_psbt_classify_fixture_a_p2sh_p2wpkh();
  test_psbt_classify_fixture_a_testnet();
  test_psbt_classify_fixture_d();
  test_psbt_classify_fixture_e();
  test_psbt_classify_fixture_f();

  printf("\n=== psbt_classify_output tests ===\n\n");

  test_psbt_classify_fixture_b();
  test_psbt_classify_fixture_c();

  printf("\n=== psbt_classify adversarial tests ===\n\n");

  test_psbt_classify_adv_fp_mismatch();
  test_psbt_classify_adv_keypath_truncated();
  test_psbt_classify_adv_keypath_fp_only();
  test_psbt_classify_adv_mixed_script();
  test_psbt_classify_adv_registry_depth_mismatch();
  test_psbt_classify_adv_taproot_foreign_fp();
  test_detect_network_skips_unhardened_internal_key();
  test_psbt_classify_adv_testnet_flag_mismatch();

  printf("\n=== input amount provenance tests ===\n\n");

  test_amount_missing();
  test_amount_witness_only_asserted();
  test_amount_prev_tx_proven();
  test_amount_fabricated_prev_tx();
  test_amount_understated_witness_loses();
  test_amount_audit_mixed();
  test_fee_trust_by_input_count();
  test_fee_trust_taproot_signing();
  test_sign_refuses_invalid_amount();

  printf("\n=== sighash and fee tests ===\n\n");

  test_sighash_supported_set();
  test_sighash_audit_flags_input();
  test_sign_refuses_unsupported_sighash();
  test_fee_percent();
  test_output_destination();
  test_dust_threshold();

  printf("\n=== psbt_sign policy-gate tests ===\n\n");

  test_psbt_sign_gate_unsafe_blocked();
  test_psbt_sign_gate_unsafe_allowed();
  test_psbt_sign_gate_expected_blocked();
  test_psbt_sign_gate_external_always_skipped();
  test_psbt_classify_multi_input_mixed();
  test_overlong_keypaths_skipped();
  test_psbt_sign_taptree_signs_every_listed_key();
  test_psbt_sign_taptree_order_independent();
  test_psbt_sign_taptree_leaf_after_key_path();
  test_psbt_sign_denied_input_keeps_no_signature(false);
  test_psbt_sign_denied_input_keeps_no_signature(true);
  test_psbt_sign_one_input_at_a_time();
  test_psbt_sign_refused_input_without_utxo();
  test_psbt_sign_ignores_other_listed_keys();
  test_psbt_classify_registry_wsh_owned();
  test_psbt_classify_registry_wsh_tampered_witness();
  test_psbt_classify_registry_miniscript_owned();
  test_psbt_classify_registry_miniscript_tampered();
  test_registry_change_index_cap();
  test_claims_share_policy();
  test_registry_claim_tuple_position();
  test_sign_non_witness_utxo_only_segwit();
  test_scan_key_multisig_not_signed();
  test_scan_key_taproot_not_signed();
  test_scan_key_registry_not_signed();

  printf("\n=== taproot parse/sign tests ===\n\n");

  test_tr_bip86_input_owned();
  test_tr_keypath_denied_input();
  test_tr_change_output_owned();
  test_tr_script_path_denied_input();
  test_tr_key_path_verified();
  test_claim_shape_prefilter();
  test_classify_derives_once();
  test_bogus_keypaths_cost_nothing();
  test_restore_without_memory();
  test_known_answer_signatures();
  test_trim_keeps_taproot_signatures();

  printf("\n=== multi-key signing tests ===\n\n");

  if (!load_k48_xpub()) {
    TEST("load K xpub");
    FAIL("key_get_xpub");
  } else {
    test_sign_every_own_key_wsh();
    test_sign_every_own_key_tr();
  }
  test_psbt_sign_registry_recovery_keys(0);
  test_psbt_sign_registry_recovery_keys(1);
  test_psbt_classify_registry_other_chain_refused();

  printf("\n=== PSBTv2 tests ===\n\n");

  test_classify_output_psbt_v2();
  test_sign_clears_tx_modifiable();
  test_sign_counts_reused_address();
  test_tx_alloc_rejects_bad_amount();
  test_gate_order();
  test_gate_total_output();
  test_gate_unshowable_output_out_of_memory(WALLY_PSBT_VERSION_0);
  test_gate_unshowable_output_out_of_memory(WALLY_PSBT_VERSION_2);
  test_gate_taproot_missing_amount();
  test_trim_leaves_out_previous_transactions();
  test_trim_psbt_v2_in_place();
  test_trim_v0_keeps_signatures();
  test_trim_finalizes();

  printf("\n=== silent payment tests ===\n\n");

  test_silent_payment_classify();
  test_silent_payment_scan_key_not_ours();
  test_sign_silent_payment_input();
  test_sign_silent_payment_keeps_sighash_all();
  test_partial_signing_refuses_share_round();
  test_partial_signing_allows_share_round();
  test_partial_signing_own_inputs(false);
  test_partial_signing_own_inputs(true);
  test_partial_signing_no_own_input();
  test_permissive_signing_share_round(false);
  test_permissive_signing_share_round(true);
  test_expected_owned_signing_share_round(false);
  test_expected_owned_signing_share_round(true);

  key_unload();

  printf("\n=== Results: %d passed, %d failed ===\n", tests_passed,
         tests_failed);
  return tests_failed > 0 ? 1 : 0;
}
