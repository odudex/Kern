#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

#include "core/key.h"
#include "core/ss_whitelist.h"
#include "core/wallet.h"

wallet_network_t wallet_get_network(void) { return WALLET_NETWORK_MAINNET; }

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

/* BIP39 test mnemonic, empty passphrase, mainnet */
static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";

/* Reference scriptPubKey (25 bytes, P2PKH m/44'/0'/0'/0/0) */
static const uint8_t REF_SPK_P2PKH[] = {
    0x76, 0xa9, 0x14, 0xd9, 0x86, 0xed, 0x01, 0xb7, 0xa2,
    0x22, 0x25, 0xa7, 0x0e, 0xdb, 0xf2, 0xba, 0x7c, 0xfb,
    0x63, 0xa1, 0x5c, 0xb3, 0xaa, 0x88, 0xac};
static const char REF_ADDR_P2PKH[] = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA";

/* Reference scriptPubKey (23 bytes, P2SH-P2WPKH m/49'/0'/0'/0/0) */
static const uint8_t REF_SPK_P2SH_P2WPKH[] = {
    0xa9, 0x14, 0x3f, 0xb6, 0xe9, 0x58, 0x12, 0xe5, 0x7b, 0xb4, 0x69, 0x1f,
    0x9a, 0x4a, 0x62, 0x88, 0x62, 0xa6, 0x1a, 0x4f, 0x76, 0x9b, 0x87};
static const char REF_ADDR_P2SH_P2WPKH[] = "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf";

/* Reference scriptPubKey (22 bytes, P2WPKH m/84'/0'/0'/0/0) */
static const uint8_t REF_SPK_P2WPKH[] = {
    0x00, 0x14, 0xc0, 0xce, 0xbc, 0xd6, 0xc3, 0xd3, 0xca, 0x8c, 0x75,
    0xdc, 0x5e, 0xc6, 0x2e, 0xbe, 0x55, 0x33, 0x0e, 0xf9, 0x10, 0xe2};
static const char REF_ADDR_P2WPKH[] =
    "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

/* Reference scriptPubKey (34 bytes, P2TR m/86'/0'/0'/0/0) */
static const uint8_t REF_SPK_P2TR[] = {
    0x51, 0x20, 0xa6, 0x08, 0x69, 0xf0, 0xdb, 0xcf, 0x1d, 0xc6, 0x59, 0xc9,
    0xce, 0xcb, 0xaf, 0x80, 0x50, 0x13, 0x5e, 0xa9, 0xe8, 0xcd, 0xc4, 0x87,
    0x05, 0x3f, 0x1d, 0xc6, 0x88, 0x09, 0x49, 0xdc, 0x68, 0x4c};
static const char REF_ADDR_P2TR[] =
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

static void test_scriptpubkey(const char *name, ss_script_type_t script,
                              const uint8_t *ref_spk, size_t ref_len) {
  TEST(name);
  uint8_t spk[34];
  size_t spk_len = 0;
  ss_chain_t c;
  bool ok = ss_chain_open(script, 0, 0, false, &c) &&
            ss_chain_scriptpubkey(&c, 0, spk, &spk_len);
  ss_chain_close(&c);
  if (!ok) {
    FAIL("no scriptPubKey");
    return;
  }
  if (spk_len != ref_len) {
    FAIL("wrong scriptPubKey length");
    return;
  }
  if (memcmp(spk, ref_spk, ref_len) != 0) {
    FAIL("scriptPubKey bytes mismatch");
    return;
  }
  PASS();
}

static void test_address(const char *name, ss_script_type_t script,
                         const char *ref_addr) {
  TEST(name);
  char addr[SS_ADDRESS_MAX_LEN];
  ss_chain_t c;
  bool ok = ss_chain_open(script, 0, 0, false, &c) &&
            ss_chain_address(&c, 0, addr, sizeof(addr));
  ss_chain_close(&c);
  if (!ok) {
    FAIL("no address");
    return;
  }
  if (strcmp(addr, ref_addr) != 0) {
    char msg[128];
    snprintf(msg, sizeof(msg), "got '%s'", addr);
    FAIL(msg);
    return;
  }
  PASS();
}

/* The script at the full path, derived privately from the master. */
static bool full_path_scriptpubkey(uint32_t purpose, uint32_t chain,
                                   uint32_t index, uint8_t *out,
                                   size_t *out_len) {
  const uint32_t path[] = {BIP32_PATH_HARDENED | purpose, BIP32_PATH_HARDENED,
                           BIP32_PATH_HARDENED, chain, index};
  script_template_type_t type;
  struct ext_key *key = NULL;
  bool ok = script_template_for_purpose(purpose, &type) &&
            key_get_derived_key_components(path, 5, &key) &&
            script_template_from_pubkey(type, key->pub_key, EC_PUBLIC_KEY_LEN,
                                        out, out_len, NULL, NULL);
  bip32_key_free(key);
  return ok;
}

/* A chain held as a public key gives every index the same script as the full
 * private derivation does. */
static void test_chain_matches_full_derivation(void) {
  static const ss_script_type_t scripts[] = {
      SS_SCRIPT_P2PKH, SS_SCRIPT_P2SH_P2WPKH, SS_SCRIPT_P2WPKH, SS_SCRIPT_P2TR};
  static const uint32_t purposes[] = {44, 49, 84, 86};
  for (size_t s = 0; s < 4; s++) {
    for (uint32_t chain = 0; chain <= 1; chain++) {
      char name[64];
      snprintf(name, sizeof(name),
               "public chain = full path (script %zu, chain %u)", s,
               (unsigned)chain);
      TEST(name);
      ss_chain_t c;
      bool ok = ss_chain_open(scripts[s], 0, chain, false, &c);
      for (uint32_t i = 0; ok && i < 5; i++) {
        uint8_t a[34], b[34];
        size_t a_len = 0, b_len = 0;
        ok = ss_chain_scriptpubkey(&c, i, a, &a_len) &&
             full_path_scriptpubkey(purposes[s], chain, i, b, &b_len) &&
             a_len == b_len && memcmp(a, b, a_len) == 0;
      }
      ss_chain_close(&c);
      if (ok)
        PASS();
      else
        FAIL("differs from the full derivation");
    }
  }
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  printf("=== ss_whitelist regen tests ===\n\n");

  printf("--- Setup: loading test mnemonic ---\n");
  {
    TEST("key_load_from_mnemonic");
    if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false)) {
      FAIL("failed to load mnemonic");
      printf("\n=== ABORT: key load failed ===\n");
      return 1;
    }
    PASS();
  }

  printf("\n--- Group 1: scriptPubKey regeneration (account=0 chain=0 index=0) "
         "---\n");
  test_scriptpubkey("P2PKH spk", SS_SCRIPT_P2PKH, REF_SPK_P2PKH,
                    sizeof(REF_SPK_P2PKH));
  test_scriptpubkey("P2SH-P2WPKH spk", SS_SCRIPT_P2SH_P2WPKH,
                    REF_SPK_P2SH_P2WPKH, sizeof(REF_SPK_P2SH_P2WPKH));
  test_scriptpubkey("P2WPKH spk", SS_SCRIPT_P2WPKH, REF_SPK_P2WPKH,
                    sizeof(REF_SPK_P2WPKH));
  test_scriptpubkey("P2TR spk", SS_SCRIPT_P2TR, REF_SPK_P2TR,
                    sizeof(REF_SPK_P2TR));

  printf("\n--- Group 2: address derivation (account=0 chain=0 index=0) ---\n");
  test_address("P2PKH address", SS_SCRIPT_P2PKH, REF_ADDR_P2PKH);
  test_address("P2SH-P2WPKH address", SS_SCRIPT_P2SH_P2WPKH,
               REF_ADDR_P2SH_P2WPKH);
  test_address("P2WPKH address", SS_SCRIPT_P2WPKH, REF_ADDR_P2WPKH);
  test_address("P2TR address", SS_SCRIPT_P2TR, REF_ADDR_P2TR);

  printf("\n--- Group 3: address buffer overflow ---\n");
  {
    char tiny[5];
    TEST("P2WPKH rejected into tiny buffer");
    ss_chain_t c;
    if (ss_chain_open(SS_SCRIPT_P2WPKH, 0, 0, false, &c) &&
        !ss_chain_address(&c, 0, tiny, sizeof(tiny)))
      PASS();
    else
      FAIL("should reject when buffer is too small");
    ss_chain_close(&c);
  }

  test_chain_matches_full_derivation();
  key_unload();

  printf("\n=== Results: %d passed, %d failed ===\n", tests_passed,
         tests_failed);
  return tests_failed > 0 ? 1 : 0;
}
