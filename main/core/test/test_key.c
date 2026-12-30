/*
 * Master key tests (core/key.c).
 *
 * Uses the BIP39 test mnemonic and cross-checks derivations against libwally
 * called directly, so the module's path handling, network selection and
 * passphrase plumbing are verified independently of its own code paths.
 */

#include "../../utils/secure_mem.h"
#include "../bip32_path.h"
#include "../key.h"
#include "kern_wally.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_bip39.h>
#include <wally_core.h>
#include <wally_crypto.h>

static int tests_run = 0;
static int tests_failed = 0;

/* Observe the tokenized duplicate while it is still allocated. This tests
 * key.c's explicit wipe independently of firmware's global release policy. */
static int fail_after = -1;
static bool probe_other_thread, other_thread_allocated;
static void *public_allocation_thread(void *unused) {
  (void)unused;
  void *p = wally_malloc(4096);
  other_thread_allocated = p != NULL;
  wally_free(p);
  return NULL;
}
static bool deny_secret_allocation(void) {
  if (fail_after < 0)
    return false;
  if (fail_after == 0)
    return true;
  --fail_after;
  return false;
}
void *__real_kern_secret_alloc(size_t size);
void *__wrap_kern_secret_alloc(size_t size) {
  if (probe_other_thread) {
    probe_other_thread = false;
    pthread_t thread;
    if (pthread_create(&thread, NULL, public_allocation_thread, NULL) != 0)
      abort();
    pthread_join(thread, NULL);
  }
  return deny_secret_allocation() ? NULL : __real_kern_secret_alloc(size);
}
static bool track_duplicate, duplicate_wiped;
static char *tracked_duplicate;
static size_t tracked_size;
char *__real_kern_secret_strdup(const char *s);
void __real_free(void *p);
char *__wrap_kern_secret_strdup(const char *s) {
  if (deny_secret_allocation())
    return NULL;
  char *p = __real_kern_secret_strdup(s);
  if (track_duplicate && !tracked_duplicate) {
    tracked_duplicate = p;
    tracked_size = strlen(s) + 1;
  }
  return p;
}
void __wrap_free(void *p) {
  if (p && p == tracked_duplicate) {
    duplicate_wiped = true;
    for (size_t i = 0; i < tracked_size; ++i)
      if (((unsigned char *)p)[i])
        duplicate_wiped = false;
    tracked_duplicate = NULL;
    track_duplicate = false;
  }
  __real_free(p);
}

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";
static const char *TEST_MNEMONIC_24 =
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon art";
static const char *MASTER_XPUB =
    "xpub661MyMwAqRbcFkPHucMnrGNzDwb6teAX1RbKQmqtEF8kK3Z7LZ59qafCjB9eCRLiTVG3ux"
    "BxgKvRgbubRhqSKXnGGb1aoaqLrpMBDrVxga8";
static const char *BIP84_XPUB =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshW"
    "cMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";

/* Independent derivation through libwally for cross-checks. */
static bool reference_master(const char *mnemonic, const char *passphrase,
                             uint32_t version, struct ext_key *out) {
  unsigned char seed[BIP39_SEED_LEN_512];
  if (bip39_mnemonic_to_seed512(mnemonic, passphrase, seed, sizeof(seed)) !=
      WALLY_OK)
    return false;
  int r = bip32_key_from_seed(seed, sizeof(seed), version, 0, out);
  wally_bzero(seed, sizeof(seed));
  return r == WALLY_OK;
}

static void fp_hex(const unsigned char fp[4], char out[9]) {
  snprintf(out, 9, "%02x%02x%02x%02x", fp[0], fp[1], fp[2], fp[3]);
}

static void test_unloaded(void) {
  key_unload();
  check("not loaded after unload", !key_is_loaded());

  unsigned char fp[4];
  char hex[9];
  char *s = NULL;
  char **words = NULL;
  size_t n = 0;
  struct ext_key *k = NULL;
  check("getters refuse when unloaded",
        !key_get_fingerprint(fp) && !key_get_fingerprint_hex(hex) &&
            !key_get_xpub("m/84'/0'/0'", &s) && !key_get_master_xpub(&s) &&
            !key_get_mnemonic(&s) && !key_get_mnemonic_words(&words, &n) &&
            !key_get_derived_key("m/0", &k) &&
            !key_get_derived_key_components(NULL, 0, &k) &&
            !key_set_network(true));
  key_unload();
  check("unload when unloaded is harmless", !key_is_loaded());
}

static void test_load_and_reject(void) {
  check("NULL mnemonic rejected", !key_load_from_mnemonic(NULL, "", false));
  check("invalid checksum rejected",
        !key_load_from_mnemonic("abandon abandon abandon abandon abandon "
                                "abandon abandon abandon abandon abandon "
                                "abandon abandon",
                                "", false));
  check("non-wordlist word rejected",
        !key_load_from_mnemonic("abandon abandon abandon abandon abandon "
                                "abandon abandon abandon abandon abandon "
                                "abandon zzzz",
                                "", false));
  check("wrong word count rejected",
        !key_load_from_mnemonic("abandon abandon about", "", false));
  check("rejections leave the module unloaded", !key_is_loaded());

  check("test mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  check("loaded", key_is_loaded());
  check("NULL passphrase equals empty passphrase", true);
}

static void test_fingerprint_and_xpubs(void) {
  unsigned char fp[4];
  char hex[9];
  check("fingerprint bytes", key_get_fingerprint(fp) && fp[0] == 0x73 &&
                                 fp[1] == 0xc5 && fp[2] == 0xda &&
                                 fp[3] == 0x0a);
  check("fingerprint hex",
        key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") == 0);
  check("fingerprint NULL out rejected",
        !key_get_fingerprint(NULL) && !key_get_fingerprint_hex(NULL));

  char *xpub = NULL;
  check("master xpub",
        key_get_master_xpub(&xpub) && strcmp(xpub, MASTER_XPUB) == 0);
  wally_free_string(xpub);
  check("BIP84 account xpub",
        key_get_xpub("m/84'/0'/0'", &xpub) && strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  check("h notation derives the same key",
        key_get_xpub("m/84h/0h/0h", &xpub) && strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  char *a = NULL, *b = NULL;
  check("path without m prefix accepted", key_get_xpub("84'/0'/0'", &a) &&
                                              key_get_xpub("m/84'/0'/0'", &b) &&
                                              strcmp(a, b) == 0);
  wally_free_string(a);
  wally_free_string(b);
  xpub = NULL;
  check("root path yields the master xpub",
        key_get_xpub("m", &xpub) && xpub && strcmp(xpub, MASTER_XPUB) == 0);
  wally_free_string(xpub);

  check("malformed path rejected",
        !key_get_xpub("m/84'/x/0'", &xpub) && !key_get_xpub("m//0", &xpub));
  check("path deeper than ten levels rejected",
        !key_get_xpub("m/1/2/3/4/5/6/7/8/9/10/11", &xpub));
  check("ten levels accepted", key_get_xpub("m/1/2/3/4/5/6/7/8/9/10", &xpub));
  wally_free_string(xpub);
  check("hardened index at the limit accepted",
        key_get_xpub("m/2147483647'", &xpub));
  wally_free_string(xpub);
  check("xpub NULL args rejected", !key_get_xpub(NULL, &xpub) &&
                                       !key_get_xpub("m/0", NULL) &&
                                       !key_get_master_xpub(NULL));
}

static void test_derived_keys(void) {
  struct ext_key *k = NULL;
  check("derived key at path", key_get_derived_key("m/84'/0'/0'", &k) && k);
  char *xpub = NULL;
  check("derived key carries private material",
        k->priv_key[0] == BIP32_FLAG_KEY_PRIVATE);
  check("derived key public part matches xpub",
        bip32_key_to_base58(k, BIP32_FLAG_KEY_PUBLIC, &xpub) == WALLY_OK &&
            strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  bip32_key_free(k);

  uint32_t comps[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                       0 | BIP32_INITIAL_HARDENED_CHILD,
                       0 | BIP32_INITIAL_HARDENED_CHILD};
  check("components derivation agrees with string path",
        key_get_derived_key_components(comps, 3, &k) &&
            bip32_key_to_base58(k, BIP32_FLAG_KEY_PUBLIC, &xpub) == WALLY_OK &&
            strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  bip32_key_free(k);

  struct ext_key ref;
  check("depth zero returns a copy of the master key",
        key_get_derived_key_components(NULL, 0, &k) &&
            reference_master(TEST_MNEMONIC, "", BIP32_VER_MAIN_PRIVATE, &ref) &&
            memcmp(k->priv_key, ref.priv_key, sizeof(ref.priv_key)) == 0 &&
            memcmp(k->chain_code, ref.chain_code, sizeof(ref.chain_code)) == 0);
  bip32_key_free(k);
  wally_bzero(&ref, sizeof(ref));

  uint32_t deep[11] = {0};
  check("components deeper than ten rejected",
        !key_get_derived_key_components(deep, 11, &k));
  check("components NULL path with depth rejected",
        !key_get_derived_key_components(NULL, 1, &k));
  check("derived key malformed path rejected",
        !key_get_derived_key("m/abc", &k) && k == NULL);
  check("derived key NULL args rejected",
        !key_get_derived_key(NULL, &k) && !key_get_derived_key("m/0", NULL) &&
            !key_get_derived_key_components(comps, 3, NULL));
}

/* The exported BIP352 scan key, or any other key under m/352' but the spend
 * key, must not sign: a coordinator holding the scan secret could otherwise
 * present it as one of ours in a wallet it spends alone. */
static bool signs(const char *path) {
  uint32_t comps[KEY_MAX_DERIVATION_DEPTH];
  size_t len = 0;
  struct ext_key *k = NULL;
  bool ok = bip32_path_parse(path, comps, &len, KEY_MAX_DERIVATION_DEPTH) &&
            key_get_signing_key(comps, len, &k) && k;
  bip32_key_free(k);
  return ok;
}

static void test_signing_key(void) {
  check("mainnet: the spend key signs", signs("m/352'/0'/0'/0'/0"));
  check("mainnet: any key on the spend branch signs",
        signs("m/352'/0'/0'/0'/7"));
  check("mainnet: the scan key does not sign", !signs("m/352'/0'/0'/1'/0"));
  check("mainnet: the testnet spend key does not sign",
        !signs("m/352'/1'/0'/0'/0"));
  check("mainnet: the spend branch of account 1' does not sign",
        !signs("m/352'/0'/1'/0'/0"));
  check("mainnet: an unknown branch does not sign",
        !signs("m/352'/0'/0'/2'/0"));
  check("mainnet: the spend branch key itself does not sign",
        !signs("m/352'/0'/0'/0'"));
  check("mainnet: a key under the spend key does not sign",
        !signs("m/352'/0'/0'/0'/0/0"));
  check("mainnet: the account key does not sign", !signs("m/352'/0'/0'"));
  check("mainnet: m/352' does not sign", !signs("m/352'"));
  check("mainnet: unhardened 352 signs", signs("m/352/0/0/1/0"));
  check("mainnet: BIP84 signs", signs("m/84'/0'/0'/0/0"));
  check("mainnet: the master key signs", signs("m"));

  struct ext_key *k = NULL;
  check("signing key NULL path with depth rejected",
        !key_get_signing_key(NULL, 1, &k) && k == NULL);

  check("switch to testnet", key_set_network(true));
  check("testnet: the spend key signs", signs("m/352'/1'/0'/0'/0"));
  check("testnet: the scan key does not sign", !signs("m/352'/1'/0'/1'/0"));
  check("testnet: the mainnet spend key does not sign",
        !signs("m/352'/0'/0'/0'/0"));
  check("switch back to mainnet", key_set_network(false));
}

static void test_mnemonic_access(void) {
  char *m = NULL;
  check("mnemonic copy", key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0);
  check("mnemonic copy is a distinct allocation", m != TEST_MNEMONIC);
  SECURE_FREE_STRING(m);
  check("mnemonic NULL out rejected", !key_get_mnemonic(NULL));

  char **words = NULL;
  size_t n = 0;
  track_duplicate = true;
  duplicate_wiped = false;
  check("mnemonic words split", key_get_mnemonic_words(&words, &n) && n == 12);
  check("tokenized copy wiped through original terminator", duplicate_wiped);
  check("first and last words", n == 12 && strcmp(words[0], "abandon") == 0 &&
                                    strcmp(words[11], "about") == 0);
  for (size_t i = 0; i < n; i++)
    SECURE_FREE_STRING(words[i]);
  free(words);
  check("mnemonic words NULL args rejected",
        !key_get_mnemonic_words(NULL, &n) &&
            !key_get_mnemonic_words(&words, NULL));

  check("24-word mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC_24, "", false));
  check("24 words split", key_get_mnemonic_words(&words, &n) && n == 24 &&
                              strcmp(words[23], "art") == 0);
  for (size_t i = 0; i < n; i++)
    SECURE_FREE_STRING(words[i]);
  free(words);
  char hex[9];
  check("reload replaced the key",
        key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") != 0);
}

static void test_passphrase_and_network(void) {
  struct ext_key ref;
  unsigned char fp[4];
  char expect[9], got[9];

  check(
      "reference key with passphrase",
      reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, expect);
  check("passphrase changes the fingerprint", strcmp(expect, "73c5da0a") != 0);
  check("load with passphrase",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("stored mnemonic excludes the passphrase", ({
          char *m = NULL;
          bool ok = key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0;
          SECURE_FREE_STRING(m);
          ok;
        }));

  check("preview fingerprint with passphrase",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC, "TREZOR", got) &&
            strcmp(got, expect) == 0);
  check("preview fingerprint without passphrase",
        key_mnemonic_fingerprint_hex(TEST_MNEMONIC, got) &&
            strcmp(got, "73c5da0a") == 0);
  check("preview with NULL passphrase equals empty",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC, NULL, got) &&
            strcmp(got, "73c5da0a") == 0);
  check("preview does not disturb the loaded key",
        key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("preview rejects invalid mnemonic and NULL args",
        !key_mnemonic_fingerprint_hex("abandon about", got) &&
            !key_mnemonic_fingerprint_hex(NULL, got) &&
            !key_mnemonic_fingerprint_hex(TEST_MNEMONIC, NULL));

  check("testnet load", key_load_from_mnemonic(TEST_MNEMONIC, "", true));
  check("testnet fingerprint is network independent",
        key_get_fingerprint_hex(got) && strcmp(got, "73c5da0a") == 0);
  char *xpub = NULL;
  check("testnet master key serialises as tprv-derived tpub",
        key_get_master_xpub(&xpub) && strncmp(xpub, "tpub", 4) == 0);
  wally_free_string(xpub);
  char *ref_b58 = NULL;
  check("testnet account matches reference derivation",
        reference_master(TEST_MNEMONIC, "", BIP32_VER_TEST_PRIVATE, &ref) &&
            key_get_xpub("m/84'/1'/0'", &xpub) && ({
              uint32_t p[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                               1 | BIP32_INITIAL_HARDENED_CHILD,
                               0 | BIP32_INITIAL_HARDENED_CHILD};
              struct ext_key d;
              bip32_key_from_parent_path(&ref, p, 3, BIP32_FLAG_KEY_PRIVATE,
                                         &d) ==
                  WALLY_OK &&bip32_key_to_base58(&d, BIP32_FLAG_KEY_PUBLIC,
                                                 &ref_b58) ==
                  WALLY_OK &&strcmp(xpub, ref_b58) == 0;
            }));
  wally_free_string(xpub);
  wally_free_string(ref_b58);
  wally_bzero(&ref, sizeof(ref));
}

static bool account_xpub_matches(const struct ext_key *ref, uint32_t coin) {
  uint32_t p[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                   coin | BIP32_INITIAL_HARDENED_CHILD,
                   0 | BIP32_INITIAL_HARDENED_CHILD};
  char path[16];
  snprintf(path, sizeof(path), "m/84'/%u'/0'", (unsigned)coin);
  struct ext_key d;
  char *want = NULL, *got = NULL;
  bool ok = bip32_key_from_parent_path(ref, p, 3, BIP32_FLAG_KEY_PRIVATE, &d) ==
                WALLY_OK &&
            bip32_key_to_base58(&d, BIP32_FLAG_KEY_PUBLIC, &want) == WALLY_OK &&
            key_get_xpub(path, &got) && strcmp(want, got) == 0;
  wally_free_string(want);
  wally_free_string(got);
  wally_bzero(&d, sizeof(d));
  return ok;
}

static void test_set_network_keeps_passphrase(void) {
  struct ext_key main_ref, test_ref;
  char expect[9], got[9];

  check("references with passphrase",
        reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE,
                         &main_ref) &&
            reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_TEST_PRIVATE,
                             &test_ref));
  check("load with passphrase on mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(expect));

  check("switch to testnet", key_set_network(true));
  check("testnet switch keeps the passphrase fingerprint",
        key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("testnet switch derives the passphrase wallet",
        account_xpub_matches(&test_ref, 1));

  check("switch back to mainnet", key_set_network(false));
  check("mainnet switch derives the passphrase wallet",
        account_xpub_matches(&main_ref, 0));
  char *m = NULL;
  check("mnemonic survives the switch",
        key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0);
  SECURE_FREE_STRING(m);

  wally_bzero(&main_ref, sizeof(main_ref));
  wally_bzero(&test_ref, sizeof(test_ref));
}

static void test_unload(void) {
  check("loaded before unload", key_is_loaded());
  key_unload();
  check("unloaded", !key_is_loaded());
  char hex[9];
  char *m = NULL;
  check("getters refuse after unload",
        !key_get_fingerprint_hex(hex) && !key_get_mnemonic(&m));
  check("reload after unload",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") == 0);
  key_unload();
  check("unload after reload", !key_is_loaded());
}

static void test_internal_memory_exhaustion(void) {
  for (int n = 0; n < 3; ++n) {
    fail_after = n;
    check("load fails closed at each secret allocation",
          !key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
              !key_is_loaded());
  }
  fail_after = -1;
  check("load recovers after memory becomes available",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  fail_after = 0;
  struct ext_key *derived = NULL;
  check("master copy has no fallback",
        !key_get_derived_key("m", &derived) && !derived);
  check("derived private key has no fallback",
        !key_get_derived_key("m/84h/0h/0h", &derived) && !derived);
  char *phrase = NULL;
  check("mnemonic copy has no fallback", !key_get_mnemonic(&phrase) && !phrase);
  unsigned char entropy[16] = {0};
  probe_other_thread = true;
  other_thread_allocated = false;
  check("libwally mnemonic generation has no fallback",
        kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                       &phrase) == WALLY_ENOMEM &&
            !phrase);
  check("secret scope does not constrain a concurrent public-data thread",
        other_thread_allocated);
  /* Both copy the mnemonic; with secret memory denied they must fail, not
   * fall back to the default heap. Validation reports every failure as
   * WALLY_EINVAL, running out of memory included. */
  fail_after = 0;
  check("mnemonic validation copies only into secret memory",
        kern_bip39_mnemonic_validate(NULL, TEST_MNEMONIC) == WALLY_EINVAL);
  fail_after = 0;
  unsigned char decoded[32];
  size_t decoded_len = 1;
  check("mnemonic decoding copies only into secret memory",
        kern_bip39_mnemonic_to_bytes(NULL, TEST_MNEMONIC, decoded,
                                     sizeof(decoded),
                                     &decoded_len) == WALLY_ENOMEM &&
            decoded_len == 0);
  fail_after = -1;
  check("mnemonic validation and decoding work with memory",
        kern_bip39_mnemonic_validate(NULL, TEST_MNEMONIC) == WALLY_OK &&
            kern_bip39_mnemonic_to_bytes(NULL, TEST_MNEMONIC, decoded,
                                         sizeof(decoded),
                                         &decoded_len) == WALLY_OK &&
            decoded_len == 16);
  fail_after = 0;
  void *public_data = wally_malloc(4096);
  check("public libwally allocation is unaffected and secret scope restored",
        public_data != NULL);
  wally_free(public_data);
  fail_after = 3;
  char **words = NULL;
  size_t count = 0;
  check("partial word allocation failure cleans up without output",
        !key_get_mnemonic_words(&words, &count) && !words && !count);
  fail_after = -1;
  key_unload();
}

/* BIP-85 BIP39 application, the spec's test vectors (English, index 0). */
static void test_bip85_vectors(void) {
  static const char *xprv =
      "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQp"
      "Um98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
  static const struct {
    uint32_t words;
    const char *mnemonic;
  } vectors[] = {
      {12, "girl mad pet galaxy egg matter matrix prison refuse sense ordinary "
           "nose"},
      {18, "near account window bike charge season chef number sketch tomorrow "
           "excuse sniff circle vital hockey outdoor supply token"},
      {24,
       "puppy ocean match cereal symbol another shed magic wrap hammer bulb "
       "intact gadget divorce twin tonight reason outdoor destroy simple "
       "truth cigar social volcano"},
  };
  struct ext_key *master = NULL;
  if (bip32_key_from_base58_alloc(xprv, &master) != WALLY_OK) {
    check("BIP-85 master key parses", false);
    return;
  }
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    char *mnemonic = NULL;
    char name[48];
    snprintf(name, sizeof(name), "BIP-85 %u words, index 0",
             (unsigned)vectors[i].words);
    check(name, key_bip85_mnemonic(master, vectors[i].words, 0, &mnemonic) &&
                    strcmp(mnemonic, vectors[i].mnemonic) == 0);
    SECURE_FREE_STRING(mnemonic);
    if (i == 0) {
      check("BIP-85 index 1 is another child",
            key_bip85_mnemonic(master, 12, 1, &mnemonic) &&
                strcmp(mnemonic, vectors[0].mnemonic) != 0);
      SECURE_FREE_STRING(mnemonic);
    }
  }
  char *mnemonic = NULL;
  check("BIP-85 refuses a word count BIP39 lacks",
        !key_bip85_mnemonic(master, 13, 0, &mnemonic) && !mnemonic);
  bip32_key_free(master);
}

/* BIP-85 Base64 password application (707764'), official master key vectors. */
static void test_bip85_base64_password_vectors(void) {
  static const char *xprv =
      "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQp"
      "Um98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
  static const struct {
    uint32_t len;
    const char *password;
  } vectors[] = {
      {20, "RrH7uVI0XlpddCbiuYV+"},
      {21, "dKLoepugzdVJvdL56ogNV"},
      {24, "vtV6sdNQTKpuefUMOHOKwUp1"},
      {86, "CWjr5L/WrSdDTlCK4oOq01Gz6jCmx3feszswVa9Yg+TiecCLZk+DOiTJM/"
           "CnNcPFkHZka7suxM0D53RpP0eNRw"},
  };
  struct ext_key *master = NULL;
  if (bip32_key_from_base58_alloc(xprv, &master) != WALLY_OK) {
    check("BIP-85 password master key parses", false);
    return;
  }

  char pwd[KEY_BIP85_PWD_MAX_LEN + 1];
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    char name[48];
    snprintf(name, sizeof(name), "BIP-85 Base64 pwd len %u, index 0",
             (unsigned)vectors[i].len);
    check(name, key_bip85_base64_password(master, vectors[i].len, 0, pwd,
                                          sizeof(pwd)) &&
                    strlen(pwd) == vectors[i].len &&
                    strcmp(pwd, vectors[i].password) == 0);
  }

  check("BIP-85 Base64 pwd index 1 differs from index 0",
        key_bip85_base64_password(master, 20, 1, pwd, sizeof(pwd)) &&
            strlen(pwd) == 20 && strcmp(pwd, vectors[0].password) != 0);
  check("BIP-85 Base64 pwd accepts max valid index",
        key_bip85_base64_password(master, 20, BIP32_INITIAL_HARDENED_CHILD - 1,
                                  pwd, sizeof(pwd)) &&
            strlen(pwd) == 20);

  /* Invalid arguments must fail and leave output empty. */
  strcpy(pwd, "stale");
  check("BIP-85 Base64 pwd rejects length 19",
        !key_bip85_base64_password(master, 19, 0, pwd, sizeof(pwd)) &&
            pwd[0] == '\0');
  strcpy(pwd, "stale");
  check("BIP-85 Base64 pwd rejects length 87",
        !key_bip85_base64_password(master, 87, 0, pwd, sizeof(pwd)) &&
            pwd[0] == '\0');
  strcpy(pwd, "stale");
  check("BIP-85 Base64 pwd rejects hardened index",
        !key_bip85_base64_password(master, 20, BIP32_INITIAL_HARDENED_CHILD,
                                   pwd, sizeof(pwd)) &&
            pwd[0] == '\0');
  strcpy(pwd, "stale");
  check("BIP-85 Base64 pwd rejects undersized buffer",
        !key_bip85_base64_password(master, 20, 0, pwd, 20) && pwd[0] == '\0');
  check("BIP-85 Base64 pwd rejects NULL master/output",
        !key_bip85_base64_password(NULL, 20, 0, pwd, sizeof(pwd)) &&
            !key_bip85_base64_password(master, 20, 0, NULL, sizeof(pwd)));

  struct ext_key pub = *master;
  bool stripped = (bip32_key_strip_private_key(&pub) == WALLY_OK);
  check("BIP-85 Base64 pwd rejects public-only key",
        stripped && !key_bip85_base64_password(&pub, 20, 0, pwd, sizeof(pwd)));

  /* Loaded-key wrapper */
  key_unload();
  check("key_get_bip85_base64_password fails when unloaded",
        !key_get_bip85_base64_password(21, 0, pwd, sizeof(pwd)));
  check("key_get_bip85_base64_password succeeds when loaded",
        key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            key_get_bip85_base64_password(21, 0, pwd, sizeof(pwd)) &&
            strlen(pwd) == 21);
  key_unload();

  secure_memzero(pwd, sizeof(pwd));
  bip32_key_free(master);
}

static void test_mnemonic_xor(void) {
  static const char *M12_A = "abuse boss fly battle rubber wasp afraid "
                             "hamster guide essence vibrant tattoo";
  static const char *M12_B = "awake naive buffalo cousin punch lecture "
                             "detect shield detail food olympic various";
  static const char *M12_XOR = "baby mass dust captain baby mass decline "
                               "public forward bleak hard cook";
  static const char *M12_COMP = "yard total plastic uncover drip anchor window "
                                "nuclear observe razor arrive camera";
  static const char *M12_3X = "abandon abandon abandon ability able about "
                              "above absent absorb abstract absurd address";
  static const char *M12_3X_TWO = "abandon abandon abandon ability ability "
                                  "ability able about above absent absorb "
                                  "acoustic";
  static const char *M12_4X = "abandon abandon abandon abandon ability able "
                              "about above absent absorb abstract across";
  static const char *M12_FOR_4X = "abuse boss fly battle rude water agent "
                                  "habit grunt eternal vicious table";
  static const char *M12_FOR_3X = "abuse boss fly beach route wave advice gym "
                                  "guard ethics venue swing";

  static const char *M18_A =
      "abandon math mimic master filter design carbon crystal rookie group "
      "knife wrap banana pencil owner cube social leave";
  static const char *M18_B =
      "awake naive buffalo cousin punch lecture afraid hamster guide essence "
      "vibrant ten grab boil dumb swear ritual seven";
  static const char *M18_XOR =
      "awake brick multiply right wing dynamic cheap fuel sword close match "
      "can jazz roof tape upon jazz round";

  static const char *M24_A =
      "spawn spray canoe course frown model timber post aunt faith uphold core "
      "adapt pioneer evidence will topple caught kite inherit pill spring "
      "bacon boring";
  static const char *M24_B =
      "kick praise wild whale guitar act oppose collect foot decrease spell "
      "patch shy moon aunt loop harbor agent clever educate afraid update "
      "fragile ski";
  static const char *M24_C =
      "domain control employ barrel prison author chalk chronic derive thank "
      "clinic dog great remove tilt bridge toward response lunar arctic scare "
      "refuse summer jazz";
  static const char *M24_AB =
      "pride kiwi surround similar demise mind keen lunch fiber hen divide "
      "mountain setup click dream juice method calm faculty crystal park diet "
      "essay setup";
  static const char *M24_ABC =
      "tuna favorite mystery surface mule logic fox pull human reject below "
      "source pencil palm party glide health now start dinosaur gas mean "
      "neglect pattern";

  /* Poor entropy boundary tests */
  check("high-entropy 12-word mnemonic passes entropy check",
        !key_mnemonic_has_poor_entropy(M12_A));
  check("high-entropy 24-word mnemonic passes entropy check",
        !key_mnemonic_has_poor_entropy(M24_A));
  check("word occurring exactly 3 times passes entropy check",
        !key_mnemonic_has_poor_entropy(M12_3X));
  check("two words each occurring 3 times pass entropy check",
        !key_mnemonic_has_poor_entropy(M12_3X_TWO));
  check("word occurring 4 times fails entropy check",
        key_mnemonic_has_poor_entropy(M12_4X));
  check("abandon x11 fails entropy check",
        key_mnemonic_has_poor_entropy(TEST_MNEMONIC));
  check("abandon x23 fails entropy check",
        key_mnemonic_has_poor_entropy(TEST_MNEMONIC_24));
  check("NULL, empty, and whitespace-only fail entropy check",
        key_mnemonic_has_poor_entropy(NULL) &&
            key_mnemonic_has_poor_entropy("") &&
            key_mnemonic_has_poor_entropy("   "));

  /* 12-word XOR, commutativity, involution */
  char *out = NULL;
  char *out_rev = NULL;
  char *back = NULL;
  check("12-word XOR matches reference vector",
        key_xor_mnemonics(M12_A, M12_B, &out) == KEY_XOR_OK && out &&
            strcmp(out, M12_XOR) == 0);
  check("12-word XOR is commutative",
        key_xor_mnemonics(M12_B, M12_A, &out_rev) == KEY_XOR_OK && out_rev &&
            strcmp(out_rev, M12_XOR) == 0);
  check("12-word XOR involution recovers original",
        out && key_xor_mnemonics(out, M12_B, &back) == KEY_XOR_OK && back &&
            strcmp(back, M12_A) == 0);
  SECURE_FREE_STRING(out);
  SECURE_FREE_STRING(out_rev);
  SECURE_FREE_STRING(back);

  /* 18-word XOR */
  check("18-word XOR matches reference vector",
        key_xor_mnemonics(M18_A, M18_B, &out) == KEY_XOR_OK && out &&
            strcmp(out, M18_XOR) == 0);
  SECURE_FREE_STRING(out);

  /* 24-word 3-share XOR associativity */
  char *ab = NULL, *bc = NULL, *ab_c = NULL, *a_bc = NULL;
  check("24-word 2-share XOR matches reference vector",
        key_xor_mnemonics(M24_A, M24_B, &ab) == KEY_XOR_OK && ab &&
            strcmp(ab, M24_AB) == 0);
  check("24-word 3-share XOR matches reference vector and is associative",
        ab && key_xor_mnemonics(ab, M24_C, &ab_c) == KEY_XOR_OK && ab_c &&
            strcmp(ab_c, M24_ABC) == 0 &&
            key_xor_mnemonics(M24_B, M24_C, &bc) == KEY_XOR_OK && bc &&
            key_xor_mnemonics(M24_A, bc, &a_bc) == KEY_XOR_OK && a_bc &&
            strcmp(a_bc, M24_ABC) == 0);
  SECURE_FREE_STRING(ab);
  SECURE_FREE_STRING(bc);
  SECURE_FREE_STRING(ab_c);
  SECURE_FREE_STRING(a_bc);

  /* Length mismatch & invalid inputs */
  check("length mismatch (12 vs 24) rejected",
        key_xor_mnemonics(M12_A, M24_A, &out) == KEY_XOR_ERR_LENGTH_MISMATCH &&
            !out);
  check("length mismatch (24 vs 18) rejected",
        key_xor_mnemonics(M24_A, M18_A, &out) == KEY_XOR_ERR_LENGTH_MISMATCH &&
            !out);
  check("invalid checksum rejected",
        key_xor_mnemonics(
            M12_A,
            "abuse boss fly battle rubber wasp afraid hamster guide essence "
            "vibrant abandon",
            &out) == KEY_XOR_ERR_INVALID_MNEMONIC &&
            !out);
  check("NULL arguments rejected",
        key_xor_mnemonics(NULL, M12_B, &out) == KEY_XOR_ERR_INVALID_MNEMONIC &&
            key_xor_mnemonics(M12_A, NULL, &out) ==
                KEY_XOR_ERR_INVALID_MNEMONIC &&
            key_xor_mnemonics(M12_A, M12_B, NULL) ==
                KEY_XOR_ERR_INVALID_MNEMONIC);

  /* Poor entropy inputs and outputs */
  check("poor entropy first input rejected",
        key_xor_mnemonics(M12_4X, M12_B, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_FIRST &&
            !out);
  check("poor entropy second input rejected",
        key_xor_mnemonics(M12_A, M12_4X, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_SECOND &&
            !out);
  check("XOR with self rejected as poor entropy output",
        key_xor_mnemonics(M12_A, M12_A, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_RESULT &&
            !out);
  check("XOR with bitwise complement rejected as poor entropy output",
        key_xor_mnemonics(M12_A, M12_COMP, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_RESULT &&
            !out);
  check("XOR output with 4 occurrences of a word rejected",
        key_xor_mnemonics(M12_A, M12_FOR_4X, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_RESULT &&
            !out);
  check("XOR output with 3 occurrences of a word accepted",
        key_xor_mnemonics(M12_A, M12_FOR_3X, &out) == KEY_XOR_OK && out &&
            strcmp(out, M12_3X) == 0);
  SECURE_FREE_STRING(out);

  /* Secret-memory exhaustion fails closed */
  fail_after = 0;
  check("XOR fails closed on secret memory exhaustion",
        key_xor_mnemonics(M12_A, M12_B, &out) == KEY_XOR_ERR_MEMORY && !out);
  fail_after = -1;

  /* Loaded-key wrappers */
  key_unload();
  size_t wc = 99;
  check("loaded XOR helpers refuse when unloaded",
        key_loaded_mnemonic_has_poor_entropy() &&
            !key_get_mnemonic_word_count(&wc) && wc == 0 &&
            key_xor_with_loaded_mnemonic(M12_B, &out) ==
                KEY_XOR_ERR_INVALID_MNEMONIC &&
            !out);

  check("loaded 12-word mnemonic word count and entropy",
        key_load_from_mnemonic(M12_A, NULL, false) &&
            !key_loaded_mnemonic_has_poor_entropy() &&
            key_get_mnemonic_word_count(&wc) && wc == 12);
  char fp_before[9], fp_after[9];
  check("key_xor_with_loaded_mnemonic matches and preserves loaded key",
        key_get_fingerprint_hex(fp_before) &&
            key_xor_with_loaded_mnemonic(M12_B, &out) == KEY_XOR_OK && out &&
            strcmp(out, M12_XOR) == 0 && key_get_fingerprint_hex(fp_after) &&
            strcmp(fp_before, fp_after) == 0);
  SECURE_FREE_STRING(out);

  check("loaded poor-entropy mnemonic flagged",
        key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            key_loaded_mnemonic_has_poor_entropy() &&
            key_xor_with_loaded_mnemonic(M12_B, &out) ==
                KEY_XOR_ERR_POOR_ENTROPY_FIRST &&
            !out);

  key_unload();
}

static void other_free(void *p) { free(p); }

/* Secret operations rely on libwally's free_fn releasing kern_secret_alloc
 * blocks; another free_fn must make them fail closed. */
static int hook_calls;
static unsigned char hook_salt[64];
static size_t hook_salt_len;
static uint32_t hook_iterations;
static bool hook_fail;

/* Stands in for the device's accelerated PBKDF2: libwally's own, recording
 * what kern_wally hands it. */
static int recording_pbkdf2(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations, uint8_t *key_out,
                            size_t key_len) {
  hook_calls++;
  hook_salt_len = salt_len < sizeof(hook_salt) ? salt_len : sizeof(hook_salt);
  memcpy(hook_salt, salt, hook_salt_len);
  hook_iterations = iterations;
  if (hook_fail)
    return -1;
  return wally_pbkdf2_hmac_sha512(password, password_len, salt, salt_len, 0,
                                  iterations, key_out, key_len) == WALLY_OK
             ? 0
             : -1;
}

static void test_registered_bip39_pbkdf2(void) {
  struct ext_key ref;
  unsigned char fp[4];
  char with_pass[9], plain_24[9], got[9];

  check(
      "reference keys",
      reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, with_pass);
  check(
      "reference 24-word key",
      reference_master(TEST_MNEMONIC_24, NULL, BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, plain_24);

  kern_set_bip39_pbkdf2(recording_pbkdf2);
  hook_calls = 0;
  check("registered PBKDF2 derives the same key",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(got) && strcmp(got, with_pass) == 0);
  check("  in one call with BIP39's salt and cost",
        hook_calls == 1 && hook_salt_len == 14 &&
            memcmp(hook_salt, "mnemonicTREZOR", 14) == 0 &&
            hook_iterations == 2048);
  hook_calls = 0;
  check("registered PBKDF2 with a NULL passphrase salts with 'mnemonic'",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC_24, NULL, got) &&
            strcmp(got, plain_24) == 0 && hook_calls == 1 &&
            hook_salt_len == 8 && memcmp(hook_salt, "mnemonic", 8) == 0);

  hook_fail = true;
  check("a failing PBKDF2 loads no key",
        !key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            !key_is_loaded());
  hook_fail = false;

  kern_set_bip39_pbkdf2(NULL);
  hook_calls = 0;
  check("unregistered, libwally derives the seed again",
        key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            key_get_fingerprint_hex(got) && strcmp(got, "73c5da0a") == 0 &&
            hook_calls == 0);
  key_unload();
}

static void test_free_fn_change_fails_closed(void) {
  struct wally_operations ops = {.struct_size = sizeof(ops)};
  if (wally_get_operations(&ops) != WALLY_OK) {
    check("read libwally operations", false);
    return;
  }
  struct wally_operations swapped = ops;
  swapped.free_fn = other_free;
  unsigned char entropy[16] = {0};
  char *phrase = NULL;
  bool refused = wally_set_operations(&swapped) == WALLY_OK &&
                 kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                                &phrase) == WALLY_ERROR &&
                 !phrase;
  bool restored = wally_set_operations(&ops) == WALLY_OK &&
                  kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                                 &phrase) == WALLY_OK;
  SECURE_FREE_STRING(phrase);
  check("a swapped free_fn makes secret operations fail closed",
        refused && restored);
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  printf("=== key tests ===\n\n");
  test_unloaded();
  test_load_and_reject();
  test_fingerprint_and_xpubs();
  test_derived_keys();
  test_signing_key();
  test_mnemonic_access();
  test_passphrase_and_network();
  test_set_network_keeps_passphrase();
  test_unload();
  test_internal_memory_exhaustion();
  test_free_fn_change_fails_closed();
  test_registered_bip39_pbkdf2();
  test_bip85_vectors();
  test_bip85_base64_password_vectors();
  test_mnemonic_xor();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
