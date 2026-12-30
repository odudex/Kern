/*
 * Descriptor validator tests (core/descriptor_validator.c).
 *
 * Runs against the real key, wallet and registry modules with the BIP39 test
 * mnemonic loaded, so fingerprint and xpub checks exercise real derivation.
 * Descriptors are assembled from the wallet's own xpubs rather than pasted in,
 * which keeps the fixtures independent of the derivation path under test.
 * The confirmation callbacks are captured and fired by hand to cover the
 * asynchronous flow, including the stale-callback generation guard.
 */

#include "../descriptor_checksum.h"
#include "../descriptor_validator.h"
#include "../key.h"
#include "../registry.h"
#include "../storage.h"
#include "../wallet.h"
#include "descriptor_helpers.h"
#include "esp_err.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_descriptor.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

/* ---------- storage stubs (registry persistence writes nowhere) ---------- */

static int storage_saves;

esp_err_t storage_save_descriptor(storage_location_t loc, const char *id,
                                  const uint8_t *data, size_t len,
                                  storage_descriptor_format_t format) {
  (void)loc;
  (void)id;
  (void)data;
  (void)len;
  (void)format;
  storage_saves++;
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
  *filenames_out = NULL;
  *count_out = 0;
  return ESP_OK;
}

esp_err_t storage_load_descriptor(storage_location_t loc, const char *filename,
                                  uint8_t **data_out, size_t *len_out,
                                  storage_descriptor_format_t *format_out) {
  (void)loc;
  (void)filename;
  *data_out = NULL;
  *len_out = 0;
  *format_out = STORAGE_DESCRIPTOR_TXT;
  return -1;
}

void storage_free_file_list(char **files, int count) {
  (void)files;
  (void)count;
}

/* ---------- callback capture ---------- */

static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";
#define FP "73c5da0a"
#define FP_UPPER "73C5DA0A"
/* x coordinate of G: a valid x-only key that is not a NUMS point */
#define XONLY_G                                                                \
  "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
#define NUMS_H                                                                 \
  "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

static int done_calls;
static descriptor_validation_result_t done_result;
static char done_registry_id[REGISTRY_ID_MAX_LEN];
static void *done_user_data;

static int info_calls;
static descriptor_info_t info_seen;
static char policy_seen[4096];
static void (*info_proceed)(bool, void *);
static bool info_auto;
static bool info_answer;

static int warn_calls;
static char warn_msg[256];
static void (*warn_proceed)(bool, void *);
static bool warn_auto;
static bool warn_answer;

static void capture_reset(void) {
  done_calls = 0;
  done_result = (descriptor_validation_result_t)-1;
  done_registry_id[0] = '\0';
  done_user_data = NULL;
  info_calls = 0;
  memset(&info_seen, 0, sizeof(info_seen));
  policy_seen[0] = '\0';
  info_seen.policy = policy_seen;
  info_proceed = NULL;
  info_auto = true;
  info_answer = true;
  warn_calls = 0;
  warn_msg[0] = '\0';
  warn_proceed = NULL;
  warn_auto = true;
  warn_answer = true;
}

static void done_cb(const descriptor_validation_outcome_t *outcome,
                    void *user_data) {
  done_calls++;
  done_result = outcome->result;
  snprintf(done_registry_id, sizeof(done_registry_id), "%s",
           outcome->registry_id);
  done_user_data = user_data;
}

static void info_cb(const descriptor_info_t *info,
                    void (*proceed)(bool, void *), void *user_data) {
  (void)user_data;
  info_calls++;
  info_seen = *info;
  /* The validator frees its policy when the flow completes. */
  snprintf(policy_seen, sizeof(policy_seen), "%s",
           info->policy ? info->policy : "");
  info_seen.policy = policy_seen;
  if (info_auto)
    proceed(info_answer, NULL);
  else
    info_proceed = proceed;
}

static void warn_cb(const char *message, void (*proceed)(bool, void *)) {
  warn_calls++;
  snprintf(warn_msg, sizeof(warn_msg), "%s", message);
  if (warn_auto)
    proceed(warn_answer, NULL);
  else
    warn_proceed = proceed;
}

static int id_loc_calls;

static void id_loc_cb(void (*proceed)(const char *id, storage_location_t loc,
                                      void *user_data),
                      void *user_data) {
  id_loc_calls++;
  proceed("persisted", STORAGE_FLASH, user_data);
}

static int marker;

/* Counts descriptor parses, to pin how often a load parses its text. */
static int parse_calls;
int __real_wally_descriptor_parse(const char *miniscript,
                                  const struct wally_map *vars_in,
                                  uint32_t network, uint32_t flags,
                                  struct wally_descriptor **output);
int __wrap_wally_descriptor_parse(const char *miniscript,
                                  const struct wally_map *vars_in,
                                  uint32_t network, uint32_t flags,
                                  struct wally_descriptor **output) {
  parse_calls++;
  return __real_wally_descriptor_parse(miniscript, vars_in, network, flags,
                                       output);
}

static descriptor_validation_result_t run(const char *desc) {
  capture_reset();
  descriptor_validate_and_load(desc, done_cb, warn_cb, info_cb, &marker);
  return done_result;
}

static descriptor_validation_result_t
run_watch_on(const char *desc, wallet_network_t test_network) {
  capture_reset();
  descriptor_validate_and_load_watch_only(desc, test_network, done_cb, info_cb,
                                          &marker);
  return done_result;
}

static descriptor_validation_result_t run_watch(const char *desc) {
  return run_watch_on(desc, WALLET_NETWORK_TESTNET);
}

/* ---------- fixtures ---------- */

static char xpub_buf[16][120];
static int xpub_next;

static const char *xpub_at(const char *path) {
  char *xpub = NULL;
  if (!key_get_xpub(path, &xpub))
    return "";
  char *slot = xpub_buf[xpub_next++ % 16];
  snprintf(slot, sizeof(xpub_buf[0]), "%s", xpub);
  wally_free_string(xpub);
  return slot;
}

/* The xpub at `path` as a coordinator rebuilds it from a UR hd-key without the
 * parent fingerprint: same key and chain code, different base58. */
static const char *xpub_without_parent(const char *path) {
  struct ext_key k;
  char *xpub = NULL;
  if (bip32_key_from_base58(xpub_at(path), &k) != WALLY_OK)
    return "";
  memset(k.parent160, 0, sizeof(k.parent160));
  if (bip32_key_to_base58(&k, BIP32_FLAG_KEY_PUBLIC, &xpub) != WALLY_OK)
    return "";
  char *slot = xpub_buf[xpub_next++ % 16];
  snprintf(slot, sizeof(xpub_buf[0]), "%s", xpub);
  wally_free_string(xpub);
  return slot;
}

static char pub_buf[4][67];
static int pub_next;

/* Our public key at `path` as raw hex, x-only when `xonly`. */
static const char *pub_at(const char *path, bool xonly) {
  char *slot = pub_buf[pub_next++ % 4];
  struct ext_key *k = NULL;
  char *hex = NULL;
  slot[0] = '\0';
  if (!key_get_derived_key(path, &k))
    return slot;
  size_t skip = xonly ? 1 : 0;
  if (wally_hex_from_bytes(k->pub_key + skip, sizeof(k->pub_key) - skip,
                           &hex) == WALLY_OK) {
    snprintf(slot, sizeof(pub_buf[0]), "%s", hex);
    wally_free_string(hex);
  }
  bip32_key_free(k);
  return slot;
}

#define FOREIGN_TPUB_DESC                                                      \
  "wpkh([58b7f8dc/84'/1'/0']"                                                  \
  "tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52M"  \
  "BoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/0/*)"

/* Captured while a key is loaded, for the keyless watch-only stage. */
static char X84_0[120], X84_1[120], X86_0[120], X86_1[120];
/* Distinct cosigner xpubs, m/86'/0'/<2 + i>', for the key-count tests. */
static char XCOS[DESCRIPTOR_INFO_MAX_KEYS][120];

static char desc_buf[4][4096];
static int desc_next;

static const char *descf(const char *fmt, ...) {
  char *slot = desc_buf[desc_next++ % 4];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(slot, sizeof(desc_buf[0]), fmt, ap);
  va_end(ap);
  return slot;
}

/* Appends at *n; a fixture that outgrows its buffer stops the run. */
static void appendf(char *out, size_t len, size_t *n, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int written = vsnprintf(out + *n, len - *n, fmt, ap);
  va_end(ap);
  if (written < 0 || (size_t)written >= len - *n) {
    fprintf(stderr, "test fixture does not fit its buffer\n");
    abort();
  }
  *n += (size_t)written;
}

static const char *wpkh84(void) {
  return descf("wpkh([" FP "/84'/0'/0']%s/0/*)", xpub_at("m/84'/0'/0'"));
}

static bool registry_has_label(const char *label) {
  for (size_t i = 0; i < registry_count(); i++)
    if (strcmp(registry_get(i)->label, label) == 0)
      return true;
  return false;
}

/* ---------- tests ---------- */

static void test_preconditions(void) {
  key_unload();
  wallet_cleanup();
  check("no wallet key: internal error",
        run(wpkh84()) == VALIDATION_INTERNAL_ERROR);
  check("no wallet key: no dialogs", info_calls == 0 && warn_calls == 0);

  bool loaded = key_load_from_mnemonic(TEST_MNEMONIC, "", false);
  check("test mnemonic loads", loaded);
  check("wallet initialises", wallet_init(WALLET_NETWORK_MAINNET));
  registry_clear();

  char fp_hex[9];
  check("test key fingerprint is " FP,
        key_get_fingerprint_hex(fp_hex) && strcasecmp(fp_hex, FP) == 0);
  snprintf(X84_0, sizeof(X84_0), "%s", xpub_at("m/84'/0'/0'"));
  snprintf(X84_1, sizeof(X84_1), "%s", xpub_at("m/84'/0'/1'"));
  snprintf(X86_0, sizeof(X86_0), "%s", xpub_at("m/86'/0'/0'"));
  snprintf(X86_1, sizeof(X86_1), "%s", xpub_at("m/86'/0'/1'"));
  for (int i = 0; i < DESCRIPTOR_INFO_MAX_KEYS; i++) {
    char path[32];
    snprintf(path, sizeof(path), "m/86'/0'/%d'", 2 + i);
    snprintf(XCOS[i], sizeof(XCOS[i]), "%s", xpub_at(path));
  }
  check("BIP84 account xpub matches the reference vector",
        strcmp(xpub_at("m/84'/0'/0'"),
               "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEb"
               "vqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V") == 0);

  check("NULL descriptor: internal error",
        run(NULL) == VALIDATION_INTERNAL_ERROR && done_user_data == &marker);
  capture_reset();
  descriptor_validate_and_load(wpkh84(), NULL, warn_cb, info_cb, NULL);
  check("NULL completion callback tolerated", info_calls == 0);
  registry_clear();
}

static void test_static_gates(void) {
  registry_clear();
  const char *upper =
      descf("wpkh([" FP "/84H/0H/0H]%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("uppercase H hardened marker rejected",
        run(upper) == VALIDATION_INVALID_HARDENED_NOTATION &&
            descriptor_validate_keyed(upper, NULL) ==
                VALIDATION_INVALID_HARDENED_NOTATION);
  check("hardened notation rejection is synchronous and silent",
        done_calls == 1 && info_calls == 0);

  check("garbage rejected as parse error",
        run("wpkh(not a key)") == VALIDATION_PARSE_ERROR);
  check("empty string rejected as parse error",
        run("") == VALIDATION_PARSE_ERROR);

  const char *lower_h =
      descf("wpkh([" FP "/84h/0h/0h]%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("lowercase h hardened marker accepted",
        run(lower_h) == VALIDATION_SUCCESS);
  registry_clear();

  const char *bare_ms = descf("and_v(v:pk([" FP "/84'/0'/0']%s/0/*),older(10))",
                              xpub_at("m/84'/0'/0'"));
  check("bare miniscript rejected",
        run(bare_ms) == VALIDATION_UNSUPPORTED_MINISCRIPT);

  const char *sh_wsh_ms =
      descf("sh(wsh(and_v(v:pk([" FP "/49'/0'/0']%s/0/*),older(10))))",
            xpub_at("m/49'/0'/0'"));
  check("sh(wsh(miniscript)) rejected",
        run(sh_wsh_ms) == VALIDATION_UNSUPPORTED_MINISCRIPT);

  char big[4096];
  size_t n = 0;
  appendf(big, sizeof(big), &n, "wsh(sortedmulti(1");
  for (int i = 0; i < 16; i++) {
    char path[32];
    snprintf(path, sizeof(path), "m/48'/0'/%d'/2'", i);
    appendf(big, sizeof(big), &n, ",[%s/48'/0'/%d'/2']%s/0/*",
            i == 0 ? FP : "deadbeef", i, xpub_at(path));
  }
  appendf(big, sizeof(big), &n, "))");
  descriptor_validation_result_t r = run(big);
  check("sixteen-key multisig rejected as unsupported script",
        r == VALIDATION_UNSUPPORTED_SCRIPT);
  check("static rejections never reach the dialogs",
        info_calls == 0 && warn_calls == 0 && registry_count() == 0);
}

/* The pinned libwally fork rejects non-sane miniscript by default (repeated
 * keys, height and time timelocks mixed in one branch, a branch spendable
 * without any signature). A re-point that drops that default would still
 * compile and pass every other test, so pin each shape here. Each descf()
 * result is used at once: descf rotates only four buffers. */
static void check_non_sane(const char *name, const char *desc) {
  struct wally_descriptor *d = NULL;
  bool parses_when_allowed =
      wally_descriptor_parse(desc, NULL, WALLY_NETWORK_BITCOIN_MAINNET,
                             WALLY_MINISCRIPT_ALLOW_NON_SANE, &d) == WALLY_OK;
  wally_descriptor_free(d);
  registry_clear();
  check(name, parses_when_allowed && run(desc) == VALIDATION_PARSE_ERROR &&
                  registry_count() == 0 && info_calls == 0);
}

static void test_non_sane_miniscript(void) {
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");

  check_non_sane("non-sane: multi() with a repeated key",
                 descf("wsh(multi(2,[" FP "/48'/0'/0'/2']%s/0/*,"
                       "[deadbeef/48'/0'/1'/2']%s/0/*,"
                       "[deadbeef/48'/0'/1'/2']%s/0/*))",
                       a, b, b));
  check_non_sane("non-sane: and_v(v:pk(A),pk(A))",
                 descf("wsh(and_v(v:pk([" FP "/48'/0'/0'/2']%s/0/*),"
                       "pk([" FP "/48'/0'/0'/2']%s/0/*)))",
                       a, a));
  check_non_sane("non-sane: height and time after() in one branch",
                 descf("wsh(and_v(v:pk([" FP "/48'/0'/0'/2']%s/0/*),"
                       "and_v(v:after(100),after(500000001))))",
                       a));
  check_non_sane("non-sane: height and time older() in one branch",
                 descf("wsh(and_v(v:pk([" FP "/48'/0'/0'/2']%s/0/*),"
                       "and_v(v:older(10),older(4194305))))",
                       a));
  check_non_sane("non-sane: mixed timelocks in an or_d recovery branch",
                 descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/0/*),"
                       "and_v(v:pk([deadbeef/48'/0'/1'/2']%s/0/*),"
                       "and_v(v:after(100),after(500000001)))))",
                       a, b));
  check_non_sane(
      "non-sane: or_d recovery branch needs no signature",
      descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/0/*),older(144)))", a));

  registry_clear();
  check("sane control: distinct keys, one timelock kind",
        run(descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/0/*),"
                  "and_v(v:pk([deadbeef/48'/0'/1'/2']%s/0/*),older(144))))",
                  a, b)) == VALIDATION_SUCCESS &&
            registry_count() == 1);
  registry_clear();

  /* A hardened step after the multipath tuple is not derivable from an xpub;
   * the pinned fork refuses it at parse time. */
  const char *hardened_tail =
      descf("wpkh([" FP "/84'/0'/0']%s/<0;1h>/*)", xpub_at("m/84'/0'/0'"));
  check("xpub/<0;1h>/* not accepted",
        run(hardened_tail) != VALIDATION_SUCCESS && registry_count() == 0);
  registry_clear();
}

/* The pinned fork derives keys to find a repeated one however it is written,
 * and still parses a key reused on disjoint paths. */
static void check_duplicate_key(const char *name, const char *desc,
                                bool duplicate) {
  struct wally_descriptor *d = NULL;
  bool parses = wallet_descriptor_parse(
                    desc, NULL, WALLY_NETWORK_BITCOIN_MAINNET, &d) == WALLY_OK;
  wally_descriptor_free(d);
  check(name, parses != duplicate);
}

static void test_duplicate_keys(void) {
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  const char *b_child = xpub_at("m/48'/0'/1'/2'/1");
  const char *b_hex = pub_at("m/48'/0'/1'/2'", false);

  check_duplicate_key(
      "duplicate key: B/0/* then B/<0;1>/*",
      descf("wsh(multi(2,%s/<0;1>/*,%s/0/*,%s/<0;1>/*))", a, b, b), true);
  check_duplicate_key("duplicate key: B/0/* and B/00/*",
                      descf("wsh(multi(2,%s/0/*,%s/0/*,%s/00/*))", a, b, b),
                      true);
  check_duplicate_key("duplicate key: B and its public key in hex",
                      descf("wsh(multi(2,%s,%s,%s))", a, b, b_hex), true);
  check_duplicate_key("duplicate key: B/1/* and B's child xpub at 1",
                      descf("wsh(multi(2,%s/1/*,%s/1/*,%s/*))", a, b, b_child),
                      true);
  check_duplicate_key(
      "disjoint reuse: B/<0;1>/* and B/<2;3>/*",
      descf("wsh(multi(2,%s/<0;1>/*,%s/<0;1>/*,%s/<2;3>/*))", a, b, b), false);
  check_duplicate_key(
      "disjoint reuse: B/7/<0;1>/* and B/8/<0;1>/*",
      descf("wsh(multi(2,%s/<0;1>/*,%s/7/<0;1>/*,%s/8/<0;1>/*))", a, b, b),
      false);
}

/* Every parse is depth-capped; libwally alone would take a deeper nesting. */
static void test_depth_cap(void) {
  const char *a = xpub_at("m/48'/0'/0'/2'");
  char deep[8192], shallow[8192];
  size_t levels[2] = {KERN_DESCRIPTOR_MAX_DEPTH + 8,
                      KERN_DESCRIPTOR_MAX_DEPTH / 2};
  char *out[2] = {deep, shallow};
  for (int k = 0; k < 2; k++) {
    size_t n = 0;
    appendf(out[k], sizeof(deep), &n, "wsh(");
    for (size_t i = 0; i < levels[k]; i++)
      appendf(out[k], sizeof(deep), &n, "and_v(v:older(%zu),", i + 1);
    appendf(out[k], sizeof(deep), &n, "pk([" FP "/48'/0'/0'/2']%s/0/*)", a);
    for (size_t i = 0; i < levels[k]; i++)
      appendf(out[k], sizeof(deep), &n, ")");
    appendf(out[k], sizeof(deep), &n, ")");
  }
  struct wally_descriptor *d = NULL;
  bool raw_ok =
      wally_descriptor_parse(deep, NULL, WALLY_NETWORK_BITCOIN_MAINNET, 0,
                             &d) == WALLY_OK;
  wally_descriptor_free(d);
  d = NULL;
  bool capped = wallet_descriptor_parse(
                    deep, NULL, WALLY_NETWORK_BITCOIN_MAINNET, &d) != WALLY_OK;
  wally_descriptor_free(d);
  d = NULL;
  bool shallow_ok =
      wallet_descriptor_parse(shallow, NULL, WALLY_NETWORK_BITCOIN_MAINNET,
                              &d) == WALLY_OK;
  wally_descriptor_free(d);
  check("nesting past KERN_DESCRIPTOR_MAX_DEPTH is refused",
        raw_ok && capped && shallow_ok);
}

/* Bare top-level scripts parse, but have no address and a scriptPubKey too
 * long for signing to read: refused before any dialog. */
static void test_bare_top_level(void) {
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  const char *cases[][2] = {
      {"bare multi() refused", "multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                               "[deadbeef/48'/0'/1'/2']%s/0/*)"},
      {"bare sortedmulti() refused",
       "sortedmulti(1,[" FP "/48'/0'/0'/2']%s/0/*,"
       "[deadbeef/48'/0'/1'/2']%s/0/*)"},
      {"bare pk() refused", "pk([" FP "/48'/0'/0'/2']%s/0/*)"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    registry_clear();
    const char *desc = descf(cases[i][1], a, b);
    descriptor_validation_result_t loaded = run(desc);
    bool silent = info_calls == 0 && warn_calls == 0;
    check(cases[i][0], loaded == VALIDATION_UNSUPPORTED_TOP_LEVEL && silent &&
                           descriptor_validate_keyed(desc, NULL) ==
                               VALIDATION_UNSUPPORTED_TOP_LEVEL &&
                           registry_count() == 0);
  }
  registry_clear();
  check("sh(multi()) control accepted",
        run(descf("sh(multi(1,[" FP "/48'/0'/0'/1']%s/0/*,"
                  "[deadbeef/48'/0'/1'/1']%s/0/*))",
                  xpub_at("m/48'/0'/0'/1'"), b)) == VALIDATION_SUCCESS);
  check("sh(multi()) script type",
        info_seen.script_type && strcmp(info_seen.script_type, "sh") == 0);
  registry_clear();
}

static void test_key_matching(void) {
  registry_clear();
  const char *foreign =
      descf("wpkh([00000000/84'/0'/0']%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("fingerprint absent from descriptor",
        run(foreign) == VALIDATION_FINGERPRINT_NOT_FOUND);

  const char *wrong_xpub =
      descf("wpkh([" FP "/84'/0'/0']%s/0/*)", xpub_at("m/84'/0'/1'"));
  check("fingerprint matches but xpub differs",
        run(wrong_xpub) == VALIDATION_XPUB_MISMATCH);
  check("xpub mismatch reached no dialog", info_calls == 0);

  const char *wrong_path =
      descf("wpkh([" FP "/84'/0'/1']%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("origin path not matching xpub rejected",
        run(wrong_path) == VALIDATION_XPUB_MISMATCH);
  check("nothing registered after rejections", registry_count() == 0);
}

/* Every key carrying our fingerprint is verified, not only the first. */
static void test_own_keys(void) {
  registry_clear();
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  const char *c = xpub_at("m/48'/0'/2'/2'");
  int idx = -1;

  const char *fake_later =
      descf("wsh(sortedmulti(1,[" FP "/48'/0'/0'/2']%s/0/*,"
            "[" FP "/48'/0'/1'/2']%s/0/*))",
            a, c);
  check("later key claiming our fingerprint rejected",
        run(fake_later) == VALIDATION_XPUB_MISMATCH && info_calls == 0);
  check("keyed validation rejects it too",
        descriptor_validate_keyed(fake_later, NULL) ==
            VALIDATION_XPUB_MISMATCH);

  const char *fake_first =
      descf("wsh(sortedmulti(1,[" FP "/48'/0'/1'/2']%s/0/*,"
            "[" FP "/48'/0'/0'/2']%s/0/*))",
            c, a);
  check("fake first own key still rejected",
        run(fake_first) == VALIDATION_XPUB_MISMATCH);

  const char *fake_same_origin =
      descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/<0;1>/*),"
            "and_v(v:pk([" FP "/48'/0'/0'/2']%s/<2;3>/*),older(144))))",
            a, b);
  check("same-origin key with another xpub rejected",
        run(fake_same_origin) == VALIDATION_XPUB_MISMATCH &&
            descriptor_validate_keyed(fake_same_origin, NULL) ==
                VALIDATION_XPUB_MISMATCH);

  const char *fake_leaf = descf("tr(" NUMS_H ",multi_a(1,[" FP
                                "/86'/0'/0']%s/0/*,[" FP "/86'/0'/1']%s/0/*))",
                                xpub_at("m/86'/0'/0'"), xpub_at("m/86'/0'/2'"));
  check("taproot leaf key claiming our fingerprint rejected",
        run(fake_leaf) == VALIDATION_XPUB_MISMATCH);
  check("no fake registered", registry_count() == 0);

  const char *raw_cosigner = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                                   "[deadbeef/48'/0'/1'/2']02" XONLY_G "))",
                                   a);
  check("raw cosigner key accepted", run(raw_cosigner) == VALIDATION_SUCCESS);
  const char *raw_ours = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                               "[" FP "/48'/0'/1'/2']02" XONLY_G "))",
                               a);
  check("raw key claiming our fingerprint rejected",
        run(raw_ours) == VALIDATION_XPUB_MISMATCH);

  const char *two_ours = descf("wsh(sortedmulti(2,[" FP "/48'/0'/0'/2']%s/0/*,"
                               "[" FP "/48'/0'/1'/2']%s/0/*,"
                               "[deadbeef/48'/0'/2'/2']%s/0/*))",
                               a, b, c);
  check("two genuine own keys accepted", run(two_ours) == VALIDATION_SUCCESS);
  check("keyed validation reports the first own key",
        descriptor_validate_keyed(two_ours, &idx) == VALIDATION_SUCCESS &&
            idx == 0);

  const char *reuse =
      descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/<0;1>/*),"
            "and_v(v:pk([" FP "/48'/0'/0'/2']%s/<2;3>/*),older(144))))",
            a, a);
  check("own key reused across spending paths accepted",
        run(reuse) == VALIDATION_SUCCESS);
  check("only the genuine descriptors registered", registry_count() == 3);
  registry_clear();
}

/* Own keys are compared by key material at the parsed origin path. */
static void test_own_key_material(void) {
  registry_clear();
  const char *a = xpub_at("m/48'/0'/0'/2'");

  const char *rebuilt = xpub_without_parent("m/84'/0'/0'");
  check("rebuilt xpub differs in base58",
        rebuilt[0] && strcmp(rebuilt, xpub_at("m/84'/0'/0'")) != 0);
  const char *no_parent = descf("wpkh([" FP "/84'/0'/0']%s/0/*)", rebuilt);
  check("xpub without its parent fingerprint accepted",
        run(no_parent) == VALIDATION_SUCCESS &&
            descriptor_validate_keyed(no_parent, NULL) == VALIDATION_SUCCESS);

  const char *long_origin = "2147483647'/2147483647'/2147483647'/"
                            "2147483647'/2147483647'/2147483647'";
  char long_path[80];
  snprintf(long_path, sizeof(long_path), "m/%s", long_origin);
  const char *long_desc =
      descf("wpkh([" FP "/%s]%s/0/*)", long_origin, xpub_at(long_path));
  check("origin over 69 characters verified at its full path",
        strlen(long_origin) > 69 && run(long_desc) == VALIDATION_SUCCESS);

  const char *master = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                             "[" FP "]%s/0/*))",
                             a, xpub_at("m"));
  check("master key carrying our fingerprint accepted",
        run(master) == VALIDATION_SUCCESS);

  const char *deepest = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                              "[" FP "/0/1/2/3/4/5/6/7/8/9]%s/0/*))",
                              a, xpub_at("m/0/1/2/3/4/5/6/7/8/9"));
  check("origin at the derivation limit accepted",
        run(deepest) == VALIDATION_SUCCESS);
  const char *too_deep = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                               "[" FP "/0/1/2/3/4/5/6/7/8/9/10]%s/0/*))",
                               a, xpub_at("m/0/1/2/3/4/5/6/7/8/9"));
  check("origin deeper than the derivation limit rejected",
        run(too_deep) == VALIDATION_UNSUPPORTED_KEY_ORIGIN && info_calls == 0 &&
            descriptor_validate_keyed(too_deep, NULL) ==
                VALIDATION_UNSUPPORTED_KEY_ORIGIN);
  check("four descriptors registered", registry_count() == 4);
  registry_clear();
}

/* A raw own key is checked against our public key at its full origin path. The
 * first own key is the registry's, so it must be an xpub with an origin of one
 * to six steps. */
static void test_raw_and_registry_keys(void) {
  registry_clear();
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  const char *t = xpub_at("m/86'/0'/0'");
  const char *raw = pub_at("m/48'/0'/1'/2'/0/0", false);

  const char *raw_later = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                                "[" FP "/48'/0'/1'/2'/0/0]%s))",
                                a, raw);
  check("genuine raw own key accepted",
        run(raw_later) == VALIDATION_SUCCESS &&
            descriptor_validate_keyed(raw_later, NULL) == VALIDATION_SUCCESS);
  const char *raw_moved = descf("wsh(multi(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                                "[" FP "/48'/0'/1'/2'/0/1]%s))",
                                a, raw);
  check("raw own key at another path rejected",
        run(raw_moved) == VALIDATION_XPUB_MISMATCH);

  const char *leaf = descf("tr(" NUMS_H ",multi_a(1,[" FP "/86'/0'/0']%s/0/*,"
                           "[" FP "/86'/0'/1'/0/0]%s))",
                           t, pub_at("m/86'/0'/1'/0/0", true));
  check("genuine x-only own leaf key accepted",
        run(leaf) == VALIDATION_SUCCESS);
  const char *leaf_compressed =
      descf("tr(" NUMS_H ",multi_a(1,[" FP "/86'/0'/0']%s/0/*,"
            "[" FP "/86'/0'/1'/0/1]%s))",
            t, pub_at("m/86'/0'/1'/0/1", false));
  check("compressed own leaf key compared as x-only",
        run(leaf_compressed) == VALIDATION_SUCCESS);
  const char *leaf_moved = descf("tr(" NUMS_H ",multi_a(1,[" FP
                                 "/86'/0'/0']%s/0/*,[" FP "/86'/0'/1'/0/0]%s))",
                                 t, pub_at("m/86'/0'/1'/0/2", true));
  check("x-only own leaf key at another path rejected",
        run(leaf_moved) == VALIDATION_XPUB_MISMATCH);
  const char *internal_and_leaf =
      descf("tr([" FP "/86'/0'/0']%s/0/*,pk([" FP "/86'/0'/1']%s/0/*))", t,
            xpub_at("m/86'/0'/1'"));
  check("own internal and leaf keys accepted",
        run(internal_and_leaf) == VALIDATION_SUCCESS &&
            info_seen.tr_keypath == TR_KEYPATH_OURS);

  const char *raw_first = descf("wsh(multi(1,[" FP "/48'/0'/1'/2'/0/0]%s,"
                                "[" FP "/48'/0'/0'/2']%s/0/*))",
                                raw, a);
  check("raw first own key rejected before any dialog",
        run(raw_first) == VALIDATION_UNSUPPORTED_KEY_ORIGIN &&
            info_calls == 0 &&
            descriptor_validate_keyed(raw_first, NULL) ==
                VALIDATION_UNSUPPORTED_KEY_ORIGIN);
  const char *master_first = descf("wsh(multi(1,[" FP "]%s/0/*,"
                                   "[deadbeef/48'/0'/1'/2']%s/0/*))",
                                   xpub_at("m"), b);
  check("master first own key rejected before any dialog",
        run(master_first) == VALIDATION_UNSUPPORTED_KEY_ORIGIN &&
            info_calls == 0 &&
            descriptor_validate_keyed(master_first, NULL) ==
                VALIDATION_UNSUPPORTED_KEY_ORIGIN);
  const char *deep_first =
      descf("wsh(multi(1,[" FP "/48'/0'/0'/2'/0'/0'/0']%s/0/*,"
            "[deadbeef/48'/0'/1'/2']%s/0/*))",
            xpub_at("m/48'/0'/0'/2'/0'/0'/0'"), b);
  check("first own key origin over six steps rejected before any dialog",
        run(deep_first) == VALIDATION_UNSUPPORTED_KEY_ORIGIN &&
            info_calls == 0 &&
            descriptor_validate_keyed(deep_first, NULL) ==
                VALIDATION_UNSUPPORTED_KEY_ORIGIN);
  check("only the accepted descriptors registered", registry_count() == 4);
  registry_clear();
}

static void test_single_sig_success(void) {
  registry_clear();
  check("single-sig wpkh accepted", run(wpkh84()) == VALIDATION_SUCCESS);
  check("completion carries user data", done_user_data == &marker);
  check("info dialog shown once, no warning",
        info_calls == 1 && warn_calls == 0);
  check("info: single key, not multisig, not miniscript",
        info_seen.num_keys == 1 && !info_seen.is_multisig &&
            !info_seen.is_miniscript && info_seen.threshold == 0);
  check("info: fingerprint upper-case hex",
        strcmp(info_seen.keys[0].fingerprint_hex, FP_UPPER) == 0);
  check("info: derivation path",
        strcmp(info_seen.keys[0].derivation, "m/84'/0'/0'") == 0);
  check("info: xpub",
        strcmp(info_seen.keys[0].xpub, xpub_at("m/84'/0'/0'")) == 0);
  check("info: not taproot", info_seen.tr_keypath == TR_KEYPATH_NONE);
  check("info: script type wpkh",
        info_seen.script_type && strcmp(info_seen.script_type, "wpkh") == 0);
  check("registered once in the session", registry_count() == 1);
  check("session label names the script type",
        registry_has_label("Single-sig (wpkh)"));
  check("session id derives from the checksum",
        strncmp(registry_get(0)->id, "desc_", 5) == 0 &&
            strlen(registry_get(0)->id) == 13);
  check("session entry is not persisted",
        !registry_get(0)->persisted && storage_saves == 0);

  registry_clear();
  capture_reset();
  info_answer = false;
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, info_cb, NULL);
  check("declining the info dialog", done_result == VALIDATION_USER_DECLINED);
  check("declined descriptor not registered", registry_count() == 0);

  capture_reset();
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, NULL, NULL);
  check("NULL info callback auto-confirms",
        done_result == VALIDATION_SUCCESS && registry_count() == 1);

  registry_clear();
  const char *pkh =
      descf("pkh([" FP "/44'/0'/0']%s/0/*)", xpub_at("m/44'/0'/0'"));
  check("legacy pkh accepted", run(pkh) == VALIDATION_SUCCESS);
  check("pkh labelled", registry_has_label("Single-sig (pkh)"));
  const char *sh_wpkh =
      descf("sh(wpkh([" FP "/49'/0'/0']%s/0/*))", xpub_at("m/49'/0'/0'"));
  check("nested sh(wpkh) accepted", run(sh_wpkh) == VALIDATION_SUCCESS);
  check("sh(wpkh) labelled", registry_has_label("Single-sig (sh(wpkh))"));
  const char *tr86 =
      descf("tr([" FP "/86'/0'/0']%s/0/*)", xpub_at("m/86'/0'/0'"));
  check("BIP86 tr accepted", run(tr86) == VALIDATION_SUCCESS);
  check("BIP86 key-path is ours", info_seen.tr_keypath == TR_KEYPATH_OURS);
  check("tr labelled", registry_has_label("Single-sig (tr)"));
  check("three descriptors registered", registry_count() == 3);
}

static void test_purpose_binding_warning(void) {
  registry_clear();
  const char *mixed =
      descf("wpkh([" FP "/44'/0'/0']%s/0/*)", xpub_at("m/44'/0'/0'"));

  capture_reset();
  warn_auto = false;
  info_auto = false;
  descriptor_validate_and_load(mixed, done_cb, warn_cb, info_cb, NULL);
  check("purpose/script mismatch raises the warning first",
        warn_calls == 1 && info_calls == 0 && done_calls == 0);
  check("warning names the purpose and the script",
        strstr(warn_msg, "purpose-44") && strstr(warn_msg, "wpkh"));
  warn_proceed(true, NULL);
  check("accepting the warning shows the info dialog",
        info_calls == 1 && done_calls == 0);
  info_proceed(true, NULL);
  check("accepting both loads the descriptor",
        done_result == VALIDATION_SUCCESS && registry_count() == 1);

  registry_clear();
  capture_reset();
  warn_answer = false;
  descriptor_validate_and_load(mixed, done_cb, warn_cb, info_cb, NULL);
  check("declining the warning stops the flow",
        done_result == VALIDATION_USER_DECLINED && info_calls == 0 &&
            registry_count() == 0);

  capture_reset();
  descriptor_validate_and_load(mixed, done_cb, NULL, info_cb, NULL);
  check("NULL warning callback auto-declines",
        done_result == VALIDATION_USER_DECLINED && info_calls == 0);

  const char *sh_wsh_84 =
      descf("sh(wpkh([" FP "/84'/0'/0']%s/0/*))", xpub_at("m/84'/0'/0'"));
  capture_reset();
  warn_auto = false;
  descriptor_validate_and_load(sh_wsh_84, done_cb, warn_cb, info_cb, NULL);
  check("purpose 84 inside sh(wpkh) warns with the wrapper name",
        warn_calls == 1 && strstr(warn_msg, "purpose-84") &&
            strstr(warn_msg, "sh(wpkh)"));
  warn_proceed(false, NULL);
  check("conventional descriptor never warns",
        run(wpkh84()) == VALIDATION_SUCCESS && warn_calls == 0);
  registry_clear();
}

static void test_multisig_and_miniscript(void) {
  registry_clear();
  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  const char *c = xpub_at("m/48'/0'/2'/2'");

  const char *ms2of3 = descf("wsh(sortedmulti(2,[" FP "/48'/0'/0'/2']%s/0/*,"
                             "[deadbeef/48'/0'/1'/2']%s/0/*,%s/0/*))",
                             a, b, c);
  check("2-of-3 sortedmulti accepted", run(ms2of3) == VALIDATION_SUCCESS);
  check("info: multisig 2 of 3",
        info_seen.is_multisig && !info_seen.is_miniscript &&
            info_seen.threshold == 2 && info_seen.num_keys == 3 &&
            info_seen.is_sorted);
  check("info: cosigner fingerprint reported",
        strcmp(info_seen.keys[1].fingerprint_hex, "DEADBEEF") == 0 &&
            strcmp(info_seen.keys[1].derivation, "m/48'/0'/1'/2'") == 0);
  check("info: originless key reported as N/A",
        strcmp(info_seen.keys[2].fingerprint_hex, "N/A") == 0 &&
            strcmp(info_seen.keys[2].derivation, "N/A") == 0 &&
            strcmp(info_seen.keys[2].xpub, c) == 0);
  check("session label sortedmulti 2 of 3",
        registry_has_label("sortedmulti 2 of 3"));

  const char *ms_ours_last = descf("wsh(multi(1,[deadbeef/48'/0'/1'/2']%s/0/*,"
                                   "[" FP "/48'/0'/0'/2']%s/0/*))",
                                   b, a);
  check("our key found at a later index",
        run(ms_ours_last) == VALIDATION_SUCCESS);
  check("info: multi is not sorted", info_seen.is_multisig &&
                                         !info_seen.is_sorted &&
                                         info_seen.threshold == 1);
  check("session label multi 1 of 2", registry_has_label("multi 1 of 2"));

  const char *msc1 = descf("wsh(and_v(v:pk([" FP "/48'/0'/0'/2']%s/0/*),"
                           "older(144)))",
                           a);
  check("wsh miniscript accepted", run(msc1) == VALIDATION_SUCCESS);
  check("info: miniscript with one key", info_seen.is_miniscript &&
                                             !info_seen.is_multisig &&
                                             info_seen.num_keys == 1);
  check("info: policy string rendered",
        strstr(info_seen.policy, "older(144)") &&
            strstr(info_seen.policy, "pk(A)"));
  check("session label Miniscript (1 key)",
        registry_has_label("Miniscript (1 key)"));

  const char *msc2 = descf("wsh(or_d(pk([" FP "/48'/0'/0'/2']%s/0/*),"
                           "and_v(v:pk([deadbeef/48'/0'/1'/2']%s/0/*),"
                           "older(144))))",
                           a, b);
  check("two-key miniscript accepted", run(msc2) == VALIDATION_SUCCESS);
  check("session label Miniscript (2 keys)",
        registry_has_label("Miniscript (2 keys)"));
  check("four session entries", registry_count() == 4);
  registry_clear();
}

static void test_taproot_keypath(void) {
  registry_clear();
  const char *ours = xpub_at("m/86'/0'/0'");
  const char *other = xpub_at("m/86'/0'/1'");

  const char *bare_internal =
      descf("tr(" XONLY_G ",pk([" FP "/86'/0'/0']%s/0/*))", ours);
  check("script tree with bare non-NUMS internal key rejected",
        run(bare_internal) == VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE);
  check("taproot rejection is silent", info_calls == 0);

  const char *nums_internal =
      descf("tr(" NUMS_H ",pk([" FP "/86'/0'/0']%s/0/*))", ours);
  check("script tree with NUMS internal key accepted",
        run(nums_internal) == VALIDATION_SUCCESS);
  check("info: key-path classified NUMS",
        info_seen.tr_keypath == TR_KEYPATH_NUMS);
  check("info: pk() leaf is a policy, not a multisig",
        info_seen.is_miniscript && !info_seen.is_multisig &&
            strcmp(info_seen.policy, "tr(A,pk(B))") == 0);
  check("session label Miniscript (2 keys)",
        registry_has_label("Miniscript (2 keys)"));
  registry_clear();

  const char *pk_tree = descf("tr(" NUMS_H ",{pk([" FP "/86'/0'/0']%s/0/*),"
                              "pk([deadbeef/86'/0'/1']%s/0/*)})",
                              ours, other);
  check("NUMS tree of two pk() leaves accepted",
        run(pk_tree) == VALIDATION_SUCCESS);
  check("info: pk() tree is a policy, not a multisig",
        info_seen.is_miniscript && !info_seen.is_multisig &&
            info_seen.threshold == 0 &&
            strcmp(info_seen.policy, "tr(A,{pk(B),pk(C)})") == 0);
  check("pk() tree session label Miniscript (3 keys)",
        registry_has_label("Miniscript (3 keys)"));

  const char *nums_compressed =
      descf("tr(02" NUMS_H ",pk([" FP "/86'/0'/0']%s/0/*))", ours);
  check("compressed NUMS form accepted",
        run(nums_compressed) == VALIDATION_SUCCESS &&
            info_seen.tr_keypath == TR_KEYPATH_NUMS);

  const char *external_internal =
      descf("tr([deadbeef/86'/0'/1']%s/0/*,pk([" FP "/86'/0'/0']%s/0/*))",
            other, ours);
  check("origin-bearing external internal key accepted",
        run(external_internal) == VALIDATION_SUCCESS);
  check("info: key-path classified external",
        info_seen.tr_keypath == TR_KEYPATH_EXTERNAL);

  const char *ours_internal =
      descf("tr([" FP "/86'/0'/0']%s/0/*,pk([deadbeef/86'/0'/1']%s/0/*))", ours,
            other);
  check("our key as internal with a tree accepted",
        run(ours_internal) == VALIDATION_SUCCESS &&
            info_seen.tr_keypath == TR_KEYPATH_OURS);
  check("info: our internal key with a pk() leaf is a policy",
        info_seen.is_miniscript && !info_seen.is_multisig &&
            strcmp(info_seen.policy, "tr(A,pk(B))") == 0);

  const char *multi_a =
      descf("tr(" NUMS_H ",multi_a(2,[" FP "/86'/0'/0']%s/0/*,"
            "[deadbeef/86'/0'/1']%s/0/*))",
            ours, other);
  check("tr multi_a leaf accepted", run(multi_a) == VALIDATION_SUCCESS);
  registry_clear();
}

/* tr(NUMS, multi_a(1, ours, cosigner...)) with num_keys distinct keys in all,
 * or, when `repeat`, one cosigner xpub at a different path in each slot. */
static const char *tr_multi_a_keys(char *out, size_t len, int num_keys,
                                   bool repeat) {
  size_t n = 0;
  appendf(out, len, &n, "tr(" NUMS_H ",multi_a(1,[" FP "/86'/0'/0']%s/0/*",
          X86_0);
  for (int i = 2; i < num_keys; i++)
    appendf(out, len, &n, ",[deadbeef/86'/0'/1']%s/%d/*",
            repeat ? X86_1 : XCOS[i - 2], i);
  appendf(out, len, &n, "))");
  return out;
}

static const char *tr_multi_a(char *out, size_t len, int num_keys) {
  return tr_multi_a_keys(out, len, num_keys, false);
}

/* Keys are shown by letter ID, A to Z, but tr() can hold more keys. */
static void test_key_cap(void) {
  registry_clear();
  char buf[8192];
  const char *over = tr_multi_a(buf, sizeof(buf), DESCRIPTOR_INFO_MAX_KEYS + 1);
  check("27 keys rejected as too many keys",
        run(over) == VALIDATION_TOO_MANY_KEYS && info_calls == 0);
  check("keyed validation rejects 27 keys too",
        descriptor_validate_keyed(over, NULL) == VALIDATION_TOO_MANY_KEYS);

  const char *full = tr_multi_a(buf, sizeof(buf), DESCRIPTOR_INFO_MAX_KEYS);
  check("26 keys accepted", run(full) == VALIDATION_SUCCESS);
  check("info: all 26 keys listed with a policy",
        info_seen.num_keys == DESCRIPTOR_INFO_MAX_KEYS &&
            strcmp(info_seen.keys[25].fingerprint_hex, "DEADBEEF") == 0 &&
            strstr(info_seen.policy, ",Y,Z))") != NULL);
  check("only the 26-key descriptor registered", registry_count() == 1);
  registry_clear();

  /* The cap counts keys, not the expressions that use them. */
  const char *reused = tr_multi_a_keys(buf, sizeof(buf), 30, true);
  check("three keys over 30 expressions accepted",
        run(reused) == VALIDATION_SUCCESS && info_seen.num_keys == 3 &&
            strncmp(info_seen.policy, "tr(A,multi_a(1,B,C,C,", 21) == 0 &&
            strstr(info_seen.policy, "D") == NULL);
  check("info: a reused key is listed once",
        strcmp(info_seen.keys[2].fingerprint_hex, "DEADBEEF") == 0 &&
            strcmp(info_seen.keys[2].xpub, X86_1) == 0);
  registry_clear();
}

/* The load dialog gets the whole policy, however long. */
static void test_long_policy(void) {
  registry_clear();
  char tail[1024], expected[1024];
  size_t n = 0;
  for (int i = 1; i <= 7; i++) {
    char hash[65];
    memset(hash, '0' + i, 64);
    hash[64] = '\0';
    appendf(tail, sizeof(tail), &n,
            i < 7 ? "and_v(v:sha256(%s)," : "sha256(%s)))))))))", hash);
  }
  snprintf(expected, sizeof(expected), "tr(A,and_v(v:pk(B),%s", tail);
  const char *desc = descf(
      "tr(" NUMS_H ",and_v(v:pk([" FP "/86'/0'/0']%s/0/*),%s", X86_0, tail);
  check("long tr() policy accepted", run(desc) == VALIDATION_SUCCESS);
  check("info: policy longer than 511 characters kept whole",
        strlen(info_seen.policy) > 511 &&
            strcmp(info_seen.policy, expected) == 0);
  registry_clear();
}

static void test_musig(void) {
  registry_clear();
  const char *ours = xpub_at("m/86'/0'/0'");
  const char *other = xpub_at("m/86'/0'/1'");

  const char *aggregate_then_derive =
      descf("tr(musig([" FP "/86'/0'/0']%s,[deadbeef/86'/0'/1']%s)/<0;1>/*)",
            ours, other);
  check("musig() aggregate then derive accepted",
        run(aggregate_then_derive) == VALIDATION_SUCCESS);
  check("info: one key of two musig() participants",
        info_seen.num_keys == 1 && info_seen.musig_participants == 2);
  check("info: our participant shown",
        strcmp(info_seen.keys[0].fingerprint_hex, FP_UPPER) == 0 &&
            strcmp(info_seen.keys[0].xpub, ours) == 0);
  check("info: participants listed in place of a path",
        strcmp(info_seen.keys[0].derivation, "musig(" FP_UPPER ",DEADBEEF)") ==
            0);
  check("info: musig() internal key with us is ours",
        info_seen.tr_keypath == TR_KEYPATH_OURS);
  check("musig() labelled MuSig2", registry_has_label("MuSig2 (2 keys)"));
  const registry_entry_t *entry = registry_get(0);
  check("registry: our key is the musig() at index 0",
        registry_count() == 1 && entry->my_key_index == 0);
  registry_clear();

  const char *derive_then_aggregate = descf(
      "tr(musig([deadbeef/86'/0'/1']%s/<0;1>/*,[" FP "/86'/0'/0']%s/<0;1>/*))",
      other, ours);
  check("musig() derive then aggregate accepted, our key second",
        run(derive_then_aggregate) == VALIDATION_SUCCESS &&
            strcmp(info_seen.keys[0].derivation,
                   "musig(DEADBEEF," FP_UPPER ")") == 0);
  registry_clear();

  const char *with_tree = descf("tr(musig([" FP "/86'/0'/0']%s,[deadbeef/86'/"
                                "0'/1']%s)/<0;1>/*,pk([deadbeef/86'/0'/2']%s/"
                                "<0;1>/*))",
                                ours, other, xpub_at("m/86'/0'/2'"));
  check("musig() internal key with a script tree accepted",
        run(with_tree) == VALIDATION_SUCCESS);
  check("musig() with other keys is not labelled MuSig2",
        !registry_has_label("MuSig2 (2 keys)"));
  registry_clear();

  const char *no_origin =
      descf("tr(musig([" FP "/86'/0'/0']%s,%s)/<0;1>/*,pk([deadbeef/86'/0'/"
            "1']%s/<0;1>/*))",
            ours, other, other);
  check("musig() internal key with a participant of no origin rejected",
        run(no_origin) == VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE);

  const char *wrong_xpub =
      descf("tr(musig([" FP "/86'/0'/0']%s,[deadbeef/86'/0'/1']%s)/<0;1>/*)",
            other, ours);
  check("musig() participant with our fingerprint and another xpub rejected",
        run(wrong_xpub) == VALIDATION_XPUB_MISMATCH);

  const char *foreign =
      descf("tr(musig([deadbeef/86'/0'/0']%s,[f00dbabe/86'/0'/1']%s)/<0;1>/*)",
            ours, other);
  check("musig() without our fingerprint rejected",
        run(foreign) == VALIDATION_FINGERPRINT_NOT_FOUND);
  check("musig() rejections register nothing", registry_count() == 0);
}

static void test_leaf_musig(void) {
  registry_clear();
  const char *ours = xpub_at("m/86'/0'/0'");
  const char *other = xpub_at("m/86'/0'/1'");
  const char *internal = xpub_at("m/86'/0'/2'");

  const char *leaf = descf("tr([deadbeef/86'/0'/2']%s/<0;1>/*,pk(musig([" FP
                           "/86'/0'/0']%s,[deadbeef/86'/0'/1']%s)/<0;1>/*))",
                           internal, ours, other);
  check("musig() in a leaf accepted", run(leaf) == VALIDATION_SUCCESS);
  check("info: the leaf musig() lists its participants",
        info_seen.num_keys == 2 && info_seen.musig_participants == 2 &&
            strcmp(info_seen.keys[1].fingerprint_hex, FP_UPPER) == 0 &&
            strcmp(info_seen.keys[1].derivation,
                   "musig(" FP_UPPER ",DEADBEEF)") == 0);
  check("info: the internal key is another's",
        info_seen.tr_keypath == TR_KEYPATH_EXTERNAL);
  char *text = NULL;
  check("the leaf musig() is written back as it came",
        registry_count() == 1 &&
            descriptor_string_from_descriptor(registry_get(0)->desc, &text) &&
            strstr(text, ",pk(musig([" FP "/86h/0h/0h]") != NULL &&
            strstr(text, ")/<0;1>/*))#") != NULL);
  free(text);
  registry_clear();

  char checksum[9];
  check("checksum of the leaf musig() descriptor",
        descriptor_checksum_from_string(leaf, checksum));
  check("a leaf musig() descriptor with its checksum accepted",
        run(descf("%s#%s", leaf, checksum)) == VALIDATION_SUCCESS);
  registry_clear();
  checksum[0] = checksum[0] == 'q' ? 'p' : 'q';
  check("a leaf musig() descriptor with another checksum rejected",
        run(descf("%s#%s", leaf, checksum)) == VALIDATION_PARSE_ERROR);

  const char *derived =
      descf("tr([deadbeef/86'/0'/2']%s/<0;1>/*,pk(musig([" FP
            "/86'/0'/0']%s/<0;1>/*,[deadbeef/86'/0'/1']%s/<0;1>/*)))",
            internal, ours, other);
  check("a leaf musig() of derived participants rejected",
        run(derived) == VALIDATION_PARSE_ERROR);
  check("leaf musig() rejections register nothing", registry_count() == 0);
}

static void test_network(void) {
  registry_clear();
  key_unload();
  wallet_cleanup();
  check("reload key as testnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", true));
  char tpub[120];
  snprintf(tpub, sizeof(tpub), "%s", xpub_at("m/84'/1'/0'"));
  check("testnet key yields a tpub", strncmp(tpub, "tpub", 4) == 0);
  key_unload();
  check("reload key as mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  check("wallet re-initialises", wallet_init(WALLET_NETWORK_MAINNET));

  const char *testnet_desc = descf("wpkh([" FP "/84'/1'/0']%s/0/*)", tpub);
  check("tpub descriptor on a mainnet wallet is a network mismatch",
        run(testnet_desc) == VALIDATION_NETWORK_MISMATCH);

  const char *mainnet_desc = wpkh84();
  char *address = NULL;
  check("wallet switches to regtest",
        key_set_network(true) && wallet_init(WALLET_NETWORK_REGTEST));
  check("xpub descriptor on a regtest wallet is a network mismatch",
        run(mainnet_desc) == VALIDATION_NETWORK_MISMATCH);
  check("tpub descriptor on a regtest wallet gives bcrt addresses",
        run(testnet_desc) == VALIDATION_SUCCESS && registry_count() == 1 &&
            wally_descriptor_to_address(registry_get(0)->desc, 0, 0, 0, 0,
                                        &address) == WALLY_OK &&
            strncmp(address, "bcrt1", 5) == 0);
  wally_free_string(address);
  registry_clear();
  check("wallet switches back to mainnet",
        key_set_network(false) && wallet_init(WALLET_NETWORK_MAINNET));
}

static void test_dedup(void) {
  registry_clear();
  check("first load succeeds", run(wpkh84()) == VALIDATION_SUCCESS);
  char first_id[REGISTRY_ID_MAX_LEN];
  snprintf(first_id, sizeof(first_id), "%s", registry_get(0)->id);
  check("keyed success reports the registered session id",
        strcmp(done_registry_id, first_id) == 0);

  check("second load of the same descriptor is a duplicate",
        run(wpkh84()) == VALIDATION_DUPLICATE);
  check("duplicate is silent", info_calls == 0);
  check("duplicate outcome names the existing entry",
        strcmp(done_registry_id, first_id) == 0);

  const char *h_variant =
      descf("wpkh([" FP "/84h/0h/0h]%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("h-notation variant is the same descriptor",
        run(h_variant) == VALIDATION_DUPLICATE);
  check("still exactly one entry", registry_count() == 1);

  const char *upper =
      descf("wpkh([" FP_UPPER "/84'/0'/0']%s/0/*)", xpub_at("m/84'/0'/0'"));
  check("uppercase fingerprint is the same descriptor",
        run(upper) == VALIDATION_DUPLICATE);

  const char *a = xpub_at("m/48'/0'/0'/2'");
  const char *b = xpub_at("m/48'/0'/1'/2'");
  check("sortedmulti loads",
        run(descf("wsh(sortedmulti(1,[" FP "/48'/0'/0'/2']%s/0/*,"
                  "[deadbeef/48'/0'/1'/2']%s/0/*))",
                  a, b)) == VALIDATION_SUCCESS);
  check("sortedmulti with its keys in another order is the same descriptor",
        run(descf("wsh(sortedmulti(1,[deadbeef/48'/0'/1'/2']%s/0/*,"
                  "[" FP "/48'/0'/0'/2']%s/0/*))",
                  b, a)) == VALIDATION_DUPLICATE);
  check("drop the sortedmulti entry", registry_remove_at(1));

  const char *other =
      descf("wpkh([" FP "/84'/0'/1']%s/0/*)", xpub_at("m/84'/0'/1'"));
  check("different account is not a duplicate",
        run(other) == VALIDATION_SUCCESS && registry_count() == 2);
  check("distinct ids", strcmp(registry_get(0)->id, registry_get(1)->id) != 0);
  check("new keyed success reports its own session id",
        strcmp(done_registry_id, registry_get(1)->id) == 0);

  registry_clear();
  check("cleared session accepts the descriptor again",
        run(wpkh84()) == VALIDATION_SUCCESS);
  registry_clear();
}

/* descriptor_validate_and_load_persistent() registers under the id it is
 * given, so a descriptor already loaded gets a second id. */
static void test_persistent_registration(void) {
  registry_clear();
  check("seed descriptor loads", run(wpkh84()) == VALIDATION_SUCCESS);

  capture_reset();
  id_loc_calls = 0;
  descriptor_validate_and_load_persistent(wpkh84(), done_cb, warn_cb, info_cb,
                                          id_loc_cb, &marker);
  check("persistent registration of a loaded descriptor is reviewed",
        done_result == VALIDATION_SUCCESS && info_calls == 1);
  check("persistent registration requests the storage id", id_loc_calls == 1);
  check("persistent registration adds a second entry",
        registry_count() == 2 && registry_find_by_id("persisted") &&
            registry_find_by_id("persisted")->persisted);
  check("persistent success reports the registered id",
        strcmp(done_registry_id, "persisted") == 0);
  registry_clear();
}

static void test_generation_guard(void) {
  registry_clear();
  capture_reset();
  info_auto = false;
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, info_cb, NULL);
  void (*canceled_proceed)(bool, void *) = info_proceed;
  descriptor_validation_cancel();
  descriptor_validation_cancel();
  canceled_proceed(true, NULL);
  check("session cancellation ignores pending confirmation",
        done_calls == 0 && registry_count() == 0);
  capture_reset();
  info_auto = false;
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, info_cb, NULL);
  void (*stale_proceed)(bool, void *) = info_proceed;
  check("first flow waits on the info dialog",
        info_calls == 1 && done_calls == 0 && stale_proceed != NULL);

  const char *other =
      descf("wpkh([" FP "/84'/0'/1']%s/0/*)", xpub_at("m/84'/0'/1'"));
  capture_reset();
  descriptor_validate_and_load(other, done_cb, warn_cb, info_cb, NULL);
  check("second flow completes while the first is abandoned",
        done_calls == 1 && done_result == VALIDATION_SUCCESS &&
            registry_count() == 1);

  stale_proceed(true, NULL);
  check("stale confirmation from the abandoned flow is ignored",
        done_calls == 1 && registry_count() == 1);
  check("abandoned descriptor was never registered",
        !registry_entry_is_text(registry_get(0), wpkh84()));

  capture_reset();
  info_auto = false;
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, info_cb, NULL);
  void (*live_proceed)(bool, void *) = info_proceed;
  live_proceed(true, NULL);
  check("live confirmation completes its flow",
        done_calls == 1 && done_result == VALIDATION_SUCCESS &&
            registry_count() == 2);
  live_proceed(true, NULL);
  check("repeated confirmation is a no-op",
        done_calls == 1 && registry_count() == 2);
  registry_clear();

  capture_reset();
  warn_auto = false;
  const char *mixed =
      descf("wpkh([" FP "/44'/0'/0']%s/0/*)", xpub_at("m/44'/0'/0'"));
  descriptor_validate_and_load(mixed, done_cb, warn_cb, info_cb, NULL);
  void (*stale_warn)(bool, void *) = warn_proceed;
  check("warning flow waits", warn_calls == 1 && done_calls == 0);
  capture_reset();
  descriptor_validate_and_load(wpkh84(), done_cb, warn_cb, info_cb, NULL);
  check("new flow completes while a warning was pending",
        done_result == VALIDATION_SUCCESS);
  stale_warn(true, NULL);
  check("stale warning confirmation is ignored",
        done_calls == 1 && registry_count() == 1);
  registry_clear();
}

/* The network of a watch-only load comes from its keys. */
static void test_watch_only_network(const char *mainnet_desc) {
  static const struct {
    const char *name;
    const char *desc; /* NULL for mainnet_desc */
    wallet_network_t test_network, expected;
    int parses;
    const char *hrp;
  } cases[] = {
      {"xpub is mainnet", NULL, WALLET_NETWORK_TESTNET, WALLET_NETWORK_MAINNET,
       1, "bc1"},
      {"xpub is mainnet under the regtest setting", NULL,
       WALLET_NETWORK_REGTEST, WALLET_NETWORK_MAINNET, 1, "bc1"},
      {"tpub is testnet", FOREIGN_TPUB_DESC, WALLET_NETWORK_TESTNET,
       WALLET_NETWORK_TESTNET, 2, "tb1"},
      {"tpub is regtest under the regtest setting", FOREIGN_TPUB_DESC,
       WALLET_NETWORK_REGTEST, WALLET_NETWORK_REGTEST, 2, "bcrt1"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const char *desc = cases[i].desc ? cases[i].desc : mainnet_desc;
    char name[96];
    char *address = NULL;
    wallet_clear_watch_only();
    parse_calls = 0;
    bool loaded =
        run_watch_on(desc, cases[i].test_network) == VALIDATION_SUCCESS &&
        registry_count() == 1;
    snprintf(name, sizeof(name), "watch-only: %s", cases[i].name);
    check(name, loaded && wallet_is_watch_only() &&
                    wallet_get_network() == cases[i].expected &&
                    wally_descriptor_to_address(registry_get(0)->desc, 0, 0, 0,
                                                0, &address) == WALLY_OK &&
                    strncmp(address, cases[i].hrp, strlen(cases[i].hrp)) == 0);
    snprintf(name, sizeof(name),
             "watch-only: %s, parsed once per network tried", cases[i].name);
    check(name, parse_calls == cases[i].parses);
    wally_free_string(address);
  }
  wallet_clear_watch_only();
  check("watch-only: garbage is a parse error outside watch-only mode",
        run_watch("wpkh(nope)") == VALIDATION_PARSE_ERROR &&
            !wallet_is_watch_only() && registry_count() == 0);
}

/* A load that does not finish leaves the wallet's mode and network alone. */
static void test_watch_only_unfinished(const char *mainnet_desc) {
  wallet_set_watch_only(WALLET_NETWORK_REGTEST);
  wallet_clear_watch_only();

  check("watch-only: a rejected load does not enter watch-only mode",
        run_watch(descf("tr(" XONLY_G ",pk([cafebabe/86'/0'/0']%s/0/*))",
                        X86_0)) == VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE &&
            !wallet_is_watch_only() &&
            wallet_get_network() == WALLET_NETWORK_REGTEST);

  capture_reset();
  info_answer = false;
  descriptor_validate_and_load_watch_only(mainnet_desc, WALLET_NETWORK_TESTNET,
                                          done_cb, info_cb, NULL);
  check("watch-only: a declined load does not enter watch-only mode",
        done_result == VALIDATION_USER_DECLINED && !wallet_is_watch_only() &&
            wallet_get_network() == WALLET_NETWORK_REGTEST);

  capture_reset();
  info_auto = false;
  descriptor_validate_and_load_watch_only(mainnet_desc, WALLET_NETWORK_TESTNET,
                                          done_cb, info_cb, NULL);
  descriptor_validation_cancel();
  check("watch-only: a canceled load does not enter watch-only mode",
        info_calls == 1 && done_calls == 0 && !wallet_is_watch_only() &&
            wallet_get_network() == WALLET_NETWORK_REGTEST);
}

static void test_watch_only(void) {
  registry_clear();
  const char *foreign = descf("wpkh([deadbeef/84'/0'/0']%s/0/*)", X84_0);
  check("watch-only refused while a key is loaded",
        run_watch(foreign) == VALIDATION_INTERNAL_ERROR && info_calls == 0 &&
            registry_count() == 0 && !wallet_is_watch_only());

  key_unload();
  wallet_cleanup();

  check("keyed validation without a key is an internal error",
        run(foreign) == VALIDATION_INTERNAL_ERROR);

  test_watch_only_network(foreign);
  test_watch_only_unfinished(foreign);

  check("watch-only loads a foreign descriptor",
        run_watch(foreign) == VALIDATION_SUCCESS);
  check("watch-only success leaves registry_id empty",
        done_registry_id[0] == '\0');
  check("watch-only info dialog shown", info_calls == 1);
  check("watch-only info: foreign fingerprint reported",
        strcmp(info_seen.keys[0].fingerprint_hex, "DEADBEEF") == 0);
  check("watch-only entry registered", registry_count() == 1);
  check("watch-only entry labelled with its script type",
        registry_has_label("Single-sig (wpkh)"));

  check("watch-only dedup", run_watch(foreign) == VALIDATION_DUPLICATE);
  check("watch-only dedup ignores the key origin",
        run_watch(descf("wpkh(%s/0/*)", X84_0)) == VALIDATION_DUPLICATE);

  capture_reset();
  info_answer = false;
  descriptor_validate_and_load_watch_only(
      descf("wpkh([deadbeef/84'/0'/1']%s/0/*)", X84_1), WALLET_NETWORK_TESTNET,
      done_cb, info_cb, NULL);
  check("watch-only decline",
        done_result == VALIDATION_USER_DECLINED && registry_count() == 1);

  const char *tr_ext =
      descf("tr([deadbeef/86'/0'/1']%s/0/*,pk([cafebabe/86'/0'/0']%s/0/*))",
            X86_1, X86_0);
  check("watch-only cannot classify an external key-path",
        run_watch(tr_ext) == VALIDATION_SUCCESS &&
            info_seen.tr_keypath == TR_KEYPATH_NONE);

  const char *tr_nums =
      descf("tr(" NUMS_H ",pk([cafebabe/86'/0'/0']%s/0/*))", X86_0);
  check("watch-only still recognises a NUMS key-path",
        run_watch(tr_nums) == VALIDATION_SUCCESS &&
            info_seen.tr_keypath == TR_KEYPATH_NUMS);

  const char *tr_bare =
      descf("tr(" XONLY_G ",pk([cafebabe/86'/0'/0']%s/0/*))", X86_0);
  check("watch-only keeps the structural taproot gate",
        run_watch(tr_bare) == VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE);

  char buf[8192];
  check("watch-only rejects more keys than letter IDs",
        run_watch(tr_multi_a(buf, sizeof(buf), DESCRIPTOR_INFO_MAX_KEYS + 1)) ==
            VALIDATION_TOO_MANY_KEYS);

  check("watch-only hardened notation gate",
        run_watch(descf("wpkh([deadbeef/84H/0H/0H]%s/0/*)", X84_0)) ==
            VALIDATION_INVALID_HARDENED_NOTATION);
  check("watch-only text with an H that is no descriptor is a parse error",
        run_watch("m/84H/0H/0H") == VALIDATION_PARSE_ERROR);

  wallet_clear_watch_only();
  check("clearing watch-only empties the session", registry_count() == 0);
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  printf("=== descriptor_validator tests ===\n\n");

  test_preconditions();
  test_static_gates();
  test_non_sane_miniscript();
  test_duplicate_keys();
  test_depth_cap();
  test_bare_top_level();
  test_key_matching();
  test_own_keys();
  test_own_key_material();
  test_raw_and_registry_keys();
  test_single_sig_success();
  test_purpose_binding_warning();
  test_multisig_and_miniscript();
  test_taproot_keypath();
  test_key_cap();
  test_long_policy();
  test_musig();
  test_leaf_musig();
  test_network();
  test_dedup();
  test_persistent_registration();
  test_generation_guard();
  test_watch_only();

  key_unload();
  wallet_cleanup();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
