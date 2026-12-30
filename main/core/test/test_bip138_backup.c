/*
 * BIP138 descriptor backups (core/bip138_backup.c) against the real key and
 * wallet modules with the BIP39 test mnemonic loaded.
 */

#include "../bip138_backup.h"
#include "../bip138_crypto.h"
#include "../bip138_keys.h"
#include "../descriptor_checksum.h"
#include "../descriptor_validator.h"
#include "../key.h"
#include "../registry.h"
#include "../silent_payments.h"
#include "../storage.h"
#include "../wallet.h"
#include "descriptor_helpers.h"
#include "esp_err.h"
#include <bip138.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

/* ---------- storage stubs: two flash files, one SD file ---------- */

typedef struct {
  bool present;
  char filename[64];
  storage_descriptor_format_t format;
  uint8_t *data;
  size_t len;
} stub_file_t;

/* Flash in slots 0 and 2, SD in slot 1 */
static stub_file_t stub_files[3];
#define STUB_SLOTS 3
static int stub_saves;
static int stub_deletes;
static bool stub_delete_fail;
static char stub_last_deleted[64];

static void stub_storage_reset(void) {
  for (int i = 0; i < STUB_SLOTS; i++) {
    free(stub_files[i].data);
    memset(&stub_files[i], 0, sizeof(stub_files[i]));
  }
  stub_saves = 0;
  stub_deletes = 0;
  stub_delete_fail = false;
  stub_last_deleted[0] = '\0';
}

static bool stub_slot_is_at(int slot, storage_location_t loc) {
  return (slot == 1) == (loc == STORAGE_SD);
}

/* The file of `loc` named `filename`, else NULL */
static stub_file_t *stub_find(storage_location_t loc, const char *filename) {
  for (int i = 0; i < STUB_SLOTS; i++) {
    if (stub_slot_is_at(i, loc) && stub_files[i].present &&
        strcmp(stub_files[i].filename, filename) == 0)
      return &stub_files[i];
  }
  return NULL;
}

/* The file of `loc` named `filename`, else its first free slot */
static stub_file_t *stub_slot_for(storage_location_t loc,
                                  const char *filename) {
  stub_file_t *f = stub_find(loc, filename);
  for (int i = 0; !f && i < STUB_SLOTS; i++) {
    if (stub_slot_is_at(i, loc) && !stub_files[i].present)
      f = &stub_files[i];
  }
  return f;
}

esp_err_t storage_save_descriptor(storage_location_t loc, const char *id,
                                  const uint8_t *data, size_t len,
                                  storage_descriptor_format_t format) {
  char filename[64];
  storage_descriptor_filename(loc, id, format, filename, sizeof(filename));
  stub_file_t *f = stub_slot_for(loc, filename);
  if (!f)
    return ESP_FAIL;
  free(f->data);
  f->data = malloc(len);
  if (!f->data)
    return ESP_FAIL;
  memcpy(f->data, data, len);
  f->len = len;
  f->format = format;
  f->present = true;
  snprintf(f->filename, sizeof(f->filename), "%s", filename);
  stub_saves++;
  return ESP_OK;
}

esp_err_t storage_delete_descriptor(storage_location_t loc,
                                    const char *filename) {
  stub_file_t *f = stub_find(loc, filename);
  stub_deletes++;
  snprintf(stub_last_deleted, sizeof(stub_last_deleted), "%s", filename);
  if (stub_delete_fail || !f)
    return ESP_FAIL;
  free(f->data);
  memset(f, 0, sizeof(*f));
  return ESP_OK;
}

esp_err_t storage_list_descriptors(storage_location_t loc,
                                   char ***filenames_out, int *count_out) {
  *filenames_out = NULL;
  *count_out = 0;
  char **list = malloc(STUB_SLOTS * sizeof(char *));
  if (!list)
    return ESP_ERR_NO_MEM;
  int count = 0;
  for (int i = 0; i < STUB_SLOTS; i++) {
    if (stub_slot_is_at(i, loc) && stub_files[i].present)
      list[count++] = strdup(stub_files[i].filename);
  }
  *filenames_out = list;
  *count_out = count;
  return ESP_OK;
}

esp_err_t storage_load_descriptor(storage_location_t loc, const char *filename,
                                  uint8_t **data_out, size_t *len_out,
                                  storage_descriptor_format_t *format_out) {
  stub_file_t *f = stub_find(loc, filename);
  if (!f)
    return ESP_FAIL;
  *data_out = malloc(f->len);
  if (!*data_out)
    return ESP_ERR_NO_MEM;
  memcpy(*data_out, f->data, f->len);
  *len_out = f->len;
  if (format_out)
    *format_out = f->format;
  return ESP_OK;
}

void storage_free_file_list(char **files, int count) {
  for (int i = 0; i < count; i++)
    free(files[i]);
  free(files);
}

bool storage_descriptor_exists(storage_location_t loc, const char *id,
                               storage_descriptor_format_t format) {
  char filename[64];
  storage_descriptor_filename(loc, id, format, filename, sizeof(filename));
  return stub_find(loc, filename) != NULL;
}

/* The real storage layer builds the same names; keep the stub honest. */
void storage_descriptor_filename(storage_location_t loc, const char *id,
                                 storage_descriptor_format_t format, char *out,
                                 size_t out_size) {
  const char *ext = STORAGE_DESCRIPTOR_EXT_TXT;
  if (format == STORAGE_DESCRIPTOR_BIP138)
    ext = STORAGE_DESCRIPTOR_EXT_BIP138;
  else if (format == STORAGE_DESCRIPTOR_SP_ACCOUNT)
    ext = STORAGE_DESCRIPTOR_EXT_SP_ACCOUNT;
  snprintf(out, out_size, "%s%s%s",
           loc == STORAGE_FLASH ? STORAGE_DESCRIPTOR_PREFIX : "", id, ext);
}

storage_descriptor_format_t storage_descriptor_format(const char *filename) {
  size_t len = strlen(filename);
  if (len > 7 && strcmp(filename + len - 7, ".bip138") == 0)
    return STORAGE_DESCRIPTOR_BIP138;
  if (len > 11 && strcmp(filename + len - 11, ".bip138.txt") == 0)
    return STORAGE_DESCRIPTOR_BIP138;
  if (len > 4 && strcmp(filename + len - 4, ".spa") == 0)
    return STORAGE_DESCRIPTOR_SP_ACCOUNT;
  return STORAGE_DESCRIPTOR_TXT;
}

/* ---------- fixtures ---------- */

static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";

#define FOREIGN_KEY                                                            \
  "[58b7f8dc/48'/1'/0'/2']"                                                    \
  "tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52M"  \
  "BoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw"

/* Counts descriptor parses, to pin how often a backup is parsed. */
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

static bool build_wpkh(const char *path, char *out, size_t out_size) {
  char fp[9];
  char *xpub = NULL;
  if (!key_get_fingerprint_hex(fp) || !key_get_xpub(path, &xpub))
    return false;
  int n =
      snprintf(out, out_size, "wpkh([%s/%s]%s/<0;1>/*)", fp, path + 2, xpub);
  wally_free_string(xpub);
  return n > 0 && (size_t)n < out_size;
}

static void test_common_account(void) {
  char descriptor[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  bip138_container cont;

  check("descriptor builds",
        build_wpkh("m/84'/0'/0'", descriptor, sizeof(descriptor)));
  parse_calls = 0;
  check("encrypt", bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("encrypting parses the descriptor once", parse_calls == 1);
  check("is container", bip138_is_container(blob, blob_len));
  check("parses", bip138_parse(blob, blob_len, &cont) == BIP138_OK);
  check("origin is stored as a recovery hint", cont.path_count == 1);
  check("one key padded to five secrets", cont.secret_count == 5);
  check("decrypt",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL));
  check("descriptor round-trips",
        recovered && strcmp(recovered, descriptor) == 0);
  free(recovered);

  uint8_t *again = NULL;
  size_t again_len = 0;
  check("encrypt again",
        bip138_backup_encrypt(descriptor, NULL, &again, &again_len));
  check("fresh nonce each time",
        again_len == blob_len && memcmp(again, blob, blob_len) != 0);
  free(again);

  blob[blob_len - 1] ^= 0x01;
  check("tampered blob fails",
        !bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL));
  check("truncated blob fails",
        !bip138_backup_decrypt(blob, blob_len - 20, &recovered, NULL, NULL));
  size_t ct_off = (size_t)(cont.ciphertext - blob);
  blob[ct_off - 1] = 0;
  check("empty ciphertext parses but does not decrypt",
        cont.ciphertext_len < 0xfd &&
            bip138_parse(blob, ct_off, &cont) == BIP138_OK &&
            bip138_plaintext_max(&cont) == 0 &&
            !bip138_backup_decrypt(blob, ct_off, &recovered, NULL, NULL));
  free(blob);
}

static void test_uncommon_account(void) {
  char descriptor[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  bip138_container cont;
  uint32_t child[8];
  size_t depth = 0;

  check("account 10' descriptor builds",
        build_wpkh("m/84'/0'/10'", descriptor, sizeof(descriptor)));
  check("encrypt", bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("parses", bip138_parse(blob, blob_len, &cont) == BIP138_OK);
  check("uncommon origin is stored", cont.path_count == 1);
  check("stored path is 84'/0'/10'",
        bip138_path_at(&cont, 0, child, 8, &depth) == BIP138_OK && depth == 3 &&
            child[2] == (10 | 0x80000000u));
  check("decrypt via stored path",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL));
  check("descriptor round-trips",
        recovered && strcmp(recovered, descriptor) == 0);
  free(recovered);
  free(blob);
}

/* Our xpub twice: first with no origin, then under our real origin, which is
 * not a common path. Only the second occurrence's origin can reopen the
 * backup, so it has to be stored as a hint too. */
static void test_repeated_key_hint(void) {
  char fp[9], descriptor[512];
  char *xpub = NULL;
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  bip138_container cont;
  if (!key_get_fingerprint_hex(fp) || !key_get_xpub("m/84'/0'/26'", &xpub))
    abort();
  snprintf(descriptor, sizeof(descriptor),
           "wsh(or_d(pk(%s/<0;1>/*),and_v(v:pk([%s/84'/0'/26']%s/<2;3>/*),"
           "older(10))))",
           xpub, fp, xpub);
  wally_free_string(xpub);
  check("repeated key: encrypts",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("repeated key: the later occurrence's origin is a hint",
        blob && bip138_parse(blob, blob_len, &cont) == BIP138_OK &&
            cont.path_count == 1);
  check("repeated key: reopens through that hint",
        blob && bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL) &&
            strcmp(recovered, descriptor) == 0);
  free(recovered);
  free(blob);
}

/* The common-path keys describe the loaded seed; unloading the wallet wipes
 * them like the rest of the session. */
static void test_unload_forgets_common_keys(void) {
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  check("forget: foreign backup fills the cache",
        bip138_backup_encrypt("wpkh(" FOREIGN_KEY "/<0;1>/*)", NULL, &blob,
                              &blob_len) &&
            !bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL) &&
            !bip138_backup_cache_is_empty());
  free(blob);
  wallet_unload();
  check("forget: wallet_unload wipes the cache",
        bip138_backup_cache_is_empty());
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false) ||
      !wallet_init(WALLET_NETWORK_MAINNET))
    abort();
}

/* The boot scan opens registered backups through their stored paths only: a
 * backup another seed wrote is skipped without walking the common paths. */
static void test_hinted_skips_common_walk(void) {
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  bip138_backup_forget_keys();
  check("hinted: foreign backup is not opened",
        bip138_backup_encrypt("wpkh(" FOREIGN_KEY "/<0;1>/*)", NULL, &blob,
                              &blob_len) &&
            !bip138_backup_decrypt_any_hinted(blob, blob_len, &recovered, NULL,
                                              NULL));
  check("hinted: no common path was derived", bip138_backup_cache_is_empty());
  free(blob);
  blob = NULL;

  char descriptor[256];
  check("hinted: own common-account backup opens",
        build_wpkh("m/84'/0'/0'", descriptor, sizeof(descriptor)) &&
            bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len) &&
            bip138_backup_decrypt_any_hinted(blob, blob_len, &recovered, NULL,
                                             NULL) &&
            strcmp(recovered, descriptor) == 0);
  free(recovered);
  free(blob);
}

static void test_foreign_key(void) {
  const char *descriptor = "wpkh(" FOREIGN_KEY "/<0;1>/*)";
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  parse_calls = 0;
  check("other-network descriptor encrypts",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("other-network descriptor is parsed once per network",
        parse_calls == 2);
  check("foreign backup cannot be decrypted",
        !bip138_backup_decrypt(blob, blob_len, &recovered, NULL, NULL));
  free(blob);
}

static void test_text_form(void) {
  char descriptor[256];
  char *text = NULL;
  size_t text_len = 0;
  char *recovered = NULL;
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  check("descriptor builds",
        build_wpkh("m/86'/0'/1'", descriptor, sizeof(descriptor)));
  check("encrypt binary",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  text = blob ? malloc(BIP138_BASE64_LEN(blob_len)) : NULL;
  check("encode text", text && bip138_base64_encode(blob, blob_len, text,
                                                    BIP138_BASE64_LEN(blob_len),
                                                    &text_len) == BIP138_OK);
  check("base64 starts with the magic",
        text && strncmp(text, "QklQMTM4", 8) == 0);
  check("text is not a binary container",
        text && !bip138_is_container((const uint8_t *)text, strlen(text)));
  check("decrypt_any accepts text",
        text &&
            bip138_backup_decrypt_any((const uint8_t *)text, strlen(text),
                                      &recovered, NULL, NULL) &&
            strcmp(recovered, descriptor) == 0);
  free(recovered);
  recovered = NULL;

  check("decrypt_any accepts binary",
        bip138_backup_decrypt_any(blob, blob_len, &recovered, NULL, NULL) &&
            strcmp(recovered, descriptor) == 0);
  free(recovered);
  free(blob);
  check("decrypt_any rejects garbage",
        !bip138_backup_decrypt_any((const uint8_t *)"not a backup", 12,
                                   &recovered, NULL, NULL));
  free(text);
}

static void test_rejections(void) {
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  check(
      "bare xpub descriptor is rejected",
      !bip138_backup_encrypt("wpkh(" FOREIGN_KEY ")", NULL, &blob, &blob_len));
  check("garbage descriptor is rejected",
        !bip138_backup_encrypt("wpkh(", NULL, &blob, &blob_len));
  check("NULL descriptor is rejected",
        !bip138_backup_encrypt(NULL, NULL, &blob, &blob_len));
}

static void test_registry_persistence(void) {
  char descriptor[256];
  char *recovered = NULL;
  const registry_entry_t *entry = NULL;

  stub_storage_reset();
  registry_clear();
  check("descriptor builds",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)));
  check("persisting registration succeeds",
        registry_add_from_string("ColdVault", descriptor, STORAGE_FLASH, true));
  check("one file written as BIP138",
        stub_saves == 1 && stub_files[0].present &&
            stub_files[0].format == STORAGE_DESCRIPTOR_BIP138 &&
            strcmp(stub_files[0].filename, "d_59e7365e4ef71a36.bip138") == 0);
  check("stored bytes are a container",
        bip138_is_container(stub_files[0].data, stub_files[0].len));
  check("stored container opens with the loaded key",
        bip138_backup_decrypt(stub_files[0].data, stub_files[0].len, &recovered,
                              NULL, NULL) &&
            registry_entry_is_text(registry_get(0), recovered));
  free(recovered);

  parse_calls = 0;
  registry_init();
  check("boot scan registers the stored descriptor",
        registry_count() == 1 && (entry = registry_get(0)) != NULL &&
            strcmp(entry->id, "ColdVault") == 0 && entry->persisted);
  check("boot scan parses the backup once", parse_calls == 1);

  check("another seed loads",
        key_load_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
                               "zoo wrong",
                               "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  registry_init();
  check("boot scan skips a backup addressed to another seed",
        registry_count() == 0 && stub_files[0].present);

  check("original seed reloads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  registry_init();
  check("boot scan finds it again", registry_count() == 1);
  check("session removal keeps the registered backup",
        registry_remove_at(0) && stub_deletes == 0 && registry_count() == 0 &&
            stub_files[0].present);
  registry_init();
  check("session removal does not prevent automatic recovery",
        registry_count() == 1);
  check("de-registration deletes the file and the session entry",
        registry_deregister_at(0) && registry_count() == 0 &&
            stub_deletes == 1 &&
            strcmp(stub_last_deleted, "d_59e7365e4ef71a36.bip138") == 0 &&
            !stub_files[0].present);
  registry_init();
  check("nothing left to load", registry_count() == 0);

  registry_clear();
  stub_storage_reset();

  check("session entry adds",
        registry_add_from_string("desc_abcdefgh", descriptor, STORAGE_FLASH,
                                 false) &&
            registry_set_label("desc_abcdefgh", "Single-sig"));
  check("persist refuses an unknown session id",
        !registry_persist("nope", "Named") && stub_saves == 0);
  parse_calls = 0;
  check("persist promotes the entry",
        registry_persist("desc_abcdefgh", "NamedVault") && stub_saves == 1 &&
            strcmp(stub_files[0].filename, "d_1f5724f29e21361c.bip138") == 0);
  check("persist writes the loaded descriptor without parsing it again",
        parse_calls == 0);
  entry = registry_find_by_id("NamedVault");
  check("entry is renamed, labelled and persisted",
        entry && entry->persisted && entry->loc == STORAGE_FLASH &&
            strcmp(entry->label, "NamedVault") == 0 &&
            !registry_find_by_id("desc_abcdefgh"));
  check("persist refuses an already persisted entry",
        !registry_persist("NamedVault", "Other") && stub_saves == 1);
  char *canonical = NULL;
  check("promoted backup opens with the loaded key",
        bip138_backup_decrypt(stub_files[0].data, stub_files[0].len, &recovered,
                              NULL, NULL));
  check("and holds the entry's descriptor",
        entry && recovered &&
            wally_descriptor_canonicalize(entry->desc, 0, &canonical) ==
                WALLY_OK &&
            strcmp(recovered, canonical) == 0);
  wally_free_string(canonical);
  free(recovered);
  registry_init();
  check("promoted entry survives a boot scan",
        registry_count() == 1 && registry_find_by_id("NamedVault") != NULL);
  check("second session entry adds",
        registry_add_from_string("desc_second", descriptor, STORAGE_FLASH,
                                 false));
  check("persist refuses a taken name",
        !registry_persist("desc_second", "NamedVault") && stub_saves == 1);
  registry_clear();
  stub_storage_reset();
}

/* A container of `items` written by the library alone, addressed to the keys
 * of `descriptor` */
static bool encrypt_items(const char *descriptor, const bip138_item *items,
                          size_t n_items, uint8_t **blob_out,
                          size_t *blob_len) {
  uint8_t keys[BIP138_KEYS_MAX * 32];
  size_t count = 0;
  struct wally_descriptor *desc = NULL;
  bool have_keys =
      wallet_descriptor_parse(descriptor, NULL, WALLY_NETWORK_BITCOIN_MAINNET,
                              &desc) == WALLY_OK &&
      bip138_keys_from_descriptor(desc, keys, NULL, BIP138_KEYS_MAX, &count);
  wally_descriptor_free(desc);
  if (!have_keys)
    return false;
  size_t pt_len = bip138_plaintext_size(items, n_items, 0);
  size_t cap =
      bip138_encrypt_size(bip138_secret_bucket(count), NULL, 0, pt_len);
  uint8_t *pt = malloc(pt_len);
  uint8_t *blob = malloc(cap);
  bool ok = pt && blob &&
            bip138_plaintext_encode(items, n_items, 0, pt, pt_len, &pt_len) ==
                BIP138_OK &&
            bip138_encrypt(kern_bip138_crypto(), keys, count, NULL, 0, pt,
                           pt_len, blob, cap, blob_len) == BIP138_OK;
  free(pt);
  if (!ok) {
    free(blob);
    return false;
  }
  *blob_out = blob;
  return true;
}

/* A container written by the library alone, without Kern's approval mark:
 * what another wallet, or an attacker holding only our xpub, can produce. */
static bool forge_backup(const char *descriptor, uint8_t **blob_out,
                         size_t *blob_len) {
  bip138_item item = {{BIP138_CONTENT_BIP, BIP138_BIP_DESCRIPTOR, NULL, 0},
                      (const uint8_t *)descriptor,
                      strlen(descriptor)};
  return encrypt_items(descriptor, &item, 1, blob_out, blob_len);
}

/* `blob`, opened with the wallet's key at `path`, written again with its
 * "kern-alias" item holding `alias`: the approval mark stays the one Kern
 * wrote for the old alias. */
static bool swap_alias(const uint8_t *blob, size_t blob_len,
                       const char *descriptor, const char *path,
                       const char *alias, uint8_t **out, size_t *out_len) {
  bip138_container cont;
  char *xpub = NULL;
  struct ext_key *key = NULL;
  uint8_t pt[1024];
  size_t pt_len = 0;
  bool ok = bip138_parse(blob, blob_len, &cont) == BIP138_OK &&
            key_get_xpub(path, &xpub) &&
            bip32_key_from_base58_alloc(xpub, &key) == WALLY_OK &&
            bip138_decrypt(kern_bip138_crypto(), &cont, key->pub_key + 1, 1, pt,
                           sizeof(pt), &pt_len, NULL) == BIP138_OK;
  wally_free_string(xpub);
  if (key)
    bip32_key_free(key);
  if (!ok)
    return false;
  bip138_item items[4];
  size_t n = 0;
  bip138_item_iter it;
  bip138_item_iter_init(&it, pt, pt_len);
  while (n < 4 && bip138_item_next(&it, &items[n]) == 1) {
    if (items[n].content.type == BIP138_CONTENT_PROPRIETARY &&
        items[n].content.tag_len == strlen("kern-alias") &&
        memcmp(items[n].content.tag, "kern-alias", strlen("kern-alias")) == 0) {
      items[n].data = (const uint8_t *)alias;
      items[n].data_len = strlen(alias);
    }
    n++;
  }
  return encrypt_items(descriptor, items, n, out, out_len);
}

static void test_approval_and_forgery(void) {
  char descriptor[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  char *recovered = NULL;
  bool approved = false;

  check("descriptor builds",
        build_wpkh("m/84'/0'/3'", descriptor, sizeof(descriptor)));
  check("own backup encrypts",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("own backup is approved",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, &approved) &&
            approved && strcmp(recovered, descriptor) == 0);
  free(recovered);
  free(blob);

  char *alias = NULL;
  recovered = NULL;
  check("own backup with alias encrypts",
        bip138_backup_encrypt(descriptor, "Vault", &blob, &blob_len));
  check("own backup with alias is approved",
        bip138_backup_decrypt(blob, blob_len, &recovered, &alias, &approved) &&
            approved && strcmp(alias, "Vault") == 0);
  free(recovered);
  free(alias);
  uint8_t *swapped = NULL;
  size_t swapped_len = 0;
  recovered = NULL;
  alias = NULL;
  approved = true;
  check("a backup whose alias was swapped is not approved",
        swap_alias(blob, blob_len, descriptor, "m/84'/0'/3'", "Other", &swapped,
                   &swapped_len) &&
            bip138_backup_decrypt(swapped, swapped_len, &recovered, &alias,
                                  &approved) &&
            !approved && strcmp(alias, "Other") == 0);
  free(recovered);
  free(alias);
  free(swapped);
  free(blob);

  check("forged backup builds", forge_backup(descriptor, &blob, &blob_len));
  approved = true;
  check("forged backup decrypts but is not approved",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, &approved) &&
            !approved);
  free(recovered);

  stub_storage_reset();
  registry_clear();
  stub_files[0].present = true;
  stub_files[0].data = blob;
  stub_files[0].len = blob_len;
  stub_files[0].format = STORAGE_DESCRIPTOR_BIP138;
  snprintf(stub_files[0].filename, sizeof(stub_files[0].filename),
           "d_forged.bip138");
  registry_init();
  check("boot scan ignores a backup without the approval mark",
        registry_count() == 0);
  recovered = NULL;
  check("an old unmarked backup still supports explicit import",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, &approved) &&
            !approved &&
            descriptor_validate_keyed(recovered, NULL) == VALIDATION_SUCCESS);
  /* Simulate the explicit confirmation and registration path on an empty
   * flash. */
  stub_storage_reset();
  blob = NULL;
  check(
      "confirmed old descriptor can be registered with a new approval mark",
      registry_add_from_string("confirmed", recovered, STORAGE_FLASH, false) &&
          registry_persist("confirmed", "Recovered"));
  free(recovered);
  registry_init();
  check("confirmed replacement auto-loads on the next scan",
        registry_count() == 1 && registry_find_by_id("Recovered") != NULL);
  registry_clear();
  stub_storage_reset();

  check("another seed loads",
        key_load_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
                               "wrong",
                               "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  check("another seed can still write a backup for this descriptor",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("original seed reloads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  approved = true;
  check("a backup marked by another seed decrypts but is not approved",
        bip138_backup_decrypt(blob, blob_len, &recovered, NULL, &approved) &&
            !approved);
  free(recovered);
  free(blob);
}

/* A registered backup that no longer validates is skipped and counted. */
static void test_rejected_count(void) {
  char fp[9];
  char descriptor[512];
  char *ours = NULL;
  char *other = NULL;
  uint8_t *blob = NULL;
  size_t blob_len = 0;

  stub_storage_reset();
  registry_clear();
  check("forged own key fixture builds",
        key_get_fingerprint_hex(fp) && key_get_xpub("m/48'/0'/0'/2'", &ours) &&
            key_get_xpub("m/48'/0'/2'/2'", &other));
  snprintf(descriptor, sizeof(descriptor),
           "wsh(sortedmulti(1,[%s/48'/0'/0'/2']%s/<0;1>/*,"
           "[%s/48'/0'/1'/2']%s/<0;1>/*))",
           fp, ours, fp, other);
  wally_free_string(ours);
  wally_free_string(other);
  check("unapproved backup of it is staged",
        forge_backup(descriptor, &blob, &blob_len) &&
            storage_save_descriptor(STORAGE_FLASH, "Forged", blob, blob_len,
                                    STORAGE_DESCRIPTOR_BIP138) == ESP_OK);
  free(blob);
  blob = NULL;
  registry_init();
  check("an unapproved backup is not counted",
        registry_count() == 0 && registry_rejected_count() == 0);

  check("approved backup of it is staged",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len) &&
            storage_save_descriptor(STORAGE_FLASH, "Forged", blob, blob_len,
                                    STORAGE_DESCRIPTOR_BIP138) == ESP_OK);
  free(blob);
  registry_init();
  check("boot scan skips and counts a registration that fails validation",
        registry_count() == 0 && registry_rejected_count() == 1 &&
            stub_files[0].present);
  stub_storage_reset();
  registry_init();
  check("the count resets on the next scan", registry_rejected_count() == 0);

  check("mainnet registration",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)) &&
            registry_add_from_string("Main", descriptor, STORAGE_FLASH, true));
  check("switch to testnet",
        key_set_network(true) && wallet_init(WALLET_NETWORK_TESTNET));
  registry_init();
  check("another network's registration is skipped but not counted",
        registry_count() == 0 && registry_rejected_count() == 0);
  check("same alias is free on testnet and registers independently",
        !registry_name_registered("Main") &&
            build_wpkh("m/84'/1'/2'", descriptor, sizeof(descriptor)) &&
            registry_add_from_string("Main", descriptor, STORAGE_FLASH, true) &&
            registry_count() == 1 && registry_name_registered("Main"));
  check("unregistering testnet alias removes only it",
        registry_unregister("Main") && registry_count() == 0 &&
            !registry_name_registered("Main"));
  check("switch back to mainnet",
        key_set_network(false) && wallet_init(WALLET_NETWORK_MAINNET));
  registry_init();
  check("it loads again on its own network",
        registry_count() == 1 && registry_rejected_count() == 0 &&
            registry_find_by_id("Main") != NULL);
  registry_clear();
  stub_storage_reset();
}

static void test_private_key_rejected(void) {
  struct ext_key *key = NULL;
  char *xprv = NULL;
  char fp[9];
  char descriptor[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  check(
      "private key derives",
      key_get_derived_key("m/84'/0'/0'", &key) && key_get_fingerprint_hex(fp) &&
          bip32_key_to_base58(key, BIP32_FLAG_KEY_PRIVATE, &xprv) == WALLY_OK);
  if (key)
    bip32_key_free(key);
  snprintf(descriptor, sizeof(descriptor), "wpkh([%s/84'/0'/0']%s/<0;1>/*)", fp,
           xprv ? xprv : "");
  wally_free_string(xprv);
  check("backup refuses a descriptor with a private key",
        !bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len));
  check("keyed validation refuses it too",
        descriptor_validate_keyed(descriptor, NULL) == VALIDATION_PRIVATE_KEY);
}

static void test_overwrite_and_duplicates(void) {
  char descriptor[256];
  char other[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;

  stub_storage_reset();
  registry_clear();
  check("descriptors build",
        build_wpkh("m/84'/0'/4'", descriptor, sizeof(descriptor)) &&
            build_wpkh("m/84'/0'/5'", other, sizeof(other)));
  /* A file under this name's id already on flash, e.g. a registration of
   * this key that the session did not load. */
  check("foreign file staged", forge_backup(other, &blob, &blob_len));
  stub_files[0].present = true;
  stub_files[0].data = blob;
  stub_files[0].len = blob_len;
  stub_files[0].format = STORAGE_DESCRIPTOR_BIP138;
  snprintf(stub_files[0].filename, sizeof(stub_files[0].filename),
           "d_a3d716e8b76d62ed.bip138");
  check("session entry adds",
        registry_add_from_string("desc_x", descriptor, STORAGE_FLASH, false));
  check("persist refuses to overwrite an existing file",
        !registry_persist("desc_x", "Shared") && stub_saves == 0 &&
            stub_files[0].len == blob_len);
  check("direct persistent add also refuses an existing file",
        !registry_add_from_string("Shared", descriptor, STORAGE_FLASH, true) &&
            stub_saves == 0 && registry_count() == 1 &&
            stub_files[0].data == blob && stub_files[0].len == blob_len);
  check("persist under another name is fine",
        registry_persist("desc_x", "Shared2") && stub_saves == 1);

  /* A BIP138 file on the SD card is a backup, never a registration. */
  registry_clear();
  stub_storage_reset();
  check("flash registration",
        registry_add_from_string("Same", descriptor, STORAGE_FLASH, true));
  check("SD backup of another descriptor saved under the same name",
        bip138_backup_encrypt(other, NULL, &blob, &blob_len) &&
            storage_save_descriptor(STORAGE_SD, "Same", blob, blob_len,
                                    STORAGE_DESCRIPTOR_BIP138) == ESP_OK);
  free(blob);
  registry_clear();
  registry_init();
  check("boot scan loads flash only",
        registry_count() == 1 && registry_get(0)->loc == STORAGE_FLASH);
  check("de-registration by index deletes the right file",
        registry_deregister_at(0) && registry_count() == 0 &&
            stub_deletes == 1 &&
            strcmp(stub_last_deleted, "d_c06bd596f71d950b.bip138") == 0 &&
            stub_files[1].present);
  check("removal by bad index fails", !registry_remove_at(5));
  registry_clear();
  stub_storage_reset();
}

static void test_deregister(void) {
  char descriptor[256];
  registry_clear();
  stub_storage_reset();
  check("delete fixture builds",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)));
  check("session-only descriptor loads",
        registry_add_from_string("Session", descriptor, STORAGE_FLASH, false));
  check("de-register rejects a session-only entry without deleting files",
        !registry_deregister_at(0) && stub_deletes == 0 &&
            registry_count() == 1);
  check("session-only entry can be removed", registry_remove_at(0));
  check("descriptor registers",
        registry_add_from_string("Shared", descriptor, STORAGE_FLASH, true));
  const struct wally_descriptor *selected = registry_get(0)->desc;
  stub_delete_fail = true;
  check("failed deletion retains the registration and descriptor",
        !registry_deregister_at(0) && registry_count() == 1 &&
            registry_get(0)->desc == selected && registry_get(0)->persisted &&
            stub_files[0].present);
  stub_delete_fail = false;
  check("de-registration removes the file and the session entry",
        registry_deregister_at(0) && registry_count() == 0 &&
            !stub_files[0].present &&
            strcmp(stub_last_deleted, "d_a3d716e8b76d62ed.bip138") == 0);
  registry_init();
  check("deleted registrations do not return on restart",
        registry_count() == 0);
  int deletes = stub_deletes;
  check("invalid selection does not delete anything",
        !registry_deregister_at(0) && stub_deletes == deletes);
  stub_storage_reset();
}

/* 32 bytes that the filename sanitizer would rewrite: UTF-8, ' ', ':', '/' */
#define LONG_ALIAS                                                             \
  "K\xc3\xbc"                                                                  \
  "hl \xe2\x82\xac Wallet: \xc3\x9c"                                           \
  "n\xc3\xaf/12345678"

static void test_aliases(void) {
  char descriptor[256];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  registry_clear();
  stub_storage_reset();
  check("alias fixture builds",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)));
  check("a 32-byte alias registers",
        strlen(LONG_ALIAS) == REGISTRY_ID_MAX_LEN - 1 &&
            registry_add_from_string(LONG_ALIAS, descriptor, STORAGE_FLASH,
                                     true) &&
            strcmp(stub_files[0].filename, "d_edcbfff4d0c4c3b9.bip138") == 0);
  check("the same descriptor registers under a second alias",
        registry_add_from_string("Second", descriptor, STORAGE_FLASH, true) &&
            strcmp(stub_files[2].filename, "d_182e7623398229ec.bip138") == 0);
  registry_clear();
  registry_init();
  check("both aliases of the descriptor load on restart",
        registry_count() == 2 && registry_find_by_id("Second") &&
            registry_find_by_id("Second")->persisted);
  const registry_entry_t *entry = registry_find_by_id(LONG_ALIAS);
  check("the alias round-trips exactly",
        entry && entry->persisted && strcmp(entry->id, LONG_ALIAS) == 0);
  check("a registered alias is taken", registry_name_registered(LONG_ALIAS) &&
                                           !registry_name_registered("Other"));
  check("de-registration deletes the alias's file",
        registry_deregister_at(0) &&
            strcmp(stub_last_deleted, "d_edcbfff4d0c4c3b9.bip138") == 0);

  /* A backup written before aliases were stored keeps its filename id */
  registry_clear();
  stub_storage_reset();
  check("backup without alias saved",
        bip138_backup_encrypt(descriptor, NULL, &blob, &blob_len) &&
            storage_save_descriptor(STORAGE_FLASH, "Legacy", blob, blob_len,
                                    STORAGE_DESCRIPTOR_BIP138) == ESP_OK);
  free(blob);
  registry_init();
  check("a backup without alias loads under its filename",
        registry_count() == 1 && registry_find_by_id("Legacy") &&
            registry_find_by_id("Legacy")->persisted);
  check("its de-registration deletes its file",
        registry_deregister_at(0) &&
            strcmp(stub_last_deleted, "d_Legacy.bip138") == 0 &&
            !stub_files[0].present);
  registry_clear();
  stub_storage_reset();
}

static void test_sp_aliases(void) {
  char descriptor[256];
  registry_clear();
  stub_storage_reset();
  check("silent payment alias registers",
        registry_add_sp_alias("Silent", NULL) &&
            strcmp(stub_files[0].filename, "d_140110fcdf313245.spa") == 0 &&
            registry_sp_alias_exists("Silent"));
  check("a silent payment alias registers once",
        !registry_add_sp_alias("Silent", NULL) && stub_saves == 1 &&
            registry_name_registered("Silent"));
  check("descriptor fixture builds",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)));
  check("a descriptor cannot take a silent payment alias",
        !registry_add_from_string("Silent", descriptor, STORAGE_FLASH, true) &&
            registry_count() == 0);
  check("a silent payment alias cannot take a descriptor id",
        registry_add_from_string("Wallet", descriptor, STORAGE_FLASH, false) &&
            !registry_add_sp_alias("Wallet", NULL) && stub_saves == 1);
  registry_init();
  check("the silent payment alias loads on restart",
        registry_sp_alias_exists("Silent") &&
            !registry_sp_alias_exists("Wallet"));

  check("another seed loads",
        key_load_from_mnemonic("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
                               "wrong",
                               "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  registry_init();
  check("another seed does not load it", !registry_sp_alias_exists("Silent"));
  check("original seed on testnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", true) &&
            wallet_init(WALLET_NETWORK_TESTNET));
  registry_init();
  check("another network does not load it",
        !registry_sp_alias_exists("Silent"));
  check("original seed on mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
  registry_init();
  check("the original seed loads it again", registry_sp_alias_exists("Silent"));
  check("the silent payment alias is listed",
        registry_sp_alias_count() == 1 &&
            strcmp(registry_sp_alias_get(0), "Silent") == 0);

  /* "Silent" becomes "Silenu": the record no longer matches its mark */
  stub_files[0].data[stub_files[0].len - BIP138_BACKUP_MARK_LEN - 1]++;
  registry_init();
  check("a record whose alias was changed does not load",
        !registry_sp_alias_exists("Silent") &&
            !registry_sp_alias_exists("Silenu"));
  stub_files[0].data[stub_files[0].len - BIP138_BACKUP_MARK_LEN - 1]--;
  registry_init();
  check("de-registration deletes the record",
        registry_sp_alias_deregister_at(0) &&
            strcmp(stub_last_deleted, "d_140110fcdf313245.spa") == 0 &&
            !stub_files[0].present && registry_sp_alias_count() == 0);
  registry_init();
  check("a de-registered alias does not return",
        !registry_sp_alias_exists("Silent"));
  registry_clear();
  stub_storage_reset();
}

/* The scan key of Register Descriptor "3f82-9b", not ours, and label 2 of our
 * testnet spend key with it, by the BIP352 label tweak computed outside Kern */
static const uint8_t FOREIGN_SCAN_KEY[SP_SECRET_LEN] = {
    0x95, 0x73, 0xaf, 0xf4, 0x99, 0xb1, 0x75, 0x5c, 0x5f, 0xbf, 0xd1,
    0x27, 0xf5, 0x08, 0xc7, 0xd2, 0xbc, 0xb5, 0xdd, 0x8c, 0xb0, 0x52,
    0xf2, 0x66, 0x61, 0x04, 0xdb, 0x6f, 0xdf, 0x41, 0xe1, 0x4f};
static const char FOREIGN_SCAN_LABEL_2_ADDRESS[] =
    "tsp1qqw27q4xnw5zzpuk8jfqcgf2nu9dneljr7u0mqu2jlvm3jxhjjtnmvqenvk6gmnrhld3a"
    "6j0uscckjdyxs9wrkyufzncfmgz2rd2f6c6ynvmrjsqd";
static const uint8_t TEST_FINGERPRINT[] = {0x73, 0xc5, 0xda, 0x0a};

/* The address of `alias`'s account at label `m`, with the scan key the alias
 * was registered with */
static bool sp_alias_address_is(const char *alias, uint32_t m,
                                const char *expected) {
  struct sp_keys keys;
  char *address = NULL;
  bool ok =
      registry_sp_alias_exists(alias) &&
      sp_account_keys_derive(true, registry_sp_alias_scan_key(alias), &keys) &&
      sp_account_address_alloc(keys.scan_secret, keys.spend_pubkey, &m, 1, true,
                               &address) == SP_ADDRESS_OK &&
      strcmp(address, expected) == 0;
  sp_keys_wipe(&keys);
  free(address);
  return ok;
}

static void test_sp_scan_key_aliases(void) {
  const size_t header = sizeof(TEST_FINGERPRINT) + 1;
  const char alias[] = "3f82-9b";
  registry_clear();
  stub_storage_reset();
  check("original seed on testnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", true) &&
            wallet_init(WALLET_NETWORK_TESTNET));
  check("an alias registers with a scan key not ours",
        registry_add_sp_alias(alias, FOREIGN_SCAN_KEY) && stub_saves == 1 &&
            stub_files[0].len == header + SP_SECRET_LEN + strlen(alias) +
                                     BIP138_BACKUP_MARK_LEN);
  check("its record holds our fingerprint, the network, the scan key and the "
        "alias",
        memcmp(stub_files[0].data, TEST_FINGERPRINT, 4) == 0 &&
            stub_files[0].data[4] == WALLET_NETWORK_TESTNET &&
            memcmp(stub_files[0].data + header, FOREIGN_SCAN_KEY,
                   SP_SECRET_LEN) == 0 &&
            memcmp(stub_files[0].data + header + SP_SECRET_LEN, alias,
                   strlen(alias)) == 0);
  registry_init();
  check("the alias loads with its scan key on restart",
        registry_sp_alias_exists(alias) && registry_sp_alias_scan_key(alias) &&
            memcmp(registry_sp_alias_scan_key(alias), FOREIGN_SCAN_KEY,
                   SP_SECRET_LEN) == 0);
  check("the alias's label 2 address uses its scan key",
        sp_alias_address_is(alias, 2, FOREIGN_SCAN_LABEL_2_ADDRESS));
  check("output ownership checks the alias's scan key",
        registry_sp_scan_key_get(0) &&
            memcmp(registry_sp_scan_key_get(0), FOREIGN_SCAN_KEY,
                   SP_SECRET_LEN) == 0 &&
            !registry_sp_scan_key_get(1));
  check("an alias of our scan key registers without one",
        registry_add_sp_alias("Own", NULL) && registry_sp_alias_exists("Own") &&
            !registry_sp_alias_scan_key("Own") &&
            stub_files[2].len ==
                header + strlen("Own") + BIP138_BACKUP_MARK_LEN &&
            !registry_sp_scan_key_get(1));
  uint8_t named[SP_SECRET_LEN];
  memset(named, 0x11, sizeof(named));
  check("a scan key the request names follows the registered ones",
        registry_sp_name_scan_key(named) && registry_sp_name_scan_key(named) &&
            registry_sp_scan_key_get(1) &&
            memcmp(registry_sp_scan_key_get(1), named, sizeof(named)) == 0 &&
            !registry_sp_scan_key_get(2));
  registry_sp_clear_named_scan_keys();
  check("clearing the named scan keys keeps the registered one",
        registry_sp_scan_key_get(0) && !registry_sp_scan_key_get(1));

  stub_files[0].data[header]++;
  registry_init();
  check("a record whose scan key was changed does not load",
        !registry_sp_alias_exists(alias) && registry_sp_alias_exists("Own"));
  stub_files[0].data[header]--;
  registry_init();
  check("the restored record loads again", registry_sp_alias_exists(alias));
  registry_clear();
  stub_storage_reset();

  /* A record written before scan keys were stored: fingerprint, network,
   * alias, mark */
  uint8_t record[5 + 3 + BIP138_BACKUP_MARK_LEN];
  memcpy(record, TEST_FINGERPRINT, 4);
  record[4] = WALLET_NETWORK_TESTNET;
  memcpy(record + 5, "Old", 3);
  check("an old record is written",
        bip138_backup_sp_account_mark(record, 8, record + 8) &&
            storage_save_descriptor(STORAGE_FLASH, "0123456789abcdef", record,
                                    sizeof(record),
                                    STORAGE_DESCRIPTOR_SP_ACCOUNT) == ESP_OK);
  registry_init();
  check("an old record loads as an alias of our scan key",
        registry_sp_alias_exists("Old") && !registry_sp_alias_scan_key("Old") &&
            !registry_sp_scan_key_get(0));
  registry_clear();
  stub_storage_reset();
  check("original seed on mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
}

static void test_unregister(void) {
  char descriptor[256];
  registry_clear();
  stub_storage_reset();
  check("unregister fixture builds",
        build_wpkh("m/84'/0'/2'", descriptor, sizeof(descriptor)));
  check("an unknown alias is not unregistered",
        !registry_unregister("Nope") && stub_deletes == 0);

  check("session entry adds",
        registry_add_from_string("Session", descriptor, STORAGE_FLASH, false));
  check("unregistering a session entry removes it without touching flash",
        registry_unregister("Session") && registry_count() == 0 &&
            !registry_find_by_id("Session") && stub_deletes == 0);

  check(
      "the descriptor registers under two aliases",
      registry_add_from_string("ColdVault", descriptor, STORAGE_FLASH, true) &&
          registry_add_from_string("Second", descriptor, STORAGE_FLASH, true));
  stub_delete_fail = true;
  check("a failed deletion keeps the registration",
        !registry_unregister("ColdVault") && registry_find_by_id("ColdVault") &&
            stub_find(STORAGE_FLASH, "d_59e7365e4ef71a36.bip138"));
  stub_delete_fail = false;
  check("unregistering one alias deletes only its backup",
        registry_unregister("ColdVault") &&
            strcmp(stub_last_deleted, "d_59e7365e4ef71a36.bip138") == 0 &&
            !stub_find(STORAGE_FLASH, "d_59e7365e4ef71a36.bip138") &&
            stub_find(STORAGE_FLASH, "d_182e7623398229ec.bip138"));
  check("the other alias of the descriptor stays registered",
        registry_count() == 1 && !registry_find_by_id("ColdVault") &&
            registry_find_by_id("Second") &&
            registry_find_by_id("Second")->persisted);
  registry_init();
  check("after a restart only the other alias loads",
        registry_count() == 1 && !registry_find_by_id("ColdVault") &&
            registry_find_by_id("Second"));
  check("the other alias unregisters too",
        registry_unregister("Second") &&
            !stub_find(STORAGE_FLASH, "d_182e7623398229ec.bip138"));
  registry_init();
  check("nothing returns after a restart", registry_count() == 0);

  check("original seed on testnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", true) &&
            wallet_init(WALLET_NETWORK_TESTNET));
  check("a silent payment alias with a scan key not ours registers",
        registry_add_sp_alias("3f82-9b", FOREIGN_SCAN_KEY));
  check("unregistering it deletes its record",
        registry_unregister("3f82-9b") &&
            strcmp(stub_last_deleted, "d_e408786121fbd579.spa") == 0 &&
            !stub_find(STORAGE_FLASH, "d_e408786121fbd579.spa") &&
            !registry_sp_alias_exists("3f82-9b") &&
            !registry_sp_scan_key_get(0));
  registry_init();
  check("the silent payment alias does not return after a restart",
        !registry_sp_alias_exists("3f82-9b") &&
            !registry_unregister("3f82-9b"));
  registry_clear();
  stub_storage_reset();
  check("original seed on mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
}

#define OTHER_MNEMONIC "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
#define SHARED_ALIAS "Liana-u768v50p"

static bool load_seed(const char *mnemonic) {
  return key_load_from_mnemonic(mnemonic, "", false) &&
         wallet_init(WALLET_NETWORK_MAINNET);
}

/* The loaded seed's key expression at the multisig account */
static bool cosigner(char *out, size_t out_size) {
  char fp[9];
  char *xpub = NULL;
  if (!key_get_fingerprint_hex(fp) || !key_get_xpub("m/48'/0'/0'/2'", &xpub))
    return false;
  int n = snprintf(out, out_size, "[%s/48'/0'/0'/2']%s/<0;1>/*", fp, xpub);
  wally_free_string(xpub);
  return n > 0 && (size_t)n < out_size;
}

/* A coordinator registers one wallet under one alias with every signer; two
 * of them may be seeds used on the same device */
static void test_two_seeds_one_alias(void) {
  char key_a[160], key_b[160], shared[512], other[256];
  char file_a[64], file_b[64];
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  registry_clear();
  stub_storage_reset();

  check("both seeds give a key",
        load_seed(OTHER_MNEMONIC) && cosigner(key_b, sizeof(key_b)) &&
            load_seed(TEST_MNEMONIC) && cosigner(key_a, sizeof(key_a)));
  snprintf(shared, sizeof(shared), "wsh(sortedmulti(2,%s,%s))", key_a, key_b);
  check("another descriptor builds",
        build_wpkh("m/84'/0'/7'", other, sizeof(other)));

  check("the first seed registers the wallet",
        registry_add_from_string(SHARED_ALIAS, shared, STORAGE_FLASH, true) &&
            stub_saves == 1 && stub_files[0].present);
  snprintf(file_a, sizeof(file_a), "%s", stub_files[0].filename);
  check("the alias is then taken for that seed",
        registry_name_registered(SHARED_ALIAS));
  check("another descriptor under the same alias is refused",
        !registry_add_from_string(SHARED_ALIAS, other, STORAGE_FLASH, true) &&
            stub_saves == 1 && registry_count() == 1);

  check("the second seed loads", load_seed(OTHER_MNEMONIC));
  registry_init();
  check("the second seed does not load the first one's registration",
        registry_count() == 0 && registry_rejected_count() == 0);
  check("the alias is free for the second seed",
        !registry_name_registered(SHARED_ALIAS));
  check("the second seed registers the wallet under the same alias",
        registry_add_from_string(SHARED_ALIAS, shared, STORAGE_FLASH, true) &&
            stub_saves == 2 && stub_files[0].present && stub_files[2].present);
  snprintf(file_b, sizeof(file_b), "%s", stub_files[2].filename);
  check("each seed has its own file",
        strcmp(file_a, file_b) != 0 &&
            strcmp(stub_files[0].filename, file_a) == 0);

  registry_init();
  const registry_entry_t *entry = registry_find_by_id(SHARED_ALIAS);
  check("the second seed loads only its own on restart",
        registry_count() == 1 && entry && entry->persisted &&
            strcmp(entry->filename, file_b) == 0);
  check("the first seed reloads", load_seed(TEST_MNEMONIC));
  registry_init();
  entry = registry_find_by_id(SHARED_ALIAS);
  check("the first seed loads only its own on restart",
        registry_count() == 1 && entry && entry->persisted &&
            strcmp(entry->filename, file_a) == 0);

  check("the second seed reloads", load_seed(OTHER_MNEMONIC));
  registry_init();
  check("unregistering under the second seed deletes its file alone",
        registry_deregister_at(0) && stub_deletes == 1 &&
            strcmp(stub_last_deleted, file_b) == 0 &&
            stub_find(STORAGE_FLASH, file_a) &&
            !stub_find(STORAGE_FLASH, file_b));
  check("the first seed reloads", load_seed(TEST_MNEMONIC));
  registry_init();
  check("the first seed still has its registration",
        registry_count() == 1 && registry_find_by_id(SHARED_ALIAS));

  /* A registration this key wrote under another file name */
  registry_clear();
  stub_storage_reset();
  check("registration saved under an older file name",
        bip138_backup_encrypt(shared, SHARED_ALIAS, &blob, &blob_len) &&
            storage_save_descriptor(STORAGE_FLASH, "0123456789abcdef", blob,
                                    blob_len,
                                    STORAGE_DESCRIPTOR_BIP138) == ESP_OK);
  free(blob);
  registry_init();
  check("it loads under its alias",
        registry_count() == 1 && registry_find_by_id(SHARED_ALIAS) &&
            registry_find_by_id(SHARED_ALIAS)->persisted);
  check(
      "and still takes the alias",
      registry_name_registered(SHARED_ALIAS) &&
          !registry_add_from_string(SHARED_ALIAS, other, STORAGE_FLASH, true) &&
          stub_saves == 1 && registry_count() == 1);
  check("its unregistration deletes that file",
        registry_deregister_at(0) &&
            strcmp(stub_last_deleted, "d_0123456789abcdef.bip138") == 0 &&
            !stub_files[0].present);

  key_unload();
  check("without a key every name counts as taken",
        registry_name_registered(SHARED_ALIAS));
  check("the test seed reloads", load_seed(TEST_MNEMONIC));
  registry_clear();
  stub_storage_reset();
}

static void test_many_origins(void) {
  registry_clear();
  stub_storage_reset();
  char expressions[17][256], many[8192], fp[9];
  key_unload();
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "foreign", false))
    abort();
  if (!key_get_fingerprint_hex(fp))
    abort();
  for (int i = 0; i < 16; i++) {
    char path[64];
    char *xpub = NULL;
    snprintf(path, sizeof(path), "m/84'/0'/%d'", 10 + i);
    if (!key_get_xpub(path, &xpub))
      abort();
    snprintf(expressions[i], sizeof(expressions[i]), "[%s/%s]%s/<0;1>/*", fp,
             path + 2, xpub);
    wally_free_string(xpub);
  }
  key_unload();
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false))
    abort();
  if (!key_get_fingerprint_hex(fp))
    abort();
  char *our_xpub = NULL;
  if (!key_get_xpub("m/84'/0'/26'", &our_xpub))
    abort();
  snprintf(expressions[16], sizeof(expressions[16]),
           "[%s/84'/0'/26']%s/<0;1>/*", fp, our_xpub);
  wally_free_string(our_xpub);
  strcpy(many, "wsh(");
  for (int i = 0; i < 16; i++) {
    strcat(many, "or_d(pkh(");
    strcat(many, expressions[i]);
    strcat(many, "),");
  }
  strcat(many, "pkh(");
  strcat(many, expressions[16]);
  strcat(many, ")");
  for (int i = 0; i < 17; i++)
    strcat(many, ")");
  uint8_t *many_blob = NULL;
  size_t many_len = 0;
  char *many_out = NULL;
  int validation = descriptor_validate_keyed(many, NULL);
  int encrypted = bip138_backup_encrypt(many, NULL, &many_blob, &many_len);
  bip138_container many_cont;
  memset(&many_cont, 0, sizeof(many_cont));
  if (encrypted)
    bip138_parse(many_blob, many_len, &many_cont);
  int decrypted = encrypted && bip138_backup_decrypt(many_blob, many_len,
                                                     &many_out, NULL, NULL);
  check("17-key miniscript is supported and recovers the 17th origin",
        validation == VALIDATION_SUCCESS && encrypted &&
            many_cont.path_count == 17 && decrypted &&
            strcmp(many_out, many) == 0);
  int session_added =
      registry_add_from_string("desc_many", many, STORAGE_FLASH, false);
  int persisted = session_added && registry_persist("desc_many", "Many");
  registry_clear();
  registry_init();
  check("17-key backup survives registry restart",
        session_added && persisted && registry_count() == 1);
  registry_clear();
  stub_storage_reset();
  free(many_out);
  free(many_blob);
}

#define MUSIG_ACCOUNT "m/87'/1'/0'"
#define LEGAL_MNEMONIC                                                         \
  "legal winner thank year wave sausage worth useful legal winner thank "      \
  "yellow"
#define LETTER_MNEMONIC                                                        \
  "letter advice cage absurd amount doctor acoustic avoid letter advice "      \
  "cage above"

static bool load_testnet(const char *mnemonic) {
  return key_load_from_mnemonic(mnemonic, "", true) &&
         wallet_init(WALLET_NETWORK_TESTNET);
}

/* "[fingerprint/87'/1'/0']tpub..." of `mnemonic` */
static bool musig_account_key(const char *mnemonic, char *out,
                              size_t out_size) {
  char fp[9];
  char *xpub = NULL;
  bool ok = load_testnet(mnemonic) && key_get_fingerprint_hex(fp) &&
            key_get_xpub(MUSIG_ACCOUNT, &xpub);
  int n = ok ? snprintf(out, out_size, "[%s/%s]%s", fp, MUSIG_ACCOUNT + 2, xpub)
             : 0;
  wally_free_string(xpub);
  return ok && n > 0 && (size_t)n < out_size;
}

/* `mnemonic` opens the stored backup, which holds `descriptor` */
static bool opens_backup(const char *mnemonic, const char *descriptor) {
  char *recovered = NULL;
  bool ok = load_testnet(mnemonic) &&
            bip138_backup_decrypt(stub_files[0].data, stub_files[0].len,
                                  &recovered, NULL, NULL) &&
            strcmp(recovered, descriptor) == 0;
  free(recovered);
  return ok;
}

/* Registers `descriptor`, whose keys are the 87'/1'/0' accounts of the test,
 * legal and letter seeds, with the test seed loaded, and reloads it after a
 * reboot. */
static void check_musig_backup(const char *descriptor) {
  uint8_t keys[BIP138_KEYS_MAX * BIP138_KEY_LEN];
  size_t count = 0;
  char checksum[9], stored[1024];

  registry_clear();
  stub_storage_reset();
  check("musig: test seed loads", load_testnet(TEST_MNEMONIC));
  struct wally_descriptor *desc = NULL;
  check("musig: every participant is a recipient",
        wallet_descriptor_parse(descriptor, NULL, WALLY_NETWORK_BITCOIN_TESTNET,
                                &desc) == WALLY_OK &&
            bip138_keys_from_descriptor(desc, keys, NULL, BIP138_KEYS_MAX,
                                        &count) &&
            count == 3);
  wally_descriptor_free(desc);
  check("musig: registration is persisted",
        registry_add_from_string("Musig", descriptor, STORAGE_FLASH, true) &&
            stub_saves == 1 && stub_files[0].present &&
            stub_files[0].format == STORAGE_DESCRIPTOR_BIP138);
  registry_clear();
  registry_init();
  check("musig: registration reloads after a reboot",
        registry_count() == 1 && registry_find_by_id("Musig") != NULL &&
            registry_find_by_id("Musig")->persisted);
  check("musig: the backup holds the descriptor with its checksum",
        descriptor_checksum_from_string(descriptor, checksum) &&
            snprintf(stored, sizeof(stored), "%s#%s", descriptor, checksum) <
                (int)sizeof(stored));
  check("musig: the device opens its own backup",
        opens_backup(TEST_MNEMONIC, stored));
  check("musig: the legal seed opens the backup",
        opens_backup(LEGAL_MNEMONIC, stored));
  check("musig: the letter seed opens the backup",
        opens_backup(LETTER_MNEMONIC, stored));
  check("musig: a foreign seed does not open the backup",
        !opens_backup("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
                      stored));
  registry_clear();
  stub_storage_reset();
}

static void test_musig(void) {
  char device[256], legal[256], letter[256], descriptor[1024];

  check("musig: account keys build",
        musig_account_key(TEST_MNEMONIC, device, sizeof(device)) &&
            musig_account_key(LEGAL_MNEMONIC, legal, sizeof(legal)) &&
            musig_account_key(LETTER_MNEMONIC, letter, sizeof(letter)));
  snprintf(descriptor, sizeof(descriptor), "tr(musig(%s,%s,%s)/<0;1>/*)",
           device, legal, letter);
  check_musig_backup(descriptor);
  snprintf(descriptor, sizeof(descriptor),
           "tr(musig(%s/<0;1>/*,%s/<0;1>/*,%s/<0;1>/*))", device, legal,
           letter);
  check_musig_backup(descriptor);
  /* the device key is only in the leaf musig() */
  snprintf(descriptor, sizeof(descriptor),
           "tr(%s/<0;1>/*,pk(musig(%s,%s)/<0;1>/*))", legal, device, letter);
  check_musig_backup(descriptor);
  check("musig: mainnet test seed reloads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            wallet_init(WALLET_NETWORK_MAINNET));
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  check("test mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  check("wallet initialises", wallet_init(WALLET_NETWORK_MAINNET));
  test_common_account();
  test_uncommon_account();
  test_repeated_key_hint();
  test_unload_forgets_common_keys();
  test_hinted_skips_common_walk();
  test_foreign_key();
  test_text_form();
  test_rejections();
  test_registry_persistence();
  test_approval_and_forgery();
  test_rejected_count();
  test_private_key_rejected();
  test_overwrite_and_duplicates();
  test_deregister();
  test_aliases();
  test_sp_aliases();
  test_sp_scan_key_aliases();
  test_unregister();
  test_two_seeds_one_alias();
  test_many_origins();
  test_musig();
  key_unload();
  printf("\n%d tests, %d failed\n", tests_run, tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
