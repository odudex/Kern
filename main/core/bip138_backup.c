#include "bip138_backup.h"
#include "../utils/secure_mem.h"
#include "bip138_crypto.h"
#include "bip138_keys.h"
#include "bip32_path.h"
#include "key.h"
#include "musig_leaves.h"
#include "wallet.h"
#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>

/* Approval mark: a vendor item whose data is HMAC-SHA256 over the descriptor
 * bytes, then a 0x00 and the alias when the backup has one, under a key
 * derived from this seed. Recipients of the backup hold only public keys, so
 * they can read it but not forge it. */
static const uint8_t approval_tag[] = "kern-approval";
#define APPROVAL_TAG_LEN (sizeof(approval_tag) - 1)
/* The alias a registration is stored under, kept whole whatever the filename */
static const uint8_t alias_tag[] = "kern-alias";
#define ALIAS_TAG_LEN (sizeof(alias_tag) - 1)
/* Sets the marks of silent payment account records apart from backup marks */
static const uint8_t sp_account_tag[] = "kern-sp-account";
#define SP_ACCOUNT_TAG_LEN (sizeof(sp_account_tag) - 1)
static const uint8_t alias_separator[] = {0x00};
#define APPROVAL_KEY_TAG "KERN_BIP138_APPROVAL"
#define ALIAS_FILE_KEY_TAG "KERN_BIP138_ALIAS_FILE"
#define ALIAS_FILE_KEY_TAG_TESTNET "KERN_BIP138_ALIAS_FILE_TESTNET"
static const uint32_t approval_path[] = {0x4B45524Eu | BIP32_PATH_HARDENED,
                                         138u | BIP32_PATH_HARDENED};

/* Kept between hold and release, so a scan of many backups derives it once. */
static uint8_t held_approval_key[32];
static bool approval_key_held;
static bool approval_key_cached;

void bip138_backup_hold_approval_key(void) { approval_key_held = true; }

void bip138_backup_release_approval_key(void) {
  secure_memzero(held_approval_key, sizeof(held_approval_key));
  approval_key_held = false;
  approval_key_cached = false;
}

static bool derive_approval_key(uint8_t out[32]) {
  struct ext_key *key = NULL;
  if (!key_get_derived_key_components(
          approval_path, sizeof(approval_path) / sizeof(approval_path[0]),
          &key))
    return false;
  bool ok = wally_bip340_tagged_hash(key->priv_key + 1, EC_PRIVATE_KEY_LEN,
                                     APPROVAL_KEY_TAG, out, 32) == WALLY_OK;
  bip32_key_free(key);
  return ok;
}

static bool approval_key(uint8_t out[32]) {
  if (approval_key_cached) {
    memcpy(out, held_approval_key, sizeof(held_approval_key));
    return true;
  }
  if (!derive_approval_key(out))
    return false;
  if (approval_key_held) {
    memcpy(held_approval_key, out, sizeof(held_approval_key));
    approval_key_cached = true;
  }
  return true;
}

/* The mark over the concatenation of `n` parts */
static bool approval_mac(const uint8_t *const *parts, const size_t *lens,
                         size_t n, uint8_t out[HMAC_SHA256_LEN]) {
  size_t len = 0;
  for (size_t i = 0; i < n; i++)
    len += lens[i];
  uint8_t *data = malloc(len ? len : 1);
  uint8_t mac_key[32];
  bool ok = data && approval_key(mac_key);
  if (ok) {
    size_t off = 0;
    for (size_t i = 0; i < n; i++) {
      memcpy(data + off, parts[i], lens[i]);
      off += lens[i];
    }
    ok = wally_hmac_sha256(mac_key, sizeof(mac_key), data, len, out,
                           HMAC_SHA256_LEN) == WALLY_OK;
  }
  secure_memzero(mac_key, sizeof(mac_key));
  free(data);
  return ok;
}

/* The mark of a backup: over the descriptor, and its alias when present */
static bool backup_mac(const uint8_t *descriptor, size_t len,
                       const uint8_t *alias, size_t alias_len,
                       uint8_t out[HMAC_SHA256_LEN]) {
  const uint8_t *parts[] = {descriptor, alias_separator, alias};
  size_t lens[] = {len, sizeof(alias_separator), alias_len};
  return approval_mac(parts, lens, alias ? 3 : 1, out);
}

bool bip138_backup_alias_mac(const char *alias, uint8_t out[32]) {
  const char *tag = wallet_get_network() == WALLET_NETWORK_MAINNET
                        ? ALIAS_FILE_KEY_TAG
                        : ALIAS_FILE_KEY_TAG_TESTNET;
  uint8_t approval[32];
  uint8_t file_key[32];
  bool ok =
      alias && approval_key(approval) &&
      wally_bip340_tagged_hash(approval, sizeof(approval), tag, file_key,
                               sizeof(file_key)) == WALLY_OK &&
      wally_hmac_sha256(file_key, sizeof(file_key), (const uint8_t *)alias,
                        strlen(alias), out, HMAC_SHA256_LEN) == WALLY_OK;
  secure_memzero(approval, sizeof(approval));
  secure_memzero(file_key, sizeof(file_key));
  return ok;
}

bool bip138_backup_sp_account_mark(const uint8_t *record, size_t len,
                                   uint8_t mark[BIP138_BACKUP_MARK_LEN]) {
  const uint8_t *parts[] = {sp_account_tag, record};
  size_t lens[] = {SP_ACCOUNT_TAG_LEN, len};
  return approval_mac(parts, lens, 2, mark);
}

/* `descriptor` is the text of `desc`. */
static bool encrypt_descriptor(const struct wally_descriptor *desc,
                               const char *descriptor, const char *alias,
                               uint8_t **blob_out, size_t *blob_len) {
  uint8_t keys[BIP138_KEYS_MAX * BIP138_KEY_LEN];
  bip138_key_origin origins[BIP138_BACKUP_MAX_PATHS];
  bip138_path paths[BIP138_BACKUP_MAX_PATHS];
  uint8_t mac[HMAC_SHA256_LEN];
  size_t count = 0;
  size_t n_paths = 0;

  if (!blob_out || !blob_len ||
      !bip138_keys_from_descriptor(desc, keys, NULL, BIP138_KEYS_MAX, &count) ||
      !bip138_origins_from_descriptor(desc, origins, BIP138_BACKUP_MAX_PATHS,
                                      &n_paths))
    return false;
  for (size_t i = 0; i < n_paths; i++) {
    paths[i].child = origins[i].child;
    paths[i].depth = origins[i].depth;
  }
  size_t descriptor_len = strlen(descriptor);
  if (!backup_mac((const uint8_t *)descriptor, descriptor_len,
                  (const uint8_t *)alias, alias ? strlen(alias) : 0, mac))
    return false;

  bip138_item items[3] = {
      {{BIP138_CONTENT_BIP, BIP138_BIP_DESCRIPTOR, NULL, 0},
       (const uint8_t *)descriptor,
       descriptor_len},
      {{BIP138_CONTENT_PROPRIETARY, 0, approval_tag, APPROVAL_TAG_LEN},
       mac,
       sizeof(mac)},
      {{BIP138_CONTENT_PROPRIETARY, 0, alias_tag, ALIAS_TAG_LEN},
       (const uint8_t *)alias,
       alias ? strlen(alias) : 0}};
  size_t n_items = alias ? 3 : 2;
  size_t pt_len = bip138_plaintext_size(items, n_items, 0);
  size_t cap =
      bip138_encrypt_size(bip138_secret_bucket(count), paths, n_paths, pt_len);
  if (pt_len == 0 || cap == 0)
    return false;
  uint8_t *pt = malloc(pt_len);
  uint8_t *blob = malloc(cap);
  /* Every origin is kept, common ones included, so recovery under any of the
   * descriptor's keys is a single derivation instead of a common-path walk. */
  bool ok = pt && blob &&
            bip138_plaintext_encode(items, n_items, 0, pt, pt_len, &pt_len) ==
                BIP138_OK &&
            bip138_encrypt_flags(kern_bip138_crypto(), keys, count, paths,
                                 n_paths, BIP138_FLAG_KEEP_COMMON_PATHS, pt,
                                 pt_len, blob, cap, blob_len) == BIP138_OK;
  SECURE_FREE_BUFFER(pt, pt_len);
  if (!ok) {
    free(blob);
    return false;
  }
  *blob_out = blob;
  return true;
}

bool bip138_backup_encrypt(const char *descriptor, const char *alias,
                           uint8_t **blob_out, size_t *blob_len) {
  struct wally_descriptor *desc = NULL;
  uint32_t network = wallet_wally_network();
  if (!descriptor ||
      (wallet_descriptor_parse(descriptor, NULL, network, &desc) != WALLY_OK &&
       wallet_descriptor_parse(descriptor, NULL,
                               wallet_wally_other_network(network),
                               &desc) != WALLY_OK))
    return false;
  bool ok = encrypt_descriptor(desc, descriptor, alias, blob_out, blob_len);
  wally_descriptor_free(desc);
  return ok;
}

bool bip138_backup_encrypt_parsed(const struct wally_descriptor *desc,
                                  const char *alias, uint8_t **blob_out,
                                  size_t *blob_len) {
  char *canonical = NULL;
  if (wally_descriptor_canonicalize(desc, 0, &canonical) != WALLY_OK)
    return false;
  /* The backup holds the text a leaf musig() was rewritten from */
  char *descriptor = musig_leaves_restore_alloc(canonical);
  wally_free_string(canonical);
  if (!descriptor)
    return false;
  bool ok = encrypt_descriptor(desc, descriptor, alias, blob_out, blob_len);
  free(descriptor);
  return ok;
}

/* --- Candidate keys: the wallet's xpub at each path, x-only --- */

static bool candidate_key(const uint32_t *child, size_t depth,
                          uint8_t xonly[32]) {
  struct ext_key *key = NULL;
  if (!key_get_derived_key_components(child, depth, &key))
    return false;
  memcpy(xonly, key->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN);
  bip32_key_free(key);
  return true;
}

/* Common-path xpubs, derived once per loaded key rather than once per file. */
typedef struct {
  uint8_t fingerprint[BIP32_KEY_FINGERPRINT_LEN];
  bool tried[140];
  bool valid[140];
  uint8_t xonly[140][BIP138_KEY_LEN];
} common_cache_t;

static common_cache_t common_cache;

void bip138_backup_forget_keys(void) {
  secure_memzero(&common_cache, sizeof(common_cache));
  bip138_backup_release_approval_key();
}

#ifdef BIP138_BACKUP_TESTING
bool bip138_backup_cache_is_empty(void) {
  const uint8_t *p = (const uint8_t *)&common_cache;
  for (size_t i = 0; i < sizeof(common_cache); i++)
    if (p[i])
      return false;
  return true;
}
#endif

static bool common_candidate(size_t index, uint8_t xonly[32]) {
  uint8_t fingerprint[BIP32_KEY_FINGERPRINT_LEN];
  if (index >= sizeof(common_cache.tried) / sizeof(common_cache.tried[0]) ||
      !key_get_fingerprint(fingerprint))
    return false;
  if (memcmp(common_cache.fingerprint, fingerprint, sizeof(fingerprint)) != 0) {
    memset(&common_cache, 0, sizeof(common_cache));
    memcpy(common_cache.fingerprint, fingerprint, sizeof(fingerprint));
  }
  if (!common_cache.tried[index]) {
    uint32_t child[4];
    size_t depth = 0;
    common_cache.tried[index] = true;
    common_cache.valid[index] =
        bip138_common_path(index, child, &depth) == BIP138_OK &&
        candidate_key(child, depth, common_cache.xonly[index]);
  }
  if (!common_cache.valid[index])
    return false;
  memcpy(xonly, common_cache.xonly[index], BIP138_KEY_LEN);
  return true;
}

typedef struct {
  uint32_t child[BIP138_KEYS_MAX_DEPTH];
  size_t depth;
} hint_path_t;

static bool path_equal(const uint32_t *a, size_t a_depth, const uint32_t *b,
                       size_t b_depth) {
  return a_depth == b_depth && memcmp(a, b, a_depth * sizeof(*a)) == 0;
}

/* Distinct container paths. Returns SIZE_MAX when there are more than the
 * cap, since silently dropping origins could hide the one that opens it. */
static size_t collect_hints(const bip138_container *cont, hint_path_t *hints) {
  size_t n = 0;
  for (size_t i = 0; i < cont->path_count; i++) {
    hint_path_t h;
    if (bip138_path_at(cont, i, h.child, BIP138_KEYS_MAX_DEPTH, &h.depth) !=
        BIP138_OK)
      continue;
    size_t j = 0;
    while (j < n &&
           !path_equal(hints[j].child, hints[j].depth, h.child, h.depth))
      j++;
    if (j == n) {
      if (n == BIP138_BACKUP_MAX_PATHS)
        return SIZE_MAX;
      hints[n++] = h;
    }
  }
  return n;
}

static bool is_proprietary(const bip138_item *item, const uint8_t *tag,
                           size_t tag_len) {
  return item->content.type == BIP138_CONTENT_PROPRIETARY &&
         item->content.tag_len == tag_len &&
         memcmp(item->content.tag, tag, tag_len) == 0;
}

/* The descriptor, approval mark and alias items, in that order in `slots` */
static bool find_items(const uint8_t *pt, size_t pt_len, bip138_item *slots,
                       bool *have_mark, bool *have_alias) {
  bip138_item_iter it;
  bip138_item item;
  bool have_descriptor = false;
  *have_mark = false;
  *have_alias = false;
  bip138_item_iter_init(&it, pt, pt_len);
  while (bip138_item_next(&it, &item) == 1) {
    if (!have_descriptor && item.content.type == BIP138_CONTENT_BIP &&
        item.content.bip == BIP138_BIP_DESCRIPTOR) {
      slots[0] = item;
      have_descriptor = true;
    } else if (!*have_mark &&
               is_proprietary(&item, approval_tag, APPROVAL_TAG_LEN) &&
               item.data_len == HMAC_SHA256_LEN) {
      slots[1] = item;
      *have_mark = true;
    } else if (!*have_alias &&
               is_proprietary(&item, alias_tag, ALIAS_TAG_LEN)) {
      slots[2] = item;
      *have_alias = true;
    }
  }
  return have_descriptor;
}

static char *item_string_alloc(const bip138_item *item) {
  char *out = malloc(item->data_len + 1);
  if (out) {
    memcpy(out, item->data, item->data_len);
    out[item->data_len] = '\0';
  }
  return out;
}

/* `alias_item` is NULL for a backup without alias */
static bool mark_is_valid(const bip138_item *descriptor_item,
                          const bip138_item *mark_item,
                          const bip138_item *alias_item) {
  uint8_t expected[HMAC_SHA256_LEN];
  if (!backup_mac(descriptor_item->data, descriptor_item->data_len,
                  alias_item ? alias_item->data : NULL,
                  alias_item ? alias_item->data_len : 0, expected))
    return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < HMAC_SHA256_LEN; i++)
    diff |= expected[i] ^ mark_item->data[i];
  return diff == 0;
}

static bool decrypt_impl(const uint8_t *blob, size_t blob_len,
                         char **descriptor_out, char **alias_out,
                         bool *approved_out, bool walk_common) {
  bip138_container cont;
  hint_path_t hints[BIP138_BACKUP_MAX_PATHS];
  uint8_t xonly[BIP138_KEY_LEN];
  size_t pt_len = 0;
  bool found = false;

  if (approved_out)
    *approved_out = false;
  if (alias_out)
    *alias_out = NULL;
  if (!blob || !descriptor_out || blob_len > BIP138_BACKUP_MAX_LEN ||
      bip138_parse(blob, blob_len, &cont) != BIP138_OK)
    return false;
  size_t n_hints = collect_hints(&cont, hints);
  if (n_hints == SIZE_MAX)
    return false;
  size_t pt_cap = bip138_plaintext_max(&cont);
  if (pt_cap == 0)
    return false;
  uint8_t *pt = malloc(pt_cap);
  if (!pt)
    return false;

  size_t candidates = n_hints + (walk_common ? bip138_common_path_count() : 0);
  for (size_t i = 0; i < candidates && !found; i++) {
    bool have = i < n_hints
                    ? candidate_key(hints[i].child, hints[i].depth, xonly)
                    : common_candidate(i - n_hints, xonly);
    if (have)
      found = bip138_decrypt(kern_bip138_crypto(), &cont, xonly, 1, pt, pt_cap,
                             &pt_len, NULL) == BIP138_OK;
  }

  bool ok = false;
  bip138_item slots[3];
  bool have_mark = false;
  bool have_alias = false;
  if (found && find_items(pt, pt_len, slots, &have_mark, &have_alias)) {
    char *descriptor = item_string_alloc(&slots[0]);
    char *alias = alias_out && have_alias ? item_string_alloc(&slots[2]) : NULL;
    if (descriptor && (!alias_out || !have_alias || alias)) {
      *descriptor_out = descriptor;
      if (alias_out)
        *alias_out = alias;
      if (approved_out)
        *approved_out =
            have_mark &&
            mark_is_valid(&slots[0], &slots[1], have_alias ? &slots[2] : NULL);
      ok = true;
    } else {
      free(descriptor);
      free(alias);
    }
  }
  SECURE_FREE_BUFFER(pt, pt_cap);
  return ok;
}

bool bip138_backup_decrypt(const uint8_t *blob, size_t blob_len,
                           char **descriptor_out, char **alias_out,
                           bool *approved_out) {
  return decrypt_impl(blob, blob_len, descriptor_out, alias_out, approved_out,
                      true);
}

bool bip138_backup_detect(const uint8_t *data, size_t len) {
  static const char base64_magic[] = "QklQMTM4"; /* base64("BIP138") */
  return bip138_is_container(data, len) ||
         (data && len >= 8 && memcmp(data, base64_magic, 8) == 0);
}

static bool decrypt_any_impl(const uint8_t *data, size_t len,
                             char **descriptor_out, char **alias_out,
                             bool *approved_out, bool walk_common) {
  if (approved_out)
    *approved_out = false;
  if (alias_out)
    *alias_out = NULL;
  if (!data || len == 0 || len > BIP138_BACKUP_MAX_LEN * 2)
    return false;
  if (bip138_is_container(data, len))
    return decrypt_impl(data, len, descriptor_out, alias_out, approved_out,
                        walk_common);
  size_t cap = BIP138_BASE64_DECODED_MAX(len);
  uint8_t *blob = malloc(cap);
  size_t blob_len = 0;
  bool ok = blob &&
            bip138_base64_decode((const char *)data, len, blob, cap,
                                 &blob_len) == BIP138_OK &&
            decrypt_impl(blob, blob_len, descriptor_out, alias_out,
                         approved_out, walk_common);
  free(blob);
  return ok;
}

bool bip138_backup_decrypt_any(const uint8_t *data, size_t len,
                               char **descriptor_out, char **alias_out,
                               bool *approved_out) {
  return decrypt_any_impl(data, len, descriptor_out, alias_out, approved_out,
                          true);
}

bool bip138_backup_decrypt_any_hinted(const uint8_t *data, size_t len,
                                      char **descriptor_out, char **alias_out,
                                      bool *approved_out) {
  return decrypt_any_impl(data, len, descriptor_out, alias_out, approved_out,
                          false);
}
