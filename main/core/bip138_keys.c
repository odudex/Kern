#include "bip138_keys.h"
#include "bip32_path.h"
#include "descriptor_keys.h"
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>

#define XPUB_MAX_LEN 128

static bool xpub_to_xonly(const char *xpub, uint8_t out[32]) {
  struct ext_key *key = NULL;
  if (bip32_key_from_base58_alloc(xpub, &key) != WALLY_OK || !key)
    return false;
  bool ok = key->priv_key[0] != BIP32_FLAG_KEY_PRIVATE;
  if (ok) {
    memcpy(out, key->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN);
    ok = wally_ec_xonly_public_key_verify(out, EC_XONLY_PUBLIC_KEY_LEN) ==
         WALLY_OK;
  }
  bip32_key_free(key);
  return ok;
}

/* Copies the base58 key part of "[origin]xpub/..." and returns the remainder
 * after the key, or NULL when the expression has no key part. */
static const char *split_key(const char *expr, char *xpub, size_t xpub_size) {
  const char *p = expr;
  if (*p == '[') {
    p = strchr(p, ']');
    if (!p)
      return NULL;
    p++;
  }
  const char *end = strchr(p, '/');
  size_t len = end ? (size_t)(end - p) : strlen(p);
  if (len == 0 || len >= xpub_size)
    return NULL;
  memcpy(xpub, p, len);
  xpub[len] = '\0';
  return p + len;
}

bool bip138_key_from_expression(const char *expr, uint8_t xonly_out[32]) {
  char xpub[XPUB_MAX_LEN];
  if (!expr || !xonly_out)
    return false;
  const char *rest = split_key(expr, xpub, sizeof(xpub));
  if (!rest || rest[0] != '/' || rest[1] == '\0')
    return false;
  return xpub_to_xonly(xpub, xonly_out);
}

/* The recipient key of `ref`, if it has one. `derived` is true when a
 * derivation follows the key expression at `ref.index`, the whole musig() for a
 * participant; a participant with its own derivation qualifies too. */
static bool ref_recipient_key(const struct wally_descriptor *desc,
                              descriptor_key_ref_t ref, bool derived,
                              uint8_t xonly[EC_XONLY_PUBLIC_KEY_LEN]) {
  char xpub[XPUB_MAX_LEN];
  char *key_str = descriptor_key_string_alloc(desc, ref);
  const char *rest = key_str ? split_key(key_str, xpub, sizeof(xpub)) : NULL;
  bool ok = rest && (derived || rest[0] == '/') && xpub_to_xonly(xpub, xonly);
  wally_free_string(key_str);
  return ok;
}

static bool ref_origin(const struct wally_descriptor *desc,
                       descriptor_key_ref_t ref, bip138_key_origin *origin) {
  char *str = descriptor_key_origin_path_alloc(desc, ref);
  origin->depth = 0;
  bool ok = true;
  if (str && str[0]) {
    size_t depth = 0;
    ok = bip32_path_parse(str, origin->child, &depth, BIP138_KEYS_MAX_DEPTH);
    if (ok)
      origin->depth = (uint8_t)depth;
  }
  wally_free_string(str);
  return ok;
}

/* Adds the recipient key of `ref` to `keys_out` unless it is there already. A
 * key that does not qualify (see ref_recipient_key) is skipped. Fails when
 * `keys_out` is full or the origin does not parse. */
static bool add_key(const struct wally_descriptor *desc,
                    descriptor_key_ref_t ref, bool derived, uint8_t *keys_out,
                    bip138_key_origin *origins_out, size_t max_keys,
                    size_t *count) {
  uint8_t xonly[EC_XONLY_PUBLIC_KEY_LEN];
  if (!ref_recipient_key(desc, ref, derived, xonly))
    return true;
  for (size_t j = 0; j < *count; j++) {
    if (memcmp(keys_out + j * BIP138_KEY_LEN, xonly, BIP138_KEY_LEN) == 0)
      return true;
  }
  if (*count == max_keys)
    return false;
  if (origins_out && !ref_origin(desc, ref, &origins_out[*count]))
    return false;
  memcpy(keys_out + *count * BIP138_KEY_LEN, xonly, BIP138_KEY_LEN);
  (*count)++;
  return true;
}

/* Adds the origin of the recipient key of `ref` to `origins_out` unless it is
 * there already. A key that does not qualify (see ref_recipient_key), or whose
 * origin has no path, is skipped. Fails when `origins_out` is full or the
 * origin does not parse. */
static bool add_origin(const struct wally_descriptor *desc,
                       descriptor_key_ref_t ref, bool derived,
                       bip138_key_origin *origins_out, size_t max_origins,
                       size_t *count) {
  uint8_t xonly[EC_XONLY_PUBLIC_KEY_LEN];
  bip138_key_origin origin;
  if (!ref_recipient_key(desc, ref, derived, xonly))
    return true;
  if (!ref_origin(desc, ref, &origin))
    return false;
  if (origin.depth == 0)
    return true;
  for (size_t j = 0; j < *count; j++) {
    if (origins_out[j].depth == origin.depth &&
        memcmp(origins_out[j].child, origin.child,
               origin.depth * sizeof(origin.child[0])) == 0)
      return true;
  }
  if (*count == max_origins)
    return false;
  origins_out[(*count)++] = origin;
  return true;
}

/* Whether a derivation follows key expression `i`. */
static bool key_derived(const struct wally_descriptor *desc, uint32_t i) {
  size_t child_len = 0;
  return wally_descriptor_get_key_child_path_str_len(desc, i, &child_len) ==
             WALLY_OK &&
         child_len > 0;
}

/* The number of key expressions; false for a descriptor with private keys. */
static bool public_num_keys(const struct wally_descriptor *desc,
                            uint32_t *num_keys) {
  uint32_t features = 0;
  return wally_descriptor_get_num_keys(desc, num_keys) == WALLY_OK &&
         wally_descriptor_get_features(desc, &features) == WALLY_OK &&
         !(features & WALLY_MS_IS_PRIVATE);
}

bool bip138_keys_from_descriptor(const struct wally_descriptor *desc,
                                 uint8_t *keys_out,
                                 bip138_key_origin *origins_out,
                                 size_t max_keys, size_t *count_out) {
  uint32_t num_keys = 0;
  size_t count = 0;
  bool ok = true;

  if (!desc || !keys_out || !count_out || max_keys == 0 ||
      !public_num_keys(desc, &num_keys))
    return false;

  for (uint32_t i = 0; ok && i < num_keys; i++) {
    bool derived = key_derived(desc, i);
    descriptor_key_ref_t ref = {.index = i,
                                .participant = DESCRIPTOR_KEY_NOT_MUSIG};
    size_t participants = descriptor_key_musig_participants(desc, i);
    if (participants == 0)
      ok = add_key(desc, ref, derived, keys_out, origins_out, max_keys, &count);
    for (ref.participant = 0; ok && ref.participant < participants;
         ref.participant++)
      ok = add_key(desc, ref, derived, keys_out, origins_out, max_keys, &count);
  }
  if (!ok || count == 0)
    return false;
  *count_out = count;
  return true;
}

bool bip138_origins_from_descriptor(const struct wally_descriptor *desc,
                                    bip138_key_origin *origins_out,
                                    size_t max_origins, size_t *count_out) {
  uint32_t num_keys = 0;
  size_t count = 0;
  bool ok = true;

  if (!desc || !origins_out || !count_out || !public_num_keys(desc, &num_keys))
    return false;

  for (uint32_t i = 0; ok && i < num_keys; i++) {
    bool derived = key_derived(desc, i);
    descriptor_key_ref_t ref = {.index = i,
                                .participant = DESCRIPTOR_KEY_NOT_MUSIG};
    size_t participants = descriptor_key_musig_participants(desc, i);
    if (participants == 0)
      ok = add_origin(desc, ref, derived, origins_out, max_origins, &count);
    for (ref.participant = 0; ok && ref.participant < participants;
         ref.participant++)
      ok = add_origin(desc, ref, derived, origins_out, max_origins, &count);
  }
  if (!ok)
    return false;
  *count_out = count;
  return true;
}
