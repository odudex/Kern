#include "key.h"
#include "../utils/secure_mem.h"
#include "bip32_path.h"
#include "kern_wally.h"
#include "secure_memory.h"
#include "silent_payments.h"
#include <esp_log.h>
#include <mbedtls/base64.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wally_bip39.h>
#include <wally_bip85.h>
#include <wally_core.h>
#include <wally_crypto.h>

static const char *TAG = "key";

static struct ext_key *master_key = NULL;
static unsigned char fingerprint[BIP32_KEY_FINGERPRINT_LEN];
static char *stored_mnemonic = NULL;
static bool key_loaded = false;

static void fingerprint_to_hex(const unsigned char *fp, char *hex_out) {
  for (int i = 0; i < BIP32_KEY_FINGERPRINT_LEN; i++) {
    sprintf(hex_out + (i * 2), "%02x", fp[i]);
  }
}

bool key_is_loaded(void) { return key_loaded; }

bool key_load_from_mnemonic(const char *mnemonic, const char *passphrase,
                            bool is_testnet) {
  if (!mnemonic) {
    return false;
  }

  if (key_loaded) {
    key_unload();
  }

  int ret;
  unsigned char seed[BIP39_SEED_LEN_512];

  ret = kern_bip39_mnemonic_validate(NULL, mnemonic);
  if (ret != WALLY_OK) {
    return false;
  }

  ret =
      kern_bip39_mnemonic_to_seed512(mnemonic, passphrase, seed, sizeof(seed));
  if (ret != WALLY_OK) {
    secure_memzero(seed, sizeof(seed));
    return false;
  }

  uint32_t bip32_version =
      is_testnet ? BIP32_VER_TEST_PRIVATE : BIP32_VER_MAIN_PRIVATE;
  ret = kern_bip32_key_from_seed_alloc(seed, sizeof(seed), bip32_version, 0,
                                       &master_key);
  if (ret != WALLY_OK) {
    secure_memzero(seed, sizeof(seed));
    return false;
  }

  ret = bip32_key_get_fingerprint(master_key, fingerprint,
                                  BIP32_KEY_FINGERPRINT_LEN);
  if (ret != WALLY_OK) {
    bip32_key_free(master_key);
    master_key = NULL;
    secure_memzero(seed, sizeof(seed));
    return false;
  }

  stored_mnemonic = kern_secret_strdup(mnemonic);
  if (!stored_mnemonic) {
    bip32_key_free(master_key);
    master_key = NULL;
    secure_memzero(seed, sizeof(seed));
    return false;
  }

  secure_memzero(seed, sizeof(seed));
  key_loaded = true;

  return true;
}

void key_unload(void) {
  if (master_key) {
    bip32_key_free(master_key);
    master_key = NULL;
  }
  SECURE_FREE_STRING(stored_mnemonic);
  secure_memzero(fingerprint, sizeof(fingerprint));
  key_loaded = false;
}

bool key_set_network(bool is_testnet) {
  if (!key_loaded) {
    return false;
  }
  /* The BIP32 version is the only network-dependent part of the master
   * key and derived children inherit it, so switching it in place keeps
   * the loaded key, passphrase included, instead of re-deriving. */
  master_key->version =
      is_testnet ? BIP32_VER_TEST_PRIVATE : BIP32_VER_MAIN_PRIVATE;
  return true;
}

bool key_get_fingerprint(unsigned char *fingerprint_out) {
  if (!key_loaded || !fingerprint_out) {
    return false;
  }
  memcpy(fingerprint_out, fingerprint, BIP32_KEY_FINGERPRINT_LEN);
  return true;
}

bool key_get_fingerprint_hex(char *hex_out) {
  if (!key_loaded || !hex_out) {
    return false;
  }
  fingerprint_to_hex(fingerprint, hex_out);
  return true;
}

bool key_mnemonic_passphrase_fingerprint_hex(const char *mnemonic,
                                             const char *passphrase,
                                             char *hex_out) {
  if (!mnemonic || !hex_out)
    return false;

  if (kern_bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK)
    return false;

  unsigned char seed[BIP39_SEED_LEN_512];
  unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
  struct ext_key *mnemonic_key = NULL;
  bool ok = false;

  if (kern_bip39_mnemonic_to_seed512(mnemonic, passphrase, seed,
                                     sizeof(seed)) != WALLY_OK ||
      kern_bip32_key_from_seed_alloc(seed, sizeof(seed), BIP32_VER_MAIN_PRIVATE,
                                     0, &mnemonic_key) != WALLY_OK)
    goto cleanup;

  if (bip32_key_get_fingerprint(mnemonic_key, fp, BIP32_KEY_FINGERPRINT_LEN) !=
      WALLY_OK)
    goto cleanup;

  fingerprint_to_hex(fp, hex_out);
  ok = true;

cleanup:
  if (mnemonic_key)
    bip32_key_free(mnemonic_key);
  secure_memzero(seed, sizeof(seed));
  return ok;
}

bool key_mnemonic_fingerprint_hex(const char *mnemonic, char *hex_out) {
  return key_mnemonic_passphrase_fingerprint_hex(mnemonic, NULL, hex_out);
}

bool key_get_xpub(const char *path, char **xpub_out) {
  if (!key_loaded || !path || !xpub_out) {
    return false;
  }

  uint32_t path_indices[KEY_MAX_DERIVATION_DEPTH];
  size_t path_depth = 0;

  if (!bip32_path_parse(path, path_indices, &path_depth,
                        KEY_MAX_DERIVATION_DEPTH)) {
    return false;
  }
  if (path_depth == 0)
    return key_get_master_xpub(xpub_out);

  struct ext_key *derived_key = NULL;
  int ret = kern_bip32_key_from_parent_path_alloc(
      master_key, path_indices, path_depth, BIP32_FLAG_KEY_PRIVATE,
      &derived_key);
  if (ret != WALLY_OK) {
    return false;
  }

  ret = bip32_key_to_base58(derived_key, BIP32_FLAG_KEY_PUBLIC, xpub_out);
  bip32_key_free(derived_key);

  return (ret == WALLY_OK);
}

bool key_get_master_xpub(char **xpub_out) {
  if (!key_loaded || !xpub_out) {
    return false;
  }

  int ret = bip32_key_to_base58(master_key, BIP32_FLAG_KEY_PUBLIC, xpub_out);
  return (ret == WALLY_OK);
}

bool key_get_mnemonic(char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!key_loaded || !stored_mnemonic || !mnemonic_out) {
    return false;
  }

  *mnemonic_out = kern_secret_strdup(stored_mnemonic);
  return (*mnemonic_out != NULL);
}

bool key_get_mnemonic_words(char ***words_out, size_t *word_count_out) {
  if (words_out)
    *words_out = NULL;
  if (word_count_out)
    *word_count_out = 0;
  if (!key_loaded || !stored_mnemonic || !words_out || !word_count_out) {
    return false;
  }

  char *mnemonic_copy = kern_secret_strdup(stored_mnemonic);
  if (!mnemonic_copy) {
    return false;
  }
  const size_t mnemonic_copy_size = strlen(mnemonic_copy) + 1;

  size_t count = 0;
  char *token = strtok(mnemonic_copy, " ");
  while (token) {
    count++;
    token = strtok(NULL, " ");
  }

  if (count == 0) {
    SECURE_FREE_BUFFER(mnemonic_copy, mnemonic_copy_size);
    return false;
  }

  char **words = (char **)malloc(count * sizeof(char *));
  if (!words) {
    SECURE_FREE_BUFFER(mnemonic_copy, mnemonic_copy_size);
    return false;
  }

  strcpy(mnemonic_copy, stored_mnemonic);
  token = strtok(mnemonic_copy, " ");
  for (size_t i = 0; i < count && token; i++) {
    words[i] = kern_secret_strdup(token);
    if (!words[i]) {
      for (size_t j = 0; j < i; j++) {
        SECURE_FREE_STRING(words[j]);
      }
      free(words);
      SECURE_FREE_BUFFER(mnemonic_copy, mnemonic_copy_size);
      return false;
    }
    token = strtok(NULL, " ");
  }

  SECURE_FREE_BUFFER(mnemonic_copy, mnemonic_copy_size);
  *words_out = words;
  *word_count_out = count;

  return true;
}

bool key_get_derived_key(const char *path, struct ext_key **key_out) {
  if (key_out)
    *key_out = NULL;
  if (!key_loaded || !path || !key_out) {
    return false;
  }
  *key_out = NULL;

  uint32_t path_indices[KEY_MAX_DERIVATION_DEPTH];
  size_t path_depth = 0;

  if (!bip32_path_parse(path, path_indices, &path_depth,
                        KEY_MAX_DERIVATION_DEPTH)) {
    return false;
  }

  return key_get_derived_key_components(path_indices, path_depth, key_out);
}

bool key_get_derived_key_components(const uint32_t *path, size_t path_depth,
                                    struct ext_key **key_out) {
  if (key_out)
    *key_out = NULL;
  if (!key_loaded || !key_out || (!path && path_depth > 0) ||
      path_depth > KEY_MAX_DERIVATION_DEPTH) {
    return false;
  }
  *key_out = NULL;

  if (path_depth == 0) {
    struct ext_key *key_copy = kern_secret_alloc(sizeof(*key_copy));
    if (!key_copy)
      return false;
    memcpy(key_copy, master_key, sizeof(*key_copy));
    *key_out = key_copy;
    return true;
  }

  int ret = kern_bip32_key_from_parent_path_alloc(
      master_key, path, path_depth, BIP32_FLAG_KEY_PRIVATE, key_out);
  return (ret == WALLY_OK);
}

static bool path_signable(const uint32_t *path, size_t path_depth) {
  const uint32_t h = BIP32_INITIAL_HARDENED_CHILD;
  if (!path_depth || path[0] != (h | SP_PURPOSE))
    return true;
  uint32_t coin = master_key->version == BIP32_VER_TEST_PRIVATE ? 1 : 0;
  return path_depth == SP_PATH_DEPTH && path[1] == (h | coin) &&
         path[2] == (h | SP_ACCOUNT) && path[3] == (h | SP_SPEND_BRANCH);
}

bool key_get_signing_key(const uint32_t *path, size_t path_depth,
                         struct ext_key **key_out) {
  if (key_out)
    *key_out = NULL;
  if (!key_loaded || (!path && path_depth > 0))
    return false;
  if (!path_signable(path, path_depth)) {
    ESP_LOGW(TAG, "Refusing to sign with a BIP352 key off the spend branch");
    return false;
  }
  return key_get_derived_key_components(path, path_depth, key_out);
}

bool key_get_public_key_components(const uint32_t *path, size_t path_depth,
                                   struct ext_key **key_out) {
  if (!key_get_derived_key_components(path, path_depth, key_out))
    return false;
  if (bip32_key_strip_private_key(*key_out) != WALLY_OK) {
    bip32_key_free(*key_out);
    *key_out = NULL;
    return false;
  }
  return true;
}

bool key_bip85_mnemonic(const struct ext_key *master, uint32_t num_words,
                        uint32_t index, char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!master || !mnemonic_out)
    return false;

  unsigned char entropy[HMAC_SHA512_LEN];
  size_t written = 0;
  bool ok = bip85_get_bip39_entropy(master, NULL, num_words, index, entropy,
                                    sizeof(entropy), &written) == WALLY_OK &&
            kern_bip39_mnemonic_from_bytes(NULL, entropy, written,
                                           mnemonic_out) == WALLY_OK &&
            *mnemonic_out;
  secure_memzero(entropy, sizeof(entropy));
  return ok;
}

bool key_get_bip85_mnemonic(uint32_t num_words, uint32_t index,
                            char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!key_loaded || !master_key)
    return false;
  return key_bip85_mnemonic(master_key, num_words, index, mnemonic_out);
}

#define BIP85_PURPOSE (BIP32_INITIAL_HARDENED_CHILD | 83696968U)
#define BIP85_APP_PWD_BASE64 (BIP32_INITIAL_HARDENED_CHILD | 707764U)
static const unsigned char BIP85_HMAC_KEY[] = "bip-entropy-from-k";

bool key_bip85_base64_password(const struct ext_key *master, uint32_t pwd_len,
                               uint32_t index, char *password_out,
                               size_t password_out_size) {
  if (password_out && password_out_size > 0)
    password_out[0] = '\0';
  if (!master || !password_out || pwd_len < KEY_BIP85_PWD_MIN_LEN ||
      pwd_len > KEY_BIP85_PWD_MAX_LEN || password_out_size < pwd_len + 1 ||
      (index & BIP32_INITIAL_HARDENED_CHILD))
    return false;

  const uint32_t path[4] = {
      BIP85_PURPOSE,
      BIP85_APP_PWD_BASE64,
      pwd_len | BIP32_INITIAL_HARDENED_CHILD,
      index | BIP32_INITIAL_HARDENED_CHILD,
  };
  struct ext_key derived;
  unsigned char entropy[HMAC_SHA512_LEN];
  unsigned char b64[((HMAC_SHA512_LEN + 2) / 3) * 4 + 1];
  size_t b64_len = 0;

  bool ok =
      bip32_key_from_parent_path(master, path, 4,
                                 BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH,
                                 &derived) == WALLY_OK &&
      wally_hmac_sha512(BIP85_HMAC_KEY, sizeof(BIP85_HMAC_KEY) - 1,
                        derived.priv_key + 1, sizeof(derived.priv_key) - 1,
                        entropy, sizeof(entropy)) == WALLY_OK &&
      mbedtls_base64_encode(b64, sizeof(b64), &b64_len, entropy,
                            sizeof(entropy)) == 0 &&
      b64_len >= pwd_len;
  if (ok) {
    memcpy(password_out, b64, pwd_len);
    password_out[pwd_len] = '\0';
  }
  secure_memzero(&derived, sizeof(derived));
  secure_memzero(entropy, sizeof(entropy));
  secure_memzero(b64, sizeof(b64));
  return ok;
}

bool key_get_bip85_base64_password(uint32_t pwd_len, uint32_t index,
                                   char *password_out,
                                   size_t password_out_size) {
  if (password_out && password_out_size > 0)
    password_out[0] = '\0';
  if (!key_loaded || !master_key)
    return false;
  return key_bip85_base64_password(master_key, pwd_len, index, password_out,
                                   password_out_size);
}

#define MAX_BIP39_WORDS 24

typedef struct {
  const char *ptr;
  size_t len;
} word_span_t;

static size_t split_mnemonic_spans(const char *mnemonic, word_span_t *spans,
                                   size_t max_spans) {
  if (!mnemonic)
    return 0;

  size_t count = 0;
  const char *p = mnemonic;
  while (*p) {
    while (*p == ' ')
      p++;
    if (!*p)
      break;
    const char *start = p;
    while (*p && *p != ' ')
      p++;
    if (spans && count < max_spans) {
      spans[count].ptr = start;
      spans[count].len = (size_t)(p - start);
    }
    count++;
  }
  return count;
}

bool key_mnemonic_has_poor_entropy(const char *mnemonic) {
  word_span_t words[MAX_BIP39_WORDS];
  size_t count = split_mnemonic_spans(mnemonic, words, MAX_BIP39_WORDS);
  if (count == 0 || count > MAX_BIP39_WORDS)
    return true;

  for (size_t i = 0; i < count; i++) {
    size_t occurrences = 1;
    for (size_t j = i + 1; j < count; j++) {
      if (words[i].len == words[j].len &&
          memcmp(words[i].ptr, words[j].ptr, words[i].len) == 0) {
        occurrences++;
        if (occurrences > KEY_MNEMONIC_MAX_WORD_OCCURRENCES)
          return true;
      }
    }
  }
  return false;
}

bool key_loaded_mnemonic_has_poor_entropy(void) {
  if (!key_loaded || !stored_mnemonic)
    return true;
  return key_mnemonic_has_poor_entropy(stored_mnemonic);
}

bool key_get_mnemonic_word_count(size_t *word_count_out) {
  if (word_count_out)
    *word_count_out = 0;
  if (!key_loaded || !stored_mnemonic || !word_count_out)
    return false;

  size_t count = split_mnemonic_spans(stored_mnemonic, NULL, 0);
  if (count == 0)
    return false;
  *word_count_out = count;
  return true;
}

static key_xor_status_t decode_mnemonic_entropy(const char *mnemonic,
                                                unsigned char *entropy_out,
                                                size_t entropy_out_size,
                                                size_t *entropy_len_out) {
  size_t written = 0;
  int ret = kern_bip39_mnemonic_to_bytes(NULL, mnemonic, entropy_out,
                                         entropy_out_size, &written);
  if (ret == WALLY_ENOMEM)
    return KEY_XOR_ERR_MEMORY;
  if (ret != WALLY_OK || written < BIP39_ENTROPY_LEN_128 ||
      written > BIP39_ENTROPY_LEN_256)
    return KEY_XOR_ERR_INVALID_MNEMONIC;
  *entropy_len_out = written;
  return KEY_XOR_OK;
}

key_xor_status_t key_xor_mnemonics(const char *mnemonic_a,
                                   const char *mnemonic_b,
                                   char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!mnemonic_a || !mnemonic_b || !mnemonic_out)
    return KEY_XOR_ERR_INVALID_MNEMONIC;

  unsigned char entropy_a[BIP39_ENTROPY_MAX_LEN];
  unsigned char entropy_b[BIP39_ENTROPY_MAX_LEN];
  unsigned char entropy_out[BIP39_ENTROPY_MAX_LEN];
  size_t len_a = 0;
  size_t len_b = 0;
  char *result = NULL;
  key_xor_status_t status = KEY_XOR_OK;

  status =
      decode_mnemonic_entropy(mnemonic_a, entropy_a, sizeof(entropy_a), &len_a);
  if (status != KEY_XOR_OK)
    goto cleanup;

  status =
      decode_mnemonic_entropy(mnemonic_b, entropy_b, sizeof(entropy_b), &len_b);
  if (status != KEY_XOR_OK)
    goto cleanup;

  if (len_a != len_b) {
    status = KEY_XOR_ERR_LENGTH_MISMATCH;
    goto cleanup;
  }

  if (key_mnemonic_has_poor_entropy(mnemonic_a)) {
    status = KEY_XOR_ERR_POOR_ENTROPY_FIRST;
    goto cleanup;
  }

  if (key_mnemonic_has_poor_entropy(mnemonic_b)) {
    status = KEY_XOR_ERR_POOR_ENTROPY_SECOND;
    goto cleanup;
  }

  for (size_t i = 0; i < len_a; i++)
    entropy_out[i] = entropy_a[i] ^ entropy_b[i];

  int ret = kern_bip39_mnemonic_from_bytes(NULL, entropy_out, len_a, &result);
  if (ret == WALLY_ENOMEM) {
    status = KEY_XOR_ERR_MEMORY;
    goto cleanup;
  }
  if (ret != WALLY_OK || !result) {
    status = KEY_XOR_ERR_INVALID_MNEMONIC;
    goto cleanup;
  }

  if (key_mnemonic_has_poor_entropy(result)) {
    wally_free_string(result);
    result = NULL;
    status = KEY_XOR_ERR_POOR_ENTROPY_RESULT;
    goto cleanup;
  }

  *mnemonic_out = result;
  result = NULL;

cleanup:
  if (result)
    wally_free_string(result);
  secure_memzero(entropy_a, sizeof(entropy_a));
  secure_memzero(entropy_b, sizeof(entropy_b));
  secure_memzero(entropy_out, sizeof(entropy_out));
  return status;
}

key_xor_status_t key_xor_with_loaded_mnemonic(const char *other_mnemonic,
                                              char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!key_loaded || !stored_mnemonic)
    return KEY_XOR_ERR_INVALID_MNEMONIC;
  return key_xor_mnemonics(stored_mnemonic, other_mnemonic, mnemonic_out);
}
