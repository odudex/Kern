#ifndef KEY_H
#define KEY_H

#include "../utils/attributes.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_bip32.h>

#define KEY_MAX_DERIVATION_DEPTH 10

KERN_WARN_UNUSED_RESULT bool key_is_loaded(void);
/* Owned mnemonic/private-key allocations require internal RAM on firmware.
 * False includes internal-memory exhaustion; no PSRAM fallback is attempted. */
KERN_WARN_UNUSED_RESULT bool key_load_from_mnemonic(const char *mnemonic,
                                                    const char *passphrase,
                                                    bool is_testnet);
void key_unload(void);
/* Switch the loaded key between mainnet and testnet. */
KERN_WARN_UNUSED_RESULT bool key_set_network(bool is_testnet);

/* Caller-provided buffer of BIP32_KEY_FINGERPRINT_LEN (4) bytes. */
KERN_WARN_UNUSED_RESULT bool
key_get_fingerprint(unsigned char *fingerprint_out);
/* Caller-provided buffer of BIP32_KEY_FINGERPRINT_LEN*2 + 1 (9) bytes. */
KERN_WARN_UNUSED_RESULT bool key_get_fingerprint_hex(char *hex_out);
KERN_WARN_UNUSED_RESULT bool key_mnemonic_fingerprint_hex(const char *mnemonic,
                                                          char *hex_out);
/* Pass NULL for no passphrase. */
KERN_WARN_UNUSED_RESULT bool
key_mnemonic_passphrase_fingerprint_hex(const char *mnemonic,
                                        const char *passphrase, char *hex_out);

/* On success, *xpub_out is heap-allocated and must be freed by the caller
 * with wally_free_string(). Public-only -- safe to log. */
KERN_WARN_UNUSED_RESULT bool key_get_xpub(const char *path, char **xpub_out);
KERN_WARN_UNUSED_RESULT bool key_get_xpub_components(const uint32_t *path,
                                                     size_t path_depth,
                                                     char **xpub_out);
KERN_WARN_UNUSED_RESULT bool key_get_master_xpub(char **xpub_out);

/* On success, *mnemonic_out is a heap-allocated copy of the active mnemonic.
 * SENSITIVE: caller must wipe and free with SECURE_FREE_STRING(). */
KERN_WARN_UNUSED_RESULT bool key_get_mnemonic(char **mnemonic_out);

/* On success, *words_out is a heap-allocated array of *word_count_out
 * strdup'd words. SENSITIVE: caller must SECURE_FREE_STRING() each word, then
 * free() the array. */
KERN_WARN_UNUSED_RESULT bool key_get_mnemonic_words(char ***words_out,
                                                    size_t *word_count_out);

/* On success, *key_out is a wally-allocated ext_key holding the derived
 * PRIVATE key material. Caller must free with bip32_key_free(), which
 * zeroizes the private bytes before releasing the allocation. */
KERN_WARN_UNUSED_RESULT bool key_get_derived_key(const char *path,
                                                 struct ext_key **key_out);
KERN_WARN_UNUSED_RESULT bool
key_get_derived_key_components(const uint32_t *path, size_t path_depth,
                               struct ext_key **key_out);
/* The key at `path` with its private part removed, for deriving unhardened
 * children publicly. Free with bip32_key_free(). */
KERN_WARN_UNUSED_RESULT bool
key_get_public_key_components(const uint32_t *path, size_t path_depth,
                              struct ext_key **key_out);

/* BIP-85 BIP39 child mnemonic of `master` (12, 18 or 24 words, English).
 * SENSITIVE: free *mnemonic_out with wally_free_string(). */
KERN_WARN_UNUSED_RESULT bool key_bip85_mnemonic(const struct ext_key *master,
                                                uint32_t num_words,
                                                uint32_t index,
                                                char **mnemonic_out);
/* Same, for the loaded key. */
KERN_WARN_UNUSED_RESULT bool
key_get_bip85_mnemonic(uint32_t num_words, uint32_t index, char **mnemonic_out);

#define KEY_BIP85_PWD_MIN_LEN 20
#define KEY_BIP85_PWD_MAX_LEN 86

/* BIP-85 Base64 password (app 707764') of `master`, pwd_len in [20, 86].
 * Caller provides `password_out` of at least `pwd_len + 1` bytes (up to
 * KEY_BIP85_PWD_MAX_LEN + 1). SENSITIVE: caller must secure_memzero(). */
KERN_WARN_UNUSED_RESULT bool
key_bip85_base64_password(const struct ext_key *master, uint32_t pwd_len,
                          uint32_t index, char *password_out,
                          size_t password_out_size);
/* Same, for the loaded key. */
KERN_WARN_UNUSED_RESULT bool
key_get_bip85_base64_password(uint32_t pwd_len, uint32_t index,
                              char *password_out, size_t password_out_size);

#endif // KEY_H
