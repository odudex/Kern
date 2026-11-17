#ifndef BIP138_BACKUP_H
#define BIP138_BACKUP_H

#include "../utils/attributes.h"
#include "bip138_keys.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct wally_descriptor;

/* Largest backup the recovery path will read. */
#define BIP138_BACKUP_MAX_LEN (32 * 1024)
/* Distinct container derivation paths tried during recovery: one per distinct
 * key origin of a descriptor. A descriptor with more cannot be backed up. */
#define BIP138_BACKUP_MAX_PATHS 32

/* BIP138 container holding the descriptor, addressed to the descriptor's own
 * root keys, with every key's origin path stored as a recovery hint and this
 * device's approval mark (an HMAC under a key only this seed can derive),
 * which covers the alias too.
 * Refuses descriptors carrying private keys. `alias` (optional) is the name
 * the descriptor is registered under. *blob_out is malloc'd; the caller frees
 * it. */
KERN_WARN_UNUSED_RESULT bool bip138_backup_encrypt(const char *descriptor,
                                                   const char *alias,
                                                   uint8_t **blob_out,
                                                   size_t *blob_len);

/* Same for a parsed descriptor, stored as the text it was parsed from with its
 * checksum. */
KERN_WARN_UNUSED_RESULT bool
bip138_backup_encrypt_parsed(const struct wally_descriptor *desc,
                             const char *alias, uint8_t **blob_out,
                             size_t *blob_len);

/* Recovers the descriptor with the loaded key, trying the container's paths
 * and then the BIP's common paths. *approved_out (optional) is true only when
 * the backup carries a valid approval mark from this seed, i.e. this device
 * wrote it after the user confirmed the descriptor; a backup from another
 * wallet, or one forged from a public xpub, decrypts with approved false.
 * *descriptor_out is malloc'd and NUL-terminated; free it with
 * SECURE_FREE_STRING. *alias_out (optional) receives the registration alias,
 * malloc'd, or NULL when the backup has none. */
KERN_WARN_UNUSED_RESULT bool bip138_backup_decrypt(const uint8_t *blob,
                                                   size_t blob_len,
                                                   char **descriptor_out,
                                                   char **alias_out,
                                                   bool *approved_out);

/* Accepts either the binary container or its base64 text. */
KERN_WARN_UNUSED_RESULT bool bip138_backup_decrypt_any(const uint8_t *data,
                                                       size_t len,
                                                       char **descriptor_out,
                                                       char **alias_out,
                                                       bool *approved_out);

/* Same, trying only the paths the container itself stores, never the common
 * paths. A backup this device registered stores the origin of every key it
 * holds, so the boot scan needs nothing more, and a backup the loaded key
 * cannot open (another seed's, or every backup when the passphrase is not yet
 * applied) costs one derivation per stored path instead of a walk of all 140
 * common paths. */
KERN_WARN_UNUSED_RESULT bool
bip138_backup_decrypt_any_hinted(const uint8_t *data, size_t len,
                                 char **descriptor_out, char **alias_out,
                                 bool *approved_out);
#define BIP138_BACKUP_MARK_LEN 32

/* This seed's approval mark over a silent payment account record: the key of
 * the backup marks, with the record set apart from any backup. */
KERN_WARN_UNUSED_RESULT bool
bip138_backup_sp_account_mark(const uint8_t *record, size_t len,
                              uint8_t mark[BIP138_BACKUP_MARK_LEN]);

/* True for a binary container or its base64 text form. */
bool bip138_backup_detect(const uint8_t *data, size_t len);

/* Wipes the loaded key's cached common-path public keys. Called when the
 * wallet is unloaded, since they describe the seed that was loaded. */
void bip138_backup_forget_keys(void);

/* HMAC-SHA256 of `alias` under a key derived from the approval-mark key and
 * the wallet's chain (mainnet vs test networks), so only the loaded seed
 * computes it and it is no approval mark. A registration names its flash file
 * from it: two seeds or two chains registering one alias get two files, and a
 * file name tells another seed nothing about the alias. */
KERN_WARN_UNUSED_RESULT bool bip138_backup_alias_mac(const char *alias,
                                                     uint8_t out[32]);

/* Between these calls the approval-mark key is derived once and kept, for a
 * scan that checks many backups; release wipes it. */
void bip138_backup_hold_approval_key(void);
void bip138_backup_release_approval_key(void);

#ifdef BIP138_BACKUP_TESTING
bool bip138_backup_cache_is_empty(void);
#endif

#endif // BIP138_BACKUP_H
