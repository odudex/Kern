/* Stand-ins for the registry's persistence helpers: the BIP138 "container" is
 * the descriptor text itself and filenames follow the storage convention, so
 * tests of registry logic need neither crypto nor a filesystem. */

#include "core/bip138_backup.h"
#include "core/storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_descriptor.h>

bool bip138_backup_encrypt_parsed(const struct wally_descriptor *desc,
                                  const char *alias, uint8_t **blob_out,
                                  size_t *blob_len) {
  (void)alias;
  char *descriptor = NULL;
  if (!blob_out || !blob_len ||
      wally_descriptor_canonicalize(desc, 0, &descriptor) != WALLY_OK)
    return false;
  size_t len = strlen(descriptor);
  uint8_t *blob = malloc(len);
  if (blob)
    memcpy(blob, descriptor, len);
  wally_free_string(descriptor);
  if (!blob)
    return false;
  *blob_out = blob;
  *blob_len = len;
  return true;
}

bool bip138_backup_decrypt_any(const uint8_t *data, size_t len,
                               char **descriptor_out, char **alias_out,
                               bool *approved_out) {
  if (approved_out)
    *approved_out = true;
  if (alias_out)
    *alias_out = NULL;
  if (!data || !descriptor_out)
    return false;
  char *descriptor = malloc(len + 1);
  if (!descriptor)
    return false;
  memcpy(descriptor, data, len);
  descriptor[len] = '\0';
  *descriptor_out = descriptor;
  return true;
}

bool bip138_backup_decrypt_any_hinted(const uint8_t *data, size_t len,
                                      char **descriptor_out, char **alias_out,
                                      bool *approved_out) {
  return bip138_backup_decrypt_any(data, len, descriptor_out, alias_out,
                                   approved_out);
}

/* FNV-1a: distinct names for distinct aliases, no key needed */
bool bip138_backup_alias_mac(const char *alias, uint8_t out[32]) {
  if (!alias || !out)
    return false;
  uint64_t hash = 0xcbf29ce484222325ull;
  for (const char *p = alias; *p; p++)
    hash = (hash ^ (uint8_t)*p) * 0x100000001b3ull;
  memset(out, 0, 32);
  memcpy(out, &hash, sizeof(hash));
  return true;
}

void bip138_backup_forget_keys(void) {}
void bip138_backup_hold_approval_key(void) {}
void bip138_backup_release_approval_key(void) {}

bool storage_descriptor_exists(storage_location_t loc, const char *id,
                               storage_descriptor_format_t format) {
  (void)loc;
  (void)id;
  (void)format;
  return false;
}

static bool has_ext(const char *filename, const char *ext) {
  size_t flen = strlen(filename);
  size_t elen = strlen(ext);
  return flen > elen && strcmp(filename + flen - elen, ext) == 0;
}

storage_descriptor_format_t storage_descriptor_format(const char *filename) {
  if (!filename)
    return STORAGE_DESCRIPTOR_TXT;
  if (has_ext(filename, STORAGE_DESCRIPTOR_EXT_BIP138_TXT) ||
      has_ext(filename, STORAGE_DESCRIPTOR_EXT_BIP138))
    return STORAGE_DESCRIPTOR_BIP138;
  if (has_ext(filename, STORAGE_DESCRIPTOR_EXT_KEF))
    return STORAGE_DESCRIPTOR_KEF;
  return STORAGE_DESCRIPTOR_TXT;
}

void storage_descriptor_filename(storage_location_t loc, const char *id,
                                 storage_descriptor_format_t format, char *out,
                                 size_t out_size) {
  const char *ext = STORAGE_DESCRIPTOR_EXT_TXT;
  if (format == STORAGE_DESCRIPTOR_KEF)
    ext = STORAGE_DESCRIPTOR_EXT_KEF;
  else if (format == STORAGE_DESCRIPTOR_BIP138)
    ext = STORAGE_DESCRIPTOR_EXT_BIP138;
  snprintf(out, out_size, "%s%s%s",
           loc == STORAGE_FLASH ? STORAGE_DESCRIPTOR_PREFIX : "", id, ext);
}

bool bip138_backup_sp_account_mark(const uint8_t *record, size_t len,
                                   uint8_t mark[BIP138_BACKUP_MARK_LEN]) {
  (void)record;
  (void)len;
  memset(mark, 0, BIP138_BACKUP_MARK_LEN);
  return true;
}
