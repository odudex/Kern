/* Descriptor text entry points for tests, whose fixtures are text where the
 * firmware passes parsed descriptors around. */
#ifndef DESCRIPTOR_HELPERS_H
#define DESCRIPTOR_HELPERS_H

#include "../descriptor_validator.h"
#include "../key.h"
#include "../registry.h"
#include "../wallet.h"
#include <stdbool.h>
#include <string.h>
#include <wally_core.h>
#include <wally_descriptor.h>

static inline bool registry_entry_is_text(const registry_entry_t *entry,
                                          const char *text) {
  struct wally_descriptor *desc = NULL;
  bool same = wallet_descriptor_parse(text, NULL, wallet_wally_network(),
                                      &desc) == WALLY_OK &&
              registry_entry_is_descriptor(entry, desc);
  wally_descriptor_free(desc);
  return same;
}

/* Registers `text` under its first key carrying the wallet's fingerprint,
 * without the validation the firmware does first. */
static inline bool registry_add_from_string(const char *id, const char *text,
                                            storage_location_t loc,
                                            bool persist) {
  struct wally_descriptor *desc = NULL;
  unsigned char ours[BIP32_KEY_FINGERPRINT_LEN], fp[BIP32_KEY_FINGERPRINT_LEN];
  uint32_t num_keys = 0;
  if (key_get_fingerprint(ours) &&
      wallet_descriptor_parse(text, NULL, wallet_wally_network(), &desc) ==
          WALLY_OK &&
      wally_descriptor_get_num_keys(desc, &num_keys) == WALLY_OK)
    for (uint32_t i = 0; i < num_keys; i++)
      if (wally_descriptor_get_key_origin_fingerprint(desc, i, fp,
                                                      sizeof(fp)) == WALLY_OK &&
          memcmp(fp, ours, sizeof(fp)) == 0)
        return registry_add_parsed(id, desc, i, loc, persist);
  wally_descriptor_free(desc);
  return false;
}

static inline descriptor_validation_result_t
descriptor_validate_keyed(const char *text, int *key_index_out) {
  struct wally_descriptor *desc = NULL;
  descriptor_validation_result_t result =
      descriptor_validate_keyed_parsed(text, &desc, key_index_out);
  wally_descriptor_free(desc);
  return result;
}

#endif
