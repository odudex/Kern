/* Stand-in for descriptor_validate_keyed_parsed() in tests that link registry.c
 * but not the validator: every descriptor that parses counts as validated, with
 * its first key carrying the wallet's fingerprint as our key. */

#include "core/descriptor_keys.h"
#include "core/descriptor_validator.h"
#include "core/key.h"
#include "core/wallet.h"
#include <wally_descriptor.h>

descriptor_validation_result_t
descriptor_validate_keyed_parsed(const char *descriptor_str,
                                 struct wally_descriptor **descriptor_out,
                                 int *key_index_out) {
  *descriptor_out = NULL;
  unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
  struct wally_descriptor *desc = NULL;
  if (!descriptor_str || !key_get_fingerprint(fp) ||
      wallet_descriptor_parse(descriptor_str, NULL, wallet_wally_network(),
                              &desc) != WALLY_OK) {
    wally_descriptor_free(desc);
    return VALIDATION_PARSE_ERROR;
  }
  descriptor_key_ref_t key;
  if (descriptor_key_find(desc, fp, &key)) {
    *descriptor_out = desc;
    if (key_index_out)
      *key_index_out = (int)key.index;
    return VALIDATION_SUCCESS;
  }
  wally_descriptor_free(desc);
  return VALIDATION_FINGERPRINT_NOT_FOUND;
}
