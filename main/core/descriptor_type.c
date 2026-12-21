#include "descriptor_type.h"
#include <stddef.h>
#include <string.h>
#include <wally_core.h>
#include <wally_descriptor.h>

typedef struct {
  const char *prefix;
  const char *name;
  descriptor_type_t type;
} descriptor_type_entry_t;

/* Order matters: compound wrappers ("sh(wpkh(", "sh(wsh(") must precede "sh(".
 */
static const descriptor_type_entry_t descriptor_types[] = {
    {"sh(wpkh(", "sh(wpkh)", DESCRIPTOR_TYPE_SH_WPKH},
    {"sh(wsh(", "sh(wsh)", DESCRIPTOR_TYPE_SH_WSH},
    {"sh(", "sh", DESCRIPTOR_TYPE_SH},
    {"wpkh(", "wpkh", DESCRIPTOR_TYPE_WPKH},
    {"wsh(", "wsh", DESCRIPTOR_TYPE_WSH},
    {"pkh(", "pkh", DESCRIPTOR_TYPE_PKH},
    {"tr(", "tr", DESCRIPTOR_TYPE_TR},
};

bool descriptor_type_get(const struct wally_descriptor *desc,
                         descriptor_type_t *out) {
  if (!desc || !out)
    return false;
  char *canon = NULL;
  if (wally_descriptor_canonicalize(desc, WALLY_MS_CANONICAL_NO_CHECKSUM,
                                    &canon) != WALLY_OK ||
      !canon)
    return false;

  descriptor_type_t type = DESCRIPTOR_TYPE_OTHER;
  for (size_t i = 0; i < sizeof(descriptor_types) / sizeof(descriptor_types[0]);
       i++) {
    if (strncmp(canon, descriptor_types[i].prefix,
                strlen(descriptor_types[i].prefix)) == 0) {
      type = descriptor_types[i].type;
      break;
    }
  }
  wally_free_string(canon);
  *out = type;
  return true;
}

const char *descriptor_type_name(descriptor_type_t type) {
  for (size_t i = 0; i < sizeof(descriptor_types) / sizeof(descriptor_types[0]);
       i++) {
    if (descriptor_types[i].type == type)
      return descriptor_types[i].name;
  }
  return NULL;
}
