#ifndef DESCRIPTOR_TYPE_H
#define DESCRIPTOR_TYPE_H

#include "../utils/attributes.h"
#include <stdbool.h>

struct wally_descriptor;

/* Outer script shape of a parsed descriptor, identified from its canonical
 * prefix. */
typedef enum {
  DESCRIPTOR_TYPE_OTHER = 0,
  DESCRIPTOR_TYPE_PKH,
  DESCRIPTOR_TYPE_WPKH,
  DESCRIPTOR_TYPE_SH,
  DESCRIPTOR_TYPE_SH_WPKH,
  DESCRIPTOR_TYPE_WSH,
  DESCRIPTOR_TYPE_SH_WSH,
  DESCRIPTOR_TYPE_TR,
} descriptor_type_t;

/* Classify `desc`'s outer script type. Returns false if `desc` is NULL or
 * canonicalization fails; returns true with `*out = DESCRIPTOR_TYPE_OTHER` for
 * any canonicalized descriptor outside the known shapes above. */
KERN_WARN_UNUSED_RESULT bool
descriptor_type_get(const struct wally_descriptor *desc,
                    descriptor_type_t *out);

/* Human-readable canonical outer script name ("pkh", "sh(wpkh)", ...), or NULL
 * for DESCRIPTOR_TYPE_OTHER. */
const char *descriptor_type_name(descriptor_type_t type);

#endif // DESCRIPTOR_TYPE_H
