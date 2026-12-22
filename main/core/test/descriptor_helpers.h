/* Descriptor text entry points for tests, whose fixtures are text where the
 * firmware passes parsed descriptors around. */
#ifndef DESCRIPTOR_HELPERS_H
#define DESCRIPTOR_HELPERS_H

#include "../registry.h"
#include "../wallet.h"
#include <stdbool.h>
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

#endif
