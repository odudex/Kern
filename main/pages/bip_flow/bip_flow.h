#ifndef BIP_FLOW_H
#define BIP_FLOW_H

#include <lvgl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../core/descriptor_validator.h"
#include <bip377.h>

// The error a request that fails to decode with `status` answers with:
// version 0 is reserved, any other one parses as the version Kern knows, where
// a FORM the codec does not know is one Kern cannot take
static inline uint8_t bip_flow_decode_error(const bip377_header *header,
                                            int status) {
  if (header->version == 0)
    return BIP377_RESPONSE_ERROR_UNSUPPORTED_VERSION;
  return status == BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM
             ? BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM
             : BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
}

bool bip_flow_can_handle(const uint8_t *data, size_t len);
// The error a failed registration answers with
static inline uint8_t
bip_flow_register_error(descriptor_validation_result_t result) {
  switch (result) {
  case VALIDATION_USER_DECLINED:
    return BIP377_RESPONSE_ERROR_USER_DECLINED;
  case VALIDATION_NETWORK_MISMATCH:
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  case VALIDATION_INTERNAL_ERROR:
  case VALIDATION_STORE_FAILED:
    return BIP377_RESPONSE_ERROR_INTERNAL;
  default:
    return BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
  }
}
void bip_flow_start(lv_obj_t *parent, const uint8_t *data, size_t len,
                    void (*return_cb)(void));

#endif /* BIP_FLOW_H */
