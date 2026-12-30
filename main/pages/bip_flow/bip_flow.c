#include "bip_flow.h"

#include "../../core/address_match.h"
#include "../../core/bip32_path.h"
#include "../../core/key.h"
#include "../../core/musig_psbt.h"
#include "../../core/nonce_cache.h"
#include "../../core/payload_classify.h"
#include "../../core/psbt.h"
#include "../../core/registry.h"
#include "../../core/settings.h"
#include "../../core/silent_payments.h"
#include "../../core/sp_psbt.h"
#include "../../core/storage.h"
#include "../../core/wallet.h"
#include "../../project.h"
#include "../../qr/parser.h"
#include "../../ui/dialog.h"
#include "../../ui/oneshot.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../scan/scan.h"
#include "../shared/descriptor_loader.h"
#include "../shared/qr_viewer.h"
#include "bip388.h"
#include <bip377.h>
#include <esp_app_desc.h>
#include <inttypes.h>
#include <sdkconfig.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_descriptor.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>

#define KERN_CAPABILITIES                                                      \
  (BIP377_CAPABILITY_BIP380_DESCRIPTORS |                                      \
   BIP377_CAPABILITY_BIP388_WALLET_POLICIES |                                  \
   BIP377_CAPABILITY_MINISCRIPT_SEGWIT_V0 |                                    \
   BIP377_CAPABILITY_MINISCRIPT_TAPROOT |                                      \
   BIP377_CAPABILITY_SILENT_PAYMENT_SENDS |                                    \
   BIP377_CAPABILITY_SILENT_PAYMENT_ACCOUNTS |                                 \
   BIP377_CAPABILITY_UNREGISTER_DESCRIPTOR | BIP377_CAPABILITY_MUSIG2 |        \
   BIP377_CAPABILITY_NONCE_CACHE)

// Largest complete BIP 377 MESSAGE the BBQr transport accepts: hex BBQr takes
// two chars per byte (QR_PARSER_MAX_STORED_BYTES / 2) and compressed BBQr caps
// decompression at 512 KiB
#define BIP_FLOW_MAX_MESSAGE (QR_PARSER_MAX_STORED_BYTES / 2)
// What a decoded request may take: its strings and byte fields are copies
// of the message, so only a request built to exhaust memory goes past it
#define BIP_FLOW_MAX_REQUEST_MEM (2 * QR_PARSER_MAX_STORED_BYTES)
// Each key is derived on the UI task and adds 78 bytes to an animated QR
#define BIP_FLOW_MAX_KEYS 64

typedef struct {
  lv_obj_t *parent;
  void (*return_cb)(void);
  bip377_header header;
  const bip377_request *request;
  // The block `request` is decoded into
  void *request_mem;
} bip_flow_ctx_t;

static bip_flow_ctx_t ctx;
// The verified address and its BIP-321 URI, both from malloc()
static char *pending_verified_address = NULL;
static char *pending_verified_uri = NULL;
// What the verified address is, shown under the title
static char pending_verify_caption[REGISTRY_ID_MAX_LEN + 32];
static lv_obj_t *verify_address_detail = NULL;
static lv_obj_t *verify_address_approve_btn = NULL;
static ui_oneshot_t approve_enable_timer;
static ui_oneshot_t signing_return_timer;

static void destroy_verify_address_detail(void) {
  ui_oneshot_cancel(&approve_enable_timer);
  ui_delete_obj(&verify_address_detail);
  verify_address_approve_btn = NULL;
}

static void clear_pending_verify(void) {
  destroy_verify_address_detail();
  free(pending_verified_address);
  pending_verified_address = NULL;
  free(pending_verified_uri);
  pending_verified_uri = NULL;
  pending_verify_caption[0] = '\0';
}

bool bip_flow_can_handle(const uint8_t *data, size_t len) {
  return bip377_is_message(data, len);
}

static void cleanup_request(void) {
  registry_clear_preferred();
  registry_sp_clear_named_scan_keys();
  free(ctx.request_mem);
  ctx.request_mem = NULL;
  ctx.request = NULL;
}

// Also the session cleanup: a lock deletes the pages under these pointers
static void bip_flow_cleanup(void) {
  session_cleanup_unregister(bip_flow_cleanup);
  ui_oneshot_cancel(&signing_return_timer);
  clear_pending_verify();
  cleanup_request();
}

static void return_from_response(void) {
  qr_viewer_page_destroy();
  bip_flow_cleanup();
  if (ctx.return_cb)
    ctx.return_cb();
}

static void signing_return_cb(lv_timer_t *timer) {
  (void)timer;
  return_from_response();
}

static void return_from_signing_response(void) {
  ui_oneshot_start(&signing_return_timer, signing_return_cb, 1);
}

// False when there is no QR to see, which the user is then told
static bool show_response_sized(bip377_response *response,
                                void (*done_cb)(void), int density_divisor) {
  size_t encoded_len = 0;
  uint8_t *encoded = NULL;
  bool ok =
      bip377_response_encode(response, NULL, 0, &encoded_len) == BIP377_OK &&
      (encoded = malloc(encoded_len)) != NULL &&
      bip377_response_encode(response, encoded, encoded_len, &encoded_len) ==
          BIP377_OK;
  if (!ok) {
    free(encoded);
    bip_flow_cleanup();
    dialog_show_error_timeout("Failed to encode response", ctx.return_cb, 0);
    return false;
  }

  bool shown = qr_viewer_page_create_with_binary(
      ctx.parent, encoded, encoded_len, !settings_get_response_compression(),
      density_divisor, "Response QR", done_cb);
  // A Get SP Descriptor response holds the scan private key
  SECURE_FREE_BUFFER(encoded, encoded_len);
  if (!shown) {
    bip_flow_cleanup();
    dialog_show_error_timeout("Failed to display response", ctx.return_cb, 0);
    return false;
  }
  qr_viewer_page_show();
  return true;
}

static bool show_response_with_done(bip377_response *response,
                                    void (*done_cb)(void)) {
  return show_response_sized(response, done_cb, 1);
}

static bool show_response(bip377_response *response) {
  return show_response_with_done(response, return_from_response);
}

static void fill_response_header(bip377_response *response) {
  memset(response, 0, sizeof(*response));
  memcpy(response->id, ctx.header.id, BIP377_REQUEST_ID_LEN);
  response->message_type = ctx.header.message_type;
}

static void fill_error_response(bip377_response *response, uint8_t error,
                                const char *message) {
  fill_response_header(response);
  response->is_error = true;
  response->body.error.error = error;
  response->body.error.message = message ? message : "Error";
}

// Only the coordinator's answer, for what the user was already told or did
static bool show_silent_error_response(uint8_t error, const char *message) {
  bip377_response response;
  fill_error_response(&response, error, message);
  return show_response(&response);
}

// The answer for the coordinator, under the reason for the user
static void show_error_response(uint8_t error, const char *message) {
  if (show_silent_error_response(error, message))
    dialog_show_error_timeout(message, NULL, 3000);
}

// Kern keeps its registrations on the device and issues no proof of
// registration, so a proof it receives is not one of its own
static void show_foreign_proof_error(void) {
  show_error_response(BIP377_RESPONSE_ERROR_INVALID_PROOF,
                      PROJECT_NAME " issues no proof of registration");
}

static bool wallet_is_testnet(void) {
  return wallet_get_network() != WALLET_NETWORK_MAINNET;
}

static void fill_device_fields(const char **vendor, const char **model,
                               bip377_firmware_version *version,
                               uint32_t *capabilities) {
  *vendor = PROJECT_NAME;
  *model = CONFIG_KERN_BOARD_NAME;
  const esp_app_desc_t *desc = esp_app_get_description();
  unsigned major = 0, minor = 0, patch = 0;
  if (desc)
    sscanf(desc->version, "%u.%u.%u", &major, &minor, &patch);
  version->major = (uint16_t)major;
  version->minor = (uint16_t)minor;
  version->patch = (uint16_t)patch;
  version->channel = BIP377_RELEASE_STABLE;
  version->number = 0;
  *capabilities = KERN_CAPABILITIES;
}

// Ready with a loaded seed, locked while an encrypted one waits on flash
static bool device_state(uint8_t *state_out) {
  if (key_is_loaded()) {
    *state_out = BIP377_STATE_READY;
    return true;
  }
  char **files = NULL;
  int count = 0;
  if (storage_list_mnemonics(STORAGE_FLASH, &files, &count) != ESP_OK)
    return false;
  storage_free_file_list(files, count);
  *state_out = count > 0 ? BIP377_STATE_LOCKED : BIP377_STATE_UNINITIALIZED;
  return true;
}

static void handle_get_info(void) {
  bip377_response response;
  fill_response_header(&response);
  bip377_info *info = &response.body.info;
  fill_device_fields(&info->vendor, &info->model, &info->version,
                     &info->capabilities);
  if (!device_state(&info->state)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Storage failed");
    return;
  }
  // Each on its Network setting: Testnet covers signet, with the same addresses
  info->networks = BIP377_NETWORK_MAINNET | BIP377_NETWORK_TESTNET |
                   BIP377_NETWORK_SIGNET | BIP377_NETWORK_REGTEST;
  info->max_message = BIP_FLOW_MAX_MESSAGE;
  info->max_alias = REGISTRY_ID_MAX_LEN - 1;
  if (info->state == BIP377_STATE_READY) {
    if (!key_get_fingerprint(info->fingerprint)) {
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Fingerprint failed");
      return;
    }
    info->has_fingerprint = 1;
  }
  show_response(&response);
}

static bool public_key_to_wire(const bip377_path *path,
                               bip377_extended_key *out) {
  struct ext_key *key = NULL;
  bool ok = key_get_derived_key_components(path->ptr, path->len, &key) &&
            bip32_key_serialize(key, BIP32_FLAG_KEY_PUBLIC, out->bytes,
                                sizeof(out->bytes)) == WALLY_OK;
  if (key)
    bip32_key_free(key);
  return ok;
}

static void free_keys(bip377_extended_key *keys, size_t n) {
  secure_memzero(keys, n * sizeof(*keys));
  free(keys);
}

static void get_keys_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_silent_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }

  const bip377_get_keys *req = &ctx.request->body.get_keys;
  size_t n = req->keys.len;
  bip377_extended_key *keys = calloc(n, sizeof(*keys));
  // An empty KEYS vector is valid and gets an empty one back
  if (!keys && n) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }

  for (size_t i = 0; i < n; i++) {
    if (!public_key_to_wire(&req->keys.ptr[i], &keys[i])) {
      free_keys(keys, n);
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
      return;
    }
  }

  bip377_response response;
  fill_response_header(&response);
  response.body.keys.keys.ptr = keys;
  response.body.keys.keys.len = n;
  if (!key_get_fingerprint(response.body.keys.fingerprint)) {
    free_keys(keys, n);
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Fingerprint failed");
    return;
  }
  fill_device_fields(&response.body.keys.vendor, &response.body.keys.model,
                     &response.body.keys.version,
                     &response.body.keys.capabilities);
  // A quarter of the data per frame: half the modules per side, twice as big
  show_response_sized(&response, return_from_response, 4);
  free_keys(keys, n);
}

// The error of a request for keys of the network Kern is not on
static void show_other_network_error(void) {
  show_error_response(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH,
                      wallet_is_testnet()
                          ? "Request is for Mainnet. Switch network first."
                          : "Request is for Testnet. Switch network first.");
}

static bool get_keys_on_wallet_network(const bip377_path_list *keys) {
  for (size_t i = 0; i < keys->len; i++)
    if (!wallet_path_on_network(keys->ptr[i].ptr, keys->ptr[i].len))
      return false;
  return true;
}

static size_t appendf(char *buf, size_t buf_size, size_t off, const char *fmt,
                      ...) {
  if (off >= buf_size)
    return off;

  va_list args;
  va_start(args, fmt);
  int written = vsnprintf(buf + off, buf_size - off, fmt, args);
  va_end(args);
  if (written < 0)
    return off;
  off += (size_t)written;
  return off > buf_size ? buf_size : off;
}

static size_t append_path_component(char *buf, size_t buf_size, size_t off,
                                    uint32_t component) {
  uint32_t child = bip32_path_unharden(component);
  return bip32_path_is_hardened(component)
             ? appendf(buf, buf_size, off, "/%u'", (unsigned)child)
             : appendf(buf, buf_size, off, "/%u", (unsigned)child);
}

static bool format_key_path_range(const bip377_path_list *keys, char *buf,
                                  size_t buf_size) {
  if (!keys || keys->len < 2 || !keys->ptr || !buf || buf_size == 0)
    return false;

  uint8_t depth = keys->ptr[0].len;
  if (depth == 0)
    return false;

  int varying_index = -1;
  for (uint8_t i = 0; i < depth; i++) {
    uint32_t first = keys->ptr[0].ptr[i];
    bool varies = false;
    for (size_t j = 1; j < keys->len; j++) {
      if (!keys->ptr[j].ptr || keys->ptr[j].len != depth)
        return false;
      if (keys->ptr[j].ptr[i] != first)
        varies = true;
    }
    if (!varies)
      continue;
    if (varying_index >= 0)
      return false;
    varying_index = i;
  }
  if (varying_index < 0)
    return false;

  uint32_t first = keys->ptr[0].ptr[varying_index];
  bool hardened = bip32_path_is_hardened(first);
  uint32_t first_child = bip32_path_unharden(first);
  for (size_t i = 1; i < keys->len; i++) {
    uint32_t component = keys->ptr[i].ptr[varying_index];
    if (bip32_path_is_hardened(component) != hardened)
      return false;
    if (bip32_path_unharden(component) != first_child + i)
      return false;
  }

  size_t off = appendf(buf, buf_size, 0, "m");
  for (uint8_t i = 0; i < depth; i++) {
    if (i == (uint8_t)varying_index) {
      uint32_t last_child = first_child + (uint32_t)keys->len - 1;
      off = appendf(buf, buf_size, off, hardened ? "/{%u-%u}'" : "/{%u-%u}",
                    (unsigned)first_child, (unsigned)last_child);
    } else {
      off = append_path_component(buf, buf_size, off, keys->ptr[0].ptr[i]);
    }
  }

  return off < buf_size;
}

static size_t append_key_request_paths(char *msg, size_t msg_size, size_t off,
                                       const bip377_path_list *keys) {
  char range_path[128];
  if (format_key_path_range(keys, range_path, sizeof(range_path)))
    return appendf(msg, msg_size, off, "\n\n%s", range_path);

  size_t shown = keys->len < 6 ? keys->len : 6;
  for (size_t i = 0; i < shown && off < msg_size; i++) {
    char path[96];
    if (!bip32_path_format(keys->ptr[i].ptr, keys->ptr[i].len, path,
                           sizeof(path))) {
      snprintf(path, sizeof(path), "<invalid path>");
    }
    off = appendf(msg, msg_size, off, "\n%s", path);
  }
  if (keys->len > shown)
    off = appendf(msg, msg_size, off, "\n...and %zu more", keys->len - shown);
  return off;
}

static void handle_get_keys(void) {
  const bip377_get_keys *req = &ctx.request->body.get_keys;
  if (!get_keys_on_wallet_network(&req->keys)) {
    show_other_network_error();
    return;
  }
  if (req->keys.len > BIP_FLOW_MAX_KEYS) {
    show_error_response(BIP377_RESPONSE_ERROR_VENDOR,
                        "Too many public keys requested");
    return;
  }

  char msg[512];
  size_t off =
      snprintf(msg, sizeof(msg), "Export %zu public key(s)?\n", req->keys.len);
  append_key_request_paths(msg, sizeof(msg), off, &req->keys);
  dialog_show_confirm(msg, get_keys_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static void get_sp_descriptor_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_silent_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  char *descriptor = NULL;
  if (!sp_descriptor_alloc(wallet_is_testnet(), &descriptor)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Descriptor failed");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.sp_descriptor.descriptor = descriptor;
  show_response(&response);
  SECURE_FREE_STRING(descriptor);
}

static void handle_get_sp_descriptor(void) {
  const bip377_path *path = &ctx.request->body.get_sp_descriptor.account_path;
  if (!wallet_path_on_network(path->ptr, path->len)) {
    show_other_network_error();
    return;
  }
  if (!sp_path_is_account(path->ptr, path->len, wallet_is_testnet())) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Only silent payment account 0 is supported");
    return;
  }
  char account[32];
  if (!bip32_path_format(path->ptr, path->len, account, sizeof(account))) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Descriptor failed");
    return;
  }
  char msg[256];
  snprintf(msg, sizeof(msg),
           "Export silent payment descriptor?\n\n%s\n\n"
           "It holds the scan private key: whoever has it sees every payment "
           "this account receives, but cannot spend them.",
           account);
  dialog_show_confirm(msg, get_sp_descriptor_confirm_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static char *request_descriptor_alloc(const bip377_descriptor_body *body) {
  if (!body)
    return NULL;
  if (body->tag == BIP377_DESCRIPTOR_BIP380)
    return body->value.bip380 ? strdup(body->value.bip380) : NULL;
  if (body->tag == BIP377_DESCRIPTOR_BIP388)
    return bip388_descriptor_alloc(body->value.bip388.policy,
                                   body->value.bip388.keys.ptr,
                                   body->value.bip388.keys.len);
  return NULL;
}

// The error a body request_descriptor_alloc() gives no descriptor for answers
// with: registration failed when it holds none, such as a wallet policy whose
// @N names no key, internal error when the descriptor could not be allocated
static uint8_t request_descriptor_error(const bip377_descriptor_body *body) {
  bool has_descriptor =
      body && ((body->tag == BIP377_DESCRIPTOR_BIP380 && body->value.bip380) ||
               (body->tag == BIP377_DESCRIPTOR_BIP388 &&
                bip388_policy_is_valid(body->value.bip388.policy,
                                       body->value.bip388.keys.ptr,
                                       body->value.bip388.keys.len)));
  return has_descriptor ? BIP377_RESPONSE_ERROR_INTERNAL
                        : BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
}

static const char *
register_error_message(descriptor_validation_result_t result) {
  switch (result) {
  case VALIDATION_FINGERPRINT_NOT_FOUND:
    return "Key not found in descriptor";
  case VALIDATION_XPUB_MISMATCH:
    return "A key with your fingerprint is not yours";
  case VALIDATION_PARSE_ERROR:
    return "Invalid descriptor format";
  case VALIDATION_INVALID_HARDENED_NOTATION:
    return "Descriptor uses 'H'. Use ' or h for hardened.";
  case VALIDATION_UNSUPPORTED_MINISCRIPT:
    return "Only wsh() and tr() miniscript is supported";
  case VALIDATION_UNSUPPORTED_TOP_LEVEL:
    return "Descriptor type not supported (use sh, wsh or tr)";
  case VALIDATION_UNSUPPORTED_SCRIPT:
    return "Script too large (max 15 multisig keys)";
  case VALIDATION_PRIVATE_KEY:
    return "Descriptor contains a private key";
  case VALIDATION_TOO_MANY_KEYS:
    return "Too many keys in descriptor";
  case VALIDATION_UNSUPPORTED_KEY_ORIGIN:
    return "Your key's derivation path is not supported";
  case VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE:
    return "Taproot internal key not provably unspendable";
  case VALIDATION_NETWORK_MISMATCH:
    return "Descriptor network mismatch";
  case VALIDATION_DUPLICATE:
    return "Descriptor already registered";
  case VALIDATION_STORE_FAILED:
    return "Could not store the descriptor";
  case VALIDATION_INTERNAL_ERROR:
  default:
    return "Registration failed";
  }
}

// The registration status of the request's alias: a descriptor, stored or
// for the session, or our silent payment account, always stored
static void answer_registration(void) {
  const char *alias = ctx.request->body.register_descriptor.descriptor_alias;
  const registry_entry_t *entry = registry_find_by_id(alias);
  bool sp_account = registry_sp_alias_exists(alias);
  bip377_response response;
  fill_response_header(&response);
  response.body.registration.descriptor_alias = alias;
  response.body.registration.registered = entry || sp_account;
  response.body.registration.stored = (entry && entry->persisted) || sp_account;
  show_response(&response);
}

static void show_alias_taken_error(void) {
  show_error_response(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                      "Alias already registered");
}

static void registered_acknowledged_cb(void *user_data) {
  (void)user_data;
  answer_registration();
}

static void
register_validation_cb(const descriptor_validation_outcome_t *outcome,
                       void *user_data) {
  (void)user_data;
  if (outcome->result != VALIDATION_SUCCESS) {
    if (show_silent_error_response(bip_flow_register_error(outcome->result),
                                   register_error_message(outcome->result)))
      descriptor_loader_show_error(outcome);
    return;
  }
  char msg[REGISTRY_ID_MAX_LEN + 64];
  snprintf(msg, sizeof(msg),
           "%s registered.\nIt loads automatically with this key.",
           ctx.request->body.register_descriptor.descriptor_alias);
  dialog_show_info("Registered", msg, registered_acknowledged_cb, NULL,
                   DIALOG_STYLE_FULLSCREEN);
}

// The alias is the coordinator's and is shown in reviews and lists: a line
// break in it could pass for a line of the descriptor's review
static bool alias_is_printable(const char *alias) {
  for (const unsigned char *c = (const unsigned char *)alias; *c; c++)
    if (*c < 0x20 || *c == 0x7f)
      return false;
  return alias[0] != '\0';
}

static bool entry_pays_descriptor(const registry_entry_t *entry,
                                  const char *descriptor) {
  struct wally_descriptor *parsed = NULL;
  bool same = wallet_descriptor_parse(descriptor, NULL, wallet_wally_network(),
                                      &parsed) == WALLY_OK &&
              registry_entry_is_descriptor(entry, parsed);
  wally_descriptor_free(parsed);
  return same;
}

// Registers `descriptor` under the request's alias, which `entry` already
// holds when not NULL: a stored alias is taken, a session one may be
// registered again with its own descriptor
static void register_descriptor(const registry_entry_t *entry,
                                const char *descriptor) {
  const char *alias = ctx.request->body.register_descriptor.descriptor_alias;
  if ((entry &&
       (entry->persisted || !entry_pays_descriptor(entry, descriptor))) ||
      registry_sp_alias_exists(alias)) {
    show_alias_taken_error();
    return;
  }
  if (strlen(alias) >= REGISTRY_ID_MAX_LEN) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Alias too long");
    return;
  }
  if (!alias_is_printable(alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Invalid alias");
    return;
  }
  // A registration of this key that the session did not load holds the name
  if (!entry && registry_name_registered(alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                        "A stored descriptor already uses this alias");
    return;
  }
  if (!entry && registry_count() >= REGISTRY_MAX_ENTRIES) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Too many descriptors loaded");
    return;
  }
  descriptor_loader_process_string_with_id(descriptor, alias, STORAGE_FLASH,
                                           register_validation_cb, NULL);
}

static void register_sp_account(const bip377_register_descriptor *req);

// Without a descriptor the request only asks whether the alias is registered
static void handle_register(void) {
  const bip377_register_descriptor *req =
      &ctx.request->body.register_descriptor;
  const registry_entry_t *entry = registry_find_by_id(req->descriptor_alias);
  if (!req->descriptor) {
    answer_registration();
    return;
  }
  if (req->descriptor->tag == BIP377_DESCRIPTOR_SP_KEYS) {
    register_sp_account(req);
    return;
  }
  char *descriptor = request_descriptor_alloc(req->descriptor);
  if (!descriptor) {
    uint8_t error = request_descriptor_error(req->descriptor);
    show_error_response(error, error == BIP377_RESPONSE_ERROR_INTERNAL
                                   ? "Out of memory"
                                   : "Invalid wallet policy");
    return;
  }
  register_descriptor(entry, descriptor);
  free(descriptor);
}

// The registry entry a request names: the one of `alias`, else one loaded
// under another name that pays the scripts of `body`. A request's descriptor
// is never loaded from here: nobody reviewed it, and it could pass another
// wallet's scripts as this one's. When `body` is supplied, it must parse on
// the wallet's network and agree with `alias` if `alias` is registered.
// Returns 0 or the error code to answer with.
static uint8_t resolve_descriptor(const char *alias,
                                  const bip377_descriptor_body *body,
                                  const registry_entry_t **entry_out) {
  const registry_entry_t *by_alias = registry_find_by_id(alias);
  *entry_out = NULL;
  if (!body) {
    *entry_out = by_alias;
    return by_alias ? 0 : BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS;
  }
  char *descriptor = request_descriptor_alloc(body);
  if (!descriptor)
    return request_descriptor_error(body) == BIP377_RESPONSE_ERROR_INTERNAL
               ? BIP377_RESPONSE_ERROR_INTERNAL
               : BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
  struct wally_descriptor *parsed = NULL;
  uint32_t net = wallet_wally_network();
  if (wallet_descriptor_parse(descriptor, NULL, net, &parsed) != WALLY_OK) {
    bool other_net = wallet_descriptor_parse(descriptor, NULL,
                                             wallet_wally_other_network(net),
                                             &parsed) == WALLY_OK;
    wally_descriptor_free(parsed);
    free(descriptor);
    return other_net ? BIP377_RESPONSE_ERROR_NETWORK_MISMATCH
                     : BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
  }
  if (by_alias) {
    bool same = registry_entry_is_descriptor(by_alias, parsed);
    wally_descriptor_free(parsed);
    free(descriptor);
    if (!same)
      return BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
    *entry_out = by_alias;
    return 0;
  }
  char id[REGISTRY_ID_MAX_LEN];
  if (registry_session_has_duplicate_scripts(parsed, id, sizeof(id)))
    *entry_out = registry_find_by_id(id);
  wally_descriptor_free(parsed);
  free(descriptor);
  return *entry_out ? 0 : BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS;
}

// Whose account the request's silent payment keys are
static sp_account_t request_sp_account(const bip377_sp_keys *sp) {
  bool scan_by_path = sp->scan_kind == BIP377_SCAN_PATH;
  return sp_account_classify(
      sp->fingerprint, sp->spend_path.ptr, sp->spend_path.len,
      scan_by_path ? sp->scan.path.ptr : NULL,
      scan_by_path ? sp->scan.path.len : 0, scan_by_path ? NULL : sp->scan.key,
      wallet_is_testnet());
}

// The scan key of an account whose scan key is not ours, else NULL
static const unsigned char *scan_key_not_ours(const bip377_sp_keys *sp,
                                              sp_account_t account) {
  return account == SP_ACCOUNT_FOREIGN_SCAN ? sp->scan.key : NULL;
}

// True for an account of our spend key, else the error is answered
static bool sp_account_ok(sp_account_t account) {
  switch (account) {
  case SP_ACCOUNT_OURS:
  case SP_ACCOUNT_FOREIGN_SCAN:
    return true;
  case SP_ACCOUNT_OTHER_NETWORK:
    show_error_response(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH,
                        "Silent payment account is for another network");
    return false;
  case SP_ACCOUNT_NOT_OURS:
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Not this device's silent payment account");
    return false;
  case SP_ACCOUNT_BAD_SCAN_KEY:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Invalid scan key");
    return false;
  case SP_ACCOUNT_ERR_KEYS:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
    return false;
  }
}

static void sp_register_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  const bip377_register_descriptor *req =
      &ctx.request->body.register_descriptor;
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  if (!registry_add_sp_alias(req->descriptor_alias,
                             scan_key_not_ours(sp, request_sp_account(sp)))) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Storing the registration failed");
    return;
  }
  answer_registration();
}

// Registers the request's alias for our silent payment spend key with our
// scan key or the one the request gives, so later requests may name the
// account by its alias alone
static void register_sp_account(const bip377_register_descriptor *req) {
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  const char *alias = req->descriptor_alias;
  sp_account_t account = request_sp_account(sp);
  if (!sp_account_ok(account))
    return;
  if (registry_find_by_id(alias) || registry_sp_alias_exists(alias)) {
    show_alias_taken_error();
    return;
  }
  if (strlen(alias) >= REGISTRY_ID_MAX_LEN) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Alias too long");
    return;
  }
  if (registry_sp_alias_count() >= REGISTRY_MAX_ENTRIES) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "No room for another silent payment account");
    return;
  }
  char msg[128];
  snprintf(
      msg, sizeof(msg), "Register silent payment keys?\n\nAlias: %s%s", alias,
      scan_key_not_ours(sp, account) ? "\nScan key: external, not this device's"
                                     : "");
  dialog_show_confirm(msg, sp_register_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static void show_descriptor_error(uint8_t error) {
  const char *msg = "Unknown descriptor alias";
  if (error == BIP377_RESPONSE_ERROR_NETWORK_MISMATCH)
    msg = "Descriptor network mismatch";
  else if (error == BIP377_RESPONSE_ERROR_MALFORMED_REQUEST)
    msg = "Invalid or mismatched descriptor";
  else if (error == BIP377_RESPONSE_ERROR_INTERNAL)
    msg = "Out of memory";
  show_error_response(error, msg);
}

// The address at `path`, the path under the descriptor: the position in its
// <a;b> tuple when it has several paths, then the index when it is ranged
static bool address_from_entry_path(const registry_entry_t *entry,
                                    const bip377_path *path, char **out) {
  uint32_t features = 0;
  if (wally_descriptor_get_features(entry->desc, &features) != WALLY_OK)
    return false;
  bool multipath = entry->num_paths > 1;
  bool ranged = features & WALLY_MS_IS_RANGED;
  size_t want = (multipath ? 1 : 0) + (ranged ? 1 : 0);
  if (path->len != want)
    return false;
  for (size_t i = 0; i < want; i++) {
    if (bip32_path_is_hardened(path->ptr[i]))
      return false;
  }
  uint32_t multi_index = multipath ? path->ptr[0] : 0;
  uint32_t child_num = ranged ? path->ptr[want - 1] : 0;
  if (multi_index >= entry->num_paths)
    return false;
  return wally_descriptor_to_address(entry->desc, 0, multi_index, child_num, 0,
                                     out) == WALLY_OK;
}

// 0 when `given` pays the script of `derived` on the wallet's network, else the
// error to answer: Kern signs for another network on another setting
static uint8_t address_error(const char *given, const char *derived) {
  bool testnet = wallet_is_testnet();
  uint8_t given_script[ADDRESS_MATCH_SPK_MAX];
  uint8_t derived_script[ADDRESS_MATCH_SPK_MAX];
  size_t given_len = 0;
  size_t derived_len = 0;
  if (!address_match_decode(given, testnet, given_script, sizeof(given_script),
                            &given_len)) {
    unsigned networks = payload_detect_address_network(given);
    return networks && !(networks & (1u << wallet_get_network()))
               ? BIP377_RESPONSE_ERROR_NETWORK_MISMATCH
               : BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH;
  }
  bool same = address_match_decode(derived, testnet, derived_script,
                                   sizeof(derived_script), &derived_len) &&
              given_len == derived_len &&
              memcmp(given_script, derived_script, given_len) == 0;
  return same ? 0 : BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH;
}

static void verify_address_approve_enable_cb(lv_timer_t *timer) {
  (void)timer;
  if (verify_address_approve_btn)
    lv_obj_clear_state(verify_address_approve_btn, LV_STATE_DISABLED);
}

static void verify_address_cancel_cb(lv_event_t *e) {
  (void)e;
  destroy_verify_address_detail();
  show_silent_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
}

static void verify_address_done_cb(lv_event_t *e) {
  (void)e;
  destroy_verify_address_detail();
  bip377_response response;
  fill_response_header(&response);
  response.body.address_uri.uri = pending_verified_uri;
  show_response(&response);
}

static void show_verify_address_detail(void) {
  destroy_verify_address_detail();

  int32_t pad = theme_default_padding();
  int32_t scr_w = theme_screen_width();
  bool landscape = theme_is_landscape();
  int32_t square_size = theme_min_dim() * 55 / 100;

  verify_address_detail = lv_obj_create(lv_screen_active());
  lv_obj_set_size(verify_address_detail, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(verify_address_detail);
  lv_obj_set_style_pad_all(verify_address_detail, pad, 0);
  lv_obj_set_flex_flow(verify_address_detail, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(verify_address_detail, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(verify_address_detail, pad, 0);

  lv_obj_t *title =
      theme_create_label(verify_address_detail, "Verify Address", false);
  lv_obj_set_style_text_align(title, LV_TEXT_ALIGN_CENTER, 0);

  lv_obj_t *caption =
      theme_create_label(verify_address_detail, pending_verify_caption, true);
  lv_obj_set_width(caption, LV_PCT(95));
  lv_label_set_long_mode(caption, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(caption, LV_TEXT_ALIGN_CENTER, 0);

  lv_obj_t *content = lv_obj_create(verify_address_detail);
  lv_obj_remove_style_all(content);
  lv_obj_set_size(content, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(content,
                       landscape ? LV_FLEX_FLOW_ROW : LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(content, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(content, pad, 0);
  lv_obj_clear_flag(content, LV_OBJ_FLAG_SCROLLABLE);

  char *upper = qr_bech32_to_upper(pending_verified_address);
  const char *qr_payload = upper ? upper : pending_verified_address;
  lv_obj_t *qr_container = theme_create_qr_container(content, square_size, 15);
  qr_create_optimal(qr_container, square_size - 30, qr_payload);
  qr_viewer_attach_fullscreen(qr_container, qr_payload, "Verify Address");
  free(upper);

  lv_obj_t *addr_label =
      theme_create_label(content, pending_verified_address, false);
  if (landscape)
    lv_obj_set_width(addr_label, scr_w - 2 * pad - square_size - pad);
  else
    lv_obj_set_width(addr_label, LV_PCT(95));
  lv_label_set_long_mode(addr_label, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(addr_label, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_font(addr_label, theme_font_medium(), 0);

  lv_obj_t *btn_row = lv_obj_create(verify_address_detail);
  lv_obj_remove_style_all(btn_row);
  lv_obj_set_size(btn_row, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(btn_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(btn_row, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(btn_row, pad, 0);
  lv_obj_clear_flag(btn_row, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *cancel_btn = lv_btn_create(btn_row);
  lv_obj_set_flex_grow(cancel_btn, 1);
  lv_obj_set_height(cancel_btn, LV_SIZE_CONTENT);
  theme_apply_touch_button(cancel_btn, false);
  lv_obj_t *cancel_lbl = lv_label_create(cancel_btn);
  lv_label_set_text(cancel_lbl, "Cancel");
  lv_obj_center(cancel_lbl);
  theme_apply_button_label(cancel_lbl, false);
  lv_obj_set_style_text_color(cancel_lbl, discourage_color(), 0);
  lv_obj_add_event_cb(cancel_btn, verify_address_cancel_cb, LV_EVENT_CLICKED,
                      NULL);

  verify_address_approve_btn = lv_btn_create(btn_row);
  lv_obj_set_flex_grow(verify_address_approve_btn, 1);
  lv_obj_set_height(verify_address_approve_btn, LV_SIZE_CONTENT);
  theme_apply_touch_button(verify_address_approve_btn, true);
  lv_obj_add_state(verify_address_approve_btn, LV_STATE_DISABLED);
  lv_obj_t *approve_lbl = lv_label_create(verify_address_approve_btn);
  lv_label_set_text(approve_lbl, "Done");
  lv_obj_center(approve_lbl);
  theme_apply_button_label(approve_lbl, false);
  lv_obj_add_event_cb(verify_address_approve_btn, verify_address_done_cb,
                      LV_EVENT_CLICKED, NULL);
  ui_oneshot_start(&approve_enable_timer, verify_address_approve_enable_cb,
                   500);
}

// Shows `address` (malloc()ed, taken over) under `caption` for the user to
// check, then answers with `uri_prefix` and the address
static void show_verified_address(char *address, const char *uri_prefix,
                                  const char *caption) {
  size_t uri_len = strlen(uri_prefix) + strlen(address) + 1;
  pending_verified_address = address;
  snprintf(pending_verify_caption, sizeof(pending_verify_caption), "%s",
           caption);
  pending_verified_uri = malloc(uri_len);
  if (!pending_verified_uri) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  snprintf(pending_verified_uri, uri_len, "%s%s", uri_prefix, address);
  show_verify_address_detail();
}

// "<alias> receive #7", "<alias> change #3", "<alias> path 2/5": the address
// `path` names under the descriptor of `entry`, as address_from_entry_path
// reads it
static void descriptor_address_caption(const registry_entry_t *entry,
                                       const bip377_path *path, char *out,
                                       size_t out_len) {
  const char *alias = entry->id;
  bool multipath = entry->num_paths > 1;
  bool ranged = path->len > (multipath ? 1 : 0);
  uint32_t position = multipath ? path->ptr[0] : 0;
  uint32_t index = ranged ? path->ptr[path->len - 1] : 0;
  const char *branch = NULL;
  if (multipath && position == 0)
    branch = "receive";
  else if (multipath && position == 1)
    branch = "change";

  if (branch && ranged)
    snprintf(out, out_len, "%s %s #%" PRIu32, alias, branch, index);
  else if (branch)
    snprintf(out, out_len, "%s %s", alias, branch);
  else if (multipath && ranged)
    snprintf(out, out_len, "%s path %" PRIu32 "/%" PRIu32, alias, position,
             index);
  else if (multipath)
    snprintf(out, out_len, "%s path %" PRIu32, alias, position);
  else if (ranged)
    snprintf(out, out_len, "%s #%" PRIu32, alias, index);
  else
    snprintf(out, out_len, "%s", alias);
}

static void verify_descriptor_address(const bip377_verify_address *req) {
  const registry_entry_t *entry = NULL;
  uint8_t error =
      resolve_descriptor(req->descriptor_alias, req->descriptor, &entry);
  if (error) {
    show_descriptor_error(error);
    return;
  }
  char *derived = NULL;
  if (!address_from_entry_path(entry, &req->derivation_path, &derived) ||
      !derived) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Path does not fit the descriptor");
    return;
  }
  char *address = strdup(derived);
  wally_free_string(derived);
  if (!address) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  uint8_t mismatch = req->address ? address_error(req->address, address) : 0;
  if (mismatch) {
    free(address);
    show_error_response(mismatch,
                        mismatch == BIP377_RESPONSE_ERROR_NETWORK_MISMATCH
                            ? "Address is for another network"
                            : "Address mismatch");
    return;
  }
  char caption[sizeof(pending_verify_caption)];
  descriptor_address_caption(entry, &req->derivation_path, caption,
                             sizeof(caption));
  show_verified_address(address, "bitcoin:", caption);
}

static void verify_sp_address_with(const bip377_verify_address *req,
                                   const unsigned char *scan_secret,
                                   const unsigned char *spend_pubkey) {
  char *address = NULL;
  switch (sp_account_address_alloc(
      scan_secret, spend_pubkey, req->derivation_path.ptr,
      req->derivation_path.len, wallet_is_testnet(), &address)) {
  case SP_ADDRESS_OK:
    break;
  case SP_ADDRESS_ERR_LABEL:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Label must be one step m >= 1");
    return;
  case SP_ADDRESS_ERR_KEY:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Invalid scan key");
    return;
  case SP_ADDRESS_ERR_ALLOC:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Address failed");
    return;
  }
  if (req->address && strcasecmp(req->address, address) != 0) {
    free(address);
    show_error_response(BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH,
                        "Address mismatch");
    return;
  }
  char caption[sizeof(pending_verify_caption)];
  if (req->derivation_path.len == 1)
    snprintf(caption, sizeof(caption), "%s label %" PRIu32,
             req->descriptor_alias, req->derivation_path.ptr[0]);
  else
    snprintf(caption, sizeof(caption), "%s base address",
             req->descriptor_alias);
  show_verified_address(address, "bitcoin:?sp=", caption);
}

// An address with the HRP of a network the wallet is not on
static bool sp_address_on_other_network(const char *address) {
  static const char *const hrps[] = {SP_HRP_MAINNET, SP_HRP_TESTNET,
                                     SP_HRP_REGTEST};
  const char *own = sp_address_hrp(wallet_is_testnet());
  for (size_t i = 0; i < sizeof(hrps) / sizeof(hrps[0]); i++) {
    size_t len = strlen(hrps[i]);
    if (strcmp(hrps[i], own) != 0 && strncasecmp(address, hrps[i], len) == 0 &&
        address[len] == '1')
      return true;
  }
  return false;
}

// The address of our spend key with our scan key, or with `scan_key` when
// not NULL
static void verify_own_sp_address(const bip377_verify_address *req,
                                  const unsigned char *scan_key) {
  if (req->address && sp_address_on_other_network(req->address)) {
    show_error_response(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH,
                        "Address is for another network");
    return;
  }
  struct sp_keys keys;
  if (!sp_account_keys_derive(wallet_is_testnet(), scan_key, &keys)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
    return;
  }
  verify_sp_address_with(req, keys.scan_secret, keys.spend_pubkey);
  sp_keys_wipe(&keys);
}

// The spend key must be ours, the scan key ours or the one the request gives
static void verify_sp_address(const bip377_verify_address *req) {
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  sp_account_t account = request_sp_account(sp);
  if (sp_account_ok(account))
    verify_own_sp_address(req, scan_key_not_ours(sp, account));
}

// A registered alias names what it was registered for, whatever the body
static void handle_verify(void) {
  const bip377_verify_address *req = &ctx.request->body.verify_address;
  if (req->proof.ptr) {
    show_foreign_proof_error();
    return;
  }
  bool sp_body =
      req->descriptor && req->descriptor->tag == BIP377_DESCRIPTOR_SP_KEYS;
  if (registry_sp_alias_exists(req->descriptor_alias))
    verify_own_sp_address(req,
                          registry_sp_alias_scan_key(req->descriptor_alias));
  else if (sp_body && !registry_find_by_id(req->descriptor_alias))
    verify_sp_address(req);
  else
    verify_descriptor_address(req);
}

static void free_signature_list(bip377_signature *signatures, size_t len) {
  if (!signatures)
    return;
  for (size_t i = 0; i < len; i++) {
    switch (signatures[i].kind) {
    case BIP377_SIGNATURE_ECDSA:
      free((void *)signatures[i].value.ecdsa.signature.ptr);
      break;
    case BIP377_SIGNATURE_TAP_KEY:
      free((void *)signatures[i].value.tap_key.signature.ptr);
      break;
    case BIP377_SIGNATURE_TAP_SCRIPT:
      free((void *)signatures[i].value.tap_script.signature.ptr);
      break;
    default:
      break;
    }
  }
  free(signatures);
}

static bool copy_signature_bytes(const uint8_t *src, size_t len,
                                 bip377_bytes *out) {
  uint8_t *copy = malloc(len);
  if (!copy)
    return false;
  memcpy(copy, src, len);
  out->ptr = copy;
  out->len = len;
  return true;
}

static bool append_signature(bip377_signature **signatures, size_t *len,
                             size_t *cap, const bip377_signature *sig) {
  if (*len == *cap) {
    size_t new_cap = *cap ? *cap * 2 : 4;
    bip377_signature *new_signatures =
        realloc(*signatures, new_cap * sizeof(*new_signatures));
    if (!new_signatures)
      return false;
    *signatures = new_signatures;
    *cap = new_cap;
  }
  (*signatures)[(*len)++] = *sig;
  return true;
}

static bool map_contains_key(const struct wally_map *map,
                             const unsigned char *key, size_t key_len) {
  size_t found = 0;
  return wally_map_find(map, key, key_len, &found) == WALLY_OK && found > 0;
}

#define MUSIG_KEY_LEN (2 * BIP377_PUBLIC_KEY_LEN)
#define MUSIG_LEAF_KEY_LEN (MUSIG_KEY_LEN + BIP377_TAP_LEAF_HASH_LEN)

/* The BIP-373 key participant | aggregate [| leaf_hash] of a MuSig2 entry. */
static void musig_entry_key(const struct wally_map_item *item,
                            uint8_t *participant, uint8_t *aggregate,
                            uint8_t *has_leaf_hash, uint8_t *leaf_hash) {
  memcpy(participant, item->key, BIP377_PUBLIC_KEY_LEN);
  memcpy(aggregate, item->key + BIP377_PUBLIC_KEY_LEN, BIP377_PUBLIC_KEY_LEN);
  *has_leaf_hash = item->key_len == MUSIG_LEAF_KEY_LEN;
  if (*has_leaf_hash)
    memcpy(leaf_hash, item->key + MUSIG_KEY_LEN, BIP377_TAP_LEAF_HASH_LEN);
}

/* A PSBT_IN_MUSIG2_PUB_NONCE entry. */
static bool musig_pub_nonce_entry(const struct wally_map_item *item,
                                  bip377_signature *sig) {
  bip377_musig_pub_nonce *nonce = &sig->value.musig_pub_nonce;
  if (item->value_len != sizeof(nonce->nonce))
    return false;
  musig_entry_key(item, nonce->participant, nonce->aggregate,
                  &nonce->has_leaf_hash, nonce->leaf_hash);
  memcpy(nonce->nonce, item->value, sizeof(nonce->nonce));
  return true;
}

/* A PSBT_IN_MUSIG2_PARTIAL_SIG entry. */
static bool musig_partial_sig_entry(const struct wally_map_item *item,
                                    bip377_signature *sig) {
  bip377_musig_partial_sig *partial_sig = &sig->value.musig_partial_sig;
  if (item->value_len != sizeof(partial_sig->signature))
    return false;
  musig_entry_key(item, partial_sig->participant, partial_sig->aggregate,
                  &partial_sig->has_leaf_hash, partial_sig->leaf_hash);
  memcpy(partial_sig->signature, item->value, sizeof(partial_sig->signature));
  return true;
}

/* Round 1 replaces a public nonce the request already had under the same key,
 * so the value counts too. */
static bool map_contains_item(const struct wally_map *map,
                              const struct wally_map_item *item) {
  size_t found = 0;
  if (wally_map_find(map, item->key, item->key_len, &found) != WALLY_OK ||
      found == 0)
    return false;
  const struct wally_map_item *held = &map->items[found - 1];
  return held->value_len == item->value_len &&
         memcmp(held->value, item->value, item->value_len) == 0;
}

/* The entries of `map` whose participant is ours and that `orig_map`, NULL when
 * there is none, does not hold yet, as `kind` signatures. */
static bool append_musig_entries(const struct wally_psbt *psbt,
                                 size_t input_index,
                                 const struct wally_map *map,
                                 const struct wally_map *orig_map, uint8_t kind,
                                 bip377_signature **signatures, size_t *len,
                                 size_t *cap) {
  for (size_t j = 0; j < map->num_items; j++) {
    const struct wally_map_item *item = &map->items[j];
    if ((item->key_len != MUSIG_KEY_LEN &&
         item->key_len != MUSIG_LEAF_KEY_LEN) ||
        (orig_map && map_contains_item(orig_map, item)) ||
        !musig_psbt_is_own_participant(psbt, input_index, item->key))
      continue;
    bip377_signature sig = {.input_index = (uint32_t)input_index, .kind = kind};
    bool filled = kind == BIP377_SIGNATURE_MUSIG_PUB_NONCE
                      ? musig_pub_nonce_entry(item, &sig)
                      : musig_partial_sig_entry(item, &sig);
    if (!filled || !append_signature(signatures, len, cap, &sig))
      return false;
  }
  return true;
}

static bool collect_signatures(const struct wally_psbt *psbt,
                               const struct wally_psbt *orig,
                               bip377_signature **signatures_out,
                               size_t *len_out) {
  bip377_signature *signatures = NULL;
  size_t len = 0, cap = 0;

  for (size_t input_index = 0; input_index < psbt->num_inputs; input_index++) {
    const struct wally_psbt_input *input = &psbt->inputs[input_index];
    const struct wally_psbt_input *orig_input =
        (orig && input_index < orig->num_inputs) ? &orig->inputs[input_index]
                                                 : NULL;
    for (size_t j = 0; j < input->signatures.num_items; j++) {
      const struct wally_map_item *item = &input->signatures.items[j];
      if (item->key_len != BIP377_PUBLIC_KEY_LEN || !item->key || !item->value)
        continue;
      if (orig_input &&
          map_contains_key(&orig_input->signatures, item->key, item->key_len))
        continue;
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_ECDSA};
      memcpy(sig.value.ecdsa.public_key, item->key, BIP377_PUBLIC_KEY_LEN);
      if (!copy_signature_bytes(item->value, item->value_len,
                                &sig.value.ecdsa.signature) ||
          !append_signature(&signatures, &len, &cap, &sig)) {
        free((void *)sig.value.ecdsa.signature.ptr);
        free_signature_list(signatures, len);
        return false;
      }
    }

    size_t tap_key_sig_len = 0;
    size_t orig_tap_key_sig_len = 0;
    bool had_tap_key_sig =
        orig && input_index < orig->num_inputs &&
        wally_psbt_get_input_taproot_signature_len(
            orig, input_index, &orig_tap_key_sig_len) == WALLY_OK &&
        orig_tap_key_sig_len > 0;
    if (!had_tap_key_sig &&
        wally_psbt_get_input_taproot_signature_len(
            psbt, input_index, &tap_key_sig_len) == WALLY_OK &&
        tap_key_sig_len > 0) {
      uint8_t *tap_key_sig = malloc(tap_key_sig_len);
      size_t written = 0;
      if (!tap_key_sig ||
          wally_psbt_get_input_taproot_signature(psbt, input_index, tap_key_sig,
                                                 tap_key_sig_len,
                                                 &written) != WALLY_OK ||
          written != tap_key_sig_len) {
        free(tap_key_sig);
        free_signature_list(signatures, len);
        return false;
      }
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_TAP_KEY};
      sig.value.tap_key.signature.ptr = tap_key_sig;
      sig.value.tap_key.signature.len = tap_key_sig_len;
      if (!append_signature(&signatures, &len, &cap, &sig)) {
        free(tap_key_sig);
        free_signature_list(signatures, len);
        return false;
      }
    }

    for (size_t j = 0; j < input->taproot_leaf_signatures.num_items; j++) {
      const struct wally_map_item *item =
          &input->taproot_leaf_signatures.items[j];
      if (item->key_len != 64 || !item->key || !item->value)
        continue;
      if (orig_input && map_contains_key(&orig_input->taproot_leaf_signatures,
                                         item->key, item->key_len))
        continue;
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_TAP_SCRIPT};
      memcpy(sig.value.tap_script.xonly_public_key, item->key, 32);
      memcpy(sig.value.tap_script.tap_leaf_hash, item->key + 32, 32);
      if (!copy_signature_bytes(item->value, item->value_len,
                                &sig.value.tap_script.signature) ||
          !append_signature(&signatures, &len, &cap, &sig)) {
        free((void *)sig.value.tap_script.signature.ptr);
        free_signature_list(signatures, len);
        return false;
      }
    }

    if (!append_musig_entries(psbt, input_index, &input->musig2_pubnonces,
                              orig_input ? &orig_input->musig2_pubnonces : NULL,
                              BIP377_SIGNATURE_MUSIG_PUB_NONCE, &signatures,
                              &len, &cap) ||
        !append_musig_entries(
            psbt, input_index, &input->musig2_partial_sigs,
            orig_input ? &orig_input->musig2_partial_sigs : NULL,
            BIP377_SIGNATURE_MUSIG_PARTIAL_SIG, &signatures, &len, &cap)) {
      free_signature_list(signatures, len);
      return false;
    }
  }

  *signatures_out = signatures;
  *len_out = len;
  return true;
}

// The ECDH shares and DLEQ proofs Kern contributed: global when it holds
// every eligible input, else one per eligible input it holds
static bool append_sp_shares(const struct wally_psbt *psbt,
                             bip377_signature **signatures, size_t *len,
                             size_t *cap) {
  sp_share_t *shares = NULL;
  size_t count = 0;
  if (!sp_psbt_shares_alloc(psbt, wallet_is_testnet(), &shares, &count))
    return false;
  bool ok = true;
  for (size_t i = 0; ok && i < count; i++) {
    uint32_t input_index = (uint32_t)shares[i].input_index;
    bip377_signature share = {.input_index = input_index,
                              .kind = BIP377_SIGNATURE_SP_ECDH_SHARE};
    share.value.sp_ecdh_share.global = shares[i].global;
    memcpy(share.value.sp_ecdh_share.scan_key, shares[i].scan, SP_PUBKEY_LEN);
    memcpy(share.value.sp_ecdh_share.share, shares[i].share, SP_PUBKEY_LEN);
    bip377_signature proof = {.input_index = input_index,
                              .kind = BIP377_SIGNATURE_SP_DLEQ_PROOF};
    proof.value.sp_dleq_proof.global = shares[i].global;
    memcpy(proof.value.sp_dleq_proof.scan_key, shares[i].scan, SP_PUBKEY_LEN);
    memcpy(proof.value.sp_dleq_proof.proof, shares[i].proof,
           BIP377_DLEQ_PROOF_LEN);
    ok = append_signature(signatures, len, cap, &share) &&
         append_signature(signatures, len, cap, &proof);
  }
  free(shares);
  return ok;
}

static void answer_signatures(const struct wally_psbt *psbt) {
  struct wally_psbt *orig = NULL;
  const bip377_bytes *raw = &ctx.request->body.sign.psbt;
  if (!psbt_parse_payload(raw->ptr, raw->len, &orig)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Signature extraction failed");
    return;
  }
  bip377_signature *signatures = NULL;
  size_t len = 0;
  bool ok = collect_signatures(psbt, orig, &signatures, &len);
  wally_psbt_free(orig);
  if (!ok) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Signature extraction failed");
    return;
  }
  // While another signer owes a share there is no signature, only shares
  size_t cap = len;
  if (sp_psbt_has_outputs(psbt) &&
      !append_sp_shares(psbt, &signatures, &len, &cap)) {
    free_signature_list(signatures, len);
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Silent payment share extraction failed");
    return;
  }
  if (len == 0) {
    free_signature_list(signatures, len);
    show_error_response(BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN,
                        "Nothing to sign");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.signed_body.kind = BIP377_SIGN_RESPONSE_SIGNATURES;
  response.body.signed_body.value.signatures.ptr = signatures;
  response.body.signed_body.value.signatures.len = len;
  show_response_with_done(&response, return_from_signing_response);
  free_signature_list(signatures, len);
}

static void answer_psbt(struct wally_psbt *psbt) {
  if (ctx.request->body.sign.accept_trimmed && !psbt_trim(psbt)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "PSBT encode failed");
    return;
  }
  size_t signed_len = 0;
  uint8_t *signed_bytes = NULL;
  if (!sp_psbt_serialize_alloc(psbt, &signed_bytes, &signed_len)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "PSBT encode failed");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.signed_body.kind = BIP377_SIGN_RESPONSE_PSBT;
  response.body.signed_body.value.psbt.ptr = signed_bytes;
  response.body.signed_body.value.psbt.len = signed_len;
  show_response_with_done(&response, return_from_signing_response);
  free(signed_bytes);
}

// An unknown WANT_KIND decodes as absent, so it gets the PSBT
static void signed_psbt_cb(struct wally_psbt *psbt, void *user_data) {
  (void)user_data;
  if (ctx.request->body.sign.want_kind == BIP377_SIGN_RESPONSE_SIGNATURES)
    answer_signatures(psbt);
  else
    answer_psbt(psbt);
}

static uint8_t sign_failure_error(scan_psbt_failure_t failure) {
  switch (failure) {
  case SCAN_PSBT_DECLINED:
    return BIP377_RESPONSE_ERROR_USER_DECLINED;
  case SCAN_PSBT_INVALID:
    return BIP377_RESPONSE_ERROR_INVALID_PSBT;
  case SCAN_PSBT_NOTHING_TO_SIGN:
    return BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN;
  case SCAN_PSBT_REFUSED:
    return BIP377_RESPONSE_ERROR_VENDOR;
  case SCAN_PSBT_NETWORK_MISMATCH:
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  case SCAN_PSBT_INTERNAL:
  default:
    return BIP377_RESPONSE_ERROR_INTERNAL;
  }
}

static void sign_failed_cb(scan_psbt_failure_t failure, const char *message,
                           void *user_data) {
  (void)user_data;
  bip377_response response;
  fill_error_response(&response, sign_failure_error(failure), message);
  show_response_with_done(&response, return_from_signing_response);
}

// Whose account an sp() descriptor is: ours, on our network or the other one,
// or not ours
static sp_account_t sp_descriptor_account(const char *descriptor) {
  bool testnet = wallet_is_testnet();
  if (sp_descriptor_is_ours(descriptor, testnet))
    return SP_ACCOUNT_OURS;
  if (sp_descriptor_is_ours(descriptor, !testnet))
    return SP_ACCOUNT_OTHER_NETWORK;
  return SP_ACCOUNT_NOT_OURS;
}

// True for an account of our spend key, whose scan key, when not ours, the
// review then pairs with our spend key, else the error is answered
static bool sign_sp_account_ok(const bip377_sp_keys *sp) {
  sp_account_t account = request_sp_account(sp);
  if (!sp_account_ok(account))
    return false;
  const unsigned char *scan_key = scan_key_not_ours(sp, account);
  if (scan_key && !registry_sp_name_scan_key(scan_key)) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Too many silent payment accounts");
    return false;
  }
  return true;
}

// True when `descriptor` names a loaded entry, which its scripts are then
// reviewed under, or an account of our spend key, else the error is answered
static bool sign_descriptor_ok(const bip377_descriptor *descriptor) {
  if (descriptor->proof.ptr) {
    show_foreign_proof_error();
    return false;
  }
  const bip377_descriptor_body *body = descriptor->body;
  // A registered alias names what it was registered for, whatever the body
  if (registry_sp_alias_exists(descriptor->alias))
    return true;
  if (body && body->tag == BIP377_DESCRIPTOR_SP_KEYS &&
      !registry_find_by_id(descriptor->alias))
    return sign_sp_account_ok(&body->value.sp_keys);
  char *descriptor_str = request_descriptor_alloc(body);
  // An sp() descriptor carries our scan secret and is never registered
  if (sp_descriptor_is_sp(descriptor_str)) {
    sp_account_t account = sp_descriptor_account(descriptor_str);
    SECURE_FREE_STRING(descriptor_str);
    return sp_account_ok(account);
  }
  free(descriptor_str);
  const registry_entry_t *entry = NULL;
  uint8_t error =
      resolve_descriptor(descriptor->alias, descriptor->body, &entry);
  if (error) {
    show_descriptor_error(error);
    return false;
  }
  registry_prefer(entry->id);
  return true;
}

/* A MuSig2 session or step refused before the user is asked. */
static bool refuse_musig_request(const bip377_sign *req) {
  switch (musig_psbt_check_request(req->psbt.ptr, req->psbt.len,
                                   wallet_is_testnet())) {
  case MUSIG_PSBT_OK:
    return false;
  case MUSIG_PSBT_ERR_SESSION:
    show_error_response(BIP377_RESPONSE_ERROR_MUSIG_SESSION,
                        "MuSig2 session missing, consumed or mismatched");
    return true;
  case MUSIG_PSBT_ERR_NOTHING:
    show_error_response(BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN,
                        "Waiting for another participant's MuSig2 nonce");
    return true;
  case MUSIG_PSBT_ERR_INVALID:
    show_error_response(BIP377_RESPONSE_ERROR_INVALID_PSBT,
                        "Invalid MuSig2 fields");
    return true;
  case MUSIG_PSBT_ERR_INTERNAL:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "MuSig2 check failed");
    return true;
  }
}

static void handle_sign(void) {
  const bip377_sign *req = &ctx.request->body.sign;
  for (size_t i = 0; i < req->descriptors.len; i++) {
    if (!sign_descriptor_ok(&req->descriptors.ptr[i]))
      return;
  }
  if (refuse_musig_request(req))
    return;
  scan_review_psbt(ctx.parent, req->psbt.ptr, req->psbt.len, ctx.return_cb,
                   return_from_signing_response, signed_psbt_cb, sign_failed_cb,
                   NULL);
}

/* The optional DESCRIPTOR names a descriptor whose musig() has our key at the
 * request's path as a participant. */
static bool prepare_descriptor_ok(const bip377_prepare_nonces *req) {
  const bip377_descriptor_body *body = req->descriptor->body;
  if (body && body->tag == BIP377_DESCRIPTOR_SP_KEYS) {
    show_descriptor_error(BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM);
    return false;
  }
  // Our silent payment account holds no MuSig2 key
  if (registry_sp_alias_exists(req->descriptor->alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Not a MuSig2 participant key of the descriptor");
    return false;
  }
  const registry_entry_t *entry = NULL;
  uint8_t error =
      resolve_descriptor(req->descriptor->alias, req->descriptor->body, &entry);
  if (error) {
    show_descriptor_error(error);
    return false;
  }
  if (!musig_psbt_is_participant_path(entry->desc, req->derivation_path.ptr,
                                      req->derivation_path.len)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Not a MuSig2 participant key of the descriptor");
    return false;
  }
  return true;
}

static void show_issue_error(nonce_cache_result_t result) {
  switch (result) {
  case NONCE_CACHE_ERR_SESSION:
    show_error_response(BIP377_RESPONSE_ERROR_MUSIG_SESSION,
                        "Nonce session missing or mismatched");
    break;
  case NONCE_CACHE_ERR_INVALID:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Invalid nonce request");
    break;
  case NONCE_CACHE_OK:
  case NONCE_CACHE_ERR_INTERNAL:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Nonce issuance failed");
    break;
  }
}

static void handle_prepare_nonces(void) {
  const bip377_prepare_nonces *req = &ctx.request->body.prepare_nonces;
  if (req->descriptor && !prepare_descriptor_ok(req))
    return;
  bnc_issuance issuance = {
      .has_session_ref = req->has_session_ref,
      .inputs = req->max_inputs,
      .start = req->start,
      .end = req->has_end ? req->end : req->start,
  };
  memcpy(issuance.session_id, req->session_id, sizeof(issuance.session_id));
  memcpy(issuance.session_ref, req->session_ref, sizeof(issuance.session_ref));

  /* The codec rejects an empty input count and a reversed range */
  size_t count = (size_t)(issuance.end - issuance.start) + 1;
  if (count > SIZE_MAX / sizeof(bip377_pub_nonce) / issuance.inputs) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Too many nonces");
    return;
  }
  count *= issuance.inputs;
  bip377_pub_nonce *nonces = calloc(count, sizeof(*nonces));
  if (!nonces) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  nonce_cache_issued_t issued;
  nonce_cache_result_t result =
      nonce_cache_issue(&issuance, !req->has_session_id,
                        req->derivation_path.ptr, req->derivation_path.len,
                        (uint8_t *)nonces, count * sizeof(*nonces), &issued);
  if (result != NONCE_CACHE_OK) {
    free(nonces);
    show_issue_error(result);
    return;
  }

  bip377_response response;
  fill_response_header(&response);
  bip377_nonces_prepared *prepared = &response.body.nonces_prepared;
  prepared->has_session = issued.new_session;
  memcpy(prepared->session_id, issued.session_id, sizeof(prepared->session_id));
  memcpy(prepared->session_ref, issued.session_ref,
         sizeof(prepared->session_ref));
  prepared->nonces.ptr = nonces;
  prepared->nonces.len = count;
  show_response(&response);
  free(nonces);
}

static void unregister_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_silent_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  const char *alias = ctx.request->body.unregister_descriptor.descriptor_alias;
  if (!registry_unregister(alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Removing the registration failed");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.unregistered.descriptor_alias = alias;
  show_response(&response);
}

// Our silent payment account under `alias`: our fingerprint, our spend key
// and whether its scan key is not ours
static void confirm_sp_unregister(const char *alias) {
  char fingerprint[9];
  uint32_t spend_path[SP_PATH_DEPTH];
  char spend[64];
  sp_account_key_path(wallet_is_testnet(), SP_SPEND_BRANCH, spend_path);
  if (!key_get_fingerprint_hex(fingerprint) ||
      !bip32_path_format(spend_path, SP_PATH_DEPTH, spend, sizeof(spend))) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
    return;
  }
  char msg[192];
  snprintf(msg, sizeof(msg),
           "Unregister silent payment keys?\n\nAlias: %s\nFingerprint: "
           "%s\nSpend key: %s%s",
           alias, fingerprint, spend,
           registry_sp_alias_scan_key(alias)
               ? "\nScan key: external, not this device's"
               : "");
  dialog_show_danger_confirm(msg, unregister_confirm_cb, NULL,
                             DIALOG_STYLE_OVERLAY);
}

// The user confirms the alias and what it names before it is removed
static void handle_unregister(void) {
  const char *alias = ctx.request->body.unregister_descriptor.descriptor_alias;
  const registry_entry_t *entry = registry_find_by_id(alias);
  if (entry) {
    if (!descriptor_loader_confirm_unregister(entry, unregister_confirm_cb))
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                          "Descriptor review failed");
  } else if (registry_sp_alias_exists(alias)) {
    confirm_sp_unregister(alias);
  } else {
    show_descriptor_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  }
}

static void dispatch_request(void) {
  switch (ctx.request->message_type) {
  case BIP377_MESSAGE_GET_INFO:
    handle_get_info();
    break;
  case BIP377_MESSAGE_GET_KEYS:
    handle_get_keys();
    break;
  case BIP377_MESSAGE_REGISTER_DESCRIPTOR:
    handle_register();
    break;
  case BIP377_MESSAGE_ADDRESS_VERIFICATION:
    handle_verify();
    break;
  case BIP377_MESSAGE_SIGNING:
    handle_sign();
    break;
  case BIP377_MESSAGE_NONCE_PREPARATION:
    handle_prepare_nonces();
    break;
  case BIP377_MESSAGE_UNREGISTER_DESCRIPTOR:
    handle_unregister();
    break;
  case BIP377_MESSAGE_GET_SP_DESCRIPTOR:
    handle_get_sp_descriptor();
    break;
  default:
    show_error_response(BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION,
                        "Unsupported request");
    break;
  }
}

void bip_flow_start(lv_obj_t *parent, const uint8_t *data, size_t len,
                    void (*return_cb)(void)) {
  bip_flow_cleanup();
  session_cleanup_register(bip_flow_cleanup);
  ctx.parent = parent;
  ctx.return_cb = return_cb;
  if (!bip377_request_header(data, len, &ctx.header)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Unreadable request");
    return;
  }
  size_t mem_len = 0;
  int rc = bip377_request_decode(data, len, NULL, 0, &mem_len, NULL);
  if (rc != BIP377_OK) {
    show_error_response(bip_flow_decode_error(&ctx.header, rc),
                        bip377_strerror(rc));
    return;
  }
  if (mem_len > BIP_FLOW_MAX_REQUEST_MEM ||
      !(ctx.request_mem = malloc(mem_len)) ||
      bip377_request_decode(data, len, ctx.request_mem, mem_len, NULL,
                            &ctx.request) != BIP377_OK) {
    cleanup_request();
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Request too large");
    return;
  }
  dispatch_request();
}
