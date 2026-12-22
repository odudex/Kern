/* Drive BIP 377 requests through the real flow, reading each response where
 * the QR viewer takes it. */
#include "pages/bip_flow/bip_flow.h"
#include "core/key.h"
#include "core/registry.h"
#include "core/storage.h"
#include "core/test/descriptor_helpers.h"
#include "core/wallet.h"
#include "esp_lvgl_port.h"
#include "pages/scan/scan.h"
#include "qr/parser.h"
#include "sim_flash.h"
#include "ui/theme.h"
#include "utils/session_cleanup.h"
#include <assert.h>
#include <bip377.h>
#include <ctype.h>
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_descriptor.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_transaction.h>

static const char *mnemonics[] = {
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank "
    "yellow",
};
#define ADDRESS_MAX 100
static char flash_root[] = "/tmp/kern-bip-flow-XXXXXX";
static unsigned returns;
static uint8_t request[1024];
static size_t request_len;
static uint8_t response[1024];
static size_t response_len;
static void (*response_done)(void);
static bool viewer_fails;

bool __real_qr_viewer_page_create_with_binary(lv_obj_t *parent,
                                              const uint8_t *data, size_t len,
                                              bool hex, int density_divisor,
                                              const char *title,
                                              void (*return_cb)(void));
bool __wrap_qr_viewer_page_create_with_binary(lv_obj_t *parent,
                                              const uint8_t *data, size_t len,
                                              bool hex, int density_divisor,
                                              const char *title,
                                              void (*return_cb)(void)) {
  assert(len <= sizeof(response));
  memcpy(response, data, len);
  response_len = len;
  response_done = return_cb;
  if (viewer_fails)
    return false;
  return __real_qr_viewer_page_create_with_binary(
      parent, data, len, hex, density_divisor, title, return_cb);
}

static unsigned parses;
int __real_wallet_descriptor_parse(const char *descriptor,
                                   const struct wally_map *vars,
                                   uint32_t network,
                                   struct wally_descriptor **output);
int __wrap_wallet_descriptor_parse(const char *descriptor,
                                   const struct wally_map *vars,
                                   uint32_t network,
                                   struct wally_descriptor **output) {
  parses++;
  return __real_wallet_descriptor_parse(descriptor, vars, network, output);
}

static void cleanup(void) {
  wallet_unload();
  assert(storage_wipe_flash() == ESP_OK);
  assert(rmdir(flash_root) == 0);
  sim_flash_set_data_dir(NULL);
}

/* As the page that opened the scanner does */
static void returned(void) {
  scan_page_destroy();
  ++returns;
}

static void flush(lv_display_t *display, const lv_area_t *area,
                  uint8_t *pixels) {
  (void)area;
  (void)pixels;
  lv_display_flush_ready(display);
}

static lv_obj_t *find_label(lv_obj_t *root, const char *text) {
  if (lv_obj_check_type(root, &lv_label_class) &&
      strcmp(lv_label_get_text(root), text) == 0)
    return root;
  for (uint32_t i = 0; i < lv_obj_get_child_count(root); ++i) {
    lv_obj_t *found = find_label(lv_obj_get_child(root, i), text);
    if (found)
      return found;
  }
  return NULL;
}

static void load_key_on(unsigned seed, wallet_network_t network) {
  bool testnet = network != WALLET_NETWORK_MAINNET;
  wallet_unload();
  assert(key_load_from_mnemonic(mnemonics[seed], NULL, testnet));
  assert(wallet_init(network));
  registry_init(testnet);
}

static void load_key(unsigned seed) {
  load_key_on(seed, WALLET_NETWORK_MAINNET);
}

/* wpkh() of the account key of `seed`, written as a key of seed 0, which is
 * left loaded */
static void descriptor_of(unsigned seed, char *out, size_t size) {
  char fp[9];
  char *xpub = NULL;
  load_key(seed);
  assert(key_get_xpub("m/84'/0'/0'", &xpub));
  load_key(0);
  assert(key_get_fingerprint_hex(fp));
  int n = snprintf(out, size, "wpkh([%s/84'/0'/0']%s/<0;1>/*)", fp, xpub);
  assert(n > 0 && (size_t)n < size);
  wally_free_string(xpub);
}

static void put(const void *bytes, size_t len) {
  assert(request_len + len <= sizeof(request));
  memcpy(request + request_len, bytes, len);
  request_len += len;
}

static void put_u8(uint8_t value) { put(&value, 1); }

static void put_u32(uint32_t value) {
  uint8_t be[4] = {(uint8_t)(value >> 24), (uint8_t)(value >> 16),
                   (uint8_t)(value >> 8), (uint8_t)value};
  put(be, sizeof(be));
}

/* Shorter than 253 bytes: a one-byte LENGTH */
static void put_string(const char *s) {
  assert(strlen(s) < 253);
  put_u8((uint8_t)strlen(s));
  put(s, strlen(s));
}

static void begin(uint8_t type) {
  request_len = 0;
  put(BIP377_MAGIC, BIP377_MAGIC_LEN);
  put_u8(BIP377_VERSION);
  put_u8(type);
  put_u8(0x5a);
  put_u8(0xa5);
}

static void put_descriptor(const char *descriptor) {
  put_u8(descriptor != NULL);
  if (descriptor) {
    put_u8(BIP377_DESCRIPTOR_BIP380);
    put_string(descriptor);
  }
}

/* Receive address 0 of `alias`, with its descriptor and the address the
 * coordinator expects when not NULL */
static void start_verify_address(const char *alias, const char *descriptor,
                                 const char *address) {
  begin(BIP377_MESSAGE_ADDRESS_VERIFICATION);
  put_string(alias);
  put_u8(2);
  put_u32(0);
  put_u32(0);
  put_u8(address != NULL);
  if (address)
    put_string(address);
  put_descriptor(descriptor);
  put_u8(0);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
}

static void start_verify(const char *alias, const char *descriptor) {
  start_verify_address(alias, descriptor, NULL);
}

static void start_sign(const char *alias, const char *descriptor) {
  static const uint8_t psbt[] = {'p', 's', 'b', 't', 0xff};
  begin(BIP377_MESSAGE_SIGNING);
  put_u8(1);
  put_string(alias);
  put_descriptor(descriptor);
  put_u8(0);
  put_u8(sizeof(psbt));
  put(psbt, sizeof(psbt));
  put_u8(0);
  put_u8(0);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
}

/* The response is the error `error` to the request, and its reason covers it
 * for up to 3 s, unless the user is who declined */
static void expect_error(uint8_t error) {
  bip377_response want = {.message_type = request[BIP377_MAGIC_LEN + 1],
                          .is_error = true,
                          .body.error = {error, ""}};
  memcpy(want.id, request + BIP377_MAGIC_LEN + 2, sizeof(want.id));
  uint8_t bytes[BIP377_HEADER_LEN + 2];
  size_t len = 0;
  assert(bip377_response_encode(&want, bytes, sizeof(bytes), &len) ==
         BIP377_OK);
  assert(response_len > BIP377_HEADER_LEN + 1);
  assert(memcmp(response, bytes, BIP377_HEADER_LEN + 1) == 0);

  char reason[128];
  size_t reason_len = response[BIP377_HEADER_LEN + 1];
  assert(reason_len > 0 && reason_len < sizeof(reason));
  assert(response_len >= BIP377_HEADER_LEN + 2 + reason_len);
  memcpy(reason, response + BIP377_HEADER_LEN + 2, reason_len);
  reason[reason_len] = '\0';
  bool shown = find_label(lv_screen_active(), reason) != NULL;
  assert(shown == (error != BIP377_RESPONSE_ERROR_USER_DECLINED));
  lv_tick_inc(3100);
  lv_timer_handler();
  assert(!find_label(lv_screen_active(), reason));
}

/* Receive address 0 of `descriptor` on the libwally network `network` */
static void address_of(const char *descriptor, uint32_t network,
                       char out[ADDRESS_MAX]) {
  struct wally_descriptor *desc = NULL;
  char *address = NULL;
  assert(wally_descriptor_parse(descriptor, NULL, network, 0, &desc) ==
         WALLY_OK);
  assert(wally_descriptor_to_address(desc, 0, 0, 0, 0, &address) == WALLY_OK);
  assert(strlen(address) < ADDRESS_MAX);
  strcpy(out, address);
  wally_free_string(address);
  wally_descriptor_free(desc);
}

/* Segwit `address` of the `from` network written for the `to` one */
static void address_on(const char *address, const char *from, const char *to,
                       char out[ADDRESS_MAX]) {
  uint8_t script[42];
  size_t len = 0;
  char *moved = NULL;
  assert(wally_addr_segwit_to_bytes(address, from, 0, script, sizeof(script),
                                    &len) == WALLY_OK);
  assert(wally_addr_segwit_from_bytes(script, len, to, 0, &moved) == WALLY_OK);
  assert(strlen(moved) < ADDRESS_MAX);
  strcpy(out, moved);
  wally_free_string(moved);
}

/* The response is `want`, once it is given the header of the request */
static void expect_response(bip377_response *want) {
  uint8_t bytes[256];
  size_t len = 0;
  want->message_type = request[BIP377_MAGIC_LEN + 1];
  memcpy(want->id, request + BIP377_MAGIC_LEN + 2, sizeof(want->id));
  assert(bip377_response_encode(want, bytes, sizeof(bytes), &len) == BIP377_OK);
  assert(response_len == len && memcmp(response, bytes, len) == 0);
}

/* The response is the BIP-321 URI of `address` */
static void expect_address(const char *address) {
  char uri[ADDRESS_MAX + 8];
  snprintf(uri, sizeof(uri), "bitcoin:%s", address);
  bip377_response want = {.body.address_uri.uri = uri};
  expect_response(&want);
}

static void click(const char *button) {
  lv_obj_t *label = find_label(lv_screen_active(), button);
  assert(label && response_len == 0);
  lv_obj_send_event(lv_obj_get_parent(label), LV_EVENT_CLICKED, NULL);
}

/* Leaves the response QR as the user does */
static void finish(void) {
  unsigned before = returns;
  assert(response_len > 0 && response_done);
  response_done();
  assert(returns == before + 1);
  assert(lv_obj_get_child_count(lv_screen_active()) == 0);
}

/* Checks the address page is captioned `caption`, then approves it */
static void approve_address(const char *caption) {
  assert(find_label(lv_screen_active(), "Verify Address"));
  assert(find_label(lv_screen_active(), caption));
  lv_obj_t *done = find_label(lv_screen_active(), "Done");
  assert(done && response_len == 0);
  lv_tick_inc(600);
  lv_timer_handler();
  assert(!lv_obj_has_state(lv_obj_get_parent(done), LV_STATE_DISABLED));
  lv_obj_send_event(lv_obj_get_parent(done), LV_EVENT_CLICKED, NULL);
}

/* A coordinator is not trusted: a descriptor it sends along, here a foreign
 * key written as ours, is not a wallet of this device until the user reviews
 * it */
static void test_unreviewed_descriptor(const char *foreign) {
  start_verify("Savings", foreign);
  assert(registry_count() == 0);
  assert(!find_label(lv_screen_active(), "Verify Address"));
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();

  start_sign("Savings", foreign);
  assert(registry_count() == 0);
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();
  puts("PASS: a request's descriptor is not loaded without review");
}

static void test_loaded_descriptor(const char *own, const char *foreign) {
  char mine[ADDRESS_MAX];
  address_of(own, WALLY_NETWORK_BITCOIN_MAINNET, mine);
  assert(registry_add_from_string("mine", own, STORAGE_FLASH, false));

  start_verify("mine", NULL);
  approve_address("mine receive #0");
  expect_address(mine);
  finish();
  puts("PASS: an address of a loaded alias is verified");

  start_verify("mine", NULL);
  assert(find_label(lv_screen_active(), "Verify Address"));
  click("Cancel");
  expect_error(BIP377_RESPONSE_ERROR_USER_DECLINED);
  finish();
  puts("PASS: cancelling address verification answers user declined");

  parses = 0;
  start_verify("mine", own);
  assert(parses == 1);
  approve_address("mine receive #0");
  expect_address(mine);
  finish();
  puts("PASS: a registered alias takes its own descriptor, parsed once");

  start_verify("mine", foreign);
  expect_error(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST);
  finish();
  puts("PASS: a registered alias refuses a contradictory descriptor body");

  start_verify("Coordinator name", own);
  approve_address("mine receive #0");
  expect_address(mine);
  finish();
  assert(registry_count() == 1);
  puts("PASS: a loaded descriptor is found under another alias, and shown "
       "under its own name");

  start_verify("Coordinator name", foreign);
  assert(registry_count() == 1);
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();
  start_verify("Coordinator name", NULL);
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();
  puts("PASS: an unknown alias is refused, with or without a descriptor");
}

/* The address a coordinator expects is compared as the script it pays */
static void test_given_address(const char *own, const char *foreign) {
  char mine[ADDRESS_MAX], given[ADDRESS_MAX];
  address_of(own, WALLY_NETWORK_BITCOIN_MAINNET, mine);

  for (size_t i = 0; i <= strlen(mine); i++)
    given[i] = (char)toupper((unsigned char)mine[i]);
  start_verify_address("mine", NULL, given);
  approve_address("mine receive #0");
  expect_address(mine);
  finish();

  address_of(foreign, WALLY_NETWORK_BITCOIN_MAINNET, given);
  start_verify_address("mine", NULL, given);
  expect_error(BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH);
  finish();
  start_verify_address("mine", NULL, "bc1qnotanaddress");
  expect_error(BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH);
  finish();

  address_on(mine, "bc", "tb", given);
  start_verify_address("mine", NULL, given);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();
  address_on(mine, "bc", "bcrt", given);
  start_verify_address("mine", NULL, given);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();
  puts("PASS: a given address has to pay the derived script on this network");
}

/* A session lock runs the cleanups, where a flow deletes the pages it keeps
 * pointers to, then deletes what is left */
static void lock_session(void) {
  unsigned before = returns;
  session_cleanup_run();
  assert(!find_label(lv_screen_active(), "Verify Address"));
  lv_obj_clean(lv_screen_active());
  lv_tick_inc(600);
  lv_timer_handler();
  assert(returns == before);
}

static void test_session_lock(void) {
  start_verify("mine", NULL);
  assert(find_label(lv_screen_active(), "Verify Address"));
  lock_session();
  start_verify("mine", NULL);
  approve_address("mine receive #0");
  lock_session();
  start_sign("unknown", NULL);
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();
  start_verify("unknown", NULL);
  assert(find_label(lv_screen_active(), "Unknown descriptor alias"));
  lock_session();

  /* A signing answer is left from a timer, which a lock has to stop */
  start_sign("mine", NULL);
  expect_error(BIP377_RESPONSE_ERROR_INVALID_PSBT);
  response_done();
  lock_session();
  puts("PASS: a session lock leaves nothing of a request behind");
}

/* Without a QR to lie over, the reason would hide that there is none */
static void test_unshown_response(void) {
  unsigned before = returns;
  viewer_fails = true;
  start_verify("unknown", NULL);
  viewer_fails = false;
  assert(find_label(lv_screen_active(), "Failed to display response"));
  assert(!find_label(lv_screen_active(), "Unknown descriptor alias"));
  lv_tick_inc(2100);
  lv_timer_handler();
  assert(returns == before + 1);
  assert(lv_obj_get_child_count(lv_screen_active()) == 0);
  puts("PASS: a response that cannot be shown is reported and left");
}

/* Signing under a loaded alias reaches the PSBT review, which refuses this
 * PSBT; leaving the answer returns once, however often Done is hit */
static void test_sign_refusal(void) {
  unsigned before = returns;
  start_sign("mine", NULL);
  expect_error(BIP377_RESPONSE_ERROR_INVALID_PSBT);
  response_done();
  response_done();
  assert(returns == before);
  lv_tick_inc(10);
  lv_timer_handler();
  assert(returns == before + 1);
  assert(lv_obj_get_child_count(lv_screen_active()) == 0);
  puts("PASS: a refused PSBT is answered with its error, and left once");

  /* Signing with an empty PSBT answers invalid PSBT instead of stalling */
  begin(BIP377_MESSAGE_SIGNING);
  put_u8(1);
  put_string("mine");
  put_descriptor(NULL);
  put_u8(0);
  put_u8(0); /* empty PSBT */
  put_u8(0);
  put_u8(0);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
  expect_error(BIP377_RESPONSE_ERROR_INVALID_PSBT);
  response_done();
  lv_tick_inc(10);
  lv_timer_handler();
  assert(returns == before + 2);
  assert(lv_obj_get_child_count(lv_screen_active()) == 0);
  puts("PASS: an empty PSBT is answered with invalid PSBT");
}

/* Signatures-only signing returns only signatures Kern added, skipping any
 * pre-existing cosigner signatures already on the incoming PSBT */
static void test_sign_signatures_only(const char *own) {
  struct wally_descriptor *desc = NULL;
  assert(wally_descriptor_parse(own, NULL, WALLY_NETWORK_BITCOIN_MAINNET, 0,
                                &desc) == WALLY_OK);
  uint8_t in_spk[64], out_spk[64];
  size_t in_spk_len = 0, out_spk_len = 0;
  assert(wally_descriptor_to_script(desc, 0, 0, 0, 0, 0, 0, in_spk,
                                    sizeof(in_spk), &in_spk_len) == WALLY_OK);
  assert(wally_descriptor_to_script(desc, 0, 0, 0, 1, 0, 0, out_spk,
                                    sizeof(out_spk), &out_spk_len) == WALLY_OK);
  wally_descriptor_free(desc);

  struct ext_key *in_key = NULL, *out_key = NULL;
  assert(key_get_derived_key("m/84'/0'/0'/0/0", &in_key));
  assert(key_get_derived_key("m/84'/0'/0'/1/0", &out_key));
  uint8_t fp[BIP32_KEY_FINGERPRINT_LEN];
  assert(key_get_fingerprint(fp));

  struct wally_tx *tx = NULL;
  uint8_t prev_txhash[WALLY_TXHASH_LEN] = {0x42};
  assert(wally_tx_init_alloc(2, 0, 1, 1, &tx) == WALLY_OK);
  assert(wally_tx_add_raw_input(tx, prev_txhash, sizeof(prev_txhash), 0,
                                0xfffffffd, NULL, 0, NULL, 0) == WALLY_OK);
  assert(wally_tx_add_raw_output(tx, 90000, out_spk, out_spk_len, 0) ==
         WALLY_OK);

  struct wally_psbt *psbt = NULL;
  assert(wally_psbt_init_alloc(WALLY_PSBT_VERSION_0, 1, 1, 0, 0, &psbt) ==
         WALLY_OK);
  assert(wally_psbt_set_global_tx(psbt, tx) == WALLY_OK);
  wally_tx_free(tx);

  struct wally_tx_output *utxo = NULL;
  assert(wally_tx_output_init_alloc(100000, in_spk, in_spk_len, &utxo) ==
         WALLY_OK);
  assert(wally_psbt_set_input_witness_utxo(psbt, 0, utxo) == WALLY_OK);
  wally_tx_output_free(utxo);

  uint32_t in_path[] = {84u | 0x80000000u, 0x80000000u, 0x80000000u, 0, 0};
  uint32_t out_path[] = {84u | 0x80000000u, 0x80000000u, 0x80000000u, 1, 0};
  struct wally_map *in_kp = NULL, *out_kp = NULL;
  assert(wally_map_keypath_public_key_init_alloc(1, &in_kp) == WALLY_OK);
  assert(wally_map_keypath_add(in_kp, in_key->pub_key, sizeof(in_key->pub_key),
                               fp, sizeof(fp), in_path, 5) == WALLY_OK);
  assert(wally_psbt_set_input_keypaths(psbt, 0, in_kp) == WALLY_OK);
  wally_map_free(in_kp);
  assert(wally_map_keypath_public_key_init_alloc(1, &out_kp) == WALLY_OK);
  assert(wally_map_keypath_add(out_kp, out_key->pub_key,
                               sizeof(out_key->pub_key), fp, sizeof(fp),
                               out_path, 5) == WALLY_OK);
  assert(wally_psbt_set_output_keypaths(psbt, 0, out_kp) == WALLY_OK);
  wally_map_free(out_kp);

  /* Attach a pre-existing cosigner signature on input 0 to verify
   * collect_signatures() returns only the signature Kern adds */
  uint8_t foreign_sig[71] = {0x30, 0x44, 0x02, 0x20};
  memset(foreign_sig + 4, 0x11, 32);
  foreign_sig[36] = 0x02;
  foreign_sig[37] = 0x20;
  memset(foreign_sig + 38, 0x22, 32);
  foreign_sig[70] = 0x01;
  assert(wally_psbt_add_input_signature(psbt, 0, out_key->pub_key,
                                        sizeof(out_key->pub_key), foreign_sig,
                                        sizeof(foreign_sig)) == WALLY_OK);

  size_t psbt_len = 0;
  assert(wally_psbt_get_length(psbt, 0, &psbt_len) == WALLY_OK);
  uint8_t *psbt_bytes = malloc(psbt_len);
  assert(psbt_bytes);
  assert(wally_psbt_to_bytes(psbt, 0, psbt_bytes, psbt_len, &psbt_len) ==
         WALLY_OK);
  wally_psbt_free(psbt);

  begin(BIP377_MESSAGE_SIGNING);
  put_u8(1);
  put_string("mine");
  put_descriptor(NULL);
  put_u8(0);
  if (psbt_len < 0xfd) {
    put_u8((uint8_t)psbt_len);
  } else {
    put_u8(0xfd);
    put_u8((uint8_t)(psbt_len & 0xff));
    put_u8((uint8_t)(psbt_len >> 8));
  }
  put(psbt_bytes, psbt_len);
  free(psbt_bytes);
  put_u8(1); /* WANT_KIND present */
  put_u8(BIP377_SIGN_RESPONSE_SIGNATURES);
  put_u8(0);

  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
  click("Sign");
  lv_tick_inc(100);
  lv_timer_handler();

  /* Expect ok Signing response, KIND 0x02, COUNT 1, ECDSA for in_key->pub_key */
  assert(response_len > BIP377_HEADER_LEN + 2 + 4 + 1 + 1 + 33);
  assert(response[BIP377_MAGIC_LEN + 1] ==
         (0x80 | BIP377_MESSAGE_SIGNING)); /* ok response */
  assert(response[BIP377_HEADER_LEN] == BIP377_SIGN_RESPONSE_SIGNATURES);
  assert(response[BIP377_HEADER_LEN + 1] == 1); /* exactly 1 signature */
  const uint8_t *entry = response + BIP377_HEADER_LEN + 2;
  assert(entry[4] == BIP377_SIGNATURE_ECDSA);
  assert(memcmp(entry + 6, in_key->pub_key, BIP377_PUBLIC_KEY_LEN) == 0);

  bip32_key_free(in_key);
  bip32_key_free(out_key);

  response_done();
  lv_tick_inc(10);
  lv_timer_handler();
  assert(lv_obj_get_child_count(lv_screen_active()) == 0);
  puts("PASS: signatures-only response omits pre-existing cosigner signatures");
}

static void test_get_info_max_message(void) {
  begin(BIP377_MESSAGE_GET_INFO);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
  assert(response_len > BIP377_HEADER_LEN);
  /* Skip vendor, model, fw_version(8), capabilities(4), state(1), networks(1) */
  size_t off = BIP377_HEADER_LEN;
  off += 1 + response[off]; /* vendor */
  off += 1 + response[off]; /* model */
  off += 8 + 4 + 1 + 1;
  uint32_t max_msg = ((uint32_t)response[off] << 24) |
                     ((uint32_t)response[off + 1] << 16) |
                     ((uint32_t)response[off + 2] << 8) |
                     (uint32_t)response[off + 3];
  assert(max_msg == QR_PARSER_MAX_STORED_BYTES / 2);
  finish();
  puts("PASS: Get Info reports BBQr-accurate max_message");
}

static void start_register(const char *alias, const char *descriptor) {
  begin(BIP377_MESSAGE_REGISTER_DESCRIPTOR);
  put_string(alias);
  put_descriptor(descriptor);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
}

static void expect_refusal(uint8_t error, const char *reason) {
  assert(find_label(lv_screen_active(), reason));
  expect_error(error);
  finish();
}

static void expect_registration(const char *alias, bool registered,
                                bool stored) {
  bip377_response want = {.body.registration = {.descriptor_alias = alias,
                                                .registered = registered,
                                                .stored = stored}};
  expect_response(&want);
  finish();
}

static void test_register(const char *own) {
  start_register("Savings\nKeys: 1 of 1", own);
  expect_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                 "Invalid alias");
  start_register("", own);
  expect_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                 "Invalid alias");
  assert(registry_count() == 1);

  start_register("Savings", own);
  assert(find_label(lv_screen_active(), "Alias: Savings"));
  assert(find_label(lv_screen_active(), "Yes") && response_len == 0);
  lock_session();
  assert(registry_count() == 1 && !registry_find_by_id("Savings"));
  start_register("Savings", own);
  click("No");
  expect_error(BIP377_RESPONSE_ERROR_USER_DECLINED);
  finish();
  assert(registry_count() == 1);
  puts("PASS: a registration needs a printable alias and the user's review");

  start_register("Savings", own);
  click("Yes");
  click("OK");
  expect_registration("Savings", true, true);
  const registry_entry_t *entry = registry_find_by_id("Savings");
  assert(registry_count() == 2 && entry && entry->persisted);

  start_register("Savings", own);
  expect_refusal(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                 "Alias already registered");
  start_register("Savings", NULL);
  expect_registration("Savings", true, true);
  start_register("mine", NULL);
  expect_registration("mine", true, false);
  start_register("Unknown", NULL);
  expect_registration("Unknown", false, false);
  puts("PASS: a reviewed registration is stored, and its alias is taken");

  begin(BIP377_MESSAGE_UNREGISTER_DESCRIPTOR);
  put_string("Savings");
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
  assert(find_label(lv_screen_active(), "Alias: Savings"));
  click("Yes");
  bip377_response gone = {.body.unregistered.descriptor_alias = "Savings"};
  expect_response(&gone);
  finish();
  assert(registry_count() == 1 && !registry_find_by_id("Savings"));
  puts("PASS: a registration is removed after the user's review");
}

/* The account keys m/84'/coin'/0' to m/84'/coin'/(n - 1)' */
static void start_get_keys(unsigned n, uint32_t coin) {
  begin(BIP377_MESSAGE_GET_KEYS);
  put_u8((uint8_t)n);
  for (unsigned account = 0; account < n; account++) {
    put_u8(3);
    put_u32(0x80000054);
    put_u32(0x80000000 | coin);
    put_u32(0x80000000 | account);
  }
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
}

/* Two keys are asked for, confirmed, and come back as the wallet shows them */
static void check_exported_keys(uint32_t coin) {
  start_get_keys(2, coin);
  click("Yes");
  assert(response_len > BIP377_HEADER_LEN + 1 + 2 * BIP377_EXTENDED_KEY_LEN);
  assert(response[BIP377_HEADER_LEN] == 2);
  for (unsigned account = 0; account < 2; account++) {
    char path[32];
    char *xpub = NULL;
    struct ext_key *key = NULL;
    uint8_t want[BIP377_EXTENDED_KEY_LEN];
    snprintf(path, sizeof(path), "m/84'/%u'/%u'", (unsigned)coin, account);
    assert(key_get_xpub(path, &xpub));
    assert(bip32_key_from_base58_alloc(xpub, &key) == WALLY_OK);
    assert(bip32_key_serialize(key, BIP32_FLAG_KEY_PUBLIC, want,
                               sizeof(want)) == WALLY_OK);
    assert(memcmp(response + BIP377_HEADER_LEN + 1 +
                      account * BIP377_EXTENDED_KEY_LEN,
                  want, sizeof(want)) == 0);
    bip32_key_free(key);
    wally_free_string(xpub);
  }
  finish();
}

/* m/0'/1 names no coin type: the change chain of a BIP 32 account */
static void test_unhardened_coin_type(void) {
  begin(BIP377_MESSAGE_GET_KEYS);
  put_u8(1);
  put_u8(2);
  put_u32(0x80000000);
  put_u32(1);
  response_len = 0;
  bip_flow_start(lv_screen_active(), request, request_len, returned);
  click("Yes");
  assert(response[BIP377_HEADER_LEN] == 1);
  finish();
}

/* Regtest is a setting of its own: a testnet and a regtest wallet each verify
 * the address of their network and refuse the other's */
static void test_regtest_address(const char *mainnet_desc) {
  char descriptor[256], other[256], fp[9], tb[ADDRESS_MAX], bcrt[ADDRESS_MAX];
  char *tpub = NULL;
  load_key_on(0, WALLET_NETWORK_TESTNET);
  assert(key_get_fingerprint_hex(fp) && key_get_xpub("m/84'/1'/0'", &tpub));
  snprintf(descriptor, sizeof(descriptor), "wpkh([%s/84'/1'/0']%s/<0;1>/*)", fp,
           tpub);
  wally_free_string(tpub);
  assert(key_get_xpub("m/84'/1'/1'", &tpub));
  snprintf(other, sizeof(other), "wpkh([%s/84'/1'/1']%s/<0;1>/*)", fp, tpub);
  wally_free_string(tpub);
  address_of(descriptor, WALLY_NETWORK_BITCOIN_TESTNET, tb);
  address_of(descriptor, WALLY_NETWORK_BITCOIN_REGTEST, bcrt);

  assert(registry_add_from_string("test", descriptor, STORAGE_FLASH, false));
  start_verify_address("test", NULL, tb);
  assert(find_label(lv_screen_active(), tb));
  approve_address("test receive #0");
  expect_address(tb);
  finish();
  start_verify_address("test", NULL, bcrt);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();

  load_key_on(0, WALLET_NETWORK_REGTEST);
  assert(registry_add_from_string("test", descriptor, STORAGE_FLASH, false));
  start_verify_address("test", NULL, bcrt);
  assert(find_label(lv_screen_active(), bcrt));
  approve_address("test receive #0");
  expect_address(bcrt);
  finish();
  start_verify_address("test", NULL, tb);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();
  start_verify("test", mainnet_desc);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();
  start_verify("Coordinator name", other);
  expect_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  finish();
  puts("PASS: a regtest address is verified on regtest alone");
}

static void test_get_keys(void) {
  start_get_keys(65, 0);
  expect_error(BIP377_RESPONSE_ERROR_VENDOR);
  finish();
  start_get_keys(1, 1);
  expect_error(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH);
  finish();
  test_unhardened_coin_type();
  check_exported_keys(0);
  load_key_on(0, WALLET_NETWORK_TESTNET);
  check_exported_keys(1);
  load_key_on(0, WALLET_NETWORK_REGTEST);
  check_exported_keys(1);
  puts("PASS: Get Keys exports the keys of the wallet's network, 64 at most");
}

int main(void) {
  assert(mkdtemp(flash_root));
  sim_flash_set_data_dir(flash_root);
  assert(storage_init() == ESP_OK);
  assert(atexit(cleanup) == 0);
  lv_init();
  lv_display_t *display = lv_display_create(720, 720);
  assert(display);
  static uint8_t pixels[720 * 40 * 4];
  lv_display_set_buffers(display, pixels, NULL, sizeof(pixels),
                         LV_DISPLAY_RENDER_MODE_PARTIAL);
  lv_display_set_flush_cb(display, flush);
  assert(lvgl_port_lock(0));
  theme_init();

  char own[256], foreign[256];
  descriptor_of(1, foreign, sizeof(foreign));
  descriptor_of(0, own, sizeof(own));
  test_unreviewed_descriptor(foreign);
  test_loaded_descriptor(own, foreign);
  test_given_address(own, foreign);
  test_session_lock();
  test_unshown_response();
  test_sign_refusal();
  test_sign_signatures_only(own);
  test_get_info_max_message();
  test_register(own);
  test_get_keys();
  test_regtest_address(own);
  lvgl_port_unlock();
  puts("BIP flow regression passed.");
  return 0;
}
