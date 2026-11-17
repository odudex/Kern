#include "../bip_flow.h"

#include <stdio.h>
#include <stdlib.h>

static int tests_failed = 0;

#define TEST(name) printf("Testing: %s... ", name)
#define PASS() printf("PASS\n")
#define FAIL(msg)                                                              \
  do {                                                                         \
    printf("FAIL: %s\n", msg);                                                 \
    tests_failed++;                                                            \
  } while (0)

/* BIP-377's get_keys_request_one_path vector: version 1, Get Keys, request id
 * 0x0001 */
static const uint8_t GET_KEYS_REQUEST[] = {
    0x42, 0x49, 0x50, 0x33, 0x37, 0x37, 0x01, 0x02, 0x00, 0x01,
    0x01, 0x04, 0x80, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x02};

/* Decodes `message` as bip_flow_start does. The caller frees *mem. */
static int decode_request(const uint8_t *message, size_t len, void **mem,
                          const bip377_request **request) {
  size_t mem_len = 0;
  *mem = NULL;
  *request = NULL;
  int status = bip377_request_decode(message, len, NULL, 0, &mem_len, NULL);
  if (status != BIP377_OK)
    return status;
  *mem = malloc(mem_len);
  return bip377_request_decode(message, len, *mem, mem_len, NULL, request);
}

static void expect_rejected(const char *name, size_t offset, uint8_t value,
                            size_t len) {
  uint8_t message[sizeof(GET_KEYS_REQUEST)];
  bip377_header header;
  memcpy(message, GET_KEYS_REQUEST, sizeof(message));
  message[offset] = value;
  TEST(name);
  if (bip377_request_header(message, len, &header))
    FAIL("header accepted");
  else if (header.message_type != 0x00 || header.id[0] != 0x00 ||
           header.id[1] != 0x00)
    FAIL("reply header is not TYPE 0x00 and REQUEST_ID 0x0000");
  else
    PASS();
}

static void test_read_header(void) {
  bip377_header header;
  TEST("a Get Keys request header is read");
  if (bip377_request_header(GET_KEYS_REQUEST, sizeof(GET_KEYS_REQUEST),
                            &header) &&
      header.version == 0x01 && header.message_type == 0x02 &&
      header.id[0] == 0x00 && header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  uint8_t response[sizeof(GET_KEYS_REQUEST)];
  memcpy(response, GET_KEYS_REQUEST, sizeof(response));
  response[7] = 0x82;
  TEST("a response header is read with TYPE 0x02 and id 0x0001");
  if (bip377_request_header(response, sizeof(response), &header) &&
      header.message_type == 0x02 && header.id[0] == 0x00 &&
      header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  expect_rejected("a bad MAGIC is not a request", 3, 0x31,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the error status is not a request", 7, 0x42,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the reserved type 0x00 is not a request", 7, 0x00,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the reserved type 0x06 is not a request", 7, 0x06,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the unknown type 0x09 is not a request", 7, 0x09,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("a message without its request id is not a request", 7, 0x02,
                  9);
}

/* BIP-377 test vectors: unregister_descriptor_request and
 * unregister_descriptor_response for the alias "main", request id 0x0001 */
static const uint8_t UNREGISTER_REQUEST[] = {0x42, 0x49, 0x50, 0x33, 0x37,
                                             0x37, 0x01, 0x07, 0x00, 0x01,
                                             0x04, 0x6d, 0x61, 0x69, 0x6e};
static const uint8_t UNREGISTER_RESPONSE[] = {0x42, 0x49, 0x50, 0x33, 0x37,
                                              0x37, 0x01, 0x87, 0x00, 0x01,
                                              0x04, 0x6d, 0x61, 0x69, 0x6e};

static void test_unregister_request(void) {
  bip377_header header;
  const bip377_request *request = NULL;
  void *mem = NULL;
  TEST("an Unregister Descriptor request header is read");
  if (bip377_request_header(UNREGISTER_REQUEST, sizeof(UNREGISTER_REQUEST),
                            &header) &&
      header.version == 0x01 && header.message_type == 0x07 &&
      header.id[0] == 0x00 && header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  TEST("an Unregister Descriptor request decodes to its alias");
  if (decode_request(UNREGISTER_REQUEST, sizeof(UNREGISTER_REQUEST), &mem,
                     &request) == BIP377_OK &&
      request->message_type == 0x07 && request->id[0] == 0x00 &&
      request->id[1] == 0x01 &&
      strcmp(request->body.unregister_descriptor.descriptor_alias, "main") == 0)
    PASS();
  else
    FAIL("request differs");
  free(mem);
}

/* A request whose header reads but whose body does not decode, as
 * bip_flow_start answers it */
static void expect_malformed(const char *name, const uint8_t *message,
                             size_t len) {
  bip377_header header;
  const bip377_request *request = NULL;
  void *mem = NULL;
  TEST(name);
  int status = bip377_request_header(message, len, &header)
                   ? decode_request(message, len, &mem, &request)
                   : BIP377_OK;
  if (status != BIP377_OK && !request &&
      bip_flow_decode_error(&header, status) == 0x03)
    PASS();
  else
    FAIL("not answered with malformed request");
  free(mem);
}

static void test_unregister_malformed(void) {
  uint8_t long_alias[BIP377_HEADER_LEN + 1 + 33];
  memcpy(long_alias, UNREGISTER_REQUEST, BIP377_HEADER_LEN);
  long_alias[BIP377_HEADER_LEN] = 33;
  memset(long_alias + BIP377_HEADER_LEN + 1, 'a', 33);
  expect_malformed("an Unregister Descriptor request without its alias "
                   "answers malformed request",
                   UNREGISTER_REQUEST, BIP377_HEADER_LEN);
  expect_malformed("an Unregister Descriptor request with a 33-byte alias "
                   "answers malformed request",
                   long_alias, sizeof(long_alias));
}

static void test_unregister_response(void) {
  bip377_response response;
  uint8_t encoded[sizeof(UNREGISTER_RESPONSE)];
  size_t encoded_len = 0;
  memset(&response, 0, sizeof(response));
  response.id[1] = 0x01;
  response.message_type = BIP377_MESSAGE_UNREGISTER_DESCRIPTOR;
  response.body.unregistered.descriptor_alias = "main";
  TEST("the Unregister Descriptor ok response echoes the alias");
  if (bip377_response_encode(&response, encoded, sizeof(encoded),
                             &encoded_len) == BIP377_OK &&
      encoded_len == sizeof(UNREGISTER_RESPONSE) &&
      memcmp(encoded, UNREGISTER_RESPONSE, encoded_len) == 0)
    PASS();
  else
    FAIL("encoding differs from the vector");
}

/* BIP-377 test vectors: get_sp_descriptor_request_testnet and
 * invalid_get_sp_descriptor_scan_key_path */
static const uint8_t SP_DESCRIPTOR_REQUEST[] = {
    0x42, 0x49, 0x50, 0x33, 0x37, 0x37, 0x01, 0x08, 0x00, 0x01, 0x03, 0x80,
    0x00, 0x01, 0x60, 0x80, 0x00, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00};
static const uint8_t SP_DESCRIPTOR_SCAN_KEY_REQUEST[] = {
    0x42, 0x49, 0x50, 0x33, 0x37, 0x37, 0x01, 0x08, 0x00,
    0x01, 0x04, 0x80, 0x00, 0x01, 0x60, 0x80, 0x00, 0x00,
    0x01, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01};

static void test_sp_descriptor_request(void) {
  static const uint32_t account[] = {0x80000160, 0x80000001, 0x80000000};
  const bip377_request *request = NULL;
  void *mem = NULL;
  TEST("a Get SP Descriptor request decodes to its account path");
  if (decode_request(SP_DESCRIPTOR_REQUEST, sizeof(SP_DESCRIPTOR_REQUEST), &mem,
                     &request) == BIP377_OK &&
      request->message_type == 0x08 &&
      request->body.get_sp_descriptor.account_path.len == 3 &&
      memcmp(request->body.get_sp_descriptor.account_path.ptr, account,
             sizeof(account)) == 0)
    PASS();
  else
    FAIL("request differs");
  free(mem);
  expect_malformed("a Get SP Descriptor request for the scan key path answers "
                   "malformed request",
                   SP_DESCRIPTOR_SCAN_KEY_REQUEST,
                   sizeof(SP_DESCRIPTOR_SCAN_KEY_REQUEST));
}

static void expect_decode_error(const char *name, uint8_t version, int status,
                                uint8_t expected) {
  bip377_header header = {.version = version};
  TEST(name);
  if (bip_flow_decode_error(&header, status) == expected)
    PASS();
  else
    FAIL("unexpected error code");
}

static void test_decode_error(void) {
  expect_decode_error("version 0 answers unsupported protocol version", 0x00,
                      BIP377_ERR_TRUNCATED, 0x02);
  expect_decode_error("version 1 answers malformed request", 0x01,
                      BIP377_ERR_TRUNCATED, 0x03);
  expect_decode_error("a newer version answers malformed request", 0x02,
                      BIP377_ERR_TRUNCATED, 0x03);
  expect_decode_error("an unknown FORM answers unsupported descriptor form",
                      0x01, BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM, 0x06);
  expect_decode_error("an unknown FORM of version 0 answers unsupported "
                      "protocol version",
                      0x00, BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM, 0x02);
}

int main(void) {
  printf("BIP flow request header tests\n");
  printf("=============================\n\n");

  test_read_header();
  test_decode_error();
  test_unregister_request();
  test_unregister_malformed();
  test_unregister_response();
  test_sp_descriptor_request();

  printf("\nResults: %d failed\n", tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
