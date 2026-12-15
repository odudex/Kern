#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wally_address.h>
#include <wally_core.h>
#include <wally_descriptor.h>

#include "core/descriptor_checksum.h"
#include "core/registry.h"
#include "core/wallet.h"

static int tests_passed = 0;
static int tests_failed = 0;

void registry_stub_reset_storage_counters(void);
int registry_stub_storage_save_calls(void);
int registry_stub_storage_delete_calls(void);
int registry_stub_storage_list_calls(void);
int registry_stub_storage_load_calls(void);

#define TEST(name) printf("Testing: %s... ", name)
#define PASS()                                                                 \
  do {                                                                         \
    printf("PASS\n");                                                          \
    tests_passed++;                                                            \
  } while (0)
#define FAIL(msg)                                                              \
  do {                                                                         \
    printf("FAIL: %s\n", msg);                                                 \
    tests_failed++;                                                            \
  } while (0)

/* Account-level xpubs from the standard BIP39 test mnemonic "abandon...about".
 * key_get_fingerprint stub returns {0x00,0x00,0x00,0x00}, so descriptors
 * with origin fingerprint 00000000 match our wallet. */
#define XPUB_84                                                                \
  "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvP"               \
  "EbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"
#define XPUB_86                                                                \
  "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWc"                \
  "LteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"

#define DESC_WPKH "wpkh([00000000/84'/0'/0']" XPUB_84 "/<0;1>/*)#d9qwe873"

static bool session_has_duplicate(const char *descriptor_str, char *id,
                                  size_t id_size) {
  struct wally_descriptor *desc = NULL;
  bool found = wallet_descriptor_parse(descriptor_str, NULL,
                                       WALLY_NETWORK_BITCOIN_MAINNET,
                                       &desc) == WALLY_OK &&
               registry_session_has_duplicate_scripts(desc, id, id_size);
  wally_descriptor_free(desc);
  return found;
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  printf("=== registry_add_from_string parse tests ===\n\n");

  /* --- Group 1: wpkh multipath --- */
  printf("--- Group 1: wpkh multipath ---\n");
  {
    registry_clear();
    bool ok = registry_add_from_string(
        "wpkh_test", "wpkh([00000000/84'/0'/0']" XPUB_84 "/<0;1>/*)#d9qwe873",
        STORAGE_FLASH, false);

    TEST("wpkh: add returns true");
    if (ok) {
      PASS();
    } else {
      FAIL("returned false");
    }

    TEST("wpkh: count == 1");
    if (registry_count() == 1) {
      PASS();
    } else {
      FAIL("wrong count");
    }

    const registry_entry_t *e = registry_find_by_id("wpkh_test");
    TEST("wpkh: entry found");
    if (e) {
      PASS();
    } else {
      FAIL("entry not found");
      goto skip_wpkh;
    }

    TEST("wpkh: my_key_index == 0");
    if (e->my_key_index == 0) {
      PASS();
    } else {
      FAIL("wrong key index");
    }

    TEST("wpkh: num_paths == 2");
    if (e->num_paths == 2) {
      PASS();
    } else {
      FAIL("wrong num_paths");
    }

    TEST("wpkh: origin depth == 3");
    if (e->origin_path_len == 3) {
      PASS();
    } else {
      FAIL("wrong depth");
    }

    TEST("wpkh: origin path[0] == 84'");
    if (e->origin_path[0] == 0x80000054u) {
      PASS();
    } else {
      FAIL("wrong path[0]");
    }

    TEST("wpkh: origin path[1] == 0'");
    if (e->origin_path[1] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[1]");
    }

    TEST("wpkh: origin path[2] == 0'");
    if (e->origin_path[2] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[2]");
    }

  skip_wpkh:;
  }

  /* --- Group 2: wsh(sortedmulti) --- */
  printf("\n--- Group 2: wsh(sortedmulti) ---\n");
  {
    registry_clear();
    bool ok = registry_add_from_string("sm_test",
                                       "wsh(sortedmulti(2,"
                                       "[00000000/48'/0'/0'/2']" XPUB_84 "/0/*,"
                                       "[11111111/48'/0'/0'/2']" XPUB_86 "/0/*"
                                       "))#6nfc46dh",
                                       STORAGE_FLASH, false);

    TEST("sortedmulti: add returns true");
    if (ok) {
      PASS();
    } else {
      FAIL("returned false");
    }

    TEST("sortedmulti: count == 1");
    if (registry_count() == 1) {
      PASS();
    } else {
      FAIL("wrong count");
    }

    const registry_entry_t *e = registry_find_by_id("sm_test");
    TEST("sortedmulti: entry found");
    if (e) {
      PASS();
    } else {
      FAIL("entry not found");
      goto skip_sm;
    }

    TEST("sortedmulti: my_key_index == 0");
    if (e->my_key_index == 0) {
      PASS();
    } else {
      FAIL("wrong key index");
    }

    TEST("sortedmulti: num_paths == 1");
    if (e->num_paths == 1) {
      PASS();
    } else {
      FAIL("wrong num_paths");
    }

    TEST("sortedmulti: origin depth == 4");
    if (e->origin_path_len == 4) {
      PASS();
    } else {
      FAIL("wrong depth");
    }

    TEST("sortedmulti: origin path[0] == 48'");
    if (e->origin_path[0] == 0x80000030u) {
      PASS();
    } else {
      FAIL("wrong path[0]");
    }

    TEST("sortedmulti: origin path[1] == 0'");
    if (e->origin_path[1] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[1]");
    }

    TEST("sortedmulti: origin path[2] == 0'");
    if (e->origin_path[2] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[2]");
    }

    TEST("sortedmulti: origin path[3] == 2'");
    if (e->origin_path[3] == 0x80000002u) {
      PASS();
    } else {
      FAIL("wrong path[3]");
    }

  skip_sm:;
  }

  /* --- Group 3: tr (taproot, multipath) --- */
  printf("\n--- Group 3: tr (taproot, multipath) ---\n");
  {
    registry_clear();
    bool ok = registry_add_from_string(
        "tr_test", "tr([00000000/86'/0'/0']" XPUB_86 "/<0;1>/*)#wpff3yhl",
        STORAGE_FLASH, false);

    TEST("tr: add returns true");
    if (ok) {
      PASS();
    } else {
      FAIL("returned false");
    }

    TEST("tr: count == 1");
    if (registry_count() == 1) {
      PASS();
    } else {
      FAIL("wrong count");
    }

    const registry_entry_t *e = registry_find_by_id("tr_test");
    TEST("tr: entry found");
    if (e) {
      PASS();
    } else {
      FAIL("entry not found");
      goto skip_tr;
    }

    TEST("tr: my_key_index == 0");
    if (e->my_key_index == 0) {
      PASS();
    } else {
      FAIL("wrong key index");
    }

    TEST("tr: num_paths == 2");
    if (e->num_paths == 2) {
      PASS();
    } else {
      FAIL("wrong num_paths");
    }

    TEST("tr: origin depth == 3");
    if (e->origin_path_len == 3) {
      PASS();
    } else {
      FAIL("wrong depth");
    }

    TEST("tr: origin path[0] == 86'");
    if (e->origin_path[0] == 0x80000056u) {
      PASS();
    } else {
      FAIL("wrong path[0]");
    }

    TEST("tr: origin path[1] == 0'");
    if (e->origin_path[1] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[1]");
    }

    TEST("tr: origin path[2] == 0'");
    if (e->origin_path[2] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[2]");
    }

  skip_tr:;
  }

  /* --- Group 4: wsh(miniscript) --- */
  printf("\n--- Group 4: wsh(miniscript) ---\n");
  {
    registry_clear();
    bool ok = registry_add_from_string(
        "ms_test",
        "wsh(and_v(v:pk([00000000/84'/0'/0']" XPUB_84 "/0/*),"
        "pk([11111111/84'/0'/0']" XPUB_86 "/0/*)))#drgmlfhn",
        STORAGE_FLASH, false);

    TEST("miniscript: add returns true");
    if (ok) {
      PASS();
    } else {
      FAIL("returned false");
    }

    TEST("miniscript: count == 1");
    if (registry_count() == 1) {
      PASS();
    } else {
      FAIL("wrong count");
    }

    const registry_entry_t *e = registry_find_by_id("ms_test");
    TEST("miniscript: entry found");
    if (e) {
      PASS();
    } else {
      FAIL("entry not found");
      goto skip_ms;
    }

    TEST("miniscript: my_key_index == 0");
    if (e->my_key_index == 0) {
      PASS();
    } else {
      FAIL("wrong key index");
    }

    TEST("miniscript: num_paths == 1");
    if (e->num_paths == 1) {
      PASS();
    } else {
      FAIL("wrong num_paths");
    }

    TEST("miniscript: origin depth == 3");
    if (e->origin_path_len == 3) {
      PASS();
    } else {
      FAIL("wrong depth");
    }

    TEST("miniscript: origin path[0] == 84'");
    if (e->origin_path[0] == 0x80000054u) {
      PASS();
    } else {
      FAIL("wrong path[0]");
    }

    TEST("miniscript: origin path[1] == 0'");
    if (e->origin_path[1] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[1]");
    }

    TEST("miniscript: origin path[2] == 0'");
    if (e->origin_path[2] == 0x80000000u) {
      PASS();
    } else {
      FAIL("wrong path[2]");
    }

  skip_ms:;
  }

  /* --- Group 5: negative: fingerprint not found --- */
  printf("\n--- Group 5: negative: fingerprint not found ---\n");
  {
    registry_clear();
    bool ok = registry_add_from_string(
        "no_match", "wpkh([11111111/84'/0'/0']" XPUB_84 "/0/*)#cmnyxe9f",
        STORAGE_FLASH, false);

    TEST("no match: returns false");
    if (!ok) {
      PASS();
    } else {
      FAIL("should have returned false");
    }

    TEST("no match: count == 0");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("count should be 0");
    }
  }

  /* --- Group 6: negative: malformed checksum --- */
  printf("\n--- Group 6: negative: malformed checksum ---\n");
  {
    registry_clear();
    /* d9qwe873 is the correct checksum for the wpkh descriptor; flipping
     * one character must cause libwally to reject the descriptor. */
    bool ok = registry_add_from_string(
        "bad_cksum", "wpkh([00000000/84'/0'/0']" XPUB_84 "/<0;1>/*)#d9qwe874",
        STORAGE_FLASH, false);

    TEST("bad checksum: returns false");
    if (!ok) {
      PASS();
    } else {
      FAIL("should have rejected bad checksum");
    }

    TEST("bad checksum: count == 0");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("count should be 0");
    }
  }

  /* --- Group 7: negative: truncated descriptor --- */
  printf("\n--- Group 7: negative: truncated descriptor ---\n");
  {
    registry_clear();
    /* Cut mid-key — libwally will reject. */
    bool ok = registry_add_from_string(
        "trunc", "wpkh([00000000/84'/0'/0']xpub6CatWdiZiodmU", STORAGE_FLASH,
        false);

    TEST("truncated: returns false");
    if (!ok) {
      PASS();
    } else {
      FAIL("should have rejected truncated descriptor");
    }

    TEST("truncated: count == 0");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("count should be 0");
    }
  }

  /* --- Group 8: negative: empty / NULL descriptor --- */
  printf("\n--- Group 8: negative: empty / NULL descriptor ---\n");
  {
    registry_clear();
    bool ok_empty = registry_add_from_string("empty", "", STORAGE_FLASH, false);

    TEST("empty desc: returns false");
    if (!ok_empty) {
      PASS();
    } else {
      FAIL("should have rejected empty descriptor");
    }

    bool ok_null = registry_add_from_string("null", NULL, STORAGE_FLASH, false);

    TEST("null desc: returns false");
    if (!ok_null) {
      PASS();
    } else {
      FAIL("should have rejected NULL descriptor");
    }

    TEST("empty/null: count == 0");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("count should be 0");
    }
  }

  /* --- Group 9: negative: oversize origin path --- */
  printf("\n--- Group 9: negative: oversize origin path ---\n");
  {
    registry_clear();
    /* Origin depth 7 (84'/0'/0'/0'/0'/0'/0') > MAX_KEYPATH_ORIGIN_DEPTH (6).
     * Even if libwally accepts the BIP32 string, registry parsing must
     * reject the oversize origin. */
    bool ok = registry_add_from_string(
        "oversize", "wpkh([00000000/84'/0'/0'/0'/0'/0'/0']" XPUB_84 "/0/*)",
        STORAGE_FLASH, false);

    TEST("oversize origin: returns false");
    if (!ok) {
      PASS();
    } else {
      FAIL("should have rejected oversize origin path");
    }

    TEST("oversize origin: count == 0");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("count should be 0");
    }
  }

  /* --- Group 10: long id is truncated (REGISTRY_ID_MAX_LEN-1) --- */
  printf("\n--- Group 10: long id truncation ---\n");
  {
    registry_clear();
    const char *desc = DESC_WPKH;
    /* 32-char id + extra; should be truncated to REGISTRY_ID_MAX_LEN-1 and
     * still succeed without buffer overflow. */
    const char *long_id = "abcdefghij_abcdefghij_abcdefghij_overflow_tail";

    TEST("long id: add returns true");
    if (registry_add_from_string(long_id, desc, STORAGE_FLASH, false)) {
      PASS();
    } else {
      FAIL("long id add failed");
    }

    TEST("long id: count == 1");
    if (registry_count() == 1) {
      PASS();
    } else {
      FAIL("count != 1");
    }
  }

  /* --- Group 11: registry_init scans storage for BIP138 backups --- */
  printf("\n--- Group 11: registry_init scans descriptor storage ---\n");
  {
    registry_clear();
    registry_add_from_string("session", DESC_WPKH, STORAGE_FLASH, false);
    registry_stub_reset_storage_counters();

    registry_init(false);

    TEST("registry_init: clears session entries");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("session entries were not cleared");
    }

    TEST("registry_init: lists flash descriptor storage");
    if (registry_stub_storage_list_calls() == 1 &&
        registry_stub_storage_load_calls() == 0) {
      PASS();
    } else {
      FAIL("storage was not scanned");
    }
  }

  /* --- Group 12: session duplicate check is in-memory --- */
  printf("\n--- Group 12: session duplicate detection ---\n");
  {
    registry_clear();
    registry_add_from_string("session", DESC_WPKH, STORAGE_FLASH, false);

    char duplicate_id[REGISTRY_ID_MAX_LEN];
    bool duplicate =
        session_has_duplicate(DESC_WPKH, duplicate_id, sizeof(duplicate_id));

    TEST("session duplicate: found in RAM");
    if (duplicate) {
      PASS();
    } else {
      FAIL("duplicate not found");
    }

    TEST("session duplicate: returns matching id");
    if (strcmp(duplicate_id, "session") == 0) {
      PASS();
    } else {
      FAIL("wrong duplicate id");
    }

    duplicate_id[0] = '\0';
    duplicate =
        session_has_duplicate("wpkh([00000000/84'/0'/0']" XPUB_84 "/<0;1>/*)",
                              duplicate_id, sizeof(duplicate_id));

    TEST("session duplicate: checksum match ignores checksum serialization");
    if (duplicate && strcmp(duplicate_id, "session") == 0) {
      PASS();
    } else {
      FAIL("checksum duplicate not found");
    }

    duplicate_id[0] = '\0';
    duplicate =
        session_has_duplicate("wpkh([00000000/84h/0h/0h]" XPUB_84 "/<0;1>/*)",
                              duplicate_id, sizeof(duplicate_id));

    TEST("session duplicate: checksum match ignores h/apostrophe path style");
    if (duplicate && strcmp(duplicate_id, "session") == 0) {
      PASS();
    } else {
      FAIL("h-style duplicate not found");
    }

    /* Spellings of one wallet that the text checksum told apart. */
    TEST("session duplicate: uppercase fingerprint");
    if (session_has_duplicate("wpkh([00000000/84'/0'/0']" XPUB_84 "/<0;1>/*)",
                              NULL, 0) &&
        registry_add_from_string(
            "ms",
            "wsh(sortedmulti(2,[00000000/48'/0'/0'/2']" XPUB_84
            "/<0;1>/*,[AABBCCDD/48'/0'/0'/2']" XPUB_86 "/<0;1>/*))",
            STORAGE_FLASH, false) &&
        session_has_duplicate(
            "wsh(sortedmulti(2,[00000000/48'/0'/0'/2']" XPUB_84
            "/<0;1>/*,[aabbccdd/48'/0'/0'/2']" XPUB_86 "/<0;1>/*))",
            duplicate_id, sizeof(duplicate_id)) &&
        strcmp(duplicate_id, "ms") == 0) {
      PASS();
    } else {
      FAIL("uppercase fingerprint duplicate not found");
    }

    TEST("session duplicate: sortedmulti keys in another order");
    if (session_has_duplicate(
            "wsh(sortedmulti(2,[aabbccdd/48'/0'/0'/2']" XPUB_86
            "/<0;1>/*,[00000000/48'/0'/0'/2']" XPUB_84 "/<0;1>/*))",
            duplicate_id, sizeof(duplicate_id)) &&
        strcmp(duplicate_id, "ms") == 0) {
      PASS();
    } else {
      FAIL("reordered sortedmulti duplicate not found");
    }

    TEST("session duplicate: key written without its origin");
    if (session_has_duplicate("wpkh(" XPUB_84 "/<0;1>/*)", duplicate_id,
                              sizeof(duplicate_id)) &&
        strcmp(duplicate_id, "session") == 0) {
      PASS();
    } else {
      FAIL("origin-less duplicate not found");
    }

    TEST("session duplicate: swapped receive and change is another wallet");
    if (!session_has_duplicate("wpkh([00000000/84'/0'/0']" XPUB_84 "/<1;0>/*)",
                               NULL, 0)) {
      PASS();
    } else {
      FAIL("<1;0> should not match <0;1>");
    }
  }

  /* --- Group 13: removing a session descriptor does not delete storage --- */
  printf("\n--- Group 13: session removal is RAM-only ---\n");
  {
    registry_clear();
    registry_stub_reset_storage_counters();
    registry_add_from_string("session", DESC_WPKH, STORAGE_FLASH, false);

    TEST("session remove: returns true");
    if (registry_remove_at(0)) {
      PASS();
    } else {
      FAIL("remove failed");
    }

    TEST("session remove: does not delete descriptor file");
    if (registry_stub_storage_delete_calls() == 0) {
      PASS();
    } else {
      FAIL("storage delete was called");
    }
  }

  /* --- Group 14: explicit persist path still writes storage --- */
  printf("\n--- Group 14: explicit persist still saves descriptor ---\n");
  {
    registry_clear();
    registry_stub_reset_storage_counters();

    TEST("persist add: returns true");
    if (registry_add_from_string("persisted", DESC_WPKH, STORAGE_FLASH, true)) {
      PASS();
    } else {
      FAIL("persist add failed");
    }

    TEST("persist add: writes descriptor storage");
    if (registry_stub_storage_save_calls() == 1) {
      PASS();
    } else {
      FAIL("storage save was not called once");
    }
  }

  /* --- Group 15: uppercase 'H' hardened marker is rejected --- */
  printf("\n--- Group 15: uppercase 'H' hardened marker is rejected ---\n");
  {
    TEST("helper: detects '/0H/' as hardened marker");
    if (descriptor_text_has_uppercase_hardened("[abcd1234/84H/0H/0H]")) {
      PASS();
    } else {
      FAIL("uppercase H not detected");
    }

    TEST("helper: detects 'H' in derivation suffix '/<0H;1>/*'");
    if (descriptor_text_has_uppercase_hardened("xpub.../<0H;1>/*")) {
      PASS();
    } else {
      FAIL("H in multipath not detected");
    }

    TEST("helper: ignores lowercase 'h' hardened");
    if (!descriptor_text_has_uppercase_hardened("[abcd1234/84h/0h/0h]")) {
      PASS();
    } else {
      FAIL("h misclassified as uppercase");
    }

    TEST("helper: ignores apostrophe hardened");
    if (!descriptor_text_has_uppercase_hardened("[abcd1234/84'/0'/0']")) {
      PASS();
    } else {
      FAIL("apostrophe misclassified");
    }

    TEST("helper: 'H' inside base58 xpub body is not a marker");
    /* XPUB_84 contains 'H' after letters (e.g. ...4RHwCD...), not after a
     * digit-run preceded by /<;, so the base58 H must not trigger. */
    if (!descriptor_text_has_uppercase_hardened(
            "wpkh([00000000/84h/0h/0h]" XPUB_84 "/<0;1>/*)")) {
      PASS();
    } else {
      FAIL("xpub H misclassified as hardened marker");
    }

    TEST("helper: NULL input returns false");
    if (!descriptor_text_has_uppercase_hardened(NULL)) {
      PASS();
    } else {
      FAIL("NULL not handled");
    }

    registry_clear();
    bool added = registry_add_from_string(
        "h_marker", "wpkh([00000000/84H/0H/0H]" XPUB_84 "/<0;1>/*)",
        STORAGE_FLASH, false);

    TEST("registry_add_from_string: rejects 'H'-marker descriptor");
    if (!added) {
      PASS();
    } else {
      FAIL("uppercase H descriptor was accepted");
    }

    TEST("registry_add_from_string: no entry added after H rejection");
    if (registry_count() == 0) {
      PASS();
    } else {
      FAIL("registry not empty after rejection");
    }
  }

  printf("\n=== Results: %d passed, %d failed ===\n", tests_passed,
         tests_failed);
  return tests_failed > 0 ? 1 : 0;
}
