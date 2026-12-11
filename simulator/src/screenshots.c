/* Renders the main pages to PNG files, for UI review and the site, and lists them in index.json. Run by scripts/screenshots.sh once per board. Uses a public BIP39 test mnemonic on testnet and an invented PSBT, and signs nothing. */

#include "core/crypto_init.h"
#include "core/key.h"
#include "core/registry.h"
#include "core/storage.h"
#include "core/wallet.h"
#include "esp_lvgl_port.h"
#include "pages/home/addresses.h"
#include "pages/home/advanced_tools.h"
#include "pages/home/backup/backup_menu.h"
#include "pages/home/home.h"
#include "pages/home/public_key.h"
#include "pages/load_mnemonic/load_menu.h"
#include "pages/login/about.h"
#include "pages/login/login.h"
#include "pages/login/login_settings.h"
#include "pages/new_mnemonic/new_mnemonic_menu.h"
#include "pages/scan/scan.h"
#include "pages/scan/scan_internal.h"
#include "pages/settings/wallet_settings.h"
#include "sim_flash.h"
#include "sim_nvs.h"
#include "sim_pmic.h"
#include "sim_sdcard.h"
#include "src/libs/lodepng/lodepng.h"
#include "ui/theme.h"
#include "ui/theme_widgets.h"
#include <bsp/pmic.h>
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_psbt.h>
#include <wally_script.h>
#include <wally_transaction.h>

#define CHECK(ok)                                                              \
  do {                                                                         \
    if (!(ok)) {                                                               \
      fprintf(stderr, "screenshots: line %d: %s\n", __LINE__, #ok);            \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

#define PAGE(page, name)                                                       \
  do {                                                                         \
    page##_page_create(screen, noop);                                          \
    page##_page_show();                                                        \
    capture(name);                                                             \
    page##_page_destroy();                                                     \
  } while (0)

static const char *out_dir;
static FILE *manifest;
static int frames;

static void noop(void) {}

static void flush(lv_display_t *display, const lv_area_t *area,
                  uint8_t *pixels) {
  (void)area;
  (void)pixels;
  lv_display_flush_ready(display);
}

/* No tick source is installed, so time only moves here: one-shot timers and deferred work run without sleeping and every run renders the same frames. */
static void run_timers(uint32_t ms) {
  for (uint32_t elapsed = 0; elapsed < ms; elapsed += 10) {
    lv_tick_inc(10);
    lv_timer_handler();
  }
}

static void capture(const char *name) {
  run_timers(200);
  lv_refr_now(NULL);
  const lv_draw_buf_t *buf = lv_display_get_buf_active(NULL);
  uint32_t w = buf->header.w, h = buf->header.h;
  uint8_t *rgb = malloc((size_t)w * h * 3), *out = rgb;
  CHECK(rgb);
  for (uint32_t y = 0; y < h; y++) {
    const uint16_t *row =
        (const uint16_t *)(buf->data + (size_t)y * buf->header.stride);
    for (uint32_t x = 0; x < w; x++) {
      *out++ = (row[x] >> 11) * 255 / 31;
      *out++ = ((row[x] >> 5) & 63) * 255 / 63;
      *out++ = (row[x] & 31) * 255 / 31;
    }
  }
  unsigned char *png = NULL;
  size_t png_len = 0;
  char path[1024];
  snprintf(path, sizeof(path), "%s/%s.png", out_dir, name);
  FILE *file = fopen(path, "wb");
  CHECK(file && lodepng_encode24(&png, &png_len, rgb, w, h) == 0);
  CHECK(fwrite(png, 1, png_len, file) == png_len && fclose(file) == 0);
  fprintf(manifest, "%s\"%s\"", frames++ ? "," : "", name);
  lv_free(png);
  free(rgb);
}

static lv_obj_t *find_button(lv_obj_t *root, const char *text) {
  if (lv_obj_has_flag(root, LV_OBJ_FLAG_HIDDEN))
    return NULL;
  if (lv_obj_check_type(root, &lv_label_class) &&
      !strcmp(lv_label_get_text(root), text))
    return lv_obj_get_parent(root);
  for (uint32_t i = 0; i < lv_obj_get_child_count(root); i++) {
    lv_obj_t *found = find_button(lv_obj_get_child(root, i), text);
    if (found)
      return found;
  }
  return NULL;
}

static void click(const char *text) {
  lv_obj_t *button = find_button(lv_screen_active(), text);
  CHECK(button);
  lv_obj_send_event(button, LV_EVENT_CLICKED, NULL);
}

typedef struct {
  unsigned char pub_key[EC_PUBLIC_KEY_LEN];
  uint32_t path[5];
  unsigned char script[WALLY_SCRIPTPUBKEY_P2WPKH_LEN];
} own_address_t;

static own_address_t own_address(uint32_t chain, uint32_t index) {
  const uint32_t h = BIP32_INITIAL_HARDENED_CHILD;
  own_address_t own = {.path = {h + 84, h + 1, h, chain, index}};
  char path[32];
  struct ext_key *key = NULL;
  size_t written = 0;
  snprintf(path, sizeof(path), "m/84'/1'/0'/%u/%u", chain, index);
  CHECK(key_get_derived_key(path, &key));
  memcpy(own.pub_key, key->pub_key, sizeof(own.pub_key));
  bip32_key_free(key);
  CHECK(wally_witness_program_from_bytes(
            own.pub_key, sizeof(own.pub_key), WALLY_SCRIPT_HASH160, own.script,
            sizeof(own.script), &written) == WALLY_OK);
  return own;
}

/* Three inputs paying two spends, a self-transfer and change. Each input carries its previous transaction, as wallets supply it, so the review can prove the fee. The spends go to the BIP173 and BIP350 test vector addresses. */
static char *make_psbt(void) {
  enum { INPUTS = 3, SPENDS = 2, OWNED = 2 };
  static const uint64_t input_sats[INPUTS] = {2500000, 1180000, 640000};
  static const struct {
    const char *address;
    uint64_t sats;
  } spends[SPENDS] = {
      {"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", 1500000},
      {"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
       750000},
  };
  static const uint64_t owned_sats[OWNED] = {1000000, 1068260};
  const own_address_t owned[OWNED] = {own_address(0, 5), own_address(1, 2)};
  own_address_t inputs[INPUTS];
  struct wally_tx *funding[INPUTS] = {NULL};
  unsigned char fingerprint[BIP32_KEY_FINGERPRINT_LEN];
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  char *base64 = NULL;

  CHECK(key_get_fingerprint(fingerprint));
  CHECK(wally_tx_init_alloc(2, 0, INPUTS, SPENDS + OWNED, &tx) == WALLY_OK);
  for (uint32_t i = 0; i < INPUTS; i++) {
    unsigned char txid[WALLY_TXHASH_LEN];
    memset(txid, 0x11 * (i + 1), sizeof(txid));
    inputs[i] = own_address(0, i);
    CHECK(wally_tx_init_alloc(2, 0, 1, 1, &funding[i]) == WALLY_OK);
    CHECK(wally_tx_add_raw_input(funding[i], txid, sizeof(txid), 0, 0xffffffff,
                                 NULL, 0, NULL, 0) == WALLY_OK);
    CHECK(wally_tx_add_raw_output(funding[i], input_sats[i], inputs[i].script,
                                  sizeof(inputs[i].script), 0) == WALLY_OK);
    CHECK(wally_tx_get_txid(funding[i], txid, sizeof(txid)) == WALLY_OK);
    CHECK(wally_tx_add_raw_input(tx, txid, sizeof(txid), 0, 0xfffffffd, NULL, 0,
                                 NULL, 0) == WALLY_OK);
  }
  for (size_t i = 0; i < SPENDS; i++) {
    unsigned char script[WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN];
    size_t len = 0;
    CHECK(wally_addr_segwit_to_bytes(spends[i].address, "tb", 0, script,
                                     sizeof(script), &len) == WALLY_OK);
    CHECK(wally_tx_add_raw_output(tx, spends[i].sats, script, len, 0) ==
          WALLY_OK);
  }
  for (size_t i = 0; i < OWNED; i++)
    CHECK(wally_tx_add_raw_output(tx, owned_sats[i], owned[i].script,
                                  sizeof(owned[i].script), 0) == WALLY_OK);

  CHECK(wally_psbt_init_alloc(0, INPUTS, SPENDS + OWNED, 0, 0, &psbt) ==
        WALLY_OK);
  CHECK(wally_psbt_set_global_tx(psbt, tx) == WALLY_OK);
  for (uint32_t i = 0; i < INPUTS; i++) {
    CHECK(wally_psbt_input_set_utxo(&psbt->inputs[i], funding[i]) == WALLY_OK);
    CHECK(wally_psbt_add_input_keypath(
              psbt, i, inputs[i].pub_key, sizeof(inputs[i].pub_key),
              fingerprint, sizeof(fingerprint), inputs[i].path, 5) == WALLY_OK);
    wally_tx_free(funding[i]);
  }
  for (uint32_t i = 0; i < OWNED; i++)
    CHECK(wally_psbt_add_output_keypath(
              psbt, SPENDS + i, owned[i].pub_key, sizeof(owned[i].pub_key),
              fingerprint, sizeof(fingerprint), owned[i].path, 5) == WALLY_OK);
  CHECK(wally_psbt_to_base64(psbt, 0, &base64) == WALLY_OK);
  wally_psbt_free(psbt);
  wally_tx_free(tx);
  return base64;
}

static void set_data_dir(void (*set)(const char *), const char *root,
                         const char *name) {
  char path[1024];
  snprintf(path, sizeof(path), "%s/%s", root, name);
  set(path);
}

int main(int argc, char *argv[]) {
  if (argc != 7) {
    fprintf(stderr,
            "usage: %s <width> <height> <pmic> <can_power_off> <data_dir> "
            "<out_dir>\n  pmic and can_power_off as boards.json has them; "
            "data_dir must be a fresh directory\n",
            argv[0]);
    return 2;
  }
  int width = atoi(argv[1]), height = atoi(argv[2]);
  CHECK(width > 0 && height > 0);
  sim_pmic_set_board(argv[3], !strcmp(argv[4], "True"));
  set_data_dir(sim_nvs_set_data_dir, argv[5], "nvs");
  set_data_dir(sim_flash_set_data_dir, argv[5], "spiffs");
  set_data_dir(sim_sdcard_set_data_dir, argv[5], "sdcard");
  out_dir = argv[6];
  char path[1024];
  snprintf(path, sizeof(path), "%s/index.json", out_dir);
  manifest = fopen(path, "w");
  CHECK(manifest);
  fprintf(manifest, "{\"width\":%d,\"height\":%d,\"pages\":[", width, height);

  CHECK(crypto_init());
  CHECK(storage_init() == ESP_OK);
  lv_init();
  lv_display_t *display = lv_display_create(width, height);
  CHECK(display);
  size_t frame_size = (size_t)width * height * 2;
  void *frame = malloc(frame_size);
  CHECK(frame);
  lv_display_set_buffers(display, frame, NULL, frame_size,
                         LV_DISPLAY_RENDER_MODE_DIRECT);
  lv_display_set_flush_cb(display, flush);
  CHECK(lvgl_port_lock(0));
  theme_init();
  lv_obj_t *screen = lv_screen_active();
  theme_apply_screen(screen);
  bsp_pmic_init();

  login_page_create(screen);
  login_page_show();
  capture("login");
  login_page_hide();
  PAGE(about, "about");
  PAGE(login_settings, "settings");
  PAGE(new_mnemonic_menu, "new-mnemonic");
  PAGE(load_menu, "load-mnemonic");

  CHECK(key_load_from_mnemonic("abandon abandon abandon abandon abandon "
                               "abandon abandon abandon abandon abandon "
                               "abandon about",
                               NULL, true));
  CHECK(wallet_init(WALLET_NETWORK_TESTNET));
  registry_init(true);
  home_page_create(screen);
  home_page_show();
  capture("home");
  home_page_hide();
  PAGE(wallet_settings, "wallet-settings");
  PAGE(backup_menu, "backup");
  PAGE(advanced_tools, "advanced-tools");
  PAGE(addresses, "addresses");

  public_key_page_create(screen, noop);
  public_key_page_show();
  capture("public-key");
  click("Show XPUB");
  capture("public-key-xpub");
  click("OK");
  public_key_page_destroy();

  char *psbt = make_psbt();
  scan_load_content(screen, (const uint8_t *)psbt, strlen(psbt), NULL, NULL,
                    noop, NULL);
  wally_free_string(psbt);
  for (int i = 0; i < 100 && !scan_ctx.info_container; i++)
    run_timers(100);
  lv_obj_t *review = scan_ctx.info_container;
  CHECK(review);
  capture("psbt-review");
  lv_obj_update_layout(review);
  if (lv_obj_get_scroll_bottom(review) > 0) {
    lv_obj_scroll_by(review, 0, -lv_obj_get_scroll_bottom(review), LV_ANIM_OFF);
    capture("psbt-review-end");
  }
  CHECK(fputs("]}\n", manifest) >= 0 && fclose(manifest) == 0);
  return 0;
}
