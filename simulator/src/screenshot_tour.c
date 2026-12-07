#include "screenshot_tour.h"
#include "core/key.h"
#include "core/wallet.h"
#include "pages/home/addresses.h"
#include "pages/home/advanced_tools.h"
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
#include "src/draw/snapshot/lv_snapshot.h"
#include <SDL2/SDL.h>
#include <dirent.h>
#include <png.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <wally_core.h>
#include <wally_script.h>

static bool empty_dir(const char *path) {
  DIR *dir = path ? opendir(path) : NULL;
  if (!dir)
    return false;
  bool empty = true;
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
      empty = false;
      break;
    }
  }
  closedir(dir);
  return empty;
}

bool screenshot_tour_valid_dirs(const char *data, const char *output) {
  struct stat data_stat, output_stat;
  return data && strlen(data) < 480 && output &&
         stat(data, &data_stat) == 0 && stat(output, &output_stat) == 0 &&
         (data_stat.st_dev != output_stat.st_dev ||
          data_stat.st_ino != output_stat.st_ino) &&
         empty_dir(data) && empty_dir(output);
}

static bool frame(lv_obj_t *screen, const char *dir, const char *name) {
  char path[1024];
  int len = snprintf(path, sizeof(path), "%s/%s.png", dir, name);
  if (len < 0 || (size_t)len >= sizeof(path))
    return false;
  lv_obj_update_layout(screen);
  lv_draw_buf_t *buf = lv_snapshot_take(screen, LV_COLOR_FORMAT_ARGB8888);
  if (!buf)
    return false;
  png_image image = {0};
  image.version = PNG_IMAGE_VERSION;
  image.format = PNG_FORMAT_BGRA;
  image.width = lv_obj_get_width(screen);
  image.height = lv_obj_get_height(screen);
  bool ok = buf->header.w == image.width && buf->header.h == image.height &&
            png_image_write_to_file(&image, path, 0, buf->data,
                                    buf->header.stride, NULL);
  if (!ok)
    fprintf(stderr, "Screenshot %s: %s\n", name, image.message);
  png_image_free(&image);
  lv_draw_buf_destroy(buf);
  return ok;
}

static void noop(void) {}

static lv_obj_t *label(lv_obj_t *parent, const char *text) {
  if (lv_obj_has_flag(parent, LV_OBJ_FLAG_HIDDEN))
    return NULL;
  if (lv_obj_check_type(parent, &lv_label_class) &&
      !strcmp(lv_label_get_text(parent), text))
    return parent;
  for (uint32_t i = 0; i < lv_obj_get_child_count(parent); i++) {
    lv_obj_t *hit = label(lv_obj_get_child(parent, i), text);
    if (hit)
      return hit;
  }
  return NULL;
}

/* Public BIP39 test vector plus a fictional outpoint. Never use real wallet
 * data or produce a signature. Multiple outputs make the lower review content
 * reachable by scrolling, even on the tall panel. */
static char *make_psbt(void) {
  enum { OUTPUTS = 12 };
  struct ext_key *key = NULL;
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  struct wally_tx_output *utxo = NULL;
  const uint32_t h = BIP32_INITIAL_HARDENED_CHILD;
  uint32_t path[] = {h + 84, h + 1, h, 0, 0};
  unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
  unsigned char script[22], out[22] = {0, 20}, prevout[32] = {0xaa};
  size_t written = 0;
  char *result = NULL;

  if (!key_get_derived_key("m/84'/1'/0'/0/0", &key) ||
      !key_get_fingerprint(fp) ||
      wally_witness_program_from_bytes(key->pub_key, EC_PUBLIC_KEY_LEN,
                                       WALLY_SCRIPT_HASH160, script,
                                       sizeof(script), &written) != WALLY_OK ||
      written != sizeof(script) ||
      wally_tx_init_alloc(2, 1800000, 1, OUTPUTS, &tx) != WALLY_OK ||
      wally_tx_add_raw_input(tx, prevout, sizeof(prevout), 0, 0xfffffffd,
                            NULL, 0, NULL, 0) != WALLY_OK)
    goto done;

  for (size_t i = 0; i < OUTPUTS; i++) {
    memset(out + 2, i + 1, 20);
    if (wally_tx_add_raw_output(tx, 7500, out, sizeof(out), 0) != WALLY_OK)
      goto done;
  }

  if (wally_psbt_init_alloc(WALLY_PSBT_VERSION_0, 1, OUTPUTS, 0, 0, &psbt) != WALLY_OK ||
      wally_psbt_set_global_tx(psbt, tx) != WALLY_OK ||
      wally_tx_output_init_alloc(92000, script, sizeof(script), &utxo) != WALLY_OK ||
      wally_psbt_input_set_witness_utxo(&psbt->inputs[0], utxo) != WALLY_OK ||
      wally_psbt_add_input_keypath(psbt, 0, key->pub_key, EC_PUBLIC_KEY_LEN,
                                   fp, sizeof(fp), path, 5) != WALLY_OK)
    goto done;

  if (wally_psbt_to_base64(psbt, 0, &result) != WALLY_OK)
    result = NULL;

done:
  if (utxo)
    wally_tx_output_free(utxo);
  if (psbt)
    wally_psbt_free(psbt);
  if (tx)
    wally_tx_free(tx);
  if (key)
    bip32_key_free(key);
  return result;
}

bool screenshot_tour_run(lv_obj_t *screen, const char *output) {
  static const char mnemonic[] =
      "abandon abandon abandon abandon abandon abandon "
      "abandon abandon abandon abandon abandon about";
#define CAPTURE(name)                                                             \
  do {                                                                            \
    if (!frame(screen, output, name))                                              \
      return false;                                                               \
  } while (0)
#define PAGE(page, name)                                                          \
  do {                                                                            \
    page##_page_create(screen, noop);                                              \
    page##_page_show();                                                            \
    CAPTURE(name);                                                                 \
    page##_page_destroy();                                                         \
  } while (0)

  login_page_create(screen);
  login_page_show();
  CAPTURE("01-login");
  login_page_hide();
  PAGE(about, "02-about");
  PAGE(login_settings, "03-login-settings");
  PAGE(new_mnemonic_menu, "04-new-wallet-menu");
  PAGE(load_menu, "05-load-wallet-menu");

  if (!key_load_from_mnemonic(mnemonic, "", true) ||
      !wallet_init(WALLET_NETWORK_TESTNET))
    return false;
  home_page_create(screen);
  home_page_show();
  CAPTURE("06-home");
  home_page_hide();
  PAGE(advanced_tools, "07-advanced-tools");
  PAGE(wallet_settings, "08-wallet-settings");

  public_key_page_create(screen, noop);
  public_key_page_show();
  CAPTURE("09-public-key");
  lv_obj_t *show = label(screen, "Show XPUB");
  if (!show)
    return false;
  lv_obj_send_event(lv_obj_get_parent(show), LV_EVENT_CLICKED, NULL);
  CAPTURE("10-public-key-details");
  lv_obj_t *ok = label(screen, "OK");
  if (!ok)
    return false;
  lv_obj_send_event(lv_obj_get_parent(ok), LV_EVENT_CLICKED, NULL);
  public_key_page_destroy();
  PAGE(addresses, "11-addresses");

  char *psbt = make_psbt();
  if (!psbt)
    return false;
  scan_load_content(screen, (const uint8_t *)psbt, strlen(psbt), NULL,
                    NULL, noop, NULL);
  wally_free_string(psbt);
  // The production loader may defer processing to show a progress dialog.
  const uint64_t deadline = SDL_GetTicks64() + 3000;
  while (!scan_ctx.info_container && SDL_GetTicks64() < deadline) {
    lv_timer_handler();
    SDL_Delay(5);
  }
  lv_obj_t *review = scan_ctx.info_container;
  if (!review)
    return false;
  CAPTURE("12-psbt-review");
  lv_obj_scroll_to_y(review, lv_obj_get_scroll_bottom(review), LV_ANIM_OFF);
  if (lv_obj_get_scroll_y(review) <= 0)
    return false;
  CAPTURE("13-psbt-review-scrolled");
  scan_page_destroy();
  key_unload();
  return true;
#undef PAGE
#undef CAPTURE
}
