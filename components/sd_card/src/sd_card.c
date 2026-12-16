#include "sd_card.h"

#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/unistd.h>

#include "driver/sdmmc_host.h"
#include "esp_ldo_regulator.h"
#include "esp_log.h"
#include "esp_vfs_fat.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdmmc_cmd.h"

static const char *TAG = "sd_card";

static sdmmc_card_t *s_card = NULL;
static bool s_mounted = false;

/* Probe attempts on a (re)mount, and the settle delay between them. */
#define SD_CARD_MOUNT_ATTEMPTS 3
#define SD_CARD_RETRY_DELAY_MS 20

#define SD_CARD_HAS_CUSTOM_GPIO                                                \
  (CONFIG_SD_CLK_GPIO != -1 || CONFIG_SD_CMD_GPIO != -1 ||                     \
   CONFIG_SD_D0_GPIO != -1 || CONFIG_SD_D1_GPIO != -1 ||                       \
   CONFIG_SD_D2_GPIO != -1 || CONFIG_SD_D3_GPIO != -1)

static esp_err_t sd_card_enable_power(void) {
  static esp_ldo_channel_handle_t s_ldo_chan = NULL;
  if (s_ldo_chan)
    return ESP_OK;

  esp_ldo_channel_config_t ldo_cfg = {.chan_id = 4, .voltage_mv = 3300};
  esp_err_t ret = esp_ldo_acquire_channel(&ldo_cfg, &s_ldo_chan);
  if (ret != ESP_OK) {
#if CONFIG_KERN_BOARD_CROWPANEL
    if (ret == ESP_ERR_INVALID_STATE) {
      ESP_LOGW(TAG, "LDO VO4 already enabled; sharing CrowPanel panel rail");
      return ESP_OK;
    }
#endif
    ESP_LOGE(TAG, "Failed to enable LDO VO4: %s", esp_err_to_name(ret));
  }
  return ret;
}

static esp_err_t sd_card_configure_slot(sdmmc_slot_config_t *slot_config) {
#if CONFIG_SD_BUS_WIDTH != 1 && CONFIG_SD_BUS_WIDTH != 4
  ESP_LOGE(TAG, "Unsupported SD bus width: %d", CONFIG_SD_BUS_WIDTH);
  return ESP_ERR_INVALID_ARG;
#endif

  slot_config->cd = SDMMC_SLOT_NO_CD;
  slot_config->wp = SDMMC_SLOT_NO_WP;
  slot_config->width = CONFIG_SD_BUS_WIDTH;

#if SD_CARD_HAS_CUSTOM_GPIO
#if CONFIG_SD_CLK_GPIO == -1 || CONFIG_SD_CMD_GPIO == -1 ||                    \
    CONFIG_SD_D0_GPIO == -1
  ESP_LOGE(TAG, "Custom SD GPIO routing requires CLK, CMD, and D0 pins");
  return ESP_ERR_INVALID_ARG;
#endif

  slot_config->clk = (gpio_num_t)CONFIG_SD_CLK_GPIO;
  slot_config->cmd = (gpio_num_t)CONFIG_SD_CMD_GPIO;
  slot_config->d0 = (gpio_num_t)CONFIG_SD_D0_GPIO;

#if CONFIG_SD_BUS_WIDTH == 4
#if CONFIG_SD_D1_GPIO == -1 || CONFIG_SD_D2_GPIO == -1 ||                      \
    CONFIG_SD_D3_GPIO == -1
  ESP_LOGE(TAG, "4-bit custom SD GPIO routing requires D1, D2, and D3 pins");
  return ESP_ERR_INVALID_ARG;
#endif
  slot_config->d1 = (gpio_num_t)CONFIG_SD_D1_GPIO;
  slot_config->d2 = (gpio_num_t)CONFIG_SD_D2_GPIO;
  slot_config->d3 = (gpio_num_t)CONFIG_SD_D3_GPIO;
#else
#if CONFIG_SD_D1_GPIO != -1 || CONFIG_SD_D2_GPIO != -1 ||                      \
    CONFIG_SD_D3_GPIO != -1
  ESP_LOGE(TAG, "D1, D2, and D3 SD pins require SD_BUS_WIDTH=4");
  return ESP_ERR_INVALID_ARG;
#endif
#endif
#endif

#if CONFIG_SD_INTERNAL_PULLUP
  slot_config->flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
#endif

  return ESP_OK;
}

/* CMD13 (SEND_STATUS) round-trips to the card. With no card-detect line a card
 * swapped out, swapped for another, or removed leaves a cached handle that
 * fails here (a fresh card has not been assigned the old RCA), so this tells a
 * genuinely live mount from one that only looks mounted via the cached flag. */
static bool sd_card_handle_is_live(void) {
  return s_mounted && s_card && sdmmc_get_status(s_card) == ESP_OK;
}

static void sd_card_clear_mount(void) {
  if (s_card)
    esp_vfs_fat_sdcard_unmount(SD_CARD_MOUNT_POINT, s_card);
  s_card = NULL;
  s_mounted = false;
}

esp_err_t sd_card_init(void) {
  /* Reuse a live mount; only a stale or absent one is (re)probed. A cached but
   * dead handle must be torn down first, or the mount below early-returns on
   * the stale flag. */
  if (sd_card_handle_is_live())
    return ESP_OK;
  sd_card_clear_mount();

  ESP_LOGI(TAG, "Initializing SD card");

  esp_err_t ret = sd_card_enable_power();
  if (ret != ESP_OK)
    return ret;

  esp_vfs_fat_sdmmc_mount_config_t mount_config = {
      .format_if_mount_failed = false,
      .max_files = 5,
      .allocation_unit_size = 16 * 1024,
  };

  sdmmc_host_t host = SDMMC_HOST_DEFAULT();
  host.slot = SDMMC_HOST_SLOT_0;

  sdmmc_slot_config_t slot_config = SDMMC_SLOT_CONFIG_DEFAULT();
  ret = sd_card_configure_slot(&slot_config);
  if (ret != ESP_OK)
    return ret;

  /* Some cards/wiring are marginal at high speed or need a second probe right
   * after power-up. Retry, dropping to default speed after the first attempt.
   * esp_vfs_fat_sdmmc_mount() deinits the host on failure, so re-calling it is
   * safe. */
  for (int attempt = 0; attempt < SD_CARD_MOUNT_ATTEMPTS; attempt++) {
    host.max_freq_khz =
        (attempt == 0) ? SDMMC_FREQ_HIGHSPEED : SDMMC_FREQ_DEFAULT;
    ret = esp_vfs_fat_sdmmc_mount(SD_CARD_MOUNT_POINT, &host, &slot_config,
                                  &mount_config, &s_card);
    if (ret == ESP_OK)
      break;
    s_card = NULL;
    ESP_LOGW(TAG, "Mount attempt %d/%d at %d kHz failed: %s", attempt + 1,
             SD_CARD_MOUNT_ATTEMPTS, host.max_freq_khz, esp_err_to_name(ret));
    vTaskDelay(pdMS_TO_TICKS(SD_CARD_RETRY_DELAY_MS));
  }
  if (ret != ESP_OK) {
    ESP_LOGE(TAG, "Mount failed after %d attempts: %s", SD_CARD_MOUNT_ATTEMPTS,
             esp_err_to_name(ret));
    return ret;
  }

  s_mounted = true;
  ESP_LOGI(TAG, "SD card mounted at %s", SD_CARD_MOUNT_POINT);
  sdmmc_card_print_info(stdout, s_card);
  return ESP_OK;
}

esp_err_t sd_card_deinit(void) {
  if (!s_mounted || !s_card)
    return ESP_OK;

  esp_err_t ret = esp_vfs_fat_sdcard_unmount(SD_CARD_MOUNT_POINT, s_card);
  if (ret != ESP_OK) {
    ESP_LOGE(TAG, "Unmount failed: %s", esp_err_to_name(ret));
    return ret;
  }

  s_card = NULL;
  s_mounted = false;
  return ESP_OK;
}

esp_err_t sd_card_remount(void) {
  /* sd_card_init() already reuses a live mount and re-probes a stale one via
   * CMD13, so a healthy card mounted by another flow is kept rather than torn
   * down: a gratuitous unmount/mount cycle is itself a chance for a transient
   * driver failure that would surface as a spurious "no card". */
  return sd_card_init();
}

bool sd_card_is_mounted(void) { return s_mounted; }

esp_err_t sd_card_write_file(const char *path, const uint8_t *data,
                             size_t len) {
  if (!path || !data)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  FILE *f = fopen(path, "wb");
  if (!f) {
    ESP_LOGE(TAG, "Failed to open %s for writing", path);
    return ESP_FAIL;
  }

  size_t written = fwrite(data, 1, len, f);
  fclose(f);

  if (written != len) {
    ESP_LOGE(TAG, "Write incomplete: %zu/%zu bytes", written, len);
    return ESP_FAIL;
  }
  return ESP_OK;
}

esp_err_t sd_card_read_file(const char *path, uint8_t **data_out,
                            size_t *len_out) {
  if (!path || !data_out || !len_out)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  *data_out = NULL;
  *len_out = 0;

  struct stat st;
  if (stat(path, &st) != 0)
    return ESP_ERR_NOT_FOUND;
  if (st.st_size == 0)
    return ESP_OK;
  if (st.st_size < 0 || (uintmax_t)st.st_size > SD_CARD_MAX_READ_LEN)
    return ESP_ERR_INVALID_SIZE;

  uint8_t *buffer = malloc(st.st_size);
  if (!buffer)
    return ESP_ERR_NO_MEM;

  FILE *f = fopen(path, "rb");
  if (!f) {
    free(buffer);
    return ESP_FAIL;
  }

  size_t read_bytes = fread(buffer, 1, st.st_size, f);
  fclose(f);

  if (read_bytes != (size_t)st.st_size) {
    free(buffer);
    return ESP_FAIL;
  }

  *data_out = buffer;
  *len_out = st.st_size;
  return ESP_OK;
}

esp_err_t sd_card_file_size(const char *path, size_t *size_out) {
  if (!path || !size_out)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  struct stat st;
  if (stat(path, &st) != 0)
    return ESP_ERR_NOT_FOUND;
  *size_out = st.st_size;
  return ESP_OK;
}

esp_err_t sd_card_file_exists(const char *path, bool *exists) {
  if (!path || !exists)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  struct stat st;
  *exists = (stat(path, &st) == 0);
  return ESP_OK;
}

esp_err_t sd_card_delete_file(const char *path) {
  if (!path)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  struct stat st;
  if (stat(path, &st) != 0)
    return ESP_ERR_NOT_FOUND;
  if (unlink(path) != 0)
    return ESP_FAIL;
  return ESP_OK;
}

/* Shared single-pass directory walker behind both listing APIs. Dot-prefixed
 * entries are skipped — FatFs only filters the literal '.'/'..' short names,
 * so macOS AppleDouble junk ("._foo", ".Spotlight-V100") would otherwise be
 * listed. is_dir_out may be NULL when include_dirs is false. */
static esp_err_t list_dir(const char *dir_path, bool include_dirs,
                          char ***names_out, bool **is_dir_out,
                          int *count_out) {
  if (!dir_path || !names_out || !count_out)
    return ESP_ERR_INVALID_ARG;
  if (!s_mounted)
    return ESP_ERR_INVALID_STATE;

  *names_out = NULL;
  if (is_dir_out)
    *is_dir_out = NULL;
  *count_out = 0;

  DIR *dir = opendir(dir_path);
  if (!dir)
    return errno == ENOENT ? ESP_ERR_NOT_FOUND : ESP_FAIL;

  char **names = NULL;
  bool *is_dir = NULL;
  int count = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_name[0] == '.')
      continue;
    bool entry_is_dir = (entry->d_type == DT_DIR);
    if (entry->d_type != DT_REG && !(include_dirs && entry_is_dir))
      continue;

    char **tmp = realloc(names, (size_t)(count + 1) * sizeof(char *));
    if (tmp)
      names = tmp;
    bool *tmp_dir = NULL;
    if (is_dir_out) {
      tmp_dir = realloc(is_dir, (size_t)(count + 1) * sizeof(bool));
      if (tmp_dir)
        is_dir = tmp_dir;
    }
    if (!tmp || (is_dir_out && !tmp_dir) ||
        !(names[count] = strdup(entry->d_name))) {
      sd_card_free_file_list(names, count);
      free(is_dir);
      closedir(dir);
      return ESP_ERR_NO_MEM;
    }
    if (is_dir_out)
      is_dir[count] = entry_is_dir;
    count++;
  }
  closedir(dir);

  *names_out = names;
  if (is_dir_out)
    *is_dir_out = is_dir;
  *count_out = count;
  return ESP_OK;
}

esp_err_t sd_card_list_files(const char *dir_path, char ***files_out,
                             int *count_out) {
  return list_dir(dir_path, false, files_out, NULL, count_out);
}

esp_err_t sd_card_list_entries(const char *dir_path, char ***names_out,
                               bool **is_dir_out, int *count_out) {
  if (!is_dir_out)
    return ESP_ERR_INVALID_ARG;
  return list_dir(dir_path, true, names_out, is_dir_out, count_out);
}

void sd_card_free_file_list(char **files, int count) {
  if (!files)
    return;
  for (int i = 0; i < count; i++)
    free(files[i]);
  free(files);
}
