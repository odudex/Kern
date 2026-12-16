#ifndef SD_CARD_H
#define SD_CARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SD_CARD_MOUNT_POINT "/sdcard"

/* Ensure the card is mounted and responsive. A live mount is reused; a stale
 * one (card swapped or removed — there is no card-detect line) or an absent one
 * is (re)probed, retrying and falling back to a lower bus speed. Cheap and safe
 * to call before every access. */
esp_err_t sd_card_init(void);
esp_err_t sd_card_deinit(void);

/* Equivalent to sd_card_init(): ensures a live mount, re-probing only when the
 * cached handle no longer responds. Retained for call sites that read as
 * "pick up a possibly-swapped card". */
esp_err_t sd_card_remount(void);

bool sd_card_is_mounted(void);

esp_err_t sd_card_write_file(const char *path, const uint8_t *data, size_t len);

/* Largest file sd_card_read_file() will pull into memory. Everything read
 * this way is a descriptor, a PSBT or a mnemonic backup; the biggest of those
 * is a PSBT carrying a full previous transaction per input, which stays far
 * below this. Anything larger is refused with ESP_ERR_INVALID_SIZE rather
 * than allocated, so a hostile card cannot make the device chase a multi-
 * gigabyte read before anything looks at the content. */
#define SD_CARD_MAX_READ_LEN (1024u * 1024u)

esp_err_t sd_card_read_file(const char *path, uint8_t **data_out,
                            size_t *len_out);
esp_err_t sd_card_file_size(const char *path, size_t *size_out);
esp_err_t sd_card_file_exists(const char *path, bool *exists);
esp_err_t sd_card_delete_file(const char *path);

/* ESP_ERR_NOT_FOUND when dir_path does not exist */
esp_err_t sd_card_list_files(const char *dir_path, char ***files_out,
                             int *count_out);

/* Lists regular files AND subdirectories of dir_path (dot-prefixed entries
 * excluded, like sd_card_list_files). On success names_out[i] is the entry
 * name and is_dir_out[i] is true when it is a directory. Free names_out with
 * sd_card_free_file_list() and is_dir_out with free(). */
esp_err_t sd_card_list_entries(const char *dir_path, char ***names_out,
                               bool **is_dir_out, int *count_out);

void sd_card_free_file_list(char **files, int count);

#ifdef __cplusplus
}
#endif

#endif
