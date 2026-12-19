/**
 * Kern Web Emulator — Entry Point
 *
 * Same initialization sequence as the desktop simulator, with the data
 * directory rooted at /data so the page can persist it in browser storage.
 */

#include "lvgl.h"
#include "src/drivers/sdl/lv_sdl_window.h"
#include "src/drivers/sdl/lv_sdl_mouse.h"
#include "ui/theme.h"
#include "ui/theme_widgets.h"
#include "ui/assets/kern_logo_lvgl.h"
#include "core/crypto_init.h"
#include "core/nvs_secure.h"
#include "core/settings.h"
#include "core/pin.h"
#include "pages/session_lock.h"
#include "esp_lvgl_port.h"
#include "utils/bip39_filter.h"
#include <nvs_flash.h>
#include <esp_err.h>
#include "sim_video.h"
#include "video/video.h"
#include "sim_flash.h"
#include "sim_nvs.h"
#include "sim_sdcard.h"
#include <bsp/pmic.h>
#include <SDL2/SDL.h>
#include <emscripten.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "esp_log.h"

#ifndef SIM_LCD_H_RES
#define SIM_LCD_H_RES 720
#endif
#ifndef SIM_LCD_V_RES
#define SIM_LCD_V_RES 720
#endif

#define KERN_WEB_DATA_DIR "/data"

static void mkdir_p(const char *path) {
    char tmp[256];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp))
        return;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        mkdir(tmp, 0700);
        *p = '/';
    }
    mkdir(tmp, 0700);
}

static void splash_done_cb(lv_timer_t *t) {
    lv_timer_delete(t);

    lv_obj_t *scr = lv_screen_active();
    lv_obj_clean(scr);
    session_lock_boot_gate(scr);
}

static void main_loop(void) {
    lvgl_port_lock(0);
    lv_timer_handler();
    lvgl_port_unlock();
}

EMSCRIPTEN_KEEPALIVE
int kern_web_camera_streaming(void) {
    return app_video_is_streaming() ? 1 : 0;
}

EMSCRIPTEN_KEEPALIVE
int kern_web_camera_width(void) {
    return (int)sim_video_frame_width();
}

EMSCRIPTEN_KEEPALIVE
int kern_web_camera_height(void) {
    return (int)sim_video_frame_height();
}

EMSCRIPTEN_KEEPALIVE
int kern_web_set_camera_frame(const uint8_t *rgb565, int width, int height) {
    if (!rgb565 || width <= 0 || height <= 0)
        return 0;
    return sim_video_set_rgb565_frame(rgb565, (uint32_t)width, (uint32_t)height)
               ? 1
               : 0;
}

int main(void) {
    fprintf(stderr,
            "\n"
            "  ================================================================\n"
            "   Kern WEB EMULATOR - developer build, DO NOT USE WITH REAL FUNDS\n"
            "  ================================================================\n"
            "\n");

    mkdir_p(KERN_WEB_DATA_DIR "/nvs");
    mkdir_p(KERN_WEB_DATA_DIR "/spiffs");
    mkdir_p(KERN_WEB_DATA_DIR "/sdcard");
    mkdir_p("/tmp");
    sim_nvs_set_data_dir(KERN_WEB_DATA_DIR "/nvs");
    sim_flash_set_data_dir(KERN_WEB_DATA_DIR "/spiffs");
    sim_sdcard_set_data_dir(KERN_WEB_DATA_DIR "/sdcard");

    printf("Kern web emulator starting (%dx%d)\n", SIM_LCD_H_RES, SIM_LCD_V_RES);

    /* Keep SDL from taking keypresses meant for the page's HTML fields. */
    SDL_SetHint(SDL_HINT_EMSCRIPTEN_KEYBOARD_ELEMENT, "#canvas");

    if (!crypto_init()) {
        fprintf(stderr, "crypto_init failed\n");
        return 1;
    }

    lv_init();

    lv_display_t *disp = lv_sdl_window_create(SIM_LCD_H_RES, SIM_LCD_V_RES);
    if (!disp) {
        fprintf(stderr, "Failed to create SDL display\n");
        return 1;
    }

    lv_sdl_window_set_title(disp, "Kern");
    lv_indev_t *mouse = lv_sdl_mouse_create();
    (void)mouse;

    theme_init();

    lv_obj_t *scr = lv_screen_active();
    theme_apply_screen(scr);
    lv_refr_now(NULL);

    esp_err_t ret = nvs_secure_init();
    if (ret != ESP_OK) {
        fprintf(stderr, "NVS init failed: 0x%x\n", ret);
        return 1;
    }

    esp_err_t settings_ret = settings_init();
    if (settings_ret != ESP_OK) {
        fprintf(stderr, "Settings init failed, using defaults: %s\n",
                esp_err_to_name(settings_ret));
    }

    bsp_pmic_init();

    sim_video_enable_live_frames(1280, 720);
    esp_err_t video_ret = app_video_init_once(NULL);
    if (video_ret != ESP_OK) {
        ESP_LOGW("WEB_MAIN", "Video pipeline init failed: %s",
                 esp_err_to_name(video_ret));
    }

    kern_logo_animated(scr);

    if (!bip39_filter_init()) {
        fprintf(stderr, "BIP39 wordlist init failed\n");
    }

    esp_err_t pin_ret = pin_init();
    if (pin_ret != ESP_OK) {
        fprintf(stderr, "PIN init failed: %s\n", esp_err_to_name(pin_ret));
        return 1;
    }

    session_lock_init();

    lv_timer_t *splash_timer = lv_timer_create(splash_done_cb, 3000, NULL);
    lv_timer_set_repeat_count(splash_timer, 1);

    emscripten_set_main_loop(main_loop, 30, 1);
    return 0;
}
