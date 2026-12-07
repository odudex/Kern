/**
 * Kern Desktop Simulator — Entry Point
 *
 * Mirrors the initialization sequence from main/main.c but uses
 * SDL2 for display and mouse input instead of ESP32-P4 hardware.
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
#include <stdio.h>
#include <getopt.h>
#include <stdlib.h>
#include <sys/mman.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include "esp_log.h"
#ifdef SIM_SCREENSHOT_TOUR
#include "screenshot_tour.h"
#endif

#ifndef SIM_LCD_H_RES
#define SIM_LCD_H_RES 720
#endif
#ifndef SIM_LCD_V_RES
#define SIM_LCD_V_RES 720
#endif

/* -------------------------------------------------------------------------- */
/* Splash → PIN transition (fired by one-shot LVGL timer after 3 s)          */
/* -------------------------------------------------------------------------- */

static void splash_done_cb(lv_timer_t *t) {
    lv_timer_delete(t);

    lv_obj_t *scr = lv_screen_active();
    lv_obj_clean(scr);
    session_lock_boot_gate(scr);
}

/* -------------------------------------------------------------------------- */
/* Main                                                                        */
/* -------------------------------------------------------------------------- */

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Kern Desktop Simulator\n\n");
    printf("Options:\n");
    printf("  -q, --qr-image <path>   Load QR image for camera simulation\n");
    printf("  -Q, --qr-dir <path>     Load QR images from directory\n");
    printf("  -d, --data-dir <path>   Data directory (default: simulator/sim_data/)\n");
    printf("  -W, --width <N>         Display width in pixels (default: %d)\n", SIM_LCD_H_RES);
    printf("  -H, --height <N>        Display height in pixels (default: %d)\n", SIM_LCD_V_RES);
    printf("  -w, --webcam [device]   Use webcam (default: /dev/video0)\n");
    printf("  -v, --verbose           Enable DEBUG-level logging\n");
#ifdef SIM_SCREENSHOT_TOUR
    printf("      --screenshot-tour <dir>  Render the synthetic-wallet tour; requires a fresh --data-dir\n");
#endif
    printf("  -h, --help              Show this help\n");
}

int main(int argc, char *argv[]) {
    /* Restrict permissions on every file the simulator creates (NVS,
     * SD card files, etc.) so they cannot be read by other users. */
    umask(077);

    /* Best-effort: keep pages out of swap and core dumps so a real seed
     * accidentally typed into the simulator does not hit disk.  Both calls
     * are non-fatal — typical desktops cap RLIMIT_MEMLOCK low. */
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);
#if defined(__linux__)
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif

    fprintf(stderr,
        "\n"
        "  \x1b[1;31m================================================================\x1b[0m\n"
        "  \x1b[1;31m  Kern SIMULATOR - developer build, DO NOT USE WITH REAL FUNDS\x1b[0m\n"
        "  \x1b[1;31m================================================================\x1b[0m\n"
        "\n");

    /* Parse CLI arguments before any init */
    static const struct option long_opts[] = {
        { "qr-image", required_argument, NULL, 'q' },
        { "qr-dir",   required_argument, NULL, 'Q' },
        { "data-dir", required_argument, NULL, 'd' },
        { "width",    required_argument, NULL, 'W' },
        { "height",   required_argument, NULL, 'H' },
        { "webcam",   optional_argument, NULL, 'w' },
        { "verbose",  no_argument,       NULL, 'v' },
        { "help",     no_argument,       NULL, 'h' },
#ifdef SIM_SCREENSHOT_TOUR
        { "screenshot-tour", required_argument, NULL, 1000 },
#endif
        { NULL, 0, NULL, 0 }
    };
#ifdef SIM_SCREENSHOT_TOUR
    const char *tour_path = NULL;
    const char *data_path = NULL;
    bool camera_input = false;
#endif
    int sim_width = SIM_LCD_H_RES;
    int sim_height = SIM_LCD_V_RES;
    int opt;
    while ((opt = getopt_long(argc, argv, "q:Q:d:W:H:w::vh", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'q':
#ifdef SIM_SCREENSHOT_TOUR
                camera_input = true;
#endif
                sim_video_set_qr_image(optarg);
                break;
            case 'Q':
#ifdef SIM_SCREENSHOT_TOUR
                camera_input = true;
#endif
                sim_video_set_qr_dir(optarg);
                break;
            case 'd': {
#ifdef SIM_SCREENSHOT_TOUR
                data_path = optarg;
#endif
                char nvs_path[512];
                char flash_path[512];
                char sdcard_path[512];
                snprintf(nvs_path, sizeof(nvs_path), "%s/nvs", optarg);
                snprintf(flash_path, sizeof(flash_path), "%s/spiffs", optarg);
                snprintf(sdcard_path, sizeof(sdcard_path), "%s/sdcard", optarg);
                sim_nvs_set_data_dir(nvs_path);
                sim_flash_set_data_dir(flash_path);
                sim_sdcard_set_data_dir(sdcard_path);
                break;
            }
            case 'W':
                sim_width = atoi(optarg);
                break;
            case 'H':
                sim_height = atoi(optarg);
                break;
            case 'w':
#ifdef SIM_SCREENSHOT_TOUR
                camera_input = true;
#endif
                sim_video_set_webcam(optarg);
                break;
            case 'v':
                esp_log_level_set("*", ESP_LOG_DEBUG);
                break;
#ifdef SIM_SCREENSHOT_TOUR
            case 1000:
                tour_path = optarg;
                break;
#endif
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                fprintf(stderr,
                    "Usage: %s [--qr-image PATH] [--qr-dir DIR] [--data-dir DIR]"
                    " [--width N] [--height N] [--verbose]\n",
                    argv[0]);
                return 1;
        }
    }

#ifdef SIM_SCREENSHOT_TOUR
    if (tour_path && (camera_input || !screenshot_tour_valid_dirs(data_path, tour_path))) {
        fprintf(stderr, "Use separate empty data and output directories, without camera input\n");
        return 1;
    }
#endif
    printf("Kern Simulator starting (%dx%d)\n", sim_width, sim_height);

    if (!crypto_init()) {
        fprintf(stderr, "crypto_init failed\n");
        return 1;
    }

    /* Initialize LVGL */
    lv_init();

    /* Create SDL2 display */
    lv_display_t *disp = lv_sdl_window_create(sim_width, sim_height);
    if (!disp) {
        fprintf(stderr, "Failed to create SDL display\n");
        return 1;
    }

    lv_sdl_window_set_title(disp, "Kern Simulator");

    /* Create SDL2 mouse input */
    lv_indev_t *mouse = lv_sdl_mouse_create();
    (void)mouse;

    /* Initialize theme (copies Montserrat fonts, sets icon fallbacks) */
    theme_init();

    /* Apply dark background and default text style to screen */
    lv_obj_t *scr = lv_screen_active();
    theme_apply_screen(scr);

    /* Force initial render */
    lv_refr_now(NULL);

    /* -----------------------------------------------------------------------
     * Initialize NVS (file-backed storage for settings and PIN)
     * --------------------------------------------------------------------- */
    esp_err_t ret = nvs_secure_init();
    if (ret != ESP_OK) {
        fprintf(stderr, "NVS init failed: 0x%x\n", ret);
        return 1;
    }

    /* Initialize persistent settings. Not fatal: every getter falls back to
     * its default when the namespace is unavailable. */
    esp_err_t settings_ret = settings_init();
    if (settings_ret != ESP_OK) {
        fprintf(stderr, "Settings init failed, using defaults: %s\n",
                esp_err_to_name(settings_ret));
    }

    /* Initialize PMIC (simulated battery on wave_35; no-op on wave_4b) */
    bsp_pmic_init();

    esp_err_t video_ret = app_video_init_once(NULL);
    if (video_ret != ESP_OK) {
        ESP_LOGW("SIM_MAIN", "Video pipeline init failed: %s",
                 esp_err_to_name(video_ret));
    }

    /* -----------------------------------------------------------------------
     * Show animated Kern logo splash screen
     * --------------------------------------------------------------------- */
#ifdef SIM_SCREENSHOT_TOUR
    if (!tour_path)
#endif
        kern_logo_animated(scr);

    /* -----------------------------------------------------------------------
     * Initialize application modules (while splash plays)
     * --------------------------------------------------------------------- */
    if (!bip39_filter_init()) {
        fprintf(stderr, "BIP39 wordlist init failed\n");
    }

    /* Fail closed: without it pin_is_configured() reports false, and the boot
     * gate would walk straight past the PIN of a device that has one set. */
    esp_err_t pin_ret = pin_init();
    if (pin_ret != ESP_OK) {
        fprintf(stderr, "PIN init failed: %s\n", esp_err_to_name(pin_ret));
        return 1;
    }

#ifdef SIM_SCREENSHOT_TOUR
    if (tour_path)
        return screenshot_tour_run(scr, tour_path) ? 0 : 1;
#endif

    /* Start inactivity monitoring (screensaver + session lock) */
    session_lock_init();

    /* -----------------------------------------------------------------------
     * Schedule transition to PIN gate after 3-second splash
     * (single-threaded: use one-shot LVGL timer instead of vTaskDelay)
     * --------------------------------------------------------------------- */
    lv_timer_t *splash_timer = lv_timer_create(splash_done_cb, 3000, NULL);
    lv_timer_set_repeat_count(splash_timer, 1);

    /* -----------------------------------------------------------------------
     * Main loop
     * SDL_QUIT is handled by LVGL's SDL driver which calls exit(0)
     * --------------------------------------------------------------------- */
    while (1) {
        lvgl_port_lock(0);
        uint32_t ms_til_next = lv_timer_handler();
        lvgl_port_unlock();
        /* Cap delay to ~33ms (~30fps).  Background threads (camera stream)
         * update LVGL image sources via lv_img_set_src() which marks the
         * widget dirty, but SDL2 can only render from the main thread.
         * A short cap ensures lv_timer_handler() redraws promptly. */
        if (ms_til_next > 33) ms_til_next = 33;
        SDL_Delay(ms_til_next < 1 ? 1 : ms_til_next);
    }

    return 0;
}
