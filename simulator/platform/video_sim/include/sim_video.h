#pragma once

#include <stdbool.h>
#include <stdint.h>

/**
 * Set the QR image path for the video simulator.
 * Call before app_video_init_once(). If NULL or not called, a blank frame is
 * used.
 * Called from CLI argument parsing in main_sim.c.
 */
void sim_video_set_qr_image(const char *path);

/**
 * Reload the configured QR image into the camera frame buffer.
 * Safe to call after app_video_init_once(). Used by the web emulator when
 * the user supplies a QR image after boot.
 */
void sim_video_reload_qr_image(void);

/**
 * Use live RGB565 frames instead of a still QR image.
 * Allocates the camera buffer at the given size. Later frames must match it.
 */
void sim_video_enable_live_frames(uint32_t width, uint32_t height);

/**
 * Copy one RGB565 frame into the camera buffer.
 * Returns false if live frames are not enabled or the size does not match.
 */
bool sim_video_set_rgb565_frame(const uint8_t *data, uint32_t width,
                                uint32_t height);

uint32_t sim_video_frame_width(void);
uint32_t sim_video_frame_height(void);

/**
 * Set a directory of QR images to cycle through.
 * Call before app_video_init_once(). If NULL or not called, uses single image
 * or blank.
 */
void sim_video_set_qr_dir(const char *dir_path);

/**
 * Enable webcam capture via V4L2.
 * Call before app_video_init_once(). If device is NULL, defaults to
 * /dev/video0.
 * Requires SIM_WEBCAM build option; otherwise prints a warning and is a no-op.
 */
void sim_video_set_webcam(const char *device);
