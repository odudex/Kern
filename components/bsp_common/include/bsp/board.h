#pragma once

#include "bsp/config.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_err.h"
#include "sdkconfig.h"

#if (BSP_CONFIG_NO_GRAPHIC_LIB == 0)
#include "esp_lv_adapter.h"
#include "lvgl.h"
#endif

/* I2C interface */
#define BSP_I2C_NUM CONFIG_BSP_I2C_NUM

esp_err_t bsp_i2c_init(void);
esp_err_t bsp_i2c_deinit(void);
i2c_master_bus_handle_t bsp_i2c_get_handle(void);

/* Hold the ESP32-C6 in reset (CHIP_EN low) so its radio stays off (no-op on
 * boards without one). Call once, early at boot. */
esp_err_t bsp_wifi_coproc_disable(void);

#if (BSP_CONFIG_NO_GRAPHIC_LIB == 0)

lv_display_t *bsp_display_start(void);

/* Take LVGL mutex. timeout_ms == 0 blocks indefinitely. */
bool bsp_display_lock(uint32_t timeout_ms);

/* Give LVGL mutex. */
void bsp_display_unlock(void);

#endif
