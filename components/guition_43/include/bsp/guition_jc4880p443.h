#pragma once

#include "bsp/board.h"
#include "bsp/display.h"

/* I2C */
#define BSP_I2C_SCL (GPIO_NUM_8)
#define BSP_I2C_SDA (GPIO_NUM_7)

#define BSP_LCD_BACKLIGHT (GPIO_NUM_23)
#define BSP_LCD_RST (GPIO_NUM_5)
/* The schematic routes GT911 RST and INT to GPIO22 and GPIO21; the vendor BSP
 * leaves both floating and so does this one. */
#define BSP_LCD_TOUCH_RST (GPIO_NUM_NC)
#define BSP_LCD_TOUCH_INT (GPIO_NUM_NC)

/* ESP32-C6 Wi-Fi/BT co-processor CHIP_PU (active high, 10K pull-up) */
#define BSP_C6_WIFI_EN (GPIO_NUM_54)

/* Camera I2C (shares main I2C bus on this board) */
#define BSP_CAM_I2C_SCL BSP_I2C_SCL
#define BSP_CAM_I2C_SDA BSP_I2C_SDA
#define BSP_CAM_HAS_MOTOR 0
