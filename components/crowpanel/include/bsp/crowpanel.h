#pragma once

#include "bsp/board.h"
#include "bsp/display.h"

/* I2C */
#define BSP_I2C_SCL (GPIO_NUM_46)
#define BSP_I2C_SDA (GPIO_NUM_45)

#define BSP_LCD_BACKLIGHT (GPIO_NUM_31)
#define BSP_LCD_RST (GPIO_NUM_NC)
#define BSP_LCD_TOUCH_RST (GPIO_NUM_40)
#define BSP_LCD_TOUCH_INT (GPIO_NUM_42)

/* ESP32-C6 Wi-Fi/BT co-processor CHIP_EN (active high, external pull-up) */
#define BSP_C6_WIFI_EN (GPIO_NUM_32)

/* Camera I2C (shares main I2C bus on this board) */
#define BSP_CAM_I2C_SCL BSP_I2C_SCL
#define BSP_CAM_I2C_SDA BSP_I2C_SDA
/* CrowPanel wires the camera SCCB on a dedicated bus (SCL=13, SDA=12).
   Tried as a fallback when no sensor responds on the shared bus. */
#define BSP_CAM_I2C_SCL_ALT (GPIO_NUM_13)
#define BSP_CAM_I2C_SDA_ALT (GPIO_NUM_12)
#define BSP_CAM_HAS_MOTOR 0
