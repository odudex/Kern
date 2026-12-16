#pragma once

#include "bsp/board.h"
#include "bsp/display.h"

/* I2C: the same pair is routed to the DISPLAY and CAMERA connectors and to the
 * header, so the display MCU, touch controller and camera SCCB all share it. */
#define BSP_I2C_SCL (GPIO_NUM_8)
#define BSP_I2C_SDA (GPIO_NUM_7)

/* A Raspberry Pi style DSI cable carries no reset or backlight line: the panel
 * takes a DCS soft reset and the MCU on the display drives the backlight. */
#define BSP_LCD_BACKLIGHT (GPIO_NUM_NC)
#define BSP_LCD_RST (GPIO_NUM_NC)
#define BSP_LCD_TOUCH_RST (GPIO_NUM_NC)
#define BSP_LCD_TOUCH_INT (GPIO_NUM_NC)

/* I2C address of the display's backlight MCU */
#define BSP_LCD_MCU_I2C_ADDR (0x45)

/* Camera I2C (shares main I2C bus on this board) */
#define BSP_CAM_I2C_SCL BSP_I2C_SCL
#define BSP_CAM_I2C_SDA BSP_I2C_SDA
#define BSP_CAM_HAS_MOTOR 0
