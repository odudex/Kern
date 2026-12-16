#pragma once

#include "bsp/display_types.h"

#define BSP_LCD_H_RES (1024)
#define BSP_LCD_V_RES (600)
#define BSP_LCD_MIPI_DSI_LANE_BITRATE_MBPS (900)

#define BSP_LCD_MIPI_DSI_LANE_NUM (2)
#define BSP_MIPI_DSI_PHY_PWR_LDO_CHAN (3)
#define BSP_MIPI_DSI_PHY_PWR_LDO_VOLTAGE_MV (2500)

/* Additional 3.3 V power rail required by the CrowPanel display panel */
#define BSP_PANEL_PWR_LDO_CHAN (4)
#define BSP_PANEL_PWR_LDO_VOLTAGE_MV (3300)
