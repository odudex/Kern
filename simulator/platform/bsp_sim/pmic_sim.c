#include "bsp/pmic.h"
#include "sim_pmic.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A PMIC (wave_35, crowpanel) pretends a battery is present at 75%, discharging. A BAT_ADC divider (wave_43, wave_5, wave_7b) reads only a voltage, so percentage and charge status stay unsupported, exactly as on device. */
typedef enum { PMIC_NONE, PMIC_ADC, PMIC_CUSTOM } pmic_kind_t;

#if defined(BSP_HAS_PMIC)
static pmic_kind_t kind = PMIC_CUSTOM;
#elif defined(BSP_BATTERY_ADC)
static pmic_kind_t kind = PMIC_ADC;
#else
static pmic_kind_t kind = PMIC_NONE;
#endif

#ifdef BSP_PMIC_CAN_POWER_OFF
static bool power_off_supported = true;
#else
static bool power_off_supported = false;
#endif

static bool pmic_initialized = false;

void sim_pmic_set_board(const char *pmic, bool can_power_off) {
  kind = !strcmp(pmic, "custom") ? PMIC_CUSTOM
         : !strcmp(pmic, "adc")  ? PMIC_ADC
                                 : PMIC_NONE;
  power_off_supported = kind == PMIC_CUSTOM && can_power_off;
}

esp_err_t bsp_pmic_init(void) {
  if (kind == PMIC_NONE)
    return ESP_ERR_NOT_SUPPORTED;
  pmic_initialized = true;
  return ESP_OK;
}

esp_err_t bsp_pmic_power_off(void) {
  if (!power_off_supported)
    return ESP_ERR_NOT_SUPPORTED;
  fprintf(stderr, "[SIM] bsp_pmic_power_off() called — exiting\n");
  exit(0);
}

esp_err_t bsp_pmic_get_battery_percent(uint8_t *pct) {
  if (kind != PMIC_CUSTOM)
    return ESP_ERR_NOT_SUPPORTED;
  if (!pmic_initialized)
    return ESP_ERR_INVALID_STATE;
  *pct = 75;
  return ESP_OK;
}

/* On ADC boards KERN_SIM_BATTERY_MV drives the low-battery warning without a rebuild. */
esp_err_t bsp_pmic_get_battery_mv(uint16_t *mv) {
  if (kind == PMIC_NONE)
    return ESP_ERR_NOT_SUPPORTED;
  if (!pmic_initialized)
    return ESP_ERR_INVALID_STATE;
  const char *override =
      kind == PMIC_ADC ? getenv("KERN_SIM_BATTERY_MV") : NULL;
  *mv = override ? (uint16_t)atoi(override) : 3800;
  return ESP_OK;
}

esp_err_t bsp_pmic_get_charge_status(bsp_pmic_chg_t *status) {
  if (kind != PMIC_CUSTOM)
    return ESP_ERR_NOT_SUPPORTED;
  if (!pmic_initialized)
    return ESP_ERR_INVALID_STATE;
  *status = BSP_PMIC_CHG_DISCHARGING;
  return ESP_OK;
}

bool bsp_pmic_is_vbus_present(void) { return false; }

bool bsp_pmic_is_available(void) { return pmic_initialized; }

bool bsp_pmic_can_power_off(void) {
  return power_off_supported && pmic_initialized;
}
