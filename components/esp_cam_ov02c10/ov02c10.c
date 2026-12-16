/*
 * SPDX-FileCopyrightText: 2024-2025 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * OV02C10 MIPI-CSI camera sensor driver, for the camera Guition fits to the
 * JC4880P443C_I_W.
 *
 * Adapted from the esp_cam_sensor 2.1.0 copy in Guition's ESP-IDF demos
 * (github.com/guitionofficial/P4-series), which adds this sensor to Espressif's
 * component:
 *   - built as a component of its own against the registry's esp_cam_sensor
 *   - only the 1288x728 RAW10 mode is kept, re-windowed to a centred 800x800
 *     square (matching the scanner's crop while using more sensor height and
 *     fewer PSRAM writes), and the Kconfig options are gone
 *   - per-frame exposure and gain logging lowered to debug
 *   - the gain steps are computed from the datasheet's register layout, in
 *     place of a table that had the analog and digital gain registers swapped
 *   - exposure and gain updates go through a group hold while streaming
 *   - the flip and mirror controls are gone: they wrote the binning bits
 *   - the mode table sets vflip_o (0x3820 bit 4): the sensor reads out
 *     mirrored, for a front camera, and Kern needs it turned to face the back,
 *     where that picture comes flipped top to bottom
 *   - the IPA tuning in cfg/ has a damped AGC, a gray-world AWB over a wide
 *     window (the vendor's colour temperature table left out this module's
 *     white under daylight) and no sharpen, denoise or lens shading stage
 */

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_log.h"
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <string.h>
#include <sys/param.h>

#include "esp_cam_sensor.h"
#include "esp_cam_sensor_detect.h"
#include "ov02c10.h"
#include "ov02c10_regs.h"
#include "ov02c10_types.h"

#include "ov02c10_mipi_1lane_24Minput_800x800_raw10_30fps.h"

typedef struct {
  uint32_t exposure_val;
  uint32_t exposure_max;
  uint32_t gain_index; // current gain index
} ov02c10_para_t;

struct ov02c10_cam {
  ov02c10_para_t ov02c10_para;
};

#define OV02C10_IO_MUX_LOCK(mux)
#define OV02C10_IO_MUX_UNLOCK(mux)
#define OV02C10_ENABLE_OUT_XCLK(pin, clk)
#define OV02C10_DISABLE_OUT_XCLK(pin)

#define EXPOSURE_V4L2_UNIT_US 100
#define EXPOSURE_V4L2_TO_OV02C10(v, sf)                                        \
  ((uint32_t)(((double)v) * (sf)->fps * (sf)->isp_info->isp_v1_info.vts /      \
                  (1000000 / EXPOSURE_V4L2_UNIT_US) +                          \
              0.5))
#define EXPOSURE_OV02C10_TO_V4L2(v, sf)                                        \
  ((int32_t)(((double)v) * 1000000 / (sf)->fps /                               \
                 (sf)->isp_info->isp_v1_info.vts / EXPOSURE_V4L2_UNIT_US +     \
             0.5))

#define OV02C10_EXP_MAX_OFFSET 0x0f

#define OV02C10_FETCH_EXP_M(val) (((val) & 0xFF00) >> 8)
#define OV02C10_FETCH_EXP_L(val) (((val) & 0xFF))

// Group 0: hold, release, and launch in the next frame blanking.
#define OV02C10_GROUP_HOLD_START 0x00
#define OV02C10_GROUP_HOLD_END 0x10
#define OV02C10_GROUP_LAUNCH 0xa0

/*
 * Total gain runs from 1x to 62x in 32 steps per octave. The analog gain is a
 * real gain in 1/16 units of which the sensor honours the 4 most significant
 * bits, up to 15.5x; the digital gain, in 1/256 units here, makes up the rest.
 */
#define OV02C10_GAIN_STEPS_PER_OCTAVE 32
#define OV02C10_GAIN_STEPS (5 * OV02C10_GAIN_STEPS_PER_OCTAVE + 31)
#define OV02C10_AGAIN_MAX 0xf8

#define delay_ms(ms)                                                           \
  vTaskDelay((ms > portTICK_PERIOD_MS ? ms / portTICK_PERIOD_MS : 1))

// Total gain x 1000 of each step, the unit esp_cam_sensor enumerates gain in.
static uint32_t s_gain_map[OV02C10_GAIN_STEPS];
static const uint8_t s_ov02c10_exp_min = 0x08;
static const char *TAG = "ov02c10";

// Total gain of a step, in 1/32 units.
static uint32_t ov02c10_step_gain(uint32_t step) {
  return (OV02C10_GAIN_STEPS_PER_OCTAVE + step % OV02C10_GAIN_STEPS_PER_OCTAVE)
         << (step / OV02C10_GAIN_STEPS_PER_OCTAVE);
}

#if CONFIG_SOC_MIPI_CSI_SUPPORTED
static const esp_cam_sensor_isp_info_t ov02c10_isp_info_mipi[] = {
    /* For MIPI */
    {.isp_v1_info =
         {
             // 0
             .version = SENSOR_ISP_INFO_VERSION_DEFAULT,
             .pclk = 81000000,
             .vts = 1164, // 0x05dc
             .hts = 2280,
             .tline_ns = 28148,
             .gain_def = 0, // gain step
             .exp_def = 0x37e,
             // GBRG, flipped top to bottom by 0x3820 in the mode table.
             .bayer_type = ESP_CAM_SENSOR_BAYER_RGGB,
         }},
};

static const esp_cam_sensor_format_t ov02c10_format_info_mipi[] = {
    /* For MIPI */
    {
        .name = "MIPI_1lane_24Minput_RAW10_800x800_30fps",
        .format = ESP_CAM_SENSOR_PIXFORMAT_RAW10,
        .port = ESP_CAM_SENSOR_MIPI_CSI,
        .xclk = 24000000,
        .width = 800,
        .height = 800,
        .regs = ov02c10_mipi_1lane_24Minput_800x800_raw10_30fps,
        .regs_size =
            ARRAY_SIZE(ov02c10_mipi_1lane_24Minput_800x800_raw10_30fps),
        .fps = 30,
        .isp_info = &ov02c10_isp_info_mipi[0],
        .mipi_info =
            {
                .mipi_clk = 400000000,
                .lane_num = 1,
                .line_sync_en = false,
            },
        .reserved = NULL,
    },
};
#endif

static esp_err_t ov02c10_read(esp_sccb_io_handle_t sccb_handle, uint16_t reg,
                              uint8_t *read_buf) {
  return esp_sccb_transmit_receive_reg_a16v8(sccb_handle, reg, read_buf);
}

static esp_err_t ov02c10_write(esp_sccb_io_handle_t sccb_handle, uint16_t reg,
                               uint8_t data) {
  return esp_sccb_transmit_reg_a16v8(sccb_handle, reg, data);
}

/* write a array of registers  */
static esp_err_t ov02c10_write_array(esp_sccb_io_handle_t sccb_handle,
                                     ov02c10_reginfo_t *regarray) {
  int i = 0;
  esp_err_t ret = ESP_OK;
  while ((ret == ESP_OK) && regarray[i].reg != OV02C10_REG_END) {
    if (regarray[i].reg != OV02C10_REG_DELAY) {
      ret = ov02c10_write(sccb_handle, regarray[i].reg, regarray[i].val);
    } else {
      delay_ms(regarray[i].val);
    }
    i++;
  }
  return ret;
}

static esp_err_t ov02c10_set_reg_bits(esp_sccb_io_handle_t sccb_handle,
                                      uint16_t reg, uint8_t offset,
                                      uint8_t length, uint8_t value) {
  esp_err_t ret = ESP_OK;
  uint8_t reg_data = 0;

  ret = ov02c10_read(sccb_handle, reg, &reg_data);
  if (ret != ESP_OK) {
    return ret;
  }
  uint8_t mask = ((1 << length) - 1) << offset;
  value = (reg_data & ~mask) | ((value << offset) & mask);
  ret = ov02c10_write(sccb_handle, reg, value);
  return ret;
}

static esp_err_t ov02c10_set_test_pattern(esp_cam_sensor_device_t *dev,
                                          int enable) {
  return ov02c10_set_reg_bits(dev->sccb_handle, 0x4503, 7, 1,
                              enable ? 0x01 : 0x00);
}

static esp_err_t ov02c10_hw_reset(esp_cam_sensor_device_t *dev) {
  if (dev->reset_pin >= 0) {
    gpio_set_level(dev->reset_pin, 0);
    delay_ms(10);
    gpio_set_level(dev->reset_pin, 1);
    delay_ms(10);
  }
  return ESP_OK;
}

static esp_err_t ov02c10_soft_reset(esp_cam_sensor_device_t *dev) {
  esp_err_t ret = ov02c10_set_reg_bits(dev->sccb_handle, 0x0103, 0, 1, 0x01);
  delay_ms(5);
  return ret;
}

static esp_err_t ov02c10_get_sensor_id(esp_cam_sensor_device_t *dev,
                                       esp_cam_sensor_id_t *id) {
  esp_err_t ret = ESP_FAIL;
  uint8_t pid_h, pid_l;

  ret = ov02c10_read(dev->sccb_handle, OV02C10_REG_SENSOR_ID_H, &pid_h);
  if (ret != ESP_OK) {
    return ret;
  }
  ret = ov02c10_read(dev->sccb_handle, OV02C10_REG_SENSOR_ID_L, &pid_l);
  if (ret != ESP_OK) {
    return ret;
  }
  id->pid = (pid_h << 8) | pid_l;

  return ret;
}

static esp_err_t ov02c10_set_stream(esp_cam_sensor_device_t *dev, int enable) {
  esp_err_t ret = ESP_FAIL;

  ret = ov02c10_write(dev->sccb_handle, 0x4800, enable ? 0x64 : 0x00);
  ESP_RETURN_ON_FALSE(ret == ESP_OK, ret, TAG, "write pad out failed");

  ret = ov02c10_write(dev->sccb_handle, OV02C10_REG_SLEEP_MODE,
                      enable ? 0x01 : 0x00);

  dev->stream_status = enable;
  ESP_LOGD(TAG, "Stream=%d", enable);
  return ret;
}

static esp_err_t ov02c10_set_exp_val(esp_cam_sensor_device_t *dev,
                                     uint32_t u32_val) {
  esp_err_t ret;
  struct ov02c10_cam *cam_ov02c10 = (struct ov02c10_cam *)dev->priv;
  uint32_t value_buf = MAX(u32_val, s_ov02c10_exp_min);
  value_buf = MIN(value_buf, cam_ov02c10->ov02c10_para.exposure_max);

  ESP_LOGD(TAG, "set exposure 0x%" PRIx32, value_buf);
  ret = ov02c10_write(dev->sccb_handle, OV02C10_REG_SHUTTER_TIME_M,
                      OV02C10_FETCH_EXP_M(value_buf));
  ret |= ov02c10_write(dev->sccb_handle, OV02C10_REG_SHUTTER_TIME_L,
                       OV02C10_FETCH_EXP_L(value_buf));
  if (ret == ESP_OK) {
    cam_ov02c10->ov02c10_para.exposure_val = value_buf;
  }
  return ret;
}

static esp_err_t ov02c10_set_total_gain_val(esp_cam_sensor_device_t *dev,
                                            uint32_t u32_val) {
  esp_err_t ret;
  struct ov02c10_cam *cam_ov02c10 = (struct ov02c10_cam *)dev->priv;
  u32_val = MIN(u32_val, OV02C10_GAIN_STEPS - 1);

  uint32_t gain = ov02c10_step_gain(u32_val);
  // Analog gain in 1/16 units, cut to its 4 most significant bits.
  uint32_t again = MIN(gain / 2, OV02C10_AGAIN_MAX);
  again &= ~((1u << (27 - __builtin_clz(again))) - 1);
  // Digital gain in 1/256 units: what the analog gain leaves of the total.
  uint32_t dgain = (gain * 128 + again / 2) / again;

  ESP_LOGD(TAG, "again 0x%" PRIx32 ", dgain 0x%" PRIx32, again, dgain);
  ret = ov02c10_write(dev->sccb_handle, OV02C10_REG_AGAIN_H, again >> 4);
  ret |=
      ov02c10_write(dev->sccb_handle, OV02C10_REG_AGAIN_L, (again << 4) & 0xff);
  ret |= ov02c10_write(dev->sccb_handle, OV02C10_REG_DGAIN_H, dgain >> 8);
  ret |= ov02c10_write(dev->sccb_handle, OV02C10_REG_DGAIN_M, dgain & 0xff);
  if (ret == ESP_OK) {
    cam_ov02c10->ov02c10_para.gain_index = u32_val;
  }
  return ret;
}

// Exposure and gain take effect on the same frame only if the sensor latches
// them together, which a group hold guarantees. A group launches in a frame
// blanking, so the hold is for a running stream only.
static esp_err_t ov02c10_set_exp_gain(esp_cam_sensor_device_t *dev,
                                      uint32_t exp, uint32_t gain_index) {
  esp_err_t ret = ESP_OK;
  bool hold = dev->stream_status;

  if (hold) {
    ret = ov02c10_write(dev->sccb_handle, OV02C10_REG_GROUP_HOLD,
                        OV02C10_GROUP_HOLD_START);
  }
  ret |= ov02c10_set_exp_val(dev, exp);
  ret |= ov02c10_set_total_gain_val(dev, gain_index);
  if (hold) {
    ret |= ov02c10_write(dev->sccb_handle, OV02C10_REG_GROUP_HOLD,
                         OV02C10_GROUP_HOLD_END);
    ret |= ov02c10_write(dev->sccb_handle, OV02C10_REG_GROUP_HOLD,
                         OV02C10_GROUP_LAUNCH);
  }
  return ret;
}

static esp_err_t ov02c10_query_para_desc(esp_cam_sensor_device_t *dev,
                                         esp_cam_sensor_param_desc_t *qdesc) {
  esp_err_t ret = ESP_OK;
  switch (qdesc->id) {
  case ESP_CAM_SENSOR_EXPOSURE_VAL:
    qdesc->type = ESP_CAM_SENSOR_PARAM_TYPE_NUMBER;
    qdesc->number.minimum = s_ov02c10_exp_min;
    qdesc->number.maximum =
        dev->cur_format->isp_info->isp_v1_info.vts - OV02C10_EXP_MAX_OFFSET;
    qdesc->number.step = 1;
    qdesc->default_value = dev->cur_format->isp_info->isp_v1_info.exp_def;
    break;
  case ESP_CAM_SENSOR_EXPOSURE_US:
    qdesc->type = ESP_CAM_SENSOR_PARAM_TYPE_NUMBER;
    qdesc->number.minimum =
        EXPOSURE_OV02C10_TO_V4L2(s_ov02c10_exp_min, dev->cur_format);
    qdesc->number.maximum = EXPOSURE_OV02C10_TO_V4L2(
        (dev->cur_format->isp_info->isp_v1_info.vts - OV02C10_EXP_MAX_OFFSET),
        dev->cur_format);
    qdesc->number.step =
        MAX(EXPOSURE_OV02C10_TO_V4L2(0x01, dev->cur_format), 1);
    qdesc->default_value = EXPOSURE_OV02C10_TO_V4L2(
        (dev->cur_format->isp_info->isp_v1_info.exp_def), dev->cur_format);
    break;
  case ESP_CAM_SENSOR_GAIN:
    qdesc->type = ESP_CAM_SENSOR_PARAM_TYPE_ENUMERATION;
    qdesc->enumeration.count = OV02C10_GAIN_STEPS;
    qdesc->enumeration.elements = s_gain_map;
    qdesc->default_value =
        dev->cur_format->isp_info->isp_v1_info.gain_def; // gain index
    break;
  case ESP_CAM_SENSOR_GROUP_EXP_GAIN:
    qdesc->type = ESP_CAM_SENSOR_PARAM_TYPE_U8;
    qdesc->u8.size = sizeof(esp_cam_sensor_gh_exp_gain_t);
    break;
  default: {
    ESP_LOGD(TAG, "id=%" PRIx32 " is not supported", qdesc->id);
    ret = ESP_ERR_INVALID_ARG;
    break;
  }
  }
  return ret;
}

static esp_err_t ov02c10_get_para_value(esp_cam_sensor_device_t *dev,
                                        uint32_t id, void *arg, size_t size) {
  esp_err_t ret = ESP_OK;
  struct ov02c10_cam *cam_ov02c10 = (struct ov02c10_cam *)dev->priv;
  switch (id) {
  case ESP_CAM_SENSOR_EXPOSURE_VAL: {
    *(uint32_t *)arg = cam_ov02c10->ov02c10_para.exposure_val;
    break;
  }
  case ESP_CAM_SENSOR_GAIN: {
    *(uint32_t *)arg = cam_ov02c10->ov02c10_para.gain_index;
    break;
  }
  default: {
    ret = ESP_ERR_NOT_SUPPORTED;
    break;
  }
  }
  return ret;
}

static esp_err_t ov02c10_set_para_value(esp_cam_sensor_device_t *dev,
                                        uint32_t id, const void *arg,
                                        size_t size) {
  esp_err_t ret = ESP_OK;

  switch (id) {
  case ESP_CAM_SENSOR_EXPOSURE_VAL: {
    uint32_t u32_val = *(uint32_t *)arg;
    ret = ov02c10_set_exp_val(dev, u32_val);
    break;
  }
  case ESP_CAM_SENSOR_EXPOSURE_US: {
    uint32_t u32_val = *(uint32_t *)arg;
    uint32_t ori_exp = EXPOSURE_V4L2_TO_OV02C10(u32_val, dev->cur_format);
    ret = ov02c10_set_exp_val(dev, ori_exp);
    break;
  }
  case ESP_CAM_SENSOR_GAIN: {
    uint32_t u32_val = *(uint32_t *)arg;
    ret = ov02c10_set_total_gain_val(dev, u32_val);
    break;
  }
  case ESP_CAM_SENSOR_GROUP_EXP_GAIN: {
    esp_cam_sensor_gh_exp_gain_t *value = (esp_cam_sensor_gh_exp_gain_t *)arg;
    uint32_t ori_exp = 0;
    if (value->exposure_us != 0) {
      ori_exp = EXPOSURE_V4L2_TO_OV02C10(value->exposure_us, dev->cur_format);
    } else if (value->exposure_val != 0) {
      ori_exp = value->exposure_val;
    } else {
      ret = ESP_ERR_INVALID_ARG;
      break;
    }
    ret = ov02c10_set_exp_gain(dev, ori_exp, value->gain_index);
    break;
  }
  default: {
    ESP_LOGE(TAG, "set id=%" PRIx32 " is not supported", id);
    ret = ESP_ERR_INVALID_ARG;
    break;
  }
  }

  return ret;
}

static esp_err_t
ov02c10_query_support_formats(esp_cam_sensor_device_t *dev,
                              esp_cam_sensor_format_array_t *formats) {
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, dev);
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, formats);
#if CONFIG_SOC_MIPI_CSI_SUPPORTED
  if (dev->sensor_port == ESP_CAM_SENSOR_MIPI_CSI) {
    formats->count = ARRAY_SIZE(ov02c10_format_info_mipi);
    formats->format_array = &ov02c10_format_info_mipi[0];
  }
#endif
  return ESP_OK;
}

static esp_err_t
ov02c10_query_support_capability(esp_cam_sensor_device_t *dev,
                                 esp_cam_sensor_capability_t *sensor_cap) {
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, dev);
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, sensor_cap);

  sensor_cap->fmt_raw = 1;
  return 0;
}

static esp_err_t ov02c10_set_format(esp_cam_sensor_device_t *dev,
                                    const esp_cam_sensor_format_t *format) {
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, dev);
  struct ov02c10_cam *cam_ov02c10 = (struct ov02c10_cam *)dev->priv;
  esp_err_t ret = ESP_OK;
  /* Depending on the interface type, an available configuration is
  automatically loaded. You can set the output format of the sensor without
  using query_format().*/
  if (format == NULL) {
#if CONFIG_SOC_MIPI_CSI_SUPPORTED
    if (dev->sensor_port == ESP_CAM_SENSOR_MIPI_CSI) {
      format = &ov02c10_format_info_mipi[0];
    }
#endif
  }

  ret =
      ov02c10_write_array(dev->sccb_handle, (ov02c10_reginfo_t *)format->regs);

  if (ret != ESP_OK) {
    ESP_LOGE(TAG, "Set format regs fail");
    return ESP_CAM_SENSOR_ERR_FAILED_SET_FORMAT;
  }
  dev->cur_format = format;
  // init para
  cam_ov02c10->ov02c10_para.exposure_val =
      dev->cur_format->isp_info->isp_v1_info.exp_def;
  cam_ov02c10->ov02c10_para.gain_index =
      dev->cur_format->isp_info->isp_v1_info.gain_def;
  cam_ov02c10->ov02c10_para.exposure_max =
      dev->cur_format->isp_info->isp_v1_info.vts - OV02C10_EXP_MAX_OFFSET;

  return ret;
}

static esp_err_t ov02c10_get_format(esp_cam_sensor_device_t *dev,
                                    esp_cam_sensor_format_t *format) {
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, dev);
  ESP_CAM_SENSOR_NULL_POINTER_CHECK(TAG, format);

  esp_err_t ret = ESP_FAIL;

  if (dev->cur_format != NULL) {
    memcpy(format, dev->cur_format, sizeof(esp_cam_sensor_format_t));
    ret = ESP_OK;
  }
  return ret;
}

static esp_err_t ov02c10_priv_ioctl(esp_cam_sensor_device_t *dev, uint32_t cmd,
                                    void *arg) {
  esp_err_t ret = ESP_OK;
  uint8_t regval;
  esp_cam_sensor_reg_val_t *sensor_reg;
  OV02C10_IO_MUX_LOCK(mux);

  ESP_LOGD(TAG, "cmd=%" PRIx32, cmd);

  switch (cmd) {
  case ESP_CAM_SENSOR_IOC_HW_RESET:
    ret = ov02c10_hw_reset(dev);
    break;
  case ESP_CAM_SENSOR_IOC_SW_RESET:
    ret = ov02c10_soft_reset(dev);
    break;
  case ESP_CAM_SENSOR_IOC_S_REG:
    sensor_reg = (esp_cam_sensor_reg_val_t *)arg;
    ret =
        ov02c10_write(dev->sccb_handle, sensor_reg->regaddr, sensor_reg->value);
    break;
  case ESP_CAM_SENSOR_IOC_S_STREAM:
    ret = ov02c10_set_stream(dev, *(int *)arg);
    break;
  case ESP_CAM_SENSOR_IOC_S_TEST_PATTERN:
    ret = ov02c10_set_test_pattern(dev, *(int *)arg);
    break;
  case ESP_CAM_SENSOR_IOC_G_REG:
    sensor_reg = (esp_cam_sensor_reg_val_t *)arg;
    ret = ov02c10_read(dev->sccb_handle, sensor_reg->regaddr, &regval);
    if (ret == ESP_OK) {
      sensor_reg->value = regval;
    }
    break;
  case ESP_CAM_SENSOR_IOC_G_CHIP_ID:
    ret = ov02c10_get_sensor_id(dev, arg);
    break;
  default:
    break;
  }

  OV02C10_IO_MUX_UNLOCK(mux);
  return ret;
}

static esp_err_t ov02c10_power_on(esp_cam_sensor_device_t *dev) {
  esp_err_t ret = ESP_OK;

  if (dev->xclk_pin >= 0) {
    OV02C10_ENABLE_OUT_XCLK(dev->xclk_pin, dev->xclk_freq_hz);
  }

  if (dev->pwdn_pin >= 0) {
    gpio_config_t conf = {0};
    conf.pin_bit_mask = 1LL << dev->pwdn_pin;
    conf.mode = GPIO_MODE_OUTPUT;
    gpio_config(&conf);

    // carefully, logic is inverted compared to reset pin
    gpio_set_level(dev->pwdn_pin, 1);
    delay_ms(10);
    gpio_set_level(dev->pwdn_pin, 0);
    delay_ms(10);
  }

  if (dev->reset_pin >= 0) {
    gpio_config_t conf = {0};
    conf.pin_bit_mask = 1LL << dev->reset_pin;
    conf.mode = GPIO_MODE_OUTPUT;
    gpio_config(&conf);

    gpio_set_level(dev->reset_pin, 0);
    delay_ms(10);
    gpio_set_level(dev->reset_pin, 1);
    delay_ms(10);
  }

  return ret;
}

static esp_err_t ov02c10_power_off(esp_cam_sensor_device_t *dev) {
  esp_err_t ret = ESP_OK;

  if (dev->xclk_pin >= 0) {
    OV02C10_DISABLE_OUT_XCLK(dev->xclk_pin);
  }

  if (dev->pwdn_pin >= 0) {
    gpio_set_level(dev->pwdn_pin, 0);
    delay_ms(10);
    gpio_set_level(dev->pwdn_pin, 1);
    delay_ms(10);
  }

  if (dev->reset_pin >= 0) {
    gpio_set_level(dev->reset_pin, 1);
    delay_ms(10);
    gpio_set_level(dev->reset_pin, 0);
    delay_ms(10);
  }

  return ret;
}

static esp_err_t ov02c10_delete(esp_cam_sensor_device_t *dev) {
  ESP_LOGD(TAG, "del ov02c10 (%p)", dev);
  if (dev) {
    if (dev->priv) {
      free(dev->priv);
      dev->priv = NULL;
    }
    free(dev);
    dev = NULL;
  }

  return ESP_OK;
}

static const esp_cam_sensor_ops_t ov02c10_ops = {
    .query_para_desc = ov02c10_query_para_desc,
    .get_para_value = ov02c10_get_para_value,
    .set_para_value = ov02c10_set_para_value,
    .query_support_formats = ov02c10_query_support_formats,
    .query_support_capability = ov02c10_query_support_capability,
    .set_format = ov02c10_set_format,
    .get_format = ov02c10_get_format,
    .priv_ioctl = ov02c10_priv_ioctl,
    .del = ov02c10_delete};

esp_cam_sensor_device_t *ov02c10_detect(esp_cam_sensor_config_t *config) {
  esp_cam_sensor_device_t *dev = NULL;
  struct ov02c10_cam *cam_ov02c10;
  if (config == NULL) {
    return NULL;
  }

  dev = calloc(1, sizeof(esp_cam_sensor_device_t));
  if (dev == NULL) {
    ESP_LOGE(TAG, "No memory for camera");
    return NULL;
  }

  cam_ov02c10 =
      heap_caps_calloc(1, sizeof(struct ov02c10_cam), MALLOC_CAP_DEFAULT);
  if (!cam_ov02c10) {
    ESP_LOGE(TAG, "failed to calloc cam");
    free(dev);
    return NULL;
  }

  dev->name = (char *)OV02C10_SENSOR_NAME;
  dev->sccb_handle = config->sccb_handle;
  dev->xclk_pin = config->xclk_pin;
  dev->reset_pin = config->reset_pin;
  dev->pwdn_pin = config->pwdn_pin;
  dev->sensor_port = config->sensor_port;
  dev->ops = &ov02c10_ops;
  dev->priv = cam_ov02c10;
  for (uint32_t i = 0; i < OV02C10_GAIN_STEPS; i++) {
    s_gain_map[i] = ov02c10_step_gain(i) * 1000 / OV02C10_GAIN_STEPS_PER_OCTAVE;
  }
#if CONFIG_SOC_MIPI_CSI_SUPPORTED
  if (config->sensor_port == ESP_CAM_SENSOR_MIPI_CSI) {
    dev->cur_format = &ov02c10_format_info_mipi[0];
  }
#endif

  // Configure sensor power, clock, and SCCB port
  if (ov02c10_power_on(dev) != ESP_OK) {
    ESP_LOGE(TAG, "Camera power on failed");
    goto err_free_handler;
  }

  if (ov02c10_get_sensor_id(dev, &dev->id) != ESP_OK) {
    ESP_LOGE(TAG, "Get sensor ID failed");
    goto err_free_handler;
  } else if (dev->id.pid != OV02C10_PID) {
    ESP_LOGE(TAG, "Camera sensor is not OV02C10, PID=0x%x", dev->id.pid);
    goto err_free_handler;
  }
  ESP_LOGI(TAG, "Detected Camera sensor PID=0x%x", dev->id.pid);

  return dev;

err_free_handler:
  ov02c10_power_off(dev);
  free(dev->priv);
  free(dev);

  return NULL;
}

ESP_CAM_SENSOR_DETECT_FN(ov02c10_detect, ESP_CAM_SENSOR_MIPI_CSI,
                         OV02C10_SCCB_ADDR) {
  ((esp_cam_sensor_config_t *)config)->sensor_port = ESP_CAM_SENSOR_MIPI_CSI;
  return ov02c10_detect(config);
}
