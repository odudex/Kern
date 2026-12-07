#ifndef KERN_SIM_SCREENSHOT_TOUR_H
#define KERN_SIM_SCREENSHOT_TOUR_H

#include <lvgl.h>
#include <stdbool.h>

bool screenshot_tour_valid_dirs(const char *data, const char *output);
bool screenshot_tour_run(lv_obj_t *screen, const char *output);

#endif
