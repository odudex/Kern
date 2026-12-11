#pragma once

#include <stdbool.h>

/* Simulate another board's battery hardware than the one the simulator was built for. pmic is the board's "pmic" value in boards.json; call before bsp_pmic_init(). */
void sim_pmic_set_board(const char *pmic, bool can_power_off);
