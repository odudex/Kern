cmake_minimum_required(VERSION 3.22)
project(kern_web C)

if(NOT EMSCRIPTEN)
  message(FATAL_ERROR "Configure this directory with emcmake cmake.")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Threads need atomics on every object, including FetchContent libraries.
add_compile_options(-pthread)
add_link_options(-pthread)

if(NOT DEFINED SIM_BOARD)
  set(SIM_BOARD "wave_4b")
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/boards.cmake)
kern_board_load_by_name("${SIM_BOARD}")

if(NOT DEFINED SIM_LCD_H_RES)
  set(SIM_LCD_H_RES ${KERN_BOARD_WIDTH})
endif()
if(NOT DEFINED SIM_LCD_V_RES)
  set(SIM_LCD_V_RES ${KERN_BOARD_HEIGHT})
endif()

if(KERN_BOARD_PMIC STREQUAL "custom")
  set(BSP_HAS_PMIC TRUE)
  if(KERN_BOARD_CAN_POWER_OFF)
    set(BSP_PMIC_CAN_POWER_OFF TRUE)
  endif()
elseif(KERN_BOARD_PMIC STREQUAL "adc")
  set(BSP_BATTERY_ADC TRUE)
endif()

set(SIM_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../simulator)

include(FetchContent)

# --- mbedTLS, built from source for WebAssembly ---
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
  mbedtls
  URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(mbedtls)
set(MBEDTLS_INCLUDE_DIR ${mbedtls_SOURCE_DIR}/include)

# --- libwally-core ---
set(WALLY_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core)
add_library(wally STATIC
    ${WALLY_DIR}/kern_wally.c
    ../components/secure_memory/secret_alloc.c
    ${WALLY_DIR}/upstream/src/amalgamation/combined.c
)
target_include_directories(wally PUBLIC
    ../components/secure_memory/include
    ${WALLY_DIR}
    ${WALLY_DIR}/upstream/include
)
target_include_directories(wally PRIVATE
    ${WALLY_DIR}
    ${WALLY_DIR}/upstream
    ${WALLY_DIR}/upstream/src
    ${WALLY_DIR}/upstream/src/ccan
    ${WALLY_DIR}/upstream/src/secp256k1/include
)
target_compile_definitions(wally PRIVATE
    BUILD_MINIMAL=1
    BUILD_STANDARD_SECP=1
    ECMULT_WINDOW_SIZE=8
)
target_compile_definitions(wally PUBLIC WALLY_ABI_NO_ELEMENTS)
target_compile_options(wally PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(wally PUBLIC mbedcrypto)

# --- LVGL ---
set(LVGL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../managed_components/lvgl__lvgl)
if(NOT EXISTS "${LVGL_DIR}/src/lvgl.h")
  set(_kern_cached_lvgl ${SIM_ROOT}/build/_deps/lvgl_upstream-src)
  if(EXISTS "${_kern_cached_lvgl}/src/lvgl.h")
    set(LVGL_DIR ${_kern_cached_lvgl})
  else()
    FetchContent_Declare(
      lvgl_upstream
      GIT_REPOSITORY https://github.com/lvgl/lvgl.git
      GIT_TAG        v9.5.0
    )
    FetchContent_GetProperties(lvgl_upstream)
    if(NOT lvgl_upstream_POPULATED)
      FetchContent_Populate(lvgl_upstream)
    endif()
    set(LVGL_DIR ${lvgl_upstream_SOURCE_DIR})
  endif()
endif()
file(GLOB_RECURSE LVGL_SOURCES ${LVGL_DIR}/src/*.c)

set(APP_UI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../main/ui)

set(SIM_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/main_web.c
    ${SIM_ROOT}/platform/esp_idf_stubs/stubs.c
    ${APP_UI_DIR}/entropy_input.c
    ${APP_UI_DIR}/font_policy.c
    ${APP_UI_DIR}/theme.c
    ${APP_UI_DIR}/theme_widgets.c
    ${APP_UI_DIR}/assets/kern_logo_lvgl.c
    ${APP_UI_DIR}/assets/kern_logo_font.c
    ${APP_UI_DIR}/assets/icons_16.c
    ${APP_UI_DIR}/assets/icons_22.c
    ${APP_UI_DIR}/assets/icons_24.c
    ${APP_UI_DIR}/assets/icons_28.c
    ${APP_UI_DIR}/assets/icons_30.c
    ${APP_UI_DIR}/assets/icons_32.c
    ${APP_UI_DIR}/assets/icons_34.c
    ${APP_UI_DIR}/assets/icons_40.c
)

set(STUB_SOURCES
    ${SIM_ROOT}/platform/esp_idf_stubs/nvs_sim.c
    ${SIM_ROOT}/platform/esp_idf_stubs/sim_flash.c
    ${SIM_ROOT}/platform/esp_idf_stubs/sim_storage_hooks.c
    ${SIM_ROOT}/platform/esp_idf_stubs/efuse_hmac_sim.c
    ${SIM_ROOT}/platform/esp_idf_stubs/freertos_sim.c
    ${SIM_ROOT}/platform/esp_idf_stubs/fw_update_sim.c
    ${SIM_ROOT}/platform/esp_idf_stubs/secure_boot_sim.c
)

set(APP_UTIL_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/ui/display_cleanup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/session_cleanup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/secure_memory/secure_memory.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/bip39_filter.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/camera_pipeline.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/dice_quality.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/estimated_entropy.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/utf8.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/text_file.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/utils/worker_task.c
)

set(APP_CORE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/settings.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/nvs_secure.c
    ${SIM_ROOT}/platform/esp_idf_stubs/storage_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/pin.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/crypto_utils.c
    ${SIM_ROOT}/platform/esp_idf_stubs/pbkdf2_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/entropy_pool.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/kef.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/wallet.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_parse.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/dice_mnemonic.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/base43.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_validator.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/miniscript_policy.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/multisig_setup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/key.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/message_sign.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/payload_classify.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip322.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_audit.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_classify.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_sign.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_gate.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_parse.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_review.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/ss_whitelist.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/registry.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_crypto.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_keys.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_backup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_checksum.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip32_path.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/script_templates.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/address_match.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_branch.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_text.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/secp_hardening.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/crypto_init.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/self_test.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src/deflate_codec.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src/bbqr.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src/base32.c
)

set(APP_UI_SOURCES
    ${APP_UI_DIR}/address_label.c
    ${APP_UI_DIR}/dialog.c
    ${APP_UI_DIR}/dropdown_page.c
    ${APP_UI_DIR}/input_helpers.c
    ${APP_UI_DIR}/keyboard.c
    ${APP_UI_DIR}/menu.c
    ${APP_UI_DIR}/nav.c
    ${APP_UI_DIR}/numeric_keypad.c
    ${APP_UI_DIR}/oneshot.c
    ${APP_UI_DIR}/path_keypad.c
    ${APP_UI_DIR}/power.c
    ${APP_UI_DIR}/qr_grid_view.c
    ${APP_UI_DIR}/qr_widget.c
    ${APP_UI_DIR}/word_selector.c
    ${APP_UI_DIR}/wallet_source_picker.c
    ${APP_UI_DIR}/battery.c
    ${APP_UI_DIR}/key_info.c
    ${APP_UI_DIR}/text_fit.c
    ${APP_UI_DIR}/sankey.c
    ${APP_UI_DIR}/session.c
    ${APP_UI_DIR}/settings_row.c
)

set(PIN_PAGE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_page.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_unlock.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_setup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_settings.c
)

set(PLATFORM_SIM_SOURCES
    ${SIM_ROOT}/platform/bsp_sim/bsp_sim.c
    ${SIM_ROOT}/platform/bsp_sim/pmic_sim.c
    ${SIM_ROOT}/platform/sd_card_sim/sd_card_sim.c
    ${SIM_ROOT}/platform/video_sim/video_sim.c
    ${SIM_ROOT}/platform/video_sim/stb_image_impl.c
)

set(APP_PAGES_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages)
set(APP_PAGE_SOURCES
    ${APP_PAGES_DIR}/login/login.c
    ${APP_PAGES_DIR}/login/login_scan.c
    ${APP_PAGES_DIR}/login/login_settings.c
    ${APP_PAGES_DIR}/login/security_settings.c
    ${APP_PAGES_DIR}/login/secure_boot_page.c
    ${APP_PAGES_DIR}/login/about.c
    ${APP_PAGES_DIR}/load_mnemonic/load_menu.c
    ${APP_PAGES_DIR}/load_mnemonic/load_storage.c
    ${APP_PAGES_DIR}/load_mnemonic/manual_input.c
    ${APP_PAGES_DIR}/load_mnemonic/word_numbers_input.c
    ${APP_PAGES_DIR}/new_mnemonic/new_mnemonic_menu.c
    ${APP_PAGES_DIR}/new_mnemonic/dice_rolls.c
    ${APP_PAGES_DIR}/new_mnemonic/entropy_from_camera.c
    ${APP_PAGES_DIR}/home/home.c
    ${APP_PAGES_DIR}/home/advanced_tools.c
    ${APP_PAGES_DIR}/home/bip85.c
    ${APP_PAGES_DIR}/home/mnemonic_xor.c
    ${APP_PAGES_DIR}/home/addresses.c
    ${APP_PAGES_DIR}/home/public_key.c
    ${APP_PAGES_DIR}/home/backup/backup_menu.c
    ${APP_PAGES_DIR}/home/backup/mnemonic_qr.c
    ${APP_PAGES_DIR}/home/backup/mnemonic_words.c
    ${APP_PAGES_DIR}/settings/descriptor_manager.c
    ${APP_PAGES_DIR}/settings/wallet_settings.c
    ${APP_PAGES_DIR}/settings/registered_descriptors.c
    ${APP_PAGES_DIR}/settings/firmware_update.c
    ${APP_PAGES_DIR}/settings/self_test_page.c
    ${APP_PAGES_DIR}/bip_flow/bip388.c
    ${APP_PAGES_DIR}/bip_flow/bip_flow.c
    ${APP_PAGES_DIR}/shared/address_checker.c
    ${APP_PAGES_DIR}/shared/descriptor_loader.c
    ${APP_PAGES_DIR}/shared/kef_decrypt_page.c
    ${APP_PAGES_DIR}/shared/kef_encrypt_page.c
    ${APP_PAGES_DIR}/shared/key_confirmation.c
    ${APP_PAGES_DIR}/shared/mnemonic_editor.c
    ${APP_PAGES_DIR}/shared/qr_scanner.c
    ${APP_PAGES_DIR}/shared/qr_viewer.c
    ${APP_PAGES_DIR}/shared/sd_file_browser.c
    ${APP_PAGES_DIR}/shared/storage_browser.c
    ${APP_PAGES_DIR}/shared/text_input_scan.c
    ${APP_PAGES_DIR}/shared/wipe_flash_dialog.c
    ${APP_PAGES_DIR}/capture_entropy.c
    ${APP_PAGES_DIR}/disclaimer.c
    ${APP_PAGES_DIR}/load_descriptor_storage.c
    ${APP_PAGES_DIR}/passphrase.c
    ${APP_PAGES_DIR}/screensaver.c
    ${APP_PAGES_DIR}/session_lock.c
    ${APP_PAGES_DIR}/store_descriptor.c
    ${APP_PAGES_DIR}/store_mnemonic.c
    ${APP_PAGES_DIR}/scan/scan.c
    ${APP_PAGES_DIR}/scan/scan_handlers.c
    ${APP_PAGES_DIR}/scan/scan_message_sign.c
    ${APP_PAGES_DIR}/scan/scan_psbt_review.c
    ${APP_PAGES_DIR}/scan/scan_psbt_sign.c
    ${APP_PAGES_DIR}/scan/scan_review_widgets.c
    ${APP_PAGES_DIR}/scan/psbt_sign_policy.c
    ${APP_PAGES_DIR}/load/load.c
)

set(QR_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/qr/seedqr.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/qr/parser.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/qr/export.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/qr/scanner_engine.c
)

file(GLOB KQUIRC_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/src/*.c)
file(GLOB_RECURSE CUR_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/../components/cUR/src/*.c)
file(GLOB BIP138_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip138/src/*.c)
file(GLOB BIP377_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip377/src/*.c)

add_library(lvgl STATIC ${LVGL_SOURCES})
target_include_directories(lvgl PUBLIC
    ${LVGL_DIR}
    ${LVGL_DIR}/src
)
target_include_directories(lvgl PRIVATE
    ${SIM_ROOT}
)
target_compile_definitions(lvgl PRIVATE
    LV_CONF_INCLUDE_SIMPLE
    SIM_LCD_H_RES=${SIM_LCD_H_RES}
    SIM_LCD_V_RES=${SIM_LCD_V_RES}
    lv_refr_now=kern_lv_refr_now_real
)
target_compile_options(lvgl PRIVATE -pthread -sUSE_SDL=2)

add_executable(kern_web
    ${SIM_SOURCES}
    ${STUB_SOURCES}
    ${APP_UTIL_SOURCES}
    ${APP_CORE_SOURCES}
    ${APP_UI_SOURCES}
    ${PIN_PAGE_SOURCES}
    ${APP_PAGE_SOURCES}
    ${QR_SOURCES}
    ${PLATFORM_SIM_SOURCES}
    ${KQUIRC_SOURCES}
    ${CUR_SOURCES}
    ${BIP138_SOURCES}
    ${BIP377_SOURCES}
)

include(${CMAKE_CURRENT_SOURCE_DIR}/../main/core/sb_digests.cmake)
kern_generate_sb_digests(${CMAKE_CURRENT_BINARY_DIR}/generated)

target_include_directories(kern_web PRIVATE
    ${SIM_ROOT}/platform/esp_idf_stubs/include
    ${SIM_ROOT}/platform/bsp_sim/include
    ${SIM_ROOT}/platform/video_sim/include
    ${SIM_ROOT}/platform/sd_card_sim/include
    ${SIM_ROOT}/platform
    ${SIM_ROOT}
    ${MBEDTLS_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../main
    ${CMAKE_CURRENT_BINARY_DIR}/generated
    ${CMAKE_CURRENT_SOURCE_DIR}/../components
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip138/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip377/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/cUR/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/video
    ${LVGL_DIR}
    ${LVGL_DIR}/src
    ../components/secure_memory/include
)

target_compile_definitions(kern_web PRIVATE
    SIMULATOR=1
    LV_CONF_INCLUDE_SIMPLE
    SIM_LCD_H_RES=${SIM_LCD_H_RES}
    SIM_LCD_V_RES=${SIM_LCD_V_RES}
    K_QUIRC_ADAPTIVE_THRESHOLD
    K_QUIRC_BILINEAR_THRESHOLD
    $<$<BOOL:${BSP_HAS_PMIC}>:BSP_HAS_PMIC=1>
    $<$<BOOL:${BSP_PMIC_CAN_POWER_OFF}>:BSP_PMIC_CAN_POWER_OFF=1>
    $<$<BOOL:${BSP_BATTERY_ADC}>:BSP_BATTERY_ADC=1>
    ${KERN_BOARD_KCONFIG}=1
    "CONFIG_KERN_BOARD_NAME=\"${SIM_BOARD}\""
)

target_compile_options(kern_web PRIVATE
    -Wall -Wextra
    -Wno-unused-parameter
    -Wno-unused-function
    -Wno-sign-compare
    -Wno-missing-field-initializers
    -Wno-type-limits
    -include mbedtls_compat.h
    -pthread
    -sUSE_SDL=2
    -sUSE_ZLIB=1
)

target_link_libraries(kern_web PRIVATE
    lvgl
    m
    wally
    mbedtls
    mbedx509
    mbedcrypto
)

set_target_properties(kern_web PROPERTIES OUTPUT_NAME kern SUFFIX ".js")

target_link_options(kern_web PRIVATE
    -pthread
    -sUSE_SDL=2
    -sUSE_ZLIB=1
    -sMODULARIZE=1
    -sEXPORT_NAME=createKernModule
    -sEXPORTED_RUNTIME_METHODS=FS,IDBFS,ccall,cwrap,callMain
    -sEXPORTED_FUNCTIONS=_main,_malloc,_free,_kern_web_camera_streaming,_kern_web_camera_width,_kern_web_camera_height,_kern_web_set_camera_frame
    -sFORCE_FILESYSTEM=1
    -sINITIAL_MEMORY=134217728
    -sSTACK_SIZE=2097152
    -sDEFAULT_PTHREAD_STACK_SIZE=2097152
    -sPTHREAD_POOL_SIZE=8
    -sINVOKE_RUN=0
    -sEXIT_RUNTIME=0
    -sENVIRONMENT=web,worker
    -lidbfs.js
    -sNO_EXIT_RUNTIME=1
)
