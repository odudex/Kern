cmake_minimum_required(VERSION 3.22)
project(kern_simulator C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Board identity (passed from justfile, default wave_4b)
if(NOT DEFINED SIM_BOARD)
  set(SIM_BOARD "wave_4b")
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/boards.cmake)
kern_board_load_by_name("${SIM_BOARD}")

# Configurable display resolution (defaults to the selected board's panel)
if(NOT DEFINED SIM_LCD_H_RES)
  set(SIM_LCD_H_RES ${KERN_BOARD_WIDTH})
endif()
if(NOT DEFINED SIM_LCD_V_RES)
  set(SIM_LCD_V_RES ${KERN_BOARD_HEIGHT})
endif()

# Board feature flags derived from boards.json
if(KERN_BOARD_PMIC STREQUAL "custom")
  set(BSP_HAS_PMIC TRUE)
  if(KERN_BOARD_CAN_POWER_OFF)
    set(BSP_PMIC_CAN_POWER_OFF TRUE)
  endif()
elseif(KERN_BOARD_PMIC STREQUAL "adc")
  set(BSP_BATTERY_ADC TRUE)
endif()

find_package(SDL2 REQUIRED)
find_package(Threads REQUIRED)

# --- mbedTLS (required for crypto_utils.c, pin.c, kef.c, efuse_hmac_sim.c) ---
find_library(MBEDTLS_LIB    mbedtls)
find_library(MBEDCRYPTO_LIB mbedcrypto)
find_library(MBEDX509_LIB   mbedx509)
find_path(MBEDTLS_INCLUDE_DIR NAMES mbedtls/pkcs5.h mbedtls/private/pkcs5.h)
if(NOT MBEDTLS_LIB OR NOT MBEDCRYPTO_LIB)
  message(FATAL_ERROR
    "mbedTLS not found. Install with: sudo apt install libmbedtls-dev")
endif()
if(NOT MBEDTLS_INCLUDE_DIR AND MBEDTLS_LIB)
  get_filename_component(_mbedtls_lib_dir "${MBEDTLS_LIB}" DIRECTORY)
  get_filename_component(_mbedtls_prefix "${_mbedtls_lib_dir}" DIRECTORY)
  set(MBEDTLS_INCLUDE_DIR "${_mbedtls_prefix}/include")
endif()

# --- libwally-core (native desktop build) ---
set(WALLY_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../components/libwally-core)

add_library(wally STATIC
    ${WALLY_DIR}/kern_wally.c
    ../components/secure_memory/secret_alloc.c
    ${WALLY_DIR}/kern_combined.c
)
set_target_properties(wally PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(wally PUBLIC
    ../components/secure_memory/include
    ${WALLY_DIR}
    ${WALLY_DIR}/upstream/include
    ${WALLY_DIR}/upstream/src/secp256k1/include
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
    ECMULT_WINDOW_SIZE=8
)

if(APPLE)
    # macOS lacks explicit_bzero; wally_internal_bzero() tries memset_s first
    target_compile_definitions(wally PRIVATE HAVE_MEMSET_S=1 __STDC_WANT_LIB_EXT1__=1)
endif()

# Changes the public struct layouts, so every user of the headers needs it.
target_compile_definitions(wally PUBLIC WALLY_ABI_NO_ELEMENTS)

target_compile_options(wally PRIVATE
    -Wall -Wextra -Wno-unused-parameter
    -fstack-protector-strong
)

target_link_libraries(wally PUBLIC
    ${MBEDCRYPTO_LIB}
)

# --- LVGL ---
include(FetchContent)
set(LVGL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../managed_components/lvgl__lvgl)
if(NOT EXISTS "${LVGL_DIR}/src/lvgl.h")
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
file(GLOB_RECURSE LVGL_SOURCES ${LVGL_DIR}/src/*.c)

set(APP_UI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../main/ui)

# --- Simulator entry point and theme ---
set(SIM_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/main_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/stubs.c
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

# --- ESP-IDF stubs (NVS, FreeRTOS, eFuse, storage) ---
set(STUB_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/nvs_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/sim_flash.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/sim_storage_hooks.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/efuse_hmac_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/freertos_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/fw_update_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/secure_boot_sim.c
)

# --- Application utilities ---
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

# --- Core application modules ---
set(APP_CORE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/settings.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/nvs_secure.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/storage_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/pin.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/crypto_utils.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/pbkdf2_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/entropy_pool.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/kef.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/wallet.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_parse.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/dice_mnemonic.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/base43.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_validator.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_keys.c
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
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/musig_psbt.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/nonce_cache.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_parse.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/psbt_review.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/ss_whitelist.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/registry.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_crypto.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_keys.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip138_backup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_checksum.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_type.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/musig_leaves.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/bip32_path.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/script_templates.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/address_match.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_branch.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/descriptor_text.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/secp_hardening.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/crypto_init.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/self_test.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/dleq.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/silent_payments.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/sp_psbt.c
    # Shared zlib adapter used by KEF and BBQr
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src/deflate_codec.c
    # bbqr (multi-part QR encoding)
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src/bbqr.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src/base32.c
)

# --- UI components ---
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
    ${APP_UI_DIR}/word_grid.c
    ${APP_UI_DIR}/word_selector.c
    ${APP_UI_DIR}/wallet_source_picker.c
    ${APP_UI_DIR}/battery.c
    ${APP_UI_DIR}/key_info.c
    ${APP_UI_DIR}/text_fit.c
    ${APP_UI_DIR}/sankey.c
    ${APP_UI_DIR}/session.c
    ${APP_UI_DIR}/settings_row.c
)

# --- PIN pages ---
set(PIN_PAGE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_page.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_unlock.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_setup.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages/pin/pin_settings.c
)

# --- Platform simulators (BSP, SD card, video/camera) ---
option(SIM_WEBCAM "Enable webcam capture" OFF)

set(PLATFORM_SIM_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/bsp_sim/bsp_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/bsp_sim/pmic_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/sd_card_sim/sd_card_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/video_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/stb_image_impl.c
)

if(SIM_WEBCAM)
    # v4l2_capture uses real kernel V4L2 headers (not the ESP-IDF stubs),
    # so it is compiled as a separate library without the stubs include path.
    if(APPLE)
        enable_language(OBJCXX)
        add_library(v4l2_capture STATIC
            ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/v4l2_capture_macos.mm
        )
        find_library(AVFOUNDATION_FRAMEWORK AVFoundation)
        find_library(COREMEDIA_FRAMEWORK CoreMedia)
        find_library(COREVIDEO_FRAMEWORK CoreVideo)
        find_library(FOUNDATION_FRAMEWORK Foundation)
        target_link_libraries(v4l2_capture PRIVATE
            ${AVFOUNDATION_FRAMEWORK}
            ${COREMEDIA_FRAMEWORK}
            ${COREVIDEO_FRAMEWORK}
            ${FOUNDATION_FRAMEWORK}
        )
        set_source_files_properties(
            ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/v4l2_capture_macos.mm
            PROPERTIES COMPILE_FLAGS "-fobjc-arc"
        )
    else()
        add_library(v4l2_capture STATIC
            ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/v4l2_capture.c
        )
    endif()
    set_target_properties(v4l2_capture PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(v4l2_capture PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/include
        ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim
    )
    target_compile_options(v4l2_capture PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# --- Application pages ---
set(APP_PAGES_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../main/pages)
set(APP_PAGE_SOURCES
    # Login flow
    ${APP_PAGES_DIR}/login/login.c
    ${APP_PAGES_DIR}/login/login_scan.c
    ${APP_PAGES_DIR}/login/login_settings.c
    ${APP_PAGES_DIR}/login/security_settings.c
    ${APP_PAGES_DIR}/login/secure_boot_page.c
    ${APP_PAGES_DIR}/login/about.c
    # Load mnemonic
    ${APP_PAGES_DIR}/load_mnemonic/load_menu.c
    ${APP_PAGES_DIR}/load_mnemonic/load_storage.c
    ${APP_PAGES_DIR}/load_mnemonic/manual_input.c
    ${APP_PAGES_DIR}/load_mnemonic/word_numbers_input.c
    # New mnemonic
    ${APP_PAGES_DIR}/new_mnemonic/new_mnemonic_menu.c
    ${APP_PAGES_DIR}/new_mnemonic/dice_rolls.c
    ${APP_PAGES_DIR}/new_mnemonic/entropy_from_camera.c
    # Home
    ${APP_PAGES_DIR}/home/home.c
    ${APP_PAGES_DIR}/home/advanced_tools.c
    ${APP_PAGES_DIR}/home/bip85.c
    ${APP_PAGES_DIR}/home/mnemonic_xor.c
    ${APP_PAGES_DIR}/home/addresses.c
    ${APP_PAGES_DIR}/home/public_key.c
    ${APP_PAGES_DIR}/home/backup/backup_menu.c
    ${APP_PAGES_DIR}/home/backup/mnemonic_qr.c
    ${APP_PAGES_DIR}/home/backup/mnemonic_words.c
    # Settings
    ${APP_PAGES_DIR}/settings/descriptor_manager.c
    ${APP_PAGES_DIR}/settings/wallet_settings.c
    ${APP_PAGES_DIR}/settings/registered_descriptors.c
    ${APP_PAGES_DIR}/settings/firmware_update.c
    ${APP_PAGES_DIR}/settings/self_test_page.c
    # Shared pages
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
    # Top-level pages
    ${APP_PAGES_DIR}/capture_entropy.c
    ${APP_PAGES_DIR}/disclaimer.c
    ${APP_PAGES_DIR}/load_descriptor_storage.c
    ${APP_PAGES_DIR}/passphrase.c
    ${APP_PAGES_DIR}/screensaver.c
    ${APP_PAGES_DIR}/session_lock.c
    ${APP_PAGES_DIR}/store_descriptor.c
    ${APP_PAGES_DIR}/store_mnemonic.c
    # Scan page
    ${APP_PAGES_DIR}/scan/scan.c
    ${APP_PAGES_DIR}/scan/scan_handlers.c
    ${APP_PAGES_DIR}/scan/scan_message_sign.c
    ${APP_PAGES_DIR}/scan/scan_psbt_review.c
    ${APP_PAGES_DIR}/scan/scan_psbt_sign.c
    ${APP_PAGES_DIR}/scan/scan_review_widgets.c
    ${APP_PAGES_DIR}/scan/psbt_sign_policy.c
    # Load page
    ${APP_PAGES_DIR}/load/load.c
)

# --- QR + k_quirc + cUR ---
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

add_library(lvgl STATIC
    ${LVGL_SOURCES}
)
set_target_properties(lvgl PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(lvgl PUBLIC
    ${LVGL_DIR}
    ${LVGL_DIR}/src
    # Debian's libsdl2-dev drops headers straight under /usr/include (already
    # a default search path), but Homebrew's puts them under a non-default
    # prefix; SDL2_INCLUDE_DIRS covers both without changing the Linux path.
    ${SDL2_INCLUDE_DIRS}
)
target_include_directories(lvgl PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_compile_definitions(lvgl PRIVATE
    LV_CONF_INCLUDE_SIMPLE
    SIM_LCD_H_RES=${SIM_LCD_H_RES}
    SIM_LCD_V_RES=${SIM_LCD_V_RES}
    lv_refr_now=kern_lv_refr_now_real
)
target_link_libraries(lvgl PUBLIC
    ${SDL2_LIBRARIES}
)

# --- bip_nonces_cache: the firmware's Rust staticlib, built for the host. The
# MuSig2 signer reaches its nonce cache sessions through it. ---
set(NONCES_CACHE_TARGET_DIR ${CMAKE_CURRENT_BINARY_DIR}/kern_bip_nonces_cache)
set(NONCES_CACHE_LIB ${NONCES_CACHE_TARGET_DIR}/release/${CMAKE_STATIC_LIBRARY_PREFIX}kern_bip_nonces_cache${CMAKE_STATIC_LIBRARY_SUFFIX})
find_program(CARGO_EXECUTABLE cargo REQUIRED)
# Always runs: cargo tracks the crate sources and only relinks on a change
add_custom_target(bip_nonces_cache_rust
    COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${NONCES_CACHE_TARGET_DIR}
            ${CARGO_EXECUTABLE} build --release
            --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip_nonces_cache/Cargo.toml
    BYPRODUCTS ${NONCES_CACHE_LIB}
    COMMENT "Building bip_nonces_cache for the host"
    VERBATIM
)
add_library(kern_bip_nonces_cache STATIC IMPORTED GLOBAL)
set_target_properties(kern_bip_nonces_cache PROPERTIES IMPORTED_LOCATION ${NONCES_CACHE_LIB})
add_dependencies(kern_bip_nonces_cache bip_nonces_cache_rust)

add_executable(kern_simulator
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

# Include paths — order matters: simulator headers shadow ESP-IDF
target_include_directories(kern_simulator PRIVATE
    # Simulator stubs (highest priority — shadow ESP-IDF headers)
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/bsp_sim/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/video_sim/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/sd_card_sim/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform               # sdkconfig.h
    ${CMAKE_CURRENT_SOURCE_DIR}                         # lv_conf.h
    ${MBEDTLS_INCLUDE_DIR}
    # Application source tree
    ${CMAKE_CURRENT_SOURCE_DIR}/../main                 # ui/theme.h, core/, utils/, pages/
    ${CMAKE_CURRENT_BINARY_DIR}/generated               # kern_sb_digests.h
    # Component headers (for kef.c -> deflate_codec, cUR, k_quirc, video)
    ${CMAKE_CURRENT_SOURCE_DIR}/../components
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bbqr/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip138/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip377/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip_nonces_cache/upstream/bip-nonces-cache-ll/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/k_quirc/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/cUR/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/video
    # LVGL
    ${LVGL_DIR}
    ${LVGL_DIR}/src
    ${SDL2_INCLUDE_DIRS}
)

target_compile_definitions(kern_simulator PRIVATE
    SIMULATOR=1
    LV_CONF_INCLUDE_SIMPLE
    SIM_LCD_H_RES=${SIM_LCD_H_RES}
    SIM_LCD_V_RES=${SIM_LCD_V_RES}
    K_QUIRC_ADAPTIVE_THRESHOLD
    K_QUIRC_BILINEAR_THRESHOLD
    $<$<BOOL:${SIM_WEBCAM}>:SIM_WEBCAM=1>
    $<$<BOOL:${BSP_HAS_PMIC}>:BSP_HAS_PMIC=1>
    $<$<BOOL:${BSP_PMIC_CAN_POWER_OFF}>:BSP_PMIC_CAN_POWER_OFF=1>
    $<$<BOOL:${BSP_BATTERY_ADC}>:BSP_BATTERY_ADC=1>
    ${KERN_BOARD_KCONFIG}=1
    "CONFIG_KERN_BOARD_NAME=\"${SIM_BOARD}\""
)

target_compile_options(kern_simulator PRIVATE
    -Wall -Wextra
    -Werror=vla
    -Wno-unused-parameter
    -Wno-unused-function
    -Wno-sign-compare
    -Wno-missing-field-initializers
    -Wno-type-limits
    # Matches the firmware build: the k_quirc and cUR entry points report
    # failure only through their return value.
    -Werror=unused-result
    -include mbedtls_compat.h
    # Hardening — the simulator parses untrusted input (image files, NVS
    # files, V4L2 frames). These flags are cheap and standard for any host
    # binary in that situation.
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
    -fPIE
)
set_target_properties(kern_simulator PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(APPLE)
else()
    target_link_options(kern_simulator PRIVATE
        # Hardening linker flags
        -pie
        -Wl,-z,relro
        -Wl,-z,now
        -Wl,-z,noexecstack
    )
endif()

target_link_libraries(kern_simulator PRIVATE
    lvgl
    ${SDL2_LIBRARIES}
    Threads::Threads
    m
    wally
    kern_bip_nonces_cache
    ${CMAKE_DL_LIBS}
    ${MBEDTLS_LIB}
    ${MBEDCRYPTO_LIB}
    ${MBEDX509_LIB}
    z
    $<$<BOOL:${SIM_WEBCAM}>:v4l2_capture>
)

add_executable(kern_sim_storage_smoke
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/storage_smoke.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/storage_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/freertos_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/kef.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/base43.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/crypto_utils.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/pbkdf2_sim.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../main/core/entropy_pool.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src/deflate_codec.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/stubs.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/sim_flash.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/sim_storage_hooks.c
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/sd_card_sim/sd_card_sim.c
)

target_include_directories(kern_sim_storage_smoke PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/esp_idf_stubs/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/bip138/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform/sd_card_sim/include
    ${CMAKE_CURRENT_SOURCE_DIR}/platform
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${MBEDTLS_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../main
    ${CMAKE_CURRENT_SOURCE_DIR}/../components
    ${CMAKE_CURRENT_SOURCE_DIR}/../components/deflate_codec/src
)

target_compile_definitions(kern_sim_storage_smoke PRIVATE
    SIMULATOR=1
)

target_compile_options(kern_sim_storage_smoke PRIVATE
    -Wall -Wextra
    -Wno-unused-parameter
    -Wno-unused-function
    -include mbedtls_compat.h
)

target_link_libraries(kern_sim_storage_smoke PRIVATE
    m
    pthread
    ${MBEDTLS_LIB}
    ${MBEDCRYPTO_LIB}
    ${MBEDX509_LIB}
    z
)

enable_testing()
add_test(NAME storage_smoke COMMAND kern_sim_storage_smoke)

target_include_directories(kern_simulator PRIVATE ../components/secure_memory/include)
if(NOT APPLE)
    target_link_options(kern_simulator PRIVATE -Wl,--wrap=free -Wl,--wrap=realloc)
endif()

# Reuse the real application/platform objects in lifecycle regression tests.
get_target_property(cleanup_runtime_sources kern_simulator SOURCES)
list(REMOVE_ITEM cleanup_runtime_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/src/main_sim.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/../components/secure_memory/secure_memory.c")
add_library(kern_sim_runtime OBJECT ${cleanup_runtime_sources})
foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES)
    get_target_property(runtime_${prop} kern_simulator ${prop})
    set_property(TARGET kern_sim_runtime PROPERTY ${prop} "${runtime_${prop}}")
endforeach()
set_property(TARGET kern_simulator PROPERTY SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/main_sim.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/../components/secure_memory/secure_memory.c"
    $<TARGET_OBJECTS:kern_sim_runtime>)

# Renders the main pages to PNG files; scripts/screenshots.sh runs it per board.
add_executable(kern_sim_screenshots
    src/screenshots.c
    ../components/secure_memory/secure_memory.c
    $<TARGET_OBJECTS:kern_sim_runtime>)
foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES LINK_OPTIONS)
    get_target_property(screenshots_${prop} kern_simulator ${prop})
    if(screenshots_${prop})
        set_property(TARGET kern_sim_screenshots PROPERTY ${prop} "${screenshots_${prop}}")
    endif()
endforeach()

if(NOT APPLE)
    add_executable(kern_sim_cleanup
        tests/cleanup.c
        ../components/secure_memory/secure_memory.c
        $<TARGET_OBJECTS:kern_sim_runtime>)
    foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES LINK_OPTIONS)
        get_target_property(test_${prop} kern_simulator ${prop})
        set_property(TARGET kern_sim_cleanup PROPERTY ${prop} "${test_${prop}}")
    endforeach()
    target_compile_definitions(kern_sim_cleanup PRIVATE SECURE_MEMORY_TEST_OBSERVER)
    target_compile_options(kern_sim_cleanup PRIVATE -UNDEBUG)
    target_link_options(kern_sim_cleanup PRIVATE -Wl,--wrap=strdup -Wl,--wrap=kern_secret_strdup)
    add_test(NAME sensitive_cleanup COMMAND kern_sim_cleanup)
    set_tests_properties(sensitive_cleanup PROPERTIES TIMEOUT 30)

    add_executable(kern_sim_scan_registry
        tests/scan_registry.c
        ../components/secure_memory/secure_memory.c
        $<TARGET_OBJECTS:kern_sim_runtime>)
    foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES LINK_OPTIONS)
        get_target_property(test_${prop} kern_simulator ${prop})
        set_property(TARGET kern_sim_scan_registry PROPERTY ${prop} "${test_${prop}}")
    endforeach()
    target_compile_options(kern_sim_scan_registry PRIVATE -UNDEBUG)
    add_test(NAME scan_registry COMMAND kern_sim_scan_registry)
    set_tests_properties(scan_registry PROPERTIES TIMEOUT 30)

    add_executable(kern_sim_bip_flow
        tests/bip_flow.c
        ../components/secure_memory/secure_memory.c
        $<TARGET_OBJECTS:kern_sim_runtime>)
    foreach(prop INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES LINK_OPTIONS)
        get_target_property(test_${prop} kern_simulator ${prop})
        set_property(TARGET kern_sim_bip_flow PROPERTY ${prop} "${test_${prop}}")
    endforeach()
    target_compile_options(kern_sim_bip_flow PRIVATE -UNDEBUG)
    target_link_options(kern_sim_bip_flow PRIVATE -Wl,--wrap=qr_viewer_page_create_with_binary -Wl,--wrap=wallet_descriptor_parse)
    add_test(NAME bip_flow COMMAND kern_sim_bip_flow)
    set_tests_properties(bip_flow PROPERTIES TIMEOUT 30)
endif()
