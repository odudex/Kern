if(CONFIG_KERN_BOARD_GUITION_43)
    idf_component_register(
        SRCS "ov02c10.c"
        INCLUDE_DIRS "include"
        PRIV_INCLUDE_DIRS "private_include"
        REQUIRES esp_cam_sensor
        PRIV_REQUIRES esp_driver_gpio
    )
    # The detect entry lives in a linker section that nothing references.
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-u ov02c10_detect")
else()
    idf_component_register(
        REQUIRES esp_cam_sensor
    )
endif()
