# esp_cam_sensor picks the IPA tuning of its own sensors the same way.
if(CONFIG_KERN_BOARD_GUITION_43)
    if(CONFIG_ESP32P4_SELECTS_REV_LESS_V3)
        idf_build_set_property(ESP_IPA_JSON_CONFIG_FILE_PATH "${COMPONENT_PATH}/cfg/ov02c10_kern_p4_eco4.json" APPEND)
    else()
        idf_build_set_property(ESP_IPA_JSON_CONFIG_FILE_PATH "${COMPONENT_PATH}/cfg/ov02c10_kern_p4_eco5.json" APPEND)
    endif()
endif()
