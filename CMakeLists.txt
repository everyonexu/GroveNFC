# Generated Cmake Pico project file

cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Initialise pico_sdk from installed location
# (note this can come from environment, CMake cache etc)

# == DO NOT EDIT THE FOLLOWING LINES for the Raspberry Pi Pico VS Code Extension to work ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.0)
set(toolchainVersion 13_3_Rel1)
set(picotoolVersion 2.3.0)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================================================================
set(PICO_BOARD pico CACHE STRING "Board type")

# Pull in Raspberry Pi Pico SDK (must be before project)
include(pico_sdk_import.cmake)

project(Pico_NFC C CXX ASM)

# Initialise the Raspberry Pi Pico SDK
pico_sdk_init()

# Add executable. Default name is the project name, version 0.1

add_executable(Pico_NFC
  ${PICO_SDK_PATH}/lib/tinyusb/lib/fatfs/source/ff.c
  ${PICO_SDK_PATH}/lib/tinyusb/lib/fatfs/source/ffsystem.c
  ${PICO_SDK_PATH}/lib/tinyusb/lib/fatfs/source/ffunicode.c  
        Pico_NFC.c
        ##############
        ##############
        1-USB/flash.c
        1-USB/fatfs_driver.c
        1-USB/usb_msc_driver.c
        1-USB/usb_descriptors.c
        1-USB/X_FAT12.c
        1-USB/X_CDC.c
        #1-USB/X_CLI.c
        ##############
        2-NFC/Felica/X_FELICA_App.c
        2-NFC/ISO15/X_ISO15_App.c
        2-NFC/ISO14B/X_ISO14B_App.c
        2-NFC/ISO14A/X_ISO14A_App.c
        ##M1################
        2-NFC/ISO14A/Mifare/X_Crapto1.c
        2-NFC/ISO14A/Mifare/X_Crypto1.c
        2-NFC/ISO14A/Mifare/X_Mifare.c
        2-NFC/ISO14A/Mifare/X_mf1_toolbox.c
        2-NFC/ISO14A/Mifare/X_mf1_hardnested.c
        2-NFC/ISO14A/Mifare/X_mf1_staticnested.c
        2-NFC/ISO14A/Mifare/X_mf1_nested.c
        2-NFC/ISO14A/Mifare/X_mf1_darkside.c
        2-NFC/ISO14A/Mifare/X_mf1_dict.c

        2-NFC/ISO14A/Mifare/X_mfkey.c
        2-NFC/ISO14A/Mifare/X_nested.c
        2-NFC/ISO14A/Mifare/X_darkside.c

        2-NFC/ISO14A/Amiibo/amiibo.c
        2-NFC/ISO14A/Amiibo/drbg.c
        2-NFC/ISO14A/Amiibo/keygen.c
        2-NFC/ISO14A/Amiibo/amiibo_demo.c
        ##################
        2-NFC/ISO14A/Mifare/X_Mifare_Sim.c
        2-NFC/ISO14A/Ntag/X_Ntag.c
        ##################
        3-LCD/LCD_Driver.c
        3-LCD/UI_Timer.c
        3-LCD/boot_reason.c
        ##################
        4-I2C/X_I2C.c
        4-I2C/I2C_Function.c
        ##################
        5-PN532Killer/pn532killer.c
        5-PN532Killer/uart.c
        )

pico_set_program_name(Pico_NFC "Pico_NFC")
pico_set_program_version(Pico_NFC "0.1")

# Modify the below lines to enable/disable output over UART/USB
pico_enable_stdio_uart(Pico_NFC 1)
pico_enable_stdio_usb(Pico_NFC 0)

# Add the standard library to the build
# target_link_libraries(Pico_NFC
#         pico_stdlib)

# Add the standard include files to the build
# target_include_directories(Pico_NFC PRIVATE
#   ${CMAKE_CURRENT_LIST_DIR}
# )

# Make sure TinyUSB can find tusb_config.h
target_include_directories(Pico_NFC PUBLIC
        ${CMAKE_CURRENT_LIST_DIR}/1-USB)
# Make sure Amiibo can find mbedtls_config.h
target_include_directories(Pico_NFC PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)

# Add any user requested libraries
target_link_libraries(Pico_NFC 
        pico_stdlib
        pico_mbedtls
        pico_multicore
        tinyusb_device
        hardware_flash
        ##############
        hardware_adc
        hardware_clocks
        hardware_pio
        hardware_pwm
        hardware_timer
        ##############
        hardware_i2c
        hardware_uart
        hardware_spi
        hardware_exception
        )

########################################################
# Link against the static library and Pico SDK libraries
target_link_libraries(Pico_NFC
    ${CMAKE_CURRENT_LIST_DIR}/libNFC/ISO14A/lib_ps_iso14a.a
    ${CMAKE_CURRENT_LIST_DIR}/libNFC/ISO14B/lib_ps_iso14b.a
    ${CMAKE_CURRENT_LIST_DIR}/libNFC/ISO15/lib_ps_iso15.a
    ${CMAKE_CURRENT_LIST_DIR}/libNFC/Felica/lib_ps_felica.a
    ${CMAKE_CURRENT_LIST_DIR}/libNFC/Comm/lib_ps_comm.a
 )
#########################################################

# run in ram
# pico_set_binary_type(Pico_NFC copy_to_ram)

# Add the standard include files to the build
target_include_directories(Pico_NFC 
    PRIVATE
    ${PICO_SDK_PATH}/lib/tinyusb/lib/fatfs/source
    ${CMAKE_CURRENT_LIST_DIR}
)

target_compile_definitions(Pico_NFC
  PRIVATE
  -DCFG_TUSB_MCU=OPT_MCU_RP2040
)

pico_add_extra_outputs(Pico_NFC)

# Increase the SPI Flash clock divider setting to 4.
pico_define_boot_stage2(slower_boot2 ${PICO_DEFAULT_BOOT_STAGE2_FILE})
target_compile_definitions(slower_boot2 PRIVATE PICO_FLASH_SPI_CLKDIV=4)
pico_set_boot_stage2(Pico_NFC slower_boot2)

# add timestamp
string(TIMESTAMP CURRENT_TIME %Y%m%d_%H%M)
# file name with timestamp
set(TIMESTAMPED_UF2_FILE "${CMAKE_CURRENT_BINARY_DIR}/GroveNFC_${CURRENT_TIME}.uf2")
# copy uf2 file
add_custom_command(TARGET Pico_NFC POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy
        "${CMAKE_CURRENT_BINARY_DIR}/Pico_NFC.uf2"
        ${TIMESTAMPED_UF2_FILE}
    COMMENT "Copying uf2 file to timestamped version"
)

string(APPEND CMAKE_EXE_LINKER_FLAGS " -Wl,--print-memory-usage")
 