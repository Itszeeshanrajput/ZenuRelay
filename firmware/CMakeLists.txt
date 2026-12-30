cmake_minimum_required(VERSION 3.22)
# PROJECT_VER feeds esp_app_desc.version, which the OTA gate compares.
# Without it IDF embeds "1" and every OTA is rejected as not-newer (v1.1.2 bug).
# Keep in sync with FW_VERSION in main/app.h and version.txt; package.sh verifies the bin.
set(PROJECT_VER "1.6.5")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32_repeater)
