cmake_minimum_required(VERSION 3.22.1)
project("nsp2cpp_core")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(nsp2cpp_core SHARED
        aes_crypto.cpp
        key_store.cpp
        switch_formats.cpp
        arm64_lifter.cpp
        jni_bridge.cpp)

find_library(log-lib log)
target_link_libraries(nsp2cpp_core ${log-lib})
