cmake_minimum_required(VERSION 3.22.1)
project("cleanenv")

add_library(cleanenv SHARED tkpd_cleanenv.cpp)

target_compile_options(cleanenv PRIVATE -O2 -fvisibility=hidden -fno-exceptions -fno-rtti)
target_link_options(cleanenv PRIVATE -Wl,-z,max-page-size=16384)
target_link_libraries(cleanenv dl)
