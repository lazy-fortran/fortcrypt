cmake_minimum_required(VERSION 3.20)
project(fortcrypt VERSION 0.1.0 LANGUAGES C Fortran)

option(FORTCRYPT_BUILD_TESTS "Build fortcrypt tests" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET fortstd::fortstd)
    include(FetchContent)
    FetchContent_Declare(fortstd
        GIT_REPOSITORY https://github.com/lazy-fortran/fortstd.git
        GIT_TAG ebe02fcfca0480b70edd64e4e1cfb676d4735f66
    )
    FetchContent_MakeAvailable(fortstd)
endif()

file(GLOB FORTCRYPT_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.f90")
add_library(fortcrypt ${FORTCRYPT_SOURCES})
add_library(fortcrypt::fortcrypt ALIAS fortcrypt)
set_target_properties(fortcrypt PROPERTIES
    Fortran_MODULE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/modules"
    POSITION_INDEPENDENT_CODE ON
)
target_link_libraries(fortcrypt PUBLIC fortstd::fortstd)
target_include_directories(fortcrypt PUBLIC "${CMAKE_CURRENT_BINARY_DIR}/modules")
# The parsers read bytes of strangers, so they keep their bounds checks.
if(CMAKE_Fortran_COMPILER_ID STREQUAL "GNU")
    target_compile_options(fortcrypt PRIVATE $<$<COMPILE_LANGUAGE:Fortran>:-fcheck=bounds>)
endif()

if(FORTCRYPT_BUILD_TESTS)
    enable_testing()
    add_library(fortcrypt_test_helpers OBJECT test/helpers.f90 test/fake_server.f90)
    set_target_properties(fortcrypt_test_helpers PROPERTIES
        Fortran_MODULE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/test_modules")
    target_include_directories(fortcrypt_test_helpers PUBLIC "${CMAKE_CURRENT_BINARY_DIR}/test_modules")
    target_link_libraries(fortcrypt_test_helpers PUBLIC fortcrypt)
    foreach(name IN ITEMS certificates handshake primitives double tls)
        add_executable(fortcrypt_test_${name} test/test_${name}.f90)
        target_link_libraries(fortcrypt_test_${name} PRIVATE fortcrypt_test_helpers)
        add_test(NAME fortcrypt_${name} COMMAND fortcrypt_test_${name}
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
    endforeach()
endif()
