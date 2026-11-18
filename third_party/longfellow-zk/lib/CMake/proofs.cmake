# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

add_compile_definitions(OPENSSL_SUPPRESS_DEPRECATED=1)
include(GoogleTest)
find_package(benchmark REQUIRED)
find_package(GTest REQUIRED)

macro(proofs_add_testing_libraries PROG)
    # libraries that are common enough to be useful in all tests
    target_link_libraries(${PROG} testing_main)    

#   -static won't work on Debian because libbenchmark-dev is
#   dynamic only.  One could enable -static and comment out
#   benchmark, in which case some tests won't build

#    target_link_libraries(${PROG} -static)

    # on Debian buster, gtest seems to need pthread
    if (CMAKE_SYSTEM_NAME STREQUAL "Android")
        target_link_libraries(${PROG} gtest log)
    else()
        target_link_libraries(${PROG} gtest pthread)
    endif()

    target_link_libraries(${PROG} benchmark::benchmark)

    # Do not auto-discover tests on ios or android
    if (NOT CMAKE_SYSTEM_NAME STREQUAL "iOS" AND NOT CMAKE_SYSTEM_NAME STREQUAL "Android")
        gtest_discover_tests(${PROG})
    endif()
endmacro()

# Bundle ID of an iOS app: <prefix>.<program>, "_" replaced by "-".
set(PROOFS_IOS_BUNDLE_PREFIX "com.example.longfellow" CACHE STRING
    "Bundle ID prefix of the iOS apps")

# add_executable(PROG sources...), as an app bundle on iOS.
macro(proofs_add_executable PROG)
    if (CMAKE_SYSTEM_NAME STREQUAL "iOS")
        add_executable(${PROG} MACOSX_BUNDLE ${ARGN})
        string(REPLACE "_" "-" _proofs_bundle_name "${PROG}")
        set_target_properties(${PROG} PROPERTIES
            MACOSX_BUNDLE_GUI_IDENTIFIER "${PROOFS_IOS_BUNDLE_PREFIX}.${_proofs_bundle_name}"
            XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${PROOFS_IOS_BUNDLE_PREFIX}.${_proofs_bundle_name}"
            MACOSX_BUNDLE_BUNDLE_NAME "${PROG}"
            MACOSX_BUNDLE_INFO_PLIST "${proofs_SOURCE_DIR}/testing/ios_app.plist.in"
            XCODE_SCHEME_BUILD_CONFIGURATION "Release"
            XCODE_SCHEME_ARGUMENTS "--benchmark_filter=BM*")
    else()
        add_executable(${PROG} ${ARGN})
    endif()
endmacro()

macro(proofs_add_test PROG)
    proofs_add_executable(${PROG} ${PROG}.cc ${ARGN})

    target_link_libraries(${PROG} ec)
    target_link_libraries(${PROG} algebra)
    target_link_libraries(${PROG} util)
    proofs_add_testing_libraries(${PROG})
endmacro()

# A test program PROG built from SRC with 64-byte SHAKE256 digests (util64;
# not upstream).
macro(proofs_add_test_digest64 PROG SRC)
    proofs_add_executable(${PROG} ${SRC})
    target_link_libraries(${PROG} ec)
    target_link_libraries(${PROG} algebra)
    target_link_libraries(${PROG} util64)
    proofs_add_testing_libraries(${PROG})
endmacro()

macro(proofs_add_tests)
    foreach (PROG ${ARGN})
        proofs_add_test(${PROG})
    endforeach ()
endmacro()

