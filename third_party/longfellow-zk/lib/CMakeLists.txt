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

cmake_minimum_required(VERSION 3.13)
project(proofs)
set(CMAKE_CXX_STANDARD 17)
include(CMake/proofs.cmake)
enable_testing()
if (CMAKE_HOST_SYSTEM_NAME MATCHES "Darwin" AND NOT CMAKE_SYSTEM_NAME STREQUAL "iOS" AND NOT CMAKE_SYSTEM_NAME STREQUAL "Android")
  link_directories("/opt/homebrew/lib")
  include_directories("/opt/homebrew/include")
elseif (CMAKE_SYSTEM_NAME STREQUAL "iOS")
  # The dependencies of ios.sh, if built (tools/run_ios.py passes its own;
  # not upstream).
  if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../deps-ios")
    include_directories("${CMAKE_CURRENT_SOURCE_DIR}/../deps-ios/include")
    link_directories("${CMAKE_CURRENT_SOURCE_DIR}/../deps-ios/lib")
  endif()
  set(CMAKE_XCODE_GENERATE_SCHEME ON)
  set(CMAKE_XCODE_SCHEME_BUILD_CONFIGURATION "Release")
elseif (CMAKE_SYSTEM_NAME STREQUAL "Android")
  # The dependencies of android.sh, if built (tools/run_android.py passes its
  # own; not upstream).
  if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../deps-android")
    include_directories("${CMAKE_CURRENT_SOURCE_DIR}/../deps-android/include")
    link_directories("${CMAKE_CURRENT_SOURCE_DIR}/../deps-android/lib")
  endif()
endif()


# add compiler flags for all known ISA's
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" ARCHITECTURE)

if(ARCHITECTURE MATCHES "x86_64")
    set(ARCH_FLAGS -mpclmul)
elseif(ARCHITECTURE MATCHES "i386")
    set(ARCH_FLAGS -msse2 -mpclmul)
elseif(ARCHITECTURE MATCHES "aarch64")
    set(ARCH_FLAGS -march=armv8-a -march=armv8-a+crypto)
elseif(ARCHITECTURE MATCHES "armv7l")
    set(ARCH_FLAGS -march=armv7-a -mfpu=neon-vfpv4 -mfloat-abi=hard)
elseif(ARCHITECTURE MATCHES "arm64")
    if (CMAKE_SYSTEM_NAME STREQUAL "iOS")
        set(ARCH_FLAGS -march=armv8-a -march=armv8-a+crypto)
    else()
        # Mac Arm (apple-m1 implies ARMv8.5-A + crypto + sha3)
        set(ARCH_FLAGS -mcpu=apple-m1)
    endif()
else()
    set(ARCH_FLAGS "")
endif()

if(ARCH_FLAGS)
    add_compile_options( "$<$<COMPILE_LANGUAGE:CXX>:${ARCH_FLAGS}>")
    message(STATUS "Compiler flags added for architecture ${ARCHITECTURE}: ${ARCH_FLAGS}")
else()
     message(STATUS "Architecture ${ARCHITECTURE} not recognized, no specific compiler flags added.")
endif()


include_directories(${proofs_SOURCE_DIR})

# main system used in production
add_subdirectory(testing)
add_subdirectory(util)
add_subdirectory(algebra)
add_subdirectory(arrays)
add_subdirectory(merkle)
add_subdirectory(ligero)
add_subdirectory(proto)
add_subdirectory(random)
add_subdirectory(sumcheck)
add_subdirectory(gf2k)
add_subdirectory(ec)
add_subdirectory(circuits/compiler)
add_subdirectory(circuits/ecdsa)
add_subdirectory(circuits/logic)
add_subdirectory(circuits/sha)

# EC benchmarks (flat vs Merkle attr commitment, credential commitment) + EC tests
add_subdirectory(circuits/tests/ec)

# SHAKE256 circuit, from upstream google/longfellow-zk d5e6be773369
# (lib/circuits/tests/sha3)
add_subdirectory(circuits/tests/sha3)

# ML-DSA verification circuit, from upstream google/longfellow-zk d5e6be773369
# (lib/circuits/tests/pq/ml_dsa)
add_subdirectory(circuits/tests/pq/ml_dsa)

# SLH-DSA proofs over circuit copies (not upstream)
add_subdirectory(circuits/tests/pq/slh_dsa)

# Post-quantum credential proofs (not upstream)
add_subdirectory(circuits/tests/pq/credential)
