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

if (CMAKE_SYSTEM_NAME STREQUAL "iOS")
    # main() of the apps, around the one of test_main.cc (not upstream).
    enable_language(OBJC)
    add_library(testing_main test_main.cc ios_app.m)
    target_link_libraries(testing_main "-framework UIKit" "-framework Foundation" objc)
else()
    add_library(testing_main test_main.cc)
endif()

