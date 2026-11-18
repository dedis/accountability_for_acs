# iOS app that times native signing (standard::sign::standard_sign_ios, a Rust
# static library). Built by tools/run_ios.py: STANDARD_STATICLIB is the path
# of libstandard.a for aarch64-apple-ios.
cmake_minimum_required(VERSION 3.20)
project(standard_sign_ios C OBJC)

set(PROOFS_IOS_BUNDLE_PREFIX "com.example.longfellow" CACHE STRING
    "Bundle ID prefix of the iOS apps")
# main() and Info.plist of the benchmark apps.
set(TESTING "${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/longfellow-zk/lib/testing")
add_executable(standard_sign MACOSX_BUNDLE main.c "${TESTING}/ios_app.m")
set_target_properties(standard_sign PROPERTIES
    MACOSX_BUNDLE_GUI_IDENTIFIER "${PROOFS_IOS_BUNDLE_PREFIX}.standard-sign"
    XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${PROOFS_IOS_BUNDLE_PREFIX}.standard-sign"
    MACOSX_BUNDLE_BUNDLE_NAME "standard_sign"
    MACOSX_BUNDLE_INFO_PLIST "${TESTING}/ios_app.plist.in")
# iconv: a native library of the Rust standard library on iOS
# (rustc --print native-static-libs).
target_link_libraries(standard_sign "${STANDARD_STATICLIB}" iconv "-framework UIKit"
                      "-framework Foundation" objc)
