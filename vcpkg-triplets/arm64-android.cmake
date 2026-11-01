# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Based on vcpkg's triplet of the same name (MIT), https://github.com/microsoft/vcpkg
# Differs only in static CRT linkage and the Android API level of the androidarm preset.

set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME Android)
set(VCPKG_ENV_PASSTHROUGH ANDROID_API_LEVEL)
set(VCPKG_CMAKE_SYSTEM_VERSION $ENV{ANDROID_API_LEVEL})
set(VCPKG_MAKE_BUILD_TRIPLET "--host=aarch64-linux-android")
set(VCPKG_CMAKE_CONFIGURE_OPTIONS -DANDROID_ABI=arm64-v8a)
