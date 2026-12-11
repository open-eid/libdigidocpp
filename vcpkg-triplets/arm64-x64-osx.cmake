# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Based on vcpkg's arm64-osx triplet (MIT), https://github.com/microsoft/vcpkg
# Extended to a universal binary with the deployment target of the macos preset, built against the OpenSSL in $DEST.

set(VCPKG_TARGET_ARCHITECTURE arm64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_ENV_PASSTHROUGH DEST MACOS_DEPLOYMENT_TARGET)
set(VCPKG_CMAKE_CONFIGURE_OPTIONS "-DOPENSSL_ROOT_DIR=$ENV{DEST}")
set(ENV{PKG_CONFIG_PATH} "$ENV{DEST}/lib/pkgconfig")

set(VCPKG_CMAKE_SYSTEM_NAME Darwin)
set(VCPKG_OSX_ARCHITECTURES arm64 x86_64)
set(VCPKG_OSX_DEPLOYMENT_TARGET $ENV{MACOS_DEPLOYMENT_TARGET})
