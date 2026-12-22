#!/bin/sh
# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

set -e

OPENSSL_DIR=openssl-3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

case "$@" in
*android*|*iphone*|*simulator*)
  echo "vcpkg is used for managing iOS/Android dependencies"
  exit
  ;;
*)
  TARGET_PATH=/Library/libdigidocpp
  : ${ARCHS:="arm64 x86_64"}
  : ${MACOSX_DEPLOYMENT_TARGET:="14.0"}
  export MACOSX_DEPLOYMENT_TARGET
  ;;
esac

function openssl {
    echo Building ${OPENSSL_DIR}
    if [ ! -f ${OPENSSL_DIR}.tar.gz ]; then
        curl -O -sS --fail-with-body -L --retry 3 --proto '=https' --proto-redir '=https' https://www.openssl.org/source/${OPENSSL_DIR}.tar.gz
    fi
    echo "${OPENSSL_SHA256}  ${OPENSSL_DIR}.tar.gz" | shasum -a 256 -c -
    rm -rf ${OPENSSL_DIR}
    tar xf ${OPENSSL_DIR}.tar.gz
    pushd ${OPENSSL_DIR}
    for ARCH in ${ARCHS}
    do
        ./Configure darwin64-${ARCH} --prefix=${TARGET_PATH} no-apps shared no-module no-tests enable-ec_nistp_64_gcc_128
        make -s > /dev/null
        if [[ ${ARCHS} == ${ARCH}* ]]; then
            sudo make install_sw > /dev/null
        else
            make install_sw DESTDIR=${PWD}/${ARCH} > /dev/null
            mkdir -p universal/${TARGET_PATH}/lib
            pushd ${ARCH}
            for i in $(find ./${TARGET_PATH}/lib -type f -depth 1); do
                lipo -create /$i $i -output ../universal/$i
            done
            popd
            sudo mv universal/${TARGET_PATH}/lib/* ${TARGET_PATH}/lib/
        fi
        make distclean
    done
    popd
}

case "$@" in
*openssl*) openssl ;;
*all*)
    openssl
    ;;
*)
    echo "Usage:"
    echo "  $0 [task]"
    echo "  tasks: openssl, all"
    echo "To control builds set environment variables:"
    echo " - MACOSX_DEPLOYMENT_TARGET=14.0"
    echo " - ARCHS=\"arm64 x86_64\""
    ;;
esac
