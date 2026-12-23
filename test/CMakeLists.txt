# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

set( CMAKE_SKIP_RPATH OFF )
add_compile_definitions(
    DIGIDOCPPCONF="${PROJECT_SOURCE_DIR}/etc/schema"
    PKCS11_MODULE="${PKCS11_MODULE}"
    SIVA_URL="${SIVA_URL}"
    TEST_LOG_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
)
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    # Homebrew Boost is arm64 only; the header-only variant links universal macOS builds
    set(BOOST_TEST Boost::headers)
    add_compile_definitions(UNIT_TEST_HEADER_ONLY)
else()
    set(BOOST_TEST Boost::unit_test_framework)
endif()
add_executable(unittests libdigidocpp_boost.cpp Responder.cpp Responder.h ../src/util/ZipSerialize.cpp)
add_executable(SiVaTests SiVaTests.cpp ../src/crypto/TS.cpp ../src/crypto/X509CertStore.cpp ../src/util/ZipSerialize.cpp)
add_executable(TSLTests TSLTests.cpp)
add_executable(ConnectTests ConnectTests.cpp)
add_executable(X509CertStoreTests X509CertStoreTests.cpp ../src/crypto/X509CertStore.cpp)
add_executable(OCSPTests OCSPTests.cpp Responder.cpp Responder.h ../src/crypto/OCSP.cpp ../src/crypto/X509CertStore.cpp)
add_executable(ZipSerializeTests ZipSerializeTests.cpp ../src/util/ZipSerialize.cpp)
add_executable(UtilTests UtilTests.cpp)
target_link_libraries(unittests digidocpp digidocpp_tsl ${BOOST_TEST} ZLIB::ZLIB minizip)
target_link_libraries(SiVaTests digidocpp digidocpp_tsl ${BOOST_TEST} ZLIB::ZLIB minizip ${CMAKE_DL_LIBS})
target_link_libraries(TSLTests digidocpp digidocpp_tsl ${BOOST_TEST})
target_link_libraries(ConnectTests digidocpp digidocpp_tsl ${BOOST_TEST} ZLIB::ZLIB)
target_link_libraries(X509CertStoreTests digidocpp digidocpp_tsl ${BOOST_TEST} ${CMAKE_DL_LIBS})
target_link_libraries(OCSPTests digidocpp digidocpp_tsl ${BOOST_TEST})
target_link_libraries(ZipSerializeTests digidocpp digidocpp_tsl ${BOOST_TEST} minizip)
target_link_libraries(UtilTests digidocpp digidocpp_tsl ${BOOST_TEST})
add_test(NAME ZipSerializeTests COMMAND ZipSerializeTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
if(NOT IOS AND NOT ANDROID)
    add_library(TestPKCS11 MODULE TestPKCS11.cpp)
    set_target_properties(TestPKCS11 PROPERTIES CXX_VISIBILITY_PRESET default
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/pkcs11")
    add_dependencies(unittests TestPKCS11)
    target_compile_definitions(unittests PRIVATE TEST_PKCS11_DRIVER="$<TARGET_FILE:TestPKCS11>")
    target_link_libraries(unittests ${CMAKE_DL_LIBS})
endif()
if(WIN32)
    set_target_properties(unittests SiVaTests TSLTests ConnectTests X509CertStoreTests OCSPTests ZipSerializeTests PROPERTIES COMPILE_FLAGS "/bigobj")
    target_link_libraries(unittests ws2_32)
    target_link_libraries(OCSPTests ws2_32)
endif()
add_test(NAME unittests
    COMMAND unittests --build_info=YES --report_level=no
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
add_test(NAME ConnectTests
    COMMAND ConnectTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
set_tests_properties(unittests ConnectTests PROPERTIES TIMEOUT 600)
add_test(NAME SiVaTests
    COMMAND SiVaTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
add_test(NAME X509CertStoreTests
    COMMAND X509CertStoreTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
add_test(NAME OCSPTests
    COMMAND OCSPTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)
add_test(NAME UtilTests
    COMMAND UtilTests
    WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
)

# Bad status tests
foreach(TEST CA-non-qa no_QCStatement no_QCSD
        CA-invalid-type CA-withdrawn CA-granted-later CA-withdrawn-granted-later CA-noqscd-granted-later
        CA-signtime-withdrawn CA-signtime-granted-later CA-signtime-withdrawn-granted-later CA-signtime-noqscd-granted-later
        OCSP-invalid-type OCSP-withdrawn OCSP-granted-later OCSP-withdrawn-granted-later OCSP-noqscd-granted-later
        TSA-invalid-type TSA-withdrawn TSA-granted-later TSA-withdrawn-granted-later TSA-noqscd-granted-later
    )
    add_test(NAME TSLTest_${TEST}
        COMMAND TSLTests -- EE_T-${TEST}.xml bad
        WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
    )
endforeach()

# Good status tests
foreach(TEST CA-withdrawn-granted-before CA-noqscd-granted-before
        CA-signtime-withdrawn-granted-before CA-signtime-noqscd-granted-before
        OCSP-withdrawn-granted-before OCSP-noqscd-granted-before
        TSA-withdrawn-granted-before TSA-noqscd-granted-before
    )
    add_test(NAME TSLTest_${TEST}
        COMMAND TSLTests -- EE_T-${TEST}.xml good
        WORKING_DIRECTORY $<TARGET_FILE_DIR:digidocpp>
    )
endforeach()
