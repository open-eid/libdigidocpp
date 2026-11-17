# libdigidocpp

![European Regional Development Fund](https://github.com/open-eid/DigiDoc4-Client/blob/master/client/images/EL_Regionaalarengu_Fond.png "European Regional Development Fund - DO NOT REMOVE THIS IMAGE BEFORE 05.03.2020")

 * License: LGPL-2.1-or-later
 * &copy; Estonian Information System Authority
 * [Architecture of ID-software](https://open-eid.github.io)
 * [API Documentation](https://open-eid.github.io/libdigidocpp)

## Building
[![Build Status](https://github.com/open-eid/libdigidocpp/workflows/CI/badge.svg?branch=master)](https://github.com/open-eid/libdigidocpp/actions)
[![Coverity Scan Build Status](https://scan.coverity.com/projects/727/badge.svg)](https://scan.coverity.com/projects/727)

### Ubuntu, Fedora

1. Install dependencies

        # Ubuntu
        sudo apt install cmake libxml2-dev libxmlsec1-dev zlib1g-dev
        # Fedora
        sudo dnf install cmake gcc-c++ libtool-ltdl-devel libxml2-devel openssl-devel zlib-devel xmlsec1-openssl-devel

	* doxygen - Optional, for API documentation
	* libboost-test-dev (Fedora: boost-devel) - Optional, for unittests
	* swig - Optional, for C#, Java and python bindings
	* libpython3-dev, python3-setuptools (Fedora: python3-devel, python3-setuptools) - Optional, for python bindings
	* openjdk-21-jdk-headless (Fedora: java-25-openjdk-devel) - Optional, for Java bindings

2. Fetch the source

        git clone https://github.com/open-eid/libdigidocpp
        cd libdigidocpp

3. List the available CMake presets and configure the default build

        cmake --list-presets
        cmake --preset default

4. Build

        cmake --build build/default

5. Install

        sudo cmake --build build/default --target install

6. Execute

        /usr/local/bin/digidoc-tool

### Ubuntu release packages

The Ubuntu packages published by RIA do not use the distribution's xmlsec.
They link a patched xmlsec 1.3 statically into libdigidocpp:

* xmlsec 1.2, shipped by Ubuntu 22.04 and 24.04, does not support SHA-3.
* [xmlsec1-1.3.13.legacy.patch](vcpkg-ports/xmlsec/xmlsec1-1.3.13.legacy.patch)
  backports the upstream option that libdigidocpp sets to let older RSA
  signatures validate when their PKCS#1 DigestInfo omits the NULL algorithm
  parameter. The vcpkg builds apply the same patch through the `xmlsec`
  overlay port in `vcpkg-ports/`.
* Static linking leaves the distribution's `libxmlsec1` package untouched for
  other software.

To build the same way:

1. Build and install xmlsec next to the libdigidocpp checkout

        sudo apt install build-essential
        curl -LO https://github.com/lsh123/xmlsec/releases/download/1.3.13/xmlsec1-1.3.13.tar.gz
        tar xf xmlsec1-1.3.13.tar.gz
        cd xmlsec1-1.3.13
        patch -Np1 -i ../libdigidocpp/vcpkg-ports/xmlsec/xmlsec1-1.3.13.legacy.patch
        ./configure --prefix=/opt/xmlsec1-static \
          --disable-dependency-tracking \
          --disable-shared \
          --with-pic \
          --disable-crypto-dl \
          --disable-apps-crypto-dl \
          --without-gnutls \
          --without-gcrypt \
          --without-nss \
          --enable-openssl3-engines \
          --without-libltdl \
          --without-libxslt \
          --disable-apps \
          --enable-static-linking
        make
        sudo make install
        cd ..

2. Point pkg-config at it when configuring libdigidocpp, or when running
   `dpkg-buildpackage`

        cd libdigidocpp
        export PKG_CONFIG_PATH=/opt/xmlsec1-static/lib/pkgconfig
        cmake --preset default

### macOS

1. Install dependencies from
	* [XCode](https://itunes.apple.com/en/app/xcode/id497799835?mt=12) - For macOS/iOS development
	* [CMake](https://www.cmake.org)
	* [Homebrew](https://brew.sh)
	* [vcpkg](https://vcpkg.io/) - For macOS, iOS and Android development
	* [Android NDK](https://developer.android.com/ndk/downloads) - For Android development (`ANDROID_NDK_HOME`)

2. Fetch the source

        git clone https://github.com/open-eid/libdigidocpp
        cd libdigidocpp

3. Prepare the dependencies

        export VCPKG_ROOT=/path/to/vcpkg
        sh prepare_osx_build_environment.sh openssl

   Set `VCPKG_ROOT` to a bootstrapped vcpkg checkout. The script builds OpenSSL
   for each macOS architecture with assembly optimizations and installs the
   universal libraries in `/Library/libdigidocpp`. vcpkg builds macOS xmlsec
   against that OpenSSL installation as a static library, which is linked into
   the framework. For iOS and Android, vcpkg builds both dependencies. Set
   `ANDROID_NDK_HOME` before configuring Android.
   The Android presets pass `ANDROID_NDK_HOME` to CMake as `CMAKE_ANDROID_NDK`,
   and vcpkg uses it to build the dependencies.

4. Install dependencies

        brew install pkg-config ninja

	* doxygen - Optional, for API documentation
	* boost - Optional, for unittests
	* swig - Optional, for C#, Java and Python bindings
	* openjdk - Optional, for Java bindings

5. List the available presets, then configure, build and install. Platform presets
   include `macos`, `iphoneos`, `iphonesimulator`, `iphonecatalyst`,
   `androidarm`, `androidarm64` and `androidx86_64`.

        cmake --list-presets
        cmake --preset macos
        cmake --build --preset macos
        sudo cmake --build --preset macos --target install

6. Execute

        /Library/Frameworks/digidocpp.framework/Resources/digidoc-tool

### Windows

1. Install dependencies and necessary tools from
	* [Visual Studio](https://www.visualstudio.com/downloads/) with a supported MSVC toolset (v143 or v145)
	* [CMake](https://www.cmake.org)
	* [vcpkg](https://vcpkg.io/)
	* [Swig](https://swig.org/download.html) - Optional, for C#, Python and Java bindings
	* [Doxygen](https://www.doxygen.nl/download.html) - Optional, for generating documentation
	* [Wix toolset](https://wixtoolset.org/releases/) - Optional, for creating Windows installation packages
	* [Python](https://www.python.org/downloads/) - Optional, for Python bindings
	* [Java](https://www.oracle.com/java/technologies/downloads/) - Optional, for Java bindings

2. Open desired Visual Studio tools command prompt:
	* x64 Native Tool Command Prompt
	* x86 Native Tool Command Prompt
	* ARM64 Native Tool Command Prompt
	* Or some cross compile combination with target host type

3. Fetch the source

        git clone https://github.com/open-eid/libdigidocpp
        cd libdigidocpp

4. Set the target platform and vcpkg location, then configure with the checked-in
   Windows preset

        $env:PLATFORM = "x64"
        $env:VCPKG_ROOT = "C:/src/vcpkg"
        cmake --preset windows -DVCPKG_MANIFEST_FEATURES=tests

    Optional CMake parameters:

        -DSWIG_EXECUTABLE=C:/swigwin-4.4.1/swig.exe
        -DDOXYGEN_EXECUTABLE=C:/Program files/doxygen/bin/doxygen.exe

    After running the cmake build, digidoc_csharp.dll along with the C# source files will be created, more info at
    [examples/DigiDocCSharp/README.md](examples/DigiDocCSharp/README.md).

   The preset uses a platform-specific build directory such as
   `build/windows-x64`, keeping Windows builds separate from Linux, macOS and
   other Windows architectures.

5. Build

        cmake --build --preset windows --config RelWithDebInfo

6. Alternative to steps 4. and 5. -

        powershell -ExecutionPolicy ByPass -File build.ps1 -acceptWixEULA

    WiX 7 requires accepting its
    [Open Source Maintenance Fee EULA](https://docs.firegiant.com/wix/osmf/).
    Pass `-acceptWixEULA` only after reviewing the terms. The acceptance is stored
    for the current user, so the switch can be omitted from subsequent builds.

    Optional build.ps1 parameters:

        -swig C:/swigwin-4.4.1/swig.exe
        -doxygen "C:/Program files/doxygen/bin/doxygen.exe"
        -boost
        -acceptWixEULA

    The build script builds executables and installation media for given
    platform (Debug and Release with debug symbols)

    The Debug libraries in the MSI's Development feature require the matching
    MSVC debug runtime from Visual Studio on the machine that runs them.

7. Execute

        build/windows-x64/src/RelWithDebInfo/digidoc-tool.exe

### Sanitizer builds

Debug builds with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer
(UBSan) are available as CMake presets. Run them from the build tree only; do
not install them over a regular build.

* `asan` - Linux. ASan also detects memory leaks on Linux.
* `asan-macos` - macOS, arm64 only. Apple clang does not support leak
  detection, so this preset uses Homebrew LLVM (`brew install llvm`, expected
  under `/opt/homebrew/opt/llvm`) and enables leak detection in its test preset.
  Its [suppression file](test/lsan-macos.supp) matches macOS resolver dependency
  modules (Network.framework, libxpc and libswiftCore), leaving ordinary
  `getaddrinfo()` result leaks detectable.

Configure, build and test:

    cmake --preset asan            # or asan-macos
    cmake --build --preset asan
    ctest --preset asan

The test presets stop on the first UBSan error and fail when ASan reports
memory errors or leaks. Sanitizer builds use several gigabytes of memory per
compile job; lower the build parallelism (`-j`) if memory is limited.

If LLVM is installed elsewhere, create a `CMakeUserPresets.json` preset that
inherits `asan-macos` and sets `"environment": {"LLVM": "<llvm prefix>"}`.

### Examples
[examples/README.md](examples/README.md)

### Fuzzing

`-DBUILD_FUZZERS=ON` builds `ZipSerializeFuzzer` and
`ZipSerializeDiffFuzzer`, libFuzzer targets for the ZIP reader.
They require LLVM Clang with libFuzzer: use Linux (for example Ubuntu with
`clang` and `libclang-rt-18-dev`), or Homebrew LLVM on macOS. Apple Clang
does not ship libFuzzer.

        cmake --preset fuzz
        cmake --build --preset fuzz
        ctest --preset fuzz
        mkdir corpus && cp test/fuzz/corpus/* corpus/
        build/fuzz/test/fuzz/ZipSerializeFuzzer -dict=test/fuzz/zip.dict \
            -max_total_time=600 corpus

On macOS, use the `fuzz-macos` configure, build and test presets instead.
They use Homebrew LLVM (`brew install llvm`), build for arm64 and put the
executables under `build/fuzz-macos/test/fuzz`. These development builds use
the compiler's default macOS deployment target rather than the release
minimum.

`test/fuzz/corpus` contains small inputs retained for their distinct code
coverage, including malformed ZIP data. CI replays it on every push
(`ctest --preset fuzz`) with a 10-second timeout per input; it does not
search for new inputs. Add each input that exposed a fixed bug to
`test/fuzz/corpus` so the replay keeps covering it.

`ZipSerializeFuzzer` checks for crashes, sanitizer failures and hangs while
reading every entry. `ZipSerializeDiffFuzzer` also compares fully read
archives against an independent walk of the local headers. Entry names,
uncompressed lengths and SHA-256 content hashes must match, including the
number of occurrences of each entry; their order may differ.

The streaming oracle models a subset of Java's `ZipInputStream`; it is not
the Java implementation. It compares raw ZIP filename bytes and supports
stored and deflated entries, including data descriptors and local ZIP64
size fields. ZIP64 descriptor selection follows current OpenJDK; older
Java releases can differ. Its aggregate uncompressed-output limit is 64 MiB.
Invalid, unsupported and limit-exceeding results are inconclusive. They do
not prove that Java or SiVa would reject the input. Confirm newly found
differences with actual Java `ZipInputStream` and `ZipFile` readers before
reporting them.
The corpus includes synthetic hidden-entry cases to exercise these checks.

## Support
Official builds are provided through official distribution point [id.ee](https://www.id.ee/en/id-software/id-software-computers/installing-digidoc4-application). If you want support, you need to be using official builds. Contact our support via [www.id.ee](https://www.id.ee) for assistance.

Source code is provided on "as is" terms with no warranty (see license for more information). Do not file Github issues with generic support requests.
