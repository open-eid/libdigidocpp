// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "File.h"

#include "../Container.h"
#include "algorithm.h"
#include "log.h"

#include <algorithm>
#include <ctime>
#include <iomanip>
#include <locale>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#include <Windows.h>
#include <ShlObj_core.h>
#include <direct.h>
#include <sys/utime.h>
#else
#include <dirent.h>
#include <sys/param.h>
#include <pwd.h>
#include <unistd.h>
#include <utime.h>
#endif
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#endif

using namespace digidoc;
using namespace digidoc::util;
using namespace std;
namespace fs = filesystem;

#ifdef _WIN32
#define f_stat _wstat64
#define f_utime _wutime64
using f_statbuf = struct _stat64;
#else
#define f_stat stat
#define f_utime utime
using f_statbuf = struct stat;
#endif

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(ANDROID)
#define USE_XDG_BASE_DIR
#endif


string File::decodeName(const fs::path &path)
{
    auto name = path.u8string();
    return {reinterpret_cast<const char*>(name.data()), name.size()};
}

string File::confPath()
{
#ifdef __APPLE__
    string result(PATH_MAX, 0);
    if(CFBundleRef bundle = CFBundleGetBundleWithIdentifier(CFSTR("ee.ria.digidocpp")))
    {
        if(CFURLRef url = CFBundleCopyResourcesDirectoryURL(bundle))
        {
            CFURLGetFileSystemRepresentation(url, TRUE, (UInt8 *)result.data(), CFIndex(result.size()));
            CFRelease(url);
        }
    }
    result.resize(char_traits<char>::length(result.c_str()));
    return result;
#elifdef _WIN32
    if(HMODULE handle {};
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&digidoc::terminate),
                           &handle))
    {
        wstring path(MAX_PATH, 0);
        path.resize(GetModuleFileNameW(handle, path.data(), DWORD(path.size())));
        if(size_t pos = path.find_last_of(L"/\\"); pos != wstring::npos)
            path.resize(pos);
        return decodeName(std::move(path));
    }
    return {};
#else
    fs::path result;
    if(char *var = getenv("SNAP"))
        result = fs::path(var);
    return decodeName(result / DIGIDOCPP_CONFIG_DIR "/");
#endif
}

/**
 * Encodes path to compatible std lib
 * @param fileName path
 * @return encoded path
 */
fs::path File::encodeName(string_view fileName)
{
    return u8string_view(reinterpret_cast<const char8_t*>(fileName.data()), fileName.size());
}

/**
 * Checks whether file exists and is type of file.
 *
 * @param path path to the file, which existence is checked.
 * @return returns true if the path is a file and it exists.
 */
bool File::fileExists(const string& path)
{
    return fs::is_regular_file(encodeName(path));
}

/**
 * Returns last modified time
 *
 * @param path path which modified time will be checked.
 * @return returns given path modified time.
 */
time_t File::modifiedTime(const string &path)
{
    f_statbuf fileInfo;
    return f_stat(encodeName(path).c_str(), &fileInfo) ? time(nullptr) : fileInfo.st_mtime;
}

bool File::fileExtension(string_view path, initializer_list<string_view> list)
{
    size_t pos = path.find_last_of('.');
    if(pos == string::npos)
        return false;
    string_view ext = path.substr(pos + 1);
    return any_of(list.begin(), list.end(), [ext](string_view exp) {
        return equal(ext.cbegin(), ext.cend(), exp.cbegin(), exp.cend(), [](auto a, auto b) {
            return tolower(a) == tolower(b);
        });
    });
}

/**
 * @fn constexpr std::string_view digidoc::util::File::directory(std::string_view path) noexcept
 * Parses file path and returns directory from file full path.
 *
 * @param path full path of the file.
 * @return returns directory part of the file full path.
 */
/**
 * Creates full path from directory name and relative path.
 *
 * @param directory directory path.
 * @param relativePath relative path.
 * @return returns full path.
 */
string File::path(string dir, string_view relativePath)
{
    if(!dir.empty() && dir.back() != '/' && dir.back() != '\\')
        dir += '/';
    dir.append(relativePath);
#ifdef _WIN32
    replace(dir.begin(), dir.end(), '/', '\\');
#else
    replace(dir.begin(), dir.end(), '\\', '/');
#endif
    return dir;
}

/**
 * @return returns temporary filename.
 */
fs::path File::tempFileName()
{
    fs::path result;
#ifdef _WIN32
    // requires TMP environment variable to be set
    wchar_t *fileName = _wtempnam(nullptr, nullptr); // TODO: static buffer, not thread-safe
    if(!fileName)
        THROW("Failed to create a temporary file name.");
    result = fileName;
    free(fileName);
#else
    auto result_str = (fs::temp_directory_path() / "XXXXXX").string();
    int fd = mkstemp(result_str.data());
    if(fd == -1)
        THROW("Failed to create a temporary file name.");
    ::close(fd);
    result = result_str;
#endif
    return result;
}

/**
 * Creates directory recursively. Also access rights can be omitted. Defaults are 700 in unix.
 *
 * @param path full path of the directory created.
 * @throws IOException exception is thrown if the directory creation failed.
 */
void File::createDirectory(string_view path)
{
    if(path.empty())
        THROW("Can not create directory with no name.");
    if(path.back() == '/' || path.back() == '\\')
        path.remove_suffix(1);
    auto _path = encodeName(path);
#ifdef _WIN32
    int result = _wmkdir(_path.c_str());
#else
    int result = mkdir(_path.c_str(), S_IRWXU);
#endif
    if(result == 0 || errno == EEXIST)
    {
        DEBUG("Created directory or directory exists '%.*s'", STR_VIEW_FMT(path));
        return;
    }
    if(errno != ENOENT)
        THROW("Failed to create directory '%.*s', errno = %d", STR_VIEW_FMT(path), errno);
    createDirectory(directory(path));
    createDirectory(path);
}

string File::digidocppPath()
{
#ifdef _WIN32
    PWSTR knownFolder {};
    if(SHGetKnownFolderPath(FOLDERID_RoamingAppData, KF_FLAG_DONT_VERIFY, nullptr, &knownFolder) != S_OK)
        THROW("Failed to get home directory");
    auto appData = (fs::path(knownFolder) / "digidocpp");
    CoTaskMemFree(knownFolder);
    return decodeName(appData);
#elif defined(ANDROID) || TARGET_OS_SIMULATOR
    if(char *var = getenv("HOME"))
        return decodeName(fs::path(var) / ".digidocpp");
    return {};
#else
    long bufsize = sysconf(_SC_GETPW_R_SIZE_MAX);
    string buf(bufsize > 0 ? bufsize : 2048, 0);

    passwd pwbuf {};
    passwd *pw {};
    if(getpwuid_r(geteuid(), &pwbuf, buf.data(), buf.size(), &pw) != 0 || !pw)
        THROW("Failed to get home directory");
    return path(pw->pw_dir, ".digidocpp");
#endif
}

#ifdef USE_XDG_BASE_DIR
/**
 * Resolves the library directory below an XDG base directory.
 * The specification requires relative paths in the variables to be ignored.
 */
static string xdgPath(const char *variable, string_view homeFallback)
{
    if(const char *base = getenv(variable); base && *base == '/')
        return File::path(base, "digidocpp");
    string home(File::directory(File::digidocppPath()));
    return File::path(File::path(std::move(home), homeFallback), "digidocpp");
}

/**
 * Moves file or directory unless the target already exists.
 */
static void moveIfMissing(const string &from, const string &to)
{
    error_code ec;
    const auto source = File::encodeName(from);
    const auto target = File::encodeName(to);
    if(!fs::exists(source, ec) || fs::exists(target, ec))
        return;
    try {
        File::createDirectory(File::directory(to));
    } catch(const Exception &e) {
        WARN("Failed to move '%s' to '%s': %s", from.c_str(), to.c_str(), e.msg().c_str());
        return;
    }
    fs::rename(source, target, ec);
    if(ec == errc::cross_device_link)
    {
        fs::copy(source, target, fs::copy_options::recursive, ec);
        error_code ignore;
        fs::remove_all(ec ? target : source, ignore);
    }
    if(ec)
        WARN("Failed to move '%s' to '%s': %s", from.c_str(), to.c_str(), ec.message().c_str());
}
#endif

/**
 * @return returns directory of the user configuration file.
 */
string File::userConfPath()
{
#ifdef USE_XDG_BASE_DIR
    return xdgPath("XDG_CONFIG_HOME", ".config");
#else
    return digidocppPath();
#endif
}

/**
 * @return returns directory of the files that can be downloaded again.
 */
string File::cachePath()
{
#ifdef USE_XDG_BASE_DIR
    return xdgPath("XDG_CACHE_HOME", ".cache");
#else
    return digidocppPath();
#endif
}

/**
 * Moves user data from $HOME/.digidocpp, used by older versions, to XDG base directories.
 * Existing files in the new location are never overwritten.
 */
void File::migrateUserData()
{
#ifdef USE_XDG_BASE_DIR
    const string legacy = digidocppPath();
    moveIfMissing(path(legacy, "digidocpp.conf"), path(userConfPath(), "digidocpp.conf"));
    moveIfMissing(path(legacy, "tsl"), path(cachePath(), "tsl"));
    error_code ec;
    fs::remove(encodeName(legacy), ec); // Fails when the directory is not empty
#endif
}

/**
 * Helper method for converting strings with non-ascii characters to the URI format (%HH for each non-ascii character).
 *
 * Not converting:
 * (From RFC  RFC 3986 "URI Generic Syntax")
 * unreserved    = ALPHA / DIGIT / “-” / “.” / “_” / “~”
 * gen-delims = “:” / “/” / “?” / “#” / “[” / “]” / “@”
 * sub-delims    = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
 *
 *  3.3. Path
 * pchar         = unreserved / pct-encoded / sub-delims / ":" / "@"
 * We also encode sub-delims and ":" "@" to be safe
 *
 * @param str_in the string to be converted
 * @return the string converted to the URI format
 */
string File::toUriPath(const string &path)
{
    static const string unreserved = "-._~/";
    //static string sub-delims = "!$&'()*+,;="
    static const locale locC("C");
    ostringstream dst;
    for(const char &i: path)
    {
        if(isalnum(i, locC) || unreserved.find(i) != string::npos)
            dst << i;
        else
            dst << '%' << hex << uppercase << setw(2) << setfill('0') << (static_cast<int>(i) & 0xFF);
    }
    return dst.str();
}

constexpr bool fromHexChar(auto pos, auto end, auto &value)
{
    return distance(pos, end) >= 2 && parseInteger({to_address(pos), 2}, value, 16);
}

string File::fromUriPath(string_view path)
{
    string ret;
    ret.reserve(path.size());
    uint8_t value = 0;
    for(auto i = path.begin(); i != path.end(); ++i)
    {
        if(*i == '%' && fromHexChar(i + 1, path.end(), value))
        {
            if(value == 0)
                THROW("URI '%.*s' contains an encoded NUL character", STR_VIEW_FMT(path));
            ret += static_cast<char>(value);
            i += 2;
        }
        else
            ret += *i;
    }
    return ret;
}

vector<unsigned char> File::hexToBin(string_view in)
{
    vector<unsigned char> out;
    out.reserve(in.size() / 2);
    uint8_t value = 0;
    for(auto i = in.begin(); fromHexChar(i,  in.end(), value); i += 2)
        out.emplace_back(value);
    return out;
}
