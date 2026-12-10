#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <jni.h>
#include <link.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

struct PropEntry {
    const char* name;
    const char* value;
};

static constexpr PropEntry kSpoofProps[] = {
    {"init.svc.adbd", "stopped"},
    {"sys.usb.state", "mtp"},
    {"sys.usb.config", "mtp"},
    {"persist.sys.usb.config", "mtp"},
    {"ro.debuggable", "0"},
    {"ro.secure", "1"},
    {"ro.adb.secure", "1"},
    {"ro.boot.flash.locked", "1"},
    {"ro.boot.verifiedbootstate", "green"},
    {"ro.boot.vbmeta.device_state", "locked"},
    {"ro.boot.warranty_bit", "0"},
    {"ro.vendor.boot.warranty_bit", "0"},
    {"ro.is_ever_orange", "0"},
    {"net.gprs.http-proxy", ""},
    {"ro.build.tags", "release-keys"},
    {"ro.build.type", "user"},
};

static const char* lookup_spoof_prop(const char* name) {
    if (!name) return nullptr;
    for (const auto& entry : kSpoofProps) {
        if (strcmp(name, entry.name) == 0) {
            return entry.value;
        }
    }
    return nullptr;
}

static bool contains_icase(const char* hay, const char* needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            unsigned char a = static_cast<unsigned char>(p[i]);
            unsigned char b = static_cast<unsigned char>(needle[i]);
            if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool is_vpn_iface(const char* name) {
    if (!name) return false;
    return strncmp(name, "tun", 3) == 0 ||
           strncmp(name, "tap", 3) == 0 ||
           strncmp(name, "ppp", 3) == 0 ||
           strncmp(name, "wg", 2) == 0;
}

static bool is_hidden_path(const char* path) {
    if (!path) return false;
    if (contains_icase(path, "/data/adb")) return true;
    if (contains_icase(path, "cacerts_bak")) return true;
    if (contains_icase(path, "fs_srv")) return true;
    if (contains_icase(path, "re.frida.server")) return true;
    if (contains_icase(path, "frida-server") || contains_icase(path, "frida-agent") || contains_icase(path, "frida-gadget")) return true;
    if (contains_icase(path, "cleanenv") || contains_icase(path, "tkpd_trace") || contains_icase(path, "liblspd") || contains_icase(path, "lsplant")) return true;
    if (contains_icase(path, "kernelsu") || contains_icase(path, "ksunext") || contains_icase(path, "apatch") || contains_icase(path, "reqable")) return true;
    static const char* const kExactPaths[] = {
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/su/bin/su",
        "/system/bin/.ext/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/system/usr/we-need-root/su",
        "/system/app/Superuser.apk",
        "/dev/socket/ksud",
    };
    for (const char* exact : kExactPaths) {
        if (strcmp(path, exact) == 0) return true;
    }
    return false;
}

enum class ProcKind {
    None = 0,
    Maps,
    Mounts,
    Status,
    Comm,
    Cmdline,
    Tcp,
    NetTable,
};

static ProcKind proc_kind_for_path(const char* path) {
    if (!path) return ProcKind::None;
    if (strcmp(path, "/proc/net/tcp") == 0 || strcmp(path, "/proc/net/tcp6") == 0) {
        return ProcKind::Tcp;
    }
    if (strcmp(path, "/proc/net/route") == 0 ||
        strcmp(path, "/proc/net/if_inet6") == 0 ||
        strcmp(path, "/proc/net/dev") == 0 ||
        strcmp(path, "/proc/net/fib_trie") == 0) {
        return ProcKind::NetTable;
    }
    char pid_prefix[48];
    snprintf(pid_prefix, sizeof(pid_prefix), "/proc/%d/", (int)getpid());
    size_t pid_len = strlen(pid_prefix);

    if (strcmp(path, "/proc/mounts") == 0 || strcmp(path, "/proc/self/mounts") == 0 ||
        strcmp(path, "/proc/self/mountinfo") == 0) {
        return ProcKind::Mounts;
    }
    if (strncmp(path, pid_prefix, pid_len) == 0) {
        const char* sub = path + pid_len;
        if (strcmp(sub, "mounts") == 0 || strcmp(sub, "mountinfo") == 0) return ProcKind::Mounts;
    }

    bool is_self = (strncmp(path, "/proc/self/", 11) == 0) || (strncmp(path, pid_prefix, pid_len) == 0);
    if (!is_self) return ProcKind::None;

    size_t len = strlen(path);
    auto ends_with = [&](const char* suffix) {
        size_t slen = strlen(suffix);
        return len >= slen && strcmp(path + len - slen, suffix) == 0;
    };
    if (ends_with("/maps") || ends_with("/smaps")) return ProcKind::Maps;
    if (ends_with("/status")) return ProcKind::Status;
    if (ends_with("/comm")) return ProcKind::Comm;
    if (ends_with("/cmdline")) return ProcKind::Cmdline;
    return ProcKind::None;
}

static bool is_self_fd_link(const char* path) {
    if (!path) return false;
    if (strncmp(path, "/proc/self/fd/", 14) == 0) return true;
    char pid_fd[64];
    snprintf(pid_fd, sizeof(pid_fd), "/proc/%d/fd/", (int)getpid());
    return strncmp(path, pid_fd, strlen(pid_fd)) == 0;
}

static size_t find_icase(const std::string& s, const char* needle, size_t pos) {
    if (!needle || needle[0] == '\0') return std::string::npos;
    size_t nlen = strlen(needle);
    for (size_t idx = pos; idx + nlen <= s.size(); ++idx) {
        size_t j = 0;
        while (j < nlen) {
            unsigned char a = static_cast<unsigned char>(s[idx + j]);
            unsigned char b = static_cast<unsigned char>(needle[j]);
            if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
            if (a != b) break;
            ++j;
        }
        if (j == nlen) return idx;
    }
    return std::string::npos;
}

// Replace matched pattern in-place with an equal-or-shorter safe string, returning new byte length <= text.size().
static void replace_tokens_shrink(std::string& s, const char* needle, const char* repl) {
    size_t nlen = strlen(needle);
    size_t rlen = strlen(repl);
    if (nlen == 0 || rlen > nlen) return;
    size_t pos = 0;
    while (pos + nlen <= s.size()) {
        size_t off = find_icase(s, needle, pos);
        if (off == std::string::npos) break;
        s.replace(off, nlen, repl);
        pos = off + rlen;
    }
}

static void sanitize_proc_buffer(ProcKind kind, std::string& s) {
    if (s.empty()) return;
    if (kind == ProcKind::Tcp) {
        replace_tokens_shrink(s, ":69A2", ":0000");
        return;
    }
    if (kind == ProcKind::NetTable) {
        replace_tokens_shrink(s, "tun0", "eth0");
        replace_tokens_shrink(s, "tun1", "eth1");
        replace_tokens_shrink(s, "ppp0", "rmn0");
        replace_tokens_shrink(s, "wg0", "rm0");
        return;
    }
    if (kind == ProcKind::Status) {
        // Rewrite TracerPid:\t<nonzero> -> TracerPid:\t0
        size_t pos = 0;
        while ((pos = s.find("TracerPid:", pos)) != std::string::npos) {
            size_t p = pos + 10;
            while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
            size_t dstart = p;
            while (p < s.size() && s[p] >= '0' && s[p] <= '9') ++p;
            if (p > dstart && !(p == dstart + 1 && s[dstart] == '0')) {
                s.replace(dstart, p - dstart, "0");
            }
            pos = dstart + 1;
        }
        replace_tokens_shrink(s, "gum-js-loop", "Binder:0");
        replace_tokens_shrink(s, "pool-frida", "AsyncTask");
        replace_tokens_shrink(s, "gmain", "Audio");
        return;
    }
    if (kind == ProcKind::Comm || kind == ProcKind::Cmdline) {
        replace_tokens_shrink(s, "gum-js-loop", "Binder:0");
        replace_tokens_shrink(s, "pool-frida", "AsyncTask");
        replace_tokens_shrink(s, "gmain", "Audio");
        replace_tokens_shrink(s, "fs_srv", "app_rt");
        replace_tokens_shrink(s, "frida", "audio");
        return;
    }
    if (kind == ProcKind::Maps || kind == ProcKind::Mounts) {
        replace_tokens_shrink(s, "/data/adb", "/data/msc");
        replace_tokens_shrink(s, "cacerts_bak", "cacerts_tmp");
        replace_tokens_shrink(s, "gum-js-loop", "Binder:0");
        replace_tokens_shrink(s, "pool-frida", "AsyncTask");
        replace_tokens_shrink(s, "linjector", "libz.so");
        replace_tokens_shrink(s, "fs_srv", "app_rt");
        replace_tokens_shrink(s, "frida", "audio");
        replace_tokens_shrink(s, "cleanenv", "audiocfg");
        replace_tokens_shrink(s, "lsplant", "libartx");
        replace_tokens_shrink(s, "liblspd", "libartd");
        replace_tokens_shrink(s, "xposed", "extapi");
        replace_tokens_shrink(s, "magisk", "sysbin");
        replace_tokens_shrink(s, "susfs", "f2fs");
        replace_tokens_shrink(s, "ksud", "init");
        replace_tokens_shrink(s, "kernelsu", "syskern");
        replace_tokens_shrink(s, "ksunext", "sysnext");
        replace_tokens_shrink(s, "zygisk", "syszig");
        replace_tokens_shrink(s, "apatch", "syspat");
        replace_tokens_shrink(s, "vector", "sysvec");
        replace_tokens_shrink(s, "reqable", "netapp");
    }
}

static std::mutex g_state_mu;
static std::mutex g_got_mu;
static std::mutex g_trace_mu;
static std::atomic<bool> g_trace_enabled{false};
static std::string g_trace_path;
static std::unordered_map<const prop_info*, std::string> g_prop_cache;
static std::unordered_map<int, ProcKind> g_fd_map;
static std::unordered_map<FILE*, ProcKind> g_file_map;
static std::unordered_set<uintptr_t> g_patched_bases;

static std::string json_escape(const char* s, size_t max_len = 240) {
    if (!s) return "";
    std::string out;
    out.reserve(64);
    for (size_t i = 0; s[i] && i < max_len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20 && c < 0x7f) out.push_back(static_cast<char>(c));
        else {
            char hex[8];
            snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned int>(c));
            out += hex;
        }
    }
    return out;
}

static void trace_emit(const char* ev, const char* in_val, const char* out_val = nullptr) {
    if (!g_trace_enabled.load(std::memory_order_relaxed)) return;
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    long long ms = static_cast<long long>(ts.tv_sec) * 1000LL + (ts.tv_nsec / 1000000LL);
    std::string line = "{\"ts\":";
    line += std::to_string(ms);
    line += ",\"pid\":";
    line += std::to_string(static_cast<int>(getpid()));
    line += ",\"tid\":";
    line += std::to_string(static_cast<int>(gettid()));
    line += ",\"layer\":\"native\",\"ev\":\"";
    line += json_escape(ev, 48);
    line += "\"";
    if (in_val) {
        line += ",\"in\":\"";
        line += json_escape(in_val, 240);
        line += "\"";
    }
    if (out_val) {
        line += ",\"out\":\"";
        line += json_escape(out_val, 180);
        line += "\"";
    }
    line += "}\n";

    std::lock_guard<std::mutex> lk(g_trace_mu);
    if (g_trace_path.empty()) return;
    struct stat st{};
    if (stat(g_trace_path.c_str(), &st) == 0 && st.st_size >= 25 * 1024 * 1024) {
        std::string bak = g_trace_path + ".1";
        rename(g_trace_path.c_str(), bak.c_str());
    }
    int fd = open(g_trace_path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t ignored = write(fd, line.data(), line.size());
        (void)ignored;
        close(fd);
    }
}

// ---- Hook wrappers (call real libc directly since libcleanenv.so is NOT GOT-patched) ----

static int hook___system_property_get(const char* name, char* value) {
    const char* spoof = lookup_spoof_prop(name);
    if (spoof && value) {
        trace_emit("prop_get_spoof", name, spoof);
        size_t len = strlen(spoof);
        if (len >= PROP_VALUE_MAX) len = PROP_VALUE_MAX - 1;
        memcpy(value, spoof, len);
        value[len] = '\0';
        return static_cast<int>(len);
    }
    int rc = __system_property_get(name, value);
    if (g_trace_enabled.load(std::memory_order_relaxed) && name) {
        trace_emit("prop_get", name, (rc > 0 && value) ? value : "");
    }
    return rc;
}

static const prop_info* hook___system_property_find(const char* name) {
    const prop_info* pi = __system_property_find(name);
    if (pi) {
        const char* spoof = lookup_spoof_prop(name);
        if (spoof) {
            trace_emit("prop_find_spoof", name, spoof);
            std::lock_guard<std::mutex> lk(g_state_mu);
            g_prop_cache[pi] = spoof;
        } else if (g_trace_enabled.load(std::memory_order_relaxed) && name) {
            trace_emit("prop_find", name, nullptr);
        }
    }
    return pi;
}

static int hook___system_property_read(const prop_info* pi, char* name, char* value) {
    int rc = __system_property_read(pi, name, value);
    const char* spoof = name ? lookup_spoof_prop(name) : nullptr;
    if (!spoof && pi) {
        std::lock_guard<std::mutex> lk(g_state_mu);
        auto it = g_prop_cache.find(pi);
        if (it != g_prop_cache.end()) spoof = it->second.c_str();
    }
    if (spoof && value) {
        size_t len = strlen(spoof);
        if (len >= PROP_VALUE_MAX) len = PROP_VALUE_MAX - 1;
        memcpy(value, spoof, len);
        value[len] = '\0';
        return static_cast<int>(len);
    }
    return rc;
}

struct ReadCbCtx {
    void (*user_cb)(void*, const char*, const char*, uint32_t);
    void* user_cookie;
};

static void prop_cb_trampoline(void* raw_ctx, const char* name, const char* value, uint32_t serial) {
    auto* ctx = static_cast<ReadCbCtx*>(raw_ctx);
    const char* spoof = lookup_spoof_prop(name);
    ctx->user_cb(ctx->user_cookie, name, spoof ? spoof : value, serial);
}

static void hook___system_property_read_callback(
    const prop_info* pi,
    void (*callback)(void* cookie, const char* name, const char* value, uint32_t serial),
    void* cookie
) {
    if (!pi || !callback) {
        __system_property_read_callback(pi, callback, cookie);
        return;
    }
    ReadCbCtx ctx{callback, cookie};
    __system_property_read_callback(pi, prop_cb_trampoline, &ctx);
}

static inline bool needs_mode_arg(int flags) {
    if ((flags & O_CREAT) != 0) return true;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) return true;
#endif
    return false;
}

static int hook_openat(int dirfd, const char* pathname, int flags, ...) {
    if (is_hidden_path(pathname)) {
        trace_emit("open_hide", pathname, "ENOENT");
        errno = ENOENT;
        return -1;
    }
    bool has_mode = needs_mode_arg(flags);
    mode_t mode = 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    int fd = has_mode ? openat(dirfd, pathname, flags, mode) : openat(dirfd, pathname, flags);
    if (fd >= 0) {
        ProcKind kind = proc_kind_for_path(pathname);
        if (kind != ProcKind::None) {
            trace_emit("proc_open", pathname, nullptr);
            std::lock_guard<std::mutex> lk(g_state_mu);
            g_fd_map[fd] = kind;
        }
    }
    return fd;
}

static int hook_open(const char* pathname, int flags, ...) {
    if (is_hidden_path(pathname)) {
        trace_emit("open_hide", pathname, "ENOENT");
        errno = ENOENT;
        return -1;
    }
    bool has_mode = needs_mode_arg(flags);
    mode_t mode = 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    int fd = has_mode ? open(pathname, flags, mode) : open(pathname, flags);
    if (fd >= 0) {
        ProcKind kind = proc_kind_for_path(pathname);
        if (kind != ProcKind::None) {
            trace_emit("proc_open", pathname, nullptr);
            std::lock_guard<std::mutex> lk(g_state_mu);
            g_fd_map[fd] = kind;
        }
    }
    return fd;
}

static FILE* hook_fopen(const char* pathname, const char* mode) {
    if (is_hidden_path(pathname)) {
        trace_emit("fopen_hide", pathname, "ENOENT");
        errno = ENOENT;
        return nullptr;
    }
    FILE* fp = fopen(pathname, mode);
    if (fp) {
        ProcKind kind = proc_kind_for_path(pathname);
        if (kind != ProcKind::None) {
            trace_emit("proc_fopen", pathname, mode);
            std::lock_guard<std::mutex> lk(g_state_mu);
            g_file_map[fp] = kind;
        }
    }
    return fp;
}

static DIR* hook_opendir(const char* pathname) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return nullptr;
    }
    return opendir(pathname);
}

static int hook_close(int fd) {
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_fd_map.erase(fd);
    }
    return close(fd);
}

static int hook_fclose(FILE* fp) {
    if (fp) {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_file_map.erase(fp);
    }
    return fclose(fp);
}

static ssize_t hook_read(int fd, void* buf, size_t count) {
    ssize_t n = read(fd, buf, count);
    if (n <= 0 || !buf) return n;
    ProcKind kind = ProcKind::None;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        auto it = g_fd_map.find(fd);
        if (it != g_fd_map.end()) kind = it->second;
    }
    if (kind == ProcKind::None) return n;

    std::string tmp(static_cast<const char*>(buf), static_cast<size_t>(n));
    size_t orig_len = tmp.size();
    sanitize_proc_buffer(kind, tmp);
    if (tmp.size() <= orig_len && !tmp.empty()) {
        memcpy(buf, tmp.data(), tmp.size());
        return static_cast<ssize_t>(tmp.size());
    }
    return n;
}

static char* hook_fgets(char* s, int size, FILE* stream) {
    char* res = fgets(s, size, stream);
    if (!res || !stream || size <= 1) return res;
    ProcKind kind = ProcKind::None;
    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        auto it = g_file_map.find(stream);
        if (it != g_file_map.end()) kind = it->second;
    }
    if (kind == ProcKind::None) return res;

    std::string tmp(res);
    size_t orig_len = tmp.size();
    sanitize_proc_buffer(kind, tmp);
    if (tmp.size() <= orig_len && tmp.size() < static_cast<size_t>(size)) {
        memcpy(res, tmp.data(), tmp.size());
        res[tmp.size()] = '\0';
    }
    return res;
}

static ssize_t hook_readlink(const char* pathname, char* buf, size_t bufsiz) {
    ssize_t n = readlink(pathname, buf, bufsiz);
    if (n > 0 && buf && is_self_fd_link(pathname)) {
        std::string tmp(buf, static_cast<size_t>(n));
        sanitize_proc_buffer(ProcKind::Maps, tmp);
        if (tmp.size() <= static_cast<size_t>(n) && !tmp.empty()) {
            memcpy(buf, tmp.data(), tmp.size());
            return static_cast<ssize_t>(tmp.size());
        }
    }
    return n;
}

static ssize_t hook_readlinkat(int dirfd, const char* pathname, char* buf, size_t bufsiz) {
    ssize_t n = readlinkat(dirfd, pathname, buf, bufsiz);
    if (n > 0 && buf && is_self_fd_link(pathname)) {
        std::string tmp(buf, static_cast<size_t>(n));
        sanitize_proc_buffer(ProcKind::Maps, tmp);
        if (tmp.size() <= static_cast<size_t>(n) && !tmp.empty()) {
            memcpy(buf, tmp.data(), tmp.size());
            return static_cast<ssize_t>(tmp.size());
        }
    }
    return n;
}

static int hook_access(const char* pathname, int mode) {
    if (is_hidden_path(pathname)) {
        trace_emit("access_hide", pathname, "ENOENT");
        errno = ENOENT;
        return -1;
    }
    return access(pathname, mode);
}

static int hook_faccessat(int dirfd, const char* pathname, int mode, int flags) {
    if (is_hidden_path(pathname)) {
        trace_emit("faccessat_hide", pathname, "ENOENT");
        errno = ENOENT;
        return -1;
    }
    return faccessat(dirfd, pathname, mode, flags);
}

static int hook_stat(const char* pathname, struct stat* statbuf) {
    if (is_hidden_path(pathname)) {
        trace_emit("stat_hide", pathname, "ENOENT");
        errno = ENOENT;
        return -1;
    }
    return stat(pathname, statbuf);
}

static int hook_stat64(const char* pathname, struct stat64* statbuf) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return stat64(pathname, statbuf);
}

static int hook_lstat(const char* pathname, struct stat* statbuf) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return lstat(pathname, statbuf);
}

static int hook_lstat64(const char* pathname, struct stat64* statbuf) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return lstat64(pathname, statbuf);
}

static int hook_fstatat(int dirfd, const char* pathname, struct stat* statbuf, int flags) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return fstatat(dirfd, pathname, statbuf, flags);
}

static int hook_fstatat64(int dirfd, const char* pathname, struct stat64* statbuf, int flags) {
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return fstatat64(dirfd, pathname, statbuf, flags);
}

static void* lookup_replacement(const char* sym);
static void refresh_got_hooks();

static void* hook_dlopen(const char* filename, int flag) {
    void* res = dlopen(filename, flag);
    if (filename) trace_emit("dlopen", filename, res ? "ok" : "null");
    if (res) {
        refresh_got_hooks();
    }
    return res;
}

static void* hook_android_dlopen_ext(const char* filename, int flag, const void* extinfo) {
    using fn_t = void* (*)(const char*, int, const void*);
    static fn_t real_fn = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "android_dlopen_ext"));
    void* res = real_fn ? real_fn(filename, flag, extinfo) : dlopen(filename, flag);
    if (res) {
        refresh_got_hooks();
    }
    return res;
}

static int hook_ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void* arg = va_arg(ap, void*);
    va_end(ap);

    if (arg && (request == SIOCGIFFLAGS || request == SIOCGIFADDR ||
                request == SIOCGIFNETMASK || request == SIOCGIFBRDADDR ||
                request == SIOCGIFINDEX || request == SIOCGIFHWADDR)) {
        auto* ifr = reinterpret_cast<struct ifreq*>(arg);
        if (is_vpn_iface(ifr->ifr_name)) {
            trace_emit("ioctl_vpn_hide", ifr->ifr_name, "ENODEV");
            errno = ENODEV;
            return -1;
        }
    }

    int rc = ioctl(fd, static_cast<int>(request), arg);
    if (rc < 0 || !arg) return rc;

    if (request == SIOCGIFNAME) {
        auto* ifr = reinterpret_cast<struct ifreq*>(arg);
        if (is_vpn_iface(ifr->ifr_name)) {
            snprintf(ifr->ifr_name, sizeof(ifr->ifr_name), "%s", "rmnet_data0");
        }
    } else if (request == SIOCGIFCONF) {
        auto* ifc = reinterpret_cast<struct ifconf*>(arg);
        if (ifc->ifc_buf && ifc->ifc_len > 0) {
            int total = ifc->ifc_len;
            int out_len = 0;
            const int step = static_cast<int>(sizeof(struct ifreq));
            for (int off = 0; off + step <= total; off += step) {
                auto* src = reinterpret_cast<struct ifreq*>(ifc->ifc_buf + off);
                if (is_vpn_iface(src->ifr_name)) continue;
                if (out_len != off) {
                    memcpy(ifc->ifc_buf + out_len, src, static_cast<size_t>(step));
                }
                out_len += step;
            }
            ifc->ifc_len = out_len;
        }
    }
    return rc;
}

static int hook_getifaddrs(struct ifaddrs** ifap) {
    int rc = getifaddrs(ifap);
    if (rc != 0 || !ifap || !*ifap) return rc;
    for (struct ifaddrs* cur = *ifap; cur != nullptr; cur = cur->ifa_next) {
        if (cur->ifa_name && is_vpn_iface(cur->ifa_name)) {
            trace_emit("getifaddrs_vpn_rename", cur->ifa_name, "eth/rmn");
            if (strncmp(cur->ifa_name, "tun", 3) == 0) {
                cur->ifa_name[0] = 'e';
                cur->ifa_name[1] = 't';
                cur->ifa_name[2] = 'h';
            } else if (strlen(cur->ifa_name) >= 3) {
                memcpy(cur->ifa_name, "rmn", 3);
            } else {
                cur->ifa_name[0] = 'r';
            }
        }
    }
    return rc;
}

static unsigned int hook_if_nametoindex(const char* ifname) {
    if (is_vpn_iface(ifname)) {
        errno = ENXIO;
        return 0;
    }
    return if_nametoindex(ifname);
}

static char* hook_if_indextoname(unsigned int ifindex, char* ifname) {
    char* res = if_indextoname(ifindex, ifname);
    if (res && is_vpn_iface(res)) {
        snprintf(res, IF_NAMESIZE, "%s", "eth0");
    }
    return res;
}

static FILE* hook_popen(const char* command, const char* type) {
    if (command && (contains_icase(command, "which su") ||
                    contains_icase(command, "magisk") ||
                    contains_icase(command, "ksud") ||
                    contains_icase(command, "frida") ||
                    contains_icase(command, "xposed"))) {
        trace_emit("popen_neutralize", command, "/system/bin/true");
        return popen("/system/bin/true", type);
    }
    if (command) trace_emit("popen", command, type);
    FILE* fp = popen(command, type);
    if (fp && command && (contains_icase(command, "ip ") ||
                          contains_icase(command, "ifconfig") ||
                          contains_icase(command, "netcfg") ||
                          contains_icase(command, "/proc/net"))) {
        std::lock_guard<std::mutex> lk(g_state_mu);
        g_file_map[fp] = ProcKind::NetTable;
    }
    return fp;
}

static void* hook_dlsym(void* handle, const char* symbol) {
    if (symbol) {
        if (void* repl = lookup_replacement(symbol)) {
            trace_emit("dlsym_intercept", symbol, "hooked");
            return repl;
        }
        trace_emit("dlsym", symbol, nullptr);
    }
    return dlsym(handle, symbol);
}

struct SymHook {
    const char* name;
    void* fn;
};

static const SymHook kHooks[] = {
    {"__system_property_get", reinterpret_cast<void*>(hook___system_property_get)},
    {"__system_property_find", reinterpret_cast<void*>(hook___system_property_find)},
    {"__system_property_read", reinterpret_cast<void*>(hook___system_property_read)},
    {"__system_property_read_callback", reinterpret_cast<void*>(hook___system_property_read_callback)},
    {"openat", reinterpret_cast<void*>(hook_openat)},
    {"__openat", reinterpret_cast<void*>(hook_openat)},
    {"open", reinterpret_cast<void*>(hook_open)},
    {"open64", reinterpret_cast<void*>(hook_open)},
    {"fopen", reinterpret_cast<void*>(hook_fopen)},
    {"opendir", reinterpret_cast<void*>(hook_opendir)},
    {"close", reinterpret_cast<void*>(hook_close)},
    {"fclose", reinterpret_cast<void*>(hook_fclose)},
    {"read", reinterpret_cast<void*>(hook_read)},
    {"fgets", reinterpret_cast<void*>(hook_fgets)},
    {"readlink", reinterpret_cast<void*>(hook_readlink)},
    {"readlinkat", reinterpret_cast<void*>(hook_readlinkat)},
    {"access", reinterpret_cast<void*>(hook_access)},
    {"faccessat", reinterpret_cast<void*>(hook_faccessat)},
    {"stat", reinterpret_cast<void*>(hook_stat)},
    {"stat64", reinterpret_cast<void*>(hook_stat64)},
    {"lstat", reinterpret_cast<void*>(hook_lstat)},
    {"lstat64", reinterpret_cast<void*>(hook_lstat64)},
    {"fstatat", reinterpret_cast<void*>(hook_fstatat)},
    {"fstatat64", reinterpret_cast<void*>(hook_fstatat64)},
    {"newfstatat", reinterpret_cast<void*>(hook_fstatat)},
    {"ioctl", reinterpret_cast<void*>(hook_ioctl)},
    {"getifaddrs", reinterpret_cast<void*>(hook_getifaddrs)},
    {"if_nametoindex", reinterpret_cast<void*>(hook_if_nametoindex)},
    {"if_indextoname", reinterpret_cast<void*>(hook_if_indextoname)},
    {"popen", reinterpret_cast<void*>(hook_popen)},
    {"dlopen", reinterpret_cast<void*>(hook_dlopen)},
    {"android_dlopen_ext", reinterpret_cast<void*>(hook_android_dlopen_ext)},
    {"dlsym", reinterpret_cast<void*>(hook_dlsym)},
};

static void* lookup_replacement(const char* sym) {
    if (!sym) return nullptr;
    for (const auto& h : kHooks) {
        if (strcmp(sym, h.name) == 0) return h.fn;
    }
    return nullptr;
}

#if defined(__LP64__)
using Elf_Ehdr = Elf64_Ehdr;
using Elf_Phdr = Elf64_Phdr;
using Elf_Dyn = Elf64_Dyn;
using Elf_Sym = Elf64_Sym;
using Elf_Rel = Elf64_Rel;
using Elf_Rela = Elf64_Rela;
#define ELF_R_SYM_FN(i) ELF64_R_SYM(i)
#define ELF_R_TYPE_FN(i) ELF64_R_TYPE(i)
static constexpr uintptr_t kRelJumpSlot = R_AARCH64_JUMP_SLOT;
static constexpr uintptr_t kRelGlobDat = R_AARCH64_GLOB_DAT;
static constexpr uintptr_t kRelAbs = R_AARCH64_ABS64;
#else
using Elf_Ehdr = Elf32_Ehdr;
using Elf_Phdr = Elf32_Phdr;
using Elf_Dyn = Elf32_Dyn;
using Elf_Sym = Elf32_Sym;
using Elf_Rel = Elf32_Rel;
using Elf_Rela = Elf32_Rela;
#define ELF_R_SYM_FN(i) ELF32_R_SYM(i)
#define ELF_R_TYPE_FN(i) ELF32_R_TYPE(i)
static constexpr uintptr_t kRelJumpSlot = R_ARM_JUMP_SLOT;
static constexpr uintptr_t kRelGlobDat = R_ARM_GLOB_DAT;
static constexpr uintptr_t kRelAbs = R_ARM_ABS32;
#endif

static bool is_target_module(const char* path) {
    if (!path || path[0] == '\0') return false;
    if (contains_icase(path, "cleanenv")) return false;
    if (strncmp(path, "/system/", 8) == 0 || strncmp(path, "/apex/", 6) == 0 ||
        strncmp(path, "/vendor/", 8) == 0 || strncmp(path, "/product/", 9) == 0 ||
        strncmp(path, "/system_ext/", 12) == 0 || strncmp(path, "/odm/", 5) == 0) {
        return false;
    }
    // Patch ONLY verified security, anti-fraud, and crypto libraries; leave libsscronet.so
    // (Chromium Cronet transport) and runtime libs (libkeva.so, libc++_shared.so, libshadowhook.so,
    // libavocadoguard.so) untouched so Reqable VPN/Proxy traffic capture works normally.
    return strstr(path, "libmetasec_ov.so") != nullptr ||
           strstr(path, "liboecsec_ov.so") != nullptr ||
           strstr(path, "libEncryptor.so") != nullptr ||
           strstr(path, "libbd-install.so") != nullptr ||
           strstr(path, "libbdsword.so") != nullptr ||
           strstr(path, "libttcrypto.so") != nullptr ||
           strstr(path, "libpipo-security-sdk.so") != nullptr ||
           strstr(path, "libbcabridgelibrary.so") != nullptr;
}

static uintptr_t normalize_dyn_ptr(uintptr_t base, uintptr_t val) {
    if (val == 0) return 0;
    return (val < base) ? (base + val) : val;
}

static void patch_got_slot(uintptr_t slot_addr, void* repl, uintptr_t relro_start, uintptr_t relro_end) {
    if (!slot_addr || !repl) return;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    uintptr_t page_start = slot_addr & ~static_cast<uintptr_t>(page_size - 1);
    if (mprotect(reinterpret_cast<void*>(page_start), static_cast<size_t>(page_size), PROT_READ | PROT_WRITE) != 0) {
        return;
    }
    *reinterpret_cast<uintptr_t*>(slot_addr) = reinterpret_cast<uintptr_t>(repl);
    __builtin___clear_cache(reinterpret_cast<char*>(slot_addr), reinterpret_cast<char*>(slot_addr + sizeof(uintptr_t)));
    if (relro_start && slot_addr >= relro_start && slot_addr < relro_end) {
        mprotect(reinterpret_cast<void*>(page_start), static_cast<size_t>(page_size), PROT_READ);
    }
}

static int phdr_cb(struct dl_phdr_info* info, size_t /*size*/, void* /*data*/) {
    if (!info || !is_target_module(info->dlpi_name)) return 0;
    uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
    if (!base) return 0;

    {
        std::lock_guard<std::mutex> lk(g_state_mu);
        if (g_patched_bases.find(base) != g_patched_bases.end()) return 0;
        g_patched_bases.insert(base);
    }

    const Elf_Dyn* dyn = nullptr;
    uintptr_t relro_start = 0;
    uintptr_t relro_end = 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const Elf_Dyn*>(base + ph.p_vaddr);
        } else if (ph.p_type == PT_GNU_RELRO) {
            relro_start = base + ph.p_vaddr;
            relro_end = relro_start + ph.p_memsz;
        }
    }
    if (!dyn) return 0;

    const Elf_Sym* symtab = nullptr;
    const char* strtab = nullptr;
    uintptr_t jmprel = 0, pltrelsz = 0, pltrel_type = 0;
    uintptr_t rel = 0, relsz = 0;
    uintptr_t rela = 0, relasz = 0;

    for (const Elf_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB:
                symtab = reinterpret_cast<const Elf_Sym*>(normalize_dyn_ptr(base, d->d_un.d_ptr));
                break;
            case DT_STRTAB:
                strtab = reinterpret_cast<const char*>(normalize_dyn_ptr(base, d->d_un.d_ptr));
                break;
            case DT_JMPREL:
                jmprel = normalize_dyn_ptr(base, d->d_un.d_ptr);
                break;
            case DT_PLTRELSZ:
                pltrelsz = d->d_un.d_val;
                break;
            case DT_PLTREL:
                pltrel_type = d->d_un.d_val;
                break;
            case DT_REL:
                rel = normalize_dyn_ptr(base, d->d_un.d_ptr);
                break;
            case DT_RELSZ:
                relsz = d->d_un.d_val;
                break;
            case DT_RELA:
                rela = normalize_dyn_ptr(base, d->d_un.d_ptr);
                break;
            case DT_RELASZ:
                relasz = d->d_un.d_val;
                break;
            default:
                break;
        }
    }
    if (!symtab || !strtab) return 0;

    size_t patched_slots = 0;
    auto process_rel = [&](uintptr_t table, uintptr_t sz, bool is_rela) {
        if (!table || !sz) return;
        size_t stride = is_rela ? sizeof(Elf_Rela) : sizeof(Elf_Rel);
        size_t count = sz / stride;
        for (size_t i = 0; i < count; ++i) {
            uintptr_t r_offset = 0;
            uintptr_t r_info = 0;
            if (is_rela) {
                const auto* e = reinterpret_cast<const Elf_Rela*>(table + i * stride);
                r_offset = e->r_offset;
                r_info = e->r_info;
            } else {
                const auto* e = reinterpret_cast<const Elf_Rel*>(table + i * stride);
                r_offset = e->r_offset;
                r_info = e->r_info;
            }
            uintptr_t rtype = ELF_R_TYPE_FN(r_info);
            if (rtype != kRelJumpSlot && rtype != kRelGlobDat && rtype != kRelAbs) continue;
            uintptr_t sym_idx = ELF_R_SYM_FN(r_info);
            if (!sym_idx) continue;
            const char* sym_name = strtab + symtab[sym_idx].st_name;
            void* repl = lookup_replacement(sym_name);
            if (repl) {
                patch_got_slot(base + r_offset, repl, relro_start, relro_end);
                ++patched_slots;
            }
        }
    };

    if (jmprel && pltrelsz) {
        process_rel(jmprel, pltrelsz, pltrel_type == DT_RELA);
    }
    if (rel && relsz) {
        process_rel(rel, relsz, false);
    }
    if (rela && relasz) {
        process_rel(rela, relasz, true);
    }
    if (g_trace_enabled.load(std::memory_order_relaxed)) {
        char summary[96];
        snprintf(summary, sizeof(summary), "base=0x%lx slots=%zu",
                 static_cast<unsigned long>(base), patched_slots);
        trace_emit("got_patch", info->dlpi_name, summary);
    }
    return 0;
}

static void refresh_got_hooks() {
    std::lock_guard<std::mutex> lk(g_got_mu);
    dl_iterate_phdr(phdr_cb, nullptr);
}

}  // namespace

extern "C" JNIEXPORT void JNICALL
Java_id_tkpd_cleanenv_TkpdCleanHook_nativeSetTraceConfig(JNIEnv* env, jclass, jboolean enabled, jstring jpath) {
    std::lock_guard<std::mutex> lk(g_trace_mu);
    if (enabled && jpath) {
        const char* p = env->GetStringUTFChars(jpath, nullptr);
        if (p) {
            g_trace_path = p;
            env->ReleaseStringUTFChars(jpath, p);
            g_trace_enabled.store(true, std::memory_order_release);
            return;
        }
    }
    g_trace_enabled.store(false, std::memory_order_release);
    g_trace_path.clear();
}

extern "C" JNIEXPORT void JNICALL
Java_id_tkpd_cleanenv_TkpdCleanHook_nativeInitHooks(JNIEnv*, jclass) {
    refresh_got_hooks();
}

extern "C" JNIEXPORT void JNICALL
Java_id_tkpd_cleanenv_TkpdCleanHook_nativeRefreshHooks(JNIEnv*, jclass) {
    refresh_got_hooks();
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    refresh_got_hooks();
    return JNI_VERSION_1_6;
}
