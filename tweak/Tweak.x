// CCBProbe — 学习用途：建行 App (com.ccb.ccbDemo) 检测探针 + 痕迹隐藏（阶段 1）
// 说明：本插件不修改 App 业务逻辑，只做两件事：
//   1) 在所有检测之前（constructor）挂底层 API 与 NSFileManager，过滤"越狱特征"路径；
//   2) 把每次命中记录到 /var/mobile/ccbprobe.log，供分析检测链路。
// 依赖：ElleKit / Substrate 的 MSHookFunction。通过 Theos 在 GitHub Actions 上编译（rootless .deb）。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>
#include <syslog.h>

#if defined(__cplusplus)
extern "C" void MSHookFunction(void *symbol, void *replace, void **result);
#else
void MSHookFunction(void *symbol, void *replace, void **result);
#endif

static const char *kLogPath = "/var/mobile/ccbprobe.log";

/* ---------------- 日志 ---------------- */
static void ccb_log(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    int fd = open(kLogPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        dprintf(fd, "[CCBProbe] %s\n", buf);
        close(fd);
    }
    syslog(LOG_INFO, "[CCBProbe] %s", buf);
}

/* ---------------- 越狱/调试特征匹配 ---------------- */
static const char *kTokens[] = {
    "cydia", "sileo", "zebra", "filza",
    "/var/jb", "/jb/", "/etc/apt", "/var/lib/apt", "dpkg",
    "substrate", "substitute", "libhooker", "tweakinject", "libinjector",
    "ellekit", "cycript", "sshd", "/bin/bash", "/bin/sh",
    "frida", "gum-js", "cynject",
    "serotonin", "binpack", "flyjb", "loader.app", "preboot",
    "checkra1n", "palera1n", "unc0ver", "dopamine", "roothide", "fjhooker",
    "jailbreak", "jailbroken",
    NULL
};

static int contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nl) == 0) return 1;
    }
    return 0;
}

static int is_bad_path(const char *p) {
    if (!p || !*p) return 0;
    for (int i = 0; kTokens[i]; i++) {
        if (contains_ci(p, kTokens[i])) return 1;
    }
    return 0;
}

static int is_bad_symbol(const char *p) {
    if (!p || !*p) return 0;
    static const char *kSyms[] = {
        "MSHookFunction", "MSHookMessageEx", "MSFindSymbol", "MSGetImageByName",
        "cycript", "frida", "substrate", "ellekit", "libhooker", "cydia",
        "fishhook", "CydiaSubstrate", "jailbreak", NULL
    };
    for (int i = 0; kSyms[i]; i++) {
        if (contains_ci(p, kSyms[i])) return 1;
    }
    return 0;
}

/* ---------------- C 层 hook ---------------- */
#define DECL_STAT(fn) \
    static int (*o_##fn)(const char *, struct stat *); \
    static int r_##fn(const char *path, struct stat *buf) { \
        if (is_bad_path(path)) { ccb_log("BLOCK %s(%s)", #fn, path ? path : "(null)"); errno = ENOENT; return -1; } \
        return o_##fn(path, buf); \
    }

DECL_STAT(stat)
DECL_STAT(lstat)

static int (*o_stat64)(const char *, struct stat *);
static int r_stat64(const char *path, struct stat *buf) {
    if (is_bad_path(path)) { ccb_log("BLOCK stat64(%s)", path ? path : "(null)"); errno = ENOENT; return -1; }
    return o_stat64(path, buf);
}

static int (*o_lstat64)(const char *, struct stat *);
static int r_lstat64(const char *path, struct stat *buf) {
    if (is_bad_path(path)) { ccb_log("BLOCK lstat64(%s)", path ? path : "(null)"); errno = ENOENT; return -1; }
    return o_lstat64(path, buf);
}

static int (*o_access)(const char *, int);
static int r_access(const char *path, int mode) {
    if (is_bad_path(path)) { ccb_log("BLOCK access(%s)", path ? path : "(null)"); errno = ENOENT; return -1; }
    return o_access(path, mode);
}

static FILE *(*o_fopen)(const char *, const char *);
static FILE *r_fopen(const char *path, const char *mode) {
    if (is_bad_path(path)) { ccb_log("BLOCK fopen(%s)", path ? path : "(null)"); errno = ENOENT; return NULL; }
    return o_fopen(path, mode);
}

static int (*o_open)(const char *, int, mode_t);
static int r_open(const char *path, int flags, mode_t mode) {
    if (is_bad_path(path)) { ccb_log("BLOCK open(%s)", path ? path : "(null)"); errno = ENOENT; return -1; }
    return o_open(path, flags, mode);
}

static void *(*o_opendir)(const char *);
static void *r_opendir(const char *path) {
    if (is_bad_path(path)) { ccb_log("BLOCK opendir(%s)", path ? path : "(null)"); errno = ENOENT; return NULL; }
    return o_opendir(path);
}

static void *(*o_dlopen)(const char *, int);
static void *r_dlopen(const char *path, int mode) {
    if (is_bad_path(path)) { ccb_log("BLOCK dlopen(%s)", path ? path : "(null)"); return NULL; }
    return o_dlopen(path, mode);
}

static void *(*o_dlsym)(void *, const char *);
static void *r_dlsym(void *handle, const char *sym) {
    if (is_bad_symbol(sym)) { ccb_log("BLOCK dlsym(%s)", sym ? sym : "(null)"); return NULL; }
    return o_dlsym(handle, sym);
}

static char *(*o_getenv)(const char *);
static char *r_getenv(const char *name) {
    if (name && (contains_ci(name, "DYLD_") || contains_ci(name, "JB_") ||
                 contains_ci(name, "FRIDA") || contains_ci(name, "SUBSTRATE") ||
                 contains_ci(name, "CYCRIPT"))) {
        ccb_log("BLOCK getenv(%s)", name);
        return NULL;
    }
    return o_getenv(name);
}

static pid_t (*o_fork)(void);
static pid_t r_fork(void) {
    ccb_log("BLOCK fork() -> ENOSYS");
    errno = ENOSYS;
    return -1;
}

static int (*o_system)(const char *);
static int r_system(const char *cmd) {
    ccb_log("BLOCK system(%s)", cmd ? cmd : "(null)");
    errno = ENOSYS;
    return -1;
}

/* sysctl: 只记录（P_TRACED 清位在阶段 2 做，避免破坏 ABI） */
static int (*o_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int r_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = o_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (name && namelen >= 2 && name[0] == 1 && name[1] == 14) {
        ccb_log("CALL sysctl(KERN_PROC) namelen=%u ret=%d", namelen, ret);
    }
    return ret;
}

/* ---------------- ObjC 层 hook ---------------- */
%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString *)path {
    if (is_bad_path([path UTF8String])) { ccb_log("BLOCK NSFileManager fileExists %@", path); return NO; }
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    if (is_bad_path([path UTF8String])) {
        ccb_log("BLOCK NSFileManager fileExists:isDir %@", path);
        if (isDirectory) *isDirectory = NO;
        return NO;
    }
    return %orig;
}

- (BOOL)isReadableFileAtPath:(NSString *)path {
    if (is_bad_path([path UTF8String])) { ccb_log("BLOCK NSFileManager isReadable %@", path); return NO; }
    return %orig;
}

- (BOOL)isWritableFileAtPath:(NSString *)path {
    if (is_bad_path([path UTF8String])) { ccb_log("BLOCK NSFileManager isWritable %@", path); return NO; }
    return %orig;
}

- (NSString *)destinationOfSymbolicLinkAtPath:(NSString *)path error:(NSError **)error {
    if (is_bad_path([path UTF8String])) { ccb_log("BLOCK NSFileManager readlink %@", path); return nil; }
    return %orig;
}

%end

/* ---------------- 安装 ---------------- */
static void install_hooks(void) {
    struct { const char *name; void *repl; void **orig; } table[] = {
        {"stat",    (void *)r_stat,    (void **)&o_stat},
        {"lstat",   (void *)r_lstat,   (void **)&o_lstat},
        {"stat64",  (void *)r_stat64,  (void **)&o_stat64},
        {"lstat64", (void *)r_lstat64, (void **)&o_lstat64},
        {"access",  (void *)r_access,  (void **)&o_access},
        {"fopen",   (void *)r_fopen,   (void **)&o_fopen},
        {"open",    (void *)r_open,    (void **)&o_open},
        {"opendir", (void *)r_opendir, (void **)&o_opendir},
        {"dlopen",  (void *)r_dlopen,  (void **)&o_dlopen},
        {"dlsym",   (void *)r_dlsym,   (void **)&o_dlsym},
        {"getenv",  (void *)r_getenv,  (void **)&o_getenv},
        {"fork",    (void *)r_fork,    (void **)&o_fork},
        {"system",  (void *)r_system,  (void **)&o_system},
        {"sysctl",  (void *)r_sysctl,  (void **)&o_sysctl},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        void *addr = dlsym(RTLD_DEFAULT, table[i].name);
        if (!addr) { ccb_log("HOOK %s: symbol not found", table[i].name); continue; }
        MSHookFunction(addr, table[i].repl, table[i].orig);
        ccb_log("HOOK %s ok addr=%p", table[i].name, addr);
    }
}

__attribute__((constructor)) static void ccbprobe_init(void) {
    ccb_log("==== loaded in %s pid=%d ====",
            NSBundle.mainBundle.bundleIdentifier.UTF8String ?: "?", getpid());
    install_hooks();
    ccb_log("hooks installed");
}

// ci trigger 2
