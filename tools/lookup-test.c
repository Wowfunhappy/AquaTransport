// The Lookup fixes (src/mac/aquatransport_lookup.c), in a process named com.apple.lookupd.
//
//   com.apple.lookupd <engine> <rules-dir> fixes|disabled|other
//
// The installed engine is kept out by the startup AQUATRANSPORT_DIR, whose disabled.txt lists
// this process; the engine under test is then loaded with <rules-dir> as its configuration,
// whose headers.txt is the shipped default and whose redirects.txt sends
// https://fr.wikipedia.org/w/ to https://fr.m.wikipedia.org/w/. "other" renames the process first.
//
//   fixes     lookupd's parse requests gain wrapoutputclass= and keep the header rule; its named
//             sandbox still confines it but allows trust evaluation; Wikipedia's search and the
//             panel rendering then produce an article whose opening paragraph comes first.
//             Needs network access.
//   disabled  (disable-lookup-fixes in flags.txt) requests and sandbox as the system makes them.
//   other     (another process name) the same, and the rewrite does not apply.
//
// The process sandboxes itself and changes nothing else.

#include <CoreFoundation/CoreFoundation.h>
#include <CFNetwork/CFNetwork.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <sandbox.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int sandbox_init_with_parameters(const char *, uint64_t, const char *const *, char **);

typedef const void *URLRequestRef;
extern URLRequestRef CFURLRequestCreate(CFAllocatorRef, CFURLRef, int, double, CFURLRef);
extern void *CFURLRequestCreateMutableCopy(CFAllocatorRef, URLRequestRef);
extern CFURLRef CFURLRequestGetURL(URLRequestRef);

extern CFStringRef kDCSFilterOptionAllowNetworkServices;
extern CFArrayRef DCSCopyActiveDictionaries(CFDictionaryRef);
extern CFStringRef DCSDictionaryGetIdentifier(const void *);
extern CFArrayRef DCSCopyRecordsForSearchString(const void *, CFStringRef, long, long);
extern CFTypeRef DCSRecordCopyData(CFTypeRef, long);

static int failures;
#define CHECK(c, ...) do { if (c) printf("ok   "); else { printf("FAIL "); failures++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static const char kParseProxy[] =
    "http://lookup-api.apple.com/en.wikipedia.org/w/api.php?action=parse&redirects&prop=text%7Cdisplaytitle&format=xml&page=Apple";
static const char kParseDirect[] =
    "https://de.wikipedia.org/w/api.php?action=parse&redirects&prop=text%7Cdisplaytitle&format=xml&page=Apfel";
static const char kRuleUserAgent[] = "Legacy Mac OS X via AquaTransport (https://mavericksforever.com)";

static char *cstring(CFStringRef s) {
    static char buf[4096];
    buf[0] = 0;
    if (s) CFStringGetCString(s, buf, sizeof buf, kCFStringEncodingUTF8);
    return buf;
}

static CFURLRef url_from(const char *u) {
    CFStringRef s = CFStringCreateWithCString(NULL, u, kCFStringEncodingUTF8);
    CFURLRef url = CFURLCreateWithString(NULL, s, NULL);
    CFRelease(s);
    return url;
}

// The URL a raw-stream message ends up with, and its User-Agent once the caller has stamped
// DictionaryServices' own over it.
static int message_check(const char *u, const char *expected_url, const char *expected_agent) {
    CFURLRef url = url_from(u);
    CFHTTPMessageRef msg = CFHTTPMessageCreateRequest(NULL, CFSTR("GET"), url, kCFHTTPVersion1_1);
    CFHTTPMessageSetHeaderFieldValue(msg, CFSTR("User-Agent"), CFSTR("AppleDictionaryService/208"));
    CFURLRef got = CFHTTPMessageCopyRequestURL(msg);
    int ok = !strcmp(cstring(CFURLGetString(got)), expected_url);
    CFStringRef agent = CFHTTPMessageCopyHeaderFieldValue(msg, CFSTR("User-Agent"));
    if (expected_agent) ok = ok && !strcmp(cstring(agent), expected_agent);
    if (agent) CFRelease(agent);
    CFRelease(got); CFRelease(msg); CFRelease(url);
    return ok;
}

// The URL a CFURLRequest carries after the mutable copy every loading path makes.
static int request_check(const char *u, const char *expected_url) {
    CFURLRef url = url_from(u);
    URLRequestRef req = CFURLRequestCreate(NULL, url, 0, 30, NULL);
    void *copy = CFURLRequestCreateMutableCopy(NULL, req);
    int ok = copy && !strcmp(cstring(CFURLGetString(CFURLRequestGetURL(copy))), expected_url);
    if (copy) CFRelease(copy);
    CFRelease(req); CFRelease(url);
    return ok;
}

static void check_requests(int fixed) {
    char want_proxy[1024], want_direct[1024];
    snprintf(want_proxy, sizeof want_proxy, "%s%s", kParseProxy, fixed ? "&wrapoutputclass=" : "");
    snprintf(want_direct, sizeof want_direct, "%s%s", kParseDirect, fixed ? "&wrapoutputclass=" : "");
    CHECK(message_check(kParseProxy, want_proxy, kRuleUserAgent),
          "message: proxied parse request %s, User-Agent from headers.txt", fixed ? "gains wrapoutputclass=" : "unchanged");
    CHECK(message_check(kParseDirect, want_direct, NULL),
          "message: direct parse request %s", fixed ? "gains wrapoutputclass=" : "unchanged");
    CHECK(request_check(kParseProxy, want_proxy),
          "request: proxied parse request %s", fixed ? "gains wrapoutputclass=" : "unchanged");

    static const char *unchanged[] = {
        "http://lookup-api.apple.com/en.wikipedia.org/w/api.php?action=opensearch&search=apple&limit=15",
        "https://en.wikipedia.org/w/api.php?action=parse&redirects&prop=text&format=xml&page=Apple&wrapoutputclass=",
        "https://en.wikipedia.org/w/api.php?action=parse&redirects&prop=text&format=json&page=Apple",
        "https://en.wikipedia.org.example.com/w/api.php?action=parse&format=xml&page=Apple",
        "https://example.org/w/api.php?action=parse&format=xml&page=Apple",
    };
    for (size_t i = 0; i < sizeof unchanged / sizeof unchanged[0]; i++)
        CHECK(message_check(unchanged[i], unchanged[i], NULL) && request_check(unchanged[i], unchanged[i]),
              "unchanged: %s", unchanged[i]);

    // redirects.txt still applies, to the fixed URL where there is one.
    static const char redirected_from[] = "https://fr.wikipedia.org/w/api.php?action=parse&format=xml&page=Pomme";
    char redirected_to[256];
    snprintf(redirected_to, sizeof redirected_to, "https://fr.m.wikipedia.org/w/api.php?action=parse&format=xml&page=Pomme%s",
             fixed ? "&wrapoutputclass=" : "");
    CHECK(message_check(redirected_from, redirected_to, NULL) && request_check(redirected_from, redirected_to),
          "redirects.txt applies%s", fixed ? " after wrapoutputclass=" : "");
}

// lookupd's own call, with lookupd's own parameters.
static int sandbox_like_lookupd(void) {
    char home[PATH_MAX], tmp[PATH_MAX], conf[PATH_MAX];
    if (!realpath(getenv("HOME"), home)) return -1;
    if (!confstr(_CS_DARWIN_USER_TEMP_DIR, conf, sizeof conf) || !realpath(conf, tmp)) return -1;
    const char *params[] = { "_HOME", home, "_TMPDIR", tmp, NULL };
    char *error = NULL;
    int r = sandbox_init_with_parameters("com.apple.lookupd", SANDBOX_NAMED, params, &error);
    if (r) printf("     sandbox: %s\n", error ? error : "?");
    return r;
}

static int readable(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) { close(fd); return 1; }
    return 0;
}

static void check_sandbox(int widened) {
    char outside[PATH_MAX];
    snprintf(outside, sizeof outside, "%s/Library/Preferences/com.apple.finder.plist", getenv("HOME"));
    int outside_before = readable(outside);
    CHECK(sandbox_like_lookupd() == 0, "named sandbox applied");
    CHECK(!outside_before || !readable(outside), "still confined: %s unreadable", outside);
    int mds = readable("/private/var/db/mds/system/mdsObject.db");
    CHECK(widened ? mds : !mds, "MDS database %s", widened ? "readable for trust evaluation" : "unreadable, as the profile has it");
}

// The panel rendering's opening: the text of the first paragraph before any section heading.
static size_t opening_paragraph(const char *html) {
    const char *body = strstr(html, "<body");
    if (!body) return 0;
    const char *h2 = strstr(body, "<h2"), *h3 = strstr(body, "<h3");
    const char *end = h2 && (!h3 || h2 < h3) ? h2 : h3;
    if (!end) end = body + strlen(body);
    size_t best = 0;
    for (const char *p = strstr(body, "<p"); p && p < end; p = strstr(p + 2, "<p")) {
        size_t text = 0;
        int tag = 0;
        for (const char *c = p; *c && c < end && strncmp(c, "</p>", 4); c++) {
            if (*c == '<') tag = 1;
            else if (*c == '>') tag = 0;
            else if (!tag && *c != ' ' && *c != '\n') text++;
        }
        if (text > best) best = text;
    }
    return best;
}

static void *search(void *arg) {
    (void)arg;
    const void *keys[] = { kDCSFilterOptionAllowNetworkServices };
    const void *values[] = { kCFBooleanTrue };
    CFDictionaryRef options = CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFArrayRef dictionaries = DCSCopyActiveDictionaries(options);
    CFRelease(options);
    const void *wikipedia = NULL;
    for (CFIndex i = 0; dictionaries && i < CFArrayGetCount(dictionaries); i++) {
        const void *d = CFArrayGetValueAtIndex(dictionaries, i);
        if (strstr(cstring(DCSDictionaryGetIdentifier(d)), "Wikipedia")) wikipedia = d;
    }
    CHECK(wikipedia != NULL, "Wikipedia is an active dictionary");
    CFArrayRef records = wikipedia ? DCSCopyRecordsForSearchString(wikipedia, CFSTR("apple"), 0x10000, 0) : NULL;
    CHECK(records && CFArrayGetCount(records) > 0, "Wikipedia search finds \"apple\" over HTTPS");
    if (records && CFArrayGetCount(records) > 0) {
        CFTypeRef data = DCSRecordCopyData(CFArrayGetValueAtIndex(records, 0), 2);
        const char *html = data && CFGetTypeID(data) == CFStringGetTypeID() ? cstring(data) : "";
        size_t opening = opening_paragraph(html);
        CHECK(opening >= 100, "panel rendering opens with the article's first paragraph (%zu characters before any heading)", opening);
        if (data) CFRelease(data);
    }
    if (records) CFRelease(records);
    if (dictionaries) CFRelease(dictionaries);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: com.apple.lookupd <engine> <rules-dir> fixes|disabled|other\n"); return 2; }
    const char *mode = argv[3];
    int fixes = !strcmp(mode, "fixes");
    if (!strcmp(mode, "other")) setprogname("Dictionary");

    for (uint32_t i = 0; i < _dyld_image_count(); i++)
        if (strstr(_dyld_get_image_name(i), "/usr/share/aquatransport/aquatransport_engine.dylib")) {
            printf("FAIL the installed engine is loaded; the startup disabled.txt must list com.apple.lookupd\n");
            return 1;
        }
    setenv("AQUATRANSPORT_DIR", argv[2], 1);
    if (!dlopen(argv[1], RTLD_NOW | RTLD_LOCAL)) { printf("FAIL %s\n", dlerror()); return 1; }

    printf("== %s (%s, %s) ==\n", mode, getprogname(), sizeof(void *) == 8 ? "x86_64" : "i386");
    check_requests(fixes);
    check_sandbox(fixes);
    if (fixes) {
        // As lookupd does it: off the main thread, where DictionaryServices waits for the answer.
        pthread_t t;
        pthread_create(&t, NULL, search, NULL);
        pthread_join(t, NULL);
    }
    return failures ? 1 : 0;
}
