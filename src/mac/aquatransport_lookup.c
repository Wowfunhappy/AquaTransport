// Wikipedia in the Lookup popover (Look Up, Command-Control-D).
//
// The popover's Wikipedia section comes from com.apple.lookupd. That launchd agent runs
// DictionaryServices' Wikipedia search inside its own sandbox and renders each article with
// DictionaryServices' panel processor (DCSRecordCopyData version 2). Two things stand between
// it and Wikipedia, in addition to the User-Agent that headers.txt replaces (docs/LOOKUP.md):
//
// THE SANDBOX. lookupd applies its profile by name at the start of main():
//
//   sandbox_init_with_parameters("com.apple.lookupd", SANDBOX_NAMED, {"_HOME", ..., "_TMPDIR", ...})
//
// The profile grants none of what the Security framework needs to evaluate a certificate
// chain -- securityd, ocspd, the MDS database and its per-user cache, the security and
// revocation preferences -- so inside it every server certificate is untrusted, with the
// system's TLS stack as much as with this engine, and Wikipedia answers only over HTTPS. The
// hook below compiles the same profile from its text with kTrustRules appended, a subset of the
// grants Apple's own HTTPS daemons (storeagent, apsd) have for trust evaluation, and applies
// that instead. Nothing on disk changes. If the text cannot be read, or the result is refused, the
// original call is made with its original arguments, so lookupd never runs unsandboxed and
// never fails to start because of this.
//
// THE PANEL. MediaWiki wraps an article's parsed text in
// <div class="mw-content-ltr mw-parser-output">, and with that wrapper present the panel
// processor keeps none of the article's opening paragraphs: the popover shows the article's
// section headings instead. An empty wrapoutputclass parameter has the parse API leave the
// wrapper out, so lookupd's parse requests get one. The Dictionary application renders
// Wikipedia with the full processor, which works with the wrapper, so its requests are left as
// they are.
//
// Both are confined to com.apple.lookupd and turned off together by disable-lookup-fixes.

#include "aquatransport_lookup.h"
#include "aquatransport_config.h"
#include "aquatransport_symbols.h"
#include <sandbox.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define LOOKUPD_NAME "com.apple.lookupd"

// Where a named profile is read from.
#define LOOKUPD_PROFILE "/System/Library/Sandbox/Profiles/" LOOKUPD_NAME ".sb"

// What the Security framework reads and asks for while it evaluates a chain. On 10.9.5, taking
// away any one of these grants makes every https:// request from inside the profile fail its
// trust evaluation -- except the per-user com.apple.security.plist, which Security reads where
// it exists and which a user may not have. Per-user paths are built from the _HOME parameter
// lookupd passes rather than with the profile's own helper definitions, so these rules do not
// depend on the profile's contents.
static const char kTrustRules[] =
    "\n"
    ";;; AquaTransport: certificate trust evaluation by the Security framework.\n"
    "(allow mach-lookup\n"
    "    (global-name \"com.apple.SecurityServer\")\n"
    "    (global-name \"com.apple.ocspd\"))\n"
    "(allow file-read*\n"
    "    (subpath \"/private/var/db/mds\")\n"
    "    (literal \"/Library/Preferences/com.apple.security.plist\")\n"
    "    (literal (string-append (param \"_HOME\") \"/Library/Preferences/com.apple.security.plist\"))\n"
    "    (literal (string-append (param \"_HOME\") \"/Library/Preferences/com.apple.security.revocation.plist\")))\n"
    "(allow file-read* file-write*\n"
    "    (regex #\"^/private/var/folders/[^/]+/[^/]+/C/mds(/|$)\"))\n";

static int lookupd(void) {
    const char *pn = getprogname();
    return pn && !strcmp(pn, LOOKUPD_NAME);
}

static int lookup_fixes_on(void) {
    return lookupd() && !tf_flag("disable-lookup-fixes");
}

// ---- the sandbox -------------------------------------------------------------------------

typedef int (*sandbox_init_fn)(const char *, uint64_t, const char *const *, char **);
typedef void (*sandbox_free_error_fn)(char *);

// fishhook's captured slot. Used only if the provider lookup below fails: for a lazy symbol
// it may hold dyld's binder rather than the function, which still reaches the function.
static sandbox_init_fn o_sandbox_init_with_parameters;

// The profile's text with kTrustRules appended, or NULL. Caller frees.
static char *widened_profile(void) {
    FILE *f = fopen(LOOKUPD_PROFILE, "r");
    if (!f) return NULL;
    char *text = NULL;
    long size = -1;
    if (!fseek(f, 0, SEEK_END)) size = ftell(f);
    if (size > 0 && size < (1 << 20) && !fseek(f, 0, SEEK_SET)) {
        text = malloc((size_t)size + sizeof kTrustRules);
        if (text && fread(text, 1, (size_t)size, f) == (size_t)size)
            memcpy(text + size, kTrustRules, sizeof kTrustRules);
        else { free(text); text = NULL; }
    }
    fclose(f);
    return text;
}

static int my_sandbox_init_with_parameters(const char *profile, uint64_t flags,
                                           const char *const parameters[], char **errorbuf) {
    sandbox_init_fn original = (sandbox_init_fn)fishhook_resolve(tf_sandbox_providers, "sandbox_init_with_parameters");
    if (!original) original = o_sandbox_init_with_parameters;
    if (!original) return -1;

    if (profile && flags == SANDBOX_NAMED && !strcmp(profile, LOOKUPD_NAME) && lookup_fixes_on()) {
        char *text = widened_profile();
        if (text) {
            char *error = NULL;
            int r = original(text, 0, parameters, &error);
            free(text);
            if (r == 0) {
                tf_log("lookupd: sandbox applied with certificate trust evaluation allowed");
                return 0;
            }
            tf_log("lookupd: widened sandbox refused (%s); applying the profile as it is", error ? error : "?");
            sandbox_free_error_fn free_error = (sandbox_free_error_fn)fishhook_resolve(tf_sandbox_providers, "sandbox_free_error");
            if (error && free_error) free_error(error);
        } else {
            tf_log("lookupd: %s unreadable; applying the profile as it is", LOOKUPD_PROFILE);
        }
    }
    return original(profile, flags, parameters, errorbuf);
}

struct tf_hook_group tf_lookup_hooks(void) {
    if (!lookup_fixes_on()) return (struct tf_hook_group){ NULL, 0 };
    static const struct rebinding hook = {
        "sandbox_init_with_parameters", (void *)my_sandbox_init_with_parameters,
        (void **)&o_sandbox_init_with_parameters, tf_sandbox_providers
    };
    return (struct tf_hook_group){ &hook, 1 };
}

// ---- the panel ---------------------------------------------------------------------------

// Is `param` (a whole "name=value", or a bare "name") one of the &-separated parts of the
// query? With a bare name, any value matches.
static int query_has(const char *query, const char *param) {
    size_t n = strlen(param);
    int bare = !strchr(param, '=');
    for (const char *p = query; *p; ) {
        size_t len = strcspn(p, "&#");
        if (len >= n && !strncmp(p, param, n) && (len == n || (bare && p[n] == '=')))
            return 1;
        p += len;
        if (*p != '&') break;
        p++;
    }
    return 0;
}

char *tf_lookup_rewrite_url(const char *url) {
    if (!url || !lookup_fixes_on()) return NULL;

    // http(s)://<lang>.wikipedia.org/w/api.php?action=parse&..., directly or through Apple's
    // lookup-api.apple.com/<lang>.wikipedia.org/... proxy form.
    const char *p;
    if (!strncasecmp(url, "https://", 8)) p = url + 8;
    else if (!strncasecmp(url, "http://", 7)) p = url + 7;
    else return NULL;
    if (!strncasecmp(p, "lookup-api.apple.com/", 21)) p += 21;
    const char *slash = strchr(p, '/');
    static const char host_suffix[] = ".wikipedia.org";
    size_t suffix = sizeof host_suffix - 1;
    if (!slash || (size_t)(slash - p) <= suffix || strncasecmp(slash - suffix, host_suffix, suffix)) return NULL;

    static const char parse_path[] = "/w/api.php?";
    if (strncmp(slash, parse_path, sizeof parse_path - 1)) return NULL;
    const char *query = slash + sizeof parse_path - 1;
    if (!query_has(query, "action=parse") || !query_has(query, "format=xml") ||
        query_has(query, "wrapoutputclass") || strchr(query, '#')) return NULL;

    static const char param[] = "&wrapoutputclass=";
    size_t n = strlen(url);
    char *out = malloc(n + sizeof param);
    if (!out) return NULL;
    memcpy(out, url, n);
    memcpy(out + n, param, sizeof param);
    return out;
}
