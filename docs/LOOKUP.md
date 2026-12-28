# Wikipedia in the Lookup popover

The Lookup popover (Look Up, Command-Control-D, a three-finger tap) shows a Wikipedia section
alongside the Dictionary and Thesaurus. The section comes from `com.apple.lookupd`, a launchd
agent that runs DictionaryServices' Wikipedia search on the popover's behalf, inside a sandbox
of its own, and renders each article with DictionaryServices' compact panel renderer. The
Dictionary application makes its Wikipedia requests itself and renders articles in full.

Three things keep lookupd's requests from returning an article, and AquaTransport handles each:

1. **User-Agent.** DictionaryServices sends `User-Agent: AppleDictionaryService/208`, and
   Wikipedia refuses that with `403 Unauthorized request. Please contact
   bot-traffic@wikimedia.org`. The shipped `headers.txt` replaces it for both processes that
   make these requests:

   ```
   Dictionary, com.apple.lookupd
   http*://lookup-api.apple.com
   User-Agent: Legacy Mac OS X via AquaTransport (https://mavericksforever.com)
   ```

   DictionaryServices addresses Wikipedia through `http://lookup-api.apple.com/<lang>.wikipedia.org/…`,
   which answers with a redirect to `https://<lang>.wikipedia.org/…`; the header goes with the
   request through the redirect.

2. **Certificate trust inside lookupd's sandbox.** Wikipedia answers only over HTTPS, and
   lookupd's sandbox profile (`com.apple.lookupd.sb`) grants none of what the Security
   framework needs to evaluate a certificate chain. Every server certificate is untrusted
   there, with the system's TLS stack as much as with AquaTransport's, so every `https://`
   request from lookupd fails. AquaTransport amends the profile in lookupd's memory as lookupd
   applies it; the file on disk is not modified (see below).

3. **The panel renderer and MediaWiki's wrapper.** The parse API wraps an article's text in
   `<div class="mw-content-ltr mw-parser-output">`. With the wrapper present, the panel
   renderer keeps none of the article's opening paragraphs, and the popover shows the article's
   section headings instead. In lookupd, AquaTransport appends `&wrapoutputclass=` to the parse
   request, which has the API leave the wrapper out. The Dictionary application renders the full
   article, which works with the wrapper and whose inline styles are scoped to it, so its
   requests are left unchanged.

Fixes 2 and 3 apply in `com.apple.lookupd` only, and are on by default. Add
`disable-lookup-fixes` to `/usr/share/aquatransport/config/flags.txt` to turn both off: the parse
requests stop changing immediately, and the sandbox is applied as the profile has it the next
time lookupd starts. Fix 1 is the `headers.txt` rule above, edited like any other rule.

## The sandbox

lookupd applies its profile by name at the start of `main()`:

```
sandbox_init_with_parameters("com.apple.lookupd", SANDBOX_NAMED, { "_HOME", <home>, "_TMPDIR", <temp> }, &error)
```

AquaTransport's engine is loaded into lookupd before `main()` runs, as a dependency of
Security.framework, and rebinds that one import in lookupd. When the call names this profile,
the engine reads `/System/Library/Sandbox/Profiles/com.apple.lookupd.sb`, appends the rules
below, and applies the result as a profile string with the same parameters. If the file cannot
be read, or the amended profile is refused, it makes lookupd's original call with lookupd's
original arguments; lookupd is never left unsandboxed and never fails to start because of the
amendment. Any other sandbox call, in lookupd or any other process, is untouched.

The appended rules are a subset of what Apple's own HTTPS daemons (`storeagent`, `apsd`) are
granted for certificate trust evaluation:

```
(allow mach-lookup
    (global-name "com.apple.SecurityServer")
    (global-name "com.apple.ocspd"))
(allow file-read*
    (subpath "/private/var/db/mds")
    (literal "/Library/Preferences/com.apple.security.plist")
    (literal (string-append (param "_HOME") "/Library/Preferences/com.apple.security.plist"))
    (literal (string-append (param "_HOME") "/Library/Preferences/com.apple.security.revocation.plist")))
(allow file-read* file-write*
    (regex #"^/private/var/folders/[^/]+/[^/]+/C/mds(/|$)"))
```

On 10.9.5, taking away any one of them makes every `https://` request from inside the profile
fail its trust evaluation, except the per-user `com.apple.security.plist`, which Security reads
where it exists. Measured with the profile applied to a test process: without these rules,
`www.apple.com` and `en.wikipedia.org` (whose root, ISRG Root X2, is installed only in the
System keychain) both fail their trust evaluation, through AquaTransport and through the
system's own TLS stack; with them, both connect through AquaTransport. Trust is still decided by
the system, against the system's roots, trust settings and revocation checking; nothing else in
the profile changes.

### Why the profile is amended in memory

The alternatives, each ruled out by what it would require rather than by trying it:

- **Editing the profile on disk** would work, but changes one more system file, and the change
  has to be undone on uninstall.
- **A sandbox extension** widens a sandbox only where the profile names one, and lookupd's names
  none.
- **Fetching from the requesting app** cannot work in general: the popover's clients include
  sandboxed applications without network access, which is why lookupd does the fetching.
- **Verifying certificates without the Security framework**, against a list of roots shipped
  with AquaTransport, would bypass the system's own trust decisions — installed roots, trust
  settings and revocation — which AquaTransport leaves to the system everywhere else.

## Validation

```
bash tools/test-lookup.sh
```

The test runs as a process named `com.apple.lookupd`, keeps the installed engine out of itself,
loads the build's engine, and sandboxes only itself, for i386 and x86_64. With the fixes on, it
checks that:

- both request paths (raw `CFHTTPMessage` and `CFURLRequest`) append `wrapoutputclass=` to
  proxied and direct parse requests;
- opensearch requests, parse requests that already carry the parameter or ask for JSON, and
  other hosts are left unchanged;
- a `redirects.txt` rule still applies, to the URL with the parameter added;
- the shipped `headers.txt` rule's User-Agent survives DictionaryServices' own;
- lookupd's named sandbox call succeeds, still confines the process, and allows the MDS
  database;
- a Wikipedia search for "apple" through DictionaryServices succeeds from inside it, and the
  panel rendering begins with the article's first paragraph.

With `disable-lookup-fixes`, and under another process name, it checks that the requests and the
sandbox are as the system makes them. The search needs network access. The test does not run
the real lookupd, and has not been run on 10.7 or 10.8.

The running lookupd takes up the sandbox amendment the next time it starts: log out and back in,
or quit it with `launchctl stop com.apple.lookupd` (launchd starts it again for the next lookup).
