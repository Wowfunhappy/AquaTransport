# Experimental iCloud authentication for OS X

The `aquatransport_gsa.dylib` module translates legacy iCloud password sign-in
into GrandSlam authentication on **OS X 10.7–10.9**. AquaTransport's TLS engine
still supports 10.6; this module does not add iCloud to Snow Leopard.
The authentication adapter is enabled by default.

**Current candidate (2026.11.24.3, adapter 18):** Device authentication uses
only the Mac's native AOSKit backend and hardware identity. There is one minimal
GrandSlam request profile, with a User-Agent built from the installed CFNetwork
and Darwin versions. The private CoreADI backend, alternate profile flag and
speculative second SRP exchange after verification have been removed.

After successful code validation, the adapter requires a valid password-equivalent
token in `X-Apple-PE-Token`. Missing or malformed tokens stop the attempt with a
specific diagnostic; the adapter does not try a second authentication strategy.
The initial password exchange, optional verification and token exchange form one
state machine. Verification hints in either `Status.au` or the encrypted session
are normalized before entering that same verification state. These supported
field locations do not establish that Apple requires separate client profiles.

The helper returns its device identity with every proof; clients no longer infer
an identity when an older helper omits it. Installation must update both the
client and helper, followed by a reboot. The identity is checked again during
verification and resynchronization. Logs record fixed stage labels, numeric
statuses, verification-hint location and token presence/validity, never token values.
Live acceptance by Apple remains to be tested on affected accounts.

**Missing-metadata recovery (2026.11.24.3):** AquaTransport uses one machine-wide
`/usr/share/aquatransport/state/anisette.plist`. The root broker opens and locks it
before handing an already-open descriptor to the worker running as the requesting
user. The directory is root-owned mode 0700 and the file is mode 0600. No metadata
is created in a user's Library, and no old routing record needs to be migrated.

If native state is provisioned but the routing record is absent, malformed, or
belongs to a different hardware UUID, the helper records a bounded repair attempt.
It first obtains a valid provisioning challenge from Apple, then invokes AOSKit's
native RP/reset operation for the production `-2` record only and runs the normal
provisioning exchange. It does not delete the ADI directory or other native records.
A failed attempt imposes a machine-wide 24-hour cooldown. Unknown native errors,
missing reset support and failures before a valid start challenge do not reset
native state. Successful provisioning clears the attempt marker. Ordinary account
or password failures do not trigger this repair.

The Mavericks routing-query probe returned error -45019, so this implementation
does not depend on recovering a routing value directly from CoreADI or guessing
one. Recovery is tested with synthetic native routines and mocked Apple responses;
no live reprovisioning of the user's working Mac was performed for this change.

Validation for 2026.11.24.3: the offline GSA suite passed 220 reported checks,
including missing/corrupt/mismatched metadata, recovery cooldown, failures before
native reset, reset errors, shared-record reuse, secure file opening and descriptor
inheritance on both Intel architectures. All four Find My checks passed. The native
RP/reset wrapper is present in both installed Mavericks AOSKit slices; its calling
convention was checked against Apple's own provisioning-action handler.

**Local-only change (2026-09-28):** Device authentication now uses only the Mac's
AOSKit/CoreADI. Both the public provider and configurable HTTP providers have been
removed. Native Apple provisioning succeeded on this Mavericks machine, and the
user confirmed a successful iCloud sign-in in System Preferences with local
headers. Native generation also passes in fresh i386, x86_64 and x86_64 GC
processes. The final architecture uses one bundled local generator process so
sandboxed Mail and Calendar can use the same state without filesystem exemptions.

**Earlier validation: GrandSlam sign-in and trusted-device 2FA reached successful account
creation on 10.9.5 with a real account. After adding saved-token device headers,
the native helper's account refresh returned HTTP 200. Read-only Calendar and Contacts
discovery returned HTTP 401 with the saved modern token alone and HTTP 207 with
device headers. The user confirmed both Calendar and Contacts work with the native DAV adapter.
Mail failed with the account-helper fixes alone; the user confirmed it works after
installing the six-field ATOKEN adapter on 2026-09-09. All 63 offline checks passed
for that build, including native MailCore tests with synthetic credentials.**
The mock tests pass through the installed AOSKit framework's actual
`AOSRequest` / `CFURLConnection` path. They cannot establish that Apple's current
servers accept this client identity, issue the required tokens, or return an account
settings dictionary that the iCloud preference pane accepts. Offline tests do not
change existing accounts.

**Account-settings fix (adapter 11, 2026-09-21):** The adapter previously added
device headers to saved-account refreshes only when the MME token began with `E`.
A live failing request used a numeric DSID and a token without that prefix, so it
bypassed the adapter and returned HTTP 401. Treating the token as opaque and
adding device headers to the same narrowly scoped DSID/token request restored
HTTP 200. Credentials, method and body are preserved; no password exchange or
account reset is performed. The new non-`E` regression fails against the old
implementation. All 108 offline checks pass, including ordinary and native AOSKit
refreshes on i386, x86_64 and x86_64 GC. Preference-pane completion still requires
user confirmation.

**Device-resynchronization fix (adapter 12, 2026-11-03):** GrandSlam can return
HTTP 200 with `hsc 434`, `ec -22421` and `X-Apple-I-MD-DATA` when a previously
provisioned machine must refresh its device state. Earlier builds treated that
response as a terminal authentication failure. The adapter now passes the server
message to the Mac's own CoreADI `Synchronize` wrapper, posts the resulting MID/SRM
pair to Apple's URL-bag `midSyncMachine` endpoint, obtains fresh device headers and
retries the interrupted GrandSlam operation once. A repeated challenge, malformed
server message, native failure, invalid URL, rejected sync or routing persistence
failure stops without another retry. No account credential enters this repair path.

## Build

The module needs a compiler that supports Objective-C garbage collection. Mavericks
System Preferences supports GC; loading an incompatible library into a GC process
fails. The ordinary TLS engine and loader continue to use the default compiler.
Apple clang 6.0 on this machine has removed GC; upstream LLVM **3.4.2** works.
`AQUATRANSPORT_GSA_CC` can select a suitable compiler already installed.

To obtain the official compiler used for this port (one-time, about 80 MB):

```sh
curl -fL 'https://releases.llvm.org/3.4.2/clang+llvm-3.4.2-x86_64-apple-darwin10.9.xz' -o /tmp/aquatransport-clang.tar.xz
shasum -a 256 /tmp/aquatransport-clang.tar.xz
# Expected: eec3e0739aa86e8e2f59b104eae36c3d710b7b7b9a68ba202cda1320fa9dd0f5
mkdir -p build/gsa-toolchain
tar -xf /tmp/aquatransport-clang.tar.xz -C build/gsa-toolchain --strip-components=1
./build-macos.sh
./tools/gsa-selftest.sh
```

The archive is linked from the [official LLVM releases page](https://releases.llvm.org/download.html#3.4.2).
It is a development tool and is not included in the installer. After toolchain setup,
builds and the GSA tests require no network. This particular compiler binary runs on
Mavericks; building on earlier systems requires a compatible GC-capable compiler.

The build produces loader, TLS engine and GSA dylibs under
`build/stage/usr/share/aquatransport/`. All have i386 and x86_64 slices and zero
exported symbols. The build checks GC compatibility for the GSA x86_64 slice;
32-bit processes use retain/release. The package project and command-line installer
include the module, native generator executable and feature job plist. Existing
`.pkg`/DMG binaries are not regenerated by the build.
To create an installer with the Packages command-line tool:

```sh
packagesbuild --build-folder "$PWD/build/local-anisette-package" packaging/Package/AquaTransport.pkgproj
```

The resulting `build/local-anisette-package/AquaTransport.pkg` includes the helper
and feature job. This command overrides the output for this build only; the
project's default remains `../DMG Image`. The 2026-09-28 build and its payload
manifest were verified for the planned Lion test; Lion runtime validation remains
outstanding.

## Local Anisette generation

GrandSlam needs fresh device authentication data as well as SRP. The generator uses Apple's installed AOSKit/CoreADI, called by the bundled
`aquatransport-anisette` helper. Its job plist lives at
`/usr/share/aquatransport/org.aquatransport.anisette.plist`. The existing
`aquatransport-bootstrap` registers it on Lion and later, unless iCloud support
is disabled, using the same lifecycle as the AirDrop feature job. No additional
job is installed in `/Library/LaunchAgents` or `/Library/LaunchDaemons`.

All clients use `/var/run/org.aquatransport.anisette.sock`. Clients verify the
server's root identity. The broker obtains each client's user ID from the kernel
and starts a fresh worker with that user's groups, UID and home directory;
only the worker calls Apple's native generator. Workers verify the peer again.
Pending-verification operations stay in the broker and are additionally bound to
the kernel-derived user ID and the stable device/inode of a root-owned,
non-writable executable reached only through secure path components.
The broker supplies the locked machine-state file as descriptor 3; the worker
validates its ownership and permissions and never opens a user-selected path.
The socket accepts requests to generate device headers, transform an Apple-issued
resynchronization message with CoreADI, persist routing returned by that same
exchange, and retain an opaque verified pre-code session for up to five minutes.
Account names, passwords, verification codes, final PETs and issued service
credentials never pass through it. Pending sessions remain only in root-owned
memory and are wiped on removal, expiry or broker exit. Resynchronization input
and output are bounded. There is
no TCP listener, remote provider, provider URL setting, downloaded runtime, or
remote generation path. Failure stops authentication.

The separate process is necessary on Mavericks: the running Mail, Calendar and
CalendarAgent sandboxes deny access to Apple's `/Users/Shared/adi` state and to
the adapter's metadata directory. Generation runs as the requesting user and
requires no sandbox changes. Launchd starts the broker only when a client uses
the socket. Each worker handles one device request; the broker exits after 30 idle
seconds unless it is retaining an unexpired verification session. Registration
and startup alone do not contact Apple. A missing helper
produces a local-service error.

```mermaid
flowchart LR
    Bootstrap["Existing bootstrap"] -->|"Registers feature job"| Launchd["launchd"]
    Launchd -->|"Socket activation"| Broker["Root broker"]
    Client["iCloud clients"] -->|"Local Unix socket"| Broker
    Broker -->|"Drops privileges, exec"| Helper["Worker as requesting user"]
    Helper --> Native["Apple AOSKit / CoreADI"]
    Helper -->|"First-time provisioning only"| Apple["Apple"]
    Client -->|"Account authentication"| Apple
```

On first use, if the native state check specifically returns `-45061` (not
provisioned), the helper performs a single lookup/start/finish exchange directly
with `gsa.apple.com`: at most three HTTPS requests, no redirects or automatic
retries, 30 seconds per request. Apple's native routines create and finish the
cryptographic challenge and retain the resulting ADI state. The machine-wide metadata
file is locked across processes, and a failed attempt imposes a 24-hour cooldown.
Unknown native errors do not trigger provisioning. Native state is reset only for
the explicit missing-routing repair described above; it is never copied from
another device.

The obsolete `/usr/share/aquatransport/config/gsa-anisette-url.txt` file is no longer
read. A file left by an older installation has no effect and can be removed. The
library must be rebuilt and installed, and affected processes restarted, for this
change to apply; a source checkout does not change an already loaded library.

The adapter reads `IOPlatformUUID` through IOKit for its stable device identity.
Mavericks lacks `machineUDID`, and its 32-bit Objective-C OTP wrapper truncates
the `-2` provisioning identifier. The generator calls the named native AOSKit
wrappers with a full `uint64_t` on both architectures. Those wrappers are local
Mach-O symbols: the resolver checks the installed framework's symbol and segment
bounds and accepts only defined executable addresses. It neither patches Apple's
framework nor uses hardcoded addresses. Unsupported or stripped frameworks fail
closed; native compatibility has been tested on 10.9.5, not 10.7 or 10.8.
Native `X-Apple-MD` and `X-Apple-MD-M` become
`X-Apple-I-MD` and `X-Apple-I-MD-M`; missing, empty, malformed or oversized values
are rejected. The local identity is the base64-encoded hardware UUID, routing
information comes from Apple's successful provisioning response. Client information
uses the Mac's real `hw.model`, installed OS version and build, followed by the
GrandSlam-compatible `com.apple.AuthKit/1 (com.apple.akd/1.0)` application token.
The adapter adds current time, timezone and locale and forwards no other native
dictionary fields. Once provisioned, header generation and the native half of
resynchronization make no HTTP requests. Account proofs, verification codes,
service tokens and generated device headers go directly to Apple.

### Device identity

There is one native AOSKit backend, using Apple's `/Users/Shared/adi` and the
matching machine-wide AquaTransport routing record under the installation folder.
Both proofs and outgoing identity headers use the helper's hardware UUID. A helper
that omits that identity is rejected explicitly.

Previous per-user `Library/Application Support/AquaTransport` metadata and private
state are not read by this build. They can be removed after updating; their values
are not needed for recovery. Missing current metadata is repaired on demand. No
installation-time reset or account sign-out is performed. Existing account tokens
are not cleared by native device reprovisioning; live service acceptance after a
repair still requires testing.

### V3 and native generation

Anisette V3 is SideStore's client/server protocol for separate client provisioning
state. Its HTTP and WebSocket operations still ask an Anisette server to run
CoreADI. It does not define a newer Apple OTP header format. See the
[V3 server implementation](https://github.com/Dadoum/anisette-v3-server/blob/main/source/app.d)
and [SideStore's explanation of shared-identity account locks](https://docs.sidestore.io/docs/advanced/anisette).
Using the Mac's own CoreADI keeps device state local. The local helper uses the
same Apple start/finish provisioning primitives, without V3's HTTP/WebSocket
server protocol. Its Unix socket is an on-device transport, not a V3 endpoint.

### Provisioning and routing state

On 2026-09-28, the native failure was traced to missing provisioning. One
three-request transaction returned HTTP 200 at every stage; native start/finish
and OTP generation then returned success. Subsequent offline probes generated
60-byte machine data and 24-byte OTPs on both architectures; values were withheld.
The user subsequently confirmed successful iCloud login in System Preferences.
The installed helper then returned native headers to fresh i386, x86_64 and
x86_64 GC clients. A client sandbox denying IP networking and access to both
native ADI files and adapter metadata also succeeded through the Unix socket.
These checks did not perform additional Apple provisioning transactions. After
moving registration to the existing bootstrap, the same client checks passed
again. The root broker exited after its idle timeout, and the next request
started a new broker and successfully generated native headers. The rebuilt
installer contains the feature plist under `/usr/share/aquatransport` and no
Anisette LaunchAgent.

`/usr/share/aquatransport/state/anisette.plist` contains the hardware
UUID, routing value and last attempt time, with directory mode 0700 and file mode
0600. Routing is saved before committing newly provisioned native state. The
Apple ADI blobs are not copied into this file. A missing or unusable record invokes
the bounded native repair above. There is no manual routing-value recovery command.

### Device resynchronization

A `434/-22421` GrandSlam response is a repair request, not an HTTP transport
failure. The adapter accepts its Server Intermediate Message only from the fixed
GrandSlam response body or HTTP header. The local helper calls Mavericks AOSKit's
named synchronization wrapper with the existing `-2` device state and returns only
the generated MID and Server Response Message. The client then performs a fresh,
unauthenticated URL-bag lookup and sends those values plus the existing routing
number to the returned `midSyncMachine` URL. Both URLs must be HTTPS on exactly
`gsa.apple.com`, port 443, below `/grandslam/`; redirects are refused.

After an `ec 0` response, any returned routing value is validated and stored under
the same machine-wide lock. The failed `init` or `complete` operation is retried once
with a newly generated OTP. If the OTP has not advanced, the adapter waits until
the next 30-second boundary and checks again, rather than immediately resending
the same value. This bound prevents a repeated server challenge from
creating a request loop. The original password, SRP proof, verification code and
service tokens never cross the helper IPC or enter the synchronization request.

## Install and try a sign-in

Install or update the built libraries with:

```sh
sudo ./install-macos.sh install
```

GrandSlam authentication is enabled automatically; no enable flag is needed. An
update preserves the existing Security.framework patch, its original backup, and
configuration files. It installs the local generator and refreshes the existing
bootstrap to register the feature job immediately. Quit and reopen iCloud
clients after updating, or log out and back in, to replace already loaded modules.
A source build alone does not update installed libraries.

Quit and reopen System Preferences, then sign in normally. A reboot is not required
for the preference pane's own requests. If an account helper owns the request, that
process must also be restarted to load updated code.

Existing provisioned machines are repaired automatically when Apple requests it.
A `434/-22421` response uses the synchronization flow; no manual deletion is
necessary. Missing AquaTransport metadata uses the separate bounded provisioning
repair. Neither path clears account credentials or indiscriminately deletes
Apple's shared ADI directory.

For trusted-device two-factor authentication, approve the prompt, then retry within
five minutes using **your password immediately followed by the six-digit code**.
The first password exchange must verify the server proof before a pending
verification session is retained. Mavericks may replace its authentication helper
between attempts; AquaTransport hands the verified session to the replacement
through its local broker. Code validation must return explicit success and a usable
`X-Apple-PE-Token`; its decoded token completes sign-in without another password
exchange. A code alone also works unless the original password was itself six
digits long; in that ambiguous case always append the code to the password.

`identityservicesd` signs in separately for each IDS service, so one sign-in in Messages
submits the same password several times within seconds. For 30 seconds after an iMessage
verification session is retained, a password of the same length is answered with the
native "authentication needed" status without contacting Apple. This keeps the session
that the user's code belongs to and avoids Apple's limit on repeated sign-ins, which
answers HTTP 503 for a few minutes. After that interval, or with other input, the
password starts a fresh exchange. A waiting session is replaced only once Apple has
answered that exchange's proof; a refused or unreachable sign-in leaves it usable for
the rest of its lifetime.

Pending state contains only the Apple verification identity token, numeric account
identifier, device identity, original password length and expiry; the rest of the
decrypted GrandSlam session is discarded. It contains no plaintext password,
password fingerprint or account name. The root broker holds it only in memory,
bounded to 32 entries per user and 64 overall, bound to the requesting user and
executable, and expiring after five minutes. For iMessage, its opaque key also
binds the exact accepted URL, client identifier and protocol version. Records are
wiped on removal, expiry or broker exit. The broker derives the client PID on
Lion through `proc_pidfdinfo`: the client reports its descriptor, and the broker
verifies twice that it is the exact peer of the accepted Unix socket before using
the process executable identity. This avoids relying on `LOCAL_PEERPID`, which is
not available until Mountain Lion. A changed identity or request context
requires restarting sign-in. SMS delivery, account
recovery and terms acceptance are not implemented; an authenticated 409 can retain
the session for a manually obtained verification code if notification fails.

The old pane may show a generic authentication failure rather than instructions for
entering the code. Earlier builds completed a two-attempt flow with a real account. SMS-only
verification (`secondaryAuth`), account recovery, account creation, terms acceptance,
Game Center and full Find My support are not implemented. The experimental iMessage profile
adapter is described below; native iMessage sign-in is user-confirmed on Mavericks. This module does not
guarantee that iCloud services work after account creation.

On Mavericks, a narrow Find My compatibility fix adds a missing top-level
`"positionType": ""` to JSON POST bodies at
`https://p<number>-fmip.icloud.com/fmipservice/findme/<dsprsid>/<hardware-udid>/currentLocation`
(and the unnumbered `fmip.icloud.com` host). It preserves existing values, the
server shard, authentication, and all other JSON fields. It skips streamed,
compressed, malformed, and over-1-MiB bodies. The native CFURLRequest transport
still sends the request; this does not implement Find My registration or other
service operations. Location data is not logged. Like authentication endpoints,
Find My hosts bypass generic redirect/header rules while the adapter is enabled.
This fix shares `disable-icloud-gsa`. Run `bash tools/findmy-selftest.sh` on Mavericks
for its offline 32-bit/64-bit request regression tests. Live location delivery still
needs verification with a real device/account.

To turn the capability off, add `disable-icloud-gsa` to
`/usr/share/aquatransport/config/flags.txt`. Remove that line to turn it back on. An already running
exchange finishes unless its caller cancels it. Restart the process to unload the
module and discard pending verification state. Anisette or protocol errors stop the
attempt; the adapter does not silently retry using the submitted password.

## Integration and authentication details

The protocol flow was studied in [Epixx512/GSAPort's Tweak.x](https://github.com/Epixx512/GSAPort/blob/main/Tweak.x).
This is an independent implementation of the relevant exchange, not a vendored copy
of that unlicensed repository. Local anisette discovery was cross-checked against
[AltServer's AOSKit integration](https://github.com/altstoreio/AltStore/blob/marketplace/AltServer/Anisette%20Data/AnisetteDataManager.swift).

The C rewriter loads the separate Foundation module from beside the engine only
when GSA is enabled and a request addresses the Apple authentication or DAV hosts, or
Mail sets up TLS to an iCloud IMAP/SMTP host with legacy MailCore already loaded. It
requires Foundation already present and Darwin 11 or later. There is no Foundation
load from the Security constructor. In particular, installing AquaTransport does not
load it into sshd, loginwindow, or non-networking processes at launch.

The module intercepts HTTPS requests on `setup.icloud.com`, port 443, for:

* `/setup/login_or_create_account`
* `/setup/iosbuddy/loginDelegates`
* `/setup/authenticate/<Apple ID>` (including the literal `$APPLE_ID$` placeholder)
* `/setup/get_account_settings` with Basic authentication containing a numeric DSID and a nonempty MME token

It recognizes preemptive Basic authentication or a plist body containing
`username`/`apple-id` and `password`. It lowercases the account identifier before
the GrandSlam handshake and token exchange; password spelling is preserved.
Existing-account settings requests instead retain their DSID/token, method and
body and receive fresh anisette headers. They never enter the password or 2FA
flow. Token values are opaque: their first character does not determine whether
device authentication is needed. Email/password settings requests retain native behavior.
Requests with streamed bodies, unsupported
credential formats, or different endpoints retain their native behavior. There is
no generic browser-login or `NSURLSession` support claim. With GSA enabled, general
redirect/header rules are bypassed for `gsa.apple.com` and `setup.icloud.com` so
they cannot redirect credentials or overwrite authentication headers.

Calendar and Contacts use a separate streaming `NSURLProtocol` for HTTPS
on `caldav.icloud.com`, `contacts.icloud.com`, and their `p<digits>-` shard hosts.
Native discovery URLs can include an escaped username. Calendar port 8443 and
Contacts port 8843 are mapped to port 443; resource paths and usernames are
preserved. URLs containing passwords and other ports retain native behavior.
It adds device authentication data, cached for 60 seconds per process. The native
client still selects credentials and handles authentication challenges; request
methods, bodies, and DAV response headers are preserved. Response data streams
without the authentication transport's 4 MB cap. Redirects return to the native
client after device headers are removed; cross-origin redirects also lose any
explicit Authorization header. A redirected DAV request must pass the host check
again. General redirect/header rules cannot modify these reserved service hosts.
The same `disable-icloud-gsa` flag disables the sign-in, DAV and Mail adapters.

### iMessage profile authentication

Adapter 9 adds default-on handling for HTTPS POST requests to
`/WebObjects/VCProfileService.woa/wa/authenticateUser` on exactly
`profile.ess.apple.com` and the older `service.ess.apple.com`, port 443. Other
profile operations and the subsequent IDS certificate/registration exchange remain
native. General redirect/header rules bypass these two hosts while GSA is enabled.

Mavericks' `IDSProfileAuthenticationMessage` sends `username` and `password` in
a plist; its base class requests compression. This agrees with the gzip request
documented in [Quarkslab's protocol investigation](https://blog.quarkslab.com/imessage-privacy.html).
The adapter accepts uncompressed or gzip plists, limits both input and decoded
output to 1 MiB, and rejects malformed/compressed streams and unsupported encodings
without submitting the original password. Userinfo, nonstandard ports, query strings
and different paths are outside its scope.

It uses the existing GrandSlam handshake and trusted-device verification flow.
While verification is pending, it returns the native profile authentication error
5000 without contacting the legacy endpoint. Once GrandSlam issues a PET, adapter
10 exchanges it at `https://setup.icloud.com/setup/iosbuddy/loginDelegates`, requesting
only `com.apple.madrid`. It supplies the username/PET, device headers and
`X-Apple-ADSID`. Both the overall and delegate statuses must be numeric zero, and
`service-data` must contain nonempty `profile-id` and `auth-token` strings. Only then
are those server-issued credentials translated into the profile response expected
by Mavericks. Failed or malformed replies never become successful activation.
There is no fallback request to `authenticateUser`. One successful IDS delegate
response is retained for up to 60 seconds to satisfy an identical repeated request
without reusing a consumed verification code. Matching uses a per-record random
HMAC key over the request body, URL and client headers. Changed input or expiry
invalidates the entry. Passwords and codes are not retained in that cache; an idle
process can retain an expired response until the next lookup or process exit.
The existing `disable-icloud-gsa` flag also disables this adapter.

The PET-to-delegate exchange is independently implemented with reference to
[rustpush's historical implementation](https://github.com/OpenBubbles/rustpush/blob/75e453ca691d3631275fe2a4621c6085b5a86567/src/auth.rs).
The legacy Madrid delegate follows the user's
[documented loginDelegates workaround](https://forums.macrumors.com/threads/tutorial-fix-facetime-game-center-login-grinning-squinting-face.2458114/).
The newer `com.apple.private.ids` delegate and its additional device-validation
exchange are not used here.

**Validation status:** On 2026-09-09, original numeric tracing showed HTTP 200 with
profile status 5000 for the password-only attempt, then HTTP 200 with 5068 for the
password-plus-code attempt. Mavericks maps 5068 to registration error 9 (generic
server error). Adapter 9 then successfully obtained a GSA PET in Apple's separate
`IMRemoteURLConnectionAgent` process, but the profile endpoint still returned 5068
when given that PET. Absence of the GSA module in `identityservicesd` itself does
not establish that interception failed: the HTTP request runs in the XPC agent.
Use ASL's `Seq` substring operator to find AquaTransport diagnostics; `C` alone is
case-folded equality, not a contains query.

Adapter 10's offline matrix covers compressed iMessage sign-in, 2FA,
failed delegates, missing credentials, malformed statuses, rejected redirects,
invalid server proofs, decompression limits, endpoint scope and the off flag,
alongside the existing iCloud/DAV/Mail checks. The user confirmed native iMessage sign-in succeeds with adapter 10 on 2026-09-09.
The `ids-2fa-process-restart` fixture runs two separate authentication clients
against one temporary Unix-socket broker: the first performs SRP and stores the
authenticated handoff, while the second submits only the code, performs no SRP
exchange and consumes the handoff. The separate live broker probe recovers and
removes a synthetic session in a replacement process. On
2026-11-30, a real Mavericks Messages login retained its authenticated 409 in PID
49763, restored it in replacement PID 73414, accepted a code-only retry, obtained
the Madrid delegate and registered the Mac with iMessage. FaceTime uses the same
profile endpoint, but its use of this delegate and repeated authentication are unverified.

### Mail ATOKEN device fields

The supplied Sequoia installer contains a materially newer `atoken.so` than the
earlier Yosemite/Sierra samples. Its mechanism is still named `ATOKEN`. Its
response contains six UTF-8 fields separated by five NUL bytes, without a trailing
NUL: authorization person ID, authentication person ID, token, then three device
fields obtained through SASL callbacks `0x4a05`, `0x4a06`, and `0x4a07`.
The order and separators were verified by executing the extracted plugin's pure
buffer-building routine with six synthetic strings; no account/network calls were
made. The extracted universal plugin's SHA-256 was
`a250098e6401b479a299f2131e172cd5b427038ccb9b2b5a95760ef25851cdc9`.

The corresponding Mail client fields are `machineID`, `oneTimePassword`, and
`clientInfo` in the newer
[MCSaslClient header](https://github.com/w0lfschild/macOS_headers/blob/master/macOS/PrivateFrameworks/MailCore/3445.104.11/MCSaslClient.h)
and [MFAccount interface](https://github.com/w0lfschild/macOS_headers/blob/master/macOS/PrivateFrameworks/Mail/3445.104.11/MFAccount.h).
The adapter maps these to the local generator's `X-Apple-I-MD-M`, `X-Apple-I-MD`,
and `X-MMe-Client-Info` values, using its existing client identity if the optional
client-info field is absent. This mapping follows the client field order; the
Sequoia caller's client-info implementation was not recovered. The user confirmed
Mail works with this adapter after restarting Mail and testing the installed build.
Sending through SMTP has not been separately confirmed.

The C engine loads the adapter during `SSLSetPeerDomainName`, before taking a TLS
context lock, only for exact iCloud IMAP/SMTP hosts and with legacy MailCore already
present. The adapter replaces `_MCAppleTokenSaslClient initialResponse` in memory.
It preserves native credential retrieval and appends device fields only to an
existing three-field response with a nonempty token and an iCloud account
hostname. Like the settings adapter, adapter 12 treats tokens as opaque and does
not use an `E` prefix to decide whether device fields are needed. IMAP and SMTP
hosts under `mail.me.com` and `mail.icloud.com`, including their `p<digits>-` shards,
are recognized. Other accounts and responses outside the three-field format retain
native behavior. Device data is cached for 60 seconds per Mail process; credentials
are not cached by this adapter. Missing device data fails the local authentication
attempt. Neither Mail.app nor the system SASL plugins are replaced.

Adapter 12 (2026-09-21) removes the same token-prefix assumption from Mail that
adapter 11 removed from account settings. The native MailCore regression with a
non-`E` token fails before the fix and passes afterwards. All 111 offline checks
pass, including IMAP/SMTP host selection, unchanged account/token fields, device
data caching, local generation failure, and initial/runtime disabling with opaque tokens.
The installed Mail process logged that it added device fields; live mail retrieval
and sending still require user confirmation for this build.

All Sequoia archives, extracted resources, analysis files and archive-reader tools
were confined to a hidden, mode-0700 `.noindex` temporary directory with a
`.metadata_never_index` marker. No image was mounted and no application bundle was
extracted or registered with LaunchServices. These temporary files were removed
after inspection; the supplied ISO was retained.

Local inspection of the supplied Yosemite and Sierra 10.12.6 installers found
only the legacy `ATOKEN` mechanism in their token plugins (versions 187 and 192).
Both construct `authorization-ID NUL authentication-ID NUL token`, without
additional device fields. Sierra's MailCore (3273) selects `ATOKEN`; Mail obtains
its token through the system account's `icaAuthToken` accessor. No `ATOKEN2`
implementation was found in the inspected Mail executable, Mail, MailCore,
MailService, MailSupport, libsasl2, or token plugin. This does not establish
whether Sierra can obtain a different credential accepted by the older protocol;
it does not supply a reference for implementing `ATOKEN2` on Mavericks.
Neither image was mounted or installed, and no account authentication was tried.
All temporary installer archives, extracted binaries, disassembly, and archive
reader files were removed after inspection; the original downloads were retained.

### Mail credential trace on Mavericks

Local disassembly and a bounded trace of the running Mail process on 2026-09-09
established the following path:

1. The adapter exchanges the GrandSlam password-equivalent token at
   `/setup/authenticate/<account>` and obtains `tokens.mmeAuthToken`.
2. The subsequent account-settings response passes back to the native helper.
   Earlier service diagnostics established that its returned MME token was
   present and unchanged from the token used for that settings request.
3. AOSKit's `AOSKPersistMailProperties:` copies `tokens.mmeAuthToken` into
   `kAOSMailAuthTokenKey` (`mailAuthToken`), alongside the account's person ID.
4. `MFAosImapAccount appleAuthenticationToken` retrieves that mail property through
   `_AOSAccountRetrieveMailProperties`. The SMTP account delegates to the IMAP
   account for both its person ID and token.
5. MailCore's `_MCAppleTokenSaslClient` constructs the native ATOKEN response.

The configured Mail address alias exists and resolves to the signed-in account's
DSID. Mail is configured for ATOKEN with TLS on port 993. The live trace observed
successful credential-property transactions and non-null ATOKEN responses.
It subsequently observed IMAP's failed-authentication response handler, Mail error
1032, and unsuccessful `executeAuthenticate:` results. Thus the observed failure
occurs after local credential retrieval, at IMAP authentication. This does not
prove that ATOKEN2 is required or that a separately issued Mail token is needed.

One normal Get Mail check was requested for the sole iCloud account; the traces
also observed Mail's own retries. They recorded presence flags, outcome flags,
and numeric error codes only. They did not record account identities, credential
values, server response text, or messages. Both traces exited automatically.
No account was signed out and no system code was changed for this investigation.

A concrete untested difference remains in token issuance: `aq_apple_request`
supplies the adapter's client identity to the authenticate exchange.
The original native client identity is restored only on the later settings
request. Whether preserving the native identity during token issuance changes
the credential Apple issues remains unverified. The old working token was not
retained, so its format cannot be compared with the newly issued token.

The exchange uses SRP-6a with the RFC 5054 2048-bit group, SHA-256 and Apple's
`s2k`/`s2k_fo` password transformations. It validates integer bounds, rejects invalid
server public values, verifies the exact-length M2 proof with a constant-time
comparison, and only then decrypts the session data using AES-256-CBC. Group
integers in the session key and proof hashes retain the full 256-byte group width,
matching CoreCrypto's SRP6a_HASH variant. The OTP is included in the GrandSlam
client-data plist, not duplicated in that exchange's HTTP headers. Secret
exponents and C key buffers are cleared when released. Foundation strings/data used
during an attempt are transient, but their storage cannot be guaranteed erased.

Every `init` and `complete` request names its client application, `Setup`, as `capp`
in the client-data plist and as the `X-Apple-Client-App-Name` HTTP header. Device
provisioning and resynchronization requests send the same header. Apple answers an
`init` that names no application with HTTP 200, `hsc 200` and `ec -20970` ("Your account
information was entered incorrectly"), whatever the account or password. An `init` with
an empty username tests this without an account: `-80002` ("Username is invalid") means
the client was accepted, `-20970` that it was not. Apple accepts either field alone.

The resulting password-equivalent token authenticates with iCloud; the legacy
login-or-create route then fetches account settings using the returned DSID and
`mmeAuthToken`. The delegate route substitutes the token into its original plist.
Response URLs map back to the original request and stale length/encoding/cookie
headers are removed. Requests run on a serial worker queue with cancellation,
30-second per-request limits and a 4 MB response cap. Certificate validation stays
with the configured AquaTransport/system trust path. The module adds no trust bypass.

GSA diagnostics record stage/error codes, the credential transport format, and
whether account case was normalized, without
account names, passwords, device identifiers or tokens. The `debug` flag additionally
writes these codes to AquaTransport's log. Do not enable unrelated OS/framework
credential tracing to diagnose sign-in: AOSKit has its own logging behavior.

## Validation

`tools/gsa-selftest.sh` uses a catch-all mock URL protocol and substitutes synthetic
OTP values at the local provider boundary. No Apple request, real credentials, or
IP networking is needed; IPC fixtures create temporary Unix sockets. The hardware UUID is read locally but never printed or
sent over the network. An obsolete server configuration is deliberately present:
any attempt to use it fails the tests. Coverage includes independent Python SRP
server vectors for `s2k`, `s2k_fo`, leading-zero salts, short public keys and short
shared secrets; invalid public values and
iteration counts; short/incorrect/repeated proofs; full token conversion; malformed
responses; missing anisette; refused redirects; repeated iMessage passwords; HTTP 503
during `init` and `complete` while a session waits; device resynchronization during
both `init` and `complete`; body- and header-carried server messages; fresh OTP
generation; optional routing updates; one-retry enforcement; malformed/missing
messages; native and Apple-side sync failures; trusted-device retry (including
password-only resends, passwords ending in six or more digits, numeric-only
passwords, Unicode, changed passwords outside the code format, correction after a
rejected code, and wrong passwords of the expected length that cannot bypass SRP);
cancellation;
endpoint scoping; conflicting rewrite rules; and
the real AOSKit CFURLConnection path, including Basic authentication with a
mixed-case account and password. Saved-token refresh tests cover native AOSKit,
both `E`-prefixed and other opaque tokens, missing anisette, redirects, and exclusion
of email/password and empty credentials. DAV tests cover the native
request path, device headers, unchanged methods and bodies, streamed response
chunks and DAV headers, authentication-challenge replies, cancellation, redirect
header removal, host scoping, native discovery usernames and legacy ports, local generation failure and
the disable flag. Mail tests load Mavericks' actual MailCore with a synthetic
account and exercise the C TLS trigger, six-field response, challenge replies,
IMAP/SMTP host scoping, device cache, local generation failure, opaque token preservation,
and both initial and runtime disabling. MailCore is available only to x86_64
non-GC processes on this machine. The remaining suite runs both Intel architectures plus a
64-bit GC-enabled host. `tools/gsa-diagnose.m` tests the shared native backend
without reading credentials or starting Apple sign-in. Its `--selftest` mode
checks field mapping and the provisioning state machine with synthetic native
routines and HTTP replies: the full 64-bit identifier, routing persistence,
failed-session cleanup, cooldown, invalid Apple responses and request bounds.
`tools/anisette-service-test.m` runs those provisioning cases and the native
synchronization/output-bound/routing cases through the helper's actual transport.
`tools/anisette-ipc-test.m` checks the three device operations and the three
pending-session operations, socket framing, error replies,
oversized/truncated data, cancellation, an unavailable service and rejection of
an unexpected server identity on both Intel
architectures and in a GC host.

With no arguments, `build/gsa-diagnose` checks native provisioning and generates
local proofs without opening metadata, provisioning, or making HTTP requests. The
pending-state fixture verifies expiry, per-user/global bounds, slot reuse and
user/executable isolation. The `ids-2fa-process-restart` fixture proves that a
code-only retry in a replacement process completes without a second SRP exchange;
its wrong-key client also proves an unrelated lookup cannot consume the handoff.
`build/anisette-ipc-test --live` exercises the production client and installed helper,
including an immediately removed synthetic handoff; only use it after checking
native state to keep the check offline. Both withhold all device-header values. Mock tests
alone do not establish usable provisioning or successful Apple sign-in; the live
results above are recorded separately.

## Safari iCloud sync on Mavericks

The Safari adapter bridges Safari 7's open tabs, bookmarks, Reading List and
browsing history to their current CloudKit containers. Remote tabs become native
`CloudTabDevice` objects. Local tabs are taken from Safari's existing filtered
device dictionary, after its private-browsing checks, and encrypted before upload.
Bookmarks and Reading List use Safari's bookmark file lock and reload path.
History changes use Safari's native Global History batch operations.

Refresh is driven by Safari's existing tab-save/show, bookmark save/reload,
Global History change, legacy sync, key-value-store and account-change callbacks.
The per-user worker blocks on Darwin notifications. Successful tab cache changes
are forwarded to Safari's existing `SyncedCloudTabDevicesDidChangeNotification`.
There is no independent refresh timer or polling schedule.

The worker's job description lives at
`/usr/share/aquatransport/cloudtabs/org.aquatransport.cloudtabs.plist`.
Safari and the iCloud preference pane invoke the existing `aquatransport-bootstrap`
coordinator with `--user-features` in their GUI user session. It registers the
worker only on Mavericks, with trusted installed code, private credentials and
keys, and a matching active iCloud Safari account. The existing bootstrap remains
the sole global AquaTransport launchd entry.

The worker obtains CloudKit service credentials using the existing local
Anisette/GSA implementation and a modern service-client profile. Enabling Safari
in iCloud preferences starts authorization in a separate helper; input sheets are
attached to the existing iCloud pane. Cancellation or failure leaves Safari
disabled. Disabling and re-enabling Safari performs fresh authorization. CKKS and
PCS signatures, authenticated encryption, key-wrap checksums, and account
identities are verified before cloud data reaches Safari.
Temporary recovery identities and broad wrapping keys are removed after setup;
only scoped service credentials, Safari service keys, merge state and UI caches remain
under `~/Library/Application Support/AquaTransport/CloudTabs` (directory mode 0700,
files 0600). Credentials are refreshed only when a native-triggered sync receives
an authentication failure.

The worker uses Mavericks' system `/usr/bin/python2.7` with its standard
library only. Cryptography uses the bundled native OpenSSL bridge; plist
serialization uses Foundation. HTTP requests use the existing native
AquaTransport/CFNetwork transport. No Python packages need to be installed.
Safari must be enabled for the current account in iCloud preferences. Existing
signed-in installations initialize by disabling and re-enabling Safari; observing
an already-enabled account does not initialize or migrate it. Adding
`disable-safari-cloudtabs` to the existing `config/flags.txt` disables this
adapter. The Safari, bookmark, History, cryptographic, transport, bootstrap and
notification tests cover both Intel architectures where the corresponding Apple
framework is available, account isolation, merge conflicts, private storage,
native model application, encrypted record formats and event delivery.
