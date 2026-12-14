# EAP regression tests

Run `./build-macos.sh` first. No test requires disabling AquaTransport for
`eapolclient`. The native plugin harness loads the staged engine explicitly and
uses a disposable keychain and in-memory FAST PAC preferences.

Local contract tests:

```sh
bash tools/test-eap-keys.sh
bash tools/test-eap-loader.sh
bash tools/test-trust-transport.sh
bash tools/test-reporting.sh
python3 tools/test-captive-portal.py
```

The trust tests need access to macOS trust services; a sandbox denial can look
like a certificate failure. The portal test starts loopback HTTP/HTTPS servers.

## Native plugin matrix

`tools/eap-matrix-fixtures.py` creates synthetic certificates and OCSP responses.
Inspect its arguments before using existing fixtures. Build the client with
`bash tools/test-eap-matrix-build.sh`. `tools/test-eap-radius.py` expects reference
RADIUS servers using the test secret `aq-radius-test-secret` and the generated
CA/server/client certificates. These credentials are test fixtures only.

Run TLS/OCSP fixtures in separate reference-server processes. Multiple interfaces
in one hostapd process can share TLS context state, including a stapled response;
that would invalidate a missing/revoked-response test. Give positive TLS 1.3
fixtures an explicit valid response and keep each negative fixture isolated.

The server ports and methods are declared in the script. The matrix exercises
TLS 1.2/1.3, PEAP v0/v1, password and certificate inner methods, all native TTLS
password methods, TTLS inner EAP, authenticated/anonymous FAST provisioning,
FAST TLS 1.3, and EAP-pwd with three groups and small fragments. The `prompts`
case exercises missing-password input and repeated requests while input is pending.
Every accepted exchange compares the client's MSK with the server's encrypted,
authenticated RADIUS MPPE key attributes. Reconnect tests require actual session
resumption. Negative tests check passwords, server names and client identities.
The `security` case checks that a revoked certificate, a premature EAP Success and an
invalid version policy are refused, and that a server whose OCSP response is missing,
expired or badly signed is accepted.

```sh
python3 tools/test-eap-radius.py --arch x86_64 --case all
python3 tools/test-eap-radius.py --arch i386 --case all
python3 tools/test-eap-radius.py --arch x86_64 --case security
python3 tools/test-eap-radius.py --arch i386 --case security
```

## PEAP reference-server defects

Hostapd 2.11 discards pending TLS 1.3 NewSessionTicket records when constructing a
resumed PEAP v0 Result/Crypto-Binding flight. The resulting ciphertext has a
missing sequence number and must fail decryption. `eap-reference-hostapd.patch`
preserves those records in the test server. It also selects hostapd's internal
MD4/DES implementations for a local build against AquaTransport's OpenSSL, which
has no legacy provider. Build the server with
`CONFIG_INTERNAL_MD4=y` and `CONFIG_INTERNAL_DES=y`. These changes are confined
to the reference fixture; AquaTransport never skips TLS sequence numbers or MAC
verification.

A corrected local reference server uses ports 28132 and 28135–28140. Select it with
`--reference-host 127.0.0.1`; all other cases continue using `--host` (default
127.0.0.1). Hostapd also uses a 64-byte TLS 1.3 exporter for PEAP compound keys,
where RFC 9427 specifies 128 bytes. AquaTransport tries the standard derivation
first, then accepts the deployed variant only if the compound MAC verifies.

## Live verification

Use an isolated test SSID and a temporary configuration profile with a synthetic
identity and explicit CA/server name. Confirm all four stages: EAP success,
802.11 four-way handshake, DHCP, and traffic bound to the Wi-Fi interface and its
source address. Ethernet connectivity alone is not evidence of Wi-Fi success.
An active AirDrop monitor-mode session owns the same radio and must finish before
scanning or association tests. Restore router configuration, remove test profiles
and synthetic preferred networks, and verify the persistent router overlay after
testing. Never store router passwords in test scripts or logs.

The fixture patch also fixes inner TLS's protected-success method selection and
adds the RFC 9427 FAST key schedule for TLS 1.3. Compile it with `CONFIG_EAP_PWD=y`
for the PWD cases. The username `aq-bad-binding` deliberately corrupts the FAST
compound MAC for the rejection test. It is only a reference-fixture account.
When changing live Wi-Fi simultaneously, set `AQ_EAP_TEST_SOURCE` to the Ethernet
address so RADIUS test sockets do not select a disappearing Wi-Fi address.


The reference servers' Makefile links `-lrt`, a library that OS X does not have. Put an
empty `librt.a` in a folder and build with `make LDFLAGS=-L/path/to/folder`. Version 2.12.1
also needs `NEED_BASE64=y` in `.config` for its SIM methods.

`tools/eap-matrix-fixtures.py --suite192` signs its certificates again on every run.
Restart the 192-bit and 128-bit reference servers afterwards.

## Less common server behavior

`tools/test-eap-compatibility.py` starts its own loopback servers on ports 28401 and up.
It covers FAST PAC provisioning after an authenticated handshake, inner methods listed
in `InnerAcceptEAPTypes`, TEAP servers that ask for an identity type the profile lacks,
FAST servers that skip the inner method, dates past January 2038, certificate status
that is missing, stale or revoked, periodic re-authentication, servers that restart
authentication at any point, servers that repeat the message length on every fragment,
notifications inside TTLS, FAST cipher suites, AKA inside tunnels, reconnecting under the
192-bit policy, and how each method reports a wrong password.
Run it for both architectures:

```sh
python3 tools/test-eap-compatibility.py --arch x86_64
python3 tools/test-eap-compatibility.py --arch i386
```

The fixture patches give the user name `aq-no-inner` a FAST tunnel without an inner method,
and read these switches from the server's environment:

| Switch | Server behavior |
| --- | --- |
| `AQ_FAST_CIPHERS` | FAST uses `openssl_ciphers` instead of its built-in list. |
| `AQ_NOTIFY=N` | TTLS sends a Notification before the Nth inner request. |
| `AQ_SKIP_ID` | AKA starts with a challenge, without asking for the identity. |
| `AQ_FAIL_RESUMED` | PEAP resumes a session and then refuses the login. |
| `AQ_TEAP_SKIP_RESUMED` | TEAP binds a resumed session without an inner method. With the value 2 it asks for the identity first. |
| `AQ_TEAP_EARLY` | TEAP ends the second stage early, with the keys of the first. |
| `AQ_TEAP_TWICE` | TEAP runs both methods of a user for one identity. With the value 2 the second starts in the message that binds the first, and its answer must name the identity type. |
| `AQ_TEAP_BIND_FIRST` | TEAP binds the tunnel alone, then runs the inner method. |

## Extended methods and TEAP

Run `python3 tools/test-eap-extended.py --arch x86_64` and repeat with `--arch i386`.
This adds all three EC certificate curves, PAX/PSK/SAKE/IKEv2/GPSK/EKE, TEAP
TLS 1.2/1.3, user/machine chains with distinct certificates, input prompts,
inner-method negotiation, invalid compound bindings, premature success and
policy rejection. Successful exchanges compare the complete MSK with RADIUS.
The native harness restricts identity searches to its disposable keychain using
`eap-identity-isolation.c`; this test-only interposer is not shipped.

`eap-reference-teap.patch` applies to hostapd 2.12.1. It adds the RFC 9427 TLS 1.3
TEAP key schedule and fixes per-method inner TLS success handling. Its PAX, PSK
and IKEv2 server fixes retain the phase-two user-policy scope during identity
lookup. Deliberately invalid compound MACs and role-specific certificate checks
are fixture behavior, never product behavior. Configure both reference builds
with the EAP methods under test, `CONFIG_DRIVER_NONE=y`, `CONFIG_RADIUS_SERVER=y`,
`CONFIG_TLS=openssl`, `CONFIG_INTERNAL_MD4=y` and `CONFIG_INTERNAL_DES=y`.
Use `CONFIG_EAP_TEAP=y` for 2.12.1 and `CONFIG_EAP_GPSK_SHA256=y` for GPSK.
Link against `build/openssl/lib` and include `build/openssl/include`.

The 2.12.1 fixture uses ports 28142/28143 for TEAP TLS 1.3/1.2, 28144/28145 for
basic-password authentication, 28146/28147 for chained identities, 28148/28149
for outer-certificate-only policy, and 28160 for the extra standalone methods.
Port 28141 retains a 2.11 TEAP fixture for deployed MSK-binding compatibility.
RFC 9930 prohibits inner TLS resumption and documents TEAP v1 EMSK interoperation
limitations; the client defaults to MSK binding and can require EMSK explicitly.

Also run the `prompts` and `security` cases in `test-eap-radius.py` for both
architectures. The harness checks request retransmission while credentials are
pending without replaying an already-consumed TLS flight.

The `ticketless` case covers TTLS servers that finish a TLS 1.3 handshake without
issuing session tickets. Such a server sends an empty TTLS message, and the client
must acknowledge it. Run a hostapd 2.12.1 server on port 28172 with TLS 1.3 only,
no `tls_session_lifetime`, and these users:

```
* TTLS,PEAP
"aq-test" TTLS-PAP,TTLS-MSCHAPV2,MSCHAPV2 "aq-test-password" [2]
```

```sh
python3 tools/test-eap-radius.py --host 127.0.0.1 --arch x86_64 --case ticketless
```
