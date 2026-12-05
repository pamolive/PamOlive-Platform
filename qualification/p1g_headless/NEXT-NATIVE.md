# Concrete next raccord — full P1-G remains the objective

## Observed browser to native SSH increment (full P1-G remains open)

`NativeP1GBrowser` now reuses the real login, WebAuthn, request and two-vote
browser path, creates an endpoint pinned to a disposable loopback SSH server,
and leaves its exact same-origin WSS URL to the browser. The candidate then
checks the relay's organization, browser session, target connection, captured
frames, UI stop, target closure and encrypted recording chain. The target
credential and generated host key exist only in the synthetic test fixture.
The CI job builds the sealed production image at the same commit, runs its
guacd binary as a constrained sidecar, and retains only typed public JSON.

The browser stop case succeeded in disposable PostgreSQL CI on PR #114, run
`47555780355`. The subsequent endpoint-disable case also succeeded in run
`47560178491`: two native browser tests, no failure or skip. The person-link
revocation case succeeded in run `47562618870`: three native browser tests, no
failure, error or skip. The fourth case requests a three-minute lease through
the shipped UI and waits for real-clock expiry while SSH/WSS remain open. It
succeeded in run `47565234552`: four native browser tests, no failure, error or
skip. The same run passed 1,799 PostgreSQL tests (42 skips) and 139 directory
tests without failure. The sidecar uses Docker
host networking so that its loopback listener is reachable by the test broker.
Its configuration binds guacd to 127.0.0.1 and the endpoint
allowlist names only the prebound synthetic SSH port. Host networking is not an
egress firewall; this test must not be described as isolated from all
non-fixture destinations. These SSH cases do not qualify browser RDP or full P1-G.

The present test is one increment, not a substitute for full P1-G. It has two
separate subjects: a browser-created PAM intention with two genuine UI votes;
and a seeded Observe demonstration plus a new, independently reviewed local
fixture grant revoked through the existing UI. It never claims those are one
end-to-end intention or that the in-memory provider is a real target.

The four native cases reuse P1GBrowser.login/enroll/request/votes and override
only after_approval and install_websocket_policy plus the server/endpoint
fixture. No product authentication or synthetic assertion generator is needed.

The numbered steps below record the original fixture design. Their completion
is determined by the CI evidence above and the remaining qualifications below.

1. Reuse the owned native environment from tests/test_pam_relay_e2e.py:
   RelayHarness.setUp owns guacd, Uvicorn and their termination; exercise creates
   an actual AsyncSSH server and awaits server.close/wait_closed. Extract a
   **test-fixture-only** context around that lifetime, leaving its existing tests
   unchanged. Expose the assigned loopback port, generated host key and synthetic
   target credential to the SERVER fixture only. Do not reuse its pre-authorized
   lease/assurance as a browser action: the new driver must create its own request,
   two votes and launch through the shipped forms and pam-trust.js.
2. Replace the initial WSGI TLS thread with TLS Uvicorn serving config.asgi plus
   Django's ASGI static-files wrapper. Reuse the same private CA/server-key/NSS
   trust handling; configure the exact HTTPS/WSS origin and synthetic RP ID.
   The current WSGI thread cannot serve WebSockets. Do not treat a mocked socket
   or driver WebSocket interception as the real transport. The native follow-up
   disables the current fail-on-any-WebSocket test policy only inside its owned
   fixture network, permits the actual same-origin /ws/pam/<connection-id>/ path,
   and observes native browser socket closure.
3. Use the delivered production image for the guacd SSH sidecar and the
   native-test image for the RDP/FreeRDP case and their ABI closure;
   do not extract Debian-native ELF onto the Ubuntu host and assume ABI equality.
   A test-only derivative with browser tooling is one concrete execution context.
   Its nonroot Chromium sandbox must actually work with the admitted namespace
   seccomp profile; no SYS_ADMIN/hostIPC/unconfined/no-sandbox workaround. This is
   a separate image/profile prerequisite, not provided or silently approved here.
   The current cheap host-browser job needs neither that build nor Docker exec.
4. In after_approval: open pam-home, select the existing pam-launch POST form,
   click it and confirm the WebAuthn ceremony. The real session JS must establish
   WSS; correlate the resulting RelayConnection with that intention and browser
   session, verify connected_at and the actual SSH server's accepted connection,
   then exercise the fixed keyboard/output sentinel already used by RelayHarness.
   Target passwords/private keys never enter the page; the ordinary short-lived
   application session capability must not be retained in artifacts.
5. Exercise actual UI stop through the existing pam-stop form, then independently
   await WSS closure, native SSH connection closure and ended_at/end_reason.
   Reuse backend verification of RecordingChunk/recording_page from
   RelayHarness.exercise: bounded sequence/hash chain, byte totals, completion
   and absence of fixture-secret/PRIVATE KEY/4.argv. Do not infer closure from a
   click, local grant revocation, timeout or VM destruction. A denied/failed DB
   observation remains unknown, like the delivered database-failure native test.
6. Add real-clock lease expiry (bounded TTL) and actual endpoint/person-binding
   revocation through the existing HTTP/UI controls. In particular,
   identity-binding-revoke targets the login/person link; grant-review targets a
   frozen Review ID and revokes a local Grant. They are different controls.
   Never equate the current local-grant UI test with revoking a live PAM lease.
   Existing native test names cover expiry, disabled endpoint, binding_revoked,
   logout, quota and database_failure; keep their expected distinctions.
7. For Observe, no automatic PAM-to-AccessEvent producer was established by the
   inspected sessions/broker code. Use the existing authenticated collector
   ingestion API only if the synthetic observer actually observes that native
   fixture; keep its token in the fixture process, never the browser. Verify the
   existing V8 provenance and evaluation, and report reference association rather
   than causal proof. Do not fabricate a PAM observation because a lease exists.
8. RDP follows the same browser path with tests/test_pam_rdp_e2e.py and the actual
   CredSSP fixture tests/fixtures/rdp.py plus rdp_fixture.c. Preserve its TLS/NLA/
   server pin, protocol restrictions and encrypted recording oracle. Start with
   SSH to obtain a small real closure receipt; do not transfer that success to RDP.

Run shape after independent source/profile review: the existing Platform
native-test build and gates remain mandatory; add the native browser case to a
separate test-only target/job at the exact same source head. The scoped P1-G job
must return a new artifact with actual start/transport/end/recording facts.
No such case, image allocation, native process, browser, SQL or artifact was run
in this preparation. The next prerequisite is the explicit execution-context/
sandbox decision above, followed by this narrow fixture-lifetime extraction;
there is no new product route or new service/ADR required to invent authority.

## First fixture step

The loopback AsyncSSH target now has a test-only lifetime in
`tests/fixtures/synthetic_ssh_peer.py`. The existing native relay test uses the
same target, and `tests/test_synthetic_ssh_peer.py` exercises its real password
authentication, pinned host key, fixed terminal sentinel and owned shutdown
without guacd or a product image. This is a prerequisite for the browser case,
not evidence of browser-to-native transport. The existing native relay tests
remain mandatory in the exact qualified image; when that image is unavailable,
their skip is reported rather than counted as a pass.

## Second fixture step

`qualification/p1g_headless/asgi_fixture.py` now owns a test-only Uvicorn
server on one pre-bound `127.0.0.1:0` socket. It wraps the shipped
`config.asgi.application` with Django's ASGI static-file handler, uses the
caller's short-lived synthetic TLS leaf, fixes the HTTPS/WSS origin and disables
proxy-header authority for the direct loopback path. Its context manager
requires a hostname-verifying trust context, checks a real HTTPS response
before yielding, enforces TLS 1.2 minimum, and refuses to count forced shutdown
as clean closure.

`tests/test_p1g_asgi_fixture.py` verifies the actual static JavaScript bytes over TLS
with the expected `pam.example.test` hostname, refuses an untrusted CA and a
wrong hostname, and exercises WSS handshake denial for an invalid path, wrong
origin and wrong subprotocol. Six fixture tests use no database or browser and
are discovered by the repository's default Django suite from `tests/`; they
never open a PAM session. The original non-session browser case still runs its
WSGI server and refuses all sockets. The native browser class uses this ASGI
fixture and proved browser-created WSS, SSH exchange, stop and recording in CI.
Its endpoint-disable and person-link revocation variants also established clean
CI results. The latter preserves the operator account and target credential
while cutting the live SSH/WSS connection and denying the former operator's
recording grant. Admin recording readback was exercised through services, not
through playback UI.

## Third fixture step

`ASGILiveServerTestCase` connects this listener to Django's class-level live
server lifecycle. It checks shutdown and releases Django's connection-sharing
count even if shutdown fails. The ASGI handler runs ORM work in executor threads,
so this adapter refuses borrowed SQLite in-memory connections; its database-backed
login smoke test must run against isolated PostgreSQL (or file-backed SQLite).
Local in-memory SQLite runs explicitly skip that one lifecycle test while still
running the transport, TLS and cleanup guards. The later browser case supplied
approved WSS, SSH and recording evidence on PostgreSQL.

## Fourth fixture step

`ThreadedSyntheticSSHPeer` lets a synchronous Django/browser case own the
existing disposable AsyncSSH listener. It pre-binds loopback, exposes only the
assigned port and host key during the context, mirrors target lifecycle events
into thread-safe waits, closes active SSH connections on exit and checks that
the listener thread has stopped. Seven target tests cover normal authentication,
host-key denial, private-key mode, browser-style password round-trip, startup
failure, teardown with an active session and a concurrent event waiter. All
credentials are synthetic.

The fixture treats a stuck `create_server()` or a task ignoring cancellation as
an error. A daemon thread can still survive an arbitrary Python/AsyncSSH hang;
this is not a hard process-containment guarantee. The browser-to-WSS-to-SSH
case and its CI sidecar have been observed. Endpoint-disable and person-link
revocation browser cases and the natural lease-expiry case also passed in CI.
Browser RDP remains a separate closure claim to verify.
The expiry case renews the synthetic signed checkpoint on the same registry
through atomic file replacement during its wait; the 60-second trust TTL is not
relaxed. The natural deadline is shared by the mandate, lease and relay, so a
pass proves timely closure of that common window, not which individual check
first noticed it.
