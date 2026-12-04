# Disposable Vendor Panel Acceptance

This temporary hosted-only verifier uses Free v5.3, Cluster v2.3 and the
previously built candidate `34d14eb`. It does not change production code or
the permanent CI gates. All applications run unprivileged with read-only
roots. No user, session, mapping or counter is provisioned through SQL.

## Free Panel

The normal browser login uses the documented initial account and the actual
CAPTCHA. It requires success code 1, authenticated HTTP 200 and an anonymous
redirect to login. The browser then follows the observed NAT navigation,
edits and starts the built-in bridge, creates two mappings through their
forms, and reads back their issued IDs and settings. External server
processes use those real IDs. Configuration and counters are read-only to
the observer. The UI-owned server listeners are stopped if creation starts
them, preventing conflicts with the external servers.

The same original client and panel route random bidirectional payloads for
both original and candidate external servers. Process-owned sockets prove
the path. Each mapping's increment must settle across two observations,
leave the idle mapping unchanged, and equal the original binary's increment.
A candidate without `--server-id` must transfer successfully without charging
either UI mapping. This negative configuration control detects an accounting
gate that merely equates successful transfer with correct mapping attribution;
it is not a claim of a newly reproduced product regression.
Final absolute totals must equal the initial negative-control baseline plus
both measured increments, so a late incorrect attribution cannot be hidden
by resetting the measurement baseline.

Free bootstrap has one readiness check after 30 seconds and fails explicitly
if it is not ready. Fixed waits total 510 seconds, or 540 with the second
CAPTCHA attempt, within the 590-second container deadline. Browser operations
retain their own bounds; a timeout is incomplete evidence, never a pass.

The previous hosted login observation failed because its discovery filter
only allowed `/index`. This verifier follows the actual `/service/list`
navigation. Form selectors come from the unchanged vendor's bundled HTML
and must be present in the rendered UI. Public version checks confirmed
Free v5.3 and Playwright Python v1.65.3 are current for this observation.

## Cluster Panel

The prior internal-bridge observation passed initial machine checks but failed
resolving the official authorization endpoint. This comparison supplies an
ordinary Docker bridge and writable disposable `/etc/gpa`. One public IPv4
address resolved for the observed official authorization hostname is
mapped in `/etc/hosts`, with TCP port 443 allowed through a dedicated egress
chain. All other forwarded traffic and access to the runner host are dropped.
No arbitrary DNS, published service port, license material, machine-identity
spoofing, application patch, purchase or database write is supplied.

Authorization remains the vendor's decision. An HTTP-unready controller
fails the readiness gate even if its process exits zero. Raw application
output and network-rule counts distinguish network failure from an observed
authorization refusal. No protected cluster lifecycle is claimed without it.

## Evidence

Raw pages, HAR, screenshots, environment metadata and logs are encrypted
before upload. Only explicit boolean/count verdict fields are public.
Artifact and package digests must be verified before private decryption.
Failure and final evidence are retained in the existing delivery batch.
Wrong-password rejection and the unresolved native P2P/TLS/DNS/full-suite
conditions are outside this particular observation and remain unaccepted.
