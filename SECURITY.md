# Security boundaries

Relay is a small, single-administrator gateway. It has not undergone an independent security audit. Keep the console private and use TLS or an encrypted tunnel for every remote connection. The admin token can create unrestricted combinations of supported rules. Generate it with at least 32 random bytes. Rotate it after suspected disclosure.

* Give clients only Relay-issued tokens. A Home Assistant token also works directly against Home Assistant and bypasses the policy. Keep the real credential and origin private.
* Treat any integration as capable of sending arbitrary requests. Clients start locked. Optional learning allows sensor reads and status checks for 30 minutes. Denies apply immediately. Lock before distributing a token to any untrusted app. Never approve a request solely because it appeared in the activity feed.
* Enforcement covers the request method, path and a single service entity. It cannot determine a service's actual impact. Scripts, scenes, areas, groups, custom integrations and automations can affect other devices. Some services ignore entity IDs. Grant only services you have verified. Treat state attributes as untrusted input. Basic metadata is allowlisted. Sensor values have no per-device range checks.
* The state value and allowed metadata may disclose personal information. Avoid secrets in entity names, state attributes or client names. JSON is parsed and re-encoded before forwarding. Incoming cookies, forwarding headers and query strings are never passed along. Redirects are refused.
* Per-source limits include unauthenticated requests. Limit connection counts and invalid authentication attempts at the edge. Never log Authorization headers. Relay stores no request bodies. Its local rolling activity list is not a tamper-proof compliance log.
* A timeout does not establish whether an action executed. Check Home Assistant before retrying. Revocation cannot cancel an in-flight call. If compromised, revoke the Relay client, inspect the activity and invalidate the upstream token if needed.

## Reporting

Use the repository host's private vulnerability reporting channel when enabled. Otherwise ask the maintainer for a private channel in an issue without disclosing the vulnerability. Include the revision, a minimal reproduction using synthetic data and expected behavior. Never include tokens, real household details or the data directory.

## Pocket ID

When enabled, Relay accepts only configured subjects from the configured issuer. It uses authorization code flow with S256 PKCE, state and nonce checks, a verified ID token and a server-side session. Sessions do not automatically track changes in Pocket ID. Use Sign out all sessions or restart Relay to revoke sessions immediately. Use a dedicated HTTPS origin for remote access. The HTTP loopback exception is for local testing only. Avoid sharing the host with untrusted applications, since cookies are shared across ports.
