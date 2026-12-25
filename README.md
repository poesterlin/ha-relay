# Relay

A self-hosted REST gateway for Home Assistant. Give a third-party integration a base URL and a bearer token. Inspect its requests in the browser and grant specific operations without sharing a Home Assistant credential.

Relay runs as one Go binary with embedded HTML, CSS and JavaScript. No external runtime services, analytics, fonts or CDN dependencies. Independent project, unaffiliated with Home Assistant.

## Try it locally

Run from the repository root with Docker Compose on Linux. Use a fresh directory for each installation.

```sh
umask 077
mkdir -p secrets demo-data
test -s secrets/demo-admin || openssl rand -hex 32 > secrets/demo-admin
export RELAY_UID="$(id -u)" RELAY_GID="$(id -g)"
docker compose -p relay-demo -f compose.demo.yaml up -d --build
cat secrets/demo-admin
```

Open [the console](http://127.0.0.1:8787) on the Docker host. Paste the admin token. For a remote machine, forward the ports over SSH first.

```sh
ssh -N -L 8787:127.0.0.1:8787 -L 8788:127.0.0.1:8788 user@docker-host
```

1. Choose **New client**, give it a recognizable name and save its Relay token. Relay displays it once. New clients start locked. Choose **Learn sensor reads** to try temporary access.
2. Run the following in Bash. Paste the client token at the prompt.

```bash
read -rsp 'Client token: ' TOKEN
send_sample() {
  curl -i -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"state":"18","attributes":{"unit_of_measurement":"°C"}}' \
    http://127.0.0.1:8788/api/states/sensor.outdoor
}
send_sample
```

3. Expect HTTP 403. Open the client. Repeated operations appear together. Expand a request count to inspect timestamps and outcomes.
4. Select **Allow** on the sensor update and confirm. If learning is active, choose **Lock in rules**. Confirm the lock. Run `send_sample` again. It should still succeed. Other operations now require their own allow rules.
5. Under **Settings**, rename the client or revoke its token. Revocation deletes its rules. Run `unset TOKEN`.

Demo mode performs authorization and persists policies and activity. It simulates successful upstream requests without connecting to Home Assistant or saving entity values. Stop with `docker compose -p relay-demo -f compose.demo.yaml down`. Demo credentials and policies are separate from live deployments.

## Pocket ID login

The optional Pocket ID integration replaces admin-token login. Relay API tokens remain independent. You can try it with the simulator before connecting Home Assistant.

1. In Pocket ID, create a **public** OIDC client named Relay and enable **PKCE**. Use the exact callback URL `http://127.0.0.1:8787/auth/callback` for the local demo. For an HTTPS console use its own origin followed by `/auth/callback`. Avoid wildcard redirects.
2. Copy the client ID and the user ID of each administrator. Relay checks the signed ID token's `sub` claim. Restrict the client in Pocket ID as well if desired.
3. Save these settings in a private `.env` file, replacing the example values.

```dotenv
OIDC_ISSUER=https://id.example.org
OIDC_CLIENT_ID=your-client-id
OIDC_SUBJECTS=your-user-id
RELAY_URL=http://127.0.0.1:8787
```

`OIDC_SUBJECTS` accepts comma-separated identifiers. Use the exact browser origin without a trailing slash. Open Relay with that same address. For the demo follow the initial setup above, then run

```sh
docker compose -p relay-demo -f compose.demo.yaml -f compose.oidc.yaml up -d --build
```

For live mode add `-f compose.oidc.yaml` after `-f compose.yaml` on every deployment. Keep the override enabled. After the first OIDC start, Relay records an oidc-required marker in the data directory and refuses to start without OIDC. Set AUTH_MODE=oidc explicitly to also enforce it on an empty directory. Standalone deployments can also use a confidential client via `OIDC_CLIENT_SECRET_FILE`.

Sessions expire after 30 minutes idle, eight hours total, or a restart. Use **Sign out all sessions** to revoke them immediately. Sign out ends the Relay session only. Restart Relay to immediately invalidate sessions after revoking account access.

## Connect Home Assistant

Stop the demo first. Create a dedicated, minimally privileged Home Assistant account and a long-lived token in its profile. Use HTTPS with a trusted certificate or an isolated, encrypted network. The origin must be reachable **from the container**. A loopback address there refers to the container.

```bash
umask 077
mkdir -p secrets data
test -s secrets/admin || openssl rand -hex 32 > secrets/admin
read -rsp 'Home Assistant token: ' HA_SECRET
printf '%s' "$HA_SECRET" > secrets/ha
unset HA_SECRET
export RELAY_UID="$(id -u)" RELAY_GID="$(id -g)"
export HA_URL=https://ha.example.org
docker compose up -d --build
cat secrets/admin
```

Keep port 8787 private. Point the integration at the **API** origin on port 8788, with no trailing /api, and use its Relay token in the long-lived token field. Both published ports bind to loopback. For remote clients use a private VPN or a TLS reverse proxy to **8788 only**, preserving Authorization and rejecting unexpected hosts. Keep other containers off Relay's Docker network. Never publish the Docker container's admin port externally.

The integration must accept an opaque bearer token and use the supported REST subset. Clients that parse JWTs, require full state discovery or authenticate over WebSockets are incompatible. Test with the specific integration before relying on it.

## Learning and locking

Relay holds one Home Assistant credential for the instance. Each client gets a unique random token that only Relay recognizes. Relay stores its hash and creates a new upstream request with the shared server credential. Home Assistant sees a single account. Use Relay activity to distinguish individual clients.

**Learning** permits API status checks and reads of sensor and binary_sensor entities for 30 minutes. Explicit denies apply immediately. Every write and other read needs a saved allow rule. The deadline survives restarts. Clients without a deadline start locked. Set ALLOW_LEARNING=false to disable learning in a deployment. Under Settings, **Rotate token** replaces a client credential immediately while preserving the rules.

**Locked** clients can use only explicitly allowed operations. Deny takes priority. You can edit rules while locked or resume learning from the client page. Existing clients created before learning mode remain locked on upgrade. Repeated requests are grouped by method, path and target. Saving a rule never replays requests.

## Policy and responses

Every rule matches one client, HTTP method and exact path. Service rules also require one exact entity ID in the JSON body. There are no wildcard grants. Only these requests can be granted.

| Method | Path | Semantics |
| --- | --- | --- |
| GET | `/api/` | API status |
| GET | `/api/states/sensor.outdoor` | Read a single state including its attributes |
| POST | `/api/states/sensor.outdoor` | Write a scalar state with an optional attributes object. The response includes the resulting state |
| POST | `/api/services/light/turn_on` | Body such as `{"entity_id":"light.porch"}` only. Successful responses are replaced with `[]` to avoid disclosing incidental state changes |

Only sensor.* states accept updates. State strings are limited to 255 bytes. Attribute writes and state responses support only friendly_name, unit_of_measurement, device_class and state_class as strings up to 128 bytes each. Services are limited to turn_on and turn_off for a single matching light, switch or input_boolean. Use the operation menu or review an observed request to create a rule.

Entity and service names above are examples. Review [Home Assistant REST semantics](https://developers.home-assistant.io/docs/api/rest/) and [security boundaries](SECURITY.md) before granting writes. State writes can trigger automations. A service can affect more than the named entity.

The console polls every three seconds. The newest 500 authenticated decisions include client ID, time, normalized operation, policy result, reason and HTTP status. Unsupported paths are redacted. Status 0 indicates an unfinished request. Revocation affects subsequent requests. Previously authorized work can finish.

| Response | Meaning |
| --- | --- |
| 400 | Unsupported request, query, encoding or invalid payload |
| 401 | Missing or invalid client credential, or upstream authentication failed |
| 403 | No allow, explicit deny, or upstream refusal |
| 429 | 60 requests/minute per client, 120/minute or 16 concurrent per source |
| 502 | Upstream error, redirect, timeout or invalid reply |
| 503 | Cannot persist a decision |

Expand the request count and check the recorded reason to distinguish policy denials from upstream failures. The proxy uses a 16 KiB request body limit, a 1 MiB JSON response limit and a 12-second upstream timeout. Rate counters reset on restart. Authentication failures, throttling, client decisions and admin changes go to stdout and DATA_DIR/audit.jsonl. Rotation keeps one previous 16 MiB file. The console shows recent authenticated decisions only. Protect the logs, which include source addresses and entity IDs.

By default Relay ignores forwarding headers. Set TRUSTED_PROXY_IP to the single reverse proxy address to reject all other API peers. The proxy must append the real peer to X-Forwarded-For. For a second hop from the same proxy, Relay uses the preceding address. Do not allow direct connections from other devices to a trusted proxy network. The admin listener is independent of this setting.

## Operations and development

With Go 1.26+ run `go build .` and start the binary with HA_URL, HA_TOKEN_FILE and ADMIN_TOKEN_FILE. ADMIN_TOKEN and HA_TOKEN are fallback environment variables. ADMIN_ADDR and API_ADDR default to 127.0.0.1:8787 and 127.0.0.1:8788. DATA_DIR defaults to data. RELAY_DEMO=1 requires both HA credentials and URL to be absent.

Use one process per data directory. Back up the entire directory while stopped. An atomic JSON snapshot holds policies, client token hashes and activity. Each decision rewrites the snapshot. This design targets low-volume home installations. Protect backups like credentials. Replacing a secret file requires a restart. Keep secrets outside version control.

```sh
gofmt -w *.go
go vet ./...
go test -race -cover ./...
node --check web/app.js
```

For the optional browser test, start the demo, install Playwright locally with `npm install --no-save --package-lock=false playwright`, run `npx playwright install chromium`, then `node tests/browser.cjs`. It creates and revokes a demo client. CHROMIUM_PATH can override the browser executable.

Contributions should include an allow case, a denial case, and an upstream disclosure test for any new operation. Please keep policy checks on the server and avoid logging credentials or payloads. Licensed under [Apache 2.0](LICENSE).
