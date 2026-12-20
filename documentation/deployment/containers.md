# Container images


The supported baseline uses a fresh empty v18 store, with no earlier-store
migration path. See [earlier-deployment boundaries](operations.md#mount-layout-and-earlier-deployments).
The parent volume mounts at `store-container`; its replaceable `store/` child
must not be a mount point. The entrypoint rejects legacy layouts instead of
initializing over them.

The platform ships as two coordinated Linux container images. Use the same release
version for both. The images run with Docker or Podman, with Compose or the rootless
Podman installer. See [Configuration](configuration.md) for the application
configuration, storage and mutual-TLS contract.

## The PKI server image

The server image (`ghcr.io/egothor/zeroecho-pki-server`) bundles the long-lived administrative
HTTPS server and a local command-line utility used only at start-up. It is built
in stages:

- A build stage compiles the server and CLI distributions on a Java 25 toolchain.
  This stage needs no Node or frontend tooling.
- A slim runtime stage copies the two distributions onto a JRE base, installs
  `curl` for the health-check probe, and creates a non-root user (`zeroecho`,
  uid/gid `10001`).

The image pre-creates the four data directories owned by that user, declares them
as volumes, exposes the admin listener on port `8443`, and defines a `HEALTHCHECK`
that probes `/health/ready` over mutual-TLS. Its entrypoint performs a start-up
sequence before handing off to the server:

1. **Validate the configuration.** It runs `zeroecho-pki-server --validate-config
   --config <file>`, which parses and fully validates the strict versioned JSON
   without opening any provider, listener, or the store. An invalid configuration
   fails the container immediately.
2. **Reconcile certificate profiles.** For each profile document in the profiles
   directory, it registers and activates any profile whose identifier is not
   already present in the store. This runs against the same on-disk store the
   server will open, before the server takes its exclusive lock.
3. **Start the server as PID 1** so it receives `SIGTERM` directly and runs its
   own graceful-shutdown hook.

!!! note "Profile bootstrap"
    Startup registers and activates absent profile identities. Existing identities
    retain their versions and activation state. Use the console or CLI to register
    and activate a changed version. Set `ZEROECHO_PROFILE_RECONCILE=off` to disable
    startup seeding. See [Configuration](configuration.md#changing-a-certificate-profile).

## The nginx edge image

The edge image (`ghcr.io/egothor/zeroecho-pki-nginx`) serves the web console and reverse-proxies
the API to the PKI server. It is built in stages:

- A build stage compiles the single-page console bundle with a pinned Node
  toolchain. The build emits hashed, content-addressed assets and an
  `index.html`.
- A runtime stage layers the nginx configuration, the console bundle, and the
  **njs** module onto the stock nginx image.

nginx does three things at the edge:

- **Serves the console bundle** as static files, with immutable caching for hashed
  assets and revalidation of the app shell.
- **Terminates the browser's client certificate** (`ssl_verify_client on`),
  accepting the handshake only if the certificate chains to the administrators'
  trust bundle.
- **Forwards the verified identity** to the PKI server as an RFC 9440 `Client-Cert`
  header, while authenticating upstream with its own transport client certificate.

The njs module exists because RFC 9440 requires the header value to be a
Structured-Fields Byte Sequence — a colon, the base64 of the DER certificate, and
a closing colon. Stock nginx exposes the client certificate only as PEM, so the
bundled `client_cert.js` strips the PEM armour and whitespace and wraps the result
in colons to produce the canonical value the server's strict parser expects.

nginx also exposes a plaintext loopback endpoint, `/nginx-health`, used only by its
own container health check to prove the process is serving. It is not reachable off
the box.

## Obtain a matching image pair

GitHub Container Registry (GHCR) is the distribution endpoint. Images are published
as `linux/amd64`. The repository's [releases](https://github.com/Egothor/ZeroEcho/releases)
and [packages](https://github.com/orgs/Egothor/packages?repo_name=ZeroEcho) list the
available versions. Use the numeric version without the `release@` prefix, or the
complete manual-build tag reported in the publishing workflow summary. For private
packages, authenticate the engine using a GitHub credential with `read:packages`.
Public packages can be pulled anonymously after their visibility is set to public.
For private packages, use `podman login ghcr.io` or `docker login ghcr.io` and
supply your GitHub username and a token when prompted.

Obtain the matching release checkout for the scripts, configuration example and
profiles (use an existing checkout if it is already on that release):

```bash
read -r -p 'Published release version (e.g. 1.2.3): ' VERSION
git clone --branch "release@$VERSION" https://github.com/Egothor/ZeroEcho.git
cd ZeroEcho
```

For a manually published image, including a numeric version published before its
release tag exists, check out the full source commit identified in the workflow
summary or image revision metadata. From that matching checkout:

```bash
read -r -p 'Published image tag: ' TAG
: "${TAG:?Select a published tag}"
export ZEROECHO_PKI_SERVER_IMAGE="ghcr.io/egothor/zeroecho-pki-server:$TAG"
export ZEROECHO_PKI_NGINX_IMAGE="ghcr.io/egothor/zeroecho-pki-nginx:$TAG"
```

=== "Podman"

    ```bash
    podman pull "$ZEROECHO_PKI_SERVER_IMAGE"
    podman pull "$ZEROECHO_PKI_NGINX_IMAGE"
    ```

=== "Docker"

    ```bash
    docker pull "$ZEROECHO_PKI_SERVER_IMAGE"
    docker pull "$ZEROECHO_PKI_NGINX_IMAGE"
    ```

For immutable deployments, use the complete `ghcr.io/...@sha256:...` references
reported by the workflow in place of tags. Registry references select images at
installation time. Runtime paths, ports, credentials and policy are configured
independently of the image.

## Install with rootless Podman (automated)

On Linux the [rootless installer](rootless-podman.md) provisions a fresh realm,
transport and browser mTLS identities, keyring, administrator pair, profiles,
private network and user services. With the two image variables exported as
above, run as the service user:

```bash
./deploy/rootless-pki.sh install
```

Choose the persistent data directory, hostname, published address and port in
its form. Keep the matching checkout for maintenance. The installer pulls and
pins the selected images by local immutable ID. The same image variables can
select a new release during `./deploy/rootless-pki.sh update`.

## Prepare a Compose or direct-engine installation

Use this method when you own the TLS, trust, storage and initial administrator
provisioning. See [Requirements](requirements.md) and [Configuration](configuration.md)
for filesystem and server schema requirements. Use a fresh version-18 store
or a verified compatible existing realm.

### 1. Prepare private configuration and persistent storage

Copy the distribution settings template outside the checkout. The sample uses
`/srv/zeroecho`; change all host paths to directories on the engine host.

```bash
umask 077
mkdir -p "$HOME/.config/zeroecho"
SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
cp deploy/compose/compose-settings.example "$SETTINGS"
chmod 600 "$SETTINGS"
${EDITOR:-vi} "$SETTINGS"
```

Enter the selected image references, site-specific paths, passwords and edge
hostname. The Compose environment file is a dotenv file. Shell environment
variables override its settings. Keep the populated file outside version control
and restrict engine access because environment variables may be visible through
container inspection.

| Setting | Default / purpose |
| --- | --- |
| `ZEROECHO_PKI_SERVER_IMAGE`, `ZEROECHO_PKI_NGINX_IMAGE` | Explicit matching GHCR tag or digest. If omitted, local source-build image names are used. |
| `ZEROECHO_BUILD_VERSION` | Source-build argument (default `0.0.0-LOCAL`); ignored when using published images. |
| `ZEROECHO_STORE_SOURCE`, `ZEROECHO_KEYRING_SOURCE` | Default project-named `store` and `keyring` volumes; set absolute paths to separate POSIX directories. |
| `ZEROECHO_ARTIFACTS_SOURCE`, `ZEROECHO_AUDIT_SOURCE` | Default project-named `artifacts` and `audit` volumes; set absolute paths for persistent output and audit. |
| `ZEROECHO_SERVER_CONFIG_FILE`, `ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE`, `ZEROECHO_PROFILES_HOST_DIR` | Required server JSON, local bootstrap JSON and profile directory. |
| `ZEROECHO_TLS_HOST_DIR`, `ZEROECHO_HEALTH_HOST_DIR` | Required server TLS stores and health probe identity directory. |
| `NGINX_EDGE_TLS_DIR`, `NGINX_ADMIN_TRUST_DIR`, `NGINX_UPSTREAM_TLS_DIR` | Required TLS mounts for the nginx edge and upstream mTLS. |
| `ZEROECHO_KEYRING_PASSWORD`, `ZEROECHO_TLS_KEYSTORE_PASSWORD`, `ZEROECHO_PROXY_TRUSTSTORE_PASSWORD`, `ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD` | Required passwords corresponding to the configuration and TLS files. |
| `NGINX_SERVER_NAME`, `PKI_PROXY_SSL_NAME` | Public hostname (required) and upstream certificate DNS name (default `zeroecho-admin`). |
| `NGINX_PUBLISH_ADDRESS`, `NGINX_PUBLISH_HTTPS`, `NGINX_PUBLISH_HTTP` | Host IPv4 address (Compose default `0.0.0.0`, sample `127.0.0.1`), HTTPS port `8443` and HTTP redirect port `8080`. |
| `ZEROECHO_PROFILE_RECONCILE` | `on` (default) or `off`. |
| `ZEROECHO_SELINUX_SUFFIX` | Empty by default; `,z` relabels dedicated persistent bind mounts for shared container use on SELinux hosts. |

Each state source may independently be a host directory or its default named volume.
Use absolute paths to avoid differences in working directories. For relative paths, Compose resolves paths against the Compose file directory;
use explicit `./` or `../` prefixes for persistent bind mount sources.
Keep the internal paths in [Configuration](configuration.md#volumes) stable.
In particular, mount the parent of the `store/` child to preserve cold-restore
semantics.

Create dedicated directories before starting containers. For the sample paths on
a rootful engine without user-namespace remapping:

```bash
sudo install -d -o 10001 -g 10001 -m 0700 /srv/zeroecho/store-container /srv/zeroecho/keyring
sudo install -d -o 10001 -g 10001 -m 0750 /srv/zeroecho/artifacts /srv/zeroecho/audit
```

For rootless Podman, choose directories owned initially by the service user, for
example under `$HOME/.local/share/zeroecho`, and set the corresponding settings.
The server's uid/gid 10001 is mapped into the rootless namespace:

```bash
STATE="$HOME/.local/share/zeroecho"
mkdir -p "$STATE"/{store-container,keyring,artifacts,audit}
podman unshare chown 10001:10001 "$STATE"/{store-container,keyring,artifacts,audit}
podman unshare chmod 700 "$STATE"/{store-container,keyring}
podman unshare chmod 750 "$STATE"/{artifacts,audit}
```

These commands apply to new empty deployment directories. For an existing realm,
verify ownership with the engine's user namespace and take a backup before
changing any location or permission. For rootless Docker or a remapped Docker
namespace, use the engine's mapped uid/gid (or initialize the dedicated bind
mounts as container root) instead of host uid 10001. In all cases the server
process must be able to read its mounted configuration, TLS stores and health
client key and write the four state paths. nginx container root must be able to
read its own TLS keys. Keep private keys owner-readable only and adjust ownership
for the actual reader. On SELinux enforcing hosts assign `ZEROECHO_SELINUX_SUFFIX=,z` for the dedicated
persistent bind mounts and label the dedicated read-only configuration and TLS paths.
For the sample layout, with appropriate host privileges:

```bash
sudo chcon -Rt container_file_t /srv/zeroecho/config /srv/zeroecho/tls
```

Adjust these paths to the actual dedicated directories. Follow site SELinux policy
for persistent context assignments if paths may be relabeled by the OS.

### 2. Prepare TLS and server configuration

Start with the current schema-v8 configuration shape in
`deploy/k8s/00-namespace-config.yaml` (the `server-config.json` ConfigMap entry),
or the worked `documentation/examples/configuration/pki-server-trusted-proxy-rfc9440-example.json`.
The ConfigMap already includes signing, audit and publisher settings for the
reference layout, so it is a useful starting point for the Compose server JSON.
For example, extract the JSON from the first ConfigMap and copy the shipped profile
configuration into a dedicated, service-owned configuration directory:

```bash
BASE="$HOME/.local/share/zeroecho"
mkdir -p "$BASE/config/profiles"
awk '/^  server-config.json: \|/ {copy=1; next} /^  profile-bootstrap.json: \|/ {exit} copy {sub(/^    /, ""); print}' \
  deploy/k8s/00-namespace-config.yaml > "$BASE/config/server-config.json"
cp deploy/pki-server/profile-bootstrap.json "$BASE/config/profile-bootstrap.json"
cp deploy/pki-server/profiles/*.json "$BASE/config/profiles/"
```

Adjust the settings paths to match this directory, then review site-specific
server configuration settings:

- Bind `listener.address` to `0.0.0.0`, port `8443` and require mutual TLS.
  Use `/var/lib/zeroecho/tls/` for the three PKCS#12 stores and the four named
  password environment variables in the settings template.
- Set the store, control log, keyring, artifacts and audit paths exactly as shown
  in [Configuration](configuration.md#the-server-configuration-file). Set
  `runtime.keyUnlockEnvironmentVariable` to `ZEROECHO_KEYRING_PASSWORD`.
- Replace sample realm-specific IDs, confirmation audience and commitments. For
  fresh IDs, `openssl rand -hex 16` creates a control-store identifier and
  `openssl rand -hex 32` creates each authorization/disclosure commitment.
  The approval commitment must be derived from the exact policy (see below).
- For a fresh realm with the two initial administrators, set
  `realm.initialAdministratorPrincipalId` to `bootstrap-admin`, enable authority
  creation, set `approvalPolicy.eligibleApprovers` to both `bootstrap-admin` and
  `bootstrap-approver`, and keep `requesterSeparation: true`. Review the policy
  and all disclosure defaults before use. The initial administrator designation
  grants explicit own-approval capability during offline bootstrap.
- Replace `authentication.proxyTransportMappings` and `forwardedClientMappings`
  with exact certificate SHA-256 commitments for `trusted-proxy`, `bootstrap-admin`
  and `bootstrap-approver`. Use the same `trusted-proxy` in `trustedProxyPrincipalIds`.
  Disable optional listeners unless explicitly configured.

For the sample `high-risk` policy (threshold 1, the two stated approvers, no
required role templates, requester separation, 3600-second lifetime and required
justification), obtain `realm.approvalCommitment` with:

```bash
printf '%s' 'high-risk|1|bootstrap-admin,bootstrap-approver||true|3600|true' | sha256sum
```

For each real client or proxy certificate, calculate the mapping's
`certificateSha256` field with:

```bash
openssl x509 -in /secure/administrator.pem -outform DER | sha256sum
```

Use the first hex field from each output. Substitute the corresponding PEM for
other mappings, assign distinct `mappingId` values, and retain only the correct
commitment type in each entry. The [configuration reference](../reference/configuration-reference.md)
describes the complete schema and the [production deployment guide](pki-production.md)
explains the initial identities and authorization model.

Review the copied profile bootstrap configuration and policies. The TLS table in
[Configuration](configuration.md#tls-and-pkcs12-material) specifies exact required
filenames and trust roles. The health certificate must chain to the listener's
transport trust store, and the server identity must have IP SAN `127.0.0.1` for the
readiness probe plus the DNS SAN selected by `PKI_PROXY_SSL_NAME`. The edge
certificate must match `NGINX_SERVER_NAME`. Provision two admin client identities
and the proxy client identity with appropriate client-auth usage. For existing PEM
identities and a private transport CA, create Java-readable PKCS#12 files with
OpenSSL 3.4 or newer. These commands prompt for export passwords; use their exact
values for the corresponding settings variables:

```bash
openssl pkcs12 -export -inkey /secure/server-key.pem -in /secure/server.pem \
  -certfile /secure/transport-ca.pem -out "$BASE/tls/server/server-identity.p12"
openssl pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage \
  -in /secure/transport-ca.pem -out "$BASE/tls/server/proxy-transport-trust.p12"
openssl pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage \
  -in /secure/admin-ca.pem -out "$BASE/tls/server/administrators-trust.p12"
```

Create the target directory first and populate the other TLS mounts with the PEM
files named in the TLS table. Use the same administrative CA bundle at nginx and
in the Java administrative trust store. Keep private CA signing keys, passwords
and administrator client private keys outside the runtime mounts. For browser
login, export each administrator's identity and CA chain to a password-protected
PKCS#12 file and import it into the corresponding browser profile.

For a new realm, the server configuration must establish distinct admin,
independent approver and proxy principal IDs, their certificate mappings and a
consistent approval policy. Use the automated Podman installer when possible; it
generates these correctly from the selected settings. Manual provisioning requires
an isolated offline container, validation, signing key generation and the one-time
`zeroecho-pki-admin-bootstrap` invocation shown below. Never bootstrap an existing
realm or run this concurrently with a live server.

### 3. Choose Compose provider

Use a current Compose Specification-compatible implementation with support for
`--env-file`, `--no-build` and healthy service dependencies. Select one command
array in a Bash terminal from the repository root:

```bash
# Docker Compose plugin:
COMPOSE=(docker compose)
# Or standalone Docker Compose:
# COMPOSE=(docker-compose)
# Or Podman Compose provider:
# COMPOSE=(podman-compose)
# Or Podman's Compose wrapper (select a compatible installed provider):
# COMPOSE=(podman compose)
STACK=("${COMPOSE[@]}" --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml)
```

Validate the resolved configuration in a trusted terminal. This output contains
resolved secrets; use quiet validation (`config -q`) where available.

```bash
"${STACK[@]}" config
```

The image pair must already be pulled as shown above. If you have not provisioned
an initial realm, use these one-time commands after aligning the JSON's signing
keyring path and initial principal IDs with the values below:

```bash
(
  set -e
  "${STACK[@]}" run --rm --no-deps --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
    pki-server --validate-config --config /etc/zeroecho/server-config.json
  for alias in root intermediate; do
    "${STACK[@]}" run --rm --no-deps --entrypoint /opt/zeroecho/app/bin/app pki-server \
      -K --generate --alg RSA --alias "$alias" \
      --keystore /var/lib/zeroecho/keyring/ca-keyring.zek \
      --keystore-password-env ZEROECHO_KEYRING_PASSWORD
  done
  "${STACK[@]}" run --rm --no-deps --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-admin-bootstrap \
    pki-server --config /etc/zeroecho/server-config.json \
      --admin-id bootstrap-admin --approver-id bootstrap-approver --proxy-id trusted-proxy
)
```

Stop on any unsuccessful command and inspect the retained state before continuing.
The bootstrap reserves the initial state and must only be invoked once successfully.
The ordinary start seeds absent certificate profiles from the mounted directory.

### 4. Start and operate the stack

```bash
"${STACK[@]}" up -d --no-build
"${STACK[@]}" ps
"${STACK[@]}" logs --tail=100 pki-server nginx
```

Only nginx is published. Wait for healthy backend and edge status, then open
`https://<NGINX_SERVER_NAME>:<NGINX_PUBLISH_HTTPS>/` with the administrator certificate
imported in the browser and the edge CA trusted. For a live client test, provide
trusted PEM equivalents and run:

```bash
curl --fail --show-error --cacert /secure/edge-ca.pem \
  --cert /secure/administrator.pem --key /secure/administrator-key.pem \
  https://pki.example.com:8443/health/ready
```

Replace paths, hostname and port with your installation values. A successful response
verifies the live mTLS edge and backend readiness. Follow the [administration guide](../admin/getting-started.md)
for initial CA creation and issuance. To stop while keeping persistent volumes:

```bash
"${STACK[@]}" down
```

Use the same project name on every invocation (`-p my-instance` if hosting multiple
realms with separate data, credentials and host ports). Never add `-v` to `down`
for an installation whose named volumes contain state. For upgrades and backups,
see [Operations](operations.md).

## Direct Docker or Podman commands

The following Bash commands run without Compose. They assume the sample
`/srv/zeroecho` layout, the same prepared mTLS configuration as above, and the
exported image pair. For rootless Podman use your mapped data directory in `BASE`;
the automated installer is also available for a fresh realm.
Use `LABEL=,z` on SELinux hosts for these dedicated mounts. Create a private
`server-passwords.conf` containing only the four password assignments (raw,
literal `NAME=value` lines for the engine's `--env-file`).

```bash
ENGINE=docker                       # or podman
BASE=/srv/zeroecho
LABEL=                              # or ,z on SELinux
HOSTNAME_PKI=pki.example.com
HTTPS_PORT=8443
HTTP_PORT=8080
BIND_ADDRESS=127.0.0.1
"$ENGINE" network create zeroecho-pki
SERVER_MOUNTS=(
  -v "$BASE/config/server-config.json:/etc/zeroecho/server-config.json:ro$LABEL"
  -v "$BASE/config/profile-bootstrap.json:/etc/zeroecho/profile-bootstrap.json:ro$LABEL"
  -v "$BASE/config/profiles:/etc/zeroecho/profiles:ro$LABEL"
  -v "$BASE/tls/server:/var/lib/zeroecho/tls:ro$LABEL"
  -v "$BASE/tls/health:/etc/zeroecho/health:ro$LABEL"
  -v "$BASE/store-container:/var/lib/zeroecho/store-container:rw$LABEL"
  -v "$BASE/keyring:/var/lib/zeroecho/keyring:rw$LABEL"
  -v "$BASE/artifacts:/var/lib/zeroecho/artifacts:rw$LABEL"
  -v "$BASE/audit:/var/lib/zeroecho/audit:rw$LABEL"
)
```

For a fresh realm only, execute the one-time offline initialization with the
same mounts and the principal IDs configured above:

```bash
(
  set -e
  OFFLINE=("$ENGINE" run --rm --network none --env-file "$BASE/server-passwords.conf" "${SERVER_MOUNTS[@]}")
  "${OFFLINE[@]}" --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
    "$ZEROECHO_PKI_SERVER_IMAGE" --validate-config --config /etc/zeroecho/server-config.json
  for alias in root intermediate; do
    "${OFFLINE[@]}" --entrypoint /opt/zeroecho/app/bin/app "$ZEROECHO_PKI_SERVER_IMAGE" \
      -K --generate --alg RSA --alias "$alias" \
      --keystore /var/lib/zeroecho/keyring/ca-keyring.zek \
      --keystore-password-env ZEROECHO_KEYRING_PASSWORD
  done
  "${OFFLINE[@]}" --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-admin-bootstrap \
    "$ZEROECHO_PKI_SERVER_IMAGE" --config /etc/zeroecho/server-config.json \
    --admin-id bootstrap-admin --approver-id bootstrap-approver --proxy-id trusted-proxy
)
```

Proceed to startup after confirming successful initialization or when using a verified
existing realm:

```bash
"$ENGINE" run -d --name pki-server --network zeroecho-pki --restart unless-stopped \
  --env-file "$BASE/server-passwords.conf" "${SERVER_MOUNTS[@]}" --tmpfs /tmp \
  --health-cmd 'curl -fsS --max-time 4 --cert /etc/zeroecho/health/health-client.pem --key /etc/zeroecho/health/health-client-key.pem --cacert /etc/zeroecho/health/health-ca.pem https://127.0.0.1:8443/health/ready' \
  --health-interval 15s --health-timeout 5s --health-retries 5 --health-start-period 40s \
  "$ZEROECHO_PKI_SERVER_IMAGE"
"$ENGINE" inspect --format '{{.State.Health.Status}}' pki-server
```

Wait until the server reports `healthy` before starting nginx:

```bash
"$ENGINE" run -d --name zeroecho-nginx --network zeroecho-pki --restart unless-stopped \
  -p "$BIND_ADDRESS:$HTTPS_PORT:8443" -p "$BIND_ADDRESS:$HTTP_PORT:80" \
  -e "NGINX_SERVER_NAME=$HOSTNAME_PKI" -e "NGINX_PUBLIC_HTTPS_PORT=$HTTPS_PORT" \
  -e PKI_UPSTREAM=pki-server:8443 -e PKI_PROXY_SSL_NAME=zeroecho-admin \
  -v "$BASE/tls/edge:/etc/nginx/tls/edge:ro$LABEL" \
  -v "$BASE/tls/admin-trust:/etc/nginx/tls/admin-trust:ro$LABEL" \
  -v "$BASE/tls/upstream:/etc/nginx/tls/upstream:ro$LABEL" \
  --health-cmd 'curl -fsS --max-time 3 http://127.0.0.1:8080/nginx-health' \
  --health-interval 15s --health-timeout 4s --health-retries 5 \
  "$ZEROECHO_PKI_NGINX_IMAGE"
"$ENGINE" logs --tail 100 pki-server
"$ENGINE" logs --tail 100 zeroecho-nginx
```

Use `"$ENGINE" stop zeroecho-nginx pki-server` to stop the services. Recreate
containers with the same mounts to upgrade after a verified backup and configuration
validation; use unique network and container names for multiple instances.

## Build from source

From the repository root, build both local images with a compatible Docker or
Podman engine. Select the local image names in the environment or settings file.

```bash
ENGINE=docker                       # or podman
"$ENGINE" build -f deploy/pki-server/Dockerfile -t zeroecho/pki-server:latest .
"$ENGINE" build -f deploy/nginx/Dockerfile -t zeroecho/pki-nginx:latest .
```

The Dockerfiles use Java 25 and the pinned Node toolchain. `ZEROECHO_BUILD_VERSION`
is an optional build argument identifying the Java build version. The `prebuilt`
targets accept the already generated install trees and frontend bundle as described
in [the deployment repository notes](https://github.com/Egothor/ZeroEcho/tree/main/deploy).
The runtime deployment uses the same mounts and settings as published images.
