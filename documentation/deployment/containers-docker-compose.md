# Docker Compose installation

## 1. Create your private settings file

Run from the root of the matching ZeroEcho source checkout. The installable
template is [deploy/compose/compose-settings.example](https://github.com/Egothor/ZeroEcho/blob/main/deploy/compose/compose-settings.example).
Copy the template from your checkout and edit the private copy:

```bash
BASE=${BASE:-/srv/zeroecho}
SETTINGS=${SETTINGS:-"$HOME/.config/zeroecho/compose-settings.conf"}
umask 077
mkdir -p "$(dirname "$SETTINGS")"
if [ ! -e "$SETTINGS" ]; then
  cp deploy/compose/compose-settings.example "$SETTINGS"
fi
chmod 600 "$SETTINGS"
${EDITOR:-vi} "$SETTINGS"
```

Set the two image references, the absolute host paths (all preset to
`/srv/zeroecho` in the template), the public hostname, bind address, ports and
four required runtime passwords. The preparation utility generates any of
the three optional provisioning passwords left blank. See the
[settings and password reference](container-site-preparation.md#1-create-the-private-settings-file)
for all values. Keep your existing private file when resuming an installation.

## 2. Prepare site files and TLS identities

For a fresh, empty realm, complete the
[site preparation procedure](container-site-preparation.md#2-provision-the-site).
It creates the configured directories, server configuration, certificate
profiles, TLS files and browser identities from your settings:

```bash
python3 deploy/prepare_compose_site.py --settings "$SETTINGS" --base "$BASE"
```

See the same procedure for host directory ownership, prerequisites and safe
recovery after an interrupted preparation. For an existing initialized realm,
reuse your existing configuration and state, and skip this provisioning command.

## 3. Load runtime settings

Load only the non-secret site settings into the Bash session. All subsequent
commands use the same private file.

```bash
SITE_VARS=$(python3 deploy/prepare_compose_site.py --settings "$SETTINGS" --print-runtime-settings) &&
  eval "$SITE_VARS"
unset ZEROECHO_KEYRING_PASSWORD ZEROECHO_TLS_KEYSTORE_PASSWORD ZEROECHO_PROXY_TRUSTSTORE_PASSWORD ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD
SERVER_IMAGE=$ZEROECHO_PKI_SERVER_IMAGE
NGINX_IMAGE=$ZEROECHO_PKI_NGINX_IMAGE
HOSTNAME_PKI=$NGINX_SERVER_NAME
BIND_ADDRESS=$NGINX_PUBLISH_ADDRESS
HTTPS_PORT=$NGINX_PUBLISH_HTTPS
HTTP_PORT=$NGINX_PUBLISH_HTTP
```

Continue only if the settings command succeeds. Keep the chosen data directory
and private settings file.

Use a current Docker Compose plugin with permission to access the selected Docker engine.
Check the engine and Compose version:

```bash
docker info
docker compose version
```

If using the current standalone `docker-compose` binary, replace `docker compose`
with `docker-compose` in all commands on this page. Both variants must support
the Compose specification features used by the supplied file (`--env-file`,
`--no-build`, and `service_healthy`).

## 4. Obtain the selected images

Set the two image references in the private settings file to the exact local
tags or registry tags. Reload the settings after editing them. The following
commands download only missing images.

```bash
docker image inspect "$SERVER_IMAGE" >/dev/null 2>&1 || docker pull "$SERVER_IMAGE"
docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || docker pull "$NGINX_IMAGE"
```

For private packages, authenticate with `docker login ghcr.io` before pulling.
For an offline installation, both checks must succeed using the selected local
references. Set `ZEROECHO_IMAGE_PULL_POLICY=never` in the same private
settings file so that the one-off validation and initialization containers
also use the selected local images. Subsequent startup commands disable pulls
explicitly.

## 5. Prepare ownership and SELinux

Determine whether the engine uses rootless mode or user-namespace remapping:

```bash
docker info --format '{{json .SecurityOptions}}'
```

The server image runs as UID/GID 10001. The nginx master runs as UID/GID 0.
For a **fresh** installation on a rootful Docker engine without user-namespace
remapping, set the server-owned paths to the actual numeric container UID:

```bash
sudo chown 10001:10001 "$ZEROECHO_SERVER_CONFIG_FILE" "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE"
sudo chown -R 10001:10001 "$ZEROECHO_PROFILES_HOST_DIR" "$ZEROECHO_TLS_HOST_DIR" "$ZEROECHO_HEALTH_HOST_DIR" \
  "$ZEROECHO_STORE_SOURCE" "$ZEROECHO_KEYRING_SOURCE" "$ZEROECHO_ARTIFACTS_SOURCE" "$ZEROECHO_AUDIT_SOURCE"
sudo chmod 600 "$ZEROECHO_SERVER_CONFIG_FILE" "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE"
sudo chmod 700 "$ZEROECHO_STORE_SOURCE" "$ZEROECHO_KEYRING_SOURCE"
sudo chmod 750 "$ZEROECHO_ARTIFACTS_SOURCE" "$ZEROECHO_AUDIT_SOURCE"
```

Parent directories remain owned by the service account so individual mount
sources can be resolved; the configuration files themselves remain owner-only.
The nginx configuration and key directories remain owned by the service account;
the rootful nginx master can read them. Retain the CA signing keys and browser
identities outside all runtime mounts.

For **rootless Docker**, the host IDs for container UID 10001 are mapped through
the engine's user namespace. Instead of the preceding host `chown`, pull the
server image and use an isolated root process in the same rootless engine to set
ownership in the namespace. All of these paths must be fresh, initially owned by
the host service user. The helper does not start the PKI server or access the
network. `LABEL` is empty on hosts without SELinux and `,z` when SELinux is
active and host policy permits relabeling these dedicated paths.

```bash
LABEL=
# On SELinux enforcing hosts: LABEL=,z
docker run --rm --network none --user 0:0 --entrypoint /bin/sh \
  -v "$ZEROECHO_SERVER_CONFIG_FILE:/setup/server-config.json:rw$LABEL" \
  -v "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE:/setup/profile-bootstrap.json:rw$LABEL" \
  -v "$ZEROECHO_PROFILES_HOST_DIR:/setup/profiles:rw$LABEL" \
  -v "$ZEROECHO_TLS_HOST_DIR:/setup/server:rw$LABEL" \
  -v "$ZEROECHO_HEALTH_HOST_DIR:/setup/health:rw$LABEL" \
  -v "$ZEROECHO_STORE_SOURCE:/setup/store:rw$LABEL" \
  -v "$ZEROECHO_KEYRING_SOURCE:/setup/keyring:rw$LABEL" \
  -v "$ZEROECHO_ARTIFACTS_SOURCE:/setup/artifacts:rw$LABEL" \
  -v "$ZEROECHO_AUDIT_SOURCE:/setup/audit:rw$LABEL" \
  "$SERVER_IMAGE" -ec 'chown 10001:10001 /setup/server-config.json /setup/profile-bootstrap.json; chmod 600 /setup/server-config.json /setup/profile-bootstrap.json; chown -R 10001:10001 /setup/profiles /setup/server /setup/health /setup/store /setup/keyring /setup/artifacts /setup/audit; chmod 700 /setup/store /setup/keyring; chmod 750 /setup/artifacts /setup/audit'
```

The nginx TLS directories remain owned by the service UID, mapped to nginx
container root. In a rootful Docker engine with user-namespace remapping, the
service host account may itself be unmapped. Determine the actual namespace
UID/GID ranges and set ownership of the server paths to the mapped 10001, and
nginx TLS paths to the mapped 0, with host administrator privileges. Validate
access using the one-off container test before startup. Do not guess host IDs or
apply the rootful no-remapping `chown` to a remapped engine.

On SELinux enforcing hosts, set `ZEROECHO_SELINUX_SUFFIX=,z` in the private
settings file. Compose declares shared SELinux relabeling (`bind.selinux: z`)
on each dedicated read-only configuration and TLS bind and appends the suffix
to the four persistent mounts. The container engine applies the labels during
container creation. Once the service account owns its deployment directory,
rootless installation uses that account throughout. Use a Compose provider
that supports the long-form bind SELinux setting. Leave the suffix empty on
hosts without SELinux. The nginx address and ports are already loaded from settings:

```bash
printf 'Edge bindings: %s:%s and %s:%s\n' "$BIND_ADDRESS" "$HTTPS_PORT" "$BIND_ADDRESS" "$HTTP_PORT"
```

The server listener is internal to the Compose network.

## 6. Validate before initializing

Run the Compose commands from the repository root. `config` resolves the
settings file and rejects missing values; redirect its potentially secret-bearing
output when validating it. This one-off container executes as the real server
UID and checks readability and writable directories without running the entrypoint.

```bash
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml config >/dev/null
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps --entrypoint /bin/sh pki-server -ec '
  id
  for path in /etc/zeroecho/server-config.json /etc/zeroecho/profile-bootstrap.json /etc/zeroecho/profiles /var/lib/zeroecho/tls/server-identity.p12 /var/lib/zeroecho/tls/proxy-transport-trust.p12 /var/lib/zeroecho/tls/administrators-trust.p12 /etc/zeroecho/health/health-client.pem /etc/zeroecho/health/health-client-key.pem /etc/zeroecho/health/health-ca.pem; do
    test -r "$path" || { echo "Unreadable: $path" >&2; exit 1; }
  done
  for path in store-container keyring artifacts audit; do
    test -w "/var/lib/zeroecho/$path" || { echo "Unwritable: $path" >&2; exit 1; }
  done
'
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
  --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
  pki-server --validate-config --config /etc/zeroecho/server-config.json
```

Proceed only after both checks pass. See [troubleshooting](containers-troubleshooting.md)
if a mounted input is unreadable or configuration validation fails.

## 7. Initialize a fresh realm offline

Run this block exactly once for a **fresh empty** store and keyring, with no
running server. For an existing provisioned realm, skip this whole block and
preserve the existing realm config, store and signing keys. The initialization
reserves durable state and cannot be restarted blindly after an error.

```bash
(
  set -e
  docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
    --entrypoint /bin/sh pki-server -ec '
    for name in store-container keyring artifacts audit; do
      path="/var/lib/zeroecho/$name"
      entries=$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)
      test -z "$entries" || { echo "Refusing to initialize nonempty site directory: $path" >&2; exit 1; }
    done
  '
  for alias in root intermediate; do
    docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
      --entrypoint /opt/zeroecho/app/bin/app pki-server \
      -K --generate --alg RSA --alias "$alias" \
      --keystore /var/lib/zeroecho/keyring/ca-keyring.zek \
      --keystore-password-env ZEROECHO_KEYRING_PASSWORD
  done
  docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
    --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-admin-bootstrap pki-server \
    --config /etc/zeroecho/server-config.json \
    --admin-id bootstrap-admin --approver-id bootstrap-approver --proxy-id trusted-proxy
)
```

The regular server start seeds missing certificate profile identities. An
existing profile identity keeps its versions and activation state.

## 8. Start the server and edge

Start the server first so its health can be investigated independently:

```bash
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never pki-server
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 pki-server
```

Wait for status `healthy`. If `starting` persists, the server exits or restarts,
inspect the logs first. Do not start nginx until the server is healthy.

```bash
timeout 60s docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 nginx
ss -ltn | grep -E ":${HTTPS_PORT}|:${HTTP_PORT}"
```

The nginx status must be running and then healthy. Both host port bindings must
appear as listeners, unless you selected other host ports. Compose's `ps` may
show configured port mappings for a `Created` container that has no listeners.
If nginx stays `Created`, check whether `pki-server` is healthy. See
[troubleshooting](containers-troubleshooting.md) for precise diagnostic steps.

For a site created by the preparation utility, verify the published HTTPS
endpoint with the initial administrator identity. Use the actual address when
binding to a specific interface, or loopback when binding to all IPv4 interfaces.

```bash
VERIFY_ADDRESS=$BIND_ADDRESS
if [ "$VERIFY_ADDRESS" = 0.0.0.0 ]; then VERIFY_ADDRESS=127.0.0.1; fi
curl --noproxy '*' -fsS --max-time 10 \
  --resolve "$HOSTNAME_PKI:$HTTPS_PORT:$VERIFY_ADDRESS" \
  --cacert "$BASE/logins/web-ca.pem" \
  --cert "$BASE/provisioning/administrator.crt" \
  --key "$BASE/provisioning/administrator.key" \
  "https://$HOSTNAME_PKI:$HTTPS_PORT/health/ready"
```

Expect a JSON response with `status: SUCCEEDED` and `result.state: READY`.
For an operator-provisioned site, substitute its matching administrator
certificate, private key and CA trust anchor.

Complete browser trust setup before accessing the console. Import
`$BASE/logins/web-ca.pem` as a trusted private CA, then import the appropriate
administrator PKCS#12 identity from `$BASE/logins/`. Open the URL
`https://<HOSTNAME_PKI>:<HTTPS_PORT>/` with the selected client certificate.
See [initial CA creation and issuance](../admin/getting-started.md).

## 9. Stop and retain state

```bash
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml down
```

The configured host paths retain all data. Do not use `down -v` on an existing
installation containing named volumes. Use the same Compose project name and
settings file to start the existing realm again:

```bash
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never pki-server
# Confirm the server is healthy with the ps command above, then:
timeout 60s docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
```

See [operations](operations.md) for backups and upgrades.
