# Rootless Podman Compose installation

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

Use the local rootless Podman engine and a current `podman-compose` provider.
Check the engine and Compose version:

```bash
podman info
podman-compose version
```

If using `podman compose`, ensure its configured provider supports the same
Compose features, and consistently replace `podman-compose` in the commands.
Do not switch between rootful and rootless invocations on the same deployment.

## 4. Obtain the selected images

Set the two image references in the private settings file to the exact local
tags or registry tags. Reload the settings after editing them. The following
commands download only missing images.

```bash
podman image exists "$SERVER_IMAGE" || podman pull "$SERVER_IMAGE"
podman image exists "$NGINX_IMAGE" || podman pull "$NGINX_IMAGE"
```

For private packages, authenticate with `podman login ghcr.io` before pulling.
For an offline installation, both checks must succeed using the selected local
references. Set `ZEROECHO_IMAGE_PULL_POLICY=never` in the same private
settings file so that the one-off validation and initialization containers
also use the selected local images. Subsequent startup commands disable pulls
explicitly.

## 5. Prepare ownership and SELinux

Run as the same ordinary service account that will run every Podman command.
Use `sudo` only for host administration. Default rootless Podman maps container
UID 0 to this host account and UID 10001 to a subordinate UID. The server runs
as container UID/GID 10001. Its private input files need to be readable by that
identity, and its state directories need to be writable by it. The nginx master
runs as container root and reads its own private keys.

For **fresh site preparation only**, set the mapped server ownership through
Podman's namespace. Retain the nginx directories as files owned by your host
service account. Do not apply a recursive ownership change to existing PKI data
without validating its mapping and backup first.

```bash
podman unshare chown 10001:10001 "$ZEROECHO_SERVER_CONFIG_FILE" "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE"
podman unshare chown -R 10001:10001 \
  "$ZEROECHO_PROFILES_HOST_DIR" "$ZEROECHO_TLS_HOST_DIR" "$ZEROECHO_HEALTH_HOST_DIR" \
  "$ZEROECHO_STORE_SOURCE" "$ZEROECHO_KEYRING_SOURCE" "$ZEROECHO_ARTIFACTS_SOURCE" "$ZEROECHO_AUDIT_SOURCE"
podman unshare chmod 700 "$ZEROECHO_STORE_SOURCE" "$ZEROECHO_KEYRING_SOURCE"
podman unshare chmod 750 "$ZEROECHO_ARTIFACTS_SOURCE" "$ZEROECHO_AUDIT_SOURCE"
podman unshare chmod 600 "$ZEROECHO_SERVER_CONFIG_FILE" "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE"
podman unshare chmod 700 "$ZEROECHO_PROFILES_HOST_DIR" "$ZEROECHO_TLS_HOST_DIR" "$ZEROECHO_HEALTH_HOST_DIR"
```

The site preparation created the files owner-only before changing owner. The
parent directories remain owned by the host service account so mount source
paths are resolvable. The two mounted files and server input trees are private
to the mapped server user.

```bash
podman unshare stat -c '%u:%g %a %n' "$ZEROECHO_SERVER_CONFIG_FILE" \
  "$ZEROECHO_HEALTH_HOST_DIR/health-client-key.pem" "$ZEROECHO_STORE_SOURCE" "$ZEROECHO_KEYRING_SOURCE"
```

Expect the first two files and state directories to belong to `10001:10001`
inside the namespace. The administrator/approver identities and CA key remain
outside the runtime mounts. The nginx directories belong to mapped UID 0.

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
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml config >/dev/null
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps --entrypoint /bin/sh pki-server -ec '
  id
  for path in /etc/zeroecho/server-config.json /etc/zeroecho/profile-bootstrap.json /etc/zeroecho/profiles /var/lib/zeroecho/tls/server-identity.p12 /var/lib/zeroecho/tls/proxy-transport-trust.p12 /var/lib/zeroecho/tls/administrators-trust.p12 /etc/zeroecho/health/health-client.pem /etc/zeroecho/health/health-client-key.pem /etc/zeroecho/health/health-ca.pem; do
    test -r "$path" || { echo "Unreadable: $path" >&2; exit 1; }
  done
  for path in store-container keyring artifacts audit; do
    test -w "/var/lib/zeroecho/$path" || { echo "Unwritable: $path" >&2; exit 1; }
  done
'
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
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
  podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
    --entrypoint /bin/sh pki-server -ec '
    for name in store-container keyring artifacts audit; do
      path="/var/lib/zeroecho/$name"
      entries=$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)
      test -z "$entries" || { echo "Refusing to initialize nonempty site directory: $path" >&2; exit 1; }
    done
  '
  for alias in root intermediate; do
    podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
      --entrypoint /opt/zeroecho/app/bin/app pki-server \
      -K --generate --alg RSA --alias "$alias" \
      --keystore /var/lib/zeroecho/keyring/ca-keyring.zek \
      --keystore-password-env ZEROECHO_KEYRING_PASSWORD
  done
  podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml run --rm --no-deps \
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
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never pki-server
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 pki-server
```

Wait for status `healthy`. If `starting` persists, the server exits or restarts,
inspect the logs first. Do not start nginx until the server is healthy.

```bash
timeout 60s podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 nginx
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
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml down
```

The configured host paths retain all data. Do not use `down -v` on an existing
installation containing named volumes. Use the same Compose project name and
settings file to start the existing realm again:

```bash
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never pki-server
# Confirm the server is healthy with the ps command above, then:
timeout 60s podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
```

See [operations](operations.md) for backups and upgrades.
