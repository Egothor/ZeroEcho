# Direct rootless Podman installation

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

## 3. Load runtime settings and obtain images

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

Use the same rootless Podman engine and account for every command in this procedure.

```bash
podman info
podman image exists "$SERVER_IMAGE" || podman pull "$SERVER_IMAGE"
podman image exists "$NGINX_IMAGE" || podman pull "$NGINX_IMAGE"
```

For private packages, authenticate with `podman login ghcr.io` before pulling.
For an offline installation, select the exact local image references in the
settings and confirm both image checks succeed. The remaining commands use
local images with pulling disabled.

## 4. Prepare ownership and SELinux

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

On SELinux enforcing hosts, set `LABEL=,z` in the runtime commands below.
The container engine relabels the dedicated configuration, TLS and state bind
mounts when creating the containers. Once the service account owns its
deployment directory, rootless installation uses that account throughout.

## 5. Define runtime mounts and password file

Use the same settings and absolute base path prepared earlier. The direct
container engine's `--env-file` passes raw assignments to the server. Create a
private password-only copy of the four runtime values. Decode the same dotenv
settings and write literal engine assignments. Each value must be nonempty and
contain no line breaks.

```bash
PASSWORDS="$HOME/.config/zeroecho/server-passwords.conf"
python3 - "$SETTINGS" "$PASSWORDS" <<'PY'
import os
import sys
from dotenv import dotenv_values
from pathlib import Path

os.umask(0o077)
settings = dotenv_values(sys.argv[1])
names = ("ZEROECHO_KEYRING_PASSWORD", "ZEROECHO_TLS_KEYSTORE_PASSWORD",
         "ZEROECHO_PROXY_TRUSTSTORE_PASSWORD", "ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD")
with Path(sys.argv[2]).open("x") as output:
    for name in names:
        value = settings[name]
        if not value or "\n" in value or "\r" in value:
            raise ValueError(f"Invalid literal runtime password: {name}")
        output.write(f"{name}={value}\n")
PY
LABEL=
# On SELinux enforcing hosts: LABEL=,z
SERVER_MOUNTS=(
  -v "$ZEROECHO_SERVER_CONFIG_FILE:/etc/zeroecho/server-config.json:ro$LABEL"
  -v "$ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE:/etc/zeroecho/profile-bootstrap.json:ro$LABEL"
  -v "$ZEROECHO_PROFILES_HOST_DIR:/etc/zeroecho/profiles:ro$LABEL"
  -v "$ZEROECHO_TLS_HOST_DIR:/var/lib/zeroecho/tls:ro$LABEL"
  -v "$ZEROECHO_HEALTH_HOST_DIR:/etc/zeroecho/health:ro$LABEL"
  -v "$ZEROECHO_STORE_SOURCE:/var/lib/zeroecho/store-container:rw$LABEL"
  -v "$ZEROECHO_KEYRING_SOURCE:/var/lib/zeroecho/keyring:rw$LABEL"
  -v "$ZEROECHO_ARTIFACTS_SOURCE:/var/lib/zeroecho/artifacts:rw$LABEL"
  -v "$ZEROECHO_AUDIT_SOURCE:/var/lib/zeroecho/audit:rw$LABEL"
)
```

The following array runs isolated, temporary server containers with the same
mounts. Validate readability and the actual server configuration.

```bash
OFFLINE=(podman run --pull=never --rm --network none --env-file "$PASSWORDS" "${SERVER_MOUNTS[@]}")
"${OFFLINE[@]}" --entrypoint /bin/sh "$SERVER_IMAGE" -ec '
  id
  for path in /etc/zeroecho/server-config.json /etc/zeroecho/profile-bootstrap.json /etc/zeroecho/profiles /var/lib/zeroecho/tls/server-identity.p12 /var/lib/zeroecho/tls/proxy-transport-trust.p12 /var/lib/zeroecho/tls/administrators-trust.p12 /etc/zeroecho/health/health-client.pem /etc/zeroecho/health/health-client-key.pem /etc/zeroecho/health/health-ca.pem; do
    test -r "$path" || { echo "Unreadable: $path" >&2; exit 1; }
  done
  for path in store-container keyring artifacts audit; do
    test -w "/var/lib/zeroecho/$path" || { echo "Unwritable: $path" >&2; exit 1; }
  done
'
"${OFFLINE[@]}" --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
  "$SERVER_IMAGE" --validate-config --config /etc/zeroecho/server-config.json
```

Proceed only when both commands pass.

## 6. Initialize the fresh realm once

On a fresh empty store and keyring, with no active server, generate the two signing
keys and initial administrator pair. Skip the entire block for an already provisioned
realm. Do not rerun initialization blindly after a partial failure.

```bash
(
  set -e
  "${OFFLINE[@]}" --entrypoint /bin/sh "$SERVER_IMAGE" -ec '
    for name in store-container keyring artifacts audit; do
      path="/var/lib/zeroecho/$name"
      entries=$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)
      test -z "$entries" || { echo "Refusing to initialize nonempty site directory: $path" >&2; exit 1; }
    done
  '
  for alias in root intermediate; do
    "${OFFLINE[@]}" --entrypoint /opt/zeroecho/app/bin/app "$SERVER_IMAGE" \
      -K --generate --alg RSA --alias "$alias" \
      --keystore /var/lib/zeroecho/keyring/ca-keyring.zek \
      --keystore-password-env ZEROECHO_KEYRING_PASSWORD
  done
  "${OFFLINE[@]}" --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-admin-bootstrap \
    "$SERVER_IMAGE" --config /etc/zeroecho/server-config.json \
    --admin-id bootstrap-admin --approver-id bootstrap-approver --proxy-id trusted-proxy
)
```

## 7. Start the server

Create a private bridge network, then the server. The server has no host-published
ports. These container names and the network name must be unique for this host.

```bash
podman network create zeroecho-pki
podman run --pull=never -d --name pki-server --network zeroecho-pki --restart unless-stopped \
  --env-file "$PASSWORDS" -e "ZEROECHO_PROFILE_RECONCILE=$ZEROECHO_PROFILE_RECONCILE" "${SERVER_MOUNTS[@]}" --tmpfs /tmp \
  --health-cmd 'curl -fsS --max-time 4 --cert /etc/zeroecho/health/health-client.pem --key /etc/zeroecho/health/health-client-key.pem --cacert /etc/zeroecho/health/health-ca.pem https://127.0.0.1:8443/health/ready' \
  --health-interval 15s --health-timeout 5s --health-retries 5 --health-start-period 40s \
  "$SERVER_IMAGE"
podman logs --tail 80 pki-server
podman inspect --format '{{.State.Health.Status}}' pki-server
```

Wait for `healthy`. If the server exits or stays unhealthy, review its logs and
[troubleshooting](containers-troubleshooting.md) before proceeding.

## 8. Start nginx

The edge uses the selected host IP and both selected host ports. The certificate
must match the chosen host name. The proxy uses the configured `PKI_PROXY_SSL_NAME` as its upstream
TLS verification name (the server certificate's DNS SAN).

```bash
podman run --pull=never -d --name zeroecho-nginx --network zeroecho-pki --restart unless-stopped \
  -p "$BIND_ADDRESS:$HTTPS_PORT:8443" -p "$BIND_ADDRESS:$HTTP_PORT:80" \
  -e "NGINX_SERVER_NAME=$HOSTNAME_PKI" -e "NGINX_PUBLIC_HTTPS_PORT=$HTTPS_PORT" \
  -e PKI_UPSTREAM=pki-server:8443 -e "PKI_PROXY_SSL_NAME=$PKI_PROXY_SSL_NAME" \
  -v "$NGINX_EDGE_TLS_DIR:/etc/nginx/tls/edge:ro$LABEL" \
  -v "$NGINX_ADMIN_TRUST_DIR:/etc/nginx/tls/admin-trust:ro$LABEL" \
  -v "$NGINX_UPSTREAM_TLS_DIR:/etc/nginx/tls/upstream:ro$LABEL" \
  --health-cmd 'curl -fsS --max-time 3 http://127.0.0.1:8080/nginx-health' \
  --health-interval 15s --health-timeout 4s --health-retries 5 \
  "$NGINX_IMAGE"
podman ps
podman logs --tail 80 zeroecho-nginx
ss -ltn | grep -E ":${HTTPS_PORT}|:${HTTP_PORT}"
```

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

## 9. Stop and restart

```bash
podman stop zeroecho-nginx pki-server
```

To restart, use `podman start pki-server`, confirm health, then
`podman start zeroecho-nginx`. The bind mounts retain state. To change image
versions, back up and validate compatibility before replacing the containers,
keeping the same state paths. See [operations](operations.md).
