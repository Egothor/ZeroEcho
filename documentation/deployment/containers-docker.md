# Direct Docker installation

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

Use the same Docker engine and account for every command in this procedure.

```bash
docker info
docker image inspect "$SERVER_IMAGE" >/dev/null 2>&1 || docker pull "$SERVER_IMAGE"
docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || docker pull "$NGINX_IMAGE"
```

For private packages, authenticate with `docker login ghcr.io` before pulling.
For an offline installation, select the exact local image references in the
settings and confirm both image checks succeed. The remaining commands use
local images with pulling disabled.

## 4. Prepare ownership and SELinux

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
docker run --pull=never --rm --network none --user 0:0 --entrypoint /bin/sh \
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
OFFLINE=(docker run --pull=never --rm --network none --env-file "$PASSWORDS" "${SERVER_MOUNTS[@]}")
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
docker network create zeroecho-pki
docker run --pull=never -d --name pki-server --network zeroecho-pki --restart unless-stopped \
  --env-file "$PASSWORDS" -e "ZEROECHO_PROFILE_RECONCILE=$ZEROECHO_PROFILE_RECONCILE" "${SERVER_MOUNTS[@]}" --tmpfs /tmp \
  --health-cmd 'curl -fsS --max-time 4 --cert /etc/zeroecho/health/health-client.pem --key /etc/zeroecho/health/health-client-key.pem --cacert /etc/zeroecho/health/health-ca.pem https://127.0.0.1:8443/health/ready' \
  --health-interval 15s --health-timeout 5s --health-retries 5 --health-start-period 40s \
  "$SERVER_IMAGE"
docker logs --tail 80 pki-server
docker inspect --format '{{.State.Health.Status}}' pki-server
```

Wait for `healthy`. If the server exits or stays unhealthy, review its logs and
[troubleshooting](containers-troubleshooting.md) before proceeding.

## 8. Start nginx

The edge uses the selected host IP and both selected host ports. The certificate
must match the chosen host name. The proxy uses the configured `PKI_PROXY_SSL_NAME` as its upstream
TLS verification name (the server certificate's DNS SAN).

```bash
docker run --pull=never -d --name zeroecho-nginx --network zeroecho-pki --restart unless-stopped \
  -p "$BIND_ADDRESS:$HTTPS_PORT:8443" -p "$BIND_ADDRESS:$HTTP_PORT:80" \
  -e "NGINX_SERVER_NAME=$HOSTNAME_PKI" -e "NGINX_PUBLIC_HTTPS_PORT=$HTTPS_PORT" \
  -e PKI_UPSTREAM=pki-server:8443 -e "PKI_PROXY_SSL_NAME=$PKI_PROXY_SSL_NAME" \
  -v "$NGINX_EDGE_TLS_DIR:/etc/nginx/tls/edge:ro$LABEL" \
  -v "$NGINX_ADMIN_TRUST_DIR:/etc/nginx/tls/admin-trust:ro$LABEL" \
  -v "$NGINX_UPSTREAM_TLS_DIR:/etc/nginx/tls/upstream:ro$LABEL" \
  --health-cmd 'curl -fsS --max-time 3 http://127.0.0.1:8080/nginx-health' \
  --health-interval 15s --health-timeout 4s --health-retries 5 \
  "$NGINX_IMAGE"
docker ps
docker logs --tail 80 zeroecho-nginx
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
docker stop zeroecho-nginx pki-server
```

To restart, use `docker start pki-server`, confirm health, then
`docker start zeroecho-nginx`. The bind mounts retain state. To change image
versions, back up and validate compatibility before replacing the containers,
keeping the same state paths. See [operations](operations.md).
