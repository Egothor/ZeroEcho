# Container startup troubleshooting

The Compose deployment exposes two ports from nginx only. Its PKI server
exposes the admin HTTPS listener on the private container network. The Compose
health dependency explicitly requires the PKI server to become healthy before
nginx starts.

## nginx is Created and host ports are missing

A `Created` entry in `ps` with `192.168.0.10:8443->8443/tcp` and
`192.168.0.10:8080->80/tcp` displays the configured mappings. It does not
establish that a process is running or that the ports are listening. If the PKI
server is `Exited (1)`, repeatedly restarting, or stuck in `starting`, debug
that server first. Opening firewall ports cannot recover a failed server start.

From the repository root, for rootless Podman Compose:

```bash
SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 pki-server
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 nginx
```

For Docker Compose:

```bash
SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 pki-server
docker compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml logs --tail=80 nginx
```

For a direct engine, run `podman logs --tail 80 pki-server` or
`docker logs --tail 80 pki-server`. If nginx has never started, its logs may be
empty. A repeatedly restarting server can be stopped with the selected
provider's `stop pki-server` command while its configuration is inspected.
Keep all persistent data and configuration intact.

## Server configuration is invalid

A fatal validation failure occurs before server startup. Older published images
report only `Server configuration is invalid`; corrected versions report a more
specific diagnostic. Common inputs to check are file access, JSON format, the
schema version, invalid properties and the commitment to the actual approval
policy. These are configuration validation problems. A wrong mount or filesystem
security policy can also deny access to an otherwise correct file.

Run the following one-off check in the rootless Podman Compose deployment. It
uses the same mounts and server UID as the normal container but bypasses the
entrypoint. It checks accessibility and does not initialize the realm.

```bash
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml \
  run --rm --no-deps --entrypoint /bin/sh pki-server -ec '
    id
    ls -l /etc/zeroecho/server-config.json
    test -r /etc/zeroecho/server-config.json || { echo UNREADABLE; exit 1; }
    echo READABLE
    /opt/zeroecho/server/bin/zeroecho-pki-server --validate-config --config /etc/zeroecho/server-config.json
  '
```

Use the equivalent `docker compose` command for Docker Compose. Check the
actual `ZEROECHO_SERVER_CONFIG_FILE` setting privately, without printing secret
assignments. The example uses `/srv/zeroecho/config/server-config.json`. The
configuration file must be a readable JSON regular file, and the matching image
must accept its schema. The command above does not start TLS listeners or modify
persistent realm state.

If the running image predates the improved diagnostics, build the server
distribution from the corrected checkout with Java 25. Mount only that temporary
distribution over the packaged server in a one-off validation container. This
uses the original configuration mounts and server UID without replacing the
installed container or initializing the realm:

```bash
./gradlew :pki-server:installDist
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml \
  run --rm --no-deps \
  -v "$PWD/pki-server/build/install/zeroecho-pki-server:/opt/zeroecho/server:ro,z" \
  --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
  pki-server --validate-config --config /etc/zeroecho/server-config.json
```

For Docker Compose use its corresponding `run` command. The source checkout
must use the same compatible server configuration schema as the deployment.
The `,z` option applies only to the generated build distribution. Use the next
published matching image pair for regular operation.

If validation fails on a readable file, diagnose the reported field or reason.
A reference installation with the two initial administrators uses both
`bootstrap-admin` and `bootstrap-approver` as eligible approvers. For exactly
the sample `high-risk` policy from [site preparation](container-site-preparation.md#3-generate-the-canonical-server-configuration),
the approval commitment is the SHA-256 of:

```bash
printf '%s' 'high-risk|1|bootstrap-admin,bootstrap-approver||true|3600|true' | sha256sum
```

If the policy has different values, follow the configuration reference and use
the commitment calculated for that policy. Do not copy the example commitment
into an existing realm or silently replace its approval or authorization
configuration. Likewise, the server and bootstrap store must both target
`/var/lib/zeroecho/store-container/store`; server TLS paths must use
`/var/lib/zeroecho/tls/` for the supplied Compose stack.

### Rootless UID access and SELinux

For default rootless Podman with the example host paths, use:

```bash
podman unshare stat -c '%u:%g %a %n' /srv/zeroecho/config/server-config.json \
  /srv/zeroecho/tls/health/health-client-key.pem /srv/zeroecho/store-container
getenforce
ls -Zd /srv/zeroecho/config /srv/zeroecho/tls /srv/zeroecho/store-container
```

The server UID/GID is 10001:10001 in the namespace. Check the actual mapped
ownership and permissions against the selected recipe. With SELinux enforcing,
review recent denied operations with host administrator privileges:

```bash
sudo ausearch -m AVC,USER_AVC -ts recent
```

A file may have correct numeric ownership and still be denied by SELinux. The
persistent bind mount suffix `,z` handles the state paths in Compose. The
long-form read-only configuration/TLS mounts use `bind.selinux: z`. Preserve SELinux
policy and correctly label only dedicated deployment paths.

### Repair denied server-configuration access

If the validator reports `Permission denied reading configuration file:
/etc/zeroecho/server-config.json`, stop the restarting server. For the default
rootless Podman mapping and the dedicated `/srv/zeroecho` layout, restore the
mapped ownership and private permissions of the server's configuration and TLS
inputs. These commands apply only to the dedicated server input directories;
they do not change the store, keyring, nginx TLS ownership or administrator keys.
Run as the service account that owns the Podman containers.

```bash
BASE=/srv/zeroecho
SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml stop pki-server

podman unshare chown -R 10001:10001 \
  "$BASE/config" "$BASE/tls/server" "$BASE/tls/health"
podman unshare chown 10001:0 "$BASE/config"
podman unshare chmod 710 "$BASE/config"
podman unshare find "$BASE/config/profiles" "$BASE/tls/server" "$BASE/tls/health" \
  -type d -exec chmod 700 {} +
podman unshare find "$BASE/config" "$BASE/tls/server" "$BASE/tls/health" \
  -type f -exec chmod 600 {} +
```

On an SELinux enforcing host, Compose applies shared SELinux labels to
the dedicated read-only binds when creating the containers. Ensure that
the private settings file contains `ZEROECHO_SELINUX_SUFFIX=,z` for the
persistent state mounts. Use a Compose provider supporting `bind.selinux`.
If a namespace ownership command fails with permission denied, inspect the
host ownership and the actual UID/GID mapping before retrying.

Run the one-off validation again as the actual server user:

```bash
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml \
  run --rm --no-deps --entrypoint /opt/zeroecho/server/bin/zeroecho-pki-server \
  pki-server --validate-config --config /etc/zeroecho/server-config.json
```

Once it prints `configuration valid`, complete the preflight or offline
initialization required by the installation type, then start the server and
wait for it to become healthy before starting nginx.

If the mounted file is readable but JSON syntax is suspect, parse it through the
same rootless namespace (the ordinary host user can lack read access after
mapped ownership is applied):

```bash
podman unshare python3 -m json.tool /srv/zeroecho/config/server-config.json >/dev/null
```

This checks JSON syntax only. Make any required configuration edit while the
server is stopped, retain a private backup, and recheck mapped ownership and the
SELinux label after the editor replaces or rewrites a file. Then repeat the
one-off server validator.

If the server reports a missing/unreadable file, fix that specific path or label
before retrying. Do not use blanket recursive chmod, remove the persistent store,
reinitialize signing keys, or disable mTLS to make the container start.

## Profile bootstrap fails before the server starts

If the log contains `configuration valid` followed by `Profile bootstrap failed`,
the server JSON was accepted but startup profile initialization failed. Inspect
the bootstrap phase and failure reason. New images identify whether the failure
occurred while reading the configuration, opening the local store or audit sink,
processing a named profile, or closing the session. Failed profile operations
include the stable operation name and classification/code.

For default rootless Podman, verify the state-mount ownership, then check whether
the input directories and TLS files actually exist:

```bash
BASE=/srv/zeroecho
podman unshare stat -c '%u:%g %a %n' "$BASE"/{store-container,keyring,artifacts,audit,config/profiles,tls/health}
podman unshare ls -la "$BASE"/{store-container,keyring,artifacts,audit}
podman unshare ls -la "$BASE"/tls/{server,health,edge,upstream,admin-trust}
```

The server runs as mapped UID/GID `10001:10001`; directories owned by mapped
`0:0` with mode `0700` are inaccessible to it. On a fresh site whose state-mount
directories have not been correctly assigned, set the owner of the mount roots:

```bash
podman unshare chown 10001:10001 "$BASE"/{store-container,keyring,artifacts,audit}
```

If there is existing PKI data under these roots, verify its mapping and backup
before changing ownership recursively. The local store must be exclusively
available to the profile bootstrap. A `STORE_ALREADY_OPEN` diagnostic means
another process holds its writer lock; stop that owner cleanly before retrying.
Inspect persisted profiles after a partial operation failure.

An empty `tls/health` directory causes the readiness probe to fail even after the
server starts. The health directory must contain the client PEM certificate,
its private key, and the CA PEM used to verify the server certificate. If the
server, edge, upstream and administrator trust directories are also empty, site
provisioning has not been completed. Do not use placeholder certificates or
disable readiness checking. Provision the complete matching TLS identities and
realm configuration using [manual site preparation](container-site-preparation.md).
If an incomplete fresh attempt has already created a store or audit records,
preserve the entire directory and its settings before choosing a new, empty site.
An existing initialized realm must instead retain its original trust anchors and
keyring and use the documented recovery procedures.

## The server is running but remains unhealthy

The internal readiness health check uses HTTPS with a dedicated client
certificate. It verifies both the server listener and the CA chain. View the
health results for the actual server container name listed in `ps`. For example:

```bash
podman inspect --format '{{json .State.Health}}' zeroecho-pki_pki-server_1
podman healthcheck run zeroecho-pki_pki-server_1
```

For Docker, use `docker inspect --format '{{json .State.Health}}'` with the
actual server container name. When the container is running, execute the same
health probe directly inside it:

```bash
podman exec zeroecho-pki_pki-server_1 curl -fsS --max-time 4 \
  --cert /etc/zeroecho/health/health-client.pem \
  --key /etc/zeroecho/health/health-client-key.pem \
  --cacert /etc/zeroecho/health/health-ca.pem https://127.0.0.1:8443/health/ready
```

Use the selected engine and actual container name. The listener certificate
needs the `127.0.0.1` IP SAN, the health certificate must be trusted by the
listener, and the server's own certificate must chain to `health-ca.pem`.
Investigate readiness or TLS failure without weakening the probe.

## The server is healthy, but nginx is not reachable

After correcting the server and obtaining healthy status, start the edge using
the selected recipe. For rootless Podman Compose:

```bash
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
podman-compose --env-file "$SETTINGS" -f deploy/compose/docker-compose.yml ps
ip -4 addr show
ss -ltn | grep -E ':8443|:8080'
```

Adjust the port numbers for the actual settings. If nginx itself exits, inspect
its logs for TLS file access, certificate/key mismatch, upstream DNS or port
binding errors. Confirm that `NGINX_PUBLISH_ADDRESS` is a real host IPv4 address
and no other process is binding the ports. A host listen socket and successful
local TLS test with real administrator PEM credentials establish the local path;
if only remote access fails, inspect routing and firewall rules for the chosen
address and ports. Use the site hostname and trusted edge CA for the request.
A failed mTLS request without an administrator certificate is expected.
