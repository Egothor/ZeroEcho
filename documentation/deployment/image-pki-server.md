# ZeroEcho PKI Server container image

The ZeroEcho administrative PKI HTTPS server and deployment CLI run on Java 25.
The published image is `ghcr.io/egothor/zeroecho-pki-server` for Linux amd64.
Deploy it with the matching [web console image](image-nginx.md). The reference
stack keeps the administrative listener on a private container network.

- [Package and available tags](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-server)
- [Complete deployment procedures](containers.md)
- [Server configuration](configuration.md)

## Install

Choose an available version or immutable digest, and obtain its matching source
checkout. Follow [site preparation](container-site-preparation.md), then the
complete procedure for [Podman Compose](containers-podman-compose.md),
[Docker Compose](containers-docker-compose.md), [Podman](containers-podman.md)
or [Docker](containers-docker.md). The installation provisions TLS identities,
initializes a fresh realm offline, and starts the server before the console.
Reuse the existing realm settings for an initialized instance.

Set `ZEROECHO_PKI_SERVER_IMAGE=ghcr.io/egothor/zeroecho-pki-server:<tag>`
in the private Compose settings file (`deploy/compose/compose-settings.example`
is the template). The supplied Compose file maps the following inputs.

| Container path | Access | Purpose |
| --- | --- | --- |
| `/etc/zeroecho/server-config.json` | Read-only file | Versioned server configuration |
| `/etc/zeroecho/profile-bootstrap.json` | Read-only file | Local profile initialization configuration |
| `/etc/zeroecho/profiles` | Read-only directory | Certificate profile JSON documents |
| `/var/lib/zeroecho/tls` | Read-only directory | Server identity and Java trust stores |
| `/etc/zeroecho/health` | Read-only directory | Health client certificate, key and CA |
| `/var/lib/zeroecho/store-container` | Persistent writable | Realm store in its `store` child |
| `/var/lib/zeroecho/keyring` | Persistent writable | Signing keys |
| `/var/lib/zeroecho/artifacts` | Persistent writable | Publication artifacts |
| `/var/lib/zeroecho/audit` | Persistent writable | Audit records |

The runtime UID/GID is 10001:10001 in the published image. Prepare bind-mount
ownership in the selected engine's user namespace. The reference Compose file
supports SELinux relabeling on dedicated mounts. The working directory is
`/var/lib/zeroecho`. Port 8443 serves the administrative mTLS listener.

## Runtime environment

The configuration references these four password variables. Supply them through
the private settings file or an appropriately protected runtime environment.

| Variable | Purpose |
| --- | --- |
| `ZEROECHO_KEYRING_PASSWORD` | Signing keyring password |
| `ZEROECHO_TLS_KEYSTORE_PASSWORD` | Server TLS identity password |
| `ZEROECHO_PROXY_TRUSTSTORE_PASSWORD` | Transport client trust store password |
| `ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD` | Administrator trust store password |

| Variable | Default |
| --- | --- |
| `ZEROECHO_SERVER_CONFIG` | `/etc/zeroecho/server-config.json` |
| `ZEROECHO_PROFILE_BOOTSTRAP_CONFIG` | `/etc/zeroecho/profile-bootstrap.json` |
| `ZEROECHO_PROFILES_DIR` | `/etc/zeroecho/profiles` |
| `ZEROECHO_PROFILE_RECONCILE` | `on` (register absent profiles); `off` disables seeding |
| `ZEROECHO_STORE_DIR` | `/var/lib/zeroecho/store-container/store` |
| `ZEROECHO_AUDIT_DIR` | `/var/lib/zeroecho/audit` |
| `ZEROECHO_ADMIN_PORT` | `8443` (health probe target) |
| `ZEROECHO_HEALTH_CLIENT_CERT` | `/etc/zeroecho/health/health-client.pem` |
| `ZEROECHO_HEALTH_CLIENT_KEY` | `/etc/zeroecho/health/health-client-key.pem` |
| `ZEROECHO_HEALTH_CA` | `/etc/zeroecho/health/health-ca.pem` |
| `ZEROECHO_BACKUP_TRANSFER_CONFIG` | Unset; optional backup transfer configuration path |
| `ZEROECHO_ENROLLMENT_CONFIG` | Unset; optional enrollment configuration path |

Keep the mounted JSON paths and listener ports consistent with these settings.
The entrypoint validates configuration, reconciles absent profiles, and starts
the server. The health check probes `/health/ready` using mutual TLS. See
[startup troubleshooting](containers-troubleshooting.md) for diagnostic commands.

## Read the bundled reference

Using the exact locally available image reference as `SERVER_IMAGE`:

```bash
podman run --rm --pull=never --entrypoint cat "$SERVER_IMAGE" /usr/share/doc/zeroecho/README.md
```

The same command works with Docker. The OCI documentation label links to the
reference at the published source revision. Binary license terms are bundled
at `/opt/zeroecho/LICENSE-binary.txt`.

This product includes software developed by the Egothor project.
