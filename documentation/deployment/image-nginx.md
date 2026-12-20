# ZeroEcho PKI Web Console container image

The ZeroEcho administration console and nginx edge serve the SPA, authenticate
administrator client certificates, and forward verified client identities to
the server over mutual TLS. The published image is
`ghcr.io/egothor/zeroecho-pki-nginx` for Linux amd64. Use the matching
[PKI server image](image-pki-server.md).

- [Package and available tags](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-nginx)
- [Complete deployment procedures](containers.md)
- [TLS and server configuration](configuration.md)

## Install

Obtain the matching release checkout and follow [site preparation](container-site-preparation.md).
Select [Podman Compose](containers-podman-compose.md),
[Docker Compose](containers-docker-compose.md), [Podman](containers-podman.md)
or [Docker](containers-docker.md). Start the edge once the server is healthy.

Set `ZEROECHO_PKI_NGINX_IMAGE=ghcr.io/egothor/zeroecho-pki-nginx:<tag>`
in the private Compose settings file. The supplied Compose stack publishes
only the edge and mounts three dedicated private directories.

| Container path (read-only) | Required files |
| --- | --- |
| `/etc/nginx/tls/edge` | `edge.crt`, `edge.key` |
| `/etc/nginx/tls/admin-trust` | `admin-ca-bundle.pem` |
| `/etc/nginx/tls/upstream` | `proxy-client.crt`, `proxy-client.key`, `pki-server-ca.pem` |

The nginx master runs as container UID 0 to bind ports and read its keys.
Workers run as nginx. With rootless Podman, container UID 0 maps to the
ordinary service account. Published container ports are 80 (HTTP redirect)
and 8443 (HTTPS with mandatory client certificates).

## Runtime environment

| Variable | Image default | Purpose |
| --- | --- | --- |
| `NGINX_SERVER_NAME` | `pki.example.com` | Public hostname, matching the edge TLS certificate |
| `NGINX_HTTPS_PORT` | `8443` | Internal HTTPS listener |
| `NGINX_PUBLIC_HTTPS_PORT` | `443` | External HTTPS port used in redirects |
| `PKI_UPSTREAM` | `pki-server:8443` | Private server host and port |
| `PKI_PROXY_SSL_NAME` | `zeroecho-admin` | Expected server TLS name |
| `PKI_PUBLIC_UPSTREAM` | `127.0.0.1:9` | Optional public repository upstream; disabled by default |

For Compose, set `NGINX_PUBLISH_ADDRESS`, `NGINX_PUBLISH_HTTPS` and
`NGINX_PUBLISH_HTTP` in the settings file to the actual host interface and
port numbers (defaults 0.0.0.0, 8443 and 8080). Compose sets the HTTPS redirect
port from the selected published port. Supply the certificate identities
and trust anchors before starting the container.

The image health check tests the private nginx loopback endpoint. Verify the
public mTLS path to the server's `/health/ready` endpoint as described in
the selected deployment procedure. See
[startup troubleshooting](containers-troubleshooting.md) for failure diagnosis.

## Read the bundled reference

Using the exact locally available image reference as `NGINX_IMAGE`:

```bash
podman run --rm --pull=never --entrypoint cat "$NGINX_IMAGE" /usr/share/doc/zeroecho/README.md
```

The same command works with Docker. The OCI documentation label links to the
reference at the published source revision. Binary license terms are bundled
at `/usr/share/licenses/zeroecho/LICENSE-binary.txt`.

This product includes software developed by the Egothor project.
