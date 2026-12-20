# Container installation

For local certificate issuance, scripts and CI tasks, use the independent
[PKI CLI container](image-pki-cli.md). The remaining procedures deploy the
long-running PKI server and its web console.

## Choose one installation procedure

Each of the four manual guides below contains its entire procedure, from
host checks and version selection through browser login and restart.
The automated Podman installer has its own complete procedure.

| Method | When to use it |
| --- | --- |
| [Rootless Podman installer](rootless-podman.md) | Interactive installation with automatic mTLS, realm setup and user systemd services. |
| [Rootless Podman Compose](containers-podman-compose.md) | Rootless Podman using `podman-compose` with private settings and bind mounts. |
| [Docker Compose](containers-docker-compose.md) | Docker Compose, rootful or rootless, with private settings and bind mounts. |
| [Direct Podman commands](containers-podman.md) | Run the server and console directly with rootless Podman. |
| [Direct Docker commands](containers-docker.md) | Run the server and console directly with Docker. |
| [Kubernetes reference manifests](kubernetes.md) | Integration blueprint for cluster operators. |

## Create your installation settings

For all four manual Linux installation methods, the first configuration step is to copy
`deploy/compose/compose-settings.example` from the matching source checkout
to your private `$HOME/.config/zeroecho/compose-settings.conf` and fill it in.
Each of the four procedures above begins with the commands to create and edit
this file. See [Create the private settings file](container-site-preparation.md#1-create-the-private-settings-file)
for the required values, password fields and host path configuration.
The [settings template is also available on GitHub](https://github.com/Egothor/ZeroEcho/blob/main/deploy/compose/compose-settings.example).

The selected procedure includes site preparation, ownership, initialization and startup.
The supported baseline is a fresh empty v18 store or a verified compatible realm.
Review [earlier-deployment boundaries](operations.md#mount-layout-and-earlier-deployments)
before working with existing data.

For startup failures, see [Container troubleshooting](containers-troubleshooting.md).

Image-specific runtime references describe the supported mounts, variables,
ports and identities for the [PKI server](image-pki-server.md),
[nginx web console](image-nginx.md) and [standalone PKI CLI](image-pki-cli.md). Each published image contains its own
reference at `/usr/share/doc/zeroecho/README.md`.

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
summary or image revision metadata. Use the selected procedure to configure and
pull its matching image pair. Each manual procedure reads its own site settings;
the automated installer uses image references from the shell environment.

For immutable deployments, use the complete `ghcr.io/...@sha256:...` references
reported by the workflow in place of tags. Registry references select images at
installation time. Runtime paths, ports, credentials and policy are configured
independently of the image.

## Automated installation with rootless Podman

The [complete rootless installer guide](rootless-podman.md) includes the host
requirements, matching source checkout, image selection, interactive setup,
startup verification and browser login. Use that procedure when you want the
installer to provision the realm and user services.

## Build from source

From the repository root, build the local images you need with a compatible Docker or
Podman engine. Select the local image names in the environment or settings file.

```bash
ENGINE=docker                       # or podman
"$ENGINE" build -f deploy/pki-server/Dockerfile -t zeroecho/pki-server:latest .
"$ENGINE" build -f deploy/nginx/Dockerfile -t zeroecho/pki-nginx:latest .
"$ENGINE" build -f deploy/pki-cli/Dockerfile -t zeroecho/pki-cli:latest .
```

The Dockerfiles use Java 25 and the pinned Node toolchain. `ZEROECHO_BUILD_VERSION`
is an optional build argument identifying the Java build version. The `prebuilt`
targets accept the already generated install trees and frontend bundle as described
in [the deployment repository notes](https://github.com/Egothor/ZeroEcho/tree/main/deploy).
The runtime deployment uses the same mounts and settings as published images.
