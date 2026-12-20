# PKI CLI container for scripts and CI

The `ghcr.io/egothor/zeroecho-pki-cli` image performs one ZeroEcho command per
invocation and then exits. It provides a local certificate authority, applicant
key and PKCS#10 request generation, certificate issuance and export, as well as
the complete [ZeroEcho command-line interface](../reference/cli-reference.md).
The image includes Java 25, the native ZeroEcho application distribution and
the deployment certificate profiles. It has no service port or background process.
Key generation, request signing and certificate issuance use ZeroEcho.

The image is distributed for Linux amd64 with the same version tags as the
[PKI server](image-pki-server.md) and [nginx console](image-nginx.md). The
[GHCR package](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-cli)
lists published versions. The existing [image publication workflow](../developer/releases.md)
builds and checks all three images before GHCR publication, including releases
enabled by `ZEROECHO_PUBLISH_RELEASE_IMAGES`.

## 1. Prepare directories, image and secrets

Run the required steps 1–4 in one Bash session as an ordinary user.
Use a Linux amd64 host, local Docker or rootless Podman, and a private local
POSIX filesystem for the state and output. Check your selected engine with
`docker info` or `podman info` before proceeding. Choose an available
[GHCR image version](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-cli)
or immutable digest and a fresh dedicated directory. Stop and inspect the
output of any command that fails; initialization is a one-time operation.

```bash
read -r -p 'Full image reference (e.g. ghcr.io/egothor/zeroecho-pki-cli:1.2.3): ' IMAGE
: "${IMAGE:?Select a published tag, digest or local image reference}"
BASE="$HOME/.local/share/zeroecho/internal-ca"
umask 077
mkdir -p "$(dirname "$BASE")"
if [ -e "$BASE" ] || [ -L "$BASE" ]; then
  echo "Choose a fresh CA directory, or use the existing CA workflow." >&2
  exit 1
fi
mkdir -m 700 "$BASE"
mkdir -m 700 "$BASE/state" "$BASE/out"

read -r -s -p 'CA keyring password: ' ZEROECHO_KEYRING_PASSWORD
printf '\n'
export ZEROECHO_KEYRING_PASSWORD
read -r -s -p 'Applicant key export password: ' ZEROECHO_CSR_PASSWORD
printf '\n'
export ZEROECHO_CSR_PASSWORD
```

If `BASE` already exists, choose another dedicated directory for this fresh
example. For continuing an existing CA, follow the later section on using the
retained state. Keep both directories outside any container build context.
A digest reference has the form
`ghcr.io/egothor/zeroecho-pki-cli@sha256:...`, using the actual published digest.

The applicant export password needs at least 16 characters, including a
non-numeric character. Use strong distinct passwords from a secret manager in CI.
Retain the keyring password with any backup of the encrypted CA state.

Choose **one** of the following engine blocks and keep its function for the rest of the guide.

### Docker

If the GHCR package is private, authenticate first with `docker login ghcr.io`
using a GitHub username and a token with package read permission.

For ordinary rootful Docker, use the caller's numeric identity so the files
on the bind mounts belong to that user. Rootless Docker maps container UID 0
to the calling host account; select `0:0` in that namespace. If an administrator
has enabled rootful Docker user-namespace remapping, use rootless Podman for
this user-owned directory example. The helper function maps the two directories
to stable container paths.

```bash
ENGINE=docker
DOCKER_SECURITY=$(docker info --format '{{json .SecurityOptions}}') || exit 1
USER_ARGS=(--user "$(id -u):$(id -g)")
case "$DOCKER_SECURITY" in
  *rootless*) USER_ARGS=(--user 0:0) ;;
  *userns*) echo "Use rootless Podman for this example with userns remapping." >&2; exit 1 ;;
esac
VOLUME_LABEL=
if command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then VOLUME_LABEL=:z; fi
docker pull "$IMAGE"
ze() {
  docker run --rm --pull=never "${USER_ARGS[@]}" \
    -e ZEROECHO_KEYRING_PASSWORD -e ZEROECHO_CSR_PASSWORD \
    -v "$BASE/state:/var/lib/zeroecho$VOLUME_LABEL" -v "$BASE/out:/work$VOLUME_LABEL" \
    "$IMAGE" "$@"
}
```

The preceding label check adds shared relabeling on an SELinux host.

### Rootless Podman

Select this function in place of the Docker function on a rootless Podman host.
If the GHCR package is private, authenticate with `podman login ghcr.io` first.
The `keep-id` namespace maps the calling user to the same numeric container
identity.

```bash
ENGINE=podman
podman info
USER_ARGS=(--userns=keep-id --user "$(id -u):$(id -g)")
VOLUME_LABEL=
if command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then VOLUME_LABEL=:z; fi
podman pull "$IMAGE"
ze() {
  podman run --rm --pull=never "${USER_ARGS[@]}" \
    -e ZEROECHO_KEYRING_PASSWORD -e ZEROECHO_CSR_PASSWORD \
    -v "$BASE/state:/var/lib/zeroecho$VOLUME_LABEL" -v "$BASE/out:/work$VOLUME_LABEL" \
    "$IMAGE" "$@"
}
```

The image has a non-root default UID/GID 10001:10001, like the server image.
The commands above select the identity mapped to your host account. The selected
identity must be able to write the mounted directories. No host ownership change is needed
for these user-owned directories. For offline use, select an existing local tag
and skip the pull. Use the same image reference for all steps. Check that the selected
function can run the packaged CLI before creating the CA:

```bash
ze --help
```

## 2. Create the certificate authority

Create a root CA once in an empty state directory. The operation generates a
managed signing key inside the encrypted ZeroEcho keyring, registers and
activates a root profile and the supplied leaf profiles, issues the root
certificate and writes its public outputs. Keep the emitted JSON to obtain
the authority and credential IDs.

```bash
ze ca-create \
  --subject 'CN=Example Internal Root CA' \
  --algorithm p384 \
  --validity PT87600H \
  --path-length 1 \
  --output-dir /work/root
```

The available managed CA key choices are:

| Choice | Managed signing keys |
| --- | --- |
| `rsa4096` | RSA 4096 and SHA-384 |
| `p384` | ECDSA P-384 and SHA-384 |
| `mldsa87` | ML-DSA-87 |
| `hybrid` | ECDSA P-384 and independent ML-DSA-87 alternative key in an AltSignature CA certificate |

The root certificate is saved as `$BASE/out/root/certificate.pem` and
`certificate.der`. The CA credential and authority IDs, configuration path
and operation journal are available in the JSON response and the durable
`$BASE/state/ca.json` manifest. The private key remains in the CA keyring.

The optional `--profile-file /work/my-root.json` selects your own versioned
ROOT_CA profile; its algorithm policy must permit the chosen managed key.
`--validity` overrides the root profile maximum validity (ISO-8601 duration),
and `--path-length` overrides its path length constraint.

## 3. Generate an applicant CSR

The applicant only requires its output mount and the applicant export password.
The default key and signature selection is ECDSA P-384 with SHA-384.
Supply the subject distinguished name and the subject alternative names
required by the intended certificate profile.

```bash
ze csr-create \
  --subject 'CN=api.internal.example' \
  --dns api.internal.example \
  --dns api \
  --output-dir /work/api-request
```

The output contains:

| File | Meaning |
| --- | --- |
| `private-key.pem` | Encrypted PKCS#8 private key, mode 0600 |
| `request.der` | Binary PKCS#10 CSR |
| `request.pem` | PEM PKCS#10 CSR |

The output directory must be new. It is created with mode 0700, and the key
is retained by the applicant. The issuer requires only the CSR to issue its
certificate. Separate the applicant and CA mounts when distinct actors own
their keys. Use `--dns`, `--ip`, `--email`, and `--uri` repeatedly for multiple
SANs. DNS and IP values must be valid literal names or addresses accepted by
ZeroEcho. The configured certificate profile still validates the subject and SANs.

## 4. Issue and export a certificate

Issue a certificate from the newly created CA. The issuing CA ID defaults to
the saved CA manifest; use `--issuer-ca-id` to select another authority in the
same realm. Accept existing DER or PEM CSRs generated by ZeroEcho or another
compatible applicant.

```bash
ze issue --csr /work/api-request/request.der \
  --profile server-tls --output-dir /work/api-certificate > "$BASE/out/api-issue.json"
cat "$BASE/out/api-issue.json"
```

The command imports and validates the CSR, invokes the synchronous PKI
issuance operation once, and publishes the certificate using the configured
filesystem publisher. The public certificate is exported in PEM and DER.
The JSON response includes the request ID, credential ID and receipt directory.
It is safe to keep the public certificate and CA certificate separate from
the keyring.

Verify and retain the result of the main installation sequence:

```bash
test -s "$BASE/out/root/certificate.pem"
test -s "$BASE/out/api-certificate/certificate.pem"
test -s "$BASE/out/api-request/private-key.pem"
ls -l "$BASE/out/root/certificate.pem" "$BASE/out/api-certificate/certificate.pem"
```

The root certificate is the trust anchor for this internal CA. Configure the
consuming system with that root, the issued leaf certificate and the matching
encrypted applicant private key. Use the applicant export password when the
consuming service loads its private key. The four required steps are complete.

## Optional algorithm and profile examples

### Discover and select cryptographic parameters

Discover the available exact applicant algorithms, signature choices and
parameter constraints on the same image version:

```bash
ze capabilities
```

Example RSA applicant request with explicitly selected parameters:

```bash
ze csr-create --algorithm RSA --signature SHA384WITHRSA \
  --parameters-json '{"bits":4096,"publicExponent":65537}' \
  --subject 'CN=worker.internal.example' --dns worker.internal.example \
  --output-dir /work/worker-request
```

Example post-quantum applicant request:

```bash
ze csr-create --algorithm ML-DSA-87 --signature ML-DSA-87 \
  --parameters-json '{}' \
  --subject 'CN=pqc.internal.example' --dns pqc.internal.example \
  --output-dir /work/pqc-request
```

The capability catalog also exposes supported SLH-DSA and other signature
choices; select valid parameters and a compatible active issuance profile.
A request can be generated without any CA state by running the same command
with only `-e ZEROECHO_CSR_PASSWORD` and the output bind mount. The encrypted
private key export is performed after signing so stateful key export retains
the correct advanced signing state.

Issue the additional RSA and post-quantum requests with their corresponding
profiles, if you ran those optional generation commands above:

```bash
ze issue --csr /work/worker-request/request.der \
  --profile server-tls --output-dir /work/worker-certificate
ze issue --csr /work/pqc-request/request.der \
  --profile server-tls-pqc --output-dir /work/pqc-certificate
```

The initialized realm contains `server-tls`, `vpn-server`, and `vpn-client`
from the deployment; `server-tls-pqc`, `vpn-server-pqc`, and `vpn-client-pqc`
permit ML-DSA and SLH-DSA applicant keys.

### Create an independent PQC or hybrid CA

For a fully post-quantum chain, run the following in a subshell with a fresh
**separate** state directory. Set `ALGORITHM=hybrid` instead to create a
dual-signature AltSignature root with an ECDSA and ML-DSA-87 key.

```bash
(
  set -e
  ALGORITHM=mldsa87
  BASE="$HOME/.local/share/zeroecho/internal-ca-$ALGORITHM"
  mkdir -m 700 "$BASE"
  mkdir -m 700 "$BASE/state" "$BASE/out"
  ze ca-create --subject "CN=Example $ALGORITHM Root CA" --algorithm "$ALGORITHM" --output-dir /work/root
  ze csr-create --algorithm ML-DSA-87 --subject 'CN=pqc.internal.example' --dns pqc.internal.example --output-dir /work/request
  ze issue --csr /work/request/request.der --profile server-tls-pqc --output-dir /work/certificate
)
```

Ordinary leaf issuance uses the active leaf profile and one issuer signature.
A request-sourced dual-key AltSignature leaf requires the existing hybrid SDK
dual proof. For twin hierarchies, run the classical and PQC CA procedures with
separate state directories and independently issue both credentials.

### Create a custom leaf profile

Extract a shipped profile from the same image to a new host file, and edit that
copy. Give it the identifier `company-tls`, version 1 and the policy appropriate
to the requested certificate. For the following example retain the ECDSA key
family and DNS SAN support.

```bash
if [ -e "$BASE/out/company-tls.json" ]; then
  echo "Choose a new profile file name" >&2
  exit 1
fi
"$ENGINE" run --rm --pull=never --entrypoint cat "$IMAGE" /usr/share/zeroecho/profiles/server-tls.json > "$BASE/out/company-tls.json"
${EDITOR:-vi} "$BASE/out/company-tls.json"
ze pki profile.register --profile-file /work/company-tls.json --output json
ze pki profile.activate --profile-id company-tls --profile-version 1 --output json
ze csr-create --subject 'CN=company.internal.example' --dns company.internal.example --output-dir /work/company-request
ze issue --csr /work/company-request/request.der \
  --profile company-tls --output-dir /work/company-certificate
```

## Continue using the same CA

The image also exposes the complete ZeroEcho launcher. Local `pki` invocations
without `--config` or `--url` select the previously prepared local configuration. Serialize all commands that use
the same local PKI state; the convenience commands and the automatically
configured local PKI invocations share an advisory state lock.
Results are written to stdout as documented in the
[PKI CLI reference](../reference/pki-cli.md).

```bash
ze pki ca.list --limit 50 --output json
ze pki credential.list --limit 50 --output json
ze pki credential.inspect --credential-id YOUR_CREDENTIAL_ID --output json
ze pki credential.revoke --credential-id YOUR_CREDENTIAL_ID \
  --reason KEY_COMPROMISE --justification incident-123 --output json
ze pki status.generate --issuer-ca-id YOUR_AUTHORITY_ID --type CRL --format-id x509 --output json
ze export --credential-id YOUR_CREDENTIAL_ID --output-dir /work/retained-certificate
```

For the inspection and optional mutation examples, replace the example IDs
with the IDs in your own retained JSON receipts. Revocation is permanent; run
it only for a credential you intend to revoke.
`export` exports an already retained credential without repeating issuance.
The available native operation arguments can be discovered with
`ze pki <operation> --help`. Other ZeroEcho commands are available too,
for example `ze ksm --help`, `ze guard --help`, and `ze stegano --help`.
The same image can operate on independent user-owned files with the CA state
mount omitted. For example, choose an independent keyring password and create
an AES key in a separate keyring on the output mount:

```bash
(
  read -r -s -p 'Independent user keyring password: ' ZEROECHO_KEYRING_PASSWORD
  printf '\n'
  export ZEROECHO_KEYRING_PASSWORD
  "$ENGINE" run --rm --pull=never "${USER_ARGS[@]}" \
    -e ZEROECHO_KEYRING_PASSWORD -v "$BASE/out:/work$VOLUME_LABEL" "$IMAGE" \
    ksm generate --alg AES --alias app-key --keystore /work/user-keys.zek \
    --keystore-password-env ZEROECHO_KEYRING_PASSWORD
)
```

The password in this subshell protects the independent user keyring; the CA
keyring password in the parent session remains available for CA operations.

## Advanced: reuse an existing server installation

The CLI shares the server image's storage layout and keyring password name.
For a writable local session against an existing realm, stop the server first
and preserve exclusive ownership of the store. A remote
`pki --url ...` invocation uses the published HTTPS interface without mounting
the server's private state.

The following optional example inspects an existing rootless Podman Compose
installation under the deployment service account. Run from its matching
checkout, select a matching CLI image as `IMAGE`, and use the original settings
file. This read-only inventory session uses a schema-version-1 CLI configuration
with the actual store and audit mounts. The server configuration remains in its
version-8 schema.

```bash
DEPLOYMENT_SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
SITE_VARS=$(python3 deploy/prepare_compose_site.py --settings "$DEPLOYMENT_SETTINGS" --print-runtime-settings) || exit 1
eval "$SITE_VARS"
podman-compose --env-file "$DEPLOYMENT_SETTINGS" -f deploy/compose/docker-compose.yml stop nginx pki-server
LOCAL_CONFIG=$(mktemp "$(dirname "$DEPLOYMENT_SETTINGS")/inspect-cli.XXXXXX")
cat > "$LOCAL_CONFIG" <<'JSON'
{
  "version": 1,
  "mode": "local",
  "operatorId": "local-inspection",
  "store": {"provider": "fs", "properties": {"root": "/var/lib/zeroecho/store-container/store"}},
  "audit": {"provider": "file", "properties": {"root": "/var/lib/zeroecho/audit"}},
  "publishers": [],
  "bindingProviders": []
}
JSON
podman unshare chown 10001:10001 "$LOCAL_CONFIG"
podman run --rm --pull=never --user 10001:10001 \
  -v "$ZEROECHO_STORE_SOURCE:/var/lib/zeroecho/store-container:rw$ZEROECHO_SELINUX_SUFFIX" \
  -v "$ZEROECHO_AUDIT_SOURCE:/var/lib/zeroecho/audit:rw$ZEROECHO_SELINUX_SUFFIX" \
  -v "$LOCAL_CONFIG:/etc/zeroecho/local-cli.json:ro$ZEROECHO_SELINUX_SUFFIX" \
  "$IMAGE" pki ca.list --config /etc/zeroecho/local-cli.json --limit 50 --output json
rm -f -- "$LOCAL_CONFIG"
```

The example intentionally uses the server's mapped UID for server-owned data.
For operator signing operations, construct an explicit matching
[local signing configuration](../reference/pki-cli.md#local-configuration) and
supply the same keyring and password environment. Use the actual persistent
mounts in the selected engine. Start the server again using the original
Compose settings:

```bash
podman-compose --env-file "$DEPLOYMENT_SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never pki-server
podman-compose --env-file "$DEPLOYMENT_SETTINGS" -f deploy/compose/docker-compose.yml ps
# Once the server is healthy:
timeout 60s podman-compose --env-file "$DEPLOYMENT_SETTINGS" -f deploy/compose/docker-compose.yml up -d --no-build --pull never nginx
podman-compose --env-file "$DEPLOYMENT_SETTINGS" -f deploy/compose/docker-compose.yml ps
```

## Settings reference

Command-line arguments override corresponding environment defaults. Pass
selected variables to the image with the engine's `-e` or private
`--env-file` option. For example, the following performs the root creation
using environment parameters instead of arguments, against an independently
prepared empty state directory:

```bash
(
  set -e
  NEW_BASE="$HOME/.local/share/zeroecho/automation-pqc-ca"
  mkdir -m 700 "$NEW_BASE"
  mkdir -m 700 "$NEW_BASE/state" "$NEW_BASE/out"
  "$ENGINE" run --rm --pull=never "${USER_ARGS[@]}" \
    -e ZEROECHO_KEYRING_PASSWORD \
    -e ZEROECHO_CA_SUBJECT='CN=Automation PQC Root' \
    -e ZEROECHO_CA_ALGORITHM=mldsa87 \
    -e ZEROECHO_OUTPUT_DIR=/work/root \
    -v "$NEW_BASE/state:/var/lib/zeroecho$VOLUME_LABEL" \
    -v "$NEW_BASE/out:/work$VOLUME_LABEL" "$IMAGE" ca-create
)
```

Set `ZEROECHO_PKI_STATE_DIR` and path overrides consistently for every
invocation using that CA, including its configured filesystem publisher.
Password values are always provided through the environment.

| Setting | Default or meaning |
| --- | --- |
| `ZEROECHO_PKI_STATE_DIR` | `/var/lib/zeroecho`, dedicated local state |
| `ZEROECHO_PKI_CONFIG` | `$ZEROECHO_PKI_STATE_DIR/local-config.json` |
| `ZEROECHO_STORE_DIR` | State directory + `/store-container/store` |
| `ZEROECHO_KEYRING_DIR` | State directory + `/keyring` |
| `ZEROECHO_ARTIFACTS_DIR` | State directory + `/artifacts` |
| `ZEROECHO_AUDIT_DIR` | State directory + `/audit` |
| `ZEROECHO_PROFILES_DIR` | `/usr/share/zeroecho/profiles` |
| `ZEROECHO_KEYRING_PASSWORD` | Required for CA operations (same password name as the server) |
| `ZEROECHO_CSR_PASSWORD` | Required for encrypted applicant key export |
| `ZEROECHO_PKI_OPERATOR_ID` | `local-cli-operator`, local audit identity |
| `ZEROECHO_CA_SUBJECT`, `ZEROECHO_CA_ALGORITHM` | Required subject; default algorithm `rsa4096` |
| `ZEROECHO_CA_PROFILE_FILE`, `ZEROECHO_CA_VALIDITY`, `ZEROECHO_CA_PATH_LENGTH` | Optional root profile and overrides |
| `ZEROECHO_CSR_SUBJECT`, `ZEROECHO_CSR_ALGORITHM` | Subject and applicant capability (default ECDSA) |
| `ZEROECHO_CSR_SIGNATURE`, `ZEROECHO_CSR_PARAMETERS_JSON` | Exact signing choice and parameter object |
| `ZEROECHO_CSR_DNS`, `ZEROECHO_CSR_IP`, `ZEROECHO_CSR_EMAIL`, `ZEROECHO_CSR_URI` | Comma-separated SAN values |
| `ZEROECHO_CSR_FILE`, `ZEROECHO_CERT_PROFILE` | Issuance input and active profile (default server-tls) |
| `ZEROECHO_ISSUER_CA_ID`, `ZEROECHO_CREDENTIAL_ID` | Explicit CA or credential identity |
| `ZEROECHO_OUTPUT_DIR` | New output directory (CA default state + /ca-output) |

The image requires Linux/POSIX filesystems for private data, directory
synchronization and exclusive store locking. Keep the CA state directory
private and back it up with its keyring, configuration, audit and receipts.
A failed multi-operation command retains its private journal under
`operations/` in the state directory. Inspect the referenced JSON and stderr
files and the realm inventory before continuing. CA initialization refuses
an already initialized or nonempty realm; certificate issuance is never
automatically retried after an uncertain result.

## GitHub Actions example

The example uses a job-local container state and creates an internal service
certificate. Replace the image tag with a published version or immutable digest.
Store `CA_KEYRING_PASSWORD` and `APPLICANT_KEY_PASSWORD` in the consuming
repository's Settings → Secrets and variables → Actions. Create
`.github/workflows/issue-internal-certificate.yml` with the following content
and commit it to that project. In GitHub Actions, choose **Issue internal
certificate → Run workflow**.

```yaml
name: Issue internal certificate
on: workflow_dispatch
permissions:
  contents: read
  packages: read
jobs:
  certificate:
    runs-on: ubuntu-latest
    env:
      IMAGE: ghcr.io/egothor/zeroecho-pki-cli:1.2.3
    steps:
      - name: Authenticate to GHCR
        uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - name: Issue certificate
        shell: bash
        env:
          ZEROECHO_KEYRING_PASSWORD: ${{ secrets.CA_KEYRING_PASSWORD }}
          ZEROECHO_CSR_PASSWORD: ${{ secrets.APPLICANT_KEY_PASSWORD }}
        run: |
          umask 077
          mkdir -p "$RUNNER_TEMP/zeroecho/state" "$RUNNER_TEMP/zeroecho/out"
          docker pull "$IMAGE"
          ze() {
            docker run --rm --pull=never --user "$(id -u):$(id -g)" \
              -e ZEROECHO_KEYRING_PASSWORD -e ZEROECHO_CSR_PASSWORD \
              -v "$RUNNER_TEMP/zeroecho/state:/var/lib/zeroecho" \
              -v "$RUNNER_TEMP/zeroecho/out:/work" "$IMAGE" "$@"
          }
          ze ca-create --subject 'CN=Internal Automation CA' --algorithm p384 --output-dir /work/root
          ze csr-create --subject 'CN=service.internal.example' --dns service.internal.example --output-dir /work/request
          ze issue --csr /work/request/request.der --profile server-tls --output-dir /work/certificate
      - name: Publish public certificates
        uses: actions/upload-artifact@v4
        with:
          name: public-certificates
          path: |
            ${{ runner.temp }}/zeroecho/out/root/certificate.pem
            ${{ runner.temp }}/zeroecho/out/certificate/certificate.pem
```

For a private GHCR package, grant the consuming repository access in the
package's settings. For packages outside the permitted repositories, use an
appropriately scoped package-reading token stored as a secret in the login step.
For public packages the registry login step is optional.

The encrypted applicant key is retained in the job workspace for the subsequent
service deployment. Store it via the project's protected secret management
process. For a CA used across workflow runs, mount or restore its dedicated
persistent state securely, skip `ca-create`, and serialize jobs that use that CA.
The workflow artifact above contains only public certificates.

The image-specific guide is included inside the image as
`/usr/share/doc/zeroecho/README.md`. This product includes software developed by the Egothor project.
