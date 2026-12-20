# ZeroEcho

ZeroEcho is a Java 25 cryptography library and certificate-authority platform.
It includes a transport-neutral PKI backend, an HTTPS server, an administration
SPA, and a command-line client for local and remote operations.

## Container packages

| GHCR package | Image usage and configuration |
| --- | --- |
| [zeroecho-pki-server](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-server) | [Server image reference](documentation/deployment/image-pki-server.md) |
| [zeroecho-pki-nginx](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-nginx) | [Web console and mTLS proxy image reference](documentation/deployment/image-nginx.md) |
| [zeroecho-pki-cli](https://github.com/Egothor/ZeroEcho/pkgs/container/zeroecho-pki-cli) | [One-shot PKI CLI and CI automation](documentation/deployment/image-pki-cli.md) |

Deploy the matching server and console image pair using Docker, Podman, Docker Compose or
Podman Compose. Follow the [complete installation procedure](documentation/deployment/containers.md)
for your selected engine.
The [PKI CLI image](documentation/deployment/image-pki-cli.md) runs independently for automation.

## Modules

| Module | Responsibility |
|---|---|
| `lib` | Cryptographic algorithms and parameter discovery, PKIX facades and consumer SDK. BouncyCastle 1.87 is confined here. |
| `ext` | Optional integrations over library contracts. |
| `pki` | CA lifecycle, profiles, issuance, revocation, publication, scheduling, durable signing and filesystem persistence. |
| `pki-server` | HTTPS administration and enrollment protocols, authentication, authorization, approvals, metrics and server lifecycle. |
| `pki-frontend` | Administration SPA consuming generated operation descriptors. |
| `app` | CLI and application assembly. |
| `api-spec` | OpenAPI generation from the operation catalog. |
| `samples` | Public API examples. |
| `buildSrc` | Shared Gradle conventions and architecture checks. |

## Run and administer

The container distribution includes the PKI server, nginx web console and standalone PKI CLI.
See the [container installation guide](documentation/deployment/containers.md) for
published GHCR images, Podman/Docker and Compose installation, storage configuration,
TLS and initial administration.

Build the distributions with the repository's Java 25 toolchain:

```bash
./gradlew :app:installDist :pki-server:installDist
```

The application distribution includes the canonical `zeroecho` launcher and the
existing `app` launcher. From the repository root:

```bash
export PATH="$PWD/app/build/install/app/bin:$PWD/pki-server/build/install/zeroecho-pki-server/bin:$PATH"
zeroecho
zeroecho guard --help
zeroecho pki
zeroecho stegano list
zeroecho-pki-server --help
```

[The unified CLI reference](documentation/reference/cli-reference.md) covers the
keyring, cryptography, PKI and image commands. The same application launcher
provides [`zeroecho stegano`](documentation/reference/image-steganography.md)
for image payloads and carrier assessment.

Local mode opens one lifecycle-owned `PkiSession` and executes synchronously.
It accepts individual typed operations or version-1 sequential plans. Remote
mode submits one operation over mutual TLS and polls accepted signing work;
an uncertain outcome must be inspected, never blindly resubmitted.

```bash
zeroecho pki configuration.validate --config local.json
zeroecho pki run administration-plan.json --config local.json --output json
zeroecho pki ca.list --url https://pki.example.com:8443 \
  --client-cert admin.pem --client-key admin-key.pem --trust server-ca.pem \
  --limit 25 --output json
zeroecho-pki-server --validate-config --config server.json
```

These deployment examples require the named configuration and TLS files.
`--config` and `--url` are mutually exclusive; `--pending-wait` is remote-only.
The public local CLI configuration is **version 1**, with `mode: "local"`
and `operatorId`. Its embedded backend configuration is a separate **version 6**
contract. Server configuration is **version 8**. Do not interchange them.
See the [CLI guide](documentation/reference/pki-cli.md), [worked local demos](documentation/examples/pki-cli/README.md),
and [deployment instructions](deploy/README.md).

## Support and limits

- Classical and post-quantum cryptography use discoverable parameter sets;
  unsupported variants are rejected. See [BC migration](documentation/reference/bc-migration.md).
- Completed certificate tests cover RSA, EC, ML-DSA-44/65/87 and
  SLH-DSA-SHA2-128F roots. AltSignature supports root creation and lifecycle with
  an unchanged alternative key. Twin denotes independently administered
  classical/PQC hierarchies. Composite and AltSignature intermediate/leaf
  issuance are rejected. See [hybrid certificates](documentation/developer/cryptography.md).
- LMS/XMSS signing requires fresh durable enrollment and a separately preserved
  local state authority. Imported or ordinarily generated stateful keys cannot
  sign through a stateless executor. See [stateful signing](documentation/developer/stateful-signing.md).
- The server and frontend are implemented. Protocol availability depends on
  configured listeners, authority and policy; see [protocols](documentation/admin/protocols.md).
- Optional H2-backed credential/SAN search, CRL/delta scheduling, operational
  metrics and generated administration forms are implemented with documented
  bounds. The dashboard presents server and selected-CA metric snapshots with
  manual refresh and explicit unavailable/failed states.
- Local backup uses a consistent file-backed snapshot, integrity manifest,
  bounded verification and staged cold activation with no-regression checks.
  Private keys and external authority/audit/configuration state require separate
  protection. Integrity does not establish archive authenticity. Opt-in HTTP
  streaming and the frontend backup workflow support approved cold restore;
  explicit deployment budgets are required. Legacy remote restore stays disabled.
  See [backup and restore](documentation/admin/backup-restore.md).

## Documentation and development

The [documentation home](documentation/index.md) links user, operator and developer
guides. The [architecture](documentation/overview/architecture.md) and
[module reference](documentation/developer/modules.md) describe implemented ownership.

```bash
python3 -m pip install -r documentation/requirements.txt
python3 -m unittest discover -s tools -p 'test_validate_documentation_links.py'
python3 tools/validate_documentation_links.py
python3 -m unittest discover -s tools -p 'test_validate_source_licenses.py'
python3 tools/validate_source_licenses.py
mkdocs build --strict
./gradlew :api-spec:generateOpenApi :pki-server:generateSchema
./gradlew :lib:javadoc :pki:javadoc :pki-server:javadoc :app:javadoc :ext:javadoc :api-spec:javadoc
```

Generated API and operation references are build outputs; edit their Java catalog
authority and regenerate. Public Java APIs use Javadoc with full doclint;
warnings fail generation. Cross-module links use the current build's module
metadata rather than an older published API index.

First-party source headers retain the complete text of `LICENSE-source.txt`,
including the author's name and original copyright year. The source-license
validator checks maintained code, build scripts, HTML/CSS and YAML, including
non-ignored new files. Generated outputs, dependencies and data-only JSON,
properties or TOML files are outside that header check. Original third-party
licenses must never be replaced: reviewed paths, provenance and notice hashes
are recorded in `tools/third_party_source_licenses.json`. A new foreign source
requires a provenance entry, not a ZeroEcho copyright header. The release
workflow runs this validation before building.
