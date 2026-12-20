# Create container settings and prepare the site

This reference explains the settings file, site preparation and recovery.
The four [complete container installation procedures](containers.md) each
include the mandatory preparation steps. Select one runtime guide and follow
its sequence; use this page for detailed file and configuration information.
Existing initialized realms retain their configuration, keyring, store and
passwords. The automated rootless installer has its own procedure.

## 1. Create the private settings file

The provided [settings template](https://github.com/Egothor/ZeroEcho/blob/main/deploy/compose/compose-settings.example)
is `deploy/compose/compose-settings.example` in the matching source checkout.
Copy it to `$HOME/.config/zeroecho/compose-settings.conf` and edit the private copy.
Use the same dedicated site path and settings file for all installation steps. The reference layout uses `/srv/zeroecho`.
Rootless Podman runs as the ordinary service account; it can also use directories
under the home directory. Run the preparation and all rootless runtime commands as that service account.
If the chosen directory is under a host-administered parent and does not exist,
ask the host administrator to allocate it once. For example, on a fresh machine
where `/srv/zeroecho` does not exist, the service account can request this
explicit host administration step:

```bash
sudo install -d -m 0700 -o "$(id -un)" -g "$(id -gn)" /srv/zeroecho
```

Skip this step if the dedicated directory already belongs to the service
account. Preparation and container startup never invoke `sudo`. For a home
directory installation, choose a dedicated path and set all bind sources
accordingly.

```bash
BASE=/srv/zeroecho
SETTINGS="$HOME/.config/zeroecho/compose-settings.conf"
umask 077
mkdir -p "$(dirname "$SETTINGS")"
if [ ! -e "$SETTINGS" ]; then
  cp deploy/compose/compose-settings.example "$SETTINGS"
fi
chmod 600 "$SETTINGS"
${EDITOR:-vi} "$SETTINGS"
```

Set the selected image references, all required paths, hostname and bind address
in the existing file. For example, the following are illustrative site settings;
choose the available image tag and actual DNS name and IPv4 address:

```dotenv
ZEROECHO_PKI_SERVER_IMAGE=ghcr.io/egothor/zeroecho-pki-server:1.2.3
ZEROECHO_PKI_NGINX_IMAGE=ghcr.io/egothor/zeroecho-pki-nginx:1.2.3
NGINX_SERVER_NAME=pki.example.com
NGINX_PUBLISH_ADDRESS=192.168.0.10
NGINX_PUBLISH_HTTPS=8443
NGINX_PUBLISH_HTTP=8080
PKI_PROXY_SSL_NAME=zeroecho-admin
```

The DNS name must resolve to the published address. For the atomic preparation
utility, select absolute bind-source paths inside the dedicated `BASE` tree.
The Compose runtime also supports independent external paths and named volumes
for operator-provisioned deployments.

The settings file contains seven relevant password fields. Set the first four
before preparing the site. Supply new distinct provisioning passwords or leave
the last three blank to generate them automatically.

| Setting | Purpose |
| --- | --- |
| `ZEROECHO_KEYRING_PASSWORD` | Unlocks the PKI signing keyring. |
| `ZEROECHO_TLS_KEYSTORE_PASSWORD` | Protects the server TLS identity PKCS#12. |
| `ZEROECHO_PROXY_TRUSTSTORE_PASSWORD` | Protects the Java transport-client trust store. |
| `ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD` | Protects the Java administrator trust store. |
| `ZEROECHO_DEPLOYMENT_CA_PASSWORD` | Encrypts the deployment TLS CA private key. |
| `ZEROECHO_ADMINISTRATOR_P12_PASSWORD` | Protects the initial administrator's browser identity. |
| `ZEROECHO_APPROVER_P12_PASSWORD` | Protects the independent approver's browser identity. |

Use distinct strong random passwords, preferably hexadecimal values. Avoid
variable interpolation (including dollar-sign brace expressions) in passwords.
The preparation utility reads the file using Python dotenv. The first four
passwords are consumed by the server runtime. The last three are provisioning-only
and are never passed into the runtime containers by the supplied Compose stack.
Keep the settings file and private CA/browser identities owner-readable only.

## 2. Provision the site

Ensure the deployment account can create or write the selected site directory.
See [host directory ownership](#1-create-the-private-settings-file) above.

Requires Python 3.9 or later with curses and `python-dotenv` (also used by Podman Compose), and OpenSSL 3.4+
with `pkcs12 -jdktrust`. Run as the ordinary deployment account:

```bash
python3 deploy/prepare_compose_site.py --settings "$SETTINGS" --base "$BASE"
```

The utility uses the existing settings values, including the four runtime
passwords. It generates only missing provisioning passwords and saves them in the
same private settings file. OpenSSL receives the assigned passwords automatically.
There are no certificate-key password prompts. The utility builds the inputs in a separate staging directory before publishing.
If the site parent is writable, it publishes the complete directory by rename.
For a dedicated service-owned directory under a protected parent, it stages
inside that site and publishes its complete top-level entries, with rollback
on a publication error. Failed TLS provisioning leaves existing settings and
inputs intact for inspection.

A previous failed, uninitialized attempt can be recovered without deleting its
contents. Select the original private settings file explicitly if it was
archived and specify recovery mode:

```bash
python3 deploy/prepare_compose_site.py --settings "$SETTINGS" --base "$BASE" \
  --settings-from "$SETTINGS.incomplete-YYYYMMDD-HHMMSS" --recover-incomplete
```

Replace the `--settings-from` path with the actual retained settings file. If the
current settings file itself is the original, omit `--settings-from`. Recovery
preserves the incomplete site and any superseded settings at separate backup
paths. On a service-owned site under a protected parent, the input archive is
a private `.zeroecho-incomplete-*` directory inside the site. The utility refuses to archive an installation with nonempty PKI state,
keyring, artifacts or audit directories. Stop any previous deployment of the site
before preparing it again.

## Generated configuration and files { #3-generate-the-canonical-server-configuration }

The utility produces a schema-v8 configuration with actual proxy and administrator
certificate commitments and fresh realm identifiers, using the matching source
checkout's trusted-proxy example. The initial principals are `bootstrap-admin`,
`bootstrap-approver` and `trusted-proxy`. Review the generated policy and disclosure
defaults before production use. Optional public and enrollment listeners are disabled.
The server and local profile-bootstrap configuration use the same mounted store
path `/var/lib/zeroecho/store-container/store` and the same audit path.

The reference TLS configuration uses an independent private deployment CA (not the
realm's certificate-issuing CA). It signs six identities, with server-auth SANs for
the server and edge, and client-auth usage for the proxy, health client and two
administrators. The server certificate includes `IP:127.0.0.1` and the configured
`PKI_PROXY_SSL_NAME`. The edge certificate matches `NGINX_SERVER_NAME`.

| Location, under the configured host paths | Generated files |
| --- | --- |
| Server configuration | `server-config.json`, `profile-bootstrap.json`, five certificate profile documents |
| Server TLS | `server-identity.p12`, `proxy-transport-trust.p12`, `administrators-trust.p12` |
| Health probe | `health-client.pem`, `health-client-key.pem`, `health-ca.pem` |
| nginx edge | `edge.crt`, `edge.key` |
| nginx administrator trust | `admin-ca-bundle.pem` |
| nginx upstream | `proxy-client.crt`, `proxy-client.key`, `pki-server-ca.pem` |
| Site-private `provisioning/` | Encrypted deployment CA key and certificate, generated leaf keys and certificates |
| Site-private `logins/` | `web-ca.pem`, `administrator.p12`, `approver.p12` |

For organization-managed TLS identities, use the same runtime file contract and
actual trusted certificate commitments described in
[Configuration](configuration.md#tls-and-pkcs12-material). Keep CA and user private
keys outside runtime mounts and retain the correct trust anchors. The automated
preparation utility creates a fresh private deployment CA; use operator-managed
provisioning if existing identities must be retained.

## Continue the selected installation procedure

Site preparation creates inputs and empty persistent directories. It does not
initialize the keyring, bootstrap principals, start the server or publish ports.
Continue with the selected recipe in [Container installation](containers.md) for
mapped ownership, SELinux, one-off validation, offline bootstrap and healthy startup.
The browser identity export passwords are the corresponding `ZEROECHO_ADMINISTRATOR_P12_PASSWORD`
and `ZEROECHO_APPROVER_P12_PASSWORD` in the same private settings file.
