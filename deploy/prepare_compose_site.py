# Copyright (C) 2026, Leo Galambos
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# 3. All advertising materials mentioning features or use of this software must
#    display the following acknowledgement:
#    This product includes software developed by the Egothor project.
#
# 4. Neither the name of the copyright holder nor the names of its contributors
#    may be used to endorse or promote products derived from this software without
#    specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
# ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

"""Prepare a fresh Compose installation using a private, existing settings file.

Generate TLS identities and configuration in a separate directory before publishing
an empty site. Preserve incomplete input and settings for operator inspection.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
from datetime import datetime

from dotenv import dotenv_values, set_key
import rootless_pki as installer

REPOSITORY = Path(__file__).resolve().parents[1]
RUNTIME_PASSWORDS = (
    "ZEROECHO_KEYRING_PASSWORD", "ZEROECHO_TLS_KEYSTORE_PASSWORD",
    "ZEROECHO_PROXY_TRUSTSTORE_PASSWORD", "ZEROECHO_ADMIN_TRUSTSTORE_PASSWORD",
)
PROVISIONING_PASSWORDS = (
    "ZEROECHO_DEPLOYMENT_CA_PASSWORD", "ZEROECHO_ADMINISTRATOR_P12_PASSWORD",
    "ZEROECHO_APPROVER_P12_PASSWORD",
)
STATE_NAMES = ("ZEROECHO_STORE_SOURCE", "ZEROECHO_KEYRING_SOURCE", "ZEROECHO_ARTIFACTS_SOURCE", "ZEROECHO_AUDIT_SOURCE")
INPUT_NAMES = (
    "ZEROECHO_SERVER_CONFIG_FILE", "ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE", "ZEROECHO_PROFILES_HOST_DIR",
    "ZEROECHO_TLS_HOST_DIR", "ZEROECHO_HEALTH_HOST_DIR", "NGINX_EDGE_TLS_DIR",
    "NGINX_ADMIN_TRUST_DIR", "NGINX_UPSTREAM_TLS_DIR",
)
RUNTIME_DEFAULTS = {
    "NGINX_PUBLISH_ADDRESS": "0.0.0.0", "NGINX_PUBLISH_HTTPS": "8443", "NGINX_PUBLISH_HTTP": "8080",
    "PKI_PROXY_SSL_NAME": "zeroecho-admin", "ZEROECHO_PROFILE_RECONCILE": "on", "ZEROECHO_SELINUX_SUFFIX": "",
}


def _require(settings, name):
    """Return a required literal setting without printing its value."""
    value = settings.get(name)
    if not value:
        raise ValueError(f"Missing required setting: {name}")
    return value


def _settings_paths(settings, base):
    """Resolve dedicated absolute bind sources within the site published atomically."""
    paths = {}
    for name in (*STATE_NAMES, *INPUT_NAMES):
        path = Path(_require(settings, name))
        if not path.is_absolute():
            raise ValueError(f"{name} must be an absolute bind path for site preparation")
        path = Path(os.path.abspath(path))
        if path == base or not path.is_relative_to(base):
            raise ValueError(f"{name} must be inside the dedicated site directory {base}; set --base to its dedicated parent")
        for parent in (path, *path.parents):
            if parent == base:
                break
            if parent.is_symlink():
                raise ValueError(f"Refusing symbolic-link source path for {name}: {parent}")
        paths[name] = path
    distinct = {**paths, "private provisioning": base / "provisioning", "private logins": base / "logins"}
    for index, (name, path) in enumerate(distinct.items()):
        for other_name, other in list(distinct.items())[index + 1:]:
            if path.is_relative_to(other) or other.is_relative_to(path):
                raise ValueError(f"Overlapping site paths: {name} and {other_name}")
    return paths


def _print_runtime_settings(settings):
    """Print safely quoted shell assignments for non-secret runtime settings only."""
    required = (*STATE_NAMES, *INPUT_NAMES, "ZEROECHO_PKI_SERVER_IMAGE", "ZEROECHO_PKI_NGINX_IMAGE", "NGINX_SERVER_NAME")
    values = {name: _require(settings, name) for name in required}
    values.update({name: settings.get(name) or default for name, default in RUNTIME_DEFAULTS.items()})
    for name, value in values.items():
        print(f"{name}={shlex.quote(value)}")


def _is_empty(path):
    """Check state without reading its contents, including default rootless mapped ownership."""
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic-link state directory {path}")
    try:
        with os.scandir(path) as entries:
            return next(entries, None) is None
    except FileNotFoundError:
        return True
    except PermissionError:
        result = subprocess.run(["podman", "unshare", "find", str(path), "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"],
                                capture_output=True, text=True, check=True)
        return not result.stdout.strip()


def _check_empty_site(paths, base, recover, previous_roots, staging=None):
    """Reject existing authoritative state before preparation and immediately before publication."""
    if base.is_symlink():
        raise ValueError(f"Refusing symbolic-link site directory {base}")
    if base.exists() and not recover and any(child != staging for child in base.iterdir()):
        raise ValueError(f"Site already exists: {base}; use --recover-incomplete only for an uninitialized site")
    roots = {paths[name] for name in STATE_NAMES}
    roots.update(base / name for name in ("store-container", "keyring", "artifacts", "audit"))
    roots.update(previous_roots)
    for path in roots:
        if not _is_empty(path):
            raise ValueError(f"Refusing to provision over existing PKI state: {path}")


def _run_openssl(phase, arguments, password=None):
    """Run OpenSSL with a short-lived password environment, never command-line passwords."""
    environment = os.environ.copy()
    if password is not None:
        environment["ZEROECHO_OPENSSL_PASSWORD"] = password
    result = subprocess.run(["openssl", *map(str, arguments)], env=environment, capture_output=True, check=False)
    if result.returncode:
        # OpenSSL does not receive secret values as arguments. Report the operation and bounded stderr.
        message = result.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no diagnostic"]
        raise RuntimeError(f"{phase}: OpenSSL exit {result.returncode}: {message[0][:400]}")
    return result.stdout


def _san(name):
    """Encode a DNS name or literal address as an X.509 subject alternative name."""
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name):
            raise ValueError("Invalid configured TLS DNS name") from None
        return "DNS:" + name
    return "IP:" + name


def _create_tls(stage, paths, settings):
    """Create all site TLS material with the settings passwords and signed identities."""
    private = stage / "provisioning"
    logins = stage / "logins"
    private.mkdir(mode=0o700)
    logins.mkdir(mode=0o700)
    ca_key, ca_cert = private / "ca.key", private / "ca.crt"
    ca_password = settings[PROVISIONING_PASSWORDS[0]]
    _run_openssl("creating deployment CA", ["req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650",
                "-subj", "/CN=ZeroEcho deployment TLS CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", ca_cert,
                "-passout", "env:ZEROECHO_OPENSSL_PASSWORD"], ca_password)
    proxy_name = settings.get("PKI_PROXY_SSL_NAME") or "zeroecho-admin"
    edge_name = _require(settings, "NGINX_SERVER_NAME")
    identities = ("server", "proxy", "health", "administrator", "approver", "edge")
    for name in identities:
        key, csr, cert, extension = (private / (name + suffix) for suffix in (".key", ".csr", ".crt", ".ext"))
        _run_openssl(f"generating {name} CSR", ["req", "-new", "-newkey", "rsa:3072", "-nodes", "-subj", f"/CN={name}", "-keyout", key, "-out", csr])
        usages = "extendedKeyUsage=clientAuth\n"
        if name == "server":
            usages = f"extendedKeyUsage=serverAuth\nsubjectAltName={_san(proxy_name)},IP:127.0.0.1\n"
        elif name == "edge":
            usages = f"extendedKeyUsage=serverAuth\nsubjectAltName={_san(edge_name)}\n"
        extension.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n" + usages)
        _run_openssl(f"signing {name} certificate", ["x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                    "-passin", "env:ZEROECHO_OPENSSL_PASSWORD", "-set_serial", "0x" + secrets.token_hex(19),
                    "-days", "365", "-sha256", "-extfile", extension, "-out", cert], ca_password)
        purpose = "sslserver" if name in ("server", "edge") else "sslclient"
        _run_openssl(f"verifying {name} certificate", ["verify", "-CAfile", ca_cert, "-purpose", purpose, cert])
    for name, hostname in (("server", proxy_name), ("server", "127.0.0.1"), ("edge", edge_name)):
        verify_flag = "-verify_ip" if _san(hostname).startswith("IP:") else "-verify_hostname"
        _run_openssl(f"verifying {name} certificate identity", ["verify", "-CAfile", ca_cert, verify_flag, hostname, private / (name + ".crt")])
    server_tls = paths["ZEROECHO_TLS_HOST_DIR"]
    for name, target, password in (
        ("server", server_tls / "server-identity.p12", settings[RUNTIME_PASSWORDS[1]]),
        ("administrator", logins / "administrator.p12", settings[PROVISIONING_PASSWORDS[1]]),
        ("approver", logins / "approver.p12", settings[PROVISIONING_PASSWORDS[2]]),
    ):
        _run_openssl(f"exporting {name} PKCS#12", ["pkcs12", "-export", "-inkey", private / (name + ".key"),
                    "-in", private / (name + ".crt"), "-certfile", ca_cert, "-out", target,
                    "-passout", "env:ZEROECHO_OPENSSL_PASSWORD"], password)
    for filename, password in (("proxy-transport-trust.p12", settings[RUNTIME_PASSWORDS[2]]),
                               ("administrators-trust.p12", settings[RUNTIME_PASSWORDS[3]])):
        _run_openssl(f"exporting {filename}", ["pkcs12", "-export", "-nokeys", "-jdktrust", "anyExtendedKeyUsage",
                    "-in", ca_cert, "-out", server_tls / filename, "-passout", "env:ZEROECHO_OPENSSL_PASSWORD"], password)
    copies = {
        paths["ZEROECHO_HEALTH_HOST_DIR"] / "health-client.pem": private / "health.crt",
        paths["ZEROECHO_HEALTH_HOST_DIR"] / "health-client-key.pem": private / "health.key",
        paths["ZEROECHO_HEALTH_HOST_DIR"] / "health-ca.pem": ca_cert,
        paths["NGINX_EDGE_TLS_DIR"] / "edge.crt": private / "edge.crt",
        paths["NGINX_EDGE_TLS_DIR"] / "edge.key": private / "edge.key",
        paths["NGINX_ADMIN_TRUST_DIR"] / "admin-ca-bundle.pem": ca_cert,
        paths["NGINX_UPSTREAM_TLS_DIR"] / "proxy-client.crt": private / "proxy.crt",
        paths["NGINX_UPSTREAM_TLS_DIR"] / "proxy-client.key": private / "proxy.key",
        paths["NGINX_UPSTREAM_TLS_DIR"] / "pki-server-ca.pem": ca_cert,
        logins / "web-ca.pem": ca_cert,
    }
    for target, source in copies.items():
        shutil.copyfile(source, target)
        target.chmod(0o600)
    return {name: hashlib.sha256(_run_openssl(f"fingerprinting {name}", ["x509", "-in", private / (name + ".crt"), "-outform", "DER"])).hexdigest()
            for name in ("proxy", "administrator", "approver")}


def _create_configuration(stage, paths, fingerprints):
    """Reuse the installed realm configurator and align its runtime paths with Compose mounts."""
    with tempfile.TemporaryDirectory(dir=stage) as temporary:
        assembly = Path(temporary)
        (assembly / "config").mkdir()
        (assembly / "profiles").mkdir()
        installer._configuration(assembly, {"realm": "production", "admin": "bootstrap-admin", "approver": "bootstrap-approver"}, fingerprints)
        config = json.loads((assembly / "config/server.json").read_text())
        realm = config["realm"]
        realm["controlLog"] = "/var/lib/zeroecho/store-container/server-control/server-control.log"
        session = realm["pkiSession"]
        session["store"]["properties"]["root"] = "/var/lib/zeroecho/store-container/store"
        session["audit"]["properties"]["root"] = "/var/lib/zeroecho/audit"
        session["signing"]["provider"]["properties"]["keyringPath"] = "/var/lib/zeroecho/keyring/ca-keyring.zek"
        session["publishers"][0]["properties"]["root"] = "/var/lib/zeroecho/artifacts"
        config["listener"]["tlsProvider"]["properties"] = {
            "keyStore": "/var/lib/zeroecho/tls/server-identity.p12", "keyStorePasswordEnvironment": RUNTIME_PASSWORDS[1],
            "trustStore": "/var/lib/zeroecho/tls/proxy-transport-trust.p12", "trustStorePasswordEnvironment": RUNTIME_PASSWORDS[2],
        }
        config["authentication"]["administrativeClientTrust"]["properties"] = {
            "trustStore": "/var/lib/zeroecho/tls/administrators-trust.p12", "trustStorePasswordEnvironment": RUNTIME_PASSWORDS[3],
        }
        with paths["ZEROECHO_SERVER_CONFIG_FILE"].open("x") as output:
            json.dump(config, output, indent=2)
            output.write("\n")
        shutil.copyfile(REPOSITORY / "deploy/pki-server/profile-bootstrap.json", paths["ZEROECHO_PROFILE_BOOTSTRAP_CONFIG_FILE"])
        for profile in (assembly / "profiles").glob("*.json"):
            shutil.copyfile(profile, paths["ZEROECHO_PROFILES_HOST_DIR"] / profile.name)


def _move_site(source, target):
    """Rename a site or settings path without replacing an existing target."""
    if target.exists() or target.is_symlink():
        raise ValueError(f"Refusing to overwrite {target}")
    command = ["mv", "-T", "--no-clobber", "--", str(source), str(target)]
    subprocess.run(command, check=True)
    if source.exists() or source.is_symlink():
        raise ValueError(f"Refusing to overwrite {target}")


def prepare(source, target, base, recover):
    """Serialize provisioning on a stable directory inode, including in-place sites."""
    if base.is_symlink() or base.parent.is_symlink():
        raise ValueError(f"Refusing symbolic-link site directory: {base}")
    lock_directory = base.parent if os.access(base.parent, os.W_OK) else base
    if not lock_directory.is_dir():
        raise ValueError(f"Deployment account needs a writable dedicated site directory: {base}. "
                         "Ask the host administrator to create it with private ownership.")
    lock = os.open(lock_directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(f"Another site preparation is in progress under {lock_directory}") from None
        _prepare_locked(source, target, base, recover)
    finally:
        os.close(lock)


def _prepare_locked(source, target, base, recover):
    """Prepare from the existing settings source, then publish the empty site at base.

    Copy the original settings and provisioning passwords to target. If recover is
    true, retain an incomplete site at a sibling backup before installing new
    material; always reject nonempty state directories. Raise ValueError or an
    operating-system error on configuration or publication failure.
    """
    if source.is_symlink() or target.is_symlink() or base.is_symlink():
        raise ValueError("Settings files and the site directory must not be symbolic links")
    if source.resolve().is_relative_to(base.resolve()) or target.resolve().is_relative_to(base.resolve()):
        raise ValueError("Keep source and destination settings outside the site directory")
    source_contents = source.read_bytes()
    previous_settings = target.read_bytes() if target.exists() else None
    settings = dotenv_values(stream=io.StringIO(source_contents.decode("utf-8")))
    previous_roots = set()
    if previous_settings is not None and source != target:
        previous = dotenv_values(stream=io.StringIO(previous_settings.decode("utf-8")))
        for name in STATE_NAMES:
            value = previous.get(name)
            if value and Path(value).is_absolute():
                previous_roots.add(Path(os.path.abspath(value)))
    for name in (*RUNTIME_PASSWORDS, "ZEROECHO_PKI_SERVER_IMAGE", "ZEROECHO_PKI_NGINX_IMAGE", "NGINX_SERVER_NAME"):
        _require(settings, name)
    paths = _settings_paths(settings, base)
    _check_empty_site(paths, base, recover, previous_roots)
    missing = [name for name in PROVISIONING_PASSWORDS if not settings.get(name)]
    for name in missing:
        settings[name] = secrets.token_hex(32)
    if not base.parent.is_dir():
        raise ValueError(f"Create the dedicated site parent first: {base.parent}")
    # An administrator may have allocated a service-owned /srv site while its
    # parent remains root-owned. Stage within that directory in this case.
    in_place = base.exists() and not os.access(base.parent, os.W_OK)
    stage_parent = base if in_place else base.parent
    if not os.access(stage_parent, os.W_OK):
        raise ValueError(f"Deployment account needs a writable dedicated site directory: {base}. "
                         "Ask the host administrator to create it with private ownership.")
    stage = Path(tempfile.mkdtemp(prefix=".zeroecho-preparing-", dir=stage_parent))
    staged = {name: stage / path.relative_to(base) for name, path in paths.items()}
    for name, path in staged.items():
        directory = path.parent if name.endswith("_FILE") else path
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    print(f"Preparing TLS and configuration in {stage}; current site and settings are retained until preparation succeeds", flush=True)
    fingerprints = _create_tls(stage, staged, settings)
    _create_configuration(stage, staged, fingerprints)
    # Stage a private copy without rewriting the existing four passwords or image/port settings.
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".zeroecho-settings-", delete=False) as output:
        pending_settings = Path(output.name)
        output.write(source_contents)
    for name in missing:
        set_key(pending_settings, name, settings[name], quote_mode="never")
    pending_settings.chmod(0o600)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    if previous_settings is not None and previous_settings != pending_settings.read_bytes() and source != target and not recover:
        raise ValueError(f"Destination settings already exist: {target}; explicit recovery is required")
    if source.is_symlink() or source.read_bytes() != source_contents:
        raise ValueError("Source settings changed during preparation; retry with a stable settings file")
    if target.is_symlink() or (target.read_bytes() if target.exists() else None) != previous_settings:
        raise ValueError("Destination settings changed during preparation; retry after inspecting the file")
    _settings_paths(settings, base)
    _check_empty_site(paths, base, recover, previous_roots, staging=stage)
    old_base = (base / (".zeroecho-incomplete-" + timestamp) if in_place
                else base.with_name(base.name + ".incomplete-" + timestamp))
    old_settings = target.with_name(target.name + ".incomplete-" + timestamp)
    archived_site = False
    published_site = False
    archived_settings = False
    archived_entries = []
    published_entries = []
    try:
        if in_place:
            original_entries = [child for child in base.iterdir() if child != stage]
            if original_entries:
                old_base.mkdir(mode=0o700)
                archived_site = True
                for child in original_entries:
                    _move_site(child, old_base / child.name)
                    archived_entries.append(child.name)
            for child in list(stage.iterdir()):
                _move_site(child, base / child.name)
                published_entries.append(child.name)
        else:
            if base.exists():
                _move_site(base, old_base)
                archived_site = True
            _move_site(stage, base)
            published_site = True
        if previous_settings == pending_settings.read_bytes():
            pending_settings.unlink()
        else:
            if previous_settings is not None:
                _move_site(target, old_settings)
                archived_settings = True
            _move_site(pending_settings, target)
    except (OSError, subprocess.CalledProcessError, ValueError):
        if in_place:
            for name in reversed(published_entries):
                _move_site(base / name, stage / name)
            for name in reversed(archived_entries):
                _move_site(old_base / name, base / name)
            if archived_site:
                old_base.rmdir()
        else:
            if published_site:
                _move_site(base, stage)
            if archived_site:
                _move_site(old_base, base)
        if archived_settings and not target.exists():
            _move_site(old_settings, target)
        print(f"Publication failed; staged site: {stage}; pending private settings: {pending_settings}")
        raise
    if in_place:
        stage.rmdir()
    if archived_site:
        print(f"Previous incomplete site preserved at {old_base}")
    if archived_settings:
        print(f"Previous settings preserved at {old_settings}")
    print(f"Site prepared at {base}; private settings available at {target}")
    print("Existing runtime passwords retained. Provisioning password variable names:")
    print("  " + "\n  ".join(PROVISIONING_PASSWORDS))


def main():
    """Read operator-selected paths from argv and exit with a bounded diagnostic on failure."""
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, default=Path(os.environ.get("SETTINGS", Path.home() / ".config/zeroecho/compose-settings.conf")))
    parser.add_argument("--settings-from", type=Path, help="Existing settings file to preserve and restore")
    parser.add_argument("--base", type=Path, default=Path(os.environ.get("BASE", "/srv/zeroecho")))
    parser.add_argument("--recover-incomplete", action="store_true", help="Archive an existing site only if all PKI state roots are empty")
    parser.add_argument("--print-runtime-settings", action="store_true", help="Print only non-secret shell-quoted settings")
    args = parser.parse_args()
    target = args.settings.expanduser().absolute()
    source = (args.settings_from or target).expanduser().absolute()
    base = args.base.expanduser().absolute()
    try:
        if not source.is_file():
            raise ValueError(f"Existing settings file required: {source}")
        if args.print_runtime_settings:
            _print_runtime_settings(dotenv_values(source))
            return
        if base == Path("/") or base == Path.home():
            raise ValueError("Use a dedicated site directory")
        prepare(source, target, base, args.recover_incomplete)
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as failure:
        parser.exit(1, f"Site preparation failed: {failure}\n")


if __name__ == "__main__":
    main()
