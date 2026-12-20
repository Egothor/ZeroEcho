#!/usr/bin/env python3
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

"""Non-interactive local PKI automation using the packaged ZeroEcho commands."""
import argparse
import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import uuid

APP = Path(os.environ.get("ZEROECHO_APP_HOME", "/opt/zeroecho/app"))
PROFILES = Path(os.environ.get("ZEROECHO_PROFILES_DIR", "/usr/share/zeroecho/profiles"))
ROOT = Path(os.environ.get("ZEROECHO_PKI_STATE_DIR", "/var/lib/zeroecho"))
KEY_PARAMS = {
    "rsa4096": "RSA_4096",
    "p384": "ECDSA_P384",
    "mldsa87": "ML_DSA_87",
    "hybrid": "ECDSA_P384",
}
LEAF_PROFILES = ("server-tls", "vpn-server", "vpn-client")
PASSWORD_ENV = "ZEROECHO_KEYRING_PASSWORD"


class Failure(Exception):
    """Report a bounded operation failure and its retained receipts."""

    def __init__(self, message, status=1):
        super().__init__(message)
        self.status = status


def json_document(path):
    """Read a bounded JSON object without silently replacing duplicate fields."""
    def object_fields(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError(f"Duplicate JSON field: {name}")
            result[name] = value
        return result

    with path.open("rb") as source:
        encoded = source.read(1_048_577)
    if len(encoded) > 1_048_576:
        raise Failure(f"JSON document exceeds the native configuration limit: {path}", 2)
    result = json.loads(encoded, object_pairs_hook=object_fields)
    if not isinstance(result, dict):
        raise Failure(f"Expected a JSON object: {path}", 2)
    return result


def create_file(path, data):
    """Create and synchronize a file exactly once; retain it on interruption."""
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    with contextlib.ExitStack() as stack:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, directory)
        os.fsync(directory)


def create_json(path, value):
    """Write structured public configuration or a receipt to a new private file."""
    create_file(path, (json.dumps(value, indent=2) + "\n").encode())


def private_directory(path):
    """Create a dedicated directory and require private permissions."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o077:
        raise Failure(f"Directory must be owner-only (0700): {path}", 2)


def new_output(path):
    """Allocate a new output directory so no prior certificate/key is overwritten."""
    path.mkdir(mode=0o700)
    return path


def require_password():
    """Require the existing ZeroEcho keyring password environment."""
    if not os.environ.get(PASSWORD_ENV):
        raise Failure(f"Set {PASSWORD_ENV} in the environment", 2)


def paths(state):
    """Use the same mount layout and configuration names as the server."""
    state = state.absolute()
    return {
        "state": state,
        "config": Path(os.environ.get("ZEROECHO_PKI_CONFIG", state / "local-config.json")).absolute(),
        "store": Path(os.environ.get("ZEROECHO_STORE_DIR", state / "store-container/store")).absolute(),
        "keyring": Path(os.environ.get("ZEROECHO_KEYRING_DIR", state / "keyring")).absolute(),
        "artifacts": Path(os.environ.get("ZEROECHO_ARTIFACTS_DIR", state / "artifacts")).absolute(),
        "audit": Path(os.environ.get("ZEROECHO_AUDIT_DIR", state / "audit")).absolute(),
        "operations": state / "operations",
        "manifest": state / "ca.json",
    }


@contextlib.contextmanager
def locked_state(state):
    """Serialize multi-command operations in the dedicated local PKI state."""
    private_directory(state)
    descriptor = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure(f"Another CLI operation owns {state}") from None
        yield
    finally:
        os.close(descriptor)


def journal(layout):
    """Create a private invocation journal for recovery and diagnostics."""
    private_directory(layout["operations"])
    result = layout["operations"] / uuid.uuid4().hex
    result.mkdir(mode=0o700)
    return result


def run_json(command, receipt):
    """Run one native command, retaining results and its diagnostic stream."""
    result = subprocess.run([str(part) for part in command], capture_output=True, check=False)
    create_file(receipt, result.stdout)
    create_file(receipt.with_suffix(".stderr"), result.stderr)
    if result.returncode:
        # Keep raw diagnostics private; expose the stable native outcome code if available.
        try:
            diagnostic = json.loads(result.stdout)
            code = diagnostic.get("code") if isinstance(diagnostic, dict) else None
        except (ValueError, UnicodeError):
            code = None
        suffix = f" ({code})" if isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]+", code) else ""
        raise Failure(f"{receipt.stem} exited {result.returncode}{suffix}; inspect {receipt} and {receipt.with_suffix('.stderr')}",
                      result.returncode if result.returncode > 0 else 1)
    try:
        parsed = json.loads(result.stdout)
        if not isinstance(parsed, dict):
            raise ValueError("Expected object")
        return parsed
    except (ValueError, UnicodeError) as error:
        raise Failure(f"Invalid native JSON result; inspect {receipt}") from error


def operation(layout, records, name, *arguments):
    """Execute a synchronous, typed ZeroEcho PKI operation without retries."""
    receipt = records / f"{len(list(records.glob('*.json'))):03d}-{name}.json"
    result = run_json([APP / "bin/zeroecho", "pki", name, "--config", layout["config"],
                       "--output", "json", *arguments], receipt)
    if result.get("status") != "SUCCEEDED" or len(result.get("steps", [])) != 1:
        raise Failure(f"{name} did not complete successfully; inspect {receipt}")
    return result["steps"][0]["output"]


def key_helper(records, name, *arguments):
    """Call the managed-key helper without exposing the keyring password."""
    return run_json(["java", "-cp", str(APP / "lib/*"), "zeroecho.pki.cli.LocalCaKeyCli",
                     *arguments], records / f"{name}.json")


def register_profile(layout, records, profile):
    """Register and activate an exact schema-v5 profile in a new local realm."""
    profile_id = profile["profileId"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", profile_id):
        raise Failure("Invalid certificate profile identifier", 2)
    profile_file = records / f"profile-{profile_id}.json"
    create_json(profile_file, profile)
    operation(layout, records, "profile.register", "--profile-file", profile_file)
    operation(layout, records, "profile.activate", "--profile-id", profile_id,
              "--profile-version", str(profile["profileVersion"]))


def leaf_profiles(layout, records):
    """Install familiar deployment profiles and compatible PQC leaf variants."""
    for template in LEAF_PROFILES:
        profile = json_document(PROFILES / f"{template}.json")
        register_profile(layout, records, profile)
        profile["profileId"] += "-pqc"
        profile["displayName"] += " (post-quantum)"
        profile["leafCertificate"]["allowedKeyAlgorithms"] = ["ML-DSA", "SLH-DSA"]
        register_profile(layout, records, profile)


def pem(label, encoded):
    """Encode binary DER in RFC 7468 PEM format without external crypto tools."""
    body = base64.b64encode(encoded).decode("ascii")
    lines = "\n".join(body[index:index + 64] for index in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n".encode("ascii")


def export_certificate(layout, records, credential_id, output):
    """Publish a retained credential and export DER and PEM without re-signing."""
    publisher = "cli-" + uuid.uuid4().hex
    operation(layout, records, "publication.register", "--publication-id", publisher,
              "--source-type", "CREDENTIAL", "--source-id", credential_id,
              "--target-type", "FILESYSTEM", "--target-id", "local")
    result = operation(layout, records, "publication.process", "--publication-id", publisher)
    if result.get("status") != "SUCCEEDED":
        raise Failure(f"Certificate publication did not complete; inspect {records}")
    artifact = layout["artifacts"] / (hashlib.sha256(publisher.encode()).hexdigest() + ".bin")
    encoded = artifact.read_bytes()
    create_file(output / "certificate.der", encoded)
    create_file(output / "certificate.pem", pem("CERTIFICATE", encoded))


def wait_validity(layout, records, credential_id):
    """Wait for a new issuer's actual validity start; never retry a mutation."""
    info = operation(layout, records, "credential.inspect", "--credential-id", credential_id)
    valid = datetime.datetime.fromisoformat(info["notBefore"].replace("Z", "+00:00")).timestamp()
    deadline = time.monotonic() + 5
    while valid > time.time():
        if time.monotonic() >= deadline:
            raise Failure(f"CA validity has not started; inspect {records}")
        time.sleep(min(0.1, max(0, valid - time.time())))
    return info["authorityId"]


def require_distinct_paths(layout, output):
    """Keep the signing store, keyring, audit, publisher, and output independent."""
    selected = {name: layout[name].resolve() for name in
                ("store", "keyring", "artifacts", "audit", "operations", "config", "manifest")}
    selected["output"] = output.resolve()
    state = layout["state"].resolve()
    for name, path in selected.items():
        if path == state or state.is_relative_to(path):
            raise Failure(f"{name} cannot replace the state directory: {path}", 2)
    entries = list(selected.items())
    for index, (name, path) in enumerate(entries):
        for other, candidate in entries[index + 1:]:
            if path.is_relative_to(candidate) or candidate.is_relative_to(path):
                raise Failure(f"Overlapping PKI paths: {name} and {other}", 2)


def new_realm(layout):
    """Refuse reuse of state or an existing local configuration for initialization."""
    if (layout["config"].exists() or layout["config"].is_symlink()
            or layout["manifest"].exists() or layout["manifest"].is_symlink()):
        raise Failure("Local PKI configuration already exists. Inspect the previous initialization.", 2)
    for name in ("store", "keyring", "artifacts", "audit", "operations"):
        target = layout[name]
        if target.is_symlink() or (target.exists() and (not target.is_dir() or any(target.iterdir()))):
            raise Failure(f"Refusing to initialize existing nonempty state: {target}", 2)
    for name in ("keyring", "artifacts", "audit"):
        private_directory(layout[name])
    # The filesystem store creates its own root and version marker.
    private_directory(layout["store"].parent)


def ca_create(args, layout):
    """Initialize an empty realm, managed signing keys, profiles and root CA."""
    require_password()
    if not args.subject:
        raise Failure("Provide --subject or ZEROECHO_CA_SUBJECT", 2)
    if args.algorithm not in KEY_PARAMS:
        raise Failure("Invalid CA algorithm; use rsa4096, p384, mldsa87 or hybrid", 2)
    profile = json_document(Path(args.profile_file) if args.profile_file else PROFILES / "root-ca.json")
    if profile.get("certificateType") != "ROOT_CA":
        raise Failure("CA creation requires a ROOT_CA certificate profile", 2)
    if args.validity:
        profile["maxValidity"] = args.validity
    if args.path_length is not None:
        if args.path_length < 0:
            raise Failure("CA path length must be nonnegative", 2)
        profile["caCertificate"]["pathLengthConstraint"] = args.path_length
    if args.profile_file and "hybridMode" in profile:
        raise Failure("Select hybrid with --algorithm hybrid; managed key references are allocated during CA creation", 2)
    output = Path(args.output_dir).absolute() if args.output_dir else layout["state"] / "ca-output"
    require_distinct_paths(layout, output)
    if output.exists() or output.is_symlink():
        raise Failure(f"Output directory already exists: {output}", 2)
    new_realm(layout)
    new_output(output)
    records = journal(layout)
    primary_parameters = KEY_PARAMS[args.algorithm]
    primary = key_helper(records, "primary-parameters", "--describe", primary_parameters)
    reservations = {"primary": secrets.token_hex(32)}
    if args.algorithm == "hybrid":
        reservations["alternative"] = secrets.token_hex(32)
    create_json(records / "key-reservations.json", reservations)
    config = {
        "version": 1, "mode": "local", "operatorId": args.operator_id,
        "store": {"provider": "fs", "properties": {"root": str(layout["store"])}},
        "audit": {"provider": "file", "properties": {"root": str(layout["audit"])}},
        "signing": {
            "provider": {"provider": "zeroecho-lib", "properties": {"keyringPath": str(layout["keyring"] / "ca-keyring.zek")}},
            "signatureAlgorithm": primary["signatureAlgorithmId"],
            "signingTtlSeconds": 120, "unlockEnvironmentVariable": PASSWORD_ENV,
            "claimLeaseMillis": 120000, "providerCallTimeoutMillis": 90000,
        },
        "publishers": [{"provider": "filesystem", "properties": {"root": str(layout["artifacts"]), "targetId": "local"}}],
        "bindingProviders": [],
    }
    layout["config"].parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    create_json(layout["config"], config)
    key = key_helper(records, "primary-key", layout["config"], reservations["primary"], primary_parameters)
    if not args.profile_file:
        profile["caCertificate"]["allowedSubjectKeyAlgorithms"] = [primary["keyFamily"]]
    if args.algorithm == "hybrid":
        alternative = key_helper(records, "alternative-key", layout["config"], reservations["alternative"], "ML_DSA_87")
        profile["hybridMode"] = {"type": "ALT_SIGNATURE", "altSignatureAlgorithmId": alternative["signatureAlgorithmId"],
                                 "altKeyRef": alternative["keyRef"]}
    register_profile(layout, records, profile)
    leaf_profiles(layout, records)
    result = operation(layout, records, "ca.create", "--format-id", "x509",
                       "--subject-ref", args.subject, "--profile-id", profile["profileId"],
                       "--key-ref", key["keyRef"])
    credential_id = result["credentialId"]
    authority = wait_validity(layout, records, credential_id)
    export_certificate(layout, records, credential_id, output)
    manifest = {"authorityId": authority, "credentialId": credential_id, "algorithm": args.algorithm,
                "certificatePem": str(output / "certificate.pem"), "certificateDer": str(output / "certificate.der"),
                "config": str(layout["config"]), "journal": str(records)}
    create_json(layout["manifest"], manifest)
    return manifest


def issue(args, layout):
    """Import an existing CSR, issue once and export its public certificate."""
    require_password()
    if not args.csr or not args.output_dir:
        raise Failure("Provide --csr and --output-dir", 2)
    manifest = json_document(layout["manifest"])
    authority = args.issuer_ca_id or manifest["authorityId"]
    file = Path(args.csr).absolute()
    if not file.is_file():
        raise Failure(f"CSR file is missing: {file}", 2)
    output = Path(args.output_dir).absolute()
    require_distinct_paths(layout, output)
    new_output(output)
    records = journal(layout)
    request_file = file
    encoding = "DER"
    with file.open("rb") as source:
        if source.read(10) == b"-----BEGIN":
            encoding = "PEM"
    imported = operation(layout, records, "request.import", "--format-id", "x509",
                         "--encoding", encoding, "--request-file", request_file)
    result = operation(layout, records, "credential.issue", "--issuer-ca-id", authority,
                       "--request-id", imported["requestId"], "--profile-id", args.profile)
    credential_id = result["credentialId"]
    export_certificate(layout, records, credential_id, output)
    return {"authorityId": authority, "requestId": imported["requestId"], "credentialId": credential_id,
            "certificatePem": str(output / "certificate.pem"), "certificateDer": str(output / "certificate.der"),
            "journal": str(records)}


def export(args, layout):
    """Export a credential already retained by the local realm."""
    require_password()
    if not args.credential_id or not args.output_dir:
        raise Failure("Provide --credential-id and --output-dir", 2)
    output = Path(args.output_dir).absolute()
    require_distinct_paths(layout, output)
    new_output(output)
    records = journal(layout)
    export_certificate(layout, records, args.credential_id, output)
    return {"credentialId": args.credential_id, "certificatePem": str(output / "certificate.pem"),
            "certificateDer": str(output / "certificate.der"), "journal": str(records)}


def csr_create(args):
    """Execute the production applicant CSR helper; CA state is unnecessary."""
    if args.subject is None or not args.output_dir:
        raise Failure("Provide --subject and --output-dir", 2)
    defaults = {
        "ECDSA": ("SHA384WITHECDSA", '{"curve":"secp384r1"}'),
        "RSA": ("SHA384WITHRSA", '{"bits":4096,"publicExponent":65537}'),
    }
    default_signature, default_parameters = defaults.get(args.algorithm, (args.algorithm, "{}"))
    signature = default_signature if args.signature is None else args.signature
    parameters = default_parameters if args.parameters_json is None else args.parameters_json
    command = [APP / "bin/zeroecho-pki-csr", "--algorithm", args.algorithm,
               "--signature", signature, "--parameters-json", parameters,
               "--subject", args.subject, "--output-dir", args.output_dir]
    for name in ("dns", "ip", "email", "uri"):
        values = getattr(args, name)
        if values is None:
            values = [value for value in env("ZEROECHO_CSR_" + name.upper(), "").split(",") if value]
        for value in values:
            command.extend(["--" + name, value])
    os.execv(command[0], [str(part) for part in command])


def env(name, default=None):
    """Allow explicit command arguments to override configured environment values."""
    return os.environ.get(name, default)


def parser():
    """Build the public command contract for automation and local use."""
    cli = argparse.ArgumentParser(description=__doc__, epilog="Other arguments are passed to the complete zeroecho CLI (pki, guard, ksm, kem, stegano, ...).")
    commands = cli.add_subparsers(dest="command", required=True)
    ca = commands.add_parser("ca-create", help="initialize an empty local PKI realm and create a root CA")
    ca.add_argument("--subject", default=env("ZEROECHO_CA_SUBJECT"))
    ca.add_argument("--algorithm", choices=KEY_PARAMS, default=env("ZEROECHO_CA_ALGORITHM", "rsa4096"))
    ca.add_argument("--operator-id", default=env("ZEROECHO_PKI_OPERATOR_ID", "local-cli-operator"))
    ca.add_argument("--profile-file", default=env("ZEROECHO_CA_PROFILE_FILE"))
    ca.add_argument("--validity", default=env("ZEROECHO_CA_VALIDITY"))
    ca.add_argument("--path-length", type=int, default=env("ZEROECHO_CA_PATH_LENGTH"))
    ca.add_argument("--output-dir", default=env("ZEROECHO_OUTPUT_DIR"))
    csr = commands.add_parser("csr-create", help="generate a subject key and a PKCS#10 request")
    csr.add_argument("--subject", default=env("ZEROECHO_CSR_SUBJECT"))
    csr.add_argument("--algorithm", default=env("ZEROECHO_CSR_ALGORITHM", "ECDSA"))
    csr.add_argument("--signature", default=env("ZEROECHO_CSR_SIGNATURE"))
    csr.add_argument("--parameters-json", default=env("ZEROECHO_CSR_PARAMETERS_JSON"))
    csr.add_argument("--output-dir", default=env("ZEROECHO_OUTPUT_DIR"))
    for name in ("dns", "ip", "email", "uri"):
        csr.add_argument("--" + name, action="append")
    issuing = commands.add_parser("issue", help="import a CSR and issue a certificate from a local CA")
    issuing.add_argument("--csr", default=env("ZEROECHO_CSR_FILE"))
    issuing.add_argument("--profile", default=env("ZEROECHO_CERT_PROFILE", "server-tls"))
    issuing.add_argument("--issuer-ca-id", default=env("ZEROECHO_ISSUER_CA_ID"))
    issuing.add_argument("--output-dir", default=env("ZEROECHO_OUTPUT_DIR"))
    exporting = commands.add_parser("export", help="export a retained credential without signing again")
    exporting.add_argument("--credential-id", default=env("ZEROECHO_CREDENTIAL_ID"))
    exporting.add_argument("--output-dir", default=env("ZEROECHO_OUTPUT_DIR"))
    commands.add_parser("capabilities", help="show the supported applicant generation and signature choices")
    return cli


def main():
    """Dispatch one operation and print machine-readable results on success."""
    os.umask(0o077)
    tokens = sys.argv[1:]
    cli = parser()
    if not tokens or tokens[0] in ("-h", "--help"):
        cli.print_help()
        return 0
    known = {"ca-create", "csr-create", "issue", "export", "capabilities"}
    layout = paths(ROOT)
    if tokens[0] not in known:
        if tokens[0] == "zeroecho":
            tokens = tokens[1:]
        default_local = tokens and tokens[0] == "pki" and len(tokens) > 1 and not any(
            value.split("=", 1)[0] in ("--config", "--url", "--help", "-h") for value in tokens)
        if default_local:
            tokens.extend(["--config", str(layout["config"])])
        command = [str(APP / "bin/zeroecho"), *tokens]
        if default_local and layout["config"].is_file():
            with locked_state(layout["state"]):
                status = subprocess.run(command, check=False).returncode
                return status if status >= 0 else 128 - status
        os.execv(command[0], command)
    args = cli.parse_args(tokens)
    if args.command == "capabilities":
        os.execv(APP / "bin/zeroecho-pki-csr", [str(APP / "bin/zeroecho-pki-csr"), "--capabilities"])
    if args.command == "csr-create":
        csr_create(args)
    if args.command != "ca-create" and not layout["config"].is_file():
        raise Failure(f"Local PKI configuration is unavailable: {layout['config']}", 2)
    with locked_state(layout["state"]):
        result = {"ca-create": ca_create, "issue": issue, "export": export}[args.command](args, layout)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as failure:
        print(f"zeroecho-pki-cli: {failure}", file=sys.stderr)
        sys.exit(failure.status)
    except (OSError, ValueError, KeyError) as failure:
        print(f"zeroecho-pki-cli: {failure}", file=sys.stderr)
        sys.exit(2)
