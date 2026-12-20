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

"""Pre-publication smoke test of separate one-shot PKI CLI invocations."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


REPOSITORY = Path(__file__).resolve().parents[1]
APP = REPOSITORY / "app/build/install/app"


class Harness:
    """Run the same CLI lifecycle against a built image or the native distribution."""

    def __init__(self, engine, image, directory):
        self.engine = engine
        self.image = image
        self.state = directory / "state"
        self.output = directory / "out"
        for path in (self.state, self.output):
            path.mkdir(mode=0o700)
        # Test-only state and credentials must never inherit an operator's deployment settings.
        self.environment = {name: value for name, value in os.environ.items()
                            if not name.startswith("ZEROECHO_")}
        self.environment.update(ZEROECHO_KEYRING_PASSWORD="smoke-ca-password-not-production",
                                ZEROECHO_CSR_PASSWORD="smoke-applicant-password-not-production")

    def path(self, name):
        """Return the command-visible output path."""
        return str((self.output if self.engine == "native" else Path("/work")) / name)

    def invoke(self, *arguments, applicant=False, java=False, success=True, **settings):
        """Execute one new process and check its actual status."""
        environment = dict(self.environment, **settings)
        if self.engine == "native":
            environment.update(ZEROECHO_APP_HOME=str(APP), ZEROECHO_PKI_STATE_DIR=str(self.state),
                               ZEROECHO_PROFILES_DIR=str(REPOSITORY / "deploy/pki-server/profiles"))
            if java:
                # The scenario verifier uses Java's home-directory owner as its
                # reference. The smoke workspace belongs to the invoking UID.
                command = ["java", f"-Duser.home={self.output}", "-cp", str(APP / "lib/*"), *arguments]
            else:
                command = [sys.executable, str(REPOSITORY / "deploy/pki-cli/entrypoint.py"), *arguments]
        else:
            command = [self.engine, "run", "--rm", "--pull=never", "--network", "none",
                       "--user", f"{os.getuid()}:{os.getgid()}"]
            suffix = ""
            if self.engine == "podman":
                command.extend(["--userns=keep-id"])
                suffix = ":z"
            command.extend(["-v", f"{self.output}:/work{suffix}"])
            if not applicant:
                command.extend(["-v", f"{self.state}:/var/lib/zeroecho{suffix}", "-e", "ZEROECHO_KEYRING_PASSWORD"])
            command.extend(["-e", "ZEROECHO_CSR_PASSWORD"])
            for name in settings:
                command.extend(["-e", name])
            if java:
                # An arbitrary numeric container UID may have no passwd entry.
                # /work is its private, caller-owned bind mount in this test.
                command.extend(["--entrypoint", "java", self.image, "-Duser.home=/work",
                                "-cp", "/opt/zeroecho/app/lib/*", *arguments])
            else:
                command.extend([self.image, *arguments])
        if applicant:
            environment.pop("ZEROECHO_KEYRING_PASSWORD", None)
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=360)
        if (result.returncode == 0) != success:
            print(result.stdout[-2000:], file=sys.stderr)
            print(result.stderr[-2000:], file=sys.stderr)
            raise AssertionError(f"Unexpected exit {result.returncode} for {arguments[0]}")
        return result.stdout


def require_pem_matches_der(directory, basename, label):
    """Check caller ownership, private permissions and identical PEM and DER bytes."""
    pem_path = directory / f"{basename}.pem"
    der_path = directory / f"{basename}.der"
    for path in (pem_path, der_path):
        attributes = path.stat()
        assert attributes.st_uid == os.getuid(), f"Unexpected file owner: {path} (UID {attributes.st_uid})"
        assert attributes.st_mode & 0o777 == 0o600, f"Expected mode 0600: {path}"
    pem = pem_path.read_text()
    assert pem.startswith(f"-----BEGIN {label}-----\n")
    assert pem.endswith(f"-----END {label}-----\n")
    der = der_path.read_bytes()
    assert base64.b64decode("".join(pem.splitlines()[1:-1]), validate=True) == der
    return der


def exercise(harness, variant, leaf_algorithm, profile):
    """Create a CA, generate an independent CSR and issue it in separate processes."""
    assert "ca-create" in harness.invoke("--help")
    assert json.loads(harness.invoke("capabilities", applicant=True))["capabilities"]
    root = json.loads(harness.invoke("ca-create", "--output-dir", harness.path("root"),
                                    ZEROECHO_CA_SUBJECT=f"CN=ZeroEcho {variant} smoke root",
                                    ZEROECHO_CA_ALGORITHM=variant))
    root_der = require_pem_matches_der(harness.output / "root", "certificate", "CERTIFICATE")
    assert root["credentialId"] == "x509:" + hashlib.sha256(root_der).hexdigest()
    verify = harness.invoke("zeroecho.pki.cli.CertificateScenarioCrypto", "verify-chain",
                            harness.path("root/certificate.pem"), java=True)
    assert "VERIFIED issuer-chain certificates=1" in verify
    harness.invoke("csr-create", "--subject", "CN=service.internal.example", "--dns", "service.internal.example",
                   "--algorithm", leaf_algorithm, "--output-dir", harness.path("request"), applicant=True)
    require_pem_matches_der(harness.output / "request", "request", "CERTIFICATE REQUEST")
    private_key = harness.output / "request/private-key.pem"
    assert private_key.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert private_key.stat().st_mode & 0o777 == 0o600
    leaf = json.loads(harness.invoke("issue", "--csr", harness.path("request/request.der"),
                                    "--profile", profile, "--output-dir", harness.path("leaf")))
    leaf_der = require_pem_matches_der(harness.output / "leaf", "certificate", "CERTIFICATE")
    assert leaf["credentialId"] == "x509:" + hashlib.sha256(leaf_der).hexdigest()
    assert leaf["authorityId"] == root["authorityId"]
    inventory = json.loads(harness.invoke("pki", "credential.inspect", "--credential-id",
                                         leaf["credentialId"], "--output", "json"))
    certificate = inventory["steps"][0]["output"]
    assert inventory["status"] == "SUCCEEDED"
    assert certificate["subjectRef"] == "CN=service.internal.example"
    assert certificate["profileId"] == profile
    assert certificate["authorityId"] == root["authorityId"]
    harness.invoke("export", "--credential-id", leaf["credentialId"], "--output-dir", harness.path("exported"))
    assert (harness.output / "exported/certificate.der").read_bytes() == leaf_der
    # Fresh initialization must never replace a durable CA or its key.
    manifest = (harness.state / "ca.json").read_bytes()
    harness.invoke("ca-create", "--subject", "CN=Unexpected", "--output-dir", harness.path("another-root"),
                   success=False)
    assert (harness.state / "ca.json").read_bytes() == manifest
    print(f"Verified {variant} CA and {leaf_algorithm} leaf using {harness.engine}", flush=True)


def main():
    """Run three signing modes before the image publisher is allowed to push."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman", "native"), required=True)
    parser.add_argument("--image", help="locally built image reference")
    args = parser.parse_args()
    if args.engine != "native" and not args.image:
        parser.error("--image is required for a container engine")
    for variant, leaf, profile in (("rsa4096", "ECDSA", "server-tls"),
                                   ("mldsa87", "ML-DSA-87", "server-tls-pqc"),
                                   ("hybrid", "ML-DSA-87", "server-tls-pqc")):
        with tempfile.TemporaryDirectory(prefix="zeroecho-cli-smoke-") as directory:
            exercise(Harness(args.engine, args.image, Path(directory)), variant, leaf, profile)


if __name__ == "__main__":
    main()
