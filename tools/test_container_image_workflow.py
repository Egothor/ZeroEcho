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
"""Exercise the CI shell steps using synthetic GitHub and registry environments."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
SERVER = "ghcr.io/egothor/zeroecho-pki-server:1.2.3"
EDGE = "ghcr.io/egothor/zeroecho-pki-nginx:1.2.3"
CLI = "ghcr.io/egothor/zeroecho-pki-cli:1.2.3"
IMAGES = (SERVER, EDGE, CLI)
SHA = "a" * 40

# A command-level test double for the Docker CLI. No registry is contacted.
DOCKER = r"""#!/usr/bin/env python3
import os
import sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ['COMMAND_LOG']).open('a') as log:
    log.write(' '.join(args) + '\n')

def image_mode(reference):
    for suffix, variable in (('-pki-server:', 'SERVER_MODE'),
                             ('-pki-nginx:', 'EDGE_MODE'),
                             ('-pki-cli:', 'CLI_MODE')):
        if suffix in reference:
            return os.environ[variable]
    raise ValueError(f'Unexpected image reference: {reference}')

if args[0] == 'pull':
    mode = image_mode(args[-1])
    if mode == 'absent':
        print('manifest unknown', file=sys.stderr)
        sys.exit(1)
    if mode == 'denied':
        print('authentication denied', file=sys.stderr)
        sys.exit(1)
    if mode == 'unrelated-not-found':
        print('image config not found', file=sys.stderr)
        sys.exit(1)
    if mode == 'resolved-absent':
        ref = args[-1]
        print(f'failed to resolve reference "{ref}": {ref}: not found', file=sys.stderr)
        sys.exit(1)
elif args[:2] == ['image', 'inspect']:
    mode = image_mode(args[-1])
    if 'revision' in args[3]:
        print('wrong' if mode == 'conflict' else os.environ['GITHUB_SHA'])
    elif 'version' in args[3]:
        print('0.0.0' if mode == 'version-conflict' else os.environ['VERSION'])
    else:
        print(args[-1].rsplit(':', 1)[0] + '@sha256:' + 'b' * 64)
elif args[:3] == ['buildx', 'imagetools', 'inspect']:
    wrong = os.environ.get('WRONG_DIGEST_IMAGE') == args[-1]
    print('Digest: sha256:' + ('c' if wrong else 'b') * 64)
"""


@unittest.skipIf(yaml is None, "PyYAML is required to read GitHub Actions step definitions")
class ContainerImageWorkflowTest(unittest.TestCase):
    def setUp(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/container-images.yml").read_text())
        self.steps = workflow["jobs"]["publish"]["steps"]
        self.scripts = {step["name"]: step["run"] for step in self.steps if "run" in step}
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        working = Path(self.directory.name)
        self.log = working / "commands"
        self.log.touch()
        self.output = working / "output"
        self.summary = working / "summary"
        docker = working / "docker"
        docker.write_text(DOCKER)
        docker.chmod(0o700)
        self.environment = dict(os.environ, PATH=f"{working}:{os.environ['PATH']}",
                                COMMAND_LOG=str(self.log), GITHUB_OUTPUT=str(self.output),
                                GITHUB_STEP_SUMMARY=str(self.summary), GITHUB_SHA=SHA,
                                GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="Egothor/ZeroEcho",
                                GITHUB_RUN_ID="44", GITHUB_RUN_ATTEMPT="2", REPOSITORY="Egothor/ZeroEcho",
                                REF_NAME="release@1.2.3", REF_TYPE="tag", EVENT_NAME="push",
                                SERVER_IMAGE=SERVER, NGINX_IMAGE=EDGE, CLI_IMAGE=CLI, VERSION="1.2.3",
                                REQUESTED_VERSION="", VERSIONED="true",
                                SERVER_MODE="absent", EDGE_MODE="absent", CLI_MODE="absent",
                                WRONG_DIGEST_IMAGE="")

    def run_step(self, name, **overrides):
        """Execute an exact workflow step with a synthetic environment."""
        return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", self.scripts[name]], cwd=ROOT,
                              env=dict(self.environment, **overrides), capture_output=True, text=True)

    def test_each_image_has_revision_specific_usage_metadata(self):
        result = self.run_step("Build container images")
        self.assertEqual(0, result.returncode, result.stderr)
        commands = self.log.read_text().splitlines()
        self.assertEqual(3, len(commands))
        for command, name, reference in zip(commands, ("pki-server", "nginx", "pki-cli"), IMAGES):
            with self.subTest(image=name):
                guide = f"documentation/deployment/image-{name}.md"
                self.assertIn(f"org.opencontainers.image.documentation=https://github.com/Egothor/ZeroEcho/blob/{SHA}/{guide}", command)
                self.assertIn(f"org.opencontainers.image.revision={SHA}", command)
                self.assertIn("org.opencontainers.image.version=1.2.3", command)
                self.assertIn("org.opencontainers.image.licenses=BSD-3-Clause", command)
                self.assertIn("org.opencontainers.image.created=", command)
                self.assertIn("--target runtime", command)
                self.assertIn(f"-f deploy/{name}/Dockerfile", command)
                self.assertIn(f"-t {reference}", command)
                dockerfile = (ROOT / f"deploy/{name}/Dockerfile").read_text()
                self.assertIn(f"COPY {guide} /usr/share/doc/zeroecho/README.md", dockerfile)
                self.assertTrue((ROOT / guide).is_file())
                description = dockerfile.split('org.opencontainers.image.description="', 1)[1].split('"', 1)[0]
                self.assertLessEqual(len(description), 512)
                self.assertIn(f"org.opencontainers.image.description={description}", command)
                self.assertIn("This product includes software developed by the Egothor project.", description)

    def test_cli_image_lifecycle_must_pass_before_publishing(self):
        names = [step.get("name") for step in self.steps]
        build = names.index("Build container images")
        smoke = names.index("Verify PKI CLI image lifecycle")
        publish = names.index("Publish built images")
        self.assertLess(build, smoke)
        self.assertLess(smoke, publish)
        self.assertEqual(self.steps[smoke]["env"]["CLI_IMAGE"], "${{ steps.images.outputs.cli }}")
        self.assertEqual(self.steps[smoke]["run"],
                         'python3 deploy/test_pki_cli_image.py --engine docker --image "$CLI_IMAGE"')
        self.assertFalse(self.steps[smoke].get("continue-on-error", False))
        self.assertNotIn("if", self.steps[publish])

    def test_release_invokes_the_same_container_publication_workflow(self):
        release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
        job = release["jobs"]["container-images"]
        self.assertEqual("release", job["needs"])
        self.assertEqual("./.github/workflows/container-images.yml", job["uses"])
        self.assertEqual("write", job["permissions"]["packages"])

    def test_release_and_manual_tags_are_distinct(self):
        result = self.run_step("Select image names and version")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(f"server={SERVER}", self.output.read_text())
        self.assertIn(f"nginx={EDGE}", self.output.read_text())
        self.assertIn(f"cli={CLI}", self.output.read_text())
        self.assertIn("versioned=true", self.output.read_text())
        self.output.unlink()
        result = self.run_step("Select image names and version", EVENT_NAME="workflow_dispatch")
        self.assertEqual(0, result.returncode, result.stderr)
        for name in ("pki-server", "pki-nginx", "pki-cli"):
            self.assertIn(f"zeroecho-{name}:manual-aaaaaaaaaaaa-44-2", self.output.read_text())
        self.assertIn("version=0.0.0-manual-aaaaaaaaaaaa-44-2", self.output.read_text())
        self.assertIn("versioned=false", self.output.read_text())

    def test_manual_requested_version_selects_protected_numeric_tags(self):
        result = self.run_step("Select image names and version", EVENT_NAME="workflow_dispatch",
                               REF_NAME="main", REF_TYPE="branch", REQUESTED_VERSION="1.2.3")
        self.assertEqual(0, result.returncode, result.stderr)
        outputs = dict(line.split("=", 1) for line in self.output.read_text().splitlines())
        self.assertEqual({"server": SERVER, "nginx": EDGE, "cli": CLI, "version": "1.2.3", "versioned": "true"}, outputs)
        result = self.run_step("Publish built images", EVENT_NAME="workflow_dispatch",
                               VERSIONED=outputs["versioned"], SERVER_MODE="existing")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn(f"push {SERVER}", self.log.read_text())
        self.assertIn(f"push {EDGE}", self.log.read_text())
        self.assertIn(f"push {CLI}", self.log.read_text())

    def test_requested_version_does_not_override_automatic_release_tag(self):
        result = self.run_step("Select image names and version", REQUESTED_VERSION="2.0.0")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(f"server={SERVER}", self.output.read_text())
        self.assertIn(f"nginx={EDGE}", self.output.read_text())
        self.assertIn(f"cli={CLI}", self.output.read_text())

    def test_invalid_manual_version_is_rejected(self):
        for version in ("1.2", "01.2.3", "release@1.2.3", "latest", "1.2.3-rc1", "1.2.3\nversioned=false"):
            with self.subTest(version=version):
                result = self.run_step("Select image names and version", EVENT_NAME="workflow_dispatch",
                                       REQUESTED_VERSION=version)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse(self.output.exists())

    def test_invalid_release_tag_is_rejected(self):
        result = self.run_step("Select image names and version", REF_NAME="release@bad")
        self.assertNotEqual(0, result.returncode)
        self.assertFalse(self.output.exists())

    def test_manual_publication_pushes_all_images_and_records_digests(self):
        result = self.run_step("Publish built images", EVENT_NAME="workflow_dispatch", VERSIONED="false")
        self.assertEqual(0, result.returncode, result.stderr)
        commands = self.log.read_text()
        for image in IMAGES:
            self.assertIn(f"push {image}", commands)
            self.assertIn(f"{image.rsplit(':', 1)[0]}@sha256:" + "b" * 64, self.summary.read_text())
        self.assertNotIn("pull ", commands)
        self.assertEqual(3, commands.count("buildx imagetools inspect"))
        self.assertIn(f"https://github.com/Egothor/ZeroEcho/blob/{SHA}/documentation/deployment/image-pki-cli.md", self.summary.read_text())

    def test_release_retry_preserves_existing_matching_image(self):
        result = self.run_step("Publish built images", SERVER_MODE="existing", CLI_MODE="existing")
        self.assertEqual(0, result.returncode, result.stderr)
        commands = self.log.read_text()
        self.assertNotIn(f"push {SERVER}", commands)
        self.assertIn(f"push {EDGE}", commands)
        self.assertNotIn(f"push {CLI}", commands)
        self.assertEqual(3, commands.count("buildx imagetools inspect"))

    def test_release_retry_publishes_only_missing_cli(self):
        result = self.run_step("Publish built images", SERVER_MODE="existing", EDGE_MODE="existing")
        self.assertEqual(0, result.returncode, result.stderr)
        commands = self.log.read_text().splitlines()
        self.assertEqual([f"push {CLI}"], [command for command in commands if command.startswith("push ")])
        self.assertEqual([f"pull {image}" for image in IMAGES],
                         [command for command in commands[:commands.index(f"push {CLI}")] if command.startswith("pull ")])
        self.assertIn(f"buildx imagetools inspect {CLI}", commands)

    def test_release_retry_verifies_all_existing_images_without_pushing(self):
        result = self.run_step("Publish built images", SERVER_MODE="existing", EDGE_MODE="existing", CLI_MODE="existing")
        self.assertEqual(0, result.returncode, result.stderr)
        commands = self.log.read_text().splitlines()
        self.assertFalse(any(command.startswith("push ") for command in commands))
        self.assertEqual([f"buildx imagetools inspect {image}" for image in IMAGES],
                         [command for command in commands if command.startswith("buildx imagetools inspect ")])

    def test_confirmed_absence_allows_release_publication(self):
        result = self.run_step("Publish built images", CLI_MODE="resolved-absent")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(f"push {CLI}", self.log.read_text())

    def test_mismatched_remote_tag_fails_verification(self):
        for image in IMAGES:
            with self.subTest(image=image):
                result = self.run_step("Publish built images", WRONG_DIGEST_IMAGE=image)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse(self.summary.exists())

    def test_conflict_or_registry_error_refuses_all_pushes(self):
        for image_mode in ("SERVER_MODE", "EDGE_MODE", "CLI_MODE"):
            for mode in ("conflict", "version-conflict", "denied", "unrelated-not-found"):
                with self.subTest(image_mode=image_mode, mode=mode):
                    self.log.write_text("")
                    result = self.run_step("Publish built images", **{image_mode: mode})
                    self.assertNotEqual(0, result.returncode)
                    self.assertNotIn("push ", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
