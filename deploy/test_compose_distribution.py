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

"""Resolve the distribution templates using installed Compose providers."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

COMPOSE_DIR = Path(__file__).resolve().parent / "compose"


class ComposeDistributionTest(unittest.TestCase):
    def setUp(self):
        self.providers = []
        if shutil.which("podman-compose"):
            try:
                import yaml
            except ImportError:
                pass
            else:
                self.providers.append((["podman-compose", "--dry-run"], [], yaml.safe_load))
        if shutil.which("docker") and subprocess.run(["docker", "compose", "version"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            self.providers.append((["docker", "compose"], ["--format", "json"], json.loads))
        if not self.providers:
            self.skipTest("No Compose configuration parser available")
        self.settings = dict(line.split("=", 1) for line in
                             (COMPOSE_DIR / "compose-settings.example").read_text().splitlines()
                             if line and not line.startswith("#"))
        for name in self.settings:
            if name.endswith("_PASSWORD"):
                self.settings[name] = "synthetic-test-password"
        self.environment = {name: value for name, value in os.environ.items()
                            if not name.startswith(("ZEROECHO_", "NGINX_", "PKI_", "COMPOSE_"))}

    def resolve(self, provider, settings):
        """Use a private synthetic settings file and return the provider's actual result."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.conf"
            path.write_text("".join(f"{name}={value}\n" for name, value in settings.items()))
            command, options, _ = provider
            return subprocess.run([*command, "--env-file", str(path), "-f",
                                   str(COMPOSE_DIR / "docker-compose.yml"), "config", *options],
                                  env=self.environment, text=True, capture_output=True)

    def test_explicit_registry_images_bind_sources_and_ports(self):
        settings = dict(self.settings, ZEROECHO_SELINUX_SUFFIX=",z", ZEROECHO_BUILD_VERSION="1.2.3",
                        NGINX_PUBLISH_HTTPS="9443",
                        NGINX_PUBLISH_HTTP="9080")
        for provider in self.providers:
            with self.subTest(provider=provider[0]):
                result = self.resolve(provider, settings)
                self.assertEqual(0, result.returncode, result.stderr)
                model = provider[2](result.stdout)
                server, edge = model["services"]["pki-server"], model["services"]["nginx"]
                self.assertEqual(settings["ZEROECHO_PKI_SERVER_IMAGE"], server["image"])
                self.assertEqual(settings["ZEROECHO_PKI_NGINX_IMAGE"], edge["image"])
                self.assertFalse(server.get("ports"))
                self.assertEqual("never", server["pull_policy"])
                self.assertEqual("never", edge["pull_policy"])
                for service in (server, edge):
                    arguments = service["build"]["args"]
                    if isinstance(arguments, list):
                        arguments = dict(argument.split("=", 1) for argument in arguments)
                    self.assertEqual("1.2.3", arguments["ZEROECHO_BUILD_VERSION"])
                self.assertEqual("9443", str(edge["environment"]["NGINX_PUBLIC_HTTPS_PORT"]))
                for name, target in (("STORE", "store-container"), ("KEYRING", "keyring"),
                                     ("ARTIFACTS", "artifacts"), ("AUDIT", "audit")):
                    source = settings[f"ZEROECHO_{name}_SOURCE"]
                    mount = next(item for item in server["volumes"]
                                 if f"/var/lib/zeroecho/{target}" in str(item))
                    if isinstance(mount, dict):
                        self.assertEqual(source, mount["source"])
                        self.assertEqual("bind", mount["type"])
                        self.assertFalse(mount.get("read_only", False))
                    else:
                        self.assertEqual(f"{source}:/var/lib/zeroecho/{target}:rw,z", mount)
                # Each read-only configuration and TLS mount delegates SELinux
                # relabeling to the engine, including on rootless installations.
                read_only_mounts = [mount for service in (server, edge)
                                    for mount in service["volumes"]
                                    if isinstance(mount, dict) and mount.get("read_only")]
                self.assertEqual(8, len(read_only_mounts))
                for mount in read_only_mounts:
                    self.assertEqual("bind", mount["type"])
                    self.assertEqual("z", mount["bind"]["selinux"])
                self.assertEqual(2, len(edge["ports"]))
                self.assertIn("9443", str(edge["ports"]))
                self.assertIn("9080", str(edge["ports"]))
                self.assertNotIn("ZEROECHO_KEYRING_PASSWORD", edge["environment"])

    def test_default_named_volumes_and_local_images(self):
        settings = {name: value for name, value in self.settings.items()
                    if not name.endswith(("_SOURCE", "_IMAGE"))}
        for provider in self.providers:
            with self.subTest(provider=provider[0]):
                result = self.resolve(provider, settings)
                self.assertEqual(0, result.returncode, result.stderr)
                model = provider[2](result.stdout)
                server = model["services"]["pki-server"]
                self.assertEqual("zeroecho/pki-server:latest", server["image"])
                self.assertEqual("zeroecho/pki-nginx:latest", model["services"]["nginx"]["image"])
                for name, target in (("store", "store-container"), ("keyring", "keyring"),
                                     ("artifacts", "artifacts"), ("audit", "audit")):
                    mount = next(item for item in server["volumes"]
                                 if f"/var/lib/zeroecho/{target}" in str(item))
                    if isinstance(mount, dict):
                        self.assertEqual(name, mount["source"])
                        self.assertEqual("volume", mount["type"])
                    else:
                        self.assertEqual(f"{name}:/var/lib/zeroecho/{target}:rw", mount)

    def test_missing_secret_refuses_configuration(self):
        settings = dict(self.settings, ZEROECHO_KEYRING_PASSWORD="")
        for provider in self.providers:
            with self.subTest(provider=provider[0]):
                self.assertNotEqual(0, self.resolve(provider, settings).returncode)


if __name__ == "__main__":
    unittest.main()
