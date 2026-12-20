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

"""Exercise existing-settings site preparation and guarded incomplete recovery."""
import contextlib
import fcntl
import os
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dotenv import dotenv_values
import prepare_compose_site as provision


class PrepareComposeSiteTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.base = self.root / "site"
        self.source = self.root / "original.conf"
        self.target = self.root / "settings.conf"
        raw = (provision.REPOSITORY / "deploy/compose/compose-settings.example").read_text()
        raw = raw.replace("/srv/zeroecho", str(self.base)).replace("REPLACE_WITH_TAG", "1.2.2")
        raw = raw.replace("ZEROECHO_TLS_HOST_DIR=" + str(self.base / "tls/server"),
                          "ZEROECHO_TLS_HOST_DIR=" + str(self.base / "custom/server-material"))
        for index, name in enumerate(provision.RUNTIME_PASSWORDS):
            raw = raw.replace(name + "=\n", name + "='synthetic password " + str(index) + "'\n")
        self.source.write_text(raw)
        self.original = raw

    def test_prepare_preserves_settings_and_recovers_incomplete_site(self):
        if not shutil.which("openssl") or "-jdktrust" not in subprocess.run(["openssl", "pkcs12", "-help"], capture_output=True, text=True).stderr:
            self.skipTest("OpenSSL with Java trust-store support is required")
        self.base.mkdir()
        (self.base / "partial-ca").write_text("retain me")
        self.original = self.original.replace("ZEROECHO_DEPLOYMENT_CA_PASSWORD=\n",
                                              "ZEROECHO_DEPLOYMENT_CA_PASSWORD='existing CA password'\n")
        self.source.write_text(self.original)
        provision.prepare(self.source, self.target, self.base, recover=True)
        original = dotenv_values(self.source)
        prepared = dotenv_values(self.target)
        for key, value in original.items():
            if key not in provision.PROVISIONING_PASSWORDS or value:
                self.assertEqual(prepared[key], original[key])
        self.assertEqual(self.original, self.source.read_text())
        for name in provision.PROVISIONING_PASSWORDS:
            self.assertTrue(prepared[name])
        self.assertEqual(0o600, self.target.stat().st_mode & 0o777)
        self.assertTrue((self.base / "custom/server-material/server-identity.p12").is_file())
        self.assertTrue((self.base / "tls/health/health-ca.pem").is_file())
        archived = list(self.root.glob("site.incomplete-*"))
        self.assertEqual(1, len(archived))
        self.assertEqual("retain me", (archived[0] / "partial-ca").read_text())
        for path, variable in ((self.base / "custom/server-material/server-identity.p12", provision.RUNTIME_PASSWORDS[1]),
                               (self.base / "logins/administrator.p12", provision.PROVISIONING_PASSWORDS[1])):
            import os
            result = subprocess.run(["openssl", "pkcs12", "-in", str(path), "-passin", "env:TEST_P12_PASSWORD", "-noout"],
                                    env=dict(os.environ, TEST_P12_PASSWORD=prepared[variable]), capture_output=True)
            self.assertEqual(0, result.returncode)

    def test_service_owned_site_under_protected_parent_requires_no_sudo(self):
        if not shutil.which("openssl") or "-jdktrust" not in subprocess.run(["openssl", "pkcs12", "-help"], capture_output=True, text=True).stderr:
            self.skipTest("OpenSSL with Java trust-store support is required")
        self.base.mkdir()
        (self.base / "partial-ca").write_text("retain me")
        access = os.access

        def protected_parent(path, mode):
            if path == self.root and mode == os.W_OK:
                return False
            return access(path, mode)

        with patch.object(provision.os, "access", side_effect=protected_parent):
            provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertTrue((self.base / "logins/administrator.p12").is_file())
        archived = list(self.base.glob(".zeroecho-incomplete-*"))
        self.assertEqual(1, len(archived))
        self.assertEqual("retain me", (archived[0] / "partial-ca").read_text())

    def test_in_place_failed_settings_publication_restores_site(self):
        if not shutil.which("openssl") or "-jdktrust" not in subprocess.run(["openssl", "pkcs12", "-help"], capture_output=True, text=True).stderr:
            self.skipTest("OpenSSL with Java trust-store support is required")
        self.base.mkdir()
        (self.base / "partial-ca").write_text("retain me")
        previous = self.original + "\n# previous settings\n"
        self.target.write_text(previous)
        access = os.access
        move = provision._move_site

        def protected_parent(path, mode):
            return False if path == self.root and mode == os.W_OK else access(path, mode)

        def fail_settings_publication(source, target):
            if source.name.startswith(".zeroecho-settings-"):
                raise OSError("synthetic publication failure")
            return move(source, target)

        with patch.object(provision.os, "access", side_effect=protected_parent), \
                patch.object(provision, "_move_site", side_effect=fail_settings_publication):
            with self.assertRaisesRegex(OSError, "synthetic publication failure"):
                provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertEqual("retain me", (self.base / "partial-ca").read_text())
        self.assertEqual(previous, self.target.read_text())
        self.assertFalse((self.base / "keyring").exists())
        self.assertFalse(list(self.base.glob(".zeroecho-incomplete-*")))

    def test_concurrent_preparation_is_rejected(self):
        lock = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "Another site preparation is in progress"):
                provision.prepare(self.source, self.target, self.base, recover=False)
        finally:
            os.close(lock)
        self.assertFalse(self.base.exists())

    def test_prepare_refuses_nonempty_state_without_modifying_it(self):
        store = self.base / "store-container"
        store.mkdir(parents=True)
        marker = store / "keep"
        marker.write_text("state")
        with self.assertRaisesRegex(ValueError, "existing PKI state"):
            provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertEqual("state", marker.read_text())
        self.assertFalse(self.target.exists())

    def test_failed_settings_publication_restores_previous_site_and_settings(self):
        if not shutil.which("openssl") or "-jdktrust" not in subprocess.run(["openssl", "pkcs12", "-help"], capture_output=True, text=True).stderr:
            self.skipTest("OpenSSL with Java trust-store support is required")
        self.base.mkdir()
        marker = self.base / "partial"
        marker.write_text("original site")
        previous = self.original + "\n# original destination\n"
        self.target.write_text(previous)
        move = provision._move_site

        def fail_settings_publication(source, target):
            if source.name.startswith(".zeroecho-settings-"):
                raise OSError("synthetic publication failure")
            return move(source, target)

        with patch.object(provision, "_move_site", side_effect=fail_settings_publication):
            with self.assertRaisesRegex(OSError, "synthetic publication failure"):
                provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertEqual("original site", marker.read_text())
        self.assertEqual(previous, self.target.read_text())

    def test_rejects_overlapping_state_paths(self):
        self.source.write_text(self.original.replace(str(self.base / "keyring"), str(self.base / "store-container/keys")))
        with self.assertRaisesRegex(ValueError, "Overlapping site paths"):
            provision.prepare(self.source, self.target, self.base, recover=False)
        self.assertFalse(self.base.exists())

    def test_existing_destination_state_path_is_protected_during_recovery(self):
        previous_store = self.base / "previous-store"
        previous_store.mkdir(parents=True)
        (previous_store / "existing-state").touch()
        self.target.write_text(self.original.replace(str(self.base / "store-container"), str(previous_store)))
        with self.assertRaisesRegex(ValueError, "existing PKI state"):
            provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertTrue((previous_store / "existing-state").exists())

    def test_prepare_requires_explicit_recovery_and_runtime_passwords(self):
        self.base.mkdir()
        (self.base / "partial-input").touch()
        with self.assertRaisesRegex(ValueError, "Site already exists"):
            provision.prepare(self.source, self.target, self.base, recover=False)
        self.source.write_text(self.original.replace("ZEROECHO_KEYRING_PASSWORD='synthetic password 0'", "ZEROECHO_KEYRING_PASSWORD="))
        with self.assertRaisesRegex(ValueError, "ZEROECHO_KEYRING_PASSWORD"):
            provision.prepare(self.source, self.target, self.base, recover=True)
        self.assertFalse(self.target.exists())

    def test_main_prints_shell_quoted_nonsecret_runtime_settings(self):
        with patch("sys.argv", ["prepare_compose_site.py", "--settings", str(self.source), "--print-runtime-settings"]), contextlib.redirect_stdout(io.StringIO()) as output:
            provision.main()
        self.assertIn("ZEROECHO_PKI_SERVER_IMAGE=ghcr.io/egothor/zeroecho-pki-server:1.2.2", output.getvalue())
        self.assertNotIn("PASSWORD", output.getvalue())
        self.assertNotIn("synthetic password", output.getvalue())


if __name__ == "__main__":
    unittest.main()
