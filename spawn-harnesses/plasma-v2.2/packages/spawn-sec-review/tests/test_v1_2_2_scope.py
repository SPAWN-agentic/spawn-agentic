"""spawn-sec-review 1.2.2: sensitive scope roots and the optional HMAC signer (stdlib unittest)."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(PKG))
for p in (ROOT, PKG):
    if p not in sys.path:
        sys.path.insert(0, p)

import reviewer  # noqa: E402
import scope  # noqa: E402

KEY = "unit-test-signer-" + "k" * 8  # synthetic signer for tests only


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ssr-122-")
        self.repo = os.path.join(self.tmp, "repo")
        write(os.path.join(self.repo, "a.py"), "x = 1\n")
        env = {k: v for k, v in os.environ.items() if k != scope.AUTH_KEY_ENV}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def auth(self, signer=None, **over):
        data = {"authorized_by": "Client Owner", "date": "2026-12-01", "scope_paths": [self.repo],
                "expires_at": "2099-01-01"}
        data.update(over)
        if signer:
            data["signature"] = scope.sign_auth(data, signer)
        return write(os.path.join(self.tmp, "scope.json"), json.dumps(data))

    def code(self, **kw):
        res, rc = reviewer.review(**kw)
        return res.get("code") if rc == 2 else rc


class SensitiveScopes(Base):
    def test_system_and_shared_roots_refused(self):
        for root in ("/etc", "/tmp", "/var", "/root", "/usr"):
            if not os.path.isdir(root):
                continue
            with self.subTest(root=root):
                self.assertEqual("AUTH_SCOPE_SENSITIVE", self.code(target=self.repo, auth_file=self.auth(scope_paths=[root])))

    def test_inside_os_folder_refused(self):
        if os.path.isdir("/etc"):
            target = "/etc/hostname" if os.path.exists("/etc/hostname") else "/etc"
            self.assertEqual("AUTH_SCOPE_SENSITIVE",
                             self.code(target=target, auth_file=self.auth(scope_paths=["/etc"])))

    def test_self_repo_system_folder_refused(self):
        if os.path.isdir("/etc"):
            self.assertEqual("TARGET_SENSITIVE", self.code(target="/etc", self_repo=True))

    def test_workspace_scope_still_works(self):
        self.assertIn(self.code(target=self.repo, auth_file=self.auth()), (0, 1))
        self.assertIn(self.code(target=self.repo, self_repo=True), (0, 1))

    def test_sensitive_root_helper(self):
        self.assertIsNotNone(scope.sensitive_root("/etc/ssl"))
        self.assertIsNotNone(scope.sensitive_root("/tmp"))
        self.assertIsNone(scope.sensitive_root(self.repo))


class Signer(Base):
    def test_unsigned_file_refused_when_key_set(self):
        with mock.patch.dict(os.environ, {scope.AUTH_KEY_ENV: KEY}):
            self.assertEqual("AUTH_SIGNATURE_INVALID", self.code(target=self.repo, auth_file=self.auth()))

    def test_wrong_signature_refused(self):
        with mock.patch.dict(os.environ, {scope.AUTH_KEY_ENV: KEY}):
            path = self.auth(signer="another-signer-key")
            self.assertEqual("AUTH_SIGNATURE_INVALID", self.code(target=self.repo, auth_file=path))

    def test_tampered_scope_refused(self):
        path = self.auth(signer=KEY)
        with open(path) as f:
            data = json.load(f)
        data["expires_at"] = "2199-01-01"
        write(path, json.dumps(data))
        with mock.patch.dict(os.environ, {scope.AUTH_KEY_ENV: KEY}):
            self.assertEqual("AUTH_SIGNATURE_INVALID", self.code(target=self.repo, auth_file=path))

    def test_valid_signature_accepted_and_reported(self):
        with mock.patch.dict(os.environ, {scope.AUTH_KEY_ENV: KEY}):
            sc = scope.resolve_scope(self.repo, auth_file=self.auth(signer=KEY))
        self.assertTrue(sc["signed"])

    def test_no_key_keeps_attestation_mode(self):
        sc = scope.resolve_scope(self.repo, auth_file=self.auth())
        self.assertFalse(sc["signed"])


if __name__ == "__main__":
    unittest.main()
