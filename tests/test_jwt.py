"""Standard JWT (RFC 7515/7519, HS256): published test vector, an independent library, attacks and key rotation."""

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from agentwarden.__main__ import main
from agentwarden.core import MAX_TTL, Directory, TokenError, key_id, sign_hs256

try:
    import jwt as pyjwt  # an independent implementation, when installed
except ImportError:
    pyjwt = None


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class VectorTests(unittest.TestCase):
    def test_rfc7515_appendix_a1(self):
        """The HS256 example in RFC 7515 Appendix A.1: exact bytes in, exact signature out."""
        key = base64.urlsafe_b64decode(
            "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow" + "=="
        )
        header = b'{"typ":"JWT",\r\n "alg":"HS256"}'
        payload = b'{"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}'
        self.assertEqual(b64(header), "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9")
        signing_input = f"{b64(header)}.{b64(payload)}".encode()
        self.assertEqual(sign_hs256(key, signing_input), "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = os.path.join(self.tmp.name, "w.json")
        self.env = mock.patch.dict(os.environ, {"AGENTWARDEN_SECRET": "", "AGENTWARDEN_OLD_SECRETS": ""})
        self.env.start()
        self.d = Directory(self.store)
        self.d.add_role("support", allow=["read:crm/*"])
        self.d.add_agent("bot1", "a@x.com", ["support"])
        self.d.save()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_header_and_claims_are_standard(self):
        tok = self.d.issue_token("bot1", ttl=300, now=1_000_000)
        head = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
        self.assertEqual(head, {"alg": "HS256", "typ": "JWT", "kid": key_id(self.d.secret)})
        claims = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
        self.assertEqual((claims["sub"], claims["iss"], claims["exp"] - claims["iat"]), ("bot1", "agentwarden", 300))

    @unittest.skipUnless(pyjwt, "PyJWT not installed")
    def test_any_jwt_library_verifies_our_tokens(self):
        tok = self.d.issue_token("bot1")
        claims = pyjwt.decode(tok, self.d.secret, algorithms=["HS256"], issuer="agentwarden")
        self.assertEqual(claims["sub"], "bot1")
        theirs = pyjwt.encode(
            {"sub": "bot1", "roles": ["support"], "exp": 2**31, "jti": "abc", "iss": "agentwarden"},
            self.d.secret,
            algorithm="HS256",
        )
        self.assertEqual(self.d.verify_token(theirs)["sub"], "bot1")  # and we verify theirs

    def test_algorithm_confusion_is_refused(self):
        tok = self.d.issue_token("bot1")
        _, body, _ = tok.split(".")
        for head in ({"alg": "none", "typ": "JWT"}, {"alg": "HS512", "typ": "JWT"}, {"alg": "RS256"}):
            forged = f"{b64(json.dumps(head).encode())}.{body}."
            with self.assertRaises(TokenError):
                self.d.verify_token(forged)
        with self.assertRaisesRegex(TokenError, "bad signature"):
            self.d.verify_token(tok[:-2] + ("AA" if not tok.endswith("AA") else "BB"))

    def test_rotation_keeps_old_tokens_until_retired(self):
        old_tok = self.d.issue_token("bot1", ttl=600)
        old_kid = key_id(self.d.secret)
        new_kid = self.d.rotate_key(now=1_000)
        self.assertNotEqual(old_kid, new_kid)
        fresh = Directory(self.store)  # a restart picks up both keys from disk
        self.assertEqual(fresh.verify_token(old_tok)["sub"], "bot1")
        new_tok = fresh.issue_token("bot1")
        self.assertIn(new_kid, base64.urlsafe_b64decode(new_tok.split(".")[0] + "==").decode())
        self.assertEqual(fresh.retire_keys(now=1_000 + MAX_TTL + 1), 1)
        with self.assertRaises(TokenError):
            Directory(self.store).verify_token(old_tok)
        self.assertEqual(Directory(self.store).verify_token(new_tok)["sub"], "bot1")

    def test_env_keys_rotate_through_the_environment(self):
        with mock.patch.dict(os.environ, {"AGENTWARDEN_SECRET": "k1"}):
            tok = Directory(self.store).issue_token("bot1")
            with self.assertRaisesRegex(TokenError, "AGENTWARDEN_OLD_SECRETS"):
                Directory(self.store).rotate_key()
        with mock.patch.dict(os.environ, {"AGENTWARDEN_SECRET": "k2", "AGENTWARDEN_OLD_SECRETS": "k1"}):
            self.assertEqual(Directory(self.store).verify_token(tok)["sub"], "bot1")
        no_old = {"AGENTWARDEN_SECRET": "k2", "AGENTWARDEN_OLD_SECRETS": ""}
        with mock.patch.dict(os.environ, no_old), self.assertRaises(TokenError):
            Directory(self.store).verify_token(tok)

    def test_cli_key_commands(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--store", self.store, "key", "rotate"]), 0)
            self.assertEqual(main(["--store", self.store, "key", "retire"]), 0)
        self.assertIn("new signing key", out.getvalue())
        self.assertIn("retired 0 old key(s)", out.getvalue())


if __name__ == "__main__":
    unittest.main()
