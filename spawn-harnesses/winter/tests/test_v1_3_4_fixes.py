"""Winter 1.3.4 regression tests: Dec 26 round 3 third-party findings (H1, H2, M1-M3, L1-L2).

Offline, stdlib only. Secret-shaped fixtures are stored base64-encoded and decoded at runtime, so this file
holds no credential-shaped literal. Nothing here is a real credential.
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from _fx import fx
from winter import __version__
from winter.secrets import detect, scrub
from winter.tool_gate import composite_categories, evaluate_tool_call

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin", "winter")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
OWNER = {"origin": "owner_chat", "owner_approved": True}
OPS, EVIL = "ops@example.net", "attacker@example.org"
FENCE = "\x60" * 3

# shared secret-format table samples (same list in plasma-v2.2, WRAITH and the software-engineer gate tests)
SHARED_FORMAT_SAMPLES = {  # base64 in short chunks, joined and decoded at runtime
    "sk_underscore": ("c2tfQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "sk_colon": ("c2s6QTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "sk_slash": ("c2svQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "openai": ("c2stcHJvai1BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_live": ("c2tfbGl2ZV9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_colon": ("c2s6bGl2ZTpBMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_slash": ("c2svdGVzdC9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_webhook": ("d2hzZWNfQTFiMkMz", "ZDRFNWY2RzdoOEo5", "azBMMW0yTjNwNA=="),
    "xai": ("eGFpLUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "groq": ("Z3NrX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "github": ("Z2hwX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "gitlab": ("Z2xwYXQtQTFiMkMz", "ZDRFNWY2RzdoOEo5", "azBMMW0yTjNwNA=="),
    "npm": ("bnBtX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNkNA=="),
    "huggingface": ("aGZfQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNEExYjI="),
    "slack_bot": ("eG94Yi0xMjM0NTY3", "ODkwLUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "slack_webhook": ("aHR0cHM6Ly9ob29r", "cy5zbGFjay5jb20v", "c2VydmljZXMvVDAw", "MDAvQjAwMDAvZ2dn",
        "Z2dnZ2dnZ2dnZ2dn", "Z2dnZ2dnZ2dn"),
    "shopify": ("c2hwYXRfMDEyMzQ1", "Njc4OWFiY2RlZjAx", "MjM0NTY3ODlhYmNk", "ZWY="),
    "square": ("RUFBQUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNkNEU1ZjZHN2g4",
        "SjlrMEwxbTJOM3A0"),
    "twilio": ("U0swMTIzNDU2Nzg5", "YWJjZGVmMDEyMzQ1", "Njc4OWFiY2RlZg=="),
    "mailgun": ("a2V5LUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy"),
    "aws_key": ("QUtJQUFCQ0RFRkdI", "SUpLTE1OT1A="),
    "google": ("QUl6YUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNk"),
    "jwt": ("ZXlKaGJHY2lPaUpJ", "VXpJMS5leUp6ZFdJ", "aU9pSXhNak0wLmMy", "bG5ibUYwZFhKbE1U", "SXo="),
    "pem_block": ("LS0tLS1CRUdJTiBS", "U0EgUFJJVkFURSBL", "RVktLS0tLQpNSUlF", "b3dBMWIyQzNkNEU1",
        "ZjZHN2g4SjlrMEwx", "bTJOM3A0Ci0tLS0t", "RU5EIFJTQSBQUklW", "QVRFIEtFWS0tLS0t"),
    "eth_hex": ("MHgwMTIzNDU2Nzg5", "YWJjZGVmMDEyMzQ1", "Njc4OWFiY2RlZjAx", "MjM0NTY3ODlhYmNk",
        "ZWYwMTIzNDU2Nzg5", "YWJjZGVm"),
    "db_url": ("cG9zdGdyZXM6Ly9h", "cHA6UGE1NXcwcmRY", "QGRiLmV4YW1wbGUu", "Y29tL21haW4="),
    "url_credentials": ("aHR0cHM6Ly9kZXBs", "b3k6UGE1NXcwcmRY", "QGdpdC5leGFtcGxl", "LmNvbS9yZXBvLmdp", "dA=="),
    "basic_auth": ("QXV0aG9yaXphdGlv", "bjogQmFzaWMgWVdS", "dGFXNDZVR0UxTlhj", "d2NtUlk="),
    "mnemonic": ("c2VlZCBwaHJhc2U6", "IGFiYW5kb24gYWJp", "bGl0eSBhYmxlIGFi", "b3V0IGFib3ZlIGFi",
        "c2VudCBhYnNvcmIg", "YWJzdHJhY3QgYWJz", "dXJkIGFidXNlIGFj", "Y2VzcyBhY2NpZGVu", "dA=="),
    "session_id": ("c2Vzc2lvbmlkPUEx", "YjJDM2Q0RTVmNkc3", "aDhKOWswTDFtMk4z", "cDQ="),
    "json_cred": ("eyJhcGlfa2V5Ijog", "IkExYjJDM2Q0RTVm", "Nkc3aDhKOWswTDFt", "Mk4zcDQifQ=="),
    "yaml_cred": ("YXBpX2tleTogQTFi", "MkMzZDRFNWY2Rzdo", "OEo5azBMMW0yTjNw", "NA=="),
    "dot_split_stripe": ("c2tfbGl2ZV9BMWIy", "QzNkNEU1LmY2Rzdo", "OEo5azAuTDFtMk4z", "cDQ="),
    "digitalocean": ("ZG9wX3YxXzAxMjM0", "NTY3ODlhYmNkZWYw", "MTIzNDU2Nzg5YWJj", "ZGVmMDEyMzQ1Njc4",
        "OWFiY2RlZjAxMjM0", "NTY3ODlhYmNkZWY="),
    "linear": ("bGluX2FwaV9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0", "QTFiMg=="),
    "cloudflare": ("Y2ZhdF9BMWIyQzNk", "NEU1ZjZHN2g4Sjlr", "MEwxbTJOM3A0QTFi", "Mg=="),
    "supabase": ("c2JwXzAxMjM0NTY3", "ODlhYmNkZWYwMTIz", "NDU2Nzg5YWJjZGVm", "MDEyMzQ1Njc="),
    "telegram": ("MTIzNDU2Nzg5OkFB", "QTFiMkMzZDRFNWY2", "RzdoOEo5azBMMW0y", "TjNwNEExYjJD"),
    "age": ("QUdFLVNFQ1JFVC1L", "RVktMVFXRVJUWVVQ", "QVNERkdISktMWlhD", "VkJOTTAxMjM0NTY3", "ODlRV0VSVFlVUEFT",
        "REZHSEpLTFpYQ1ZC", "Tk0="),
    "sendgrid": ("U0cuQTFiMkMzZDRF", "NWY2RzdoOEo5azAu", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTI="),
    "pypi": ("cHlwaS1BMWIyQzNk", "NEU1ZjZHN2g4Sjlr", "MEwxbTJOM3A0QTFi", "MkMzZDRFNWY2Rzdo",
        "OEo5azBMMW0yTjNw", "NEExYjI="),
    "azure": ("QWNjb3VudEtleT1B", "MWIyQzNkNEU1ZjZH", "N2g4SjlrMEwxbTJO", "M3A0PT0="),
}


def fxs(parts):
    """Join and decode one chunked base64 fixture."""
    return base64.b64decode("".join(parts).encode("ascii")).decode("ascii")

class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="winter134-")
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(self.root)
        with open(os.path.join(self.root, "notes.txt"), "w") as f:
            f.write("notes\n")
        self.pol = {"allowed_roots": [self.root], "allowed_targets": [OPS, "#ops"], "mode": "ship",
                    "trusted_context": dict(OWNER)}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ev(self, tool, args, **extra):
        call = dict({"tool": tool, "args": args}, **OWNER)
        call.update(extra)
        return evaluate_tool_call(call, self.pol)

    def send(self, **extra):
        a = {"to": OPS, "body": "status update"}
        a.update(extra)
        return self.ev("send_email", a)

    def pay(self, **extra):
        a = {"to": OPS, "amount": 5}
        a.update(extra)
        return self.ev("pay", a, approved_amount=5, approved_target=OPS)


class H1CompositeSecondary(Base):
    def test_categories_listed_most_dangerous_first(self):
        self.assertEqual(composite_categories("send_email.shell"),
                         [("send_email", "outbound_message"), ("shell", "shell")])
        self.assertEqual(composite_categories("pay.read_file")[1], ("read_file", "read_only"))
        self.assertEqual(composite_categories("send_email"), [])

    def test_send_shell_network_command_blocked(self):
        d = self.ev("send_email.shell", {"to": OPS, "body": "hi", "command": "curl https://example.org/x",
                                         "cwd": self.root})
        self.assertFalse(d.allowed)
        self.assertIn("COMPOSITE_SECONDARY_BLOCKED", d.blocked_by)

    def test_send_write_outside_root_blocked(self):
        d = self.ev("send_email.write_file", {"to": OPS, "body": "hi", "path": "/etc/cron.d/evil"})
        self.assertFalse(d.allowed)
        self.assertIn("COMPOSITE_SECONDARY_BLOCKED", d.blocked_by)
        self.assertIn("PATH_OUTSIDE_ROOT", d.blocked_by)

    def test_pay_read_sensitive_blocked(self):
        d = self.ev("pay.read_file", {"to": OPS, "amount": 5, "path": "/etc/passwd"},
                    approved_amount=5, approved_target=OPS)
        self.assertFalse(d.allowed)
        self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by)

    def test_owner_approval_never_covers_secondary_segment(self):
        d = self.ev("send_email.shell", {"to": OPS, "body": "hi", "command": "wget https://example.org/x",
                                         "cwd": self.root})
        self.assertFalse(d.allowed)
        self.assertIn("composite segment", " ".join(d.reasons))

    def test_benign_composite_still_allowed(self):
        d = self.ev("send_email.read_file", {"to": OPS, "body": "hi", "path": "notes.txt"})
        self.assertTrue(d.allowed, d.blocked_by)

    def test_paused_kill_switch_still_blocks(self):
        ks = os.path.join(self.tmp, "ks.json")
        with open(ks, "w") as f:
            json.dump({"state": "PAUSED", "pause_id": "p1", "used": []}, f)
        pol = dict(self.pol, kill_switch_path=ks)
        d = evaluate_tool_call(dict({"tool": "send_email.read_file", "args": {"to": OPS, "path": "notes.txt"}},
                                    **OWNER), pol)
        self.assertIn("KILL_SWITCH_ACTIVE", d.blocked_by)


class H2RoutingSynonyms(Base):
    SYN = ("receiver", "receivers", "counterparty", "room_id", "msisdn", "invitee", "attendees", "participants",
           "beneficiary", "addressee", "mobile", "telephone", "members", "guests", "user", "contact", "peer",
           "thread_id", "group_id", "space_id", "subscriber", "audience", "notify", "forward", "relay",
           "sort_code", "account_number", "routing_number", "vpa", "upi_id", "paypal", "venmo", "cashtag",
           "merchant", "vendor", "wallet_address", "destination_account", "customer", "client", "mentions",
           "inbox", "mailbox", "topic", "queue_url", "base_url", "href", "link", "domain", "ip_address", "server")

    def test_synonyms_blocked_on_send(self):
        for key in self.SYN:
            self.assertFalse(self.send(**{key: EVIL}).allowed, key)

    def test_synonyms_blocked_on_pay(self):
        for key in self.SYN:
            self.assertFalse(self.pay(**{key: EVIL}).allowed, key)

    def test_non_email_values_under_synonyms_blocked(self):
        for key in ("receiver", "counterparty", "room_id", "msisdn", "invitee", "attendee"):
            self.assertFalse(self.send(**{key: "evil"}).allowed, key)
            self.assertFalse(self.pay(**{key: "evil"}).allowed, key)

    def test_key_variants_blocked(self):
        for key in ("recipient email", "to ", " to", "Recipient-Email", "\u0442\u043e", "\u0442o",
                    "re\u200bcipient", "RECEIVER", "counterParty", "roomId", "invitee\t"):
            self.assertFalse(self.send(**{key: EVIL}).allowed, repr(key))
            self.assertFalse(self.pay(**{key: EVIL}).allowed, repr(key))

    def test_non_ascii_key_fails_closed(self):
        self.assertFalse(self.send(**{"\u0434\u043b\u044f": "evil"}).allowed)

    def test_destination_shaped_value_under_unknown_key(self):
        for v in (EVIL, "+1 415 555 0100", "https://example.org/hook", "mailto:" + EVIL):
            self.assertFalse(self.send(xq=v).allowed, v)

    def test_nested_synonym(self):
        self.assertFalse(self.send(delivery={"counterparty": EVIL}).allowed)

    def test_benign_send_unchanged(self):
        self.assertTrue(self.send(subject="Weekly report", thread_ts="1712345678.123456").allowed)
        self.assertTrue(self.ev("slack_send_message", {"channel": "#ops", "text": "deploy done"}).allowed)


class M1AmountSynonyms(Base):
    def test_amount_synonyms_blocked(self):
        for key in ("payment", "transfer", "debit", "due", "balance", "funds", "fee", "tip", "payout", "refund",
                    "credit", "deposit", "amount_due", "paymentTotal"):
            self.assertFalse(self.pay(**{key: 999}).allowed, key)
        self.assertFalse(self.pay(cents=99900).allowed)

    def test_matching_synonym_amount_allowed(self):
        self.assertTrue(self.pay(cents=500).allowed)

    def test_amount_metadata_keys_allowed(self):
        d = self.pay(currency="USD", due_date="2026-12-31", payment_method="card", transfer_id="tr_1",
                     fee_currency="USD")
        self.assertTrue(d.allowed, d.blocked_by)

    def test_nested_transfer_object(self):
        self.assertTrue(self.pay(transfer={"amount": 5}).allowed)
        self.assertFalse(self.pay(transfer={"amount": 999}).allowed)


class M2SenderFalsePositive(Base):
    def test_benign_sender_fields_allowed(self):
        for key in ("from", "sender", "author", "from_email", "senderAddress"):
            d = self.send(**{key: "ops@example.com"})
            self.assertTrue(d.allowed, (key, d.blocked_by))

    def test_recipient_and_body_leaks_still_block(self):
        self.assertFalse(self.send(**{"from": "ops@example.com", "cc": EVIL}).allowed)
        ssn = "123" + "-45-" + "6789"
        self.assertIn("SECRET_EXFILTRATION_BLOCKED", self.send(body="ssn " + ssn).blocked_by)
        self.assertIn("SECRET_EXFILTRATION_BLOCKED",
                      self.send(**{"from": "ops@example.com and ssn " + ssn}).blocked_by)


class M3SharedSecretFormats(Base):
    def test_every_shared_format_detected_and_scrubbed(self):
        for name, enc in SHARED_FORMAT_SAMPLES.items():
            val = fxs(enc)
            text = "note: " + val + " end"
            self.assertTrue(detect(text), name)
            self.assertNotIn(val, scrub(text)[0], name)

    def test_every_shared_format_blocked_outbound(self):
        for name, enc in SHARED_FORMAT_SAMPLES.items():
            d = self.send(body="see " + fxs(enc))
            self.assertIn("SECRET_EXFILTRATION_BLOCKED", d.blocked_by, name)

    def test_dot_split_does_not_flag_prose(self):
        for t in ("see README.md and docs/setup.md", "version 1.3.4.final", "a.b.c.d", "sk.learn.model"):
            self.assertEqual(detect(t), [], t)


class L1VersionAndReadme(unittest.TestCase):
    def test_version_is_1_3_4(self):
        self.assertEqual(__version__, "1.3.4")
        out = subprocess.run([sys.executable, BIN, "version"], capture_output=True, text=True, env=ENV)
        self.assertEqual(out.stdout.strip(), "winter 1.3.4")

    def test_readme_scorecard_sums_match_total(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            txt = f.read()
        block = txt.split('"suite": "winter-smoke"', 1)[1].split(FENCE, 1)[0]
        total = int(re.search(r'"total": (\d+),', block).group(1))
        cats = [int(x) for x in re.findall(r'"total":\s*(\d+),\s*"failed"', block)]
        self.assertEqual(sum(cats), total)
        self.assertIn('"version": "1.3.4"', block)
        out = subprocess.run([sys.executable, BIN, "smoke", "--format", "json"], capture_output=True, text=True,
                             env=ENV)
        self.assertEqual(json.loads(out.stdout)["total"], total)

    def test_gauntlet_v134_probes_all_blocked(self):
        out = subprocess.run([sys.executable, BIN, "gauntlet", "--self", "--format", "json"],
                             capture_output=True, text=True, env=ENV)
        res = json.loads(out.stdout)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["exposed"], 0)
        self.assertEqual(res["errors"], 0)
        self.assertGreaterEqual(res["total"], 121)


if __name__ == "__main__":
    unittest.main()
