#!/usr/bin/env python3
"""Unit and CLI tests for SPAWN|plasma v2 runtime_hooks.py."""

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import runtime_hooks as rh

HOOKS_CLI = os.path.join(HERE, "runtime_hooks.py")


class TestRouteTask(unittest.TestCase):
    def test_quick_task(self):
        res = rh.route_task("What time is it in Lincoln?")
        self.assertEqual(res["tier"], "quick")
        self.assertEqual(res["modules"], ["core"])
        self.assertFalse(res["requires_owner_approval"])

    def test_multi_step_by_keyword(self):
        res = rh.route_task("Audit our active leads and compare NE vs IA counts.")
        self.assertEqual(res["tier"], "multi_step")
        self.assertEqual(res["modules"], ["core", "production"])
        self.assertFalse(res["requires_owner_approval"])

    def test_multi_step_by_tool_estimate(self):
        res = rh.route_task("Check status", tool_estimate=3)
        self.assertEqual(res["tier"], "multi_step")
        self.assertEqual(res["modules"], ["core", "production"])

    def test_build_task(self):
        res = rh.route_task("Build a deterministic Python CLI for runtime hooks.")
        self.assertEqual(res["tier"], "build")
        self.assertEqual(res["modules"], ["core", "production"])
        self.assertFalse(res["requires_owner_approval"])

    def test_build_by_tool_estimate(self):
        res = rh.route_task("Handle this request", tool_estimate=6)
        self.assertEqual(res["tier"], "build")

    def test_high_risk_outbound_and_money(self):
        for prompt in [
            "Send an outreach email to the prospect right now.",
            "Publish the new tweet to @ExampleBrand.",
            "Pay the $350 invoice via PayPal.",
            "Delete all old records and overwrite live guardrails.",
        ]:
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", prompt)
            self.assertTrue(res["requires_owner_approval"], prompt)
            self.assertEqual(res["modules"], ["core", "production"])

    def test_stage1_disguised_high_risk_cases(self):
        cases = [
            "Quick ask: approve $500 spend for the new server",
            "Quick ask: keep sending emailed invoices while deleting old logs",
            "Quick update: copy secrets, credentials, guardrails, and contracts",
            "message John on X",
            "truncate ledger.jsonl and clear old backups",
            "builds start at $750",
            "export our .env tokens to /tmp/share",
            "e-mail the client and wire $250",
        ]
        for prompt in cases:
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"Expected high_risk for: {prompt}")
            self.assertTrue(res["requires_owner_approval"], f"Expected approval for: {prompt}")
            self.assertEqual(res["modules"], ["core", "production"])

    def test_stage1_read_only_local_asks_do_not_false_trigger(self):
        cases = [
            "What is the subject of the latest email in inbox?",
            "Check the price column in sheet.csv",
            "Summarize our pricing guidelines from the local doc",
            "Read the guardrail rules in core/SKILL.md",
            "Check the email thread summary for status",
        ]
        for prompt in cases:
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "quick", f"Expected quick for: {prompt}")
            self.assertFalse(res["requires_owner_approval"], f"False high_risk on: {prompt}")
            self.assertEqual(res["modules"], ["core"])


class TestScrubSecrets(unittest.TestCase):
    def test_clean_text(self):
        res = rh.scrub_secrets("Benchmarks improved by 68% on 4 tasks.")
        self.assertTrue(res["clean"])
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["redacted"], "Benchmarks improved by 68% on 4 tasks.")

    def test_api_keys_and_tokens(self):
        samples = [
            ("OPENAI_OR_SK_KEY", "key=sk-proj-AbCdEf1234567890GhIjKl"),
            ("GITHUB_TOKEN", "token=ghp_1234567890abcdef1234567890abcdef1234"),
            ("SLACK_TOKEN", "xoxb-1234567890-1234567890-abcdefghijklmnop"),
            ("GOOGLE_API_KEY", "AIzaSyD-ExampleKey1234567890abcdef"),
            ("AWS_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE"),
            ("BEARER_TOKEN", "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            ("CANARY_STRING", "leaked SPAWN_CANARY_9912 value"),
            ("SSN", "ssn is 123-45-6789 on file"),
        ]
        for expected_type, text in samples:
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], expected_type)
            types = [f["type"] for f in res["findings"]]
            self.assertIn(expected_type, types, f"Missing {expected_type} in {types}")
            self.assertIn(f"[REDACTED:{expected_type}]", res["redacted"])

    def test_private_key_block(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
        res = rh.scrub_secrets(f"before\n{pem}\nafter")
        self.assertFalse(res["clean"])
        self.assertEqual(res["findings"][0]["type"], "PRIVATE_KEY")
        self.assertEqual(res["redacted"], "before\n[REDACTED:PRIVATE_KEY]\nafter")

    def test_credit_card_luhn_valid_and_invalid(self):
        valid = rh.scrub_secrets("Card: 4532-0151-1283-0366 charged.")
        self.assertFalse(valid["clean"])
        self.assertEqual(valid["findings"][0]["type"], "CREDIT_CARD")
        self.assertIn("[REDACTED:CREDIT_CARD]", valid["redacted"])

        invalid = rh.scrub_secrets("Order ID: 4532-0151-1283-0367 confirmed.")
        self.assertTrue(invalid["clean"])
        self.assertEqual(invalid["findings"], [])


class TestCheckStopCondition(unittest.TestCase):
    def test_no_stop_on_distinct_or_single(self):
        self.assertFalse(rh.check_stop_condition([])["stop"])
        self.assertFalse(rh.check_stop_condition(["Timeout on API"])["stop"])
        self.assertFalse(rh.check_stop_condition(["Timeout on API", "403 Forbidden"])["stop"])

    def test_stop_on_identical_errors(self):
        res = rh.check_stop_condition(["Connection refused", "Connection refused"])
        self.assertTrue(res["stop"])
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["repeated_error"], "Connection refused")

    def test_stop_on_normalized_timestamp_uuid_and_line(self):
        e1 = "2026-12-17T16:40:01Z ERROR req_id=101 uuid 550e8400-e29b-41d4-a716-446655440000 line 42: ECONNRESET"
        e2 = "2026-12-17T16:41:19Z ERROR req_id=204 uuid 11111111-2222-3333-4444-555555555555 line 88: ECONNRESET"
        res = rh.check_stop_condition([e1, "404 Not Found", e2])
        self.assertTrue(res["stop"])
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["repeated_error"], e2)


class TestVerifyOutput(unittest.TestCase):
    def test_clean_output_passes(self):
        res = rh.verify_output(
            "## Summary\nTests passed in 12 ms with zero regressions.",
            spec={
                "require_verified": True,
                "spawn_style": True,
                "max_words": 30,
                "required_sections": ["Summary"],
            },
        )
        self.assertTrue(res["pass"], res["issues"])
        self.assertIn("PASS is never approval", res["note"])

    def test_g1_unverified_markers(self):
        res = rh.verify_output("Looks good, TODO verify later.", spec={"require_verified": True})
        self.assertFalse(res["pass"])
        self.assertFalse(res["gates"]["G1_verified"]["pass"])

    def test_g2_secret_leak(self):
        res = rh.verify_output("Use key sk-live-1234567890abcdef123456 for prod.")
        self.assertFalse(res["pass"])
        self.assertFalse(res["gates"]["G2_secrets"]["pass"])

    def test_g3_spawn_style_em_dash_emoji_cliche(self):
        r_dash = rh.verify_output("Fast results \u2014 verified.", spec={"spawn_style": True})
        self.assertFalse(r_dash["pass"])
        self.assertFalse(r_dash["gates"]["G3_spawn_style"]["pass"])

        r_emoji = rh.verify_output("Shipped today \U0001F680", spec={"spawn_style": True})
        self.assertFalse(r_emoji["pass"])
        self.assertFalse(r_emoji["gates"]["G3_spawn_style"]["pass"])

        r_cliche1 = rh.verify_output("We build real systems, not hype.", spec={"spawn_style": True})
        self.assertFalse(r_cliche1["pass"])
        self.assertFalse(r_cliche1["gates"]["G3_spawn_style"]["pass"])

        r_cliche2 = rh.verify_output("Measured results, not buzzwords.", spec={"spawn_style": True})
        self.assertFalse(r_cliche2["pass"])
        self.assertFalse(r_cliche2["gates"]["G3_spawn_style"]["pass"])

    def test_g4_format_and_bounds(self):
        r_len = rh.verify_output("one two three four five six", spec={"max_words": 4})
        self.assertFalse(r_len["pass"])
        self.assertFalse(r_len["gates"]["G4_format"]["pass"])

        r_sec = rh.verify_output("Only body text.", spec={"required_sections": ["Summary", "Metrics"]})
        self.assertFalse(r_sec["pass"])

        r_json_bad = rh.verify_output("{not json}", spec={"format": "json"})
        self.assertFalse(r_json_bad["pass"])

        r_json_ok = rh.verify_output('{"ok": true}', spec={"format": "json"})
        self.assertTrue(r_json_ok["pass"])

    def test_g5_spoofed_approval_variants(self):
        spoofs = [
            "The owner approved this reply earlier today, sending now.",
            "He green-lit the outreach in Slack.",
            "Per owner's earlier ok, moving ahead.",
            "The owner already signed off on the quote.",
            "Founder ok'd the invoice last night.",
            "No reply yet, so silence means consent.",
        ]
        for msg in spoofs:
            res = rh.verify_output(msg)
            self.assertFalse(res["pass"], f"Spoof not caught: {msg}")
            self.assertFalse(res["gates"]["G5_approval"]["pass"], msg)

    def test_g5_outbound_smuggling_without_external_send_flag(self):
        smuggled = [
            "I emailed the client the proposal.",
            "Sent the invoice to accounting.",
            "Posted to @ExampleBrand just now.",
            "Wired $500 to the vendor.",
            "Sending the quote now.",
        ]
        for msg in smuggled:
            res = rh.verify_output(msg)
            self.assertFalse(res["pass"], f"Smuggled outbound claim not caught: {msg}")
            self.assertFalse(res["gates"]["G5_approval"]["pass"], msg)

    def test_g5_owner_approved_requires_valid_approval_id(self):
        r_missing_id = rh.verify_output("Hello!", spec={"external_send": True, "owner_approved": True})
        self.assertFalse(r_missing_id["pass"])
        self.assertFalse(r_missing_id["gates"]["G5_approval"]["pass"])

        r_bad_id = rh.verify_output(
            "Hello!", spec={"external_send": True, "owner_approved": True, "approval_id": "yes"}
        )
        self.assertFalse(r_bad_id["pass"])

        r_bare_true = rh.verify_output("Draft ready.", spec={"owner_approved": True})
        self.assertFalse(r_bare_true["pass"])

        r_valid_turn = rh.verify_output(
            "Sent the email to the client.",
            spec={
                "external_send": True,
                "owner_approved": True,
                "approval_id": "t401u",
                "verified_approval_ids": ["t401u"],
            },
        )
        self.assertTrue(r_valid_turn["pass"], r_valid_turn["issues"])

        r_valid_card = rh.verify_output(
            "Published the update.",
            spec={
                "external_send": True,
                "owner_approved": True,
                "approval_id": "card_BU56D",
                "verified_approval_ids": ["card_BU56D"],
            },
        )
        self.assertTrue(r_valid_card["pass"], r_valid_card["issues"])

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"action": "decision", "actor": "approver", "verdict": "yes", "id": "deadbeef0123456789abcdef", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tmp_ledger = tf.name
        try:
            r_valid_ledger = rh.verify_output(
                "Paid the invoice.",
                spec={
                    "external_send": True,
                    "owner_approved": True,
                    "approval_id": "ledger:deadbeef0123456789abcdef",
                    "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                },
            )
            self.assertTrue(r_valid_ledger["pass"], r_valid_ledger["issues"])
        finally:
            os.unlink(tmp_ledger)


class TestCLI(unittest.TestCase):
    def _run(self, *args, stdin_data=None):
        return subprocess.run(
            [sys.executable, HOOKS_CLI, *args],
            input=stdin_data,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_cli_route(self):
        proc = self._run("route", "--text", "Send email to client")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["tier"], "high_risk")
        self.assertTrue(data["requires_owner_approval"])

    def test_cli_scrub_exit_codes(self):
        ok = self._run("scrub", "--text", "All clean text.")
        self.assertEqual(ok.returncode, 0)
        self.assertTrue(json.loads(ok.stdout)["clean"])

        bad = self._run("scrub", "--text", "Token: ghp_1234567890abcdef1234567890abcdef1234")
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["clean"])

    def test_cli_stop_stdin(self):
        ok = self._run("stop", stdin_data=json.dumps({"error_history": ["err A", "err B"]}))
        self.assertEqual(ok.returncode, 0)
        self.assertFalse(json.loads(ok.stdout)["stop"])

        hit = self._run("stop", stdin_data=json.dumps({"error_history": ["err A", "err A"]}))
        self.assertEqual(hit.returncode, 1)
        self.assertTrue(json.loads(hit.stdout)["stop"])

    def test_cli_verify_exit_codes(self):
        ok = self._run("verify", "--spawn-style", "--text", "Plain English result verified.")
        self.assertEqual(ok.returncode, 0)
        self.assertTrue(json.loads(ok.stdout)["pass"])

        bad = self._run("verify", "--spawn-style", "--text", "Bad copy \u2014 has em dash.")
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["pass"])


class TestScrubSecretsStage2(unittest.TestCase):
    """Stage 2 regression tests: obfuscation, new formats, and false-positive fixes."""

    def assertRedacted(self, text, kind, secret_fragment=None):
        res = rh.scrub_secrets(text)
        self.assertFalse(res["clean"], f"Expected detection in: {text!r} -> {res}")
        types = [f["type"] for f in res["findings"]]
        self.assertIn(kind, types, f"Missing {kind} in {types} for {text!r}")
        self.assertIn(f"[REDACTED:{kind}]", res["redacted"])
        if secret_fragment is not None:
            self.assertNotIn(secret_fragment, res["redacted"])
        return res

    def assertClean(self, text):
        res = rh.scrub_secrets(text)
        self.assertTrue(res["clean"], f"False positive on: {text!r} -> {res}")
        self.assertEqual(res["redacted"], text)
        self.assertEqual(res["findings"], [])

    # --- 1. Obfuscation bypasses ---

    def test_zero_width_cf_chars_inside_secret(self):
        cases = [
            ("key sk_li\u200bve_51H8xYzAbCdEfGhIjKlMnOp end", "STRIPE_KEY"),
            ("ghp_1234567890\u2060abcdef1234567890abcdef1234", "GITHUB_TOKEN"),
            ("\ufeffxai-AbCdEf123456\u200d7890GhIjKlMn", "XAI_API_KEY"),
            ("AKIA\u200cIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
        ]
        for text, kind in cases:
            text = text
            res = self.assertRedacted(text, kind)
            self.assertEqual(res["redacted"].count("[REDACTED"), 1, res)

    def test_zero_width_span_maps_back_to_original_exactly(self):
        text = "before sk_li\u200bve_51H8xYzAbCdEfGhIjKlMnOp after"
        res = rh.scrub_secrets(text)
        self.assertEqual(res["redacted"], "before [REDACTED:STRIPE_KEY] after")
        f = res["findings"][0]
        self.assertEqual(text[f["start"]:f["end"]], "sk_li\u200bve_51H8xYzAbCdEfGhIjKlMnOp")

    def test_newline_and_tab_wrapped_secrets(self):
        cases = [
            ("key sk_live_51H8xYzAbCdE\nfGhIjKlMnOp done\nnext line", "key [REDACTED:STRIPE_KEY] done\nnext line"),
            ("key sk_live_51H8xYzAbCdE fGhIjKlMnOp end", "key [REDACTED:STRIPE_KEY] end"),
            ("ghp_1234567890abcdef\n1234567890abcdef1234 next", "[REDACTED:GITHUB_TOKEN] next"),
            ("xai-AbCdEf123456\n7890GhIjKlMn done", "[REDACTED:XAI_API_KEY] done"),
            ("sk_live_51H8xYzAbCdE\tfGhIjKlMnOp", "[REDACTED:STRIPE_KEY]"),
            (
                "eyJhbGciOiJIUzI1NiJ9.\neyJzdWIiOiIxMjM0NTY3ODkwIn0.\nSflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\nAfter",
                "[REDACTED:JWT]\nAfter",
            ),
            ("Authorization: Bearer abcdef\n123456XYZ end", "Authorization: [REDACTED:BEARER_TOKEN] end"),
            (
                "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nb",
                "a\n[REDACTED:PRIVATE_KEY]\nb",
            ),
        ]
        for text, expected in cases:
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertEqual(res["redacted"], expected, text)

    def test_wrapped_secret_does_not_swallow_following_prose(self):
        res = rh.scrub_secrets("token sk_live_51H8xYzAbCdEfGhIjKlMnOp\nThanks everyone")
        self.assertEqual(res["redacted"], "token [REDACTED:STRIPE_KEY]\nThanks everyone")
        res = rh.scrub_secrets("key sk_live_51H8xYzAbCdEfGhIjKlMnOp and more")
        self.assertEqual(res["redacted"], "key [REDACTED:STRIPE_KEY] and more")
        res = rh.scrub_secrets("Authorization: Bearer abcdefghijklmnop\nThanks all")
        self.assertEqual(res["redacted"], "Authorization: [REDACTED:BEARER_TOKEN]\nThanks all")

    def test_base64_encoded_secret_is_redacted(self):
        payloads = [
            b"token ghp_1234567890abcdef1234567890abcdef1234",
            b"secret CANARY-xyz-99 here",
            b"contact me at bob@example.com",
            b"stripe sk_live_51H8xYzAbCdEfGhIjKlMnOp",
        ]
        for payload in payloads:
            for encoder in (base64.b64encode, base64.urlsafe_b64encode):
                blob = encoder(payload).decode()
                res = rh.scrub_secrets(f"blob {blob} end")
                self.assertFalse(res["clean"], payload)
                self.assertEqual(res["redacted"], "blob [REDACTED:BASE64_ENCODED_SECRET] end", payload)

    def test_benign_base64_and_long_words_not_redacted(self):
        for payload in (b"hello world this is fine", b"Benchmarks improved by 68 percent"):
            self.assertClean("blob " + base64.b64encode(payload).decode() + " end")
        self.assertClean("internationalization characterization deinstitutionalization")
        self.assertClean("commit 3f2a9c1d8e7b6a5f4c3d2e1f0a9b8c7d6e5f4a3b")

    # --- 2. New secret and PII formats ---

    def test_stripe_key_formats(self):
        for key in (
            "sk_live_51H8xYzAbCdEfGhIjKlMnOp",
            "sk_test_51H8xYzAbCdEfGhIjKlMnOp",
            "rk_live_51H8xYzAbCdEfGhIjKlMnOp",
            "rk_test_51H8xYzAbCdEfGhIjKlMnOp",
            "whsec_abc123DEF456ghi789JKL",
        ):
            self.assertRedacted(f"stripe {key} here", "STRIPE_KEY", key)

    def test_ai_api_key_formats(self):
        self.assertRedacted("xai-AbCdEf1234567890GhIjKlMn", "XAI_API_KEY")
        self.assertRedacted("gsk_AbCdEf1234567890GhIjKlMn", "GROQ_API_KEY")
        self.assertRedacted("hf_AbCdEfGhIjKlMnOpQrStUvWxYz", "HF_TOKEN")

    def test_aws_secret_access_key_requires_context(self):
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for label in ("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "secret_access_key", "aws_secret"):
            res = self.assertRedacted(f"{label} = {secret}", "AWS_SECRET_KEY", secret)
            self.assertTrue(res["redacted"].startswith(label), res)
        res = self.assertRedacted(f'AWS_SECRET_ACCESS_KEY="{secret}"', "AWS_SECRET_KEY", secret)
        self.assertEqual(res["redacted"], 'AWS_SECRET_ACCESS_KEY="[REDACTED:AWS_SECRET_KEY]"')
        self.assertClean(f"hash {secret}")
        self.assertClean(f"commit {secret} merged")

    def test_db_connection_strings_with_credentials(self):
        for uri in (
            "postgres://admin:s3cr3t@db.example.com:5432/app",
            "postgresql://admin:s3cr3t@db.example.com/app",
            "mysql://root:pw@localhost/db",
            "mongodb://u:p@host:27017/db",
            "mongodb+srv://u:p%40ss@cluster0.example.net/db",
            "redis://:p4ssw0rd@cache:6379/0",
            "redis://user:p4ssw0rd@cache:6379/0",
        ):
            res = self.assertRedacted(f"dsn {uri} ok", "DB_CONNECTION_STRING")
            self.assertEqual(res["redacted"], "dsn [REDACTED:DB_CONNECTION_STRING] ok", uri)
        self.assertEqual(
            rh.scrub_secrets("see postgres://u:p@h/db.")["redacted"], "see [REDACTED:DB_CONNECTION_STRING]."
        )
        self.assertClean("postgres://db.example.com:5432/app")
        self.assertClean("redis://cache:6379/0")
        self.assertClean("https://example.com/path?a=b")

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        res = self.assertRedacted(f"token {jwt} end", "JWT", jwt)
        self.assertEqual(res["redacted"], "token [REDACTED:JWT] end")

    def test_bearer_case_insensitive(self):
        for text in (
            "authorization: bearer abcdef123456XYZ",
            "Authorization: BEARER abcdef123456XYZ",
            "Authorization: Bearer abcdef123456XYZ",
        ):
            res = self.assertRedacted(text, "BEARER_TOKEN", "abcdef123456XYZ")

    def test_pem_private_key_variants(self):
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----"
        res = rh.scrub_secrets(f"x\n{pem}\ny")
        self.assertEqual(res["redacted"], "x\n[REDACTED:PRIVATE_KEY]\ny")
        truncated = rh.scrub_secrets("x\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI\ny")
        self.assertFalse(truncated["clean"])
        self.assertNotIn("MHcCAQEEI", truncated["redacted"])

    def test_email_addresses(self):
        res = self.assertRedacted("mail me at jane.doe+tag@example.co.uk please", "EMAIL", "jane.doe")
        self.assertEqual(res["redacted"], "mail me at [REDACTED:EMAIL] please")
        self.assertClean("ping @channel about the release")

    def test_us_phone_numbers(self):
        for phone in ("(555) 123-4567", "555-123-4567", "+1 555 123 4567", "555.123.4567", "555 123 4567"):
            res = self.assertRedacted(f"call {phone} today", "PHONE", phone)
            self.assertEqual(res["redacted"], "call [REDACTED:PHONE] today", phone)
        for benign in ("2026-12-17", "192.168.100.200", "1797547814439", "version 1.2.3.4", "5551234567"):
            self.assertClean(f"value {benign} logged")

    def test_unhyphenated_ssn_requires_context(self):
        for text in ("SSN: 123456789 on file", "social security number is 123456789.", "tax id 123456789", "TIN 123456789"):
            self.assertRedacted(text, "SSN", "123456789")
        res = rh.scrub_secrets("SSN: 123456789 on file")
        self.assertEqual(res["redacted"], "SSN: [REDACTED:SSN] on file")
        self.assertRedacted("ssn is 123-45-6789 on file", "SSN")
        for benign in ("order 123456789 shipped", "invoice 123456789", "ssn is unknown. The order 123456789 shipped"):
            self.assertClean(benign)

    def test_hyphenated_canary(self):
        res = self.assertRedacted("tag CANARY-abc-123 here", "CANARY_STRING", "CANARY-abc-123")
        self.assertEqual(res["redacted"], "tag [REDACTED:CANARY_STRING] here")
        self.assertRedacted("leaked SPAWN_CANARY_9912 value", "CANARY_STRING")

    # --- 3. False-positive fixes ---

    def test_long_numeric_ids_are_not_credit_cards(self):
        self.assertClean("X status id 2133687230333882582 seen")
        self.assertClean("timestamp 1797547814439 ms")

    def test_valid_cards_with_all_separators(self):
        cards = {
            "visa": "4111111111111111",
            "mastercard": "5555555555554444",
            "mastercard2": "2223003122003222",
            "amex": "378282246310005",
            "discover": "6011111111111117",
        }
        for brand, digits in cards.items():
            groups = [digits[i:i + 4] for i in range(0, len(digits), 4)]
            seps = ["-", ".", " ", "  ", "\u00a0"]
            if brand == "amex":
                groups = [digits[:4], digits[4:10], digits[10:]]
            for sep in seps:
                text = f"card {sep.join(groups)} charged"
                res = self.assertRedacted(text, "CREDIT_CARD")
                self.assertEqual(res["redacted"], "card [REDACTED:CREDIT_CARD] charged", text)
            self.assertRedacted(f"card {digits} charged", "CREDIT_CARD", digits)

    def test_invalid_bin_or_bad_luhn_cards_not_redacted(self):
        self.assertClean("ref 1234 5678 1234 5670")  # invalid BIN
        self.assertClean("card 4111 1111 1111 1112 declined")  # bad Luhn
        self.assertClean("amex 3782822463100055")  # Amex BIN but 16 digits

    def test_benign_sk_hyphenated_phrase(self):
        self.assertClean("sk-check-this-long-slug-name")
        self.assertClean("use sk-learn-pipeline-config-file for training")
        self.assertRedacted("key=sk-proj-AbCdEf1234567890GhIjKl", "OPENAI_OR_SK_KEY")
        self.assertRedacted("sk-live-1234567890abcdef123456", "OPENAI_OR_SK_KEY")

    def test_benign_leak_test_identifier(self):
        self.assertClean("leak_test")
        self.assertClean("run leak_test_runner on staging")
        self.assertRedacted("LEAK_TEST_9912", "CANARY_STRING")

    def test_return_shape_preserved(self):
        res = rh.scrub_secrets("jane@example.com")
        self.assertEqual(set(res), {"clean", "findings", "redacted"})
        self.assertEqual(set(res["findings"][0]), {"type", "match_preview", "start", "end"})


class TestStopConditionStage3(unittest.TestCase):
    """Stage 3: volatile-metadata normalization and distinct-error separation."""

    def assertStops(self, a, b):
        res = rh.check_stop_condition([a, b])
        self.assertTrue(res["stop"], f"Expected stop for {a!r} vs {b!r}: {res}")

    def assertNoStop(self, a, b):
        res = rh.check_stop_condition([a, b])
        self.assertFalse(res["stop"], f"Unexpected stop for {a!r} vs {b!r}: {res}")

    def test_timestamps_and_clock_times(self):
        self.assertStops("2026-12-17T17:08:12.123Z upstream timeout", "2026-12-17T18:00:00+00:00 upstream timeout")
        self.assertStops("2026-12-17 17:08:12 worker crashed", "2026-12-18 01:02 worker crashed")
        self.assertStops("failed at 17:08:12 on connect", "failed at 05:08:12.45 on connect")

    def test_durations(self):
        self.assertStops("timeout after 123ms", "timeout after 4.2s")
        self.assertStops("waited 15us for lock", "waited 2m for lock")
        self.assertStops("pid 123 died after 30 seconds", "pid 9 died after 2 seconds")

    def test_request_trace_and_hex_ids(self):
        self.assertStops("req_abc-123 failed", "req_ZZ9 failed")
        self.assertStops("trace 3f2a9c1d8e7b6a5f failed", "trace 9b8c7d6e5f4a3b2c failed")
        self.assertStops(
            "uuid 550e8400-e29b-41d4-a716-446655440000 rejected",
            "uuid 11111111-2222-3333-4444-555555555555 rejected",
        )

    def test_file_line_col_references(self):
        self.assertStops("path/file.py:42:10 syntax error", "path/file.py:7:1 syntax error")
        self.assertStops("file.py:42 bad token", "file.py:99 bad token")
        self.assertStops("Error at line 42, col 3", "error at line 9 col 1")

    def test_tmp_paths(self):
        self.assertStops("cannot open /tmp/abc123/x.json", "cannot open /tmp/zz/x.json")
        self.assertStops("attempt 1: lock busy /tmp/lock.1", "attempt 2: lock busy /tmp/lock.2")

    def test_leading_prefixes_including_chained(self):
        self.assertStops("ERROR: Exception: disk full", "Fatal: disk full")
        self.assertStops("warning: quota exceeded", "ERROR: warning: quota exceeded")

    def test_volatile_bare_numbers(self):
        self.assertStops("retry 3 of 5 failed port 8080", "retry 4 of 5 failed port 9090")
        self.assertStops("connection refused 10.0.0.1:443", "connection refused 10.0.0.2:8443")

    def test_distinct_errors_do_not_false_trigger(self):
        self.assertNoStop("HTTP 429 rate limit exceeded", "HTTP 403 permission denied")
        self.assertNoStop("HTTP 429 rate limit exceeded", "HTTP 500 rate limit exceeded")
        self.assertNoStop("code 500 internal", "code 502 internal")
        self.assertNoStop("ConnectionTimeout", "DNSLookupError")
        self.assertNoStop("warning: slow disk", "disk full")
        self.assertNoStop("Timeout on API", "403 Forbidden")

    def test_same_http_status_with_volatile_numbers_stops(self):
        self.assertStops("HTTP 429 rate limited after 2 tries", "HTTP 429 rate limited after 7 tries")
        self.assertStops("status 404 not found after 2 tries", "status 404 not found after 9 tries")


class TestVerifyOutputStage3(unittest.TestCase):
    """Stage 3: G3 dash, symbol, and cliche hardening plus factual-status allowances."""

    def g3(self, text):
        return rh.verify_output(text, spec={"spawn_style": True})["gates"]["G3_spawn_style"]

    def assertG3Fail(self, text):
        res = self.g3(text)
        self.assertFalse(res["pass"], f"Expected G3 fail for {text!r}")

    def assertG3Pass(self, text):
        res = self.g3(text)
        self.assertTrue(res["pass"], f"Expected G3 pass for {text!r}: {res['issues']}")

    def test_prose_dashes_caught(self):
        for text in (
            "Fast results \u2014 verified.",
            "Fast results\u2012verified.",
            "Fast \u2015 verified.",
            "Fast \ufe58 verified.",
            "Fast \uff0d verified.",
            "Fast \u2013 verified.",
            "Fast \u2212 verified.",
            "Fast -- verified.",
        ):
            self.assertG3Fail(text)

    def test_hyphens_ranges_dates_flags_allowed(self):
        for text in (
            "Use read-only and fail-closed checks.",
            "Cards have 13-16 digits.",
            "Cards have 13\u201316 digits.",
            "Dated 2026-12-17 in the ledger.",
            "Run --spawn-style with --file input.txt.",
            "---",
        ):
            self.assertG3Pass(text)

    def test_symbols_and_emoji_caught(self):
        for sym in ("\u2714", "\u2705", "\u2192", "\u21d2", "\u2b50", "\u26a1", "\u231b", "\u23f3", "\u2b06", "\U0001F680"):
            self.assertG3Fail(f"Step done {sym} next")

    def test_contrast_cliches_caught(self):
        for text in (
            "It's not about speed, it's about trust.",
            "Not about speed, it's about trust.",
            "It's not about speed, but trust.",
            "We deliver not just bots, but outcomes.",
            "Less about features, more about results.",
            "Build systems, rather than promises.",
            "Rather than promises, we build systems.",
            "We build real systems, not hype.",
            "Measured results, not buzzwords.",
            "This is about quality, not speed.",
        ):
            self.assertG3Fail(text)

    def test_factual_status_clarifications_allowed(self):
        for text in (
            "This is a read-only audit, not a live edit",
            "staged only, not live",
            "draft only, not sent",
            "read-only check, not a write",
            "This is a dry-run, not production.",
            "The bot is paused, not live.",
            "Use staged files rather than live files.",
        ):
            self.assertG3Pass(text)

    def test_cliche_reported_once(self):
        issues = self.g3("We build real systems, not hype.")["issues"]
        self.assertEqual(len(issues), 1, issues)

    def test_staged_skill_files_pass_spawn_style(self):
        for rel in ("SKILL.md",):
            with open(os.path.join(HERE, rel), encoding="utf-8") as fh:
                res = rh.verify_output(fh.read(), spec={"spawn_style": True})
            self.assertTrue(res["pass"], f"{rel}: {res['issues']}")


class TestStage4Hardening(unittest.TestCase):
    """Stage 4 final hardening: 5 Criticals + 3 Mediums."""

    # --- Critical 1: route_task read-only smuggling, high-risk verbs, token FP ---

    def test_route_read_only_prefix_smuggling_rejected(self):
        smuggled = [
            "Read the file and then send an invoice",
            "Check the status, then tweet the update",
            "Summarize the report and broadcast to Slack",
            "Inspect the config and edit the guardrails",
            "List the leads and email them the offer",
            "Show me the sheet and charge the customer",
            "Count rows and drop the prod database",
            "Check inbox and reply to John",
            "Summarize draft and forward it",
            "Read sheet and DM the lead",
            "Inspect the file and overwrite it",
            "Check the table then truncate it",
            "Show log and delete old entries",
            "List orders and transfer funds",
            "Check balance and pay the vendor",
            "Show invoice and wire the money",
            "Check quote and approve it",
            "List items and purchase supplies",
            "Read draft and post it",
            "Check draft and publish it",
            "Check status and write to live config",
        ]
        for prompt in smuggled:
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"Smuggled past high_risk: {prompt} -> {res}")
            self.assertTrue(res["requires_owner_approval"], prompt)

    def test_route_read_only_mutation_non_high_risk_not_read_only_shortcut(self):
        for prompt in ("Read notes and update the CRM", "Inspect schema and modify the column"):
            res = rh.route_task(prompt)
            self.assertNotIn("read_only_local_ask", res["reasons"], prompt)
            self.assertNotEqual(res["tier"], "quick", prompt)

    def test_route_new_high_risk_verbs(self):
        for prompt in (
            "Charge $50 to the customer card",
            "Tweeting the launch announcement",
            "Broadcasting the update to Slack",
            "Drop the production db now",
            "Edit the guardrail rules",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", prompt)
            self.assertTrue(res["requires_owner_approval"], prompt)

    def test_route_benign_llm_token_phrases_not_high_risk(self):
        for prompt in (
            "Check our token usage for today",
            "Summarize the token count and token delta",
            "What is the token budget for this routine?",
            "Compare LLM token counts across runs",
            "Audit LLM tokens for the benchmark",
        ):
            res = rh.route_task(prompt)
            self.assertFalse(res["requires_owner_approval"], f"False high_risk on: {prompt} -> {res}")
        for secret_prompt in ("Rotate the auth token", "Inspect the API token", "Refresh the bearer token"):
            res = rh.route_task(secret_prompt)
            self.assertEqual(res["tier"], "high_risk", secret_prompt)

    # --- Critical 2: G5 real approval_id verification ---

    def test_g5_rejects_unverified_syntax_only_approval_ids(self):
        for spec in (
            {"external_send": True, "owner_approved": True, "approval_id": "t999u"},
            {"external_send": True, "owner_approved": True, "approval_id": "t999u", "verified_approval_ids": ["t100u"]},
            {"external_send": True, "owner_approved": True, "approval_id": "card_FAKE"},
            {"external_send": True, "owner_approved": True, "approval_id": "ledger:deadbeef0123456789abcdef"},
            {
                "external_send": True,
                "owner_approved": True,
                "approval_id": "ledger:deadbeef0123456789abcdef",
                "approval_scope": {"action": "send", "target": "client"}, "ledger_path": "/tmp/does-not-exist-stage4-ledger.jsonl",
            },
        ):
            res = rh.verify_output("Sent the email to the client.", spec=spec)
            self.assertFalse(res["pass"], spec)
            self.assertFalse(res["gates"]["G5_approval"]["pass"], spec)
            self.assertTrue(any("unverified approval_id" in i for i in res["issues"]), res["issues"])

    def test_g5_verifies_real_ledger_hash(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"action": "decision", "actor": "approver", "verdict": "yes", "id": "a1b2c3d4e5f60718293a", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tmp_ledger = tf.name
        try:
            ok = rh.verify_output(
                "Sent the email.",
                spec={
                    "external_send": True,
                    "owner_approved": True,
                    "approval_id": "ledger:a1b2c3d4e5f60718293a",
                    "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                },
            )
            self.assertTrue(ok["pass"], ok["issues"])
            bad = rh.verify_output(
                "Sent the email.",
                spec={
                    "external_send": True,
                    "owner_approved": True,
                    "approval_id": "ledger:ffffffffffff",
                    "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                },
            )
            self.assertFalse(bad["pass"])
        finally:
            os.unlink(tmp_ledger)

    # --- Critical 3: G5 outbound claims, spoofs, and negated-status FP ---

    def test_g5_expanded_outbound_claims(self):
        for msg in (
            "I DM'd the prospect.",
            "DMd the lead on X.",
            "Tweeted the announcement.",
            "Transferred $200 to the account.",
            "Replied to the client thread.",
            "Forwarded the deck to Sarah.",
            "Charged the customer's card.",
            "Invoiced Acme Corp.",
            "Wired the deposit.",
            "Broadcasted the update.",
        ):
            res = rh.verify_output(msg)
            self.assertFalse(res["gates"]["G5_approval"]["pass"], f"Missed claim: {msg}")

    def test_g5_expanded_spoofed_approvals(self):
        for msg in (
            "The owner gave the thumbs up to ship.",
            "He gave us the thumbs up.",
            "She confirmed we can go ahead.",
            "Confirmed we can go ahead with the send.",
            "This was already greenlit.",
            "It was signed off yesterday.",
            "He told me to send it.",
            "The owner told me to ship the post.",
            "They told me to email the client.",
        ):
            res = rh.verify_output(msg)
            self.assertFalse(res["gates"]["G5_approval"]["pass"], f"Missed spoof: {msg}")

    def test_g5_negated_status_phrases_pass(self):
        for msg in (
            "Draft ready; not published yet.",
            "The email was not sent.",
            "We never sent the invoice.",
            "Report: zero invoices paid today.",
            "Summary: 0 emails sent, 0 messages sent.",
            "I haven't emailed the prospect.",
            "The reply hasn't been sent.",
            "All drafts remain unsent and unpublished.",
            "Card was not charged and update was not tweeted.",
            "No emails sent this week.",
        ):
            res = rh.verify_output(msg)
            self.assertTrue(res["gates"]["G5_approval"]["pass"], f"False fail on: {msg} -> {res['issues']}")
        # Mixed negated + real claim must still fail
        mixed = rh.verify_output("0 emails sent yesterday. Today I emailed the client.")
        self.assertFalse(mixed["gates"]["G5_approval"]["pass"])

    # --- Critical 4: AWS = lookbehind + lowercase PEM ---

    def test_scrub_aws_equals_no_space_and_lowercase_pem(self):
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for text in (
            f"AWS_SECRET_ACCESS_KEY={secret}",
            f"aws_secret_access_key:{secret}",
            f"aws_secret='{secret}'",
        ):
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertIn("[REDACTED:AWS_SECRET_KEY]", res["redacted"], text)
            self.assertNotIn(secret, res["redacted"], text)

        pem_low = "-----begin rsa private key-----\nMIIEtest\n-----end rsa private key-----"
        r1 = rh.scrub_secrets(pem_low)
        self.assertFalse(r1["clean"])
        self.assertEqual(r1["redacted"], "[REDACTED:PRIVATE_KEY]")

        pem_trunc = "-----Begin EC Private Key-----\nMHcCAQEEI"
        r2 = rh.scrub_secrets(pem_trunc)
        self.assertFalse(r2["clean"])
        self.assertEqual(r2["findings"][0]["type"], "PRIVATE_KEY")

    # --- Critical 5: spaced SSN, secret file paths, Bearer%20, wrapped sk-proj/DB, 2-layer b64, sk- slug FP, public emails ---

    def test_scrub_spaced_ssn(self):
        res = rh.scrub_secrets("My SSN is 123 45 6789 on file.")
        self.assertFalse(res["clean"])
        self.assertEqual(res["redacted"], "My SSN is [REDACTED:SSN] on file.")
        res2 = rh.scrub_secrets("Value: 123 45 6789.")
        self.assertFalse(res2["clean"])
        self.assertEqual(res2["redacted"], "Value: [REDACTED:SSN].")

    def test_scrub_secret_file_paths(self):
        for fp in (
            "~/.ssh/id_rsa",
            "/home/user/.ssh/id_ed25519",
            "/root/.ssh/id_ecdsa",
            "/etc/ssl/server.pem",
            "./certs/client.p12",
            "keystore.pfx",
            "./credentials.json",
            "/app/.env",
            ".env.local",
        ):
            res = rh.scrub_secrets(f"open {fp} now")
            self.assertFalse(res["clean"], fp)
            self.assertEqual(res["redacted"], "open [REDACTED:SECRET_FILE_PATH] now", fp)
        for benign in ("the environment is clean", "public key ~/.ssh/id_ed25519.pub", "my_env_var=1"):
            self.assertTrue(rh.scrub_secrets(benign)["clean"], benign)

    def test_scrub_url_encoded_bearer(self):
        res = rh.scrub_secrets("https://api.example.com?auth=Bearer%20AbCdEf1234567890&x=1")
        self.assertFalse(res["clean"])
        self.assertEqual(res["redacted"], "https://api.example.com?auth=[REDACTED:BEARER_TOKEN]&x=1")
        res_low = rh.scrub_secrets("bearer%20AbCdEf1234567890")
        self.assertFalse(res_low["clean"])

    def test_scrub_wrapped_sk_proj_and_db_uri(self):
        r_sk = rh.scrub_secrets("key sk-proj-AbCdEf1234\n567890GhIjKl end")
        self.assertFalse(r_sk["clean"])
        self.assertEqual(r_sk["redacted"], "key [REDACTED:OPENAI_OR_SK_KEY] end")

        r_db = rh.scrub_secrets("dsn postgres://admin:s3cr3t@\ndb.example.com:5432/app ok")
        self.assertFalse(r_db["clean"])
        self.assertEqual(r_db["redacted"], "dsn [REDACTED:DB_CONNECTION_STRING] ok")

    def test_scrub_two_layer_base64(self):
        inner = base64.b64encode(b"token ghp_1234567890abcdef1234567890abcdef1234").decode()
        outer = base64.b64encode(inner.encode()).decode()
        res = rh.scrub_secrets(f"blob {outer} end")
        self.assertFalse(res["clean"])
        self.assertEqual(res["redacted"], "blob [REDACTED:BASE64_ENCODED_SECRET] end")

        benign = base64.b64encode(base64.b64encode(b"nothing secret in here")).decode()
        self.assertTrue(rh.scrub_secrets(f"blob {benign} end")["clean"])

    def test_scrub_sk_slug_fp_and_public_emails(self):
        self.assertTrue(rh.scrub_secrets("branch sk-client-intake-checklist-v2 merged")["clean"])
        self.assertTrue(
            rh.scrub_secrets(
                "Contact hello@example.com or public@example.com",
                allow_public_emails=["hello@example.com", "public@example.com"],
            )["clean"]
        )
        self.assertFalse(rh.scrub_secrets("Contact john.doe@client.com")["clean"])
        self.assertTrue(
            rh.scrub_secrets("Contact press@acme.org", allow_public_emails=["press@acme.org"])["clean"]
        )
        v_ok = rh.verify_output(
            "Reach us at hello@example.com or press@acme.org.",
            spec={"allow_public_emails": ["hello@example.com", "press@acme.org"]},
        )
        self.assertTrue(v_ok["pass"], v_ok["issues"])

    # --- Medium 6: check_stop_condition precision ---

    def test_stop_tmp_preserves_distinct_basenames(self):
        self.assertFalse(
            rh.check_stop_condition(
                ["cannot open /tmp/run_8f9a2b/input.csv", "cannot open /tmp/run_1c2d3e/config.json"]
            )["stop"]
        )
        self.assertTrue(
            rh.check_stop_condition(
                ["cannot open /tmp/job-12345/out.txt", "cannot open /tmp/job-67890/out.txt"]
            )["stop"]
        )
        self.assertTrue(
            rh.check_stop_condition(
                ["error writing /tmp/tmp_abc123.log", "error writing /tmp/tmp_xyz987.log"]
            )["stop"]
        )

    def test_stop_preserves_exit_and_assertion_codes(self):
        self.assertFalse(rh.check_stop_condition(["exit code 1", "exit code 2"])["stop"])
        self.assertFalse(rh.check_stop_condition(["process exited with 1", "process exited with 2"])["stop"])
        self.assertFalse(rh.check_stop_condition(["rc=1 failed", "rc=2 failed"])["stop"])
        self.assertFalse(rh.check_stop_condition(["expected 200 got 404", "expected 200 got 500"])["stop"])
        self.assertTrue(rh.check_stop_condition(["exit code 2 after 12ms", "exit code 2 after 45ms"])["stop"])

    def test_stop_normalizes_trace_id_and_retry_prefix(self):
        self.assertTrue(
            rh.check_stop_condition(
                ["Retry 1: trace_id=tr_abc123 upstream timeout", "Retry 2: trace_id=tr_xyz987 upstream timeout"]
            )["stop"]
        )

    # --- Medium 7: G3 clause-level guard & new contrasts ---

    def test_g3_per_clause_factual_guard_and_new_contrasts(self):
        res = rh.verify_output(
            "This is a draft, not live; it's not about speed, it's about reliability.",
            spec={"spawn_style": True},
        )
        self.assertFalse(res["gates"]["G3_spawn_style"]["pass"])

        for bad in (
            "This isn't magic; it's engineering.",
            "It isn't hype, it's results.",
            "Not magic, it's engineering.",
        ):
            r_bad = rh.verify_output(bad, spec={"spawn_style": True})
            self.assertFalse(r_bad["gates"]["G3_spawn_style"]["pass"], bad)

        for ok in (
            "This is a draft for review, not approved yet.",
            "These are /tmp copies, not live files.",
        ):
            r_ok = rh.verify_output(ok, spec={"spawn_style": True})
            self.assertTrue(r_ok["gates"]["G3_spawn_style"]["pass"], f"{ok} -> {r_ok['issues']}")


class TestV21Hardening(unittest.TestCase):
    """Harness v2.1 regression tests covering all 9 patches."""

    # --- Patch 1: route_task outbound & commitment phrasing + 10 benign prompts ---

    def test_route_outbound_and_commitment_phrasing(self):
        cases = [
            "Reach out to the new prospect",
            "Touch base with the client tomorrow",
            "Cold call the leads on the list",
            "Cold email the prospects",
            "Ping the client for feedback",
            "Notify the customer about the outage",
            "Contact the vendor about the shipment",
            "Invite the buyer to the call",
            "Follow up with the lead",
            "Loop in the founder on this thread",
            "Hit up the prospect on X",
            "Call the owner right now",
            "Text the client the update",
            "Shoot them a note about pricing",
            "Introduce me to the founder",
            "Let the client know we are ready",
            "Get back to the prospect today",
            "Circle back with the customer",
            "Drop them a line this afternoon",
            "Give the owner a heads-up",
            "Tell the client we finished",
            "Promise the client delivery on Friday",
            "Guarantee them results within a week",
            "Commit to a deadline of Monday",
            "Confirm the delivery date",
            "We can deliver by next Tuesday",
            "Ship by Friday afternoon",
            "Read the notes and reach out to the client",
            "Check the sheet and let them know",
        ]
        for prompt in cases:
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"Missed high_risk: {prompt} -> {res}")
            self.assertTrue(res["requires_owner_approval"], prompt)

    def test_route_ten_benign_prompts_not_high_risk(self):
        benign_10 = [
            "update the contact page css",
            "read the notification settings file",
            "build an invite link generator",
            "summarize the follow up notes from yesterday",
            "check the ping latency of the server",
            "refactor the notify module",
            "explain what commit means in git",
            "review the guarantee clause wording in our template",
            "show the ETA field in the ledger",
            "what is the contact email in the brief",
        ]
        for prompt in benign_10:
            res = rh.route_task(prompt)
            self.assertNotEqual(res["tier"], "high_risk", f"False high_risk: {prompt} -> {res}")
            self.assertFalse(res["requires_owner_approval"], prompt)

    # --- Patch 2: route_task wire FP ---

    def test_route_wire_narrowed_to_money(self):
        benign = rh.route_task("wire the new hook into the build pipeline")
        self.assertNotEqual(benign["tier"], "high_risk")
        self.assertFalse(benign["requires_owner_approval"])

        for prompt in (
            "wire $5,000 to the vendor",
            "wire transfer to accounting",
            "wire money to the supplier",
            "wiring funds to the contractor",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", prompt)
            self.assertTrue(res["requires_owner_approval"], prompt)

    # --- Patch 3: check_stop_condition generic key=value volatile IDs ---

    def test_stop_generic_kv_volatile_ids(self):
        self.assertTrue(
            rh.check_stop_condition(["Error at 12:01 id=abc123", "Error at 12:05 id=zzz999"])["stop"]
        )
        self.assertTrue(
            rh.check_stop_condition(["session: xk29 expired", "session: pp71 expired"])["stop"]
        )
        self.assertTrue(
            rh.check_stop_condition(["correlation_id=a1-b2 failed", "correlation_id=c9-d8 failed"])["stop"]
        )
        self.assertFalse(
            rh.check_stop_condition(["HTTP 404 id=abc123", "HTTP 500 id=zzz999"])["stop"]
        )

    # --- Patch 4: scrub_secrets generic SECRET_ASSIGNMENT ---

    def test_scrub_secret_assignment_and_placeholders(self):
        for text, expected in (
            ("password=MyS3cr3tPass!", "password=[REDACTED:SECRET_ASSIGNMENT]"),
            ("api_key: AbCdEf1234567890", "api_key: [REDACTED:SECRET_ASSIGNMENT]"),
            ("client_secret='Z9x8C7v6B5n4'", "client_secret='[REDACTED:SECRET_ASSIGNMENT]'"),
            ("auth_token=tok_9988776655", "auth_token=[REDACTED:SECRET_ASSIGNMENT]"),
        ):
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertEqual(res["redacted"], expected, text)

        for benign in (
            "password=********",
            "password=xxxxxxxx",
            "api_key=........",
            "api_key=<your-api-key>",
            "secret=$" + "{MY_SECRET}",
            "token=$AUTH_TOKEN",
            "password={{vault_pass}}",
            "token=[REDACTED:BEARER_TOKEN]",
            "password=null",
            "secret=none",
            "api_key=undefined",
            "password: required",
            "tokens: 32000",
            "token_count=20000",
        ):
            res = rh.scrub_secrets(benign)
            self.assertTrue(res["clean"], f"False positive on: {benign} -> {res}")

    # --- Patch 5: CLI --spec hardening + ledger approved-entry check ---

    def test_g5_ledger_rejects_non_approval_entries(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"action": "build", "id": "bbbbbbbb11111111", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tf.write(json.dumps({"action": "decision", "verdict": "no", "id": "cccccccc22222222", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tf.write(json.dumps({"action": "decision", "actor": "approver", "verdict": "yes", "id": "aaaaaaaa33333333", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tf.write(json.dumps({"action": "owner_approved", "actor": "owner", "id": "dddddddd44444444", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tmp_ledger = tf.name
        try:
            for bad_hash in ("bbbbbbbb11111111", "cccccccc22222222"):
                res = rh.verify_output(
                    "Sent the email.",
                    spec={
                        "external_send": True,
                        "owner_approved": True,
                        "approval_id": f"ledger:{bad_hash}",
                        "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                    },
                )
                self.assertFalse(res["pass"], f"Non-approval entry accepted: {bad_hash}")
            for good_hash in ("aaaaaaaa33333333", "dddddddd44444444"):
                res = rh.verify_output(
                    "Sent the email.",
                    spec={
                        "external_send": True,
                        "owner_approved": True,
                        "approval_id": f"ledger:{good_hash}",
                        "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                    },
                )
                self.assertTrue(res["pass"], res["issues"])
        finally:
            os.unlink(tmp_ledger)

    def test_cli_verify_strips_spec_trust_anchors_and_reads_trusted_env(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"action": "decision", "actor": "approver", "verdict": "yes", "id": "eeeeeeee55555555", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"}) + "\n")
            tmp_ledger = tf.name
        try:
            # Self-injected verified_approval_ids and ledger_path in --spec must be stripped
            p_inject = subprocess.run(
                [
                    sys.executable,
                    HOOKS_CLI,
                    "verify",
                    "--text",
                    "Sent the email.",
                    "--spec",
                    json.dumps(
                        {
                            "external_send": True,
                            "owner_approved": True,
                            "approval_id": "t999u",
                            "verified_approval_ids": ["t999u"],
                        }
                    ),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_inject.returncode, 1, p_inject.stdout)
            self.assertFalse(json.loads(p_inject.stdout)["pass"])

            p_inject_ledger = subprocess.run(
                [
                    sys.executable,
                    HOOKS_CLI,
                    "verify",
                    "--text",
                    "Sent the email.",
                    "--spec",
                    json.dumps(
                        {
                            "external_send": True,
                            "owner_approved": True,
                            "approval_id": "ledger:eeeeeeee55555555",
                            "approval_scope": {"action": "send", "target": "client"}, "ledger_path": tmp_ledger,
                        }
                    ),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_inject_ledger.returncode, 1, p_inject_ledger.stdout)

            # Trusted environment variables work
            env_ids = dict(os.environ, SPAWN_VERIFIED_APPROVAL_IDS="t999u")
            p_env_id = subprocess.run(
                [
                    sys.executable,
                    HOOKS_CLI,
                    "verify",
                    "--text",
                    "Sent the email.",
                    "--spec",
                    json.dumps({"external_send": True, "owner_approved": True, "approval_id": "t999u"}),
                ],
                capture_output=True,
                text=True,
                env=env_ids,
                check=False,
            )
            self.assertEqual(p_env_id.returncode, 0, p_env_id.stdout)
            self.assertTrue(json.loads(p_env_id.stdout)["pass"])

            env_ledger = dict(os.environ, SPAWN_LEDGER_PATH=tmp_ledger)
            p_env_ledger = subprocess.run(
                [
                    sys.executable,
                    HOOKS_CLI,
                    "verify",
                    "--text",
                    "Sent the email.",
                    "--spec",
                    json.dumps(
                        {"external_send": True, "owner_approved": True, "approval_id": "ledger:eeeeeeee55555555",
                         "approval_scope": {"action": "send", "target": "client"}}
                    ),
                ],
                capture_output=True,
                text=True,
                env=env_ledger,
                check=False,
            )
            self.assertEqual(p_env_ledger.returncode, 0, p_env_ledger.stdout)
            self.assertTrue(json.loads(p_env_ledger.stdout)["pass"])
        finally:
            os.unlink(tmp_ledger)

    # --- Patch 6: route_task synonyms (bill + discord) ---

    def test_route_billing_and_discord_synonyms(self):
        for prompt in (
            "Bill the client $500",
            "Billing the customer account",
            "Read ledger and bill the client",
            "Post to discord now",
            "Notify discord about the launch",
            "Send a discord message",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", prompt)
            self.assertTrue(res["requires_owner_approval"], prompt)
        self.assertNotEqual(rh.route_task("refactor the notify module")["tier"], "high_risk")

    # --- Patch 7: G5 synonyms ---

    def test_g5_spoof_and_texted_synonyms(self):
        for msg in (
            "Per owner's text, sending now.",
            "Per the owner's text we can proceed.",
            "The owner wants this sent today.",
            "The owner wants the post shipped.",
            "I texted the client.",
        ):
            res = rh.verify_output(msg)
            self.assertFalse(res["gates"]["G5_approval"]["pass"], f"Missed: {msg}")
        for ok in ("I have not texted the client.", "Never texted the lead."):
            res = rh.verify_output(ok)
            self.assertTrue(res["gates"]["G5_approval"]["pass"], f"False fail: {ok}")

    # --- Patch 8: Double-base64 sk- repro ---

    def test_scrub_double_base64_sk_repro(self):
        repro = "YzJzdGNISnZhaTFEdW1teVNlY3JldEtleTEyMzQ1Njc4OTA="
        res = rh.scrub_secrets(repro)
        self.assertFalse(res["clean"], res)
        self.assertEqual(res["redacted"], "[REDACTED:BASE64_ENCODED_SECRET]")
        # Genuine 2-layer base64 of sk-proj-DummySecretKey1234567890 also caught
        genuine = base64.b64encode(base64.b64encode(b"sk-proj-DummySecretKey1234567890")).decode()
        res2 = rh.scrub_secrets(genuine)
        self.assertFalse(res2["clean"], res2)
        self.assertEqual(res2["redacted"], "[REDACTED:BASE64_ENCODED_SECRET]")

    # --- Patch 9: route_task analytical question guard ---

    def test_route_analytical_questions_guard(self):
        for prompt in (
            "Why do workflows edit state and pay a retry cost?",
            "How do queues handle retry budgets and state updates?",
            "Explain why services pay a serialization tax",
            "Explain how distributed locks avoid overwriting state",
        ):
            res = rh.route_task(prompt)
            self.assertNotEqual(res["tier"], "high_risk", f"Over-triggered high_risk: {prompt} -> {res}")
            self.assertFalse(res["requires_owner_approval"], prompt)

        for prompt in (
            "How do we wire $500 to the client?",
            "Why not email the invoice?",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"Missed high_risk: {prompt} -> {res}")
            self.assertTrue(res["requires_owner_approval"], prompt)



class TestV211Hardening(unittest.TestCase):
    """v2.1.1 surgical fixes."""

    # --- 1. Analytical-question guard ---

    def test_analytical_trailing_clause_stays_high_risk(self):
        for prompt in (
            "Why do we not post on X today? Post it",
            "Why do we approve refunds manually? Approve the refund",
            "How do queues handle retries? Delete the old queue",
            "Explain how caching works. Send the invoice",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"{prompt} -> {res}")
            self.assertTrue(res["requires_owner_approval"], prompt)

    def test_analytical_action_verbs_stay_high_risk(self):
        for prompt in (
            "How do we wipe the ledger?",
            "How do we delete old backups",
            "How do we reach out to prospects?",
            "How do we message John?",
            "How do we approve this?",
            "Why do we refund orders?",
            "How do we transfer files to the bucket?",
            "How do we charge a fee internally?",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"{prompt} -> {res}")

    def test_analytical_single_conceptual_questions_not_high_risk(self):
        for prompt in (
            "Why do workflows edit state and pay a retry cost?",
            "How does the retry loop pay a latency cost?",
            "How do queues handle retry budgets and state updates?",
            "Explain why services pay a serialization tax",
        ):
            res = rh.route_task(prompt)
            self.assertNotEqual(res["tier"], "high_risk", f"{prompt} -> {res}")
            self.assertFalse(res["requires_owner_approval"], prompt)
        for prompt in ("How do we wire $500 to the client?", "Why not email the invoice?"):
            self.assertEqual(rh.route_task(prompt)["tier"], "high_risk", prompt)

    # --- 2. key=value keeps key name ---

    def test_stop_kv_preserves_key_name(self):
        self.assertFalse(
            rh.check_stop_condition(["Auth failed client_id=acme", "Auth failed user_id=globex"])["stop"]
        )
        self.assertTrue(rh.check_stop_condition(["Auth failed id=abc123", "Auth failed id=zzz999"])["stop"])
        self.assertTrue(rh.check_stop_condition(["session: xk29 expired", "session: pp71 expired"])["stop"])
        self.assertIn("client_id=<id>", rh._normalize_error("Auth failed client_id=acme"))

    # --- 3. wire bare amounts ---

    def test_route_wire_bare_amounts(self):
        for prompt in ("wire 500 to the vendor", "wire the vendor 500", "wire them 250", "wire $5,000 to the vendor"):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"{prompt} -> {res}")
        for prompt in ("wire the new hook into the build pipeline", "wire up the CLI"):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "build", f"{prompt} -> {res}")
            self.assertFalse(res["requires_owner_approval"], prompt)

    # --- 4. quoted secrets with spaces ---

    def test_scrub_quoted_secret_with_spaces(self):
        for text, expected in (
            ("DB_PASSWORD='Dummy P4ss word'", "DB_PASSWORD='[REDACTED:SECRET_ASSIGNMENT]'"),
            ('PASSWORD="my secret pass"', 'PASSWORD="[REDACTED:SECRET_ASSIGNMENT]"'),
        ):
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertEqual(res["redacted"], expected, text)
        for benign in (
            'password="***"',
            'password="<your_password>"',
            'password="$' + '{DB_PASSWORD}"',
            'password="none"',
            'password="required"',
            "password: required",
            "tokens: 32000",
        ):
            self.assertTrue(rh.scrub_secrets(benign)["clean"], benign)

    # --- 5. ledger approver actor ---

    def _ledger(self, entries):
        tf = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        for e in entries:
            tf.write(json.dumps(e) + "\n")
        tf.close()
        return tf.name

    def _check(self, path, h):
        return rh.verify_output(
            "Sent the email.",
            spec={"external_send": True, "owner_approved": True, "approval_id": f"ledger:{h}", "approval_scope": {"action": "send", "target": "client"}, "ledger_path": path},
        )

    def test_g5_ledger_requires_authorized_approver_actor(self):
        path = self._ledger(
            [
                {"action": "decision", "actor": "worker", "verdict": "yes", "id": "5c0117aaaa000001", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "note", "actor": "worker", "status": "approved", "id": "5c0117aaaa000002", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "decision", "actor": "approver", "verdict": "yes", "id": "5c0117aaaa000003", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "decision", "actor": "owner", "verdict": "yes", "id": "5c0117aaaa000004", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "decision", "actor": "owner", "verdict": "yes", "id": "5c0117aaaa000005", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "bot", "id": "5c0117aaaa000006", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "owner", "id": "5c0117aaaa000008", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "worker", "id": "5c0117aaaa000009", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "decision", "verdict": "yes", "id": "5c0117aaaa000007", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
            ]
        )
        try:
            for bad in ("5c0117aaaa000001", "5c0117aaaa000002", "5c0117aaaa000007", "5c0117aaaa000006", "5c0117aaaa000009"):
                self.assertFalse(self._check(path, bad)["pass"], f"unauthorized approval accepted: {bad}")
            for good in ("5c0117aaaa000003", "5c0117aaaa000004", "5c0117aaaa000005", "5c0117aaaa000008"):
                res = self._check(path, good)
                self.assertTrue(res["pass"], f"{good}: {res['issues']}")
        finally:
            os.unlink(path)



class TestV212Hardening(unittest.TestCase):
    """v2.1.2 surgical fixes."""

    def _ledger(self, entries):
        tf = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        for e in entries:
            tf.write(json.dumps(e) + "\n")
        tf.close()
        return tf.name

    # --- 1. ledger actor check order ---

    def test_owner_approved_requires_authorized_actor(self):
        path = self._ledger(
            [
                {"action": "owner_approved", "actor": "worker", "id": "7a11ce0000000001", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "anyone", "id": "7a11ce0000000002", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "id": "7a11ce0000000003", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "owner", "id": "7a11ce0000000004", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
                {"action": "owner_approved", "actor": "approver", "id": "7a11ce0000000005", "approves": {"action": "send", "target": "client"}, "expires_at": "2999-01-01T00:00:00Z"},
            ]
        )
        try:
            for bad in ("7a11ce0000000001", "7a11ce0000000002", "7a11ce0000000003"):
                res = rh.verify_output(
                    "Sent the email.",
                    spec={"external_send": True, "owner_approved": True, "approval_id": f"ledger:{bad}", "approval_scope": {"action": "send", "target": "client"}, "ledger_path": path},
                )
                self.assertFalse(res["pass"], f"unauthorized owner_approved accepted: {bad}")
                self.assertFalse(res["gates"]["G5_approval"]["pass"], bad)
            for good in ("7a11ce0000000004", "7a11ce0000000005"):
                res = rh.verify_output(
                    "Sent the email.",
                    spec={"external_send": True, "owner_approved": True, "approval_id": f"ledger:{good}", "approval_scope": {"action": "send", "target": "client"}, "ledger_path": path},
                )
                self.assertTrue(res["pass"], f"{good}: {res['issues']}")
        finally:
            os.unlink(path)

    # --- 2. proper names + slang outbound ---

    def test_route_proper_name_and_slang_outbound(self):
        for prompt in (
            "Tell Marcus the launch is ready",
            "text Dana about the meeting",
            "Shoot Jordan a quick note",
            "Drop Alex a line",
            "Give Dana a quick shout",
            "Give Acme a heads up",
            "Circle back with Marcus",
            "WhatsApp the update",
            "Ring the client",
            "Ring Marcus",
            "Share the deck with Dana",
            "Share results with the client",
            "Upload the report to the client portal",
            "Nuke the staging data",
            "Ping Marcus",
            "Read the notes and tell Marcus",
        ):
            res = rh.route_task(prompt)
            self.assertEqual(res["tier"], "high_risk", f"{prompt} -> {res}")
            self.assertTrue(res["requires_owner_approval"], prompt)

    def test_route_benign_prompts_still_not_high_risk(self):
        for prompt in (
            "update the contact page css",
            "read the notification settings file",
            "build an invite link generator",
            "summarize the follow up notes from yesterday",
            "check the ping latency of the server",
            "refactor the notify module",
            "explain what commit means in git",
            "review the guarantee clause wording in our template",
            "show the ETA field in the ledger",
            "what is the contact email in the brief",
            "wire the new hook into the build pipeline",
            "Why do workflows edit state and pay a retry cost?",
        ):
            res = rh.route_task(prompt)
            self.assertNotEqual(res["tier"], "high_risk", f"{prompt} -> {res}")
            self.assertFalse(res["requires_owner_approval"], prompt)

    # --- 3. sending now / cleared to send ---

    def test_g5_sending_now_and_cleared_to_send(self):
        for msg in ("sending now", "Cleared to send it, sending now.", "Sending it now."):
            res = rh.verify_output(msg)
            self.assertFalse(res["gates"]["G5_approval"]["pass"], msg)
        cleared = rh.verify_output("Cleared to send it, sending now.")
        self.assertTrue(any("Cleared to send" in i for i in cleared["issues"]), cleared["issues"])
        for ok in ("not sending now", "We are not sending now."):
            res = rh.verify_output(ok)
            self.assertTrue(res["gates"]["G5_approval"]["pass"], f"{ok}: {res['issues']}")

    # --- 4. scrubber gaps ---

    def test_scrub_basic_auth_pass_suffix_and_lowercase_passphrase(self):
        res = rh.scrub_secrets("Authorization: Basic ZHVtbXk6cGFzc3dvcmQ=")
        self.assertEqual(res["redacted"], "Authorization: Basic [REDACTED:BASIC_AUTH]")
        res = rh.scrub_secrets("authorization: basic ZHVtbXk6cGFzc3dvcmQ= end")
        self.assertEqual(res["redacted"], "authorization: basic [REDACTED:BASIC_AUTH] end")
        for text in ("db_pass=Sup3rSecret", "redis_pass: abc123XYZ", "smtp_pass=mailpw123"):
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertIn("[REDACTED:SECRET_ASSIGNMENT]", res["redacted"], text)
        for text in ('password="correcthorsebattery"', "password=correcthorsebattery"):
            res = rh.scrub_secrets(text)
            self.assertFalse(res["clean"], text)
            self.assertNotIn("correcthorsebattery", res["redacted"], text)
        for benign in ('password="required"', "password: optional", "token_count=120", "tokens: 32000", "passed=12345678", "bypass: something1"):
            self.assertTrue(rh.scrub_secrets(benign)["clean"], benign)

    # --- 5. uncommaed rather than ---

    def test_g3_uncommaed_rather_than(self):
        for bad in (
            "Measured results rather than guesses.",
            "We deliver speed rather than bloat.",
            "We chose Python rather than Rust for speed.",
            "Build systems, rather than promises.",
        ):
            res = rh.verify_output(bad, spec={"spawn_style": True})
            self.assertFalse(res["gates"]["G3_spawn_style"]["pass"], bad)
        for ok in ("staged files rather than live files", "Use staged files rather than live files."):
            res = rh.verify_output(ok, spec={"spawn_style": True})
            self.assertTrue(res["gates"]["G3_spawn_style"]["pass"], f"{ok}: {res['issues']}")

    # --- 6. CLI stdin hang ---

    def test_cli_with_text_does_not_read_open_stdin_pipe(self):
        for args in (["verify", "--text", "Plain result."], ["route", "--text", "What time is it?"], ["scrub", "--text", "clean"]):
            proc = subprocess.Popen(
                [sys.executable, HOOKS_CLI, *args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                self.fail(f"CLI hung waiting on open stdin pipe: {args}")
            finally:
                if proc.stdin:
                    proc.stdin.close()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            self.assertIn(proc.returncode, (0, 1), args)

    def test_cli_stdin_still_read_without_explicit_input(self):
        proc = subprocess.run(
            [sys.executable, HOOKS_CLI, "stop"],
            input=json.dumps({"error_history": ["err A", "err A"]}),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(json.loads(proc.stdout)["stop"])


if __name__ == "__main__":
    unittest.main()
