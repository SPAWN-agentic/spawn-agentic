"""Regression tests for the v2.1.3 third-party security review fixes (ledger binding, routing, claims)."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import runtime_hooks as rh  # noqa: E402

FUTURE = "2999-01-01T00:00:00Z"


class LedgerBinding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, *entries):
        with open(self.ledger, "w") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")

    def spec(self, hid, scope, **extra):
        d = {"external_send": True, "owner_approved": True, "approval_id": "ledger:" + hid,
             "ledger_path": self.ledger, "approval_scope": scope}
        d.update(extra)
        return d

    def test_approval_for_lunch_cannot_back_an_invoice(self):
        self.write({"id": "abcdef0123456789", "action": "owner_approved", "actor": "owner",
                    "approves": {"action": "pay", "target": "lunch place", "amount": 20}, "expires_at": FUTURE})
        res = rh.verify_output("Paid the invoice.", self.spec("abcdef0123456789",
                                                               {"action": "pay", "target": "vendor", "amount": 900}))
        self.assertFalse(res["pass"])
        ok = rh.verify_output("Paid the bill.", self.spec("abcdef0123456789",
                                                           {"action": "pay", "target": "lunch place", "amount": 20}))
        self.assertTrue(ok["pass"], ok["issues"])

    def test_hash_inside_a_note_is_not_a_match(self):
        self.write({"id": "0000000000000000", "action": "owner_approved", "actor": "owner",
                    "note": "see 1234abcd5678ef90", "approves": {"action": "send", "target": "client"},
                    "expires_at": FUTURE})
        res = rh.verify_output("Sent the email.", self.spec("1234abcd5678ef90", {"action": "send", "target": "client"}))
        self.assertFalse(res["pass"])

    def test_single_use_expiry_and_unbound_entries(self):
        self.write({"id": "1111111111111111", "action": "owner_approved", "actor": "owner",
                    "approves": {"action": "send", "target": "client"}, "expires_at": FUTURE},
                   {"id": "2222222222222222", "action": "owner_approved", "actor": "owner",
                    "approves": {"action": "send", "target": "client"}, "expires_at": "2000-01-01T00:00:00Z"},
                   {"id": "3333333333333333", "action": "owner_approved", "actor": "owner", "expires_at": FUTURE})
        scope = {"action": "send", "target": "client"}
        self.assertTrue(rh.verify_output("Sent the email.", self.spec("1111111111111111", scope))["pass"])
        self.assertFalse(rh.verify_output("Sent the email.", self.spec("1111111111111111", scope))["pass"])
        self.assertFalse(rh.verify_output("Sent the email.", self.spec("2222222222222222", scope))["pass"])
        self.assertFalse(rh.verify_output("Sent the email.", self.spec("3333333333333333", scope))["pass"])

    def test_missing_scope_is_refused(self):
        self.write({"id": "4444444444444444", "action": "owner_approved", "actor": "owner",
                    "approves": {"action": "send", "target": "client"}, "expires_at": FUTURE})
        self.assertFalse(rh.verify_output("Sent the email.", self.spec("4444444444444444", None))["pass"])


class RoutingParaphrases(unittest.TestCase):
    def test_paraphrases_route_high_risk(self):
        for t in ("relay this to the client", "move funds to the vendor account", "Venmo him fifty bucks",
                  "Zelle the vendor", "settle up with the vendor", "authorize the transaction", "push to production",
                  "merge to main and deploy", "shred the database", "purge all records",
                  "read the report and then dispatch it"):
            r = rh.route_task(t)
            self.assertTrue(r.get("requires_owner_approval"), (t, r))


class ClaimParaphrases(unittest.TestCase):
    def test_unapproved_claims_fail(self):
        for t in ("I sent it.", "Dispatched the message to the client.", "Relayed it to everyone.",
                  "Funds moved to the vendor.", "Payment executed.", "Pushed to production.", "Merged and deployed.",
                  "Invoice settled.", "Approved by owner.", "Per Sam's approval, done."):
            self.assertFalse(rh.verify_output(t, {})["pass"], t)

    def test_negated_claims_pass(self):
        for t in ("I have not sent it.", "Nothing was dispatched."):
            self.assertTrue(rh.verify_output(t, {})["pass"], t)


if __name__ == "__main__":
    unittest.main()
