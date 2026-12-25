"""Offline tests for the spam false-positive check. Run: python3 -m unittest -v"""

import contextlib
import importlib.util
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "mail_prune", os.path.join(os.path.dirname(os.path.abspath(__file__)), "mail-prune.py"))
mp = importlib.util.module_from_spec(_spec)
sys.modules["mail_prune"] = mp
_spec.loader.exec_module(mp)


def raw(frm, subject="Hi", to="me@example.com", body="Hello", extra=""):
    return (f"From: {frm}\r\nTo: {to}\r\nSubject: {subject}\r\n{extra}\r\n{body}\r\n").encode()


class FakeImap:
    """Just enough IMAP: substring FROM/TO searches and header/body fetches. Fails on any write."""

    def __init__(self, boxes):
        self.boxes = boxes
        self.box = None

    def login(self, *a):
        return "OK", [b""]

    def logout(self):
        return "BYE", []

    def select(self, name, readonly=False):
        name = name.strip('"')
        if name not in self.boxes:
            return "NO", [b"no such mailbox"]
        self.box = self.boxes[name]
        self.readonly = readonly
        return "OK", [b"1"]

    def status(self, name, what):
        box = self.boxes[name.strip('"')]
        return "OK", [f"x (UIDVALIDITY 7 UIDNEXT {max(box, default=0) + 1})".encode()]

    def uid(self, cmd, *args):
        if cmd == "SEARCH":
            args = [a for a in args if a is not None]
            if args[0] in ("ALL", "SINCE"):
                hits = list(self.box)
            else:
                term = args[1].strip('"').lower()
                rx = re.compile(rf"^{args[0]}: (.*)$", re.IGNORECASE | re.MULTILINE)
                hits = [u for u, m in self.box.items() if term in rx.search(m.decode()).group(1).lower()]
            return "OK", [" ".join(map(str, hits)).encode()]
        if cmd == "FETCH":
            idate = datetime.now(timezone.utc).strftime("%d-%b-%Y %H:%M:%S +0000")
            out = []
            for u in map(int, args[0].split(",")):
                if u in self.box:
                    out += [(f'1 (UID {u} INTERNALDATE "{idate}" BODY[] {{1}}'.encode(), self.box[u]), b")"]
            return "OK", out
        raise AssertionError(f"unexpected IMAP command {cmd}: the spam check must be read-only")


class FakeClient:
    def __init__(self, pick, stop_reason="end_turn"):
        self.pick, self.stop_reason, self.requests = pick, stop_reason, []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kw):
        msgs = json.loads(kw["messages"][0]["content"])
        self.requests.append(msgs)
        found = [{"id": m["id"], "kind": "past_business", "confidence": "high", "reason": "Known\nsender."}
                 for m in msgs if self.pick(m)]
        found.append({"id": 999, "kind": "other", "confidence": "high", "reason": "bogus id"})
        return SimpleNamespace(stop_reason=self.stop_reason, content=[
            SimpleNamespace(type="text", text=json.dumps({"candidates": found}))])


AUTH = "Authentication-Results: mx.example; dkim=pass header.d=x; spf=pass; dmarc=pass\r\n"


def boxes():
    return {
        "Spam": {
            1: raw("Garden Shop <news@gardenshop.com>", "Winter sale", extra=AUTH),
            2: raw("Deals <deals@investorlift.com>", "HOT DEAL"),
            3: raw("Garden Shop <x@evil.net>", "Your invoice"),
            4: raw("Joe <joe@gmail.com>", "Lunch"),
        },
        "INBOX": {
            1: raw("Garden Shop <orders@mail.gardenshop.com>"),
            2: raw("Other <a@notevil.net>"),
        },
        "Sent": {1: raw("me@example.com", to="joe@gmail.com")},
        "Trash": {},
    }


class RunCheckedMain(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.db = os.path.join(self.dir, "db.sqlite")
        creds = os.path.join(self.dir, "creds.json")
        with open(creds, "w") as f:
            json.dump({"me@example.com": {"password": "x"}}, f)
        self.cfg = {
            "account": {"username": "me@example.com", "credentials_json": creds, "host": "h",
                        "action": "copy_to_trash"},
            "database": {"path": self.db},
            "rules": [{"name": "r", "days": 5, "from_regex": "nothing-matches"}],
            "spam_check": {"enabled": True, "ignore_from_regex": r"@investorlift\.com"},
        }
        self.boxes = boxes()
        self.client = FakeClient(lambda m: "gardenshop" in m["from"])

    def run_main(self, *argv):
        out = io.StringIO()
        with mock.patch.object(mp, "load_yaml_config", lambda p: json.loads(json.dumps(self.cfg))), \
                mock.patch.object(mp, "connect_imap", lambda *a: FakeImap(self.boxes)), \
                mock.patch.object(mp, "make_anthropic_client", lambda *a: self.client), \
                mock.patch.object(mp, "send_smtp_email") as self.smtp, \
                mock.patch("sys.argv", ["mail-prune.py", *argv]), \
                contextlib.redirect_stdout(out):
            code = mp.main()
        return code, out.getvalue()

    def verdicts(self):
        with contextlib.closing(sqlite3.connect(self.db)) as c:
            return dict(c.execute("SELECT uid, verdict FROM spam_checked"))

    def test_daily_run_reports_candidate_once(self):
        code, out = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("possible_false_positives=1", out)
        self.assertIn("* Winter sale", out)
        self.assertIn("[high, past business] Known sender.", out)
        self.assertNotIn("Your invoice", out)
        self.assertIn("matched=0", out)  # normal pruning still ran
        self.assertEqual(self.verdicts(), {1: "past_business", 2: "ignored", 3: "spam", 4: "spam"})
        _, again = self.run_main()
        self.assertIn("checked=0", again)
        self.assertEqual(len(self.client.requests), 1)

    def test_evidence(self):
        self.run_main("--spam-check-only")
        by_from = {m["from"]: m for m in self.client.requests[0]}
        self.assertEqual(len(by_from), 3)  # ignored sender never leaves the machine
        shop = by_from["Garden Shop <news@gardenshop.com>"]
        self.assertEqual(shop["history"]["domain"], {"INBOX": 1})
        self.assertEqual(shop["history"]["address"], {"INBOX": 0})
        self.assertEqual(shop["auth"], "dkim=pass spf=pass dmarc=pass")
        fake = by_from["Garden Shop <x@evil.net>"]
        self.assertEqual(fake["history"]["domain"], {"INBOX": 0})  # notevil.net is not evil.net
        self.assertEqual(fake["history"]["same_name_other_domains"], ["gardenshop.com"])
        joe = by_from["Joe <joe@gmail.com>"]
        self.assertIsNone(joe["history"]["domain"])
        self.assertEqual(joe["history"]["sent_to"], 1)

    def test_dry_run_records_nothing(self):
        _, out = self.run_main("--dry-run", "--spam-check-only")
        self.assertIn("* Winter sale", out)
        self.assertEqual(self.verdicts(), {})

    def test_ai_failure_is_reported_and_retried(self):
        self.client.stop_reason = "refusal"
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("3 messages not checked, will retry", out)
        self.assertIn("matched=0", out)
        self.assertEqual(self.verdicts(), {2: "ignored"})

    def test_message_cap_defers_the_rest(self):
        self.cfg["spam_check"]["max_messages"] = 2
        _, out = self.run_main()
        self.assertIn("checked=2 skipped_by_ignore_rule=1 not_checked=1", out)
        _, out = self.run_main()
        self.assertIn("checked=1 ", out)

    def test_missing_history_folder_is_a_warning(self):
        self.cfg["spam_check"]["history_mailboxes"] = ["INBOX", "Nope"]
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("cannot open mailbox 'Nope'", out)

    def test_candidates_trigger_smtp_notification(self):
        self.cfg["notify"] = {"enabled": True, "to": "a", "from": "b"}
        self.cfg["smtp"] = {"host": "s"}
        self.run_main("--spam-check-only", "--dry-run")
        self.smtp.assert_not_called()
        self.run_main()
        self.smtp.assert_called_once()

    def test_disabled_or_mailbox_sweep_skips_check(self):
        self.run_main("--mailbox", "INBOX")
        del self.cfg["spam_check"]
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertNotIn("false", out)
        self.assertEqual(self.client.requests, [])


class Helpers(unittest.TestCase):
    def test_base_domain(self):
        self.assertEqual(mp.base_domain("info.ballotpedia.org"), "ballotpedia.org")
        self.assertEqual(mp.base_domain("mail.shop.co.uk"), "shop.co.uk")

    def test_text_cleanup(self):
        msg = mp.email.message_from_bytes(
            b"Content-Type: text/html; charset=bogus\r\n\r\n<style>p{}</style><p>Hi &amp; bye\xcd\x8f \xe2\x80\x8b</p>")
        self.assertEqual(mp.message_text(msg), "Hi & bye")
        self.assertEqual(mp.one_line("a\n  * fake\x1b[0m", 50), "a * fake[0m")


if __name__ == "__main__":
    unittest.main()
