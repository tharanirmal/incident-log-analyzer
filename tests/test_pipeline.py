"""Tests for the cleaning pipeline (steps 1 to 7).

Run:  python3 -m unittest discover -s tests -v
Uses only the standard library, so there is nothing to install.
"""
import json
import unittest
from collections import Counter
from datetime import datetime
from pathlib import Path

from app.condense import condense, llm_payload
from app.parser import parse_logs
from app.redact import redact, to_template

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def read(name: str) -> str:
    return (SAMPLES / name).read_text()


class ParserTests(unittest.TestCase):
    def test_app_line_is_split_into_parts(self):
        (e,) = parse_logs("2026-12-02 10:14:02,000 ERROR [payments-api] db timeout after 30s")
        self.assertEqual(e.ts, datetime(2026, 12, 2, 10, 14, 2))
        self.assertEqual((e.level, e.service, e.message),
                         ("ERROR", "payments-api", "db timeout after 30s"))

    def test_stack_trace_is_attached_to_the_error_above(self):
        events = parse_logs(
            "2026-12-05 14:02:31,209 ERROR [order-service] unhandled exception\n"
            "Traceback (most recent call last):\n"
            '  File "/app/pricing.py", line 88, in compute_total\n'
            '    rate = FX_RATES[order["currency"]]\n'
            "KeyError: 'currency'\n"
            "2026-12-05 14:02:32,000 INFO  [order-service] GET /healthz 200 1ms\n")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].exception, "KeyError: 'currency'")
        self.assertEqual(len(events[0].extra), 4)

    def test_nginx_access_line_gets_level_from_status(self):
        line = ('203.0.113.7 - - [08/Dec/2026:21:41:20 +0000] "GET /api/search HTTP/1.1" '
                '502 157 "-" "Mozilla/5.0" rt=0.001 urt=-')
        (e,) = parse_logs(line)
        self.assertEqual((e.level, e.service), ("ERROR", "nginx"))
        self.assertEqual(e.ts, datetime(2026, 12, 8, 21, 41, 20))

    def test_nginx_error_line_drops_per_request_details(self):
        line = ('2026/12/08 21:41:17 [error] 31#31: *9158 connect() failed (111: Connection '
                'refused) while connecting to upstream, client: 203.0.113.153, server: x')
        (e,) = parse_logs(line)
        self.assertEqual(e.level, "ERROR")
        self.assertNotIn("client", e.message)

    def test_syslog_line_borrows_the_year_from_other_lines(self):
        events = parse_logs(
            "2026-12-08 21:41:00,000 INFO  [catalog-api] GET /healthz 200 1ms\n"
            "Dec  8 21:41:17 app-01 kernel: [84211.5] Out of memory: Killed process 4121 (gunicorn)\n")
        self.assertEqual(events[1].ts, datetime(2026, 12, 8, 21, 41, 17))
        self.assertEqual((events[1].level, events[1].service), ("CRITICAL", "kernel"))

    def test_postgres_statement_is_attached_to_its_error(self):
        events = parse_logs(
            "2026-12-18 16:07:00.459 UTC [935] ERROR:  canceling statement due to statement timeout\n"
            "2026-12-18 16:07:00.459 UTC [935] STATEMENT:  SELECT * FROM orders\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].extra, ["STATEMENT: SELECT * FROM orders"])

    def test_unknown_lines_are_kept_not_dropped(self):
        events = parse_logs("something odd happened\n\nERROR: could not connect\n")
        self.assertEqual([e.level for e in events], ["INFO", "ERROR"])
        self.assertTrue(all(e.ts is None for e in events))


class RedactTests(unittest.TestCase):
    def test_secrets_and_personal_data_are_hidden(self):
        counts = Counter()
        out = redact("login email=jane.doe@example.com ip=203.0.113.9 "
                     "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc123.def456 "
                     "password=hunter2 db=postgres://admin:s3cret@10.0.3.12/app", counts)
        for secret in ("jane.doe", "203.0.113.9", "eyJ", "hunter2", "s3cret"):
            self.assertNotIn(secret, out)
        self.assertEqual(counts["email"], 1)
        self.assertEqual(counts["ip_address"], 1)

    def test_internal_addresses_are_kept_as_evidence(self):
        self.assertIn("10.0.3.12", redact("retransmit to db-primary 10.0.3.12:5432"))

    def test_ordinary_text_is_untouched(self):
        text = "Basic health check passed, token bucket refilled"
        self.assertEqual(redact(text), text)


class TemplateTests(unittest.TestCase):
    def test_repeats_become_identical(self):
        a = to_template("db timeout after 30s request_id=req-c8d0005e")
        b = to_template("db timeout after 31s request_id=req-12345678")
        self.assertEqual(a, b)
        self.assertEqual(a, "db timeout after <NUM>s request_id=<ID>")

    def test_versions_and_status_codes_keep_their_meaning(self):
        self.assertIn("v2.4.1", to_template("release v2.4.1 (commit 9f3c2ab) rolling out"))
        self.assertIn("<HEX>", to_template("release v2.4.1 (commit 9f3c2ab) rolling out"))
        self.assertEqual(to_template("GET request -> HTTP 502"), "GET request -> HTTP 502")
        self.assertEqual(to_template("checkout 500 response from payments-api"),
                         "checkout 500 response from payments-api")
        self.assertEqual(to_template("request took 500ms"), "request took <NUM>ms")


class CondenseSampleTests(unittest.TestCase):
    """For every sample incident, the planted cause must survive the cut, and
    the summary must be far smaller than the raw log."""

    # file -> text that must appear somewhere in the kept patterns
    MUST_KEEP = {
        "01_db_pool_exhaustion.log": ["starting job refund_export", "db pool usage high",
                                      "QueuePool limit"],
        "02_bad_deploy_keyerror.log": ["release v2.4.1", "KeyError: 'currency'", "pricing.py"],
        "03_nginx_502_oom.log": ["Out of memory", "worker memory high", "HTTP 502"],
        "04_disk_full.log": ["retention cleanup skipped", "No space left on device",
                             "disk usage"],
        "05_tls_cert_expired.log": ["expires in", "certificate has expired"],
        "06_slow_query_dropped_index.log": ["DROP INDEX idx_orders_customer_email",
                                            "slow query", "statement timeout"],
    }
    FIRST_ERROR = {
        "01_db_pool_exhaustion.log": "10:14:02",
        "02_bad_deploy_keyerror.log": "14:02:31",
        "03_nginx_502_oom.log": "21:41:17",
        "05_tls_cert_expired.log": "2026-12-15 00:00:03",
        "06_slow_query_dropped_index.log": "16:07:00",
    }

    def test_planted_causes_survive_and_logs_shrink(self):
        for name, needles in self.MUST_KEEP.items():
            with self.subTest(sample=name):
                summary = condense(read(name))
                payload = json.dumps(llm_payload(summary))
                self.assertEqual(summary["status"], "incident")
                for needle in needles:
                    self.assertIn(needle, payload)
                self.assertLessEqual(len(summary["patterns"]), 15)
                self.assertGreaterEqual(summary["stats"]["reduction_pct"], 98.0)

    def test_first_error_time_is_found(self):
        for name, expected in self.FIRST_ERROR.items():
            with self.subTest(sample=name):
                self.assertEqual(condense(read(name))["first_error_at"], expected)

    def test_no_secret_reaches_the_ai_payload(self):
        for name in self.MUST_KEEP:
            with self.subTest(sample=name):
                payload = json.dumps(llm_payload(condense(read(name))))
                self.assertNotIn("eyJ", payload)            # login tokens
                self.assertNotIn("@example.com", payload)   # email addresses
                self.assertNotIn("203.0.113.", payload)     # client IP addresses

    def test_pattern_ids_are_unique_and_in_time_order(self):
        patterns = condense(read("01_db_pool_exhaustion.log"))["patterns"]
        ids = [p["id"] for p in patterns]
        self.assertEqual(ids, [f"P{i}" for i in range(1, len(ids) + 1)])
        times = [p["first_seen"] for p in patterns]
        self.assertEqual(times, sorted(times))

    def test_result_is_the_same_every_time(self):
        text = read("02_bad_deploy_keyerror.log")
        self.assertEqual(condense(text), condense(text))


class EdgeCaseTests(unittest.TestCase):
    def test_empty_input(self):
        for text in ("", "\n\n   \n"):
            summary = condense(text)
            self.assertEqual(summary["status"], "empty")
            self.assertEqual(summary["patterns"], [])

    def test_healthy_log_reports_no_incident(self):
        summary = condense(read("edge/healthy.log"))
        self.assertEqual(summary["status"], "no_errors")
        self.assertEqual(summary["patterns"], [])

    def test_log_without_timestamps_is_still_grouped(self):
        summary = condense(read("edge/no_timestamps.log"))
        self.assertEqual(summary["status"], "incident")
        self.assertIsNone(summary["first_error_at"])
        (pattern,) = summary["patterns"]
        self.assertEqual(pattern["count"], 5)
        self.assertIn("redis", json.dumps(pattern))

    def test_binary_junk_does_not_crash(self):
        junk = "\x00\x01\x02 �� " * 500 + "\n" + "x" * 50000
        self.assertIn(condense(junk)["status"], ("no_errors", "incident"))


if __name__ == "__main__":
    unittest.main()
