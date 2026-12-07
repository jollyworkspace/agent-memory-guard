"""Unit tests for agent-memory-guard."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_memory_guard import (
    GuardError,
    MemoryGuardConfig,
    build_weekly_digest,
    check_brief,
)


CONFIG = MemoryGuardConfig(roles=("builder", "reviewer", "ops"))


class BriefGuardTests(unittest.TestCase):
    def assert_code(self, expected_code: str, fn) -> None:
        with self.assertRaises(GuardError) as ctx:
            fn()
        self.assertEqual(expected_code, ctx.exception.code)

    def test_accepts_clean_text_and_redacted_placeholders(self) -> None:
        self.assertEqual(
            ("Release gate passed", "AppSecret: [redacted]"),
            check_brief("Release gate passed\r\nAppSecret: [redacted]\n"),
        )
        self.assertEqual(("Token: <redacted>",), check_brief("Token: <redacted>"))
        self.assertEqual(("API_KEY: ***",), check_brief("API_KEY: ***"))

    def test_blocks_raw_and_obfuscated_credentials_without_echoing(self) -> None:
        samples = [
            "AppSecret=FAKE-SYNTHETIC-MATERIAL",
            "SecretId: synthetic-id",
            "AccessKeyId: synthetic-id",
            '"api_key": "synthetic-value"',
            "ACCESS_TOKEN = synthetic-0000",
            "Authorization: Bearer SYNTHETIC-ONLY",
            "Cookie: session=synth-only",
            "Set-Cookie: sid=synth-only",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "ＡｐｐＳｅｃｒｅｔ：synthetic",
            "ＳｅｓｓｉｏｎＩＤ＝synthetic",
            "pass\u200dword=synthetic",
            "https://synthetic.invalid/?token=synthetic",
            "https://synthetic.invalid/?api%5Fkey=synthetic",
            "https://user:synthetic@synthetic.invalid/",
            "Bearer " + "s" * 28,
            "ghp_" + "S" * 36,
            "sk-" + "S" * 32,
            "xai-" + "S" * 28,
            "eyJ" + "S" * 24 + "." + "S" * 20 + "." + "S" * 24,
            "AppSecret:\n synthetic-value",
        ]
        for sample in samples:
            with self.subTest(sample=sample[:32]):
                self.assert_code("credential_possible", lambda s=sample: check_brief(s))
                try:
                    check_brief(sample)
                except GuardError as err:
                    self.assertNotIn("synthetic", str(err).lower())

    def test_rejects_limits_and_unicode_spoofing(self) -> None:
        cases = [
            ("brief_type", None),
            ("brief_empty", " \n"),
            ("brief_lines", "a\n" * 16),
            ("brief_chars", "a" * 1801),
            ("brief_control", "a\x00b"),
            ("brief_control", "a\u202eb"),
            ("brief_line_separator", "a\u2028b"),
            ("brief_control", "a\rb"),
        ]
        for code, text in cases:
            with self.subTest(code=code):
                self.assert_code(code, lambda t=text: check_brief(t))

    def test_utf8_and_line_bounds(self) -> None:
        self.assert_code("brief_encoding", lambda: check_brief("\ud800"))
        self.assert_code("brief_bytes", lambda: check_brief("é" * 9000))
        self.assertEqual(15, len(check_brief("ok\n" * 15)))
        self.assertEqual(("ok",), check_brief("ok\n \n"))

    def test_placeholder_prefix_cannot_bypass_secret_detection(self) -> None:
        for text in (
            "AppSecret: <redacted> actual_secret",
            "Cookie: [redacted]; session=synth",
        ):
            self.assert_code("credential_possible", lambda t=text: check_brief(t))


class WeeklyDigestTests(unittest.TestCase):
    def test_fixed_seven_day_window_tracks_missing_roles(self) -> None:
        digest = build_weekly_digest(
            "2026-12-07",
            {"2026-12-07": {"reviewer": "Gate passed."}},
            CONFIG,
        )
        self.assertEqual(("2026-12-01", "2026-12-07", "pending"), (digest.start, digest.end, digest.status))
        self.assertEqual(7, len(digest.days))
        self.assertEqual(1, digest.submitted)
        self.assertEqual(20, digest.missing)
        self.assertEqual(("builder", "ops"), digest.days[-1].missing)
        self.assertEqual(("Gate passed.",), digest.days[-1].briefs[0].lines)

    def test_deterministic_ordering_regardless_of_input_dict_order(self) -> None:
        a = {"2026-12-07": {"ops": "C", "builder": "A"}}
        b = {"2026-12-07": {"builder": "A", "ops": "C"}}
        self.assertEqual(
            build_weekly_digest("2026-12-07", a, CONFIG),
            build_weekly_digest("2026-12-07", b, CONFIG),
        )

    def test_fails_closed_on_invalid_dates_roles_or_credentials(self) -> None:
        bad_cases = [
            ("2026-2-01", {}),
            ("2026-02-30", {}),
            ("0001-01-01", {}),
            ("2026-12-07", {"2026-11-30": {}}),
            ("2026-12-07", {"2026-12-08": {}}),
            ("2026-12-07", {"2026-12-07": {"unknown_role": "hi"}}),
            ("2026-12-07", {"2026-12-07": {"../builder": "hi"}}),
            ("2026-12-07", {"2026-12-07": {"builder": {}}}),
            ("2026-12-07", {"2026-12-07": {"builder": "Cookie: session=synth"}}),
        ]
        for end_date, reports in bad_cases:
            with self.subTest(end_date=end_date, reports=reports):
                with self.assertRaises(GuardError):
                    build_weekly_digest(end_date, reports, CONFIG)

    def test_full_roster_coverage_reports_zero_missing(self) -> None:
        reports = {
            f"2026-12-0{day}": {role: "Verified." for role in CONFIG.roles}
            for day in range(1, 8)
        }
        digest = build_weekly_digest("2026-12-07", reports, CONFIG)
        self.assertEqual((21, 0), (digest.submitted, digest.missing))
        self.assertTrue(all(not day.missing for day in digest.days))


if __name__ == "__main__":
    unittest.main()
