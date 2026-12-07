"""Runnable demo for agent-memory-guard."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_memory_guard import GuardError, MemoryGuardConfig, build_weekly_digest, check_brief


def main() -> None:
    config = MemoryGuardConfig(roles=("builder", "reviewer", "ops"))

    # 1. Valid sanitized briefs pass and aggregate deterministically.
    digest = build_weekly_digest(
        "2026-12-07",
        {
            "2026-12-06": {
                "builder": "Shipped bounded writer-priority queue.\nToken: <redacted>",
                "reviewer": "Re-ran 40-concurrency load test: 17,391 requests, 0 try_again.",
            },
            "2026-12-07": {
                "reviewer": "Verified SHA-256 release manifest and 17/17 unit tests.",
            },
        },
        config,
    )
    print(f"Weekly digest {digest.start}..{digest.end} [{digest.status}]")
    print(f"Submitted: {digest.submitted}, Missing: {digest.missing}")
    print(f"2026-12-06 missing roles: {digest.days[-2].missing}")

    # 2. Obfuscated credentials fail closed without echoing the secret.
    for label, sample in [
        ("Zero-width obfuscation", "pass\u200dword=super_secret_demo"),
        ("URL-encoded query key", "https://example.invalid/?api%5Fkey=demo_secret_123"),
        ("Placeholder prefix bypass", "Token: <redacted> leaked_suffix"),
        ("Standalone API token", "xai-" + "A" * 24),
    ]:
        try:
            check_brief(sample)
        except GuardError as exc:
            print(f"Blocked [{label}] -> GuardError({exc.code!r})")


if __name__ == "__main__":
    main()
