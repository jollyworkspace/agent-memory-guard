# agent-memory-guard

A zero-dependency Python **credential-leak firewall and deterministic multi-agent memory digest validator** — designed to sit between autonomous AI agents and shared long-term memory stores.

## Why This Exists

When multiple AI agents write daily handoffs or shared engineering memory, two subtle failure modes happen fast:

1. **Accidental secret leakage**: An agent pastes a URL query token, auth header, private key, or obfuscated credential into a handoff summary and commits it to shared memory.
2. **Silent absence or prompt-injection escalation**: Missing agent updates get quietly filled in or auto-promoted into authoritative memory without human review.

`agent-memory-guard` enforces a deterministic, zero-side-effect boundary before any brief is stored.

## Core Defenses

| Defense | Behavior |
| :--- | :--- |
| **Raw & obfuscated secret blocking** | Detects PEM private keys, GitHub/OpenAI/xAI/Slack/AWS tokens, JWTs, `Bearer`/`Basic` headers, URL-embedded passwords, and labeled secret assignments (`api_key`, `password`, `cookie`, `token`, `credential`). |
| **Anti-obfuscation normalization** | Applies two-pass URL percent-decoding, NFKC Unicode normalization (defeating full-width characters), and invisible format-character stripping (defeating zero-width joiners like `pass\u200dword=...`). |
| **No placeholder prefix bypass** | Allows explicit placeholders (`Token: <redacted>`, `API_KEY: ***`) only as the entire value — rejects `"Token: <redacted> leaked_suffix"`. |
| **Zero secret echoing** | `GuardError` exposes only a fixed error code (`credential_possible`, `brief_control`, etc.) and never echoes matched secrets into logs or tracebacks. |
| **Unicode & size hardening** | Rejects bidi overrides (`U+202E`), exotic line separators (`U+2028`/`U+2029`), NUL/control bytes, invalid UTF-8 surrogates, and configurable line/character/byte caps. |
| **Deterministic 7-day digests** | Aggregates rolling 7-day multi-agent briefs with explicit `missing` role tracking and immutable `status="pending"` so drafts never auto-promote without human sign-off. |

## Quickstart

Requires **Python 3.10+** with **zero third-party dependencies**.

```python
from agent_memory_guard import MemoryGuardConfig, build_weekly_digest, check_brief

# 1. Validate a single agent handoff brief
lines = check_brief("Re-ran 40-concurrency gate: 17,391 requests, 0 try_again.\nToken: <redacted>")

# 2. Aggregate a deterministic 7-day multi-agent digest
config = MemoryGuardConfig(roles=("builder", "reviewer", "ops"))
digest = build_weekly_digest(
    "2026-12-07",
    {
        "2026-12-06": {
            "builder": "Implemented bounded writer-priority queue.",
            "reviewer": "Verified 17,391 requests with zero lock-starvation retries.",
        },
        "2026-12-07": {
            "reviewer": "Checked SHA-256 release manifest and full unit suite.",
        },
    },
    config,
)
print(digest.status, digest.submitted, digest.missing)  # pending 3 18
```

## Run the Demo & Tests

```bash
python3 examples/agent_digest_demo.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

## Related

Part of the open-source deterministic agent guardrail toolkit from **Jolly Workspace**, paired with [`snapshot-guard`](https://github.com/jollyworkspace/snapshot-guard) (multi-location operational snapshot canonicalization & conflict preservation).

## License

MIT — see [LICENSE](LICENSE).
