# jev-mcp

A hardened, zero-dependency Ruby stdio MCP server wrapping [TypeSafe's Jev (System One)](https://typesafe.ai) as a calibrated second-opinion judge, fixed-rubric "is this worth building?" gate, and disk-backed minimalist code reviewer.

## Why fixed rubrics + disk reads?

When an LLM calls a generic `decide(situation, question, options)` tool, the calling model controls the framing, omits inconvenient lines, and writes leading option criteria. `jev-mcp` prevents that by:

1. **Locking rubrics & policy math in Ruby** (`worth_building`, `review_code`) so Jev measures calibrated probabilities and deterministic Ruby code enforces the verdict.
2. **Reading files directly from disk** (`file_path`, `base_files`, `capture_files`, `evidence_file`) instead of trusting LLM summaries.
3. **Scrubbing PII & secrets** before any request leaves your machine.

## Tools

| Tool | Purpose |
|---|---|
| `fact_check` | Verifies a single claim against `evidence` or a local `evidence_file` (+ optional `start_line`/`end_line`). Returns `supported`, `contradicted`, or `not_enough_evidence`. |
| `decide` | General multi-option decision check with optional `evidence_files` and automatic `< 0.70` low-confidence warning. |
| `worth_building` | Fixed-rubric "is this needed?" gate (`real_trigger`, `impact_if_skipped`, `covered_elsewhere`, `proportional`) returning deterministic policy verdicts: `SKIP`, `ONE_LINER_ONLY`, `BUILD`, `REVIEWER_ASK`, or `ASK_USER`. |
| `review_code` | Disk-backed minimalist code review. Reads `file_path`, optional `base_files` (framework/base classes), and `capture_files`, runs zero-token static bloat checks, and scores each method (`DELETE`, `INLINE`, `COMMENT_OR_SIMPLIFY`, `KEEP`). |

## Hardening

- **PII & secret scrubbing:** Strips Bearer tokens, API keys/secrets, emails, phone numbers, UUIDs, URL query strings, and numeric entity IDs before calling TypeSafe.
- **Path confinement:** Disk reads are restricted to allowed roots (`JEV_ALLOWED_ROOTS`, defaulting to `~/Developer`, `~/gitrepos`, and temp dirs) and hard-block `.env*`, `credentials*`, `*.key`, `*.pem`, `creds/`, `.ssh`, `.aws`, and `.config`.
- **Caching & calibration trail:** SHA-256 content-addressed disk cache (`cache/`, gitignored) + append-only calibration log (`history.jsonl`, gitignored).
- **Transport resilience:** 10s open / 45s read timeouts, 1 retry on transient 5xx/timeouts, and isolated JSON-RPC error handling.

## Setup

Requires Ruby 3.0+ (zero external gems) and a TypeSafe API key via `TYPESAFE_API_KEY` or `~/.config/jev.env` (override path with `JEV_ENV_FILE`).

Add to `~/.claude.json`:

```json
{
  "mcpServers": {
    "jev": {
      "type": "stdio",
      "command": "ruby",
      "args": ["/path/to/jev-mcp/server.rb"],
      "env": {
        "JEV_ENV_FILE": "/path/to/.config/jev.env"
      }
    }
  }
}
```

## Tests

```bash
ruby test/server_test.rb
```
