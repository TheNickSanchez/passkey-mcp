[Home](Home.md) › Security & Advanced › **Security & Biometrics**

---

# Security Architecture, Biometrics & Audit Trail

How `passkey-mcp` layers OS keychain ACLs, native macOS Touch ID (`LAContext`), session-bound HMAC leases, stream masking, and tamper-evident audit logging—plus an honest accounting of local OS boundaries.

---

## 1. Threat Model & Honest OS Boundaries

| Threat Vector | Protected? | Mechanism |
| :--- | :---: | :--- |
| Plaintext API keys in `mcp.json`, `.env`, or git history | **Yes** | Credentials live in OS keychain; repos store `passkey://` pointers only; `passkey inject` & `mount` refuse git-exposed paths. |
| Secrets leaking into LLM context via MCP tools or `--json` | **Yes** | All 13 MCP tools and `--json` outputs return entry names, field keys, and status metadata—**never secret values**. |
| Secrets printed to `stdout`/`stderr` by crashes or debug logs | **Yes** | `SecretMasker` scrubs raw UTF-8, JSON-escaped (`len >= 4`), URL-encoded, and Base64 (`len >= 8`) secret values to `<concealed by passkey>` across pipe chunk boundaries (`--no-masking` blocked for agents). |
| Secrets exposed in `ps` process `argv` or shell history | **Yes** | CLI never accepts secret values or `pk1:` share tokens on `argv`; interactive input uses masked TTY (`prompt_secret`) / `getpass`, and `passkey request` uses `osascript -` stdin + env attributes. |
| Untrusted repo `.env.passkey` / `.passkey.toml` exfiltration | **Yes** | SHA-256 manifest digest verified against HMAC-signed `trusted_projects.json` (`__trust_hmac_key__` in keychain) on both `passkey exec` and directory-scoped `passkey plugin run` (symlinks rejected); requires Touch ID / human approval. |
| Agent editing or replaying `leases.json`, `trusted_projects.json`, `policies.json`, or `audit.log` | **Yes** | All four stores are serialized with advisory locks and authenticated with independent 256-bit HMAC-SHA256 keys stored in the OS keychain (`0o600` on disk); `__policy_hmac_key__` and `__lease_hmac_key__` (`pk_lease_v1`) additionally anchor SHA-256 digests and counts to block edit, rollback/replay, and deletion attacks. |
| Local tampering of `entries.json` (`policy` downgrade to `allow`) | **Yes** | `entries.json` caches secret-free discovery metadata only; all secret-releasing paths (`run`, `exec`, `inject`, `mount`, `plugin run`, `browser-fill`) enforce the authoritative `policy` from HMAC-anchored `policies.json` + the OS Keychain payload and self-heal `entries.json`. |
| Same-UID malware / root compromise on an unlocked machine | **No (OS boundary)** | Same-UID processes can inspect child `/proc/<pid>/environ` or call `keyring` under the same Python binary ACL on macOS. Use `policy = prompt` / `session` for defense-in-depth. |

### Platform Keychain & Auth Reality

* **macOS (Strongest):** Backed by macOS Login Keychain ACLs + native `LocalAuthentication.framework` (`LAContext` Touch ID / Apple Watch / passcode via `ctypes`, with `sudo -k -v` fallback that invalidates cached sudo timestamps). *(Note: for virtualenv/`pipx` installs, macOS Keychain binds the item ACL to the underlying `python3` binary.)*
* **Linux (Best-Effort):** Backed by Freedesktop Secret Service (`gnome-keyring` / `KWallet`); extra OS auth uses `pkexec` (with `sudo` fallback). Requires an unlocked keyring daemon.
* **Windows (Best-Effort):** Backed by Windows Credential Manager ACLs. Extra OS auth (`require-auth` / `prompt`) is a documented no-op because Windows UAC cannot authenticate the current non-elevated process in place.

---

## 2. Per-Entry Access Policies (`allow` vs. `session` vs. `prompt`)

Configure your global default for newly created entries (`passkey new`, `passkey request`, and net-new `passkey upload` entries) with `passkey config default-policy`, set per-entry policies with `passkey policy <entry> <mode>`, or bulk-switch your entire keychain with `passkey policy --all`:

```bash
# Set global default policy for newly created entries ('session' on macOS Touch ID, 'allow' headless)
passkey config default-policy session

# Recommended for agentic coding: 1 Touch ID prompt per AI agent / terminal session
passkey policy stripe_dev session

# Headless access (default for background MCP servers wrapped by 'passkey init')
passkey policy resend allow

# Maximum lock-down: Touch ID prompt on EVERY access unless an explicit lease is granted
passkey policy aws_prod prompt

# Bulk-switch all CLI/agent entries to Session Touch ID while skipping MCP servers
passkey policy --all session --exclude-mcp --yes

# Bulk-switch all entries to zero-prompt YOLO mode (and back anytime)
passkey policy --all allow --yes --json

# Inspect current policy and active lease status
passkey policy stripe_dev --json
```

| Policy | Headless MCP Startup? | Touch ID Behavior | Best For |
| :--- | :---: | :--- | :--- |
| **`session`** *(macOS Touch ID default)* | Prompts once | Prompts `"Passkey: unlock '<entry>' for <agent> (10m session)"` on first use, then caches for the calling session | Cloud/staging/CLI keys (`stripe`, `aws`, `jamf`, `gh`) across multi-turn AI coding sessions |
| **`allow`** *(MCP & Windows/Linux default)* | Yes | Never prompts `LAContext` | Background stdio MCP servers (`passkey init`) & fastest YOLO local dev |
| **`prompt`** *(Strict Step-Up)* | Requires lease | Prompts Touch ID on **every single invocation** unless a manual `passkey lease grant` is active | Production databases, billing, or root cloud credentials |

### How `policy = session` Prevents PID-Reuse & Cross-Terminal Hijacking

When you approve Touch ID for a `session`-protected entry:
1. `passkey` walks the kernel process tree (`libSystem.proc_pidinfo` `PROC_PIDTBSDINFO` on macOS; `/proc/<pid>/stat` on Linux—zero `/bin/ps` forks, works inside Seatbelt sandboxes) to locate the stable ancestor agent or shell process (`claude`, `cursor`, `gemini`, `codex`, `agy`, or your terminal shell).
2. It mints an HMAC-signed lease in `<data_dir>/leases.json` bound to **`(session_pid, microsecond_process_start_time)`**.
3. Unrelated processes outside that ancestor PID tree cannot see or consume the lease, and if the agent exits and the OS recycles `session_pid`, the microsecond `start_time` mismatch automatically prunes the lease.

Customize the session lease duration (default `600` seconds / `10m`, max `7d`):

```bash
passkey config agent-session-lease-ttl 30m
```

### Asymmetric Step-Up Auth & Agent Block on Policy Relaxations

Policy transitions follow a strict one-way ratchet (`allow < session < prompt`) across `passkey policy`, `passkey policy --all`, `passkey config` (including `default-policy`, `require-auth off`, `mcp-write-tools on`, `mcp-browser-broker on`, and increasing `agent-session-lease-ttl`), `passkey request` / `passkey_request_secret`, `passkey init --force --policy`, `passkey mcp add --policy`, and `passkey import --mode overwrite`:
* **Zero-Prompt Tightening:** Upgrading `allow -> session`, `allow -> prompt`, or `session -> prompt` requires **0** OS authentication prompts.
* **Hard-Block for AI Agents & MCP (`POLICY_DOWNGRADE_FORBIDDEN`):** Any attempt to weaken an entry's policy or relax a security setting from an AI coding agent harness (detected via both environment markers and the OS parent-PID chain—ignoring `PASSKEY_ALLOW_INTERACTIVE=1`), `--no-input` mode, or `passkey_request_secret` fails immediately with `POLICY_DOWNGRADE_FORBIDDEN` (`0` Touch ID popup spam) and records `policy_denied` in `audit.log`. Likewise, plaintext `passkey export`, `passkey unwrap --restore-secrets`, `passkey delete`, `passkey audit --clear`, and interactive `passkey doctor` fixes (`DOCTOR_FIX_FORBIDDEN`, symlink-safe) block AI agents and enforce biometric step-up for protected entries.
* **1-Tap Biometric Step-Up for Humans (`BIOMETRIC_DENIED` on cancel):** Relaxing a policy in a human terminal session (including integrated VS Code / Cursor terminals or stripped `env -i` shells) unconditionally prompts `LAContext` Touch ID / OS auth **once per command** (even when `passkey policy --all allow` updates dozens of entries).

### `O(1)` Zero-Secret-Touch Policy Store (`policies.json` + `__policy_hmac_key__`)

Updating policies via `passkey policy <entry> <mode>` or `passkey policy --all <mode> [--exclude-mcp]` never reads or rewrites individual user secret Keychain items (avoiding per-item macOS `securityd` password popups across Python upgrades):
* Authoritative policy overrides live in `<data_dir>/policies.json` (`0o600`, atomic temp + `os.replace`) signed with `HMAC-SHA256` and anchored by a single `~165`-byte Keychain root item (`__policy_hmac_key__`) recording `{"v": "pk_policy_v1", "k": ..., "digest": ..., "count": ...}`.
* Every secret-releasing path (`authorize_entry_access`) and `passkey doctor --deep` (`policy_integrity`) verifies both the HMAC signature and the Keychain-anchored SHA-256 digest + count, blocking direct file edits, replay/rollback of older `policies.json` snapshots, and `rm policies.json` deletion attacks.

---

## 3. Explicit Time- & Use-Scoped Leases (`passkey lease`)

Use **`passkey access`** (or its `passkey lease` alias) to unlock `session`- or `prompt`-gated entries for a focused session or an `8h` workday pass (`d`) with a single Touch ID tap:

```bash
# Open the interactive Access Menu (Grant, List, Revoke, Change default policy)
passkey access

# One-liner 8-hour workday pass ('d') for a single entry (prompts Touch ID once)
passkey access jamf d

# Unlock ALL protected non-MCP entries for the workday with 1 Touch ID tap
passkey access --all d --exclude-mcp

# Grant a 15-minute pass capped at 5 secret injections
passkey access grant aws_prod --ttl 15m --max-uses 5

# Inspect active access passes and local expiry times
passkey access list
passkey access list --json

# Revoke one pass or all active passes immediately
passkey access revoke aws_prod
passkey access revoke --all
```

> **Security Note:** AI agents and `--no-input` sessions are blocked from granting or revoking explicit passes (`LEASE_MUTATION_FORBIDDEN` + `passkey hook check`), and upgrading an entry from `session` to `prompt` immediately ignores any previously auto-minted `session` lease.

---

## 4. Global Interactive Terminal Gate (`require-auth`)

Optionally require Touch ID / `sudo` / `pkexec` before interactive terminal commands (`get`, `new`, `edit`, `delete`, `export`, `init`):

```bash
passkey config require-auth on
passkey config --json
```

Global `require-auth` **never** blocks `passkey run` so headless `allow`-policy MCP servers can always launch cleanly.

---

## 5. Tamper-Evident HMAC Audit Log (`passkey audit`)

Every create, read, update, delete, run, lease, policy change, secret request, and browser autofill is appended to `<data_dir>/audit.log` (`0o600`, auto-rotated at ~1 MB):

* **Cryptographic Hash Chain:** Each JSONL record signs `prev_hmac` + canonical record bytes with HMAC-SHA256 (`__audit_hmac_key__` in OS keychain; genesis `prev_hmac = "0" * 64`). Deleting, reordering, or editing any line breaks the chain.
* **Caller Attribution (`actor`):** Records whether the caller was `"human"` or `"agent"` (`claude-code`, `cursor`, `gemini-cli`, `antigravity`, `codex`, `vscode`, etc.) plus its parent PID lineage—while whitelisting `details` keys so secret values can never be logged.

```bash
# View recent operations with caller attribution
passkey audit --limit 20
passkey audit --limit 20 --json

# View 30-day access frequency summary by entry
passkey audit --summary --json

# Cryptographically verify the entire HMAC-SHA256 hash chain (exits 0 if intact, 1 if tampered)
passkey audit --verify
passkey audit --verify --json

# Run extended security diagnostics (entry rotation age + bundle permissions + all 4 HMAC stores)
passkey doctor --deep --json
```

---

[← Team Workflows](05-Team-Workflows.md) · [Next: Browser Agent Autofill →](07-Browser-Agent-Autofill.md)
