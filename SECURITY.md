# Security Policy

## Product

Passkey is a local OS-keychain injector for MCP and CLI secrets. It moves
secrets out of config files into the OS keychain (`keyring`, service name
`passkey`). It is not a team vault, a password-manager vendor, or a
multi-tenant product. The project is Alpha, 0.x, and MIT-licensed.

Point InfoSec at the MIT license and this file (plus green CI and
required checks on protected `main`). This file does not claim
corporate approval.

## Reporting

1. Prefer GitHub private vulnerability reporting on
   [TheNickSanchez/passkey-mcp](https://github.com/TheNickSanchez/passkey-mcp).
   Reports there: aim to acknowledge within **7 days**.
2. Otherwise open a public issue that contains **no secrets** — no tokens,
   no bundle files, no env dumps, and no keychain exports.
3. There is no security email in this repository. Do not invent one.

## In scope

- Secret leakage via the CLI, MCP tools, doctor, audit, or
  export / import / share / upload
- Local MCP config rewrite by `passkey_wrap_server` (local file write,
  not remote RCE)
- Keychain, index, and policy-store handling (`entries.json` stores
  non-sensitive metadata and key names only — never secret or config values;
  secret payloads live in the OS keychain, and authoritative policy overrides
  in `policies.json` are HMAC-SHA256 signed and digest-anchored in the OS
  keychain under `__policy_hmac_key__`)
- `passkey run` environment injection (child-process env exposure)
- Docs and install commands that advertise an unpublished PyPI package

## Out of scope

- Multi-tenant vault, SSO, recovery, org admin, or cloud sync
- Physical access to an unlocked machine, root/admin compromise,
  keyloggers, or memory forensics
- Remote RCE or an external network attack surface (this product runs no
  remote server and makes no external network calls; `passkey browser-fill`
  connects strictly to loopback `127.0.0.1` / `localhost` Chrome DevTools
  when explicitly invoked)
- Corporate approval, SOC 2, or OWASP scorecards
- Windows extra-auth (documented no-op; see the threat model)

## Threat model

This section must match `passkey/auth.py`, `passkey/mcp_server.py`,
`passkey/keychain.py`, and `passkey/runner.py`.

Secrets never appear in argv. Interactive input uses `prompt_secret` /
`getpass`, and `passkey upload` / `receive` explicitly refuse `pk1:` share
tokens passed on the command line. Do not document `KEY=VALUE` or `pk1:`
tokens on CLI argv.

Inline peer sharing (`passkey share` / `passkey upload`) encodes compact
`pk1:...` URL-safe tokens encrypted with `AES-256-GCM` using `"pk1:" + header`
bound as Associated Authenticated Data (AAD) and `Scrypt` (`N=2^20, r=8, p=1`)
key derivation from a generated 8-word passphrase (or custom passphrase).
Post-GCM `zlib` decompression is strictly bounded to `256 KiB` to prevent
decompression-bomb abuse. When a sender explicitly opts into `--no-passphrase`,
a random 256-bit key is embedded in the token frame with a stderr warning and a
shortened `60s` clipboard auto-clear window; anyone holding that `pk1:` string
can decrypt it. File-based sharing (`passkey share -o` / `export --encrypt`)
writes `PK01` bundles atomically with `O_EXCL` and `0o600` permissions. Both
`share` and `upload` / `receive` fail fast in headless/agent sessions and are
blocked by `passkey hook check`.

MCP tools (`passkey_list`, `passkey_fields`, `passkey_status`,
`passkey_doctor`, `passkey_wrap_server`, `passkey_validate_references`,
`passkey_audit_recent`, and opt-in `passkey_cdp_autofill`) return names,
field names, sanitized audit metadata, and status only — **never secret
values**.

`passkey run` injects env vars into a child process, scrubs resolved secret
values (`len >= 4` for raw UTF-8 and JSON-escaped; `len >= 8` for URL-encoded
and Base64 forms) from child `stdout` and `stderr` with `<concealed by passkey>`
unless `--no-masking` is passed (blocked with `NO_MASKING_FORBIDDEN` for AI
agents and `--no-input` sessions), and is **never** gated by global
`require-auth` so headless MCP servers with `allow` policy can start. See
`cli/__init__.py` (`run` branch), `runner.py`, and `masking.py`. Global extra
auth (`passkey config require-auth on`) applies to interactive CLI commands;
per-entry policies (`passkey policy <entry> <allow|session|prompt>` and bulk
`passkey policy --all <mode> [--exclude-mcp]`) gate entries at secret-release
time (`session` mints a `10m` process-tree lease bound to
`(session_pid, start_time)`; `prompt` requires out-of-band biometric/OS auth on
every access unless an explicit `passkey access` / `passkey lease grant` pass
is active). Plaintext `passkey export`, encrypted `export --encrypt`,
`passkey unwrap --restore-secrets`, `passkey delete`, `passkey audit --clear`,
interactive `passkey doctor` remediations (`apply_doctor_action`),
and explicit access pass mutations (`passkey access` / `passkey lease` grant
and revoke, including `--all`) are restricted to interactive human CLI sessions
and enforce OS authentication for protected entries (`EXPORT_FORBIDDEN`,
`UNWRAP_SECRETS_FORBIDDEN`, `DELETE_FORBIDDEN`, `AUDIT_CLEAR_FORBIDDEN`,
`DOCTOR_FIX_FORBIDDEN`, and `LEASE_MUTATION_FORBIDDEN` block AI agents and
`--no-input` callers, inspecting both environment markers and the OS parent-PID
chain while allowing read-only inspection; doctor backup quarantine and bundle
`chmod` also refuse symlinks). Newly created entries (`passkey new`, `passkey request` without
`--policy`, and net-new `passkey upload` entries with default `"allow"` policy)
inherit `default-policy` from `<data_dir>/settings.json` (`"session"` when
macOS `LAContext` is available, `"allow"` on Windows or headless/Linux), while
`passkey init` and `passkey mcp add` keep wrapped background stdio MCP server
entries on `"allow"` by default (unless `--policy` is explicitly passed) so IDE
startup never spawns concurrent prompts. Policy tightening (`allow -> session`,
`allow -> prompt`, `session -> prompt`) requires zero prompts, whereas any
policy relaxation (`prompt -> session/allow`, `session -> allow`) or
security-weakening `passkey config` change (`require-auth off`,
`mcp-write-tools on`, `mcp-browser-broker on`, or raising
`agent-session-lease-ttl`) across `passkey policy`, `passkey policy --all`,
`passkey config`, `passkey request` / `passkey_request_secret`, `passkey init
--force --policy`, `passkey mcp add --policy`, and `passkey import --mode
overwrite` is hard-blocked (`POLICY_DOWNGRADE_FORBIDDEN`, logged as
`policy_denied`) for AI agent harnesses, `--no-input` sessions, and MCP tool
calls (ignoring `PASSKEY_ALLOW_INTERACTIVE=1`), and unconditionally requires
1-tap OS authentication (`LAContext` Touch ID on macOS; `pkexec`/`sudo -k` on
Linux) for human CLI sessions.

Windows extra-auth is a documented no-op (`auth.py`
`_authenticate_windows` returns True). Protection is Credential Manager
ACLs alone. Linux extra-auth is `pkexec` with a getpass+`sudo -k -S` fallback.
macOS auth uses `LocalAuthentication.framework` (`LAContext` Touch ID /
Apple Watch / passcode) with a `sudo -k -v` fallback (invalidating cached sudo
timestamps; no environment-variable kill-switch).

Primary protection is the OS keychain ACL via `keyring` (note: for editable
source/venv installs on macOS, Keychain ACLs bind to the underlying `python3`
binary). macOS Keychain ACLs (app prompt / login keychain) are the strong
case. Linux Secret Service and Windows Credential Manager are **best-effort**
by comparison; Linux also needs a running, unlocked keyring daemon.

The entry index `entries.json` (key names and non-sensitive metadata only),
HMAC-chained `audit.log`, HMAC-signed `leases.json`, HMAC-signed
`trusted_projects.json`, and HMAC-signed `policies.json` (data dir) store
metadata only, written atomically at `0o600` under cross-platform advisory
locks (`fcntl.flock` / `msvcrt.locking`). Secret payloads, config values, and
all four 256-bit HMAC signing keys (`__audit_hmac_key__`,
`__lease_hmac_key__` — which anchors the SHA-256 digest and count of
`leases.json` under `pk_lease_v1` against `--max-uses` and post-revoke replay
attacks — `__trust_hmac_key__`, and `__policy_hmac_key__`, which anchors the
SHA-256 digest and entry count of `policies.json` against edit, rollback, and
deletion attacks) live in the OS keychain, not on disk. `passkey exec` and
directory-scoped `passkey plugin run` bindings both verify `.passkey.toml` /
`.env.passkey` against `trusted_projects.json` and reject symlinked manifests.
`PK01` v2 encrypted bundles authenticate `header + salt + nonce` as AAD (while
retaining v1 decryption compatibility). `passkey browser-fill` /
`passkey_cdp_autofill` verifies the active tab origin via `Page.getFrameTree`
both before and immediately after OS auth, caps WebSocket frames at 4 MiB,
rejects CRLF characters in CDP paths, and sets host-only cookies via `url`.
File-reading MCP tools (`passkey_find`, `passkey_preflight_run`,
`passkey_validate_references`) block sensitive paths (`.env*`, `~/.ssh/`,
`~/.aws/`, `~/.gnupg/`, `~/.kube/`, `~/.docker/`, credential files, private key
extensions, and `<data_dir>`) and never echo raw file text in parse errors.
`passkey hook check` unwraps common launchers (`python -m passkey`,
`uv run passkey`, `sh`/`bash -c`), blocks sensitive file paths and mutating /
secret-exfiltrating subcommands, and fails closed on malformed JSON.

`passkey_wrap_server` rewrites local MCP configs (`.json` / `.jsonc`, user
paths; it skips system prefixes including `/etc/`, `/private/etc/`, and
`/private/var/`). That is in scope as a **local config rewrite**, not remote
RCE, and can be disabled via `passkey config mcp-write-tools off` (D3-4).

`passkey run` prints a stderr warning unless `--quiet` is set: env vars can
be visible to other same-UID processes on the same machine. That is an
accepted, documented risk, not a hidden one.

There is no external network access and no telemetry. Supply chain **is**
the install path, published to PyPI via Trusted Publishing
(`uv tool install passkey-mcp` / `pipx install passkey-mcp`). Stay Alpha.

## What this file must not say

This policy does not say the product is “approved” or “approved for
corporate use.” It does not include SOC 2 or OWASP Top 10 scorecards,
“no known vulnerabilities,” invented dependency counts, or a fake
reviewer sign-off.
