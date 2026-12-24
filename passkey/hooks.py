"""Pre-execution agent hook installer and validator for Claude Code, Cursor, and Gemini CLI."""

import json
import re
import shlex
import sys
from pathlib import Path

from .keychain import PasskeyError
from .mcp_config import load_config, save_config

SUPPORTED_HOOK_TOOLS = ("claude", "cursor", "gemini")

_SAFE_ENV_FILENAMES = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.passkey",
        ".env.schema",
        ".env.dist",
    }
)

_SENSITIVE_SUFFIXES = (
    ".backup",
    ".enc",
    ".passkey",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".kdbx",
)
_SENSITIVE_BASENAMES = frozenset(
    {
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".dockercfg",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials",
        "credentials.json",
        "entries.json",
        "policies.json",
        "leases.json",
        "trusted_projects.json",
        "audit.log",
        "settings.json",
        ".audit_hmac_key",
        ".lease_hmac_key",
        ".trust_hmac_key",
        ".policy_hmac_key",
    }
)
_SENSITIVE_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".kube", ".docker"})
_WRAPPER_EXECUTABLES = frozenset({"env", "command", "nohup", "exec", "time", "nice", "xargs"})
_SHELL_EXECUTABLES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SECURITY_CONFIG_KEYS = frozenset(
    {
        "default_policy",
        "require_auth",
        "mcp_write_tools",
        "mcp_browser_broker",
        "agent_session_lease_ttl",
    }
)
_SHELL_SPLIT_RE = re.compile(r"(?:\|\||&&|[|;\n])")


def is_sensitive_secret_path(raw_path: str) -> bool:
    """Return True if raw_path targets a plaintext .env, key/credential file, or passkey store."""
    if not raw_path:
        return False
    cleaned = raw_path.strip().strip("'\"")
    if not cleaned:
        return False
    p = Path(cleaned)
    name = p.name
    lower_name = name.lower()
    if lower_name in _SAFE_ENV_FILENAMES:
        return False
    if lower_name in _SENSITIVE_BASENAMES:
        return True
    if any(part.lower() in _SENSITIVE_DIR_SEGMENTS for part in p.parts[:-1]):
        return True
    if lower_name == ".env" or (
        lower_name.startswith(".env.")
        and not lower_name.endswith((".example", ".sample", ".template", ".passkey"))
    ):
        return True
    if lower_name.endswith(_SENSITIVE_SUFFIXES):
        return True
    try:
        from .dirs import get_data_dir

        resolved = p.expanduser().resolve()
        data_root = get_data_dir().expanduser().resolve()
        if resolved == data_root or data_root in resolved.parents:
            return True
    except OSError:
        pass
    return False


def _extract_passkey_subcommand(tokens: list[str]) -> list[str] | None:
    """Extract passkey CLI args from direct, `python -m passkey`, or `uv run passkey` invocations."""
    if not tokens:
        return None
    exe = Path(tokens[0]).name.lower()
    rest = tokens[1:]

    if exe == "passkey":
        return rest
    if exe in ("python", "python3") or re.match(r"^python3\.\d+$", exe):
        for i, tok in enumerate(rest):
            if tok == "-m" and i + 1 < len(rest) and rest[i + 1] == "passkey":
                return rest[i + 2 :]
    if exe == "uv" and rest and rest[0] == "run":
        for i, tok in enumerate(rest[1:], start=1):
            if tok.startswith("-"):
                continue
            if Path(tok).name.lower() == "passkey":
                return rest[i + 1 :]
            if Path(tok).name.lower().startswith("python"):
                return _extract_passkey_subcommand(rest[i:])
            break
    return None


def _check_passkey_args(rest: list[str]) -> tuple[bool, str]:
    """Enforce agent guardrails on passkey CLI arguments."""
    if not rest:
        return True, ""

    # Strip global flags like --no-input so they cannot bypass subcommand checks
    effective = [t for t in rest if t != "--no-input"]
    if not effective:
        return True, ""

    sub0 = effective[0]
    sub1 = effective[1] if len(effective) > 1 else ""

    # Block plaintext `passkey export` unless `--no-secrets` or `--encrypt` is present
    if (
        sub0 == "export"
        and "--no-secrets" not in effective
        and "--encrypt" not in effective
    ):
        return (
            False,
            "Blocked by passkey hook: plaintext 'passkey export' is disallowed for AI agents. "
            "Use 'passkey list --json' or 'passkey export <file> --no-secrets' instead.",
        )

    # Block `passkey unwrap --restore-secrets` / `passkey mcp unwrap --restore-secrets`
    if (sub0 == "unwrap" or (sub0 == "mcp" and sub1 == "unwrap")) and (
        "--restore-secrets" in effective
    ):
        return (
            False,
            "Blocked by passkey hook: 'passkey unwrap --restore-secrets' writes plaintext "
            "secrets back to config files and is disallowed for AI agents.",
        )

    # Block `--no-masking` on run / exec / plugin run
    if (
        sub0 in ("run", "exec")
        or (sub0 == "plugin" and sub1 == "run")
    ) and "--no-masking" in effective:
        return (
            False,
            "Blocked by passkey hook: '--no-masking' disables secret scrubbing and is "
            "disallowed for AI agents.",
        )

    # Block `passkey mount` (streams plaintext KEY='value' to a readable FIFO)
    if sub0 == "mount":
        return (
            False,
            "Blocked by passkey hook: 'passkey mount' exposes plaintext secrets via a FIFO "
            "and is disallowed for AI agents. Use 'passkey run -q <entry> -- <command>' instead.",
        )

    # Block `passkey audit --clear`
    if sub0 == "audit" and "--clear" in effective:
        return (
            False,
            "Blocked by passkey hook: clearing the audit log ('passkey audit --clear') "
            "is disallowed for AI agents.",
        )

    # Block destructive `passkey delete --yes` / `-y`
    if (sub0 == "delete" or (sub0 == "entry" and sub1 == "delete")) and (
        "--yes" in effective or "-y" in effective
    ):
        return (
            False,
            "Blocked by passkey hook: non-interactive 'passkey delete --yes' is disallowed "
            "for AI agents. Ask the user to delete entries in their terminal.",
        )

    # Block `passkey get` / `passkey entry get` (overwrites clipboard / interactive)
    if sub0 == "get" or (sub0 == "entry" and sub1 == "get"):
        return (
            False,
            "Blocked by passkey hook: 'passkey get' copies secrets to clipboard and is disallowed "
            "for AI agents. Inspect field names with 'passkey info <entry> --json' and inject "
            "at runtime with 'passkey run -q <entry> -- <command>'.",
        )

    # Block `passkey share`, `passkey upload`, `passkey receive` (interactive peer sharing)
    if sub0 in ("share", "upload", "receive") or (
        sub0 == "entry" and sub1 in ("share", "upload", "receive")
    ):
        cmd_label = sub1 if sub0 == "entry" else sub0
        return (
            False,
            f"Blocked by passkey hook: 'passkey {cmd_label}' is an interactive peer-sharing "
            "command and is disallowed for AI agents. Ask the user to run "
            f"'passkey {cmd_label}' directly in their terminal.",
        )

    # Block `passkey generate --no-copy` (prints raw generated secret into agent stdout)
    if (sub0 == "generate" or (sub0 == "entry" and sub1 == "generate")) and (
        "--no-copy" in effective
    ):
        return (
            False,
            "Blocked by passkey hook: 'passkey generate --no-copy' prints raw secrets to stdout. "
            "Ask the user to generate or add secrets in their terminal via 'passkey new <entry>'.",
        )

    # Block `passkey inject --stdout` or `-o -`
    if sub0 == "inject" and (
        "--stdout" in effective
        or (
            "-o" in effective
            and effective.index("-o") + 1 < len(effective)
            and effective[effective.index("-o") + 1] == "-"
        )
        or "--out-file=-" in effective
    ):
        return (
            False,
            "Blocked by passkey hook: 'passkey inject --stdout' exposes secrets on stdout. "
            "Write to a gitignored file instead: 'passkey inject -i <tpl> -o <outfile>'.",
        )

    # Block mutating `passkey policy` / `passkey entry policy` (allow read-only inspection)
    if sub0 == "policy" or (sub0 == "entry" and sub1 == "policy"):
        pol_args = effective[2:] if sub0 == "entry" else effective[1:]
        pol_pos = [a for a in pol_args if not a.startswith("-")]
        has_all = any(a == "--all" or a.startswith("--all=") for a in pol_args)
        if has_all or len(pol_pos) >= 2:
            return (
                False,
                "Blocked by passkey hook: AI agents cannot modify entry access policies "
                "('passkey policy <entry> <mode>' / 'passkey policy --all'). "
                "Inspect policies with 'passkey policy <entry> --json' or ask the user "
                "to update policies in their terminal.",
            )

    # Block mutating `passkey access` / `passkey lease` (allow read-only `list` / `--help`)
    if sub0 in ("access", "lease"):
        acc_args = effective[1:]
        has_help = any(a in ("-h", "--help") for a in acc_args)
        acc_pos = [a for a in acc_args if not a.startswith("-")]
        is_readonly_list = acc_pos == ["list"] and not any(
            a in ("--all", "--exclude-mcp") or a.startswith(("--ttl", "--max-uses"))
            for a in acc_args
        )
        if not has_help and not is_readonly_list:
            return (
                False,
                f"Blocked by passkey hook: AI agents cannot grant or revoke access passes "
                f"('passkey {sub0}'). Inspect active access with 'passkey access list --json' "
                "or ask the user to run 'passkey access <entry> d' in their terminal.",
            )

    # Block mutating security settings in `passkey config` (allow read-only inspection)
    if sub0 == "config":
        cfg_pos = [a for a in effective[1:] if not a.startswith("-")]
        if cfg_pos:
            norm_cfg_key = cfg_pos[0].strip().lower().replace("-", "_")
            for sec_key in _SECURITY_CONFIG_KEYS:
                if norm_cfg_key.startswith(f"{sec_key}=") or (
                    norm_cfg_key == sec_key and len(cfg_pos) >= 2
                ):
                    cli_key = sec_key.replace("_", "-")
                    return (
                        False,
                        f"Blocked by passkey hook: AI agents cannot modify '{cli_key}'. "
                        f"Inspect settings with 'passkey config {cli_key} --json' or ask "
                        f"the user to run 'passkey config {cli_key} <value>' in their terminal.",
                    )

    return True, ""


def _candidate_paths_from_token(tok: str) -> list[str]:
    """Extract plausible filesystem path candidates from a shell token (flags, redirects, @files)."""
    candidates: list[str] = []
    cleaned = tok.strip().strip("'\"")
    if not cleaned:
        return candidates
    # Strip leading shell redirection or curl @file markers
    stripped_prefix = cleaned.lstrip("<>@")
    if stripped_prefix:
        candidates.append(stripped_prefix)
    if "=" in cleaned:
        rhs = cleaned.split("=", 1)[1].strip().strip("'\"@")
        if rhs:
            candidates.append(rhs)
    # Catch inline path literals embedded in one-liners (e.g., python3 -c "open('.env')")
    for quoted in re.findall(r"['\"]([^'\"]+)['\"]", tok):
        candidates.append(quoted)
    return candidates


def _check_shell_command(command: str, _depth: int = 0) -> tuple[bool, str]:
    """Inspect a shell command string for secret-dumping patterns."""
    if not command or not command.strip() or _depth > 4:
        return True, ""

    for subcmd in _SHELL_SPLIT_RE.split(command):
        sub = subcmd.strip()
        if not sub:
            continue
        try:
            tokens = shlex.split(sub)
        except ValueError:
            tokens = sub.split()
        if not tokens:
            continue

        # Strip leading VAR=val assignments or common wrapper commands
        idx = 0
        while idx < len(tokens) and (
            "=" in tokens[idx]
            or Path(tokens[idx]).name.lower() in _WRAPPER_EXECUTABLES
            or (
                idx > 0
                and Path(tokens[idx - 1]).name.lower() in _WRAPPER_EXECUTABLES
                and tokens[idx].startswith("-")
            )
        ):
            idx += 1
        if idx >= len(tokens):
            continue

        active_tokens = tokens[idx:]
        exe = Path(active_tokens[0]).name.lower()
        rest = active_tokens[1:]

        # Recursively inspect `sh -c "..."` / `bash -c "..."` / `zsh -c "..."`
        if exe in _SHELL_EXECUTABLES:
            for i, tok in enumerate(rest):
                if tok in ("-c", "-lc") and i + 1 < len(rest):
                    ok, reason = _check_shell_command(rest[i + 1], _depth=_depth + 1)
                    if not ok:
                        return False, reason

        # Check passkey subcommands (direct, python -m passkey, or uv run passkey)
        pk_args = _extract_passkey_subcommand(active_tokens)
        if pk_args is not None:
            ok, reason = _check_passkey_args(pk_args)
            if not ok:
                return False, reason
            # Skip generic path check on `passkey inject -o .env` (allowed gitignored write)
            if pk_args and pk_args[0] == "inject":
                continue

        # Block any shell command referencing sensitive secret files (including redirects & scripts)
        for arg in rest:
            for cand in _candidate_paths_from_token(arg):
                if is_sensitive_secret_path(cand):
                    return (
                        False,
                        f"Blocked by passkey hook: accessing sensitive secret file '{cand}' is disallowed. "
                        "Use 'passkey list --json', 'passkey info <entry> --json', or "
                        "'passkey run -q <entry> -- <command>' instead.",
                    )

    return True, ""


def evaluate_hook_payload(payload: dict) -> tuple[bool, str]:
    """Evaluate a PreToolUse / BeforeTool / Cursor hook JSON payload.

    Returns:
        (allowed, reason_if_blocked)
    """
    if not isinstance(payload, dict):
        return True, ""

    # Collect candidate file paths and commands across Claude, Cursor, and Gemini schemas
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    candidate_paths: list[str] = []
    for key in ("file_path", "path", "target_file", "filename"):
        for container in (payload, tool_input):
            val = container.get(key)
            if isinstance(val, str):
                candidate_paths.append(val)

    for path_str in candidate_paths:
        if is_sensitive_secret_path(path_str):
            return (
                False,
                f"Blocked by passkey hook: direct agent access to '{path_str}' is prohibited. "
                "Inspect safe templates (.env.example / .env.passkey) or run 'passkey list --json' "
                "and 'passkey run -q <entry> -- <command>' instead.",
            )

    candidate_commands: list[str] = []
    for key in ("command", "cmd", "command_line", "CommandLine"):
        for container in (payload, tool_input):
            val = container.get(key)
            if isinstance(val, str):
                candidate_commands.append(val)

    for cmd_str in candidate_commands:
        allowed, reason = _check_shell_command(cmd_str)
        if not allowed:
            return False, reason

    return True, ""


def run_hook_check(tool: str | None = None, stdin_text: str | None = None) -> int:
    """Read hook payload from stdin, emit tool-appropriate decision, and return exit code."""
    raw = sys.stdin.read() if stdin_text is None else stdin_text
    if not raw.strip():
        return 0

    normalized_tool = (tool or "").strip().lower()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        reason = "Blocked by passkey hook: malformed JSON payload received on stdin (fail-closed)."
        if normalized_tool == "cursor":
            print(
                json.dumps(
                    {"permission": "deny", "user_message": reason, "agent_message": reason}
                )
            )
        elif normalized_tool == "gemini":
            print(json.dumps({"decision": "deny", "reason": reason}))
            print(reason, file=sys.stderr)
        else:
            print(reason, file=sys.stderr)
        return 2

    allowed, reason = evaluate_hook_payload(payload)

    if allowed:
        if normalized_tool == "cursor":
            print(json.dumps({"permission": "allow"}))
        elif normalized_tool == "gemini":
            print(json.dumps({"decision": "allow"}))
        return 0

    if normalized_tool == "cursor":
        print(
            json.dumps(
                {
                    "permission": "deny",
                    "user_message": reason,
                    "agent_message": reason,
                }
            )
        )
        return 2

    if normalized_tool == "gemini":
        print(json.dumps({"decision": "deny", "reason": reason}))
        print(reason, file=sys.stderr)
        return 2

    # Claude Code (and generic fallback): exit code 2 with reason on stderr blocks tool execution
    print(reason, file=sys.stderr)
    return 2


def _hook_command_for(tool: str) -> str:
    return f"passkey hook check --tool {tool}"


def install_hook(tool: str, project_dir: Path | None = None) -> Path:
    """Non-destructively install passkey pre-execution guard hook for claude, cursor, or gemini."""
    normalized = tool.strip().lower()
    if normalized not in SUPPORTED_HOOK_TOOLS:
        raise PasskeyError(
            f"Unsupported hook tool '{tool}'. Choose one of: {', '.join(SUPPORTED_HOOK_TOOLS)}"
        )

    root = (project_dir or Path.cwd()).expanduser().resolve()
    cmd_str = _hook_command_for(normalized)

    if normalized == "claude":
        target = root / ".claude" / "settings.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        config = load_config(target) if target.exists() else {}
        hooks = config.setdefault("hooks", {})
        pre_list = hooks.setdefault("PreToolUse", [])
        already = any(
            isinstance(item, dict)
            and any(
                isinstance(h, dict) and h.get("command") == cmd_str
                for h in item.get("hooks", [])
            )
            for item in pre_list
        )
        if not already:
            pre_list.append(
                {
                    "matcher": "Bash|Read|Edit|MultiEdit|Write",
                    "hooks": [{"type": "command", "command": cmd_str}],
                }
            )
        save_config(config, target)
        return target

    if normalized == "cursor":
        target = root / ".cursor" / "hooks.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        config = load_config(target) if target.exists() else {"version": 1}
        config.setdefault("version", 1)
        hooks = config.setdefault("hooks", {})
        for event_name in ("beforeShellExecution", "beforeReadFile"):
            event_hooks = hooks.setdefault(event_name, [])
            if not any(
                isinstance(h, dict) and h.get("command") == cmd_str for h in event_hooks
            ):
                event_hooks.append({"command": cmd_str, "timeout": 10})
        save_config(config, target)
        return target

    # gemini
    target = root / ".gemini" / "settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    config = load_config(target) if target.exists() else {}
    hooks = config.setdefault("hooks", {})
    before_list = hooks.setdefault("BeforeTool", [])
    already = any(
        isinstance(item, dict)
        and any(
            isinstance(h, dict) and h.get("command") == cmd_str
            for h in item.get("hooks", [])
        )
        for item in before_list
    )
    if not already:
        before_list.append(
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "name": "passkey-secret-guard",
                        "type": "command",
                        "command": cmd_str,
                    }
                ],
            }
        )
    save_config(config, target)
    return target
