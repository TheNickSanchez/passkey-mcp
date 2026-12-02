"""Tests for ``passkey access`` UX, 'd' 8h day pass, Recent-4 fuzzy picker, bulk --all, and agent guardrails."""

from __future__ import annotations

import json
import sys
import time
from unittest.mock import patch

import pytest

from passkey.audit import get_recent_entry_names, log_operation
from passkey.cli import main
from passkey.hooks import evaluate_hook_payload
from passkey.interactive import select_entry
from passkey.keychain import save_entry
from passkey.leases import (
    DAY_PASS_SECONDS,
    WORKWEEK_SECONDS,
    format_duration_human,
    format_local_expiry,
    grant_lease,
    list_leases,
    parse_ttl,
)
from passkey.models import Entry
from passkey.settings import get_default_policy, set_setting


def _run_with_pipe_keys(keystrokes: str | list[str], fn):
    """Drive real questionary/prompt_toolkit menus over an in-memory pipe.

    Accepts either a single string (shared pipe) or a list of per-prompt strings
    (isolated pipe per ``questionary.select`` invocation, needed when testing lone ``Esc``).
    """
    from contextlib import ExitStack

    import questionary
    from prompt_toolkit.input import create_pipe_input
    from prompt_toolkit.output import DummyOutput

    real_select = questionary.select
    if isinstance(keystrokes, str):
        with create_pipe_input() as pipe_in:
            pipe_in.send_text(keystrokes)

            def _select_shared(*args, **kwargs):
                kwargs.setdefault("input", pipe_in)
                kwargs.setdefault("output", DummyOutput())
                return real_select(*args, **kwargs)

            with patch.object(questionary, "select", side_effect=_select_shared):
                return fn()

    with ExitStack() as stack:
        pipes = []
        for chunk in keystrokes:
            p = stack.enter_context(create_pipe_input())
            p.send_text(chunk)
            pipes.append(p)
        pipe_iter = iter(pipes)

        def _select_per_prompt(*args, **kwargs):
            kwargs.setdefault("input", next(pipe_iter))
            kwargs.setdefault("output", DummyOutput())
            return real_select(*args, **kwargs)

        with patch.object(questionary, "select", side_effect=_select_per_prompt):
            return fn()


class TestDayPassAndFormatting:
    """Verify Option A ('d' = 8h workday pass) and human time formatting."""

    def test_day_pass_and_workweek_ttl_shorthands(self):
        assert parse_ttl("d") == DAY_PASS_SECONDS == 8 * 3600
        assert parse_ttl("D") == DAY_PASS_SECONDS
        assert parse_ttl("day") == DAY_PASS_SECONDS
        assert parse_ttl("today") == DAY_PASS_SECONDS
        assert parse_ttl("workday") == DAY_PASS_SECONDS
        assert parse_ttl("w") == WORKWEEK_SECONDS == 5 * 86400
        assert parse_ttl("workweek") == WORKWEEK_SECONDS
        # Explicit numeric '1d' remains 24h for backwards compatibility
        assert parse_ttl("1d") == 86400

    def test_human_duration_and_local_expiry_formatting(self):
        assert format_duration_human(28800) == "8h"
        assert format_duration_human(27720) == "7h 42m"
        assert format_duration_human(900) == "15m"
        assert format_duration_human(85) == "1m 25s"
        assert format_duration_human(45) == "45s"

        now = time.time()
        exp_label = format_local_expiry(now + 300, now=now)
        assert exp_label.startswith("until ")
        assert any(tok in exp_label for tok in ("today", "tomorrow"))


class TestRecentFourFuzzyPicker:
    """Verify Recent-4 pinning from audit.log (0 Keychain reads) + live type-to-filter + Esc."""

    def test_recent_four_pinned_first_zero_keychain_and_type_to_filter(self, monkeypatch):
        for name in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "jamf_api"):
            save_entry(Entry(name=name, fields={"KEY": f"val_{name}"}, policy="session"))

        # Record usage across 5 entries + a deleted entry; newest 4 valid should win
        for used in ("echo", "charlie", "foxtrot", "bravo", "jamf_api"):
            log_operation("run", used)
        log_operation("delete", "jamf_api")  # delete ops are ignored
        log_operation("run", "ghost_deleted")  # non-existent entries filtered out

        with patch("keyring.get_password", side_effect=AssertionError("Zero Keychain reads expected")):
            recents = get_recent_entry_names(
                limit=4,
                valid_entries={"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "jamf_api"},
            )
        assert recents == ["jamf_api", "bravo", "foxtrot", "charlie"]

        with patch("passkey.interactive.is_interactive", return_value=True):
            # 1. Immediate Enter picks #1 most recent ('jamf_api')
            picked_top = _run_with_pipe_keys("\r", lambda: select_entry("Pick entry", allow_empty=True))
            assert picked_top == "jamf_api"

            # 2. Typing 'delt' + Enter filters past the 4 recents and picks 'delta'
            picked_typed = _run_with_pipe_keys(
                "delt\r", lambda: select_entry("Pick entry", allow_empty=True)
            )
            assert picked_typed == "delta"

            # 3. Pressing lone Esc cancels cleanly returning None
            picked_esc = _run_with_pipe_keys(
                "\x1b", lambda: select_entry("Pick entry", allow_empty=True)
            )
            assert picked_esc is None


class TestInteractiveAccessMenuAndBulkAll:
    """End-to-end interactive menu and CLI shortcut tests for ``passkey access`` and ``passkey lease``."""

    def test_interactive_access_menu_grant_day_pass_and_esc_exit(self, capsys, monkeypatch):
        for var in (
            "PASSKEY_NO_INPUT",
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CURSOR_AGENT",
            "GEMINI_CLI",
            "ANTIGRAVITY_AGENT",
            "CODEX_ENV",
            "OPENAI_CODEX",
        ):
            monkeypatch.delenv(var, raising=False)

        save_entry(Entry(name="alpha_mcp", fields={"K": "v1"}, policy="allow"))
        save_entry(Entry(name="jamf_api", fields={"K": "v2"}, policy="session"))
        save_entry(Entry(name="servicenow", fields={"K": "v3"}, policy="prompt"))
        log_operation("run", "jamf_api")

        with (
            patch("passkey.interactive.is_interactive", return_value=True),
            patch("passkey.auth.require_auth") as mock_auth,
        ):
            # 1. Bare `passkey access` -> Grant access -> Esc exits cleanly with ZERO Keychain reads!
            with (
                patch(
                    "keyring.get_password",
                    side_effect=AssertionError("Browsing Access/Grant menu must not touch Keychain"),
                ),
                patch.object(sys, "argv", ["passkey", "access"]),
            ):
                _run_with_pipe_keys(["g\r", "\x1b"], main)
            mock_auth.assert_not_called()

            # 2. `passkey access` -> Enter (Grant access) -> Enter (top recent 'jamf_api') -> 'd' + Enter (8h Day pass)
            with patch.object(sys, "argv", ["passkey", "access"]):
                _run_with_pipe_keys("\r\rd\r", main)
            mock_auth.assert_called_once()

        out = capsys.readouterr().out
        assert "Granted access for 'jamf_api' — unlocked for 8h" in out
        active = list_leases()
        assert len(active) == 1
        assert active[0]["entry"] == "jamf_api"
        assert active[0]["ttl_seconds"] == DAY_PASS_SECONDS

        # 3. `passkey access` -> 'l' + Enter (List access) shows jamf_api
        with (
            patch("passkey.interactive.is_interactive", return_value=True),
            patch.object(sys, "argv", ["passkey", "access"]),
        ):
            _run_with_pipe_keys("l\r", main)
        list_out = capsys.readouterr().out
        assert "jamf_api" in list_out
        assert "all agents" in list_out

        # 4. `passkey access` -> 'r' + Enter (Revoke access) -> Enter (jamf_api) revokes it
        with (
            patch("passkey.interactive.is_interactive", return_value=True),
            patch.object(sys, "argv", ["passkey", "access"]),
        ):
            _run_with_pipe_keys("r\r\r", main)
        rev_out = capsys.readouterr().out
        assert "Revoked access for 'jamf_api'" in rev_out
        assert list_leases() == []

    def test_interactive_unlock_all_protected_and_change_default_policy(self, capsys, monkeypatch):
        for var in (
            "PASSKEY_NO_INPUT",
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CURSOR_AGENT",
            "GEMINI_CLI",
            "ANTIGRAVITY_AGENT",
            "CODEX_ENV",
            "OPENAI_CODEX",
        ):
            monkeypatch.delenv(var, raising=False)

        set_setting("default_policy", "allow")
        save_entry(Entry(name="mcp_wrap", fields={"K": "v1"}, policy="allow", source="claude-init"))
        save_entry(Entry(name="jamf_api", fields={"K": "v2"}, policy="session"))
        save_entry(Entry(name="intune", fields={"K": "v3"}, policy="prompt"))

        with (
            patch("passkey.interactive.is_interactive", return_value=True),
            patch("passkey.auth.require_auth") as mock_auth,
        ):
            # 1. Grant access -> type 'unlock all' + Enter to filter past recents to
            #    '★ Unlock ALL protected entries (2 session/prompt entries)', then 'd' + Enter!
            with patch.object(sys, "argv", ["passkey", "access"]):
                _run_with_pipe_keys("g\runlock all\rd\r", main)
            # Single Touch ID tap unlocks both jamf_api and intune, skipping mcp_wrap ('allow')
            mock_auth.assert_called_once()

        out = capsys.readouterr().out
        assert "Granted access for 2 protected entry(s) — unlocked for 8h" in out
        assert "Skipped 1 'allow' entry(s)" in out
        active_names = {item["entry"] for item in list_leases()}
        assert active_names == {"jamf_api", "intune"}

        # 2. Change default policy inside `passkey access`: 'p' + Enter -> 'p' + Enter ('prompt' tightening = 0 prompts)
        #    -> Down + Enter ('exclude_mcp')
        with (
            patch("passkey.interactive.is_interactive", return_value=True),
            patch("passkey.auth.authenticate", side_effect=AssertionError("Tightening must not prompt")),
            patch.object(sys, "argv", ["passkey", "access"]),
        ):
            _run_with_pipe_keys("p\rp\r\x1b[B\r", main)
        assert get_default_policy() == "prompt"
        capsys.readouterr()

    def test_cli_fast_paths_and_lease_alias_parity(self, capsys, monkeypatch):
        for var in (
            "PASSKEY_NO_INPUT",
            "CLAUDECODE",
            "CLAUDE_CODE_ENTRYPOINT",
            "CURSOR_AGENT",
            "GEMINI_CLI",
            "ANTIGRAVITY_AGENT",
            "CODEX_ENV",
            "OPENAI_CODEX",
        ):
            monkeypatch.delenv(var, raising=False)

        save_entry(Entry(name="jamf", fields={"SECRET": "s1"}, policy="session"))
        save_entry(Entry(name="jira", fields={"SECRET": "s2"}, policy="prompt"))
        save_entry(Entry(name="mcp_srv", fields={"SECRET": "s3"}, policy="session", source="claude-init"))

        with patch("passkey.auth.require_auth") as mock_auth:
            # One-liner: `passkey access jamf d`
            with patch.object(sys, "argv", ["passkey", "access", "jamf", "d", "--json"]):
                main()
            rec = json.loads(capsys.readouterr().out)
            assert rec["entry"] == "jamf"
            assert rec["ttl_seconds"] == DAY_PASS_SECONDS
            assert mock_auth.call_count == 1

            # Bulk CLI: `passkey access --all d --exclude-mcp --json`
            with patch.object(
                sys, "argv", ["passkey", "access", "--all", "d", "--exclude-mcp", "--json"]
            ):
                main()
            bulk = json.loads(capsys.readouterr().out)
            assert set(bulk["granted"]) == {"jamf", "jira"}
            assert bulk["excluded_mcp"] == ["mcp_srv"]
            assert mock_auth.call_count == 2

            # Legacy alias parity: `passkey lease list --json` & `passkey lease revoke --all`
            with patch.object(sys, "argv", ["passkey", "lease", "list", "--json"]):
                main()
            listed = json.loads(capsys.readouterr().out)
            assert {r["entry"] for r in listed} == {"jamf", "jira"}

            with patch.object(sys, "argv", ["passkey", "lease", "revoke", "--all"]):
                main()
            assert "Revoked 2 access pass(es)" in capsys.readouterr().out
            assert list_leases() == []


class TestAgentAccessMutationGuardrails:
    """Ensure AI agents cannot mint or revoke global passes via CLI or bypass hooks."""

    def test_agent_blocked_from_grant_and_revoke_even_with_allow_interactive(
        self, capsys, monkeypatch
    ):
        save_entry(Entry(name="jamf", fields={"SECRET": "s1"}, policy="session"))
        grant_lease("jamf", ttl="15m")

        monkeypatch.setenv("CLAUDECODE", "1")
        monkeypatch.setenv("PASSKEY_ALLOW_INTERACTIVE", "1")

        # Read-only list --json remains allowed for agent preflight!
        for list_argv in (
            ["passkey", "access", "list", "--json"],
            ["passkey", "lease", "list", "--json"],
        ):
            with patch.object(sys, "argv", list_argv):
                main()
            listed = json.loads(capsys.readouterr().out)
            assert len(listed) == 1
            assert listed[0]["entry"] == "jamf"

        # Every mutating form is blocked with LEASE_MUTATION_FORBIDDEN and 0 Touch ID popups
        with patch("passkey.auth.require_auth") as mock_auth:
            for mut_argv in (
                ["passkey", "access", "jamf", "d", "--json"],
                ["passkey", "lease", "grant", "jamf", "--ttl", "7d", "--json"],
                ["passkey", "access", "--all", "d", "--json"],
                ["passkey", "access", "revoke", "--all", "--json"],
            ):
                with patch.object(sys, "argv", mut_argv), pytest.raises(SystemExit) as exc:
                    main()
                assert exc.value.code == 1
                err_payload = json.loads(capsys.readouterr().out)
                assert err_payload["error_code"] == "LEASE_MUTATION_FORBIDDEN"
            mock_auth.assert_not_called()

    def test_hook_blocks_mutating_access_and_lease_while_allowing_list(self):
        for allowed_cmd in (
            "passkey access list --json",
            "passkey lease list --json",
            "passkey access list",
            "passkey access --help",
        ):
            ok, reason = evaluate_hook_payload({"tool_input": {"command": allowed_cmd}})
            assert ok is True, f"Expected allowed for {allowed_cmd}, got: {reason}"

        for blocked_cmd in (
            "passkey access",
            "passkey access jamf d",
            "passkey access grant jamf --ttl 8h",
            "passkey lease grant jamf --ttl 7d",
            "passkey access --all d",
            "passkey access revoke jamf",
            "passkey lease revoke --all",
        ):
            ok, reason = evaluate_hook_payload({"tool_input": {"command": blocked_cmd}})
            assert ok is False, f"Expected hook block for {blocked_cmd}"
            assert "cannot grant or revoke access passes" in reason
