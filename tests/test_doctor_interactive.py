"""Tests for zero-flag interactive remediation in ``passkey doctor``."""

import json
import os
import sys
from unittest.mock import patch

import pytest

from passkey.doctor import apply_doctor_action, run_diagnostics
from passkey.interactive import _CANCEL
from passkey.keychain import PasskeyError, get_entry, save_entry
from passkey.leases import get_leases_path, grant_lease
from passkey.mcp_commands import cmd_doctor
from passkey.mcp_config import ADAPTERS, ToolAdapter
from passkey.models import Entry


def _make_exposed_env(tmp_path):
    """Create a realistic exposed MCP config + lingering .backup file."""
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "slack": {
                        "command": "npx",
                        "args": ["-y", "@slack/mcp"],
                        "env": {
                            "SLACK_BOT_TOKEN": "xoxb-secret-token-never-leak-111",
                            "NODE_ENV": "production",
                        },
                    },
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@github/mcp"],
                        "env": {
                            "GITHUB_TOKEN": "ghp_secret_token_never_leak_222",
                        },
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    lingering_bkp = tmp_path / "mcp.json.backup"
    lingering_bkp.write_text('{"mcpServers":{"old":{"env":{"API_KEY":"old_secret"}}}}', encoding="utf-8")
    adapter = ToolAdapter(
        name="vscode",
        display_name="VS Code",
        root_key="mcpServers",
        global_paths={sys.platform: cfg},
    )
    return cfg, lingering_bkp, adapter


class TestDoctorActionDiscovery:
    """Verify run_diagnostics produces secret-free, deduplicated actionable fixes."""

    def test_groups_exposed_servers_and_flags_backup_and_bundle_without_leaking_secrets(
        self, tmp_path, monkeypatch
    ):
        cfg, lingering_bkp, adapter = _make_exposed_env(tmp_path)
        loose_enc = tmp_path / "team.enc"
        loose_enc.write_bytes(b"PK01dummy")
        os.chmod(loose_enc, 0o644)
        monkeypatch.chdir(tmp_path)

        with (
            patch.dict(ADAPTERS, {"vscode": adapter}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag = run_diagnostics(deep=True)

        # Never leak raw secret values into doctor output or actions
        serialized = json.dumps(diag)
        assert "xoxb-secret-token-never-leak-111" not in serialized
        assert "ghp_secret_token_never_leak_222" not in serialized

        # Recommendations are deduplicated (one 'passkey init --tool vscode', not two)
        init_recs = [r for r in diag["recommendations"] if "passkey init --tool vscode" in r]
        assert len(init_recs) == 1

        actions = diag["actions"]
        kinds = [a["kind"] for a in actions]
        assert kinds == ["migrate_mcp", "quarantine_backup", "chmod_bundle"]

        mig = actions[0]
        assert mig["tool"] == "vscode"
        assert mig["config_path"] == str(cfg)
        assert set(mig["servers"]) == {"slack", "github"}
        assert "2 exposed VS Code servers" in mig["label"]

        assert actions[1]["path"] == str(lingering_bkp)
        assert actions[2]["path"] == str(loose_enc)

    def test_deep_checks_emit_reset_lease_store_action_on_tamper(self, monkeypatch):
        save_entry(Entry(name="db", fields={"PW": "secret_1234"}, policy="prompt"))
        grant_lease("db", ttl="10m")
        leases_path = get_leases_path()
        doc = json.loads(leases_path.read_text(encoding="utf-8"))
        doc["hmac"] = "0" * 64
        leases_path.write_text(json.dumps(doc), encoding="utf-8")

        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag = run_diagnostics(deep=True)

        assert any(a["kind"] == "reset_lease_store" for a in diag["actions"])


class TestInteractiveDoctorFlow:
    """Verify zero-flag interactive remediation, Esc cancellation, and headless safety."""

    def test_interactive_doctor_applies_selected_fixes_and_turns_green(
        self, tmp_path, isolated_data_dir, monkeypatch, capsys
    ):
        cfg, lingering_bkp, adapter = _make_exposed_env(tmp_path)
        loose_enc = tmp_path / "team.enc"
        loose_enc.write_bytes(b"PK01dummy")
        os.chmod(loose_enc, 0o644)
        monkeypatch.chdir(tmp_path)

        # Simulate user pressing Enter (accepting all pre-checked fixes)
        def _accept_all(_prompt, *, choices, **_kwargs):
            return [c.value for c in choices if getattr(c, "checked", False)]

        with (
            patch.dict(ADAPTERS, {"vscode": adapter}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
            patch("passkey.interactive.can_prompt_interactively", return_value=True),
            patch("passkey.interactive.ask_checkbox", side_effect=_accept_all) as mock_cb,
        ):
            rc = cmd_doctor(deep=True, json_output=False)

        assert rc == 0
        mock_cb.assert_called_once()
        out = capsys.readouterr().out
        assert "All checks passed!" in out

        # 1. Both exposed servers migrated to Keychain & config wrapped
        slack_ent = get_entry("slack")
        gh_ent = get_entry("github")
        assert slack_ent is not None
        assert slack_ent.fields == {"SLACK_BOT_TOKEN": "xoxb-secret-token-never-leak-111"}
        assert gh_ent is not None
        assert gh_ent.fields == {"GITHUB_TOKEN": "ghp_secret_token_never_leak_222"}

        updated_cfg = json.loads(cfg.read_text(encoding="utf-8"))
        assert updated_cfg["mcpServers"]["slack"]["command"] == "passkey"
        assert updated_cfg["mcpServers"]["github"]["command"] == "passkey"

        # 2. Lingering backup safely quarantined to <data_dir>/backups/ at 0o600
        assert not lingering_bkp.exists()
        quarantined = list((isolated_data_dir / "backups").glob("mcp.json.backup.*"))
        assert len(quarantined) == 1
        assert (quarantined[0].stat().st_mode & 0o777) == 0o600

        # 3. Loose bundle permissions tightened to 0o600
        assert (loose_enc.stat().st_mode & 0o777) == 0o600

    def test_interactive_doctor_escape_makes_zero_changes(
        self, tmp_path, capsys
    ):
        cfg, lingering_bkp, adapter = _make_exposed_env(tmp_path)
        before_cfg = cfg.read_text(encoding="utf-8")

        with (
            patch.dict(ADAPTERS, {"vscode": adapter}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
            patch("passkey.interactive.can_prompt_interactively", return_value=True),
            patch("passkey.interactive.ask_checkbox", return_value=_CANCEL) as mock_cb,
        ):
            rc = cmd_doctor(deep=False, json_output=False)

        assert rc == 0
        mock_cb.assert_called_once()
        assert "No changes made." in capsys.readouterr().out
        assert cfg.read_text(encoding="utf-8") == before_cfg
        assert lingering_bkp.exists()
        assert get_entry("slack") is None

    def test_json_and_non_interactive_and_clean_doctor_never_prompt(
        self, tmp_path, monkeypatch, capsys
    ):
        _, _, adapter = _make_exposed_env(tmp_path)

        # 1. --json mode never prompts even on a TTY
        with (
            patch.dict(ADAPTERS, {"vscode": adapter}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
            patch("passkey.interactive.can_prompt_interactively", return_value=True),
            patch(
                "passkey.interactive.ask_checkbox",
                side_effect=AssertionError("Must never prompt in --json mode"),
            ),
        ):
            rc = cmd_doctor(json_output=True)
        assert rc == 0
        parsed = json.loads(capsys.readouterr().out)
        assert len(parsed["actions"]) == 2

        # 2. Non-interactive / agent subprocess never prompts
        monkeypatch.setenv("CLAUDECODE", "1")
        with (
            patch.dict(ADAPTERS, {"vscode": adapter}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
            patch(
                "passkey.interactive.ask_checkbox",
                side_effect=AssertionError("Must never prompt in agent subprocess"),
            ),
        ):
            cmd_doctor(json_output=False)
        capsys.readouterr()

        # 3. Clean doctor (0 issues) never prompts even on TTY
        monkeypatch.delenv("CLAUDECODE")
        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
            patch("passkey.interactive.can_prompt_interactively", return_value=True),
            patch(
                "passkey.interactive.ask_checkbox",
                side_effect=AssertionError("Must never prompt when 0 issues exist"),
            ),
        ):
            cmd_doctor(json_output=False)
        assert "All checks passed!" in capsys.readouterr().out


class TestDoctorActionSecurityGuards:
    """Verify agent blocks and symlink rejection on apply_doctor_action."""

    def test_blocks_agents_and_rejects_symlinks(self, tmp_path, monkeypatch):
        real_file = tmp_path / "real.txt"
        real_file.write_text("sensitive", encoding="utf-8")
        sym_bkp = tmp_path / "sym.backup"
        sym_bkp.symlink_to(real_file)
        sym_enc = tmp_path / "sym.enc"
        sym_enc.symlink_to(real_file)

        # Agent blocked with DOCTOR_FIX_FORBIDDEN
        monkeypatch.setenv("CLAUDECODE", "1")
        with pytest.raises(PasskeyError) as exc_agent:
            apply_doctor_action({"kind": "quarantine_backup", "path": str(real_file)})
        assert exc_agent.value.error_code == "DOCTOR_FIX_FORBIDDEN"
        assert real_file.exists()

        # Symlink targets rejected for human callers too
        monkeypatch.delenv("CLAUDECODE")
        with pytest.raises(PasskeyError, match="symlink"):
            apply_doctor_action({"kind": "quarantine_backup", "path": str(sym_bkp)})
        with pytest.raises(PasskeyError, match="symlink"):
            apply_doctor_action({"kind": "chmod_bundle", "path": str(sym_enc)})
        assert real_file.exists()
