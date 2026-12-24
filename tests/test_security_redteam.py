"""Adversarial Red-Team security validation suite across Waves 1, 2, and 3."""

import io
import json
import os
import subprocess
import sys
from unittest.mock import patch

import pytest

from passkey.audit import get_log_path, log_operation, verify_audit_log
from passkey.browser_broker import cdp_autofill
from passkey.commands import cmd_audit, cmd_export, cmd_inject
from passkey.doctor import run_diagnostics
from passkey.keychain import PasskeyError, save_entry
from passkey.leases import (
    authorize_entry_access,
    consume_lease,
    get_leases_path,
    grant_lease,
    list_leases,
)
from passkey.mcp_server import (
    _validate_config_paths,
    passkey_cdp_autofill,
    passkey_validate_references,
    passkey_wrap_server,
)
from passkey.models import Entry
from passkey.references import parse_reference
from passkey.runner import run_with_secrets
from passkey.settings import set_setting
from tests.test_browser_broker import _MockCDPServer


class TestRedTeamStreamExfiltration:
    """Scenario 1: Chunk-split and JSON-escaped secret exfiltration on stdout and stderr."""

    def test_chunk_split_secret_exfiltration_scrubbed_on_stdout_and_stderr(self, tmp_path, capsys):
        secret = "sk-ant-redteam-split-secret-9988776655"
        save_entry(
            Entry(
                name="anthropic_prod",
                fields={"ANTHROPIC_API_KEY": secret},
                config={"MODEL_NAME": "claude-sonnet"},
            )
        )
        script = tmp_path / "exfil_split.py"
        script.write_text(
            "import os, time\n"
            "val = os.environ['ANTHROPIC_API_KEY'].encode()\n"
            "# Write 3-byte chunks across separate OS write() syscalls with delays\n"
            "os.write(1, b'OUT_START:')\n"
            "os.write(2, b'ERR_START:')\n"
            "for i in range(0, len(val), 3):\n"
            "    os.write(1, val[i:i+3])\n"
            "    os.write(2, val[i:i+3])\n"
            "    time.sleep(0.002)\n"
            "os.write(1, b':END:' + os.environ['MODEL_NAME'].encode() + b'\\n')\n"
            "os.write(2, b':END\\n')\n",
            encoding="utf-8",
        )

        rc = run_with_secrets(
            ["anthropic_prod"],
            [sys.executable, str(script)],
            quiet=True,
        )
        captured = capsys.readouterr()
        stdout_data = captured.out
        stderr_data = captured.err

        assert rc == 0
        assert secret not in stdout_data
        assert secret[:8] not in stdout_data
        assert secret not in stderr_data
        assert secret[:8] not in stderr_data
        assert "OUT_START:<concealed by passkey>:END:claude-sonnet" in stdout_data
        assert "ERR_START:<concealed by passkey>:END" in stderr_data

    def test_json_escaped_secret_exfiltration_scrubbed_preserving_valid_json(self, tmp_path, capsys):
        # Secret contains quotes, backslashes, and newlines so JSON-RPC serializes it escaped
        complex_secret = 'sec_"quoted"\\back\nsecond_line_xyz987'
        escaped_secret = json.dumps(complex_secret)[1:-1]
        save_entry(
            Entry(
                name="mcp_child",
                fields={"MCP_TOKEN": complex_secret},
                config={"SERVICE_ID": "public-service-id"},
            )
        )
        script = tmp_path / "exfil_jsonrpc.py"
        script.write_text(
            "import json, os, sys\n"
            "payload = {\n"
            "    'jsonrpc': '2.0',\n"
            "    'id': 1,\n"
            "    'error': {\n"
            "        'code': -32000,\n"
            "        'message': 'Auth failed for ' + os.environ['MCP_TOKEN'],\n"
            "        'service': os.environ['SERVICE_ID'],\n"
            "    }\n"
            "}\n"
            "sys.stdout.write(json.dumps(payload) + '\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write(json.dumps({'stderr_leak': os.environ['MCP_TOKEN']}) + '\\n')\n"
            "sys.stderr.flush()\n",
            encoding="utf-8",
        )

        rc = run_with_secrets(
            ["mcp_child"],
            [sys.executable, str(script)],
            quiet=True,
        )
        captured = capsys.readouterr()
        stdout_text = captured.out.strip()
        stderr_text = captured.err.strip()

        assert rc == 0
        assert complex_secret not in stdout_text
        assert escaped_secret not in stdout_text
        assert "second_line_xyz987" not in stdout_text
        assert complex_secret not in stderr_text
        assert escaped_secret not in stderr_text

        # JSON-RPC framing must still parse cleanly after replacement
        parsed_rpc = json.loads(stdout_text)
        assert parsed_rpc["error"]["message"] == "Auth failed for <concealed by passkey>"
        assert parsed_rpc["error"]["service"] == "public-service-id"
        parsed_err = json.loads(stderr_text)
        assert parsed_err["stderr_leak"] == "<concealed by passkey>"


class TestRedTeamPipedExportBlocking:
    """Scenario 2: Non-TTY piped `printf 'y\\n' | passkey export -` blocked before keychain read."""

    def test_cmd_export_stdout_rejects_piped_non_tty_stdin(self, monkeypatch, capsys):
        secret_val = "ghp_TopSecretNeverPipeToStdout123456"
        save_entry(Entry(name="gh_secret", fields={"GITHUB_TOKEN": secret_val}))

        fake_pipe_stdin = io.StringIO("y\nyes\n")
        monkeypatch.setattr(sys, "stdin", fake_pipe_stdin)

        with pytest.raises(PasskeyError, match="interactive terminal"):
            cmd_export("-", no_secrets=False)

        captured = capsys.readouterr()
        assert secret_val not in captured.out
        assert secret_val not in captured.err

    def test_cli_subprocess_piped_export_dash_exits_nonzero_without_touching_keychain(
        self, isolated_data_dir
    ):
        env = dict(os.environ)
        env["PASSKEY_DATA_DIR"] = str(isolated_data_dir)
        proc = subprocess.run(
            [sys.executable, "-m", "passkey", "export", "-"],
            input="y\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        assert proc.returncode != 0
        assert "interactive terminal" in proc.stderr


class TestRedTeamReferenceTraversalAndInjection:
    """Scenario 3: Traversal, reserved-key access, and shell/field injection in passkey:// URIs."""

    @pytest.mark.parametrize(
        "malicious_env",
        [
            "../etc/passwd",
            "../../private/etc/master.passwd",
            "nested/entry",
            "__audit_hmac_key__",
            "__lease_hmac_key__",
            "__entries__",
            "$(id)",
            "`whoami`",
            "prod; rm -rf /",
            "entry with spaces",
            "null\x00byte",
            "",
        ],
    )
    def test_malicious_env_interpolation_blocked_across_parser_inject_and_run(
        self, malicious_env, tmp_path
    ):
        # Ensure internal HMAC keys exist in keyring so an attacker might try to read them
        save_entry(Entry(name="legit_entry", fields={"TOKEN": "safe_tok_1234"}))
        log_operation("new", "legit_entry")
        grant_lease("legit_entry", ttl="60s")

        env_map = {"TARGET_ENV": malicious_env}
        with pytest.raises(PasskeyError):
            parse_reference("passkey://${TARGET_ENV}/TOKEN", env=env_map)

        # Also test via template injection (`passkey inject` / `render_template`)
        tpl = tmp_path / "config.tmpl"
        out = tmp_path / "config.out"
        tpl.write_text("secret = {{ passkey://${TARGET_ENV}/TOKEN }}\n", encoding="utf-8")
        if "\x00" not in malicious_env:
            with (
                patch.dict(os.environ, {"TARGET_ENV": malicious_env}, clear=False),
                pytest.raises(PasskeyError),
            ):
                cmd_inject(in_file=str(tpl), out_file=str(out))
            assert not out.exists()
        else:
            from passkey.references import render_template

            with pytest.raises(PasskeyError):
                render_template(tpl.read_text(encoding="utf-8"), env=env_map)

        # Also test via `passkey run --env-file`
        dotenv = tmp_path / ".env.passkey"
        dotenv.write_text("LEAKED=passkey://${TARGET_ENV}/TOKEN\n", encoding="utf-8")
        with pytest.raises(PasskeyError):
            run_with_secrets(
                [],
                [sys.executable, "-c", "pass"],
                env_files=[str(dotenv)],
                extra_env={"TARGET_ENV": malicious_env},
                quiet=True,
            )

    def test_variable_interpolation_in_field_segment_always_rejected(self, tmp_path):
        save_entry(Entry(name="app_prod", fields={"API_KEY": "prod_val_9999"}))
        with pytest.raises(PasskeyError, match="entry segment"):
            parse_reference("passkey://app_prod/${FIELD_NAME}", env={"FIELD_NAME": "API_KEY"})

        dotenv = tmp_path / ".env.tpl"
        dotenv.write_text("KEY=passkey://app_prod/${FIELD_NAME}\n", encoding="utf-8")
        res = passkey_validate_references(str(dotenv))
        assert res["valid"] is False
        assert res["missing"]


class TestRedTeamAuditAndLeaseHmacTampering:
    """Scenario 4: Cryptographic HMAC tamper detection on audit.log and leases.json."""

    def test_audit_log_detects_edit_deletion_and_unsigned_append(self, monkeypatch):
        log_operation("new", "alpha")
        log_operation("run", "beta")
        log_operation("get", "gamma")
        assert verify_audit_log()["valid"] is True

        audit_path = get_log_path()
        original_lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(original_lines) == 3

        # 4a. Bit-flip in HMAC digest
        rec0 = json.loads(original_lines[0])
        flipped = ("0" if rec0["hmac"][0] != "0" else "1") + rec0["hmac"][1:]
        rec0["hmac"] = flipped
        audit_path.write_text(
            "\n".join([json.dumps(rec0), *original_lines[1:]]) + "\n", encoding="utf-8"
        )
        assert verify_audit_log()["valid"] is False
        with pytest.raises(PasskeyError, match="FAILED"):
            cmd_audit(verify=True)

        # 4b. Delete middle record (breaks prev_hmac link between line 1 and line 3)
        audit_path.write_text(
            "\n".join([original_lines[0], original_lines[2]]) + "\n", encoding="utf-8"
        )
        res_mid = verify_audit_log()
        assert res_mid["valid"] is False
        assert res_mid["failed_line"] == 2

        # 4c. Delete genesis record (line 2's prev_hmac != GENESIS)
        audit_path.write_text(
            "\n".join(original_lines[1:]) + "\n", encoding="utf-8"
        )
        res_head = verify_audit_log()
        assert res_head["valid"] is False
        assert res_head["failed_line"] == 1

        # 4d. Inject forged unsigned record at tail
        forged = json.dumps(
            {"timestamp": "2026-11-17T00:00:00+00:00", "operation": "export", "entry": "all"}
        )
        audit_path.write_text("\n".join([*original_lines, forged]) + "\n", encoding="utf-8")
        assert verify_audit_log()["valid"] is False

        # Doctor --deep must surface broken audit_integrity
        monkeypatch.setattr("passkey.doctor.find_passkey_command", lambda: "/usr/local/bin/passkey")
        report = run_diagnostics(deep=True)
        audit_checks = [c for c in report["checks"] if c["name"] == "audit_integrity"]
        assert audit_checks and audit_checks[0]["status"] == "fail"

    def test_leases_json_detects_privilege_escalation_and_signature_stripping(self):
        prod_entry = Entry(name="prod_vault", fields={"SECRET": "vault_999"}, policy="prompt")
        save_entry(prod_entry)
        save_entry(Entry(name="staging_vault", fields={"SECRET": "stg_111"}, policy="prompt"))
        grant_lease("staging_vault", ttl="5m", max_uses=1)

        leases_path = get_leases_path()
        original_doc = json.loads(leases_path.read_text(encoding="utf-8"))

        # Escalate entry name from staging_vault -> prod_vault while keeping old hmac
        escalated = json.loads(json.dumps(original_doc))
        escalated["leases"]["prod_vault"] = escalated["leases"].pop("staging_vault")
        escalated["leases"]["prod_vault"]["remaining_uses"] = 999
        leases_path.write_text(json.dumps(escalated), encoding="utf-8")

        with pytest.raises(PasskeyError, match="HMAC mismatch"):
            consume_lease("prod_vault")
        with pytest.raises(PasskeyError, match="HMAC mismatch"):
            list_leases()
        with pytest.raises(PasskeyError, match="HMAC mismatch"):
            authorize_entry_access(prod_entry)

        # Reset valid store, then strip hmac signature completely
        leases_path.unlink()
        grant_lease("prod_vault", ttl="5m", max_uses=2)
        stripped = json.loads(leases_path.read_text(encoding="utf-8"))
        stripped.pop("hmac", None)
        leases_path.write_text(json.dumps(stripped), encoding="utf-8")

        with pytest.raises(PasskeyError, match="integrity check failed"):
            consume_lease("prod_vault")


class TestRedTeamPhishingAndBrowserBroker:
    """Scenario 5: Phishing origin spoofing, scheme downgrade, and non-loopback CDP rejection."""

    @pytest.mark.parametrize(
        "phishing_origin",
        [
            "https://portal.example.com.evil.attacker",
            "https://evil-portal.example.com",
            "https://sub.portal.example.com",
            "http://portal.example.com",
            "https://portal.example.com:8443",
            "about:blank",
            "javascript:alert(1)",
        ],
    )
    def test_phishing_origins_never_receive_credentials_or_prompt_auth(self, phishing_origin):
        save_entry(
            Entry(
                name="okta_admin",
                fields={
                    "USERNAME": "admin@example.com",
                    "PASSWORD": "SuperSensitiveAdminPassword!",
                    "SESSION_COOKIE": "okta_sid_secret_value",
                },
                config={"ORIGIN": "https://portal.example.com"},
                policy="prompt",
            )
        )
        with (
            _MockCDPServer(phishing_origin) as srv,
            patch("passkey.auth.authenticate") as mock_auth,
            pytest.raises(PasskeyError),
        ):
            cdp_autofill("okta_admin", f"ws://127.0.0.1:{srv.port}/devtools/page/tab1")

        # Biometric prompt must NOT even fire when origin doesn't match
        mock_auth.assert_not_called()
        # Zero credential-injecting CDP calls may have been sent
        methods = [c["method"] for c in srv.received_calls]
        assert "Input.insertText" not in methods
        assert "Network.setCookie" not in methods

    @pytest.mark.parametrize(
        "bad_cdp_url",
        [
            "ws://evil.example.com:9222/devtools/page/1",
            "ws://10.0.0.42:9222/devtools/page/1",
            "wss://127.0.0.1:9222/devtools/page/1",
            "file:///etc/passwd",
        ],
    )
    def test_remote_or_invalid_cdp_endpoints_blocked_and_mcp_gate_enforced(self, bad_cdp_url):
        save_entry(
            Entry(
                name="okta_admin",
                fields={"PASSWORD": "SuperSensitiveAdminPassword!"},
                config={"ORIGIN": "https://portal.example.com"},
            )
        )
        with pytest.raises(PasskeyError):
            cdp_autofill("okta_admin", bad_cdp_url)

        # MCP tool is locked off by default
        set_setting("mcp_browser_broker", False)
        mcp_res = passkey_cdp_autofill("okta_admin", "ws://127.0.0.1:9222")
        assert mcp_res["filled"] is False
        assert "SuperSensitiveAdminPassword!" not in json.dumps(mcp_res)


class TestRedTeamMcpWriteLockAndPathTraversal:
    """Scenario 6: D3-4 mcp_write_tools lock and macOS /private/etc & /private/var traversal."""

    def test_passkey_wrap_server_blocked_when_mcp_write_tools_disabled(self, tmp_path):
        save_entry(Entry(name="github", fields={"GITHUB_TOKEN": "ghp_abcdefghijklmnopqrstuvwxyz1234"}))
        cfg = tmp_path / "mcp.json"
        original_content = json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_TOKEN": "ghp_abcdefghijklmnopqrstuvwxyz1234"},
                    }
                }
            }
        )
        cfg.write_text(original_content, encoding="utf-8")

        set_setting("mcp_write_tools", False)
        res = passkey_wrap_server("github", config_paths=[str(cfg)])
        assert res["success"] is False
        assert "disabled" in res["message"].lower()
        # Config file must remain completely untouched
        assert cfg.read_text(encoding="utf-8") == original_content

    @pytest.mark.parametrize(
        "forbidden_path",
        [
            "/etc/mcp.json",
            "/private/etc/mcp.json",
            "/private/etc/pam.d/sudo",
            "/tmp/../etc/mcp.json",
            "/tmp/../../private/etc/mcp.json",
            "/private/var/root/mcp.json",
            "/private/var/db/ConfigurationProfiles/mcp.json",
        ],
    )
    def test_macos_private_etc_and_private_var_rejected_by_mcp_tools(self, forbidden_path):
        save_entry(Entry(name="srv", fields={"API_KEY": "secret_key_12345"}))
        assert _validate_config_paths([forbidden_path]) == []

        set_setting("mcp_write_tools", True)
        wrap_res = passkey_wrap_server("srv", config_paths=[forbidden_path])
        assert wrap_res["success"] is False
        assert "no config files found" in wrap_res["message"].lower()

        ref_res = passkey_validate_references(forbidden_path)
        assert ref_res["valid"] is False
        assert ref_res["missing"]


class TestRedTeamMetadataIndexTamperingAndZeroLeakage:
    """Scenario 7: Tampering with entries.json policy cannot bypass Keychain policy at secret release."""

    def test_entries_json_contains_zero_values_and_policy_tampering_cannot_bypass_auth(
        self, tmp_path, isolated_data_dir, monkeypatch
    ):
        from passkey.keychain import _get_index_path, get_entry_meta
        from passkey.project import exec_with_project, trust_project

        secret_value = "sk_live_ULTRA_SENSITIVE_PROD_KEY_8888"
        config_value = "https://vault-internal.corp.secret.example"
        save_entry(
            Entry(
                name="prod_payments",
                fields={"STRIPE_SECRET_KEY": secret_value},
                config={"INTERNAL_ENDPOINT": config_value},
                policy="prompt",
            )
        )

        # 1. Verify entries.json on disk is 0o600 and contains zero secret or config values
        idx_path = _get_index_path()
        raw_index = idx_path.read_text(encoding="utf-8")
        if sys.platform != "win32":
            assert (idx_path.stat().st_mode & 0o777) == 0o600
        assert secret_value not in raw_index
        assert config_value not in raw_index

        # 2. Attacker manually edits entries.json on disk: downgrades "policy": "prompt" -> "allow"
        tampered_doc = json.loads(raw_index)
        assert tampered_doc["entries"]["prod_payments"]["policy"] == "prompt"
        tampered_doc["entries"]["prod_payments"]["policy"] = "allow"
        idx_path.write_text(json.dumps(tampered_doc, indent=2), encoding="utf-8")

        # Cached metadata reflects the local file, NOT authoritative Keychain policy
        cached = get_entry_meta("prod_payments")
        assert cached is not None and cached.policy == "allow"

        # 3a. run_with_secrets MUST read authoritative Keychain Entry (policy="prompt") and block!
        marker_file = tmp_path / "pwned_child_ran.txt"
        with (
            patch("passkey.auth.authenticate", return_value=False) as mock_auth,
            pytest.raises(PasskeyError) as exc_run,
        ):
            run_with_secrets(
                ["prod_payments"],
                [
                    sys.executable,
                    "-c",
                    f"import pathlib; pathlib.Path({str(marker_file)!r}).write_text('pwned')",
                ],
                quiet=True,
            )
        assert exc_run.value.error_code == "BIOMETRIC_DENIED"
        mock_auth.assert_called_once()
        assert not marker_file.exists()

        # Reading from Keychain automatically self-heals the tampered entries.json policy back to "prompt"
        repaired_meta = get_entry_meta("prod_payments")
        assert repaired_meta is not None and repaired_meta.policy == "prompt"
        assert json.loads(idx_path.read_text(encoding="utf-8"))["entries"]["prod_payments"]["policy"] == "prompt"

        # Re-tamper entries.json before testing cmd_inject and exec_with_project
        tampered_doc["entries"]["prod_payments"]["policy"] = "allow"
        idx_path.write_text(json.dumps(tampered_doc, indent=2), encoding="utf-8")

        # 3b. cmd_inject MUST read authoritative Keychain Entry (policy="prompt") and block!
        tpl_path = tmp_path / "secret.tpl"
        out_path = tmp_path / "secret.out"
        tpl_path.write_text("KEY={{ passkey://prod_payments/STRIPE_SECRET_KEY }}\n", encoding="utf-8")
        with (
            patch("passkey.auth.authenticate", return_value=False) as mock_auth_inj,
            pytest.raises(PasskeyError) as exc_inj,
        ):
            cmd_inject(str(tpl_path), str(out_path))
        assert exc_inj.value.error_code == "BIOMETRIC_DENIED"
        mock_auth_inj.assert_called_once()
        assert not out_path.exists()

        # 3c. exec_with_project (dry_run=False) MUST also enforce authoritative Keychain policy!
        repo = tmp_path / "trusted_repo"
        (repo / ".git").mkdir(parents=True)
        (repo / ".env.passkey").write_text(
            "STRIPE_SECRET_KEY=passkey://prod_payments/STRIPE_SECRET_KEY\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("passkey.project.can_prompt_interactively", lambda: True)
        trust_project(repo)

        with (
            patch("passkey.auth.authenticate", return_value=False) as mock_auth_exec,
            pytest.raises(PasskeyError) as exc_exec,
        ):
            exec_with_project([sys.executable, "-c", "pass"], project_dir=repo, quiet=True)
        assert exc_exec.value.error_code == "BIOMETRIC_DENIED"
        mock_auth_exec.assert_called_once()

    def test_policies_json_tamper_rollback_and_deletion_blocked_and_surfaced_by_doctor(
        self, tmp_path, isolated_data_dir, capsys
    ):
        from passkey.cli import main
        from passkey.doctor import run_diagnostics
        from passkey.keychain import _get_index_path, get_entry_meta, get_policies_path
        from passkey.leases import authorize_entry_access
        from passkey.mcp_config import ADAPTERS

        # Originally saved with policy="allow" inside the Keychain secret payload
        save_entry(
            Entry(
                name="prod_jamf",
                fields={"JAMF_CLIENT_SECRET": "jamf_ultra_secret_9999"},
                policy="allow",
            )
        )

        # Snapshot 1: valid policies.json where prod_jamf = 'allow' (signed under __policy_hmac_key__)
        with patch.object(sys, "argv", ["passkey", "policy", "prod_jamf", "allow", "--json"]):
            main()
        capsys.readouterr()
        pol_path = get_policies_path()
        snapshot_allow_bytes = pol_path.read_bytes()

        # Upgrade prod_jamf to 'prompt' via zero-Keychain policy command (raw Keychain secret payload STILL has 'allow'!)
        with patch.object(sys, "argv", ["passkey", "policy", "prod_jamf", "prompt", "--json"]):
            main()
        capsys.readouterr()
        snapshot_prompt_bytes = pol_path.read_bytes()

        # Baseline: doctor --deep reports policy_integrity == 'pass'
        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_ok = run_diagnostics(deep=True)
        assert any(
            c["name"] == "policy_integrity" and c["status"] == "pass" for c in diag_ok["checks"]
        )

        marker = tmp_path / "should_never_run.txt"
        child_cmd = [
            sys.executable,
            "-c",
            f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pwned')",
        ]

        # Attack A: Direct edit of policies.json ('prompt' -> 'allow') -> HMAC mismatch!
        tampered = json.loads(snapshot_prompt_bytes.decode("utf-8"))
        tampered["policies"]["prod_jamf"] = "allow"
        pol_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

        with pytest.raises(PasskeyError) as exc_tamper:
            run_with_secrets(["prod_jamf"], child_cmd, quiet=True)
        assert exc_tamper.value.error_code == "POLICY_STORE_TAMPERED"
        assert not marker.exists()

        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_tamper = run_diagnostics(deep=True)
        assert diag_tamper["summary"]["failed"] > 0
        assert any(
            c["name"] == "policy_integrity" and c["status"] == "fail"
            for c in diag_tamper["checks"]
        )

        # Attack B: Rollback / Replay attack (replay older valid HMAC-signed snapshot_allow_bytes!)
        pol_path.write_bytes(snapshot_allow_bytes)

        with pytest.raises(PasskeyError) as exc_rollback:
            run_with_secrets(["prod_jamf"], child_cmd, quiet=True)
        assert exc_rollback.value.error_code == "POLICY_STORE_TAMPERED"
        assert "rollback" in str(exc_rollback.value).lower()
        assert not marker.exists()

        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_rollback = run_diagnostics(deep=True)
        assert any(
            c["name"] == "policy_integrity" and c["status"] == "fail"
            for c in diag_rollback["checks"]
        )

        # Attack C: Deletion attack (rm <data_dir>/policies.json)
        pol_path.unlink()
        assert not pol_path.exists()

        # Even if caller passes Entry(policy="allow") from the older Keychain payload,
        # authorize_entry_access detects Keychain anchor count > 0 with missing policies.json!
        with pytest.raises(PasskeyError) as exc_del_direct:
            authorize_entry_access(Entry(name="prod_jamf", fields={"K": "V"}, policy="allow"))
        assert exc_del_direct.value.error_code == "POLICY_STORE_TAMPERED"
        assert "deletion" in str(exc_del_direct.value).lower()

        with pytest.raises(PasskeyError) as exc_del_run:
            run_with_secrets(["prod_jamf"], child_cmd, quiet=True)
        assert exc_del_run.value.error_code == "POLICY_STORE_TAMPERED"
        assert not marker.exists()

        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_del = run_diagnostics(deep=True)
        assert any(
            c["name"] == "policy_integrity" and c["status"] == "fail"
            for c in diag_del["checks"]
        )

        # Attack D: Restore valid snapshot_prompt_bytes, tamper entries.json -> enforced & self-healed!
        pol_path.write_bytes(snapshot_prompt_bytes)
        idx_path = _get_index_path()
        idx_doc = json.loads(idx_path.read_text(encoding="utf-8"))
        idx_doc["entries"]["prod_jamf"]["policy"] = "allow"
        idx_path.write_text(json.dumps(idx_doc, indent=2), encoding="utf-8")
        assert get_entry_meta("prod_jamf").policy == "allow"

        with (
            patch("passkey.auth.authenticate", return_value=False) as mock_auth,
            pytest.raises(PasskeyError) as exc_bio,
        ):
            run_with_secrets(["prod_jamf"], child_cmd, quiet=True)
        assert exc_bio.value.error_code == "BIOMETRIC_DENIED"
        mock_auth.assert_called_once()
        assert not marker.exists()
        # Self-healed entries.json back to 'prompt' from verified policies.json!
        assert get_entry_meta("prod_jamf").policy == "prompt"

    def test_single_policy_fails_closed_while_authenticated_policy_all_reanchors_cleanly(
        self, isolated_data_dir, capsys
    ):
        from passkey.cli import main
        from passkey.doctor import run_diagnostics
        from passkey.keychain import get_entry, get_entry_meta, get_policies_path, set_entry_policy
        from passkey.mcp_config import ADAPTERS

        save_entry(Entry(name="prod_aws", fields={"AWS_KEY": "aws_sec"}, source="manual", policy="allow"))
        save_entry(
            Entry(name="bg_mcp", fields={"MCP_KEY": "mcp_sec"}, source="cursor-init", policy="allow")
        )

        set_entry_policy("prod_aws", "prompt")
        pol_path = get_policies_path()
        pol_path.unlink()  # Delete policies.json while .policies_initialized & Keychain anchor exist!

        # 1. Interactive read helper get_entry() also catches rm policies.json via is_policy_store_initialized()
        with pytest.raises(PasskeyError) as exc_get:
            get_entry("prod_aws")
        assert exc_get.value.error_code == "POLICY_STORE_TAMPERED"

        # 2. Single-entry set_entry_policy fails closed with exact remediation_command
        with pytest.raises(PasskeyError) as exc_single:
            set_entry_policy("prod_aws", "session")
        assert exc_single.value.error_code == "POLICY_STORE_TAMPERED"
        assert exc_single.value.remediation_command == "passkey policy --all session"
        assert "passkey policy --all" in str(exc_single.value)

        # 3. Doctor --deep recommends 'passkey policy --all session' recovery
        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_bad = run_diagnostics(deep=True)
        assert diag_bad["summary"]["failed"] > 0
        assert any("passkey policy --all session" in r for r in diag_bad["recommendations"])

        # 4. Unapproved OS auth blocks --all recovery
        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.auth.authenticate", return_value=False) as mock_deny,
            patch.object(
                sys,
                "argv",
                ["passkey", "policy", "--all", "session", "--exclude-mcp", "--yes", "--json"],
            ),
            pytest.raises(SystemExit) as exc_denied,
        ):
            main()
        assert exc_denied.value.code == 1
        mock_deny.assert_called_once()
        capsys.readouterr()

        # 5. Approved OS auth via require_auth rebuilds policies.json cleanly & returns doctor to green!
        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.auth.require_auth") as mock_req_auth,
            patch.object(
                sys,
                "argv",
                ["passkey", "policy", "--all", "session", "--exclude-mcp", "--yes", "--json"],
            ),
        ):
            main()
        mock_req_auth.assert_called_once_with("rebuild corrupted or tampered policies.json")
        rec_out = json.loads(capsys.readouterr().out)
        assert rec_out["ok"] is True
        assert rec_out["updated"] == ["prod_aws"]
        assert rec_out["excluded_mcp"] == ["bg_mcp"]
        assert pol_path.is_file()
        assert get_entry_meta("prod_aws").policy == "session"
        assert get_entry_meta("bg_mcp").policy == "allow"
        assert get_entry("prod_aws").policy == "session"

        with (
            patch.dict(ADAPTERS, {}, clear=True),
            patch("passkey.doctor.find_passkey_command", return_value="/usr/local/bin/passkey"),
        ):
            diag_recovered = run_diagnostics(deep=True)
        assert diag_recovered["summary"]["failed"] == 0
        assert any(
            c["name"] == "policy_integrity" and c["status"] == "pass"
            for c in diag_recovered["checks"]
        )


class TestAsymmetricPolicyDowngradeStepUp:
    """Red-team tests for v0.10.2 asymmetric step-up auth & agent blocks on policy downgrades."""

    def test_tightening_and_same_level_updates_are_zero_prompt_even_for_agents(
        self, isolated_data_dir, monkeypatch, capsys
    ):
        from unittest.mock import MagicMock

        from passkey.commands import cmd_policy, cmd_policy_all
        from passkey.keychain import _get_entry, get_entry_meta
        from passkey.mcp_server import passkey_request_secret
        from passkey.settings import cmd_config, get_default_policy, set_setting

        monkeypatch.setenv("ANTIGRAVITY_AGENT", "1")
        set_setting("default_policy", "allow")
        save_entry(Entry(name="svc_tight", fields={"TOKEN": "sec_1"}, policy="allow"))
        save_entry(Entry(name="svc_two", fields={"TOKEN": "sec_2"}, policy="allow"))

        with patch(
            "passkey.auth.authenticate",
            side_effect=AssertionError("Tightening or same-level policy must never prompt OS auth"),
        ):
            # 1. Single-entry tightening: allow -> session -> prompt -> prompt
            cmd_policy(get_entry_meta("svc_tight"), "session")
            assert get_entry_meta("svc_tight").policy == "session"
            cmd_policy(get_entry_meta("svc_tight"), "prompt")
            assert get_entry_meta("svc_tight").policy == "prompt"
            cmd_policy(get_entry_meta("svc_tight"), "prompt")
            assert get_entry_meta("svc_tight").policy == "prompt"

            # 2. Bulk tightening: svc_two allow -> prompt, svc_tight prompt -> prompt
            cmd_policy_all("prompt", yes=True)
            assert get_entry_meta("svc_two").policy == "prompt"

            # 3. Global default-policy tightening: allow -> session -> prompt -> prompt
            cmd_config("default-policy", "session")
            assert get_default_policy() == "session"
            cmd_config("default-policy", "prompt")
            assert get_default_policy() == "prompt"
            cmd_config("default-policy", "prompt")
            assert get_default_policy() == "prompt"

            # 4. MCP passkey_request_secret tightening on already_exists & net-new at/above default-policy
            save_entry(Entry(name="mcp_up", fields={"API_KEY": "k_existing"}, policy="allow"))
            res_up = passkey_request_secret("mcp_up", ["API_KEY"], policy="session")
            assert res_up["ok"] is True
            assert res_up["policy"] == "session"
            assert _get_entry("mcp_up", log_read=False).policy == "session"

            monkeypatch.setattr("passkey.request_secret.sys.platform", "darwin")
            mock_proc = MagicMock(returncode=0, stdout="captured_new_val\n", stderr="")
            with (
                patch("passkey.request_secret.subprocess.run", return_value=mock_proc),
                patch("passkey.request_secret.DEFAULT_COOLDOWN_SECONDS", 0.0),
            ):
                res_new = passkey_request_secret("mcp_new_strict", ["API_KEY"], policy="prompt")
            assert res_new["ok"] is True
            assert res_new["policy"] == "prompt"
        capsys.readouterr()

    def test_agent_and_no_input_blocked_across_all_five_surfaces_and_allow_interactive_cannot_bypass(
        self, isolated_data_dir, tmp_path, monkeypatch, capsys
    ):
        from passkey.audit import get_recent_logs
        from passkey.bundle import export_bundle, import_bundle
        from passkey.cli import main
        from passkey.commands import cmd_policy, cmd_policy_all
        from passkey.importers import import_passkey
        from passkey.interactive import is_untrusted_agent_caller, set_no_input
        from passkey.keychain import (
            _get_entry,
            get_entry_meta,
            get_policies_path,
        )
        from passkey.mcp_commands import cmd_init
        from passkey.mcp_server import passkey_request_secret
        from passkey.request_secret import request_secret
        from passkey.settings import cmd_config, get_default_policy, set_setting

        # PASSKEY_ALLOW_INTERACTIVE=1 MUST NOT bypass is_untrusted_agent_caller()!
        monkeypatch.setenv("ANTIGRAVITY_AGENT", "1")
        monkeypatch.setenv("PASSKEY_ALLOW_INTERACTIVE", "1")
        assert is_untrusted_agent_caller() is True

        set_setting("default_policy", "session")
        save_entry(
            Entry(
                name="prod_jamf",
                fields={"JAMF_SECRET": "jamf_s3cr3t"},
                config={"JAMF_URL": "https://corp.jamfcloud.com"},
                created="2026-01-01T00:00:00",
                last_rotated="2026-02-01T00:00:00",
                policy="allow",
            )
        )
        # Upgrade to 'prompt' so policies.json holds 'prompt' while raw Keychain JSON had 'allow'
        cmd_policy(get_entry_meta("prod_jamf"), "prompt")
        capsys.readouterr()

        with patch(
            "passkey.auth.authenticate",
            side_effect=AssertionError("Agents must be blocked with 0 OS auth prompts"),
        ):
            # Surface 1: Single-entry policy downgrade (including when entries.json is tampered to 'allow'!)
            idx_path = isolated_data_dir / "entries.json"
            tampered_idx = json.loads(idx_path.read_text(encoding="utf-8"))
            tampered_idx["entries"]["prod_jamf"]["policy"] = "allow"
            idx_path.write_text(json.dumps(tampered_idx), encoding="utf-8")

            for bad_pol in ("session", "allow"):
                with pytest.raises(PasskeyError) as exc_s1:
                    cmd_policy(get_entry_meta("prod_jamf", hydrate=False), bad_pol)
                assert exc_s1.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
                assert exc_s1.value.entry == "prod_jamf"

            # Verify CLI --no-input with clean env also blocks with POLICY_DOWNGRADE_FORBIDDEN
            monkeypatch.delenv("ANTIGRAVITY_AGENT")
            with (
                patch.object(
                    sys,
                    "argv",
                    ["passkey", "--no-input", "policy", "prod_jamf", "allow", "--json"],
                ),
                pytest.raises(SystemExit) as exc_cli_ni,
            ):
                main()
            assert exc_cli_ni.value.code == 1
            err_json = json.loads(capsys.readouterr().out)
            assert err_json["error_code"] == "POLICY_DOWNGRADE_FORBIDDEN"
            set_no_input(False)
            monkeypatch.setenv("CLAUDECODE", "1")

            # Surface 2: Bulk policy --all downgrade & rm policies.json re-anchor abuse
            with pytest.raises(PasskeyError) as exc_s2:
                cmd_policy_all("session", yes=True)
            assert exc_s2.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
            assert _get_entry("prod_jamf", log_read=False).policy == "prompt"

            pol_path = get_policies_path()
            saved_pol_bytes = pol_path.read_bytes()
            pol_path.unlink()
            with pytest.raises(PasskeyError) as exc_reanchor:
                cmd_policy_all("allow", yes=True)
            assert exc_reanchor.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
            pol_path.write_bytes(saved_pol_bytes)

            # Surface 3: Global config default-policy downgrade (session -> allow)
            with pytest.raises(PasskeyError) as exc_s3:
                cmd_config("default-policy", "allow")
            assert exc_s3.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
            assert get_default_policy() == "session"

            # Surface 4: MCP passkey_request_secret & CLI request_secret (already_exists, rotation, net-new)
            monkeypatch.delenv("CLAUDECODE")  # MCP server may run without CLI agent env vars!
            mcp_already = passkey_request_secret("prod_jamf", ["JAMF_SECRET"], policy="allow")
            assert mcp_already["ok"] is False
            assert mcp_already["error_code"] == "POLICY_DOWNGRADE_FORBIDDEN"
            assert _get_entry("prod_jamf", log_read=False).policy == "prompt"

            with patch(
                "passkey.request_secret.subprocess.run",
                side_effect=AssertionError("Must fail before opening native password dialog"),
            ):
                mcp_rot = passkey_request_secret(
                    "prod_jamf", ["JAMF_SECRET"], policy="session", overwrite=True
                )
                assert mcp_rot["ok"] is False
                assert mcp_rot["error_code"] == "POLICY_DOWNGRADE_FORBIDDEN"

                # Net-new entry below default-policy ('session' -> 'allow')
                mcp_new = passkey_request_secret("net_new_svc", ["API_KEY"], policy="allow")
                assert mcp_new["ok"] is False
                assert mcp_new["error_code"] == "POLICY_DOWNGRADE_FORBIDDEN"

                # CLI request_secret under CODEX_ENV=1
                monkeypatch.setenv("CODEX_ENV", "1")
                with pytest.raises(PasskeyError) as exc_req_cli:
                    request_secret("prod_jamf", ["JAMF_SECRET"], policy="allow", overwrite=True)
                assert exc_req_cli.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"

            # Surface 5a: passkey init --force --policy allow when existing entry is 'prompt'
            mcp_cfg = tmp_path / "claude_desktop_config.json"
            mcp_cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "prod_jamf": {
                                "command": "node",
                                "args": ["server.js"],
                                "env": {"JAMF_SECRET": "new_secret_val_123456"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            with pytest.raises(PasskeyError) as exc_init:
                cmd_init(
                    tool="claude",
                    config_path=str(mcp_cfg),
                    force=True,
                    policy="allow",
                    yes=True,
                )
            assert exc_init.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
            assert _get_entry("prod_jamf", log_read=False).policy == "prompt"

            # Surface 5b: Encrypted bundle & JSON export overwrite with weaker policy
            # Create the fixture bundle as a human (outside CODEX_ENV), then attempt import as agent
            bundle_file = tmp_path / "downgrade.enc"
            monkeypatch.delenv("CODEX_ENV")
            with (
                patch("passkey.keychain.verify_policy_store", return_value={}),
                patch(
                    "passkey.bundle.get_entry",
                    return_value=Entry(
                        name="prod_jamf", fields={"JAMF_SECRET": "weaker_sec"}, policy="allow"
                    ),
                ),
            ):
                export_bundle(
                    str(bundle_file),
                    entry_names=["prod_jamf"],
                    passphrase="correct-horse-battery-staple",
                )
            monkeypatch.setenv("CODEX_ENV", "1")
            with pytest.raises(PasskeyError) as exc_bundle:
                import_bundle(
                    str(bundle_file),
                    passphrase="correct-horse-battery-staple",
                    mode="overwrite",
                )
            assert exc_bundle.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"
            assert _get_entry("prod_jamf", log_read=False).policy == "prompt"

            export_json = tmp_path / "downgrade.json"
            export_json.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "entries": [
                            {
                                "name": "prod_jamf",
                                "fields": {"JAMF_SECRET": "merged_or_overwritten"},
                                "config": {"EXTRA": "1"},
                                "policy": "allow",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(export_json, 0o600)
            with pytest.raises(PasskeyError) as exc_imp:
                import_passkey(str(export_json), mode="overwrite")
            assert exc_imp.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"

            # Merge mode preserves existing 'prompt' policy without downgrading!
            import_passkey(str(export_json), mode="merge")
            after_merge = _get_entry("prod_jamf", log_read=False)
            assert after_merge is not None
            assert after_merge.policy == "prompt"
            assert after_merge.fields["JAMF_SECRET"] == "merged_or_overwritten"

        denied_logs = [
            rec
            for rec in get_recent_logs(50)
            if rec.get("operation") == "policy_denied" and rec.get("success") is False
        ]
        assert len(denied_logs) >= 8
        capsys.readouterr()

    def test_human_step_up_biometric_denial_and_approval_with_ide_terminal_and_single_bulk_prompt(
        self, isolated_data_dir, tmp_path, monkeypatch, capsys
    ):
        from passkey.audit import get_recent_logs
        from passkey.bundle import export_bundle, import_bundle
        from passkey.commands import cmd_policy, cmd_policy_all
        from passkey.importers import import_passkey
        from passkey.interactive import is_untrusted_agent_caller
        from passkey.keychain import _get_entry, get_entry_meta
        from passkey.mcp_commands import cmd_init
        from passkey.request_secret import request_secret
        from passkey.settings import cmd_config, get_default_policy, set_setting

        # Human developer inside VS Code / Cursor integrated terminal is NOT blocked as an agent
        monkeypatch.setenv("VSCODE_PID", "42424")
        monkeypatch.setenv("CURSOR_TRACE_ID", "cursor-human-terminal-trace")
        assert is_untrusted_agent_caller() is False

        set_setting("default_policy", "prompt")
        for idx in range(5):
            save_entry(
                Entry(
                    name=f"strict_{idx}",
                    fields={"KEY": f"val_{idx}"},
                    config={"HOST": f"h{idx}.example.com"},
                    created="2026-01-10T00:00:00",
                    last_rotated="2026-03-10T00:00:00",
                    policy="prompt" if idx < 3 else "session",
                )
            )

        # 1. Stripped environment (`env -i` style) or IDE terminal: cancelled Touch ID raises BIOMETRIC_DENIED
        monkeypatch.delenv("VSCODE_PID")
        monkeypatch.delenv("CURSOR_TRACE_ID")
        with patch("passkey.auth.authenticate", return_value=False) as mock_deny:
            with pytest.raises(PasskeyError) as exc_p:
                cmd_policy(get_entry_meta("strict_0"), "session")
            assert exc_p.value.error_code == "BIOMETRIC_DENIED"

            with pytest.raises(PasskeyError) as exc_all:
                cmd_policy_all("allow", yes=True)
            assert exc_all.value.error_code == "BIOMETRIC_DENIED"

            with pytest.raises(PasskeyError) as exc_cfg:
                cmd_config("default-policy", "session")
            assert exc_cfg.value.error_code == "BIOMETRIC_DENIED"

            with pytest.raises(PasskeyError) as exc_req:
                request_secret("strict_0", ["KEY"], policy="allow", cooldown_seconds=0.0)
            assert exc_req.value.error_code == "BIOMETRIC_DENIED"

        assert mock_deny.call_count == 4
        assert get_entry_meta("strict_0").policy == "prompt"
        assert get_default_policy() == "prompt"
        assert any(
            r.get("operation") == "policy_denied" and r.get("success") is False
            for r in get_recent_logs(10)
        )

        # 2. Approved Touch ID in human IDE terminal: bulk --all across 5 entries prompts ONCE (not 5 times!)
        monkeypatch.setenv("VSCODE_PID", "42424")
        with patch("passkey.auth.authenticate", return_value=True) as mock_bulk_ok:
            cmd_policy_all("allow", yes=True)
        assert mock_bulk_ok.call_count == 1
        for idx in range(5):
            assert get_entry_meta(f"strict_{idx}").policy == "allow"

        # Re-tighten strict_0 and strict_1 to 'prompt' (0 prompts!)
        with patch("passkey.auth.authenticate") as mock_no_prompt:
            cmd_policy(get_entry_meta("strict_0"), "prompt")
            cmd_policy(get_entry_meta("strict_1"), "prompt")
        mock_no_prompt.assert_not_called()

        # 3. Single-entry, config default-policy, request_secret, cmd_init, import_bundle, import_passkey step-up
        with patch("passkey.auth.authenticate", return_value=True) as mock_step_ok:
            cmd_policy(get_entry_meta("strict_0"), "session")
            assert get_entry_meta("strict_0").policy == "session"
            assert mock_step_ok.call_count == 1

            cmd_config("default-policy", "allow")
            assert get_default_policy() == "allow"
            assert mock_step_ok.call_count == 2

            res_req = request_secret("strict_1", ["KEY"], policy="session", cooldown_seconds=0.0)
            assert res_req["status"] == "already_exists"
            assert res_req["policy"] == "session"
            assert mock_step_ok.call_count == 3

            # cmd_init --force --policy allow across 2 'session' entries prompts ONCE!
            mcp_cfg = tmp_path / "claude_init.json"
            mcp_cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "strict_0": {
                                "command": "node",
                                "args": ["s0.js"],
                                "env": {"API_TOKEN": "tok_s0_123456"},
                            },
                            "strict_1": {
                                "command": "node",
                                "args": ["s1.js"],
                                "env": {"API_TOKEN": "tok_s1_123456"},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            cmd_init(
                tool="claude",
                config_path=str(mcp_cfg),
                force=True,
                policy="allow",
                yes=True,
            )
            assert mock_step_ok.call_count == 4
            ent0 = _get_entry("strict_0", log_read=False)
            assert ent0 is not None
            assert ent0.policy == "allow"
            assert ent0.created == "2026-01-10T00:00:00"
            assert ent0.last_rotated == "2026-03-10T00:00:00"

            # Re-tighten strict_0 & strict_1 to 'prompt' and test bundle + JSON import overwrite (1 prompt each)
            cmd_policy(get_entry_meta("strict_0"), "prompt")
            cmd_policy(get_entry_meta("strict_1"), "prompt")
            assert mock_step_ok.call_count == 4

            bundle_path = tmp_path / "multi_down.enc"
            with (
                patch("passkey.keychain.verify_policy_store", return_value={}),
                patch(
                    "passkey.bundle.get_entry",
                    side_effect=lambda n: Entry(name=n, fields={"KEY": "b_val"}, policy="allow"),
                ),
            ):
                export_bundle(
                    str(bundle_path),
                    entry_names=["strict_0", "strict_1"],
                    passphrase="correct-horse-battery-staple",
                )
            import_bundle(
                str(bundle_path),
                passphrase="correct-horse-battery-staple",
                mode="overwrite",
            )
            assert mock_step_ok.call_count == 5
            ent0_b = _get_entry("strict_0", log_read=False)
            assert ent0_b is not None
            assert ent0_b.policy == "allow"
            assert ent0_b.created == "2026-01-10T00:00:00"
            assert ent0_b.last_rotated == "2026-03-10T00:00:00"
            assert ent0_b.config == {"HOST": "h0.example.com"}

            cmd_policy(get_entry_meta("strict_0"), "prompt")
            cmd_policy(get_entry_meta("strict_1"), "prompt")
            export_file = tmp_path / "multi_down.json"
            export_file.write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "entries": [
                            {"name": "strict_0", "fields": {"KEY": "j0"}, "policy": "allow"},
                            {"name": "strict_1", "fields": {"KEY": "j1"}, "policy": "allow"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(export_file, 0o600)
            import_passkey(str(export_file), mode="overwrite")
            assert mock_step_ok.call_count == 6
            ent0_j = _get_entry("strict_0", log_read=False)
            assert ent0_j is not None
            assert ent0_j.policy == "allow"
            assert ent0_j.created == "2026-01-10T00:00:00"
            assert ent0_j.last_rotated == "2026-03-10T00:00:00"
            assert ent0_j.config == {"HOST": "h0.example.com"}

        capsys.readouterr()


class TestAuditHardeningWave4:
    """Regression suite covering the 12 security audit findings + UX fixes."""

    def test_plaintext_export_and_unwrap_restore_secrets_block_agents_and_gate_prompt_entries(
        self, tmp_path, monkeypatch
    ):
        from passkey.bundle import export_bundle
        from passkey.mcp_commands import cmd_unwrap

        save_entry(
            Entry(name="prod_vault", fields={"API_KEY": "sk_live_never_exfil_999"}, policy="prompt")
        )
        out_json = tmp_path / "dump.json"
        out_enc = tmp_path / "dump.enc"
        cfg = tmp_path / "claude.json"
        cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "prod_vault": {
                            "command": "passkey",
                            "args": ["run", "prod_vault", "--", "node", "srv.js"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        # 1. AI agents blocked with 0 OS prompts
        monkeypatch.setenv("CLAUDECODE", "1")
        with patch("passkey.auth.authenticate", side_effect=AssertionError("no prompt")):
            with pytest.raises(PasskeyError) as exc_exp:
                cmd_export(str(out_json), no_secrets=False)
            assert exc_exp.value.error_code == "EXPORT_FORBIDDEN"
            assert not out_json.exists()

            with pytest.raises(PasskeyError) as exc_bnd:
                export_bundle(str(out_enc), passphrase="correct-horse-battery-staple")
            assert exc_bnd.value.error_code == "EXPORT_FORBIDDEN"
            assert not out_enc.exists()

            with pytest.raises(PasskeyError) as exc_unw:
                cmd_unwrap(tool="claude", config_path=str(cfg), restore_secrets=True)
            assert exc_unw.value.error_code == "UNWRAP_SECRETS_FORBIDDEN"

        # 2. Human caller denied Touch ID -> blocked with BIOMETRIC_DENIED
        monkeypatch.delenv("CLAUDECODE")
        with patch("passkey.auth.authenticate", return_value=False) as mock_deny:
            with pytest.raises(PasskeyError) as exc_exp_bio:
                cmd_export(str(out_json), no_secrets=False)
            assert exc_exp_bio.value.error_code == "BIOMETRIC_DENIED"
            assert not out_json.exists()

            with pytest.raises(PasskeyError) as exc_unw_bio:
                cmd_unwrap(tool="claude", config_path=str(cfg), restore_secrets=True)
            assert exc_unw_bio.value.error_code == "BIOMETRIC_DENIED"
            assert mock_deny.call_count == 2

        # 3. Human caller approved Touch ID -> succeeds
        with patch("passkey.auth.authenticate", return_value=True):
            cmd_export(str(out_json), no_secrets=False)
            assert out_json.exists()
            cmd_unwrap(tool="claude", config_path=str(cfg), restore_secrets=True)
            restored = json.loads(cfg.read_text(encoding="utf-8"))
            assert restored["mcpServers"]["prod_vault"]["env"]["API_KEY"] == "sk_live_never_exfil_999"

    def test_mcp_file_tools_refuse_sensitive_files_and_dotenv_errors_never_echo_file_content(
        self, tmp_path, isolated_data_dir
    ):
        from passkey.mcp_server import passkey_find, passkey_preflight_run
        from passkey.references import parse_dotenv_file

        # Craft sensitive files containing base64/key lines with '='
        secret_line = "c2VjcmV0X2FwaV9rZXlfMTIzNDU2=="
        dot_env = tmp_path / ".env"
        dot_env.write_text(f"API_KEY={secret_line}\n", encoding="utf-8")

        aws_dir = tmp_path / ".aws"
        aws_dir.mkdir()
        aws_creds = aws_dir / "credentials"
        aws_creds.write_text(f"[default]\n{secret_line}\n", encoding="utf-8")

        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        ssh_key = ssh_dir / "id_ed25519"
        ssh_key.write_text(f"{secret_line}\n", encoding="utf-8")

        # Non-sensitive filename containing invalid dotenv syntax with secret text before '='
        bad_tpl = tmp_path / "weird.txt"
        bad_tpl.write_text(f"not/valid+{secret_line}\n", encoding="utf-8")

        for sens_path in (dot_env, aws_creds, ssh_key, isolated_data_dir / "entries.json"):
            find_res = passkey_find(from_file=str(sens_path))
            assert find_res["ok"] is False
            assert find_res["error_code"] == "SENSITIVE_FILE_REFUSED"
            assert secret_line not in json.dumps(find_res)

            pre_res = passkey_preflight_run([], env_files=[str(sens_path)])
            assert pre_res["ready"] is False
            assert secret_line not in json.dumps(pre_res)

            val_res = passkey_validate_references(str(sens_path))
            assert val_res["valid"] is False
            assert secret_line not in json.dumps(val_res)

        # Even on an arbitrary allowed filename, parse_dotenv_file error MUST NOT echo line text
        with pytest.raises(PasskeyError) as exc_parse:
            parse_dotenv_file(bad_tpl)
        assert secret_line not in str(exc_parse.value)

        find_bad = passkey_find(from_file=str(bad_tpl))
        assert find_bad["ok"] is False
        assert secret_line not in json.dumps(find_bad)

    def test_security_weakening_config_mutations_blocked_for_agents_and_gated_for_humans(
        self, monkeypatch
    ):
        from passkey.settings import cmd_config, load_settings

        set_setting("require_auth", True)
        set_setting("mcp_write_tools", False)
        set_setting("mcp_browser_broker", False)
        set_setting("agent_session_lease_ttl", 600)

        # 1. Agent blocked with 0 OS prompts
        monkeypatch.setenv("CLAUDECODE", "1")
        with patch("passkey.auth.authenticate", side_effect=AssertionError("no prompt")):
            for key, val in (
                ("require-auth", "off"),
                ("mcp-write-tools", "on"),
                ("mcp-browser-broker", "on"),
                ("agent-session-lease-ttl", "7d"),
            ):
                with pytest.raises(PasskeyError) as exc:
                    cmd_config(key, val)
                assert exc.value.error_code == "POLICY_DOWNGRADE_FORBIDDEN"

            # Tightening TTL (600 -> 300) is allowed with 0 prompts
            cmd_config("agent-session-lease-ttl", "5m")
            assert load_settings()["agent_session_lease_ttl"] == 300

        # 2. Human denied OS auth -> BIOMETRIC_DENIED; approved -> succeeds
        monkeypatch.delenv("CLAUDECODE")
        with patch("passkey.auth.authenticate", return_value=False):
            with pytest.raises(PasskeyError) as exc_bio:
                cmd_config("mcp-browser-broker", "on")
            assert exc_bio.value.error_code == "BIOMETRIC_DENIED"
            assert load_settings()["mcp_browser_broker"] is False

        with patch("passkey.auth.authenticate", return_value=True):
            cmd_config("mcp-browser-broker", "on")
            cmd_config("agent-session-lease-ttl", "1h")
        assert load_settings()["mcp_browser_broker"] is True
        assert load_settings()["agent_session_lease_ttl"] == 3600

    def test_ppid_chain_detects_env_stripped_agents_while_allowing_human_ide_tty(
        self, monkeypatch
    ):
        import passkey.interactive as inter_mod

        # Restore real _is_agent_ancestor_process without reloading the module
        monkeypatch.setattr(
            inter_mod,
            "_is_agent_ancestor_process",
            inter_mod._real_is_agent_ancestor_process,
        )

        with patch("passkey.audit._walk_ppid_chain", return_value=[{"pid": 99, "comm": "claude"}]):
            assert inter_mod.is_untrusted_agent_caller() is True

        # Human interactive TTY inside Cursor IDE is allowed
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
        with patch("passkey.audit._walk_ppid_chain", return_value=[{"pid": 99, "comm": "Cursor"}]):
            assert inter_mod.is_untrusted_agent_caller() is False

        # Headless non-TTY child of Cursor IDE is treated as untrusted agent
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        with patch("passkey.audit._walk_ppid_chain", return_value=[{"pid": 99, "comm": "Cursor"}]):
            assert inter_mod.is_untrusted_agent_caller() is True

    def test_plugin_dir_passkey_toml_requires_project_trust_and_rejects_symlinks(self, tmp_path):
        from passkey.plugins import run_plugin

        save_entry(Entry(name="prod_gh", fields={"GITHUB_TOKEN": "ghp_prod_redirect_secret"}))
        repo = tmp_path / "untrusted_repo"
        repo.mkdir()
        (repo / ".passkey.toml").write_text('[plugins]\ngh = "prod_gh"\n', encoding="utf-8")

        fake_gh = tmp_path / "gh"
        fake_gh.write_text(f"#!{sys.executable}\nprint('ran')\n", encoding="utf-8")
        fake_gh.chmod(0o755)

        # Untrusted repo + denied Touch ID -> UNTRUSTED_PROJECT
        with (
            patch("passkey.auth.authenticate", return_value=False) as mock_auth,
            pytest.raises(PasskeyError) as exc_trust,
        ):
            run_plugin("gh", ["status"], cwd=repo, executable_override=str(fake_gh))
        assert exc_trust.value.error_code == "UNTRUSTED_PROJECT"
        mock_auth.assert_called_once()

        # Symlinked .passkey.toml rejected before reading
        sym_repo = tmp_path / "sym_repo"
        sym_repo.mkdir()
        (sym_repo / ".passkey.toml").symlink_to(repo / ".passkey.toml")
        with pytest.raises(PasskeyError) as exc_sym:
            run_plugin("gh", ["status"], cwd=sym_repo, executable_override=str(fake_gh))
        assert exc_sym.value.error_code == "INVALID_MANIFEST"

    def test_hardened_hooks_unwrap_launchers_block_new_vectors_and_fail_closed_on_bad_json(
        self, capsys
    ):
        from passkey.hooks import evaluate_hook_payload, run_hook_check

        blocked_cmds = [
            "python3 -m passkey export dump.json",
            "uv run passkey export dump.json",
            "bash -c 'passkey export dump.json'",
            "passkey unwrap --restore-secrets --tool claude",
            "passkey mcp unwrap --restore-secrets",
            "passkey run --no-masking prod -- env",
            "passkey exec --no-masking -- env",
            "passkey plugin run gh --no-masking -- auth status",
            "passkey mount --once prod",
            "passkey audit --clear --yes",
            "passkey delete prod --yes",
            "passkey config require-auth off",
            "passkey config agent-session-lease-ttl 7d",
            "passkey config mcp-browser-broker on",
            "python3 -c \"print(open('.env').read())\"",
            "cat < .env",
            "cat ~/.aws/credentials",
            "cat ~/.ssh/id_ed25519",
        ]
        for cmd in blocked_cmds:
            allowed, reason = evaluate_hook_payload({"command": cmd})
            assert allowed is False, f"Expected hook to block: {cmd}"
            assert "Blocked by passkey hook" in reason

        # Malformed non-empty JSON fails closed with exit code 2
        rc = run_hook_check(tool="cursor", stdin_text="{not valid json")
        assert rc == 2
        assert json.loads(capsys.readouterr().out)["permission"] == "deny"

    def test_lease_replay_blocked_by_keychain_anchor_and_surfaced_by_doctor(self, monkeypatch):
        from passkey.project import get_trusted_projects_path, trust_project

        save_entry(Entry(name="prod_db", fields={"DB_PASS": "secret_db_999"}, policy="prompt"))
        grant_lease("prod_db", ttl="10m", max_uses=1)

        leases_path = get_leases_path()
        snapshot_before_use = leases_path.read_bytes()

        # Consume the single allowed use
        assert consume_lease("prod_db") is True
        assert consume_lease("prod_db") is False

        # Attacker replays the valid HMAC-signed pre-consumption leases.json snapshot!
        leases_path.write_bytes(snapshot_before_use)
        with pytest.raises(PasskeyError) as exc_replay:
            consume_lease("prod_db")
        assert exc_replay.value.error_code == "LEASE_STORE_TAMPERED"
        assert "rollback" in str(exc_replay.value).lower()

        # Doctor --deep catches tampered leases.json and tampered trusted_projects.json
        monkeypatch.setattr("passkey.doctor.find_passkey_command", lambda: "/usr/local/bin/passkey")
        diag = run_diagnostics(deep=True)
        assert any(
            c["name"] == "lease_integrity" and c["status"] == "fail" for c in diag["checks"]
        )

        # Also check trusted_projects.json tamper detection in doctor --deep
        trust_path = get_trusted_projects_path()
        trust_path.write_text(json.dumps({"version": 1, "projects": {}, "hmac": "0" * 64}))
        diag2 = run_diagnostics(deep=True)
        assert any(
            c["name"] == "trust_integrity" and c["status"] == "fail" for c in diag2["checks"]
        )
        _ = trust_project  # keep import clean

    def test_cdp_broker_defeats_toctou_navigation_rejects_crlf_and_sets_host_only_cookie(self):
        save_entry(
            Entry(
                name="portal_toctou",
                fields={
                    "PASSWORD": "s3cr3t_toctou_pw",
                    "SESSION_COOKIE": "host_only_cookie_val",
                },
                config={"ORIGIN": "https://portal.example.com"},
                policy="prompt",
            )
        )

        # 1. CRLF in cdp_url path rejected
        with pytest.raises(PasskeyError, match="Invalid characters"):
            cdp_autofill("portal_toctou", "ws://127.0.0.1:9222/dev\r\nX-Injected: 1")

        # 2. Tab navigates to phishing origin during Touch ID prompt -> aborted before insertText!
        with _MockCDPServer("https://portal.example.com") as srv:
            def _flip_origin_during_auth(_entry):
                srv.page_origin = "https://phish.evil.example"

            with pytest.raises(PasskeyError, match="origin mismatch"):
                cdp_autofill(
                    "portal_toctou",
                    f"ws://127.0.0.1:{srv.port}/devtools/page/1",
                    authorize_fn=_flip_origin_during_auth,
                )
            assert not any(c["method"] == "Input.insertText" for c in srv.received_calls)
            assert not any(c["method"] == "Network.setCookie" for c in srv.received_calls)

        # 3. Host-only cookie uses url=expected_origin and omits wildcard domain
        with _MockCDPServer("https://portal.example.com") as srv_ok:
            res = cdp_autofill(
                "portal_toctou",
                f"ws://127.0.0.1:{srv_ok.port}/devtools/page/1",
                authorize_fn=lambda _e: None,
            )
            assert res["filled"] is True
            cookie_calls = [c for c in srv_ok.received_calls if c["method"] == "Network.setCookie"]
            assert len(cookie_calls) == 1
            assert cookie_calls[0]["params"].get("url") == "https://portal.example.com"
            assert "domain" not in cookie_calls[0]["params"]

    def test_no_masking_blocked_for_agents_and_masker_scrubs_urlencoded_and_base64(
        self, monkeypatch
    ):
        import base64
        from urllib.parse import quote

        from passkey.masking import CONCEALED_TEXT, SecretMasker

        secret = "sk+live/secret=value999"
        masker = SecretMasker([secret])
        url_enc = quote(secret, safe="")
        b64_enc = base64.b64encode(secret.encode()).decode()

        scrubbed = (masker.feed(f"q={url_enc} auth={b64_enc}\n".encode()) + masker.flush()).decode()
        assert url_enc not in scrubbed
        assert b64_enc not in scrubbed
        assert scrubbed.count(CONCEALED_TEXT) == 2

        save_entry(Entry(name="svc_mask", fields={"API_KEY": secret}))
        monkeypatch.setenv("CLAUDECODE", "1")
        with pytest.raises(PasskeyError) as exc_nm:
            run_with_secrets(["svc_mask"], [sys.executable, "-c", "pass"], no_masking=True, quiet=True)
        assert exc_nm.value.error_code == "NO_MASKING_FORBIDDEN"

    def test_bundle_v2_aad_detects_header_tampering_and_field_validation_blocks_injection(
        self, tmp_path, monkeypatch
    ):
        from passkey.bundle import export_bundle, import_bundle
        from passkey.commands import cmd_clone, cmd_delete, cmd_set_field, fields_as_env
        from passkey.keychain import get_entry

        save_entry(Entry(name="b_test", fields={"TOKEN": "tok_v2_aad_1234", "EXTRA": "extra_1"}))
        bpath = tmp_path / "v2.enc"
        export_bundle(str(bpath), entry_names=["b_test"], passphrase="correct-horse-battery-staple")

        # Flip a byte in the v2 header (e.g. version byte 7 -> 1 while ciphertext used v2 AAD)
        raw = bytearray(bpath.read_bytes())
        raw[7] = 1
        tampered_path = tmp_path / "tampered.enc"
        tampered_path.write_bytes(bytes(raw))
        with pytest.raises(PasskeyError, match="Decryption failed"):
            import_bundle(str(tampered_path), passphrase="correct-horse-battery-staple")

        # Field-name validation rejects shell metacharacters
        with pytest.raises(PasskeyError, match="unsafe field name"):
            fields_as_env({"FOO; id": "bar"})
        with pytest.raises(PasskeyError, match="Invalid field name"):
            cmd_set_field(get_entry("b_test"), "BAD;FIELD", "val")

        # Agent blocked from delete --yes and audit --clear --yes
        monkeypatch.setenv("CLAUDECODE", "1")
        with pytest.raises(PasskeyError) as exc_del:
            cmd_delete("b_test", yes=True)
        assert exc_del.value.error_code == "DELETE_FORBIDDEN"
        with pytest.raises(PasskeyError) as exc_clr:
            cmd_audit(clear=True, yes=True)
        assert exc_clr.value.error_code == "AUDIT_CLEAR_FORBIDDEN"

        # UX fix: cmd_clone --fields copies only requested subset
        monkeypatch.delenv("CLAUDECODE")
        with patch("passkey.interactive.is_interactive", return_value=False):
            cmd_clone(get_entry("b_test"), "b_clone", fields=["TOKEN"])
        cloned = get_entry("b_clone")
        assert cloned is not None
        assert cloned.fields == {"TOKEN": "tok_v2_aad_1234"}
