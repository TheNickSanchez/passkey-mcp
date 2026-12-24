"""Time- and use-scoped authorization leases authenticated with HMAC-SHA256."""

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import keyring
from keyring.errors import KeyringError

from .audit import (
    detect_actor,
    get_caller_ancestor_pids,
    get_process_start_token,
    get_session_anchor,
    log_operation,
)
from .dirs import ensure_data_dir, file_lock, get_data_dir
from .keychain import KeychainAccessError, PasskeyError, get_entry_meta
from .models import Entry, is_valid_name

LEASE_HMAC_SERVICE = "passkey"
LEASE_HMAC_KEY_NAME = "__lease_hmac_key__"
LEASE_ANCHOR_VERSION = "pk_lease_v1"
MAX_TTL_SECONDS = 7 * 24 * 3600  # 7 days max
DAY_PASS_SECONDS = 8 * 3600  # 8-hour workday pass ('d' / 'day' / 'today')
WORKWEEK_SECONDS = 5 * 86400  # 5-day workweek pass ('w' / 'week' / 'workweek')
_TTL_SHORTHANDS: dict[str, int] = {
    "d": DAY_PASS_SECONDS,
    "day": DAY_PASS_SECONDS,
    "today": DAY_PASS_SECONDS,
    "workday": DAY_PASS_SECONDS,
    "w": WORKWEEK_SECONDS,
    "week": WORKWEEK_SECONDS,
    "workweek": WORKWEEK_SECONDS,
}
_TTL_PATTERN = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)
_UNIT_MULTIPLIERS = {
    "": 1,
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}


def get_leases_path() -> Path:
    """Return path to <data_dir>/leases.json."""
    return get_data_dir() / "leases.json"


def _fallback_lease_key_path() -> Path:
    return ensure_data_dir() / ".lease_hmac_key"


def _parse_lease_anchor_raw(raw_text: str) -> tuple[bytes, str | None, int | None] | None:
    """Parse either a 'pk_lease_v1' JSON anchor or a legacy 64-char hex HMAC key."""
    stripped = raw_text.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(parsed, dict) or parsed.get("v") != LEASE_ANCHOR_VERSION:
            return None
        key_hex = parsed.get("k")
        digest = parsed.get("digest")
        count = parsed.get("count")
        if (
            not isinstance(key_hex, str)
            or len(key_hex) < 64
            or not isinstance(digest, str)
            or len(digest) != 64
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            return None
        try:
            return bytes.fromhex(key_hex), digest, count
        except ValueError:
            return None
    if len(stripped) >= 64:
        try:
            return bytes.fromhex(stripped), None, None
        except ValueError:
            return None
    return None


def _get_or_create_lease_anchor() -> tuple[bytes, str | None, int | None]:
    """Load or generate 32-byte lease HMAC key & optional digest anchor in keyring."""
    key_file = _fallback_lease_key_path()
    try:
        stored = keyring.get_password(LEASE_HMAC_SERVICE, LEASE_HMAC_KEY_NAME)
        if stored:
            parsed = _parse_lease_anchor_raw(stored)
            if parsed is not None:
                if key_file.exists():
                    with contextlib.suppress(OSError):
                        key_file.unlink()
                return parsed

        adopted_raw: str | None = None
        adopted_parsed: tuple[bytes, str | None, int | None] | None = None
        if key_file.exists():
            with contextlib.suppress(OSError):
                cand = key_file.read_text(encoding="utf-8").strip()
                adopted_parsed = _parse_lease_anchor_raw(cand)
                if adopted_parsed is not None:
                    adopted_raw = cand

        if adopted_raw is not None and adopted_parsed is not None:
            keyring.set_password(LEASE_HMAC_SERVICE, LEASE_HMAC_KEY_NAME, adopted_raw)
            if key_file.exists():
                with contextlib.suppress(OSError):
                    key_file.unlink()
            return adopted_parsed

        new_hex = secrets.token_hex(32)
        keyring.set_password(LEASE_HMAC_SERVICE, LEASE_HMAC_KEY_NAME, new_hex)
        if key_file.exists():
            with contextlib.suppress(OSError):
                key_file.unlink()
        return bytes.fromhex(new_hex), None, None
    except (KeyringError, ValueError) as e:
        if key_file.exists():
            with contextlib.suppress(OSError):
                fb_parsed = _parse_lease_anchor_raw(key_file.read_text(encoding="utf-8"))
                if fb_parsed is not None:
                    return fb_parsed
        if isinstance(e, KeyringError) and get_leases_path().exists():
            raise KeychainAccessError(
                f"Failed to access Keychain to verify leases.json: {e}"
            ) from e
        new_hex = secrets.token_hex(32)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_hex + "\n")
        return bytes.fromhex(new_hex), None, None


def _get_or_create_lease_hmac_key() -> bytes:
    """Load or generate 32-byte lease HMAC key in keyring (with 0o600 file fallback)."""
    key, _, _ = _get_or_create_lease_anchor()
    return key


def _canonical_leases_bytes(leases_dict: dict) -> bytes:
    return json.dumps(leases_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compute_leases_hmac(key: bytes, leases_dict: dict) -> str:
    return hmac.new(key, _canonical_leases_bytes(leases_dict), hashlib.sha256).hexdigest()


def parse_ttl(raw: str | int) -> int:
    """Parse a human TTL string (e.g. 'd' for 8h day pass, '15m', '30s', '2h', '1d') into positive seconds."""
    if isinstance(raw, int) and not isinstance(raw, bool):
        seconds = raw
    elif isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in _TTL_SHORTHANDS:
            seconds = _TTL_SHORTHANDS[cleaned]
        else:
            match = _TTL_PATTERN.match(raw)
            if not match:
                raise PasskeyError(
                    f"Invalid TTL '{raw}'. Expected duration like 'd' (8h day pass), "
                    "'15m', '30s', '1h', '1d', or '900'."
                )
            amount = int(match.group(1))
            unit = match.group(2).lower()
            seconds = amount * _UNIT_MULTIPLIERS[unit]
    else:
        raise PasskeyError(f"Invalid TTL value: {raw!r}")

    if seconds <= 0 or seconds > MAX_TTL_SECONDS:
        raise PasskeyError(
            f"TTL must be between 1s and 7d ({MAX_TTL_SECONDS}s); got {seconds}s."
        )
    return seconds


def _all_records_expired_or_exhausted(leases_map: dict, now: float) -> bool:
    """Return True if leases_map is empty or every record is past expires_at or at 0 remaining_uses."""
    for item in leases_map.values():
        if not isinstance(item, dict):
            return False
        try:
            expires_at = float(item.get("expires_at", 0.0))
        except (TypeError, ValueError):
            return False
        rem = item.get("remaining_uses")
        if expires_at > now and not (isinstance(rem, int) and rem <= 0):
            return False
    return True


def _load_leases_store() -> tuple[dict[str, dict], bytes]:
    """Load and verify HMAC + Keychain digest anchor of leases.json."""
    key, expected_digest, expected_count = _get_or_create_lease_anchor()
    path = get_leases_path()
    if not path.exists():
        return {}, key

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise PasskeyError(f"Lease store is corrupted or unreadable: {e}") from e

    if not isinstance(raw, dict):
        raise PasskeyError("Lease store integrity check failed: invalid structure")

    leases_map = raw.get("leases")
    stored_hmac = raw.get("hmac")
    if not isinstance(leases_map, dict) or not isinstance(stored_hmac, str):
        raise PasskeyError(
            "Lease store integrity check failed: missing leases payload or HMAC signature"
        )

    canonical = _canonical_leases_bytes(leases_map)
    expected_hmac = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(stored_hmac, expected_hmac):
        if _all_records_expired_or_exhausted(leases_map, time.time()):
            _save_leases_store({}, key)
            return {}, key
        raise PasskeyError(
            "Lease store integrity check failed: leases.json HMAC mismatch (tampering detected). "
            "Run 'passkey lease revoke --all' to reset active leases.",
            error_code="LEASE_STORE_TAMPERED",
            remediation_command="passkey lease revoke --all",
        )

    if expected_digest is not None:
        actual_digest = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(actual_digest, expected_digest) or (
            expected_count is not None and len(leases_map) != expected_count
        ):
            if _all_records_expired_or_exhausted(leases_map, time.time()):
                _save_leases_store({}, key)
                return {}, key
            raise PasskeyError(
                "Lease store integrity check failed: leases.json digest mismatch against "
                "Keychain anchor (rollback/replay detected). "
                "Run 'passkey lease revoke --all' to reset active leases.",
                error_code="LEASE_STORE_TAMPERED",
                remediation_command="passkey lease revoke --all",
            )

    return dict(leases_map), key


def _save_leases_store(leases_map: dict[str, dict], key: bytes) -> None:
    """Atomically write HMAC-signed leases.json (0o600) and update Keychain digest anchor."""
    ensure_data_dir()
    path = get_leases_path()
    canonical = _canonical_leases_bytes(leases_map)
    digest = hashlib.sha256(canonical).hexdigest()
    mac = hmac.new(key, canonical, hashlib.sha256).hexdigest()

    anchor_str = json.dumps(
        {
            "v": LEASE_ANCHOR_VERSION,
            "k": key.hex(),
            "digest": digest,
            "count": len(leases_map),
        },
        separators=(",", ":"),
    )
    key_file = _fallback_lease_key_path()
    used_fallback = key_file.exists()
    if not used_fallback:
        try:
            keyring.set_password(LEASE_HMAC_SERVICE, LEASE_HMAC_KEY_NAME, anchor_str)
        except KeyringError:
            used_fallback = True
    if used_fallback:
        fd_fb, tmp_fb = tempfile.mkstemp(dir=key_file.parent, prefix=".leasekey-", suffix=".tmp")
        try:
            with os.fdopen(fd_fb, "w", encoding="utf-8") as f:
                f.write(anchor_str + "\n")
            os.chmod(tmp_fb, 0o600)
            os.replace(tmp_fb, key_file)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_fb)
            raise

    payload = {
        "version": 1,
        "leases": leases_map,
        "hmac": mac,
    }
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=".leases-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _format_duration_label(seconds: int) -> str:
    """Render positive seconds as a concise human duration (e.g., '10m', '1h', '45s')."""
    if seconds >= 86400 and seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def format_duration_human(seconds: int) -> str:
    """Render remaining or granted seconds in friendly two-unit form (e.g., '7h 42m', '14m 30s', '8h')."""
    sec = max(0, int(seconds))
    if sec >= 86400:
        days, rem = divmod(sec, 86400)
        hours = rem // 3600
        return f"{days}d {hours}h" if hours else f"{days}d"
    if sec >= 3600:
        hours, rem = divmod(sec, 3600)
        mins = rem // 60
        return f"{hours}h {mins}m" if mins else f"{hours}h"
    if sec >= 60:
        mins, s = divmod(sec, 60)
        return f"{mins}m {s}s" if s else f"{mins}m"
    return f"{sec}s"


def format_local_expiry(expires_at: float, *, now: float | None = None) -> str:
    """Format an epoch timestamp into local clock wording (e.g., 'until 11:38 PM today')."""
    ref_dt = datetime.fromtimestamp(now if now is not None else time.time()).astimezone()
    exp_dt = datetime.fromtimestamp(expires_at).astimezone()
    clock_str = exp_dt.strftime("%I:%M %p").lstrip("0")
    day_diff = (exp_dt.date() - ref_dt.date()).days
    if day_diff == 0:
        return f"until {clock_str} today"
    if day_diff == 1:
        return f"until {clock_str} tomorrow"
    return f"until {exp_dt.strftime('%b %d')}, {clock_str}"


def ensure_human_lease_mutation(
    remediation_command: str,
    *,
    entry_name: str | None = None,
) -> None:
    """Block AI agents and --no-input callers from minting or revoking explicit global access passes."""
    from .interactive import is_untrusted_agent_caller

    if is_untrusted_agent_caller():
        log_operation("policy_denied", entry_name, success=False)
        raise PasskeyError(
            "Granting or revoking explicit access passes is forbidden for AI agents "
            f"and headless '--no-input' sessions. Ask the user to run '{remediation_command}' "
            "directly in their terminal.",
            error_code="LEASE_MUTATION_FORBIDDEN",
            entry=entry_name,
            remediation_command=remediation_command,
        )


def _is_session_lease_valid_for_caller(lease: dict) -> tuple[bool, bool]:
    """Check session-bound lease lineage and start time.

    Returns:
        (valid_for_caller, dead_or_recycled_anchor)
    """
    if lease.get("lease_kind") != "session" and lease.get("session_pid") is None:
        return True, False

    spid = lease.get("session_pid")
    expected_start = lease.get("session_start_time")
    if (
        isinstance(spid, bool)
        or not isinstance(spid, int)
        or spid <= 0
        or not isinstance(expected_start, str)
        or not expected_start
    ):
        return False, True

    actual_start = get_process_start_token(spid)
    if actual_start is None or actual_start != expected_start:
        return False, True

    if spid in get_caller_ancestor_pids():
        return True, False

    return False, False


def _prune_expired(leases_map: dict[str, dict], now: float) -> bool:
    """Remove expired, zero-use, or dead/PID-recycled session leases in place."""
    expired_keys = []
    for name, item in leases_map.items():
        expires_at = float(item.get("expires_at", 0.0))
        rem = item.get("remaining_uses")
        _, dead_anchor = _is_session_lease_valid_for_caller(item)
        if expires_at <= now or (isinstance(rem, int) and rem <= 0) or dead_anchor:
            expired_keys.append(name)
    for k in expired_keys:
        del leases_map[k]
    return bool(expired_keys)


def grant_lease(
    entry_name: str,
    *,
    ttl: str | int = "15m",
    max_uses: int | None = None,
    require_biometric: bool = False,
) -> dict:
    """Grant a time- and/or use-scoped lease for entry_name."""
    if not is_valid_name(entry_name):
        raise PasskeyError(f"Invalid entry name '{entry_name}'")

    entry = get_entry_meta(entry_name)
    if entry is None:
        raise PasskeyError(f"Entry '{entry_name}' not found")

    ttl_seconds = parse_ttl(ttl)
    if max_uses is not None and max_uses <= 0:
        raise PasskeyError("--max-uses must be a positive integer")

    if require_biometric:
        from .auth import require_auth

        require_auth(f"grant lease for '{entry_name}'")

    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        _prune_expired(leases_map, now)

        expires_at = now + ttl_seconds
        lease_record = {
            "entry": entry_name,
            "granted_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            "expires_at": expires_at,
            "expires_at_iso": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
            "ttl_seconds": ttl_seconds,
            "max_uses": max_uses,
            "remaining_uses": max_uses,
            "granted_by": detect_actor().get("client", "terminal"),
        }
        leases_map[entry_name] = lease_record
        _save_leases_store(leases_map, key)

    log_operation(
        "lease_grant",
        entry_name,
        details={"ttl_seconds": ttl_seconds, "max_uses": max_uses},
    )
    return lease_record


def grant_leases_bulk(
    entry_names: list[str] | None = None,
    *,
    ttl: str | int = "15m",
    max_uses: int | None = None,
    exclude_mcp: bool = False,
    include_allow: bool = False,
    require_biometric: bool = True,
    enforce_human: bool = False,
) -> dict:
    """Grant temporary access across all protected entries in one pass with a single Touch ID prompt."""
    from .commands import _get_wrapped_mcp_entry_names, _is_mcp_entry
    from .keychain import get_all_entry_metas, is_policy_store_initialized, verify_policy_store

    ttl_seconds = parse_ttl(ttl)
    if max_uses is not None and max_uses <= 0:
        raise PasskeyError("--max-uses must be a positive integer")

    excl_flag = " --exclude-mcp" if exclude_mcp else ""
    dur_label = _format_duration_label(ttl_seconds)
    rem_cmd = f"passkey access --all {dur_label}{excl_flag}"
    if enforce_human:
        ensure_human_lease_mutation(rem_cmd)

    metas = get_all_entry_metas(hydrate_unmigrated=False)
    pol_overrides: dict[str, str] = {}
    if is_policy_store_initialized():
        pol_overrides = verify_policy_store()

    meta_by_name = {m.name: m for m in metas}
    candidate_names = list(entry_names) if entry_names is not None else [m.name for m in metas]

    wrapped_names = _get_wrapped_mcp_entry_names() if exclude_mcp else set()
    targets: list[str] = []
    skipped_allow: list[str] = []
    excluded_mcp: list[str] = []

    for name in candidate_names:
        meta = meta_by_name.get(name)
        if meta is None:
            meta = get_entry_meta(name)
            if meta is None:
                raise PasskeyError(f"Entry '{name}' not found")
        if exclude_mcp and _is_mcp_entry(meta.name, meta.source, wrapped_names):
            excluded_mcp.append(meta.name)
            continue
        effective_pol = pol_overrides.get(meta.name, meta.policy)
        if not include_allow and effective_pol == "allow":
            skipped_allow.append(meta.name)
            continue
        targets.append(meta.name)

    if not targets:
        return {
            "ok": True,
            "ttl_seconds": ttl_seconds,
            "max_uses": max_uses,
            "expires_at": None,
            "expires_at_iso": None,
            "granted_count": 0,
            "granted": [],
            "skipped_allow_count": len(skipped_allow),
            "skipped_allow": skipped_allow,
            "excluded_mcp_count": len(excluded_mcp),
            "excluded_mcp": excluded_mcp,
        }

    if require_biometric:
        from .auth import require_auth

        require_auth(f"grant {dur_label} access for {len(targets)} entries")

    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        _prune_expired(leases_map, now)
        expires_at = now + ttl_seconds
        granted_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        expires_iso = datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat()
        actor_client = detect_actor().get("client", "terminal")

        for name in targets:
            leases_map[name] = {
                "entry": name,
                "granted_at": granted_iso,
                "expires_at": expires_at,
                "expires_at_iso": expires_iso,
                "ttl_seconds": ttl_seconds,
                "max_uses": max_uses,
                "remaining_uses": max_uses,
                "granted_by": actor_client,
            }
        _save_leases_store(leases_map, key)

    log_operation(
        "lease_grant",
        None,
        details={
            "bulk": True,
            "count": len(targets),
            "entries": targets,
            "ttl_seconds": ttl_seconds,
            "max_uses": max_uses,
        },
    )
    return {
        "ok": True,
        "ttl_seconds": ttl_seconds,
        "max_uses": max_uses,
        "expires_at": expires_at,
        "expires_at_iso": expires_iso,
        "granted_count": len(targets),
        "granted": targets,
        "skipped_allow_count": len(skipped_allow),
        "skipped_allow": skipped_allow,
        "excluded_mcp_count": len(excluded_mcp),
        "excluded_mcp": excluded_mcp,
    }


def grant_session_lease(
    entry_name: str,
    *,
    ttl_seconds: int,
    anchor: dict,
) -> dict:
    """Mint an HMAC-signed session lease bound to (anchor['pid'], anchor['start_time'])."""
    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        _prune_expired(leases_map, now)

        anchor_pid = int(anchor["pid"])
        start_time = str(anchor["start_time"])
        client_label = str(anchor.get("client") or "terminal")
        expires_at = now + ttl_seconds
        store_key = f"{entry_name}@session:{anchor_pid}"

        lease_record = {
            "entry": entry_name,
            "lease_kind": "session",
            "session_pid": anchor_pid,
            "session_start_time": start_time,
            "granted_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            "expires_at": expires_at,
            "expires_at_iso": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
            "ttl_seconds": ttl_seconds,
            "max_uses": None,
            "remaining_uses": None,
            "granted_by": client_label,
        }
        leases_map[store_key] = lease_record
        _save_leases_store(leases_map, key)

    log_operation(
        "lease_grant",
        entry_name,
        details={
            "ttl_seconds": ttl_seconds,
            "scope": "session",
            "session_pid": anchor_pid,
        },
    )
    return lease_record


def consume_lease(entry_name: str, *, allow_session: bool = True) -> bool:
    """Check and consume 1 use of an active lease for entry_name, if present."""
    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        mutated = _prune_expired(leases_map, now)

        selected_key: str | None = None
        explicit = leases_map.get(entry_name)
        if explicit is not None and explicit.get("lease_kind") != "session":
            valid, _ = _is_session_lease_valid_for_caller(explicit)
            if valid:
                selected_key = entry_name

        if selected_key is None and allow_session:
            for k, cand in leases_map.items():
                if cand.get("entry") == entry_name and cand.get("lease_kind") == "session":
                    valid, _ = _is_session_lease_valid_for_caller(cand)
                    if valid:
                        selected_key = k
                        break

        if selected_key is None:
            if mutated:
                _save_leases_store(leases_map, key)
            return False

        lease = leases_map[selected_key]
        rem = lease.get("remaining_uses")
        if isinstance(rem, int):
            rem -= 1
            if rem <= 0:
                del leases_map[selected_key]
            else:
                lease["remaining_uses"] = rem
            mutated = True

        if mutated:
            _save_leases_store(leases_map, key)

    log_operation("lease_consume", entry_name)
    return True


def list_leases() -> list[dict]:
    """Return all currently active leases visible to the current caller."""
    if not get_leases_path().exists():
        return []
    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        if _prune_expired(leases_map, now):
            _save_leases_store(leases_map, key)
    result = []
    for store_key in sorted(leases_map):
        raw_item = leases_map[store_key]
        valid, _ = _is_session_lease_valid_for_caller(raw_item)
        if not valid:
            continue
        item = dict(raw_item)
        item["seconds_remaining"] = max(0, int(float(item["expires_at"]) - now))
        result.append(item)
    result.sort(key=lambda r: (str(r.get("entry", "")), str(r.get("lease_kind", "explicit"))))
    return result


def peek_all_leases(*, allow_session: bool = True) -> dict[str, dict]:
    """Read-only inspection of active leases without mutating leases.json or consuming uses."""
    if not get_leases_path().exists():
        return {}
    leases_map, _ = _load_leases_store()
    now = time.time()
    _prune_expired(leases_map, now)
    result: dict[str, dict] = {}
    for store_key in sorted(leases_map):
        raw_item = leases_map[store_key]
        is_sess = raw_item.get("lease_kind") == "session"
        if is_sess and not allow_session:
            continue
        valid, _ = _is_session_lease_valid_for_caller(raw_item)
        if not valid:
            continue
        ent_name = str(raw_item.get("entry", store_key))
        item = dict(raw_item)
        item["seconds_remaining"] = max(0, int(float(item["expires_at"]) - now))
        existing = result.get(ent_name)
        # Prefer explicit leases over session leases so 'prompt' checks know if an explicit lease exists
        if existing is None or (existing.get("lease_kind") == "session" and not is_sess):
            result[ent_name] = item
    return result


def peek_lease(entry_name: str, *, allow_session: bool = True) -> dict | None:
    """Read-only check for an active lease on entry_name without decrementing remaining_uses."""
    return peek_all_leases(allow_session=allow_session).get(entry_name)


def revoke_lease(entry_name: str | None = None, *, revoke_all: bool = False) -> int:
    """Revoke a specific lease (including session leases) or all active leases."""
    if revoke_all:
        with file_lock("leases.lock"):
            try:
                leases_map, key = _load_leases_store()
                _prune_expired(leases_map, time.time())
                count = len(leases_map)
            except KeychainAccessError:
                raise
            except PasskeyError:
                key = _get_or_create_lease_hmac_key()
                count = 0
            _save_leases_store({}, key)
        log_operation("lease_revoke", details={"count": count})
        return count

    if not entry_name:
        raise PasskeyError("Specify an entry name or pass --all to revoke leases.")

    with file_lock("leases.lock"):
        leases_map, key = _load_leases_store()
        now = time.time()
        _prune_expired(leases_map, now)

        matching_keys = [
            k for k, v in leases_map.items() if k == entry_name or v.get("entry") == entry_name
        ]
        if matching_keys:
            for k in matching_keys:
                del leases_map[k]
            _save_leases_store(leases_map, key)
    if matching_keys:
        log_operation("lease_revoke", entry_name, details={"count": len(matching_keys)})
        return len(matching_keys)

    return 0


def authorize_entry_access(entry: Entry, *, operation: str = "inject secrets") -> None:
    """Enforce entry.policy ('allow', 'session', or 'prompt') via lease or OS auth."""
    from .keychain import verify_policy_store

    policies_map = verify_policy_store()
    if entry.name in policies_map:
        entry.policy = policies_map[entry.name]
    policy = getattr(entry, "policy", "allow")
    if policy == "allow":
        return

    if policy == "session":
        if consume_lease(entry.name, allow_session=True):
            return

        from .auth import authenticate
        from .settings import get_agent_session_lease_ttl

        ttl_seconds = get_agent_session_lease_ttl()
        dur_label = _format_duration_label(ttl_seconds)
        anchor = get_session_anchor()
        client_label = (
            str(anchor["client"]) if anchor else str(detect_actor().get("client", "terminal"))
        )
        approved = authenticate(
            f"Passkey: unlock '{entry.name}' for {client_label} ({dur_label} session)"
        )
        if not approved:
            log_operation("policy_denied", entry.name, success=False)
            raise PasskeyError(
                f"Access denied for session-protected entry '{entry.name}'. "
                f"Approve the Touch ID session prompt or run 'passkey lease grant {entry.name}'.",
                error_code="BIOMETRIC_DENIED",
                entry=entry.name,
                remediation_command=f"passkey lease grant {entry.name} --ttl 15m",
            )

        log_operation("policy_approved", entry.name)
        if anchor is not None:
            grant_session_lease(entry.name, ttl_seconds=ttl_seconds, anchor=anchor)
        return

    # policy == "prompt": strict per-invocation unless explicit lease granted
    if consume_lease(entry.name, allow_session=False):
        return

    from .auth import authenticate

    approved = authenticate(f"Passkey: authorize '{entry.name}' ({operation})")
    if not approved:
        log_operation("policy_denied", entry.name, success=False)
        raise PasskeyError(
            f"Access denied for prompt-protected entry '{entry.name}'. "
            f"Approve the biometric prompt or run 'passkey lease grant {entry.name}'.",
            error_code="BIOMETRIC_DENIED",
            entry=entry.name,
            remediation_command=f"passkey lease grant {entry.name} --ttl 15m",
        )

    log_operation("policy_approved", entry.name)
