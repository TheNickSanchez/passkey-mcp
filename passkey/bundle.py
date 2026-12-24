"""Encrypted bundle export/import for portable secret transfer."""

import getpass
import json
import os
import stat
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .audit import log_operation
from .keychain import PasskeyError, get_entry, list_entries, save_entry
from .models import Entry, is_valid_name

MAGIC = b"PK01"
FORMAT_VERSION = 2
LEGACY_FORMAT_VERSION = 1
SALT_LEN = 32
NONCE_LEN = 12
MIN_PASSPHRASE_LEN = 12
MAX_BUNDLE_BYTES = 50 * 1024 * 1024  # 50 MiB safety cap

SCRYPT_N = 2**20
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32


def _validate_str_dict(obj: object) -> dict[str, str] | None:
    """Validate that obj is a dict mapping non-empty strings to strings."""
    if not isinstance(obj, dict):
        return None
    cleaned: dict[str, str] = {}
    for k, v in obj.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
            return None
        cleaned[k] = v
    return cleaned


def check_file_permissions(
    path: Path, allow_insecure: bool = False, strict: bool = False
) -> None:
    """Check that a file has no group/other permissions.

    Default (strict=False): warn only. With strict=True, raise PasskeyError
    for insecure files unless allow_insecure is set (the --insecure flag).

    This is the single implementation used by bundles, exports, and
    importers alike.
    """
    try:
        mode = path.stat().st_mode
    except Exception:
        return
    if not mode & (stat.S_IRWXG | stat.S_IRWXO):
        return
    if strict and not allow_insecure:
        raise PasskeyError(
            f"'{path}' has insecure permissions ({oct(mode & 0o777)}).\n"
            "  This file may be readable by other users on this system.\n"
            f"  Fix with: chmod 600 '{path}'\n"
            "  Or use --insecure to import anyway."
        )
    print(
        f"WARNING: '{path}' has insecure permissions ({oct(mode & 0o777)}).",
        file=sys.stderr,
    )
    if strict and allow_insecure:
        print("  Proceeding anyway due to --insecure flag.\n", file=sys.stderr)


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from passphrase using scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def export_bundle(
    output_path: str,
    entry_names: list[str] | None = None,
    passphrase: str | None = None,
) -> Path:
    """Export entries to an encrypted bundle file.

    Args:
        output_path: Destination file path
        entry_names: Specific entries to export (None = all)
        passphrase: Encryption passphrase (prompted if None)

    Returns:
        Path to created bundle file

    Raises:
        PasskeyError: If Keychain access fails or no entries found
        FileExistsError: If output file already exists
    """
    from .interactive import is_untrusted_agent_caller

    if is_untrusted_agent_caller():
        log_operation("policy_denied", None, success=False)
        raise PasskeyError(
            "Exporting secret bundles is forbidden for AI agents and headless '--no-input' "
            "sessions. Ask the user to run 'passkey export <file> --encrypt' in their terminal.",
            error_code="EXPORT_FORBIDDEN",
            remediation_command=f"passkey export {output_path} --encrypt",
        )

    path = Path(output_path).expanduser()
    if path.exists():
        raise FileExistsError(f"File already exists: {path}")

    all_names = list_entries()
    if not all_names:
        raise PasskeyError("No entries to export")

    if entry_names:
        missing = set(entry_names) - set(all_names)
        if missing:
            raise PasskeyError(f"Entries not found: {', '.join(sorted(missing))}")
        names_to_export = entry_names
    else:
        names_to_export = all_names

    from .keychain import verify_policy_store
    from .leases import peek_all_leases

    policies_map = verify_policy_store()
    active_leases = peek_all_leases()
    entries_objs: list[Entry] = []
    protected_unleased: list[str] = []
    for name in names_to_export:
        entry = get_entry(name)
        if entry:
            entries_objs.append(entry)
            eff_pol = policies_map.get(entry.name, entry.policy)
            if eff_pol in ("session", "prompt"):
                lease_rec = active_leases.get(entry.name)
                has_valid_lease = lease_rec is not None and (
                    eff_pol != "prompt" or lease_rec.get("lease_kind") != "session"
                )
                if not has_valid_lease:
                    protected_unleased.append(entry.name)

    if protected_unleased:
        from .auth import authenticate

        label = (
            f"entry '{protected_unleased[0]}'"
            if len(protected_unleased) == 1
            else f"{len(protected_unleased)} protected entries"
        )
        if not authenticate(f"Passkey: export encrypted bundle for {label}"):
            log_operation(
                "policy_denied",
                protected_unleased[0] if len(protected_unleased) == 1 else None,
                success=False,
            )
            raise PasskeyError(
                f"Authentication required to export encrypted bundle for {label}. "
                "Authentication failed or was cancelled.",
                error_code="BIOMETRIC_DENIED",
            )

    entries_data = [entry.to_export_dict() for entry in entries_objs]

    if not entries_data:
        raise PasskeyError("No entries could be read from Keychain")

    if passphrase is None:
        passphrase = getpass.getpass("Bundle passphrase (min 12 chars): ")
        if len(passphrase) < MIN_PASSPHRASE_LEN:
            raise PasskeyError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
        confirm = getpass.getpass("Confirm passphrase: ")
        if passphrase != confirm:
            raise PasskeyError("Passphrases do not match")

    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise PasskeyError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters")

    payload = json.dumps(
        {
            "version": "1.0",
            "entry_count": len(entries_data),
            "entries": entries_data,
        }
    ).encode("utf-8")

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = MAGIC + struct.pack(">I", FORMAT_VERSION)
    aad = header + salt + nonce
    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, payload, aad)

    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(header)
            f.write(salt)
            f.write(nonce)
            f.write(ciphertext)
    except BaseException:
        os.unlink(path)
        raise

    log_operation("bundle_export", details={"count": len(entries_data)})
    return path


def import_bundle(
    input_path: str,
    passphrase: str | None = None,
    mode: str = "skip",
) -> dict:
    """Import entries from an encrypted bundle file.

    Args:
        input_path: Path to encrypted bundle
        passphrase: Decryption passphrase (prompted if None)
        mode: How to handle existing entries (skip, overwrite, merge)

    Returns:
        Dict with import results: created, updated, skipped counts

    Raises:
        PasskeyError: If decryption fails or bundle is invalid
    """
    path = Path(input_path).expanduser()
    if not path.exists():
        raise PasskeyError(f"File not found: {path}")

    check_file_permissions(path)

    if path.stat().st_size > MAX_BUNDLE_BYTES:
        raise PasskeyError(
            f"Bundle file exceeds maximum supported size ({MAX_BUNDLE_BYTES // (1024 * 1024)} MiB)"
        )

    with open(path, "rb") as f:
        data = f.read()

    min_size = len(MAGIC) + 4 + SALT_LEN + NONCE_LEN + 16
    if len(data) < min_size:
        raise PasskeyError("Invalid bundle file: too small")

    magic = data[:4]
    if magic != MAGIC:
        raise PasskeyError("Invalid bundle file: bad magic bytes")

    version = struct.unpack(">I", data[4:8])[0]
    if version not in (LEGACY_FORMAT_VERSION, FORMAT_VERSION):
        raise PasskeyError(f"Unsupported bundle version: {version}")

    offset = 8
    salt = data[offset : offset + SALT_LEN]
    offset += SALT_LEN
    nonce = data[offset : offset + NONCE_LEN]
    offset += NONCE_LEN
    ciphertext = data[offset:]
    aad = data[:offset] if version == FORMAT_VERSION else None

    if passphrase is None:
        passphrase = getpass.getpass("Bundle passphrase: ")

    key = _derive_key(passphrase, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except Exception:
        raise PasskeyError("Decryption failed: wrong passphrase or corrupted bundle") from None

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise PasskeyError(f"Invalid bundle payload: {e}") from e

    entries = payload.get("entries", [])
    if not isinstance(entries, list) or not entries:
        raise PasskeyError("Bundle contains no entries")

    from .models import POLICY_RANK, VALID_POLICIES, is_policy_downgrade

    # Pre-scan all entries to validate schema and enforce a single accurate downgrade step-up prompt
    parsed_items: list[tuple[str, dict[str, str], dict[str, str], str | None, Entry | None]] = []
    downgraded_entries: list[tuple[str, str, str]] = []
    skipped = 0

    for entry_data in entries:
        if not isinstance(entry_data, dict):
            skipped += 1
            continue
        name = entry_data.get("name")
        fields = _validate_str_dict(entry_data.get("fields", {}))
        raw_cfg = entry_data.get("config")
        config = _validate_str_dict(raw_cfg if raw_cfg is not None else {})

        if not name or not fields or config is None:
            skipped += 1
            continue

        if not is_valid_name(name):
            print(f"  {name}: skipped (invalid entry name)", file=sys.stderr)
            skipped += 1
            continue

        existing = get_entry(name)
        raw_policy = entry_data.get("policy")
        policy = raw_policy if raw_policy in VALID_POLICIES else None
        if mode == "overwrite" and existing is not None:
            target_pol = policy if policy is not None else existing.policy
            if is_policy_downgrade(existing.policy, target_pol):
                downgraded_entries.append((name, existing.policy, target_pol))

        parsed_items.append((name, fields, config, policy, existing))

    if downgraded_entries:
        from .auth import authorize_policy_change

        strictest_base = max(
            (base for _, base, _ in downgraded_entries),
            key=lambda p: POLICY_RANK.get(p, 0),
        )
        weakest_target = min(
            (tgt for _, _, tgt in downgraded_entries),
            key=lambda p: POLICY_RANK.get(p, 0),
        )
        target_label = (
            f"entry '{downgraded_entries[0][0]}'"
            if len(downgraded_entries) == 1
            else f"{len(downgraded_entries)} entries"
        )
        authorize_policy_change(
            strictest_base,
            weakest_target,
            target_label=target_label,
            entry_name=downgraded_entries[0][0] if len(downgraded_entries) == 1 else None,
            remediation_command=f"passkey import {input_path} --decrypt --mode overwrite",
        )

    created = 0
    updated = 0

    for name, fields, config, raw_policy, existing in parsed_items:
        if existing and mode == "skip":
            print(f"  {name}: skipped (exists)")
            skipped += 1
            continue

        if existing and mode == "merge":
            changed = existing.merge_fields(fields)
            for k, v in config.items():
                existing.config[k] = v
            if changed:
                save_entry(existing, is_update=True)
                print(f"  {name}: merged ({len(changed)} fields)")
                updated += 1
            else:
                print(f"  {name}: skipped (no changes)")
                skipped += 1
            continue

        policy = (
            raw_policy
            if raw_policy in VALID_POLICIES
            else (existing.policy if existing else "allow")
        )
        entry = Entry(
            name=name,
            fields=fields,
            config={**existing.config, **config} if existing else config,
            created=existing.created if existing else None,
            source="bundle-import",
            last_rotated=existing.last_rotated if existing else None,
            policy=policy,
        )
        save_entry(entry, is_update=existing is not None)
        action = "updated" if existing else "created"
        print(f"  {name}: {action}")
        if existing:
            updated += 1
        else:
            created += 1

    log_operation(
        "bundle_import", details={"created": created, "updated": updated, "skipped": skipped}
    )

    return {"created": created, "updated": updated, "skipped": skipped}
