"""Interactive and CLI handlers for ``passkey access`` (and its ``passkey lease`` alias)."""

from __future__ import annotations

import json

import questionary

from ..interactive import (
    PASSKEY_STYLE,
    InteractiveRequiredError,
    ask_select,
    can_prompt_interactively,
    require_interactive,
    select_entry,
)
from ..keychain import PasskeyError, get_all_entry_metas, get_entry_meta
from ..leases import (
    DAY_PASS_SECONDS,
    WORKWEEK_SECONDS,
    ensure_human_lease_mutation,
    format_duration_human,
    format_local_expiry,
    grant_lease,
    grant_leases_bulk,
    list_leases,
    parse_ttl,
    revoke_lease,
)

_ALL_SENTINEL = object()
_BACK_SENTINEL = object()

_SUBCOMMANDS = frozenset({"grant", "list", "revoke"})


def _effective_policies_map() -> dict[str, str]:
    """Return entry_name -> policy mapping from entries.json v2 with zero Keychain reads."""
    metas = get_all_entry_metas(hydrate_unmigrated=False)
    return {m.name: m.policy for m in metas}


def _format_lease_scope(item: dict) -> str:
    if item.get("lease_kind") == "session":
        client = item.get("granted_by") or "agent"
        return f"{client} session"
    return "all agents"


def _print_active_access_list(active: list[dict], *, compact_header: bool = False) -> None:
    """Render human-readable active access passes."""
    if not active:
        if compact_header:
            print("\n  Active Access: none (entries follow their default policy)\n")
        else:
            print("No active access passes")
        return

    header = f"  Active Access ({len(active)}):" if compact_header else f"Active Access ({len(active)}):"
    if compact_header:
        print()
    print(header)
    name_w = max(16, *(len(str(item.get("entry", ""))) for item in active))
    for item in active:
        rem_sec = int(item.get("seconds_remaining", 0))
        rem_str = format_duration_human(rem_sec)
        exp_str = format_local_expiry(float(item["expires_at"]))
        scope = _format_lease_scope(item)
        uses_part = (
            f" · {item['remaining_uses']}/{item['max_uses']} uses"
            if item.get("remaining_uses") is not None
            else ""
        )
        indent = "    " if compact_header else "  "
        print(
            f"{indent}{item['entry']!s:<{name_w}}  {rem_str} left  ({exp_str} · {scope}{uses_part})"
        )
    if compact_header:
        print()


def _prompt_duration_menu(target_label: str) -> tuple[str, int | None] | None:
    """Prompt 'How long?' with single-key shortcuts ('d' = 8h Day Pass).

    Returns ``(ttl_str, max_uses)`` or ``None`` if cancelled via Esc / 'q'.
    """
    import time

    now = time.time()
    day_until = format_local_expiry(now + DAY_PASS_SECONDS, now=now)
    week_until = format_local_expiry(now + WORKWEEK_SECONDS, now=now)

    choices = [
        questionary.Choice(
            title="15 minutes   (quick task)",
            value="15m",
            shortcut_key="1",
        ),
        questionary.Choice(
            title="1 hour       (focused session)",
            value="1h",
            shortcut_key="2",
        ),
        questionary.Choice(
            title=f"Day pass     (8 hours — {day_until})",
            value="d",
            shortcut_key="d",
        ),
        questionary.Choice(
            title=f"Workweek     (5 days — {week_until})",
            value="w",
            shortcut_key="w",
        ),
        questionary.Choice(
            title="Custom       (enter duration like 45m, 12h, 3d, or max uses)",
            value="custom",
            shortcut_key="c",
        ),
        questionary.Choice(
            title="Cancel       (Esc)",
            value=_BACK_SENTINEL,
            shortcut_key="q",
        ),
    ]

    picked = ask_select(
        f"How long should {target_label} stay unlocked?",
        choices=choices,
        default="d",
        instruction="(Press 'd' + Enter for a day pass, arrow keys, or Esc to cancel)",
        use_shortcuts=True,
        use_jk_keys=False,
        escape_value=_BACK_SENTINEL,
    )
    if picked is None or picked is _BACK_SENTINEL:
        return None

    if picked != "custom":
        return str(picked), None

    raw_ttl = questionary.text(
        "Enter duration (e.g., 30m, 4h, d for 8h day pass, 2d):",
        default="d",
        style=PASSKEY_STYLE,
    ).ask()
    if raw_ttl is None or not raw_ttl.strip():
        return None
    parse_ttl(raw_ttl.strip())  # validate immediately for fast feedback

    raw_uses = questionary.text(
        "Optional max uses before auto-lock (press Enter for unlimited):",
        default="",
        style=PASSKEY_STYLE,
    ).ask()
    if raw_uses is None:
        return None
    max_uses: int | None = None
    if raw_uses.strip():
        if not raw_uses.strip().isdigit() or int(raw_uses.strip()) <= 0:
            raise PasskeyError("Max uses must be a positive integer.")
        max_uses = int(raw_uses.strip())
    return raw_ttl.strip(), max_uses


def _print_grant_confirmation(rec: dict, *, current_policy: str | None = None) -> None:
    dur_str = format_duration_human(int(rec["ttl_seconds"]))
    exp_str = format_local_expiry(float(rec["expires_at"]))
    uses_note = (
        f", max {rec['max_uses']} uses" if rec.get("max_uses") is not None else ""
    )
    print(f"Granted access for '{rec['entry']}' — unlocked for {dur_str} ({exp_str}{uses_note})")
    if current_policy == "allow":
        print(
            f"  Note: '{rec['entry']}' currently has policy='allow' (already unlocked without prompts)."
        )


def _print_bulk_grant_confirmation(res: dict) -> None:
    granted = res["granted"]
    skipped_allow = res["skipped_allow"]
    excluded_mcp = res["excluded_mcp"]
    if not granted:
        if skipped_allow:
            print(
                f"All {len(skipped_allow)} matching entry(s) already use policy='allow' "
                "(no Touch ID prompts to unlock)."
            )
        else:
            print("No matching protected entries found to unlock.")
        return

    dur_str = format_duration_human(int(res["ttl_seconds"]))
    exp_str = format_local_expiry(float(res["expires_at"]))
    uses_note = f", max {res['max_uses']} uses each" if res.get("max_uses") is not None else ""
    print(
        f"Granted access for {len(granted)} protected entry(s) — "
        f"unlocked for {dur_str} ({exp_str}{uses_note})"
    )
    if skipped_allow:
        print(f"  Skipped {len(skipped_allow)} 'allow' entry(s) (already unlocked)")
    if excluded_mcp:
        print(f"  Excluded {len(excluded_mcp)} MCP server entry(s)")


def _interactive_grant_flow() -> None:
    """Interactive Grant Access wizard: Recent-4 + All-Protected + Fuzzy Picker -> How long? -> Touch ID."""
    pol_map = _effective_policies_map()
    if not pol_map:
        raise PasskeyError("No entries found. Create one with: passkey new")

    protected_count = sum(1 for p in pol_map.values() if p in ("session", "prompt"))
    annotations: dict[str, str] = {}
    for name, pol in pol_map.items():
        annotations[name] = "allow — already open" if pol == "allow" else pol

    extra_top: list = []
    if protected_count > 1:
        extra_top.append(
            questionary.Choice(
                title=f"★ Unlock ALL protected entries ({protected_count} session/prompt entries)",
                value=_ALL_SENTINEL,
            )
        )

    def _policy_sort_key(name: str) -> tuple[int, str]:
        pol = pol_map.get(name, "allow")
        rank = 0 if pol in ("session", "prompt") else 1
        return (rank, name)

    chosen = select_entry(
        "Grant access to which entry?",
        allow_empty=True,
        recent_first=True,
        recent_limit=4,
        entry_annotations=annotations,
        sort_key=_policy_sort_key,
        extra_choices_after_recent=extra_top,
    )
    if chosen is None:
        return

    if chosen is _ALL_SENTINEL:
        dur = _prompt_duration_menu(f"all {protected_count} protected entries")
        if dur is None:
            return
        ttl_str, max_uses = dur
        res = grant_leases_bulk(
            ttl=ttl_str,
            max_uses=max_uses,
            require_biometric=True,
            enforce_human=True,
        )
        _print_bulk_grant_confirmation(res)
        return

    entry_name = str(chosen)
    dur = _prompt_duration_menu(f"'{entry_name}'")
    if dur is None:
        return
    ttl_str, max_uses = dur
    ensure_human_lease_mutation(f"passkey access {entry_name} {ttl_str}", entry_name=entry_name)
    rec = grant_lease(
        entry_name,
        ttl=ttl_str,
        max_uses=max_uses,
        require_biometric=True,
    )
    _print_grant_confirmation(rec, current_policy=pol_map.get(entry_name))


def _interactive_revoke_flow() -> None:
    """Interactive Revoke Access picker."""
    ensure_human_lease_mutation("passkey access revoke")
    active = list_leases()
    if not active:
        print("No active access passes to revoke.")
        return

    choices: list = []
    if len(active) > 1:
        choices.append(
            questionary.Choice(
                title=f"Revoke ALL active access ({len(active)} passes)",
                value=_ALL_SENTINEL,
            )
        )
    for item in active:
        rem_str = format_duration_human(int(item.get("seconds_remaining", 0)))
        scope = _format_lease_scope(item)
        choices.append(
            questionary.Choice(
                title=f"{item['entry']:<22} ({rem_str} left · {scope})",
                value=str(item["entry"]),
            )
        )
    choices.append(questionary.Choice(title="Cancel (Esc)", value=_BACK_SENTINEL))

    picked = ask_select(
        "Which access pass would you like to revoke?",
        choices=choices,
        instruction="(Use arrow keys, type to filter, Esc to cancel)",
        use_search_filter=True,
        use_jk_keys=False,
        escape_value=_BACK_SENTINEL,
    )
    if picked is None or picked is _BACK_SENTINEL:
        return

    if picked is _ALL_SENTINEL:
        count = revoke_lease(revoke_all=True)
        print(f"Revoked all active access ({count} pass(es))")
    else:
        count = revoke_lease(str(picked))
        print(f"Revoked access for '{picked}' ({count} pass(es))")


def _interactive_default_policy_flow() -> None:
    """Interactive submenu for viewing/changing global default-policy (or applying to all entries)."""
    from .. import commands
    from ..settings import cmd_config, get_default_policy

    current = get_default_policy()
    choices = [
        questionary.Choice(
            title=(
                f"session  — Touch ID once per agent session "
                f"{'(current)' if current == 'session' else '(Recommended)'}"
            ),
            value="session",
            shortcut_key="s",
        ),
        questionary.Choice(
            title=(
                f"allow    — Auto-approve / zero prompts "
                f"{'(current)' if current == 'allow' else '(YOLO / headless)'}"
            ),
            value="allow",
            shortcut_key="a",
        ),
        questionary.Choice(
            title=(
                f"prompt   — Strict Touch ID on every single command "
                f"{'(current)' if current == 'prompt' else '(maximum lock-down)'}"
            ),
            value="prompt",
            shortcut_key="p",
        ),
        questionary.Choice(
            title="Cancel   (Esc)",
            value=_BACK_SENTINEL,
            shortcut_key="q",
        ),
    ]

    chosen_pol = ask_select(
        f"Default policy for new entries (currently '{current}'):",
        choices=choices,
        default=current,
        instruction="(Use shortcuts or arrow keys, Esc to cancel)",
        use_shortcuts=True,
        use_jk_keys=False,
        escape_value=_BACK_SENTINEL,
    )
    if chosen_pol is None or chosen_pol is _BACK_SENTINEL:
        return

    cmd_config("default-policy", str(chosen_pol))

    pol_map = _effective_policies_map()
    if pol_map:
        apply_existing = ask_select(
            f"Also apply '{chosen_pol}' to your {len(pol_map)} existing entries?",
            choices=[
                questionary.Choice(
                    title="No — keep existing entries as-is (only apply to future entries)",
                    value="no",
                ),
                questionary.Choice(
                    title=f"Yes — update non-MCP entries to '{chosen_pol}' (keeps IDE MCP servers headless)",
                    value="exclude_mcp",
                ),
                questionary.Choice(
                    title=f"Yes — update ALL {len(pol_map)} entries to '{chosen_pol}'",
                    value="all",
                ),
            ],
            default="no",
            instruction="(Use arrow keys, Esc to skip)",
            use_jk_keys=False,
            escape_value="no",
        )
        if apply_existing == "exclude_mcp":
            commands.cmd_policy_all(str(chosen_pol), exclude_mcp=True, yes=True)
        elif apply_existing == "all":
            commands.cmd_policy_all(str(chosen_pol), exclude_mcp=False, yes=True)


def _run_interactive_access_menu(cmd_name: str) -> None:
    """Top-level interactive ``passkey access`` / ``passkey lease`` menu."""
    require_interactive(
        f"passkey {cmd_name}",
        human_command="passkey access",
        alternative="passkey access list --json",
    )

    active = list_leases()
    _print_active_access_list(active, compact_header=True)

    revoke_label = (
        f"Revoke access          ({len(active)} active)"
        if active
        else "Revoke access          (none active)"
    )
    choices = [
        questionary.Choice(
            title="Grant access           (temporary pass — e.g. 'd' for 8h day pass)",
            value="grant",
            shortcut_key="g",
        ),
        questionary.Choice(
            title="List access            (show active passes & expiry times)",
            value="list",
            shortcut_key="l",
        ),
        questionary.Choice(
            title=revoke_label,
            value="revoke",
            shortcut_key="r",
        ),
        questionary.Choice(
            title="Change default policy  (session / allow / prompt)",
            value="policy",
            shortcut_key="p",
        ),
        questionary.Choice(
            title="Exit                   (Esc)",
            value=_BACK_SENTINEL,
            shortcut_key="q",
        ),
    ]

    action = ask_select(
        "Access Menu — What would you like to do?",
        choices=choices,
        instruction="(Use arrow keys or shortcut key + Enter, Esc to exit)",
        use_shortcuts=True,
        use_jk_keys=False,
        escape_value=_BACK_SENTINEL,
    )
    if action is None or action is _BACK_SENTINEL:
        return

    if action == "grant":
        _interactive_grant_flow()
    elif action == "list":
        _print_active_access_list(list_leases(), compact_header=False)
    elif action == "revoke":
        _interactive_revoke_flow()
    elif action == "policy":
        _interactive_default_policy_flow()


def _resolve_access_entry(entry_query: str) -> tuple[str, str | None]:
    """Resolve an exact or fuzzy entry name for ``passkey access <entry>`` without secret Keychain reads."""
    pol_map = _effective_policies_map()
    if entry_query in pol_map:
        return entry_query, pol_map[entry_query]

    meta = get_entry_meta(entry_query)
    if meta is not None:
        return meta.name, pol_map.get(meta.name, meta.policy)

    if can_prompt_interactively():
        chosen = select_entry(
            f"Multiple or fuzzy matches for '{entry_query}' — select entry",
            filter_prefix=entry_query,
            allow_empty=False,
            recent_first=True,
        )
        if chosen:
            return chosen, pol_map.get(chosen)

    raise PasskeyError(
        f"Entry '{entry_query}' not found. Run 'passkey list' to view saved entries.",
        error_code="ENTRY_NOT_FOUND",
        entry=entry_query,
        remediation_command="passkey list --json",
    )


def handle_access_command(command_name: str, args, *, json_out: bool) -> None:
    """Unified dispatcher for ``passkey access`` and ``passkey lease``."""
    target: str | None = getattr(args, "target", None)
    extra: list[str] = list(getattr(args, "extra", None) or [])
    ttl_flag: str | None = getattr(args, "ttl", None)
    max_uses: int | None = getattr(args, "max_uses", None)
    all_flag: bool = bool(getattr(args, "all_entries", False))
    exclude_mcp: bool = bool(getattr(args, "exclude_mcp", False))

    # 1. `passkey access list` / `passkey lease list`
    if target == "list":
        if extra or all_flag or exclude_mcp or ttl_flag is not None or max_uses is not None:
            raise PasskeyError(
                f"Usage: passkey {command_name} list [--json]",
                error_code="INVALID_USAGE",
            )
        active = list_leases()
        if json_out:
            print(json.dumps(active, indent=2))
        else:
            _print_active_access_list(active, compact_header=False)
        return

    # 2. `passkey access revoke [entry] [--all]` / `passkey lease revoke [entry] [--all]`
    if target == "revoke":
        if len(extra) > 1:
            raise PasskeyError(
                f"Usage: passkey {command_name} revoke [<entry> | --all]",
                error_code="INVALID_USAGE",
            )
        entry_arg = extra[0] if extra else None
        if entry_arg and all_flag:
            raise PasskeyError(
                f"Cannot specify both '<entry>' and '--all' in 'passkey {command_name} revoke'.",
                error_code="INVALID_USAGE",
            )
        rem_cmd = (
            f"passkey access revoke {entry_arg}"
            if entry_arg
            else ("passkey access revoke --all" if all_flag else "passkey access revoke")
        )
        ensure_human_lease_mutation(rem_cmd, entry_name=entry_arg)

        if not entry_arg and not all_flag:
            if can_prompt_interactively() and not json_out:
                _interactive_revoke_flow()
                return
            raise PasskeyError(
                "Specify an entry name or pass --all to revoke access.",
                error_code="INVALID_USAGE",
                remediation_command="passkey access revoke --all",
            )

        revoked = revoke_lease(entry_arg, revoke_all=all_flag)
        if json_out:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "entry": entry_arg,
                        "all": all_flag,
                        "revoked_count": revoked,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Revoked {revoked} access pass(es)")
        return

    # 3. Bare `passkey access` / `passkey lease` (with no flags/args) -> Interactive Access Menu!
    if target is None and not extra and not all_flag:
        if ttl_flag is not None or max_uses is not None or exclude_mcp:
            raise PasskeyError(
                f"Specify an entry name or '--all' with duration flags: "
                f"passkey {command_name} <entry> --ttl d  or  passkey {command_name} --all --ttl d",
                error_code="INVALID_USAGE",
            )
        _run_interactive_access_menu(command_name)
        return

    # 4. Grant flows:
    #    - `passkey access grant [entry] [ttl] [--ttl ...] [--all] [--exclude-mcp]`
    #    - `passkey access <entry> [ttl] [--ttl ...]`
    #    - `passkey access --all [ttl] [--ttl ...] [--exclude-mcp]`
    explicit_grant_subcmd = target == "grant"
    tokens = extra if explicit_grant_subcmd else ([target, *extra] if target is not None else extra)

    if all_flag:
        if len(tokens) > 1:
            raise PasskeyError(
                f"Usage: passkey {command_name} [grant] --all [<ttl>] [--ttl <ttl>] [--exclude-mcp]",
                error_code="INVALID_USAGE",
            )
        pos_ttl = tokens[0] if tokens else None
        if pos_ttl is not None and ttl_flag is not None:
            raise PasskeyError(
                "Specify duration either positionally or via '--ttl', not both.",
                error_code="INVALID_USAGE",
            )
        effective_ttl = ttl_flag or pos_ttl
        excl_suffix = " --exclude-mcp" if exclude_mcp else ""
        ensure_human_lease_mutation(
            f"passkey access --all {effective_ttl or 'd'}{excl_suffix}"
        )

        if effective_ttl is None:
            if can_prompt_interactively() and not json_out and command_name == "access":
                pol_map = _effective_policies_map()
                prot_n = sum(1 for p in pol_map.values() if p in ("session", "prompt"))
                dur = _prompt_duration_menu(f"all {prot_n or len(pol_map)} protected entries")
                if dur is None:
                    return
                effective_ttl, prompted_uses = dur
                if max_uses is None:
                    max_uses = prompted_uses
            else:
                effective_ttl = "15m"

        res = grant_leases_bulk(
            ttl=effective_ttl,
            max_uses=max_uses,
            exclude_mcp=exclude_mcp,
            require_biometric=True,
            enforce_human=True,
        )
        if json_out:
            print(json.dumps(res, indent=2))
        else:
            _print_bulk_grant_confirmation(res)
        return

    if exclude_mcp:
        raise PasskeyError(
            "'--exclude-mcp' requires '--all'.",
            error_code="INVALID_USAGE",
        )

    if not tokens:
        # `passkey access grant` with no entry and no --all
        ensure_human_lease_mutation("passkey access")
        if can_prompt_interactively() and not json_out and ttl_flag is None and max_uses is None:
            _interactive_grant_flow()
            return
        if not can_prompt_interactively():
            raise InteractiveRequiredError(
                f"'passkey {command_name} grant' without an entry requires an interactive terminal.",
                error_code="INTERACTIVE_REQUIRED",
                remediation_command="passkey access <entry> d",
            )
        chosen = select_entry("Grant access to which entry?", allow_empty=True, recent_first=True)
        if chosen is None:
            return
        tokens = [chosen]

    if len(tokens) > 2:
        raise PasskeyError(
            f"Usage: passkey {command_name} [grant] <entry> [<ttl>] [--ttl <ttl>] [--max-uses <N>]",
            error_code="INVALID_USAGE",
        )

    raw_entry = tokens[0]
    pos_ttl = tokens[1] if len(tokens) == 2 else None
    if pos_ttl is not None and ttl_flag is not None:
        raise PasskeyError(
            "Specify duration either positionally or via '--ttl', not both.",
            error_code="INVALID_USAGE",
        )

    effective_ttl = ttl_flag or pos_ttl
    ensure_human_lease_mutation(
        f"passkey access {raw_entry} {effective_ttl or 'd'}",
        entry_name=raw_entry,
    )

    resolved_name, current_pol = _resolve_access_entry(raw_entry)

    if effective_ttl is None:
        # Preserve headless/legacy default '15m' on explicit `passkey lease grant <entry>`;
        # on `passkey access <entry>` (or interactive `access grant <entry>`), prompt 'How long?'!
        if command_name == "access" and can_prompt_interactively() and not json_out:
            dur = _prompt_duration_menu(f"'{resolved_name}'")
            if dur is None:
                return
            effective_ttl, prompted_uses = dur
            if max_uses is None:
                max_uses = prompted_uses
        else:
            effective_ttl = "15m"

    rec = grant_lease(
        resolved_name,
        ttl=effective_ttl,
        max_uses=max_uses,
        require_biometric=True,
    )
    if json_out:
        print(json.dumps(rec, indent=2))
    else:
        _print_grant_confirmation(rec, current_policy=current_pol)
