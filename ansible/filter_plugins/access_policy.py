"""Derive a host's effective Linux access policy from the single data model.

    {{ access_policy | effective_access_policy(group_names) }}

returns {"login_groups": [...], "sudo": [...], "directories": [...]}.
Conflicting definitions (same directory path defined differently by two
inventory groups, or a recursive request) are errors, so each rule has
exactly one source.
"""
import re

from ansible.errors import AnsibleFilterError

GROUP_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
PERM_RE = re.compile(r"^[rwxX-]{1,3}$")
FORBIDDEN_DIR_KEYS = {"recurse", "recursive"}


def _check_group(name, where):
    if not isinstance(name, str) or not GROUP_RE.match(name):
        raise AnsibleFilterError(f"access_policy: invalid group name {name!r} in {where}")


def effective_access_policy(policy, group_names):
    if not isinstance(policy, dict):
        raise AnsibleFilterError("access_policy must be a mapping of inventory group -> rules")
    active = [g for g in policy if g in set(group_names) | {"all"}]
    login, sudo, dirs = [], [], {}
    for g in active:
        rules = policy[g] or {}
        unknown = set(rules) - {"login_groups", "sudo", "directories"}
        if unknown:
            raise AnsibleFilterError(f"access_policy.{g}: unknown keys {sorted(unknown)}")
        for lg in rules.get("login_groups", []):
            _check_group(lg, f"access_policy.{g}.login_groups")
            if lg not in login:
                login.append(lg)
        for i, r in enumerate(rules.get("sudo", [])):
            where = f"access_policy.{g}.sudo[{i}]"
            _check_group(r.get("group"), where)
            cmds = r.get("commands")
            if not cmds or not isinstance(cmds, list):
                raise AnsibleFilterError(f"{where}: commands must be a non-empty list")
            for c in cmds:
                if c != "ALL" and not str(c).startswith("/"):
                    raise AnsibleFilterError(f"{where}: command {c!r} must be ALL or an absolute path")
                if any(ch in str(c) for ch in "\n\\"):
                    raise AnsibleFilterError(f"{where}: command {c!r} contains forbidden characters")
            runas = r.get("runas", "root")
            if not re.match(r"^[A-Za-z0-9_.-]+$", str(runas)):
                raise AnsibleFilterError(f"{where}: invalid runas {runas!r}")
            sudo.append({"group": r["group"], "runas": runas, "nopasswd": bool(r.get("nopasswd", False)),
                         "commands": cmds, "source": g})
        for i, d in enumerate(rules.get("directories", [])):
            where = f"access_policy.{g}.directories[{i}]"
            if FORBIDDEN_DIR_KEYS & set(d):
                raise AnsibleFilterError(f"{where}: recursive changes are not allowed here; "
                                         "use a reviewed migration map (docs/migration-runbook.md)")
            path = d.get("path", "")
            if not path.startswith("/") or path.rstrip("/") in ("", "/etc", "/usr", "/var", "/home", "/root"):
                raise AnsibleFilterError(f"{where}: refusing to manage path {path!r}")
            _check_group(d.get("group"), where)
            for e in d.get("acl", []):
                _check_group(e.get("group"), where)
                if not PERM_RE.match(str(e.get("perms", ""))):
                    raise AnsibleFilterError(f"{where}: invalid perms {e.get('perms')!r}")
            norm = {"path": path.rstrip("/"), "owner": d.get("owner", "root"), "group": d["group"],
                    "mode": str(d.get("mode", "2770")), "acl": d.get("acl", []),
                    "default_acl": d.get("default_acl", True)}
            prev = dirs.get(norm["path"])
            if prev is not None and {k: v for k, v in prev.items() if k != "source"} != norm:
                raise AnsibleFilterError(f"{where}: {path} already defined differently by access_policy.{prev['source']}")
            norm["source"] = g
            dirs[norm["path"]] = norm
    return {"login_groups": login, "sudo": sudo, "directories": list(dirs.values())}


class FilterModule:
    def filters(self):
        return {"effective_access_policy": effective_access_policy}
