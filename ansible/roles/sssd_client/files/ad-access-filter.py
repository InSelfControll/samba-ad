#!/usr/bin/env python3
"""Render SSSD's `ad_access_filter` from the access policy's login groups.

With `access_provider = ad`, SSSD decides login access with an LDAP filter
instead of group *names*. The filter below allows the direct and nested
members (LDAP_MATCHING_RULE_IN_CHAIN, OID 1.2.840.113556.1.4.1941) of every
login group:

    (|(memberOf:1.2.840.113556.1.4.1941:=<group DN>)(memberOf:...:=<group DN>))

A filter needs the groups' distinguished names, which change when a group is
moved to another OU or renamed. So the DNs are resolved on the client, from
AD, every time this tool runs: by the Ansible role on every play, and by
`ad-access-filter.timer` between plays (docs/linux-clients.md#access-provider).
The lookup authenticates as the machine itself (`kinit -k` with the host
keytab into a private credential cache, then `ldapsearch -Y GSSAPI`): no
password anywhere, nothing secret in any argv.

Fail-closed rules:
  * a login group that does not exist in AD, or that is a distribution list
    (no security SID; never in a Kerberos ticket) -> error, nothing written;
  * an empty group list or an empty filter is never written: with the ad
    provider an empty filter would let every AD account log in;
  * on any failure an existing filter file is left as it is (stale DNs deny,
    they never allow).

Sub-commands (all exit 0 on success):
  resolve  [opts] GROUP...          print JSON {filter, groups: {name: {dn, group_type}}}
  write    --path FILE [opts] GROUP...
                                    resolve, render the sssd.conf snippet (or an
                                    environment file with --format env), write
                                    it only when its content differs; print
                                    "changed" or "unchanged"; --check: report only
  refresh  --path FILE [--restart]  re-resolve the groups recorded in FILE's
                                    header and rewrite it when a DN changed;
                                    --restart: `systemctl try-restart sssd`
                                    afterwards (used by the timer)
Exit codes: 2 usage, 3 group missing in AD, 4 not a security group,
5 Kerberos/LDAP failure, 6 the file is unusable (refresh), 7 validation failed.
Python >= 3.6, standard library only; needs kinit, klist, ldapsearch (with the
GSSAPI SASL plugin) and, as a fallback for the DC list, adcli.
"""
import argparse
import configparser
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

CHAIN_RULE = "1.2.840.113556.1.4.1941"
GROUP_TYPE_SECURITY = 0x80000000
HEADER_GROUPS = "# login_groups:"
SSSD_CONF = "/etc/sssd/sssd.conf"
KEYTAB = "/etc/krb5.keytab"

EX_USAGE, EX_MISSING, EX_NOT_SECURITY, EX_LOOKUP, EX_FILE, EX_VALIDATE = 2, 3, 4, 5, 6, 7


class ToolError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def log(msg):
    sys.stderr.write("ad-access-filter: %s\n" % msg)


def run(argv, env=None, stdin=None, timeout=60):
    """Run argv (never a shell); return (rc, stdout, stderr) as text."""
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, stdin=stdin, timeout=timeout)
    except FileNotFoundError:
        raise ToolError(EX_LOOKUP, "%s: command not found" % argv[0])
    except subprocess.TimeoutExpired:
        raise ToolError(EX_LOOKUP, "%s: timed out after %ss" % (argv[0], timeout))
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


# ------------------------------------------------------------- LDAP escaping --

def escape_filter_value(s):
    """RFC 4515 escaping of an assertion value (the DN goes into the filter verbatim otherwise)."""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\5c")
        elif ch == "*":
            out.append("\\2a")
        elif ch == "(":
            out.append("\\28")
        elif ch == ")":
            out.append("\\29")
        elif ch == "\0":
            out.append("\\00")
        else:
            out.append(ch)
    return "".join(out)


def render_filter(dns):
    parts = ["(memberOf:%s:=%s)" % (CHAIN_RULE, escape_filter_value(dn)) for dn in dns]
    if not parts:
        raise ToolError(EX_USAGE, "refusing to render an empty filter")
    return parts[0] if len(parts) == 1 else "(|%s)" % "".join(parts)


def ad_access_filter_value(domain, dns):
    """The sssd.conf value. SSSD reads an optional `DOM:<domain>:` / `FOREST:<forest>:`
    prefix by cutting at the first colon, so a bare filter that contains the
    matching-rule OID (`memberOf:1.2.840.113556.1.4.1941:=`) is rejected as an
    unknown keyword and SSSD then denies everyone ("No filter set"). With the
    DOM prefix the remainder is taken verbatim."""
    return "DOM:%s:%s" % (domain, render_filter(dns))


# ------------------------------------------------------------- configuration --

def read_sssd_conf(path=SSSD_CONF):
    """domain, realm, servers from the installed sssd.conf ([domain/x])."""
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        with open(path, encoding="utf-8") as f:
            cp.read_file(f)
    except OSError as e:
        raise ToolError(EX_FILE, "%s: %s" % (path, e))
    for section in cp.sections():
        if section.startswith("domain/"):
            domain = cp.get(section, "ad_domain", fallback=section[len("domain/"):]).strip()
            realm = cp.get(section, "krb5_realm", fallback=domain.upper()).strip()
            servers = [s.strip() for s in cp.get(section, "ad_server", fallback="").split(",")]
            servers = [s for s in servers if s and s != "_srv_"]
            return domain, realm, servers
    raise ToolError(EX_FILE, "%s: no [domain/...] section" % path)


def base_dn_of(domain):
    return ",".join("DC=%s" % p for p in domain.split(".") if p)


def servers_from_adcli(domain):
    rc, out, err = run(["adcli", "info", "--domain=%s" % domain], timeout=30)
    if rc != 0:
        raise ToolError(EX_LOOKUP, "adcli info %s failed: %s" % (domain, err.strip() or out.strip()))
    m = re.search(r"^domain-controllers = (.*)$", out, re.M)
    servers = sorted(set(m.group(1).lower().split())) if m else []
    if not servers:
        raise ToolError(EX_LOOKUP, "adcli info %s listed no domain controllers" % domain)
    return servers


def host_principal(realm, keytab=KEYTAB):
    """The machine account principal (HOST$@REALM) found in the keytab."""
    rc, out, err = run(["klist", "-k", keytab])
    if rc != 0:
        raise ToolError(EX_LOOKUP, "klist -k %s failed: %s" % (keytab, err.strip() or out.strip()))
    suffix = "$@" + realm.upper()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].endswith(suffix):
            return parts[-1]
    raise ToolError(EX_LOOKUP, "no %s principal in %s (is the host joined?)" % (suffix, keytab))


# ---------------------------------------------------------------- resolving --

def parse_ldif(text):
    """Minimal LDIF: list of dicts {attr: [values]}; `attr::` values are base64."""
    import base64
    entries, cur = [], {}
    for raw in text.splitlines():
        if not raw.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if raw.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9;.-]+)(::?) ?(.*)$", raw)
        if not m:
            continue
        attr, sep, val = m.group(1), m.group(2), m.group(3)
        if sep == "::":
            val = base64.b64decode(val).decode("utf-8", "replace")
        cur.setdefault(attr, []).append(val)
    if cur:
        entries.append(cur)
    return entries


def ldap_search(server, base, filt, attrs, env):
    argv = ["ldapsearch", "-LLL", "-Q", "-N", "-Y", "GSSAPI", "-o", "ldif-wrap=no", "-o", "nettimeout=5",
            "-l", "15", "-H", "ldap://%s" % server, "-b", base, "-s", "sub", filt] + attrs
    rc, out, err = run(argv, env=env, timeout=45)
    if rc != 0:
        raise ToolError(EX_LOOKUP, "ldapsearch against %s failed (rc %d): %s" % (server, rc, err.strip() or out.strip()))
    return parse_ldif(out)


def resolve(groups, domain, realm, servers, base, keytab=KEYTAB):
    """-> {name: {"dn": ..., "group_type": int}} for every requested group, or raise."""
    groups = [g for g in groups if g]
    if not groups:
        raise ToolError(EX_USAGE, "no login groups given; refusing to render an empty filter")
    for g in groups:
        if not re.match(r"^[a-z_][a-z0-9_.-]{0,63}$", g):
            raise ToolError(EX_USAGE, "invalid group name %r" % g)
    if not servers:
        servers = servers_from_adcli(domain)
    principal = host_principal(realm, keytab)
    tmp = tempfile.mkdtemp(prefix="ad-access-filter.")
    try:
        env = dict(os.environ)
        env["KRB5CCNAME"] = "FILE:" + os.path.join(tmp, "ccache")
        env.pop("KRB5_CLIENT_KTNAME", None)
        rc, out, err = run(["kinit", "-k", "-t", keytab, principal], env=env, timeout=30)
        if rc != 0:
            raise ToolError(EX_LOOKUP, "kinit -k %s failed: %s" % (principal, err.strip() or out.strip()))
        filt = "(&(objectClass=group)(|%s))" % "".join(
            "(sAMAccountName=%s)" % escape_filter_value(g) for g in groups)
        errors = []
        entries = None
        for server in servers:
            try:
                entries = ldap_search(server, base, filt, ["sAMAccountName", "groupType"], env)
                break
            except ToolError as e:
                errors.append(str(e))
        if entries is None:
            raise ToolError(EX_LOOKUP, "no domain controller answered: " + " | ".join(errors))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    found = {}
    for e in entries:
        names = e.get("sAMAccountName") or []
        dns = e.get("dn") or []
        if not names or not dns:
            continue
        name = names[0]
        try:
            gt = int((e.get("groupType") or ["0"])[0]) & 0xFFFFFFFF
        except ValueError:
            gt = 0
        found[name.lower()] = {"dn": dns[0], "group_type": gt}
    result = {}
    for g in groups:
        info = found.get(g.lower())
        if info is None:
            raise ToolError(EX_MISSING, "login group %r does not exist in AD (searched %s on %s)" % (g, base, ", ".join(servers)))
        if not info["group_type"] & GROUP_TYPE_SECURITY:
            raise ToolError(EX_NOT_SECURITY, "login group %r is a distribution list (groupType 0x%x), not a security group: it can never grant login" % (g, info["group_type"]))
        result[g] = info
    return result


# ---------------------------------------------------------------- rendering --

def render_snippet(domain, groups, resolved, fmt):
    dns = [resolved[g]["dn"] for g in groups]
    if fmt == "env":
        # environment file (NixOS: substituted into sssd.conf by the sssd unit)
        lines = ["# Written by ad-access-filter from the access policy's login groups; do not edit.",
                 "%s %s" % (HEADER_GROUPS, " ".join(groups))]
        lines += ["# %s = %s" % (g, resolved[g]["dn"]) for g in groups]
        # systemd EnvironmentFile= processes backslash escapes: double them
        lines.append("AD_ACCESS_FILTER=%s" % ad_access_filter_value(domain, dns).replace("\\", "\\\\"))
        return "\n".join(lines) + "\n"
    lines = ["# Managed by Ansible (role sssd_client), written by ad-access-filter. Do not edit:",
             "# regenerated from access_policy login_groups by every role run and by",
             "# ad-access-filter.timer (docs/linux-clients.md#access-provider).",
             "%s %s" % (HEADER_GROUPS, " ".join(groups)),
             "[domain/%s]" % domain,
             "# Direct and nested members (LDAP_MATCHING_RULE_IN_CHAIN) of these groups may log in:"]
    lines += ["#   %s = %s" % (g, resolved[g]["dn"]) for g in groups]
    lines.append("ad_access_filter = %s" % ad_access_filter_value(domain, dns))
    return "\n".join(lines) + "\n"


def read_header_groups(path):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith(HEADER_GROUPS):
                    return line[len(HEADER_GROUPS):].split()
    except OSError as e:
        raise ToolError(EX_FILE, "%s: %s" % (path, e))
    raise ToolError(EX_FILE, "%s has no '%s' header" % (path, HEADER_GROUPS))


def current_content(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ToolError(EX_FILE, "%s: %s" % (path, e))


def sssctl_validates(candidate_path, content):
    """Validate the main sssd.conf together with conf.d where the candidate
    replaces the installed file (only where sssctl can check arbitrary files)."""
    if shutil.which("sssctl") is None or not os.path.exists(SSSD_CONF):
        return True, "sssctl unavailable or no sssd.conf yet: not validated"
    rc, out, _ = run(["sssctl", "config-check", "--help"])
    if "-c," not in out:
        return True, "this sssctl cannot check a non-installed file: not validated"
    conf_dir = os.path.dirname(candidate_path)
    tmp = tempfile.mkdtemp(prefix="ad-access-filter.")
    try:
        os.chmod(tmp, 0o700)
        if os.path.isdir(conf_dir):
            for name in os.listdir(conf_dir):
                if name.endswith(".conf") and os.path.join(conf_dir, name) != candidate_path:
                    shutil.copy2(os.path.join(conf_dir, name), os.path.join(tmp, name))
        cand = os.path.join(tmp, os.path.basename(candidate_path))
        with open(cand, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(cand, 0o600)
        rc, out, err = run(["sssctl", "config-check", "-c", SSSD_CONF, "-s", tmp])
        return rc == 0, (out + err).strip()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def write_atomic(path, content, mode, group):
    import grp
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".ad-access-filter.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        gid = grp.getgrnam(group).gr_gid if group else 0
        os.chown(tmp, 0, gid)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def do_write(path, domain, realm, servers, base, groups, fmt, mode, group, check, validate,
             keep_on_failure=False):
    try:
        resolved = resolve(groups, domain, realm, servers, base)
    except ToolError as e:
        # A DC that cannot be reached right now (boot, outage) must not take
        # the existing filter away: stale DNs deny, they never allow.
        if keep_on_failure and e.code == EX_LOOKUP and current_content(path) is not None:
            log("%s; keeping the existing %s" % (e, path))
            print("unchanged")
            return False
        raise
    content = render_snippet(domain, groups, resolved, fmt)
    if "AD_ACCESS_FILTER=\n" in content or "ad_access_filter = \n" in content:
        raise ToolError(EX_USAGE, "internal error: empty filter")
    old = current_content(path)
    if old == content:
        print("unchanged")
        return False
    if validate and fmt == "sssd":
        ok, msg = sssctl_validates(path, content)
        if not ok:
            raise ToolError(EX_VALIDATE, "sssctl config-check rejected the new filter; %s left unchanged: %s" % (path, msg))
    if check:
        print("changed")
        return True
    write_atomic(path, content, mode, group)
    log("%s written for %s" % (path, ", ".join("%s=%s" % (g, resolved[g]["dn"]) for g in groups)))
    print("changed")
    return True


def restart_sssd():
    rc, out, err = run(["systemctl", "try-restart", "sssd.service"], timeout=120)
    if rc != 0:
        raise ToolError(EX_LOOKUP, "sssd restart failed: %s" % (err.strip() or out.strip()))
    log("sssd restarted with the new group DNs")


# ------------------------------------------------------------------- main --

def add_lookup_opts(p):
    p.add_argument("--domain", help="AD DNS domain (default: ad_domain from sssd.conf)")
    p.add_argument("--realm", help="Kerberos realm (default: krb5_realm from sssd.conf, else the domain upper-cased)")
    p.add_argument("--base", help="search base (default: DC=... from the domain)")
    p.add_argument("--server", action="append", default=[],
                   help="DC to query, in order (default: ad_server from sssd.conf, then adcli info)")
    p.add_argument("--keytab", default=KEYTAB)


def lookup_params(a, need_conf):
    domain, realm, servers = None, None, []
    if need_conf or not (a.domain and a.realm):
        try:
            domain, realm, servers = read_sssd_conf()
        except ToolError:
            if need_conf or not a.domain:
                raise
    domain = a.domain or domain
    realm = a.realm or realm or domain.upper()
    servers = a.server or servers
    base = a.base or base_dn_of(domain)
    return domain, realm, servers, base


def main(argv):
    ap = argparse.ArgumentParser(prog="ad-access-filter", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("resolve", help="resolve login groups to DNs and print the filter as JSON")
    add_lookup_opts(p)
    p.add_argument("groups", nargs="+")
    p = sub.add_parser("write", help="render and install the filter file when it changed")
    add_lookup_opts(p)
    p.add_argument("--path", required=True)
    p.add_argument("--format", choices=["sssd", "env"], default="sssd")
    p.add_argument("--mode", default="0600", help="file mode, octal (default 0600)")
    p.add_argument("--group", default="root", help="file group (default root)")
    p.add_argument("--check", action="store_true", help="report changed/unchanged, write nothing")
    p.add_argument("--no-validate", action="store_true", help="skip sssctl config-check of the candidate")
    p.add_argument("--keep-on-failure", action="store_true",
                   help="when no DC answers and the file exists, keep it and exit 0")
    p.add_argument("--restart", action="store_true", help="systemctl try-restart sssd after a change")
    p.add_argument("groups", nargs="+")
    p = sub.add_parser("refresh", help="re-resolve the groups recorded in the file; rewrite when a DN changed")
    add_lookup_opts(p)
    p.add_argument("--path", required=True)
    p.add_argument("--format", choices=["sssd", "env"], default="sssd")
    p.add_argument("--mode", default=None, help="file mode (default: keep the current one)")
    p.add_argument("--group", default=None, help="file group (default: keep the current one)")
    p.add_argument("--restart", action="store_true", help="systemctl try-restart sssd after a change")
    p.add_argument("--keep-on-failure", action="store_true",
                   help="when no DC answers, keep the file and exit 0 (default: exit 5)")
    a = ap.parse_args(argv)
    if a.cmd is None:
        ap.print_help()
        return EX_USAGE
    try:
        if a.cmd == "resolve":
            domain, realm, servers, base = lookup_params(a, need_conf=False)
            resolved = resolve(a.groups, domain, realm, servers, base, a.keytab)
            print(json.dumps({"domain": domain, "base": base, "servers": servers,
                              "groups": resolved,
                              "filter": render_filter([resolved[g]["dn"] for g in a.groups]),
                              "ad_access_filter": ad_access_filter_value(domain, [resolved[g]["dn"] for g in a.groups])},
                             indent=2, sort_keys=True))
            return 0
        if a.cmd == "write":
            domain, realm, servers, base = lookup_params(a, need_conf=False)
            changed = do_write(a.path, domain, realm, servers, base, a.groups, a.format,
                               int(a.mode, 8), a.group, a.check, not a.no_validate,
                               a.keep_on_failure)
            if changed and a.restart and not a.check:
                restart_sssd()
            return 0
        if a.cmd == "refresh":
            groups = read_header_groups(a.path)
            domain, realm, servers, base = lookup_params(a, need_conf=(a.format == "sssd"))
            st = os.stat(a.path)
            import grp
            mode = int(a.mode, 8) if a.mode else (st.st_mode & 0o777)
            group = a.group or grp.getgrgid(st.st_gid).gr_name
            changed = do_write(a.path, domain, realm, servers, base, groups, a.format,
                               mode, group, False, True, a.keep_on_failure)
            if changed and a.restart:
                restart_sssd()
            return 0
    except ToolError as e:
        log(str(e))
        return e.code
    return EX_USAGE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
