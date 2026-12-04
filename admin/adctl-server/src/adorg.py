# Organizational units, object moves, GPO links and distribution lists for
# adctl-server. Runs inside the DC container as
# `podman exec -i -e ADORG_CMD=... <dc> python3 -c <this file>`. Every argument
# arrives through the environment (never argv, never a shell); DNs are
# relative to the domain, already validated and RFC 4514-escaped by
# adctl-core::dn, and are validated again here by ldb. Output: one JSON
# document on stdout; errors: a one-line message on stderr, exit 1.
#
#   list
#   ou_create    ADORG_DN [ADORG_DESCRIPTION] [ADORG_DELEGATE=acct,acct] [ADORG_TEAM] [ADORG_MANAGER]
#   ou_move      ADORG_DN ADORG_NEW            (rename and/or re-parent)
#   ou_describe  ADORG_DN ADORG_DESCRIPTION
#   ou_delete    ADORG_DN                      (only when empty and unprotected)
#   delegate     ADORG_DN ADORG_ACCOUNT        (create-computer delegation)
#   move_objects ADORG_KIND ADORG_NAMES(\n-separated) ADORG_DN
#   gplink_set   ADORG_DN ADORG_GPLINK         (ADORG_DN empty = domain root)
#   group_create ADORG_NAME ADORG_SCOPE ADORG_MAIL [ADORG_DESCRIPTION] [ADORG_MANAGER] [ADORG_OU]
#   group_convert ADORG_NAME ADORG_KIND [ADORG_MAIL]
#   group_delete ADORG_NAME [ADORG_FORCE=1]
#   contact_create ADORG_NAME ADORG_MAIL [ADORG_DISPLAY] [ADORG_DESCRIPTION] [ADORG_OU]
#   contact_delete ADORG_NAME                  (memberships are removed with it)
#   contact_member ADORG_NAME(list) ADORG_MEMBER(contact) ADORG_OP=add|remove
import json
import os
import re
import sys

import ldb
from samba.auth import system_session
from samba.dcerpc import security
from samba.dsdb import UF_SERVER_TRUST_ACCOUNT
from samba.ndr import ndr_pack, ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
BASE = str(db.domain_dn())
DOMAIN = db.domain_dns_name().lower()
DSID = security.dom_sid(db.get_domain_sid())
COMPUTER_GUID = "bf967a86-0de6-11d0-a285-00aa003049e2"
GT_SECURITY = 0x80000000
GT_BUILTIN = 0x1
GT_GLOBAL = 0x2
GT_LOCAL = 0x4
GT_UNIVERSAL = 0x8
TEAM_PREFIX = "adctl-team:"
ENV = os.environ.get


def die(msg):
    sys.stderr.write(str(msg).replace("\n", " ") + "\n")
    sys.exit(1)


def s(m, a, d=""):
    return str(m[a][0]) if a in m else d


def classes(m):
    return {str(c).lower() for c in m.get("objectClass", [])}


def full(rel):
    """Relative DN (may be empty = domain root) -> validated ldb.Dn."""
    rel = (rel or "").strip()
    dn = ldb.Dn(db, (rel + "," + BASE) if rel else BASE)
    if not dn.validate():
        die("invalid DN %r" % rel)
    n = len(dn) - len(ldb.Dn(db, BASE))
    for i in range(n):
        if dn.get_component_name(i).upper() not in ("OU", "CN"):
            die("invalid DN %r: only OU= and CN= components are allowed" % rel)
    return dn


def rel_of(dn):
    d = str(dn)
    if d.lower() == BASE.lower():
        return ""
    if d.lower().endswith("," + BASE.lower()):
        return d[: -len(BASE) - 1]
    return d


def get(dn, attrs):
    try:
        res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=attrs)
    except ldb.LdbError as e:
        if e.args[0] == ldb.ERR_NO_SUCH_OBJECT:
            return None
        raise
    return res[0] if res else None


def sddl_of(dn):
    cur = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=["sd_flags:1:4"])[0]
    return ndr_unpack(security.descriptor, cur["nTSecurityDescriptor"][0]).as_sddl(DSID)


def dacl_aces(sddl):
    if "D:" not in sddl:
        return []
    return re.findall(r"\(([^()]*)\)", sddl[sddl.index("D:"):].split("S:")[0])


def is_protected(aces):
    """"Protect object from accidental deletion" = deny Everyone DELETE + DELETE_TREE."""
    for a in aces:
        f = a.split(";")
        if len(f) == 6 and f[0] == "D" and f[5] == "WD":
            rights = {f[2][i:i + 2] for i in range(0, len(f[2]), 2)}
            if "SD" in rights and "DT" in rights:
                return True
    return False


_sid_names = {}


def sid_name(sid):
    if sid not in _sid_names:
        try:
            full_sid = sid if sid.startswith("S-1-") else None
            res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(objectSid=%s)" % sid,
                            attrs=["sAMAccountName"]) if full_sid else []
            _sid_names[sid] = s(res[0], "sAMAccountName", sid) if res else sid
        except ldb.LdbError:
            _sid_names[sid] = sid
    return _sid_names[sid]


def join_delegations(aces):
    out = []
    for a in aces:
        f = a.split(";")
        if len(f) == 6 and f[0] == "OA" and f[3].lower() == COMPUTER_GUID and "CC" in f[2] and f[5].startswith("S-1-"):
            n = sid_name(f[5])
            if n not in out:
                out.append(n)
    return out


def container_info(m, top_level):
    cls = classes(m)
    is_ou = "organizationalunit" in cls
    rel = rel_of(m.dn)
    name = s(m, "ou") if is_ou else s(m, "cn", s(m, "name"))
    critical = s(m, "isCriticalSystemObject", "FALSE").upper() == "TRUE"
    try:
        aces = dacl_aces(sddl_of(m.dn))
    except Exception:
        aces = []
    admin_desc = s(m, "adminDescription")
    counts = {"users": 0, "groups": 0, "computers": 0, "ous": 0, "other": 0}
    return {
        "rel": rel,
        "name": name or rel,
        "kind": "ou" if is_ou else "container",
        "description": s(m, "description"),
        "system": critical or not is_ou,
        "protected": is_protected(aces),
        "counts": counts,
        "gplink": s(m, "gPLink"),
        "block_inheritance": s(m, "gPOptions", "0") == "1",
        "join_delegations": join_delegations(aces) if is_ou else [],
        "team": admin_desc[len(TEAM_PREFIX):] if admin_desc.startswith(TEAM_PREFIX) else None,
        "managed_by": account_of(s(m, "managedBy")),
        "usable": (is_ou and not critical) or (top_level and rel.lower() in ("cn=users", "cn=computers")),
    }


C_ATTRS = ["objectClass", "ou", "cn", "name", "description", "isCriticalSystemObject", "gPLink", "gPOptions",
           "adminDescription", "managedBy"]


def account_of(dn):
    if not dn:
        return ""
    m = get(dn, ["sAMAccountName"])
    return s(m, "sAMAccountName") if m is not None else ""


def cmd_list():
    ous = {}
    for m in db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=organizationalUnit)", attrs=C_ATTRS):
        c = container_info(m, False)
        ous[c["rel"].lower()] = c
    for m in db.search(base=BASE, scope=ldb.SCOPE_ONELEVEL,
                       expression="(|(objectClass=container)(objectClass=builtinDomain))", attrs=C_ATTRS):
        c = container_info(m, True)
        ous.setdefault(c["rel"].lower(), c)
    objects = []
    res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(|(objectClass=user)(objectClass=group))",
                    attrs=["objectClass", "sAMAccountName", "description", "isCriticalSystemObject",
                           "userAccountControl", "objectSid", "groupType"])
    for m in res:
        parent = rel_of(m.dn.parent()).lower()
        c = ous.get(parent)
        if c is None:
            continue
        cls = classes(m)
        kind = "computer" if "computer" in cls else ("group" if "group" in cls else "user")
        c["counts"][kind + "s"] += 1
        rid = 0
        try:
            rid = int(str(ndr_unpack(security.dom_sid, m["objectSid"][0])).rsplit("-", 1)[1])
        except Exception:
            pass
        system = (s(m, "isCriticalSystemObject", "FALSE").upper() == "TRUE" or (0 < rid < 1000)
                  or bool(int(s(m, "userAccountControl", "0")) & UF_SERVER_TRUST_ACCOUNT)
                  or bool(int(s(m, "groupType", "0")) & GT_BUILTIN))
        name = s(m, "sAMAccountName")
        objects.append({"name": name.rstrip("$") if kind == "computer" else name, "kind": kind,
                        "ou": c["rel"], "description": s(m, "description"), "system": system})
    for key, c in ous.items():
        parent = rel_of(full(c["rel"]).parent()).lower()
        if parent in ous and c["kind"] == "ou":
            ous[parent]["counts"]["ous"] += 1
        if c["rel"].lower() == "cn=system":
            continue
        try:
            other = db.search(base=full(c["rel"]), scope=ldb.SCOPE_ONELEVEL,
                              expression="(!(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit)))",
                              attrs=["dn"])
            c["counts"]["other"] = len(other)
        except ldb.LdbError:
            pass
    gpos = []
    try:
        for m in db.search(base="CN=Policies,CN=System," + BASE, scope=ldb.SCOPE_ONELEVEL,
                           expression="(objectClass=groupPolicyContainer)", attrs=["cn", "displayName"]):
            gpos.append({"guid": s(m, "cn").upper(), "name": s(m, "displayName", s(m, "cn")), "dn": str(m.dn)})
    except ldb.LdbError:
        pass
    gpos.sort(key=lambda g: g["name"].lower())
    root = get(BASE, ["gPLink"])
    objects.sort(key=lambda o: (o["kind"], o["name"].lower()))
    print(json.dumps({"base_dn": BASE, "domain": DOMAIN, "ous": sorted(ous.values(), key=lambda c: c["rel"].lower()),
                      "objects": objects, "gpos": gpos, "domain_gplink": s(root, "gPLink") if root else ""}))


def require_ou(rel, what="OU"):
    """An existing organizationalUnit that adctl may change."""
    if not rel:
        die("%s: the domain root cannot be changed here" % what)
    dn = full(rel)
    m = get(dn, C_ATTRS)
    if m is None:
        die("%s %s not found" % (what, rel))
    if "organizationalunit" not in classes(m):
        die("%s is a system container, not an organizational unit; it cannot be changed" % rel)
    return dn, m


def require_modifiable(rel):
    dn, m = require_ou(rel)
    if s(m, "isCriticalSystemObject", "FALSE").upper() == "TRUE":
        die("%s is a system OU; it cannot be renamed, moved or deleted" % rel)
    if is_protected(dacl_aces(sddl_of(dn))):
        die("%s is protected from accidental deletion; clear that flag in Active Directory Users and Computers first" % rel)
    return dn, m


def require_parent(dn):
    """The parent of a new/moved OU: the domain root or an ordinary OU."""
    parent = dn.parent()
    if str(parent).lower() == BASE.lower():
        return parent
    m = get(parent, ["objectClass", "isCriticalSystemObject"])
    if m is None:
        die("parent %s not found" % rel_of(parent))
    if "organizationalunit" not in classes(m):
        die("%s is a system container; OUs can only be created at the domain root or inside another OU" % rel_of(parent))
    return parent


def delegate(ou_dn, account):
    """Same ACEs as seed_join_delegation.py: the account may create computer
    objects in the OU (and below) and fully manage computer objects there."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", account):
        die("bad account name")
    res = db.search(base=BASE, expression="(sAMAccountName=%s)" % account, attrs=["objectSid"])
    if not res:
        return "no delegation: account %s does not exist" % account
    sid = str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))
    want_aces = [f"(OA;CI;CCDC;{COMPUTER_GUID};;{sid})", f"(OA;CIIO;CCDCLCSWRPWPDTLOCRSDRCWDWO;;{COMPUTER_GUID};{sid})"]
    sddl = sddl_of(ou_dn)
    dacl = sddl[sddl.index("D:"):].split("S:")[0]
    aces = re.findall(r"\([^()]*\)", dacl)
    head = sddl[: sddl.index("D:")] + "D:" + re.match(r"D:([A-Z]*)", dacl).group(1)
    want = list(dict.fromkeys(aces + want_aces))
    if want == aces:
        return "join delegation to %s already present on %s" % (account, rel_of(ou_dn))
    new = head + "".join(want) + ("S:" + sddl.split("S:", 1)[1] if "S:" in sddl else "")
    m = ldb.Message(ldb.Dn(db, str(ou_dn)))
    m["nTSecurityDescriptor"] = ldb.MessageElement(
        ndr_pack(security.descriptor.from_sddl(new, DSID)), ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=["sd_flags:1:4"])
    return "join delegation to %s set on %s" % (account, rel_of(ou_dn))


def principal_dn(name):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", name):
        die("bad account name %r" % name)
    res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE,
                    expression="(&(|(objectClass=user)(objectClass=group))(sAMAccountName=%s))" % name, attrs=["dn"])
    if not res:
        die("no such user or group: %s" % name)
    return str(res[0].dn)


def set_attr(dn, attr, value):
    m = ldb.Message(ldb.Dn(db, str(dn)))
    if value in (None, ""):
        cur = get(dn, [attr])
        if cur is None or attr not in cur:
            return False
        m[attr] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, attr)
    else:
        m[attr] = ldb.MessageElement(str(value), ldb.FLAG_MOD_REPLACE, attr)
    db.modify(m)
    return True


def cmd_ou_create():
    rel = ENV("ADORG_DN", "")
    dn = full(rel)
    if len(dn) == len(ldb.Dn(db, BASE)) or dn.get_component_name(0).upper() != "OU":
        die("a new OU must be named OU=<name>")
    messages = []
    created = False
    if get(dn, ["dn"]) is None:
        require_parent(dn)
        msg = {"dn": str(dn), "objectClass": "organizationalUnit"}
        if ENV("ADORG_DESCRIPTION"):
            msg["description"] = ENV("ADORG_DESCRIPTION")
        if ENV("ADORG_TEAM"):
            msg["adminDescription"] = TEAM_PREFIX + ENV("ADORG_TEAM")
        db.add(msg)
        created = True
        messages.append("OU created: " + rel)
    elif ENV("ADORG_EXISTS_OK") != "1":
        die("%s already exists" % rel)
    else:
        require_ou(rel)
    if ENV("ADORG_MANAGER"):
        set_attr(dn, "managedBy", principal_dn(ENV("ADORG_MANAGER")))
    for account in [a for a in ENV("ADORG_DELEGATE", "").split(",") if a]:
        messages.append(delegate(dn, account))
    print(json.dumps({"ok": True, "changed": created, "rel": rel_of(dn), "messages": messages}))


def cmd_ou_move():
    old, _ = require_modifiable(ENV("ADORG_DN", ""))
    new = full(ENV("ADORG_NEW", ""))
    if len(new) == len(ldb.Dn(db, BASE)) or new.get_component_name(0).upper() != "OU":
        die("the new name must be OU=<name>")
    if str(old).lower() == str(new).lower() and str(old) == str(new):
        print(json.dumps({"ok": True, "changed": False, "rel": rel_of(old), "messages": []}))
        return
    if str(new).lower().endswith("," + str(old).lower()):
        die("an OU cannot be moved into itself")
    if str(old).lower() != str(new).lower() and get(new, ["dn"]) is not None:
        die("%s already exists" % rel_of(new))
    require_parent(new)
    db.rename(old, new)
    print(json.dumps({"ok": True, "changed": True, "rel": rel_of(new),
                      "messages": ["%s is now %s" % (rel_of(old), rel_of(new))]}))


def cmd_ou_describe():
    dn, _ = require_ou(ENV("ADORG_DN", ""))
    changed = set_attr(dn, "description", ENV("ADORG_DESCRIPTION", ""))
    print(json.dumps({"ok": True, "changed": changed, "rel": rel_of(dn), "messages": []}))


def cmd_ou_delete():
    dn, _ = require_modifiable(ENV("ADORG_DN", ""))
    kids = db.search(base=dn, scope=ldb.SCOPE_ONELEVEL, attrs=["dn"])
    if len(kids):
        die("%s is not empty (%d object(s) inside); move or delete them first" % (rel_of(dn), len(kids)))
    db.delete(dn)
    print(json.dumps({"ok": True, "changed": True, "rel": rel_of(dn), "messages": ["OU deleted: " + rel_of(dn)]}))


def cmd_delegate():
    dn, m = require_ou(ENV("ADORG_DN", ""))
    msg = delegate(dn, ENV("ADORG_ACCOUNT", ""))
    print(json.dumps({"ok": True, "changed": " set on " in msg, "rel": rel_of(dn), "messages": [msg]}))


def require_target(rel):
    dn = full(rel)
    m = get(dn, ["objectClass", "isCriticalSystemObject"])
    if m is None:
        die("target %s not found" % (rel or "(domain root)"))
    ok = ("organizationalunit" in classes(m) and s(m, "isCriticalSystemObject", "FALSE").upper() != "TRUE") \
        or rel.lower() in ("cn=users", "cn=computers")
    if not ok:
        die("%s cannot hold users, groups or computers managed by adctl (choose an OU, CN=Users or CN=Computers)"
            % (rel or "the domain root"))
    return dn


def cmd_move_objects():
    kind = ENV("ADORG_KIND", "")
    if kind not in ("user", "group", "computer"):
        die("bad object kind")
    target = require_target(ENV("ADORG_DN", ""))
    names = [n for n in ENV("ADORG_NAMES", "").split("\n") if n]
    if not names:
        die("nothing to move")
    plan = []
    for n in names:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", n):
            die("bad name %r" % n)
        if kind == "computer":
            expr = "(&(objectClass=computer)(sAMAccountName=%s$))" % n
        elif kind == "group":
            expr = "(&(objectClass=group)(sAMAccountName=%s))" % n
        else:
            expr = "(&(objectClass=user)(!(objectClass=computer))(sAMAccountName=%s))" % n
        res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression=expr,
                        attrs=["isCriticalSystemObject", "userAccountControl", "objectSid", "groupType"])
        if len(res) != 1:
            die("no such %s: %s" % (kind, n))
        m = res[0]
        rid = int(str(ndr_unpack(security.dom_sid, m["objectSid"][0])).rsplit("-", 1)[1])
        if (s(m, "isCriticalSystemObject", "FALSE").upper() == "TRUE" or rid < 1000
                or int(s(m, "userAccountControl", "0")) & UF_SERVER_TRUST_ACCOUNT
                or int(s(m, "groupType", "0")) & GT_BUILTIN):
            die("%s is a built-in or system object; adctl does not move it" % n)
        new = ldb.Dn(db, str(m.dn))
        new.remove_base_components(len(new) - 1)
        new.add_base(target)
        plan.append((n, m.dn, new))
    moved, messages = [], []
    db.transaction_start()
    try:
        for n, old, new in plan:
            if str(old).lower() == str(new).lower():
                messages.append("%s is already in %s" % (n, rel_of(target)))
                continue
            db.rename(old, new)
            moved.append(n)
            messages.append("%s moved from %s to %s" % (n, rel_of(old.parent()), rel_of(target)))
        db.transaction_commit()
    except Exception:
        db.transaction_cancel()
        raise
    print(json.dumps({"ok": True, "changed": bool(moved), "moved": moved, "messages": messages}))


def cmd_gplink_set():
    rel = ENV("ADORG_DN", "")
    dn = full(rel)
    m = get(dn, ["objectClass", "gPLink"])
    if m is None:
        die("%s not found" % rel)
    if rel and "organizationalunit" not in classes(m):
        die("GPOs can only be linked to OUs or the domain")
    value = ENV("ADORG_GPLINK", "")
    entries = re.findall(r"\[LDAP://([^;\[\]]+);([0-3])\]", value)
    if "".join("[LDAP://%s;%s]" % e for e in entries) != value:
        die("malformed gPLink value")
    old = s(m, "gPLink").lower()
    for gdn, _ in entries:
        if ("ldap://" + gdn.lower() + ";") in old:
            continue  # an existing link may point at a deleted GPO; keep it as it is
        if not gdn.lower().endswith(",cn=policies,cn=system," + BASE.lower()) or get(gdn, ["dn"]) is None:
            die("no such GPO: %s" % gdn)
    changed = set_attr(dn, "gPLink", value) if value != s(m, "gPLink") else False
    print(json.dumps({"ok": True, "changed": changed, "rel": rel, "gplink": value, "messages": []}))


def get_group(name):
    if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", name):
        die("bad group name %r" % name)
    res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=group)(sAMAccountName=%s))" % name,
                    attrs=["groupType", "gidNumber", "mail", "member", "isCriticalSystemObject", "objectSid"])
    return res[0] if res else None


def check_mail(mail, own_dn=None):
    if not re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}", mail):
        die("bad mail address")
    for m in db.search(base=BASE, scope=ldb.SCOPE_SUBTREE,
                       expression="(|(mail=%s)(proxyAddresses=smtp:%s))" % (ldb.binary_encode(mail), ldb.binary_encode(mail)),
                       attrs=["sAMAccountName"]):
        if own_dn is None or str(m.dn).lower() != str(own_dn).lower():
            die("mail address %s is already used by %s" % (mail, s(m, "sAMAccountName", str(m.dn))))


def scope_bits(scope):
    return {"global": GT_GLOBAL, "universal": GT_UNIVERSAL}.get(scope) or die("scope must be global or universal")


def signed32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def cmd_group_create():
    name = ENV("ADORG_NAME", "")
    if get_group(name) is not None or db.search(base=BASE, expression="(sAMAccountName=%s)" % name, attrs=["dn"]):
        die("an object named %s already exists" % name)
    mail = ENV("ADORG_MAIL", "")
    check_mail(mail)
    ou = ENV("ADORG_OU", "")
    if ou:
        require_target(ou)
    bits = scope_bits(ENV("ADORG_SCOPE", "global"))
    manager = principal_dn(ENV("ADORG_MANAGER")) if ENV("ADORG_MANAGER") else None
    db.transaction_start()
    try:
        db.newgroup(name, groupou=ou or None, grouptype=bits, description=ENV("ADORG_DESCRIPTION") or None,
                    mailaddress=mail)
        g = get_group(name)
        if manager:
            set_attr(g.dn, "managedBy", manager)
        db.transaction_commit()
    except Exception:
        db.transaction_cancel()
        raise
    print(json.dumps({"ok": True, "changed": True,
                      "messages": ["created distribution list %s <%s> in %s" % (name, mail, rel_of(g.dn.parent()))]}))


def cmd_group_convert():
    name = ENV("ADORG_NAME", "")
    g = get_group(name)
    if g is None:
        die("group %s not found" % name)
    rid = int(str(ndr_unpack(security.dom_sid, g["objectSid"][0])).rsplit("-", 1)[1])
    gt = int(s(g, "groupType", "0")) & 0xFFFFFFFF
    if s(g, "isCriticalSystemObject", "FALSE").upper() == "TRUE" or rid < 1000 or gt & GT_BUILTIN:
        die("%s is a built-in group; it cannot be converted" % name)
    kind = ENV("ADORG_KIND", "")
    messages = []
    if kind == "distribution":
        if not gt & GT_SECURITY:
            die("%s is already a distribution list" % name)
        mail = ENV("ADORG_MAIL", "") or s(g, "mail")
        if not mail:
            die("a distribution list needs a mail address")
        check_mail(mail, g.dn)
        gid = s(g, "gidNumber")
        if gid:
            users = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=user)(gidNumber=%s))" % gid,
                              attrs=["sAMAccountName"])
            if len(users):
                die("%s is the POSIX primary group of %d user(s) (e.g. %s); it cannot become a distribution list"
                    % (name, len(users), s(users[0], "sAMAccountName")))
        if db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(primaryGroupID=%d)" % rid, attrs=["dn"]):
            die("%s is the Windows primary group of an account; it cannot become a distribution list" % name)
        m = ldb.Message(ldb.Dn(db, str(g.dn)))
        m["groupType"] = ldb.MessageElement(str(signed32(gt & ~GT_SECURITY)), ldb.FLAG_MOD_REPLACE, "groupType")
        m["mail"] = ldb.MessageElement(mail, ldb.FLAG_MOD_REPLACE, "mail")
        if gid:
            m["gidNumber"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "gidNumber")
            messages.append("gidNumber %s removed: the group is no longer visible on Linux" % gid)
        db.modify(m)
        messages.insert(0, "%s is now a distribution list <%s>" % (name, mail))
    elif kind == "security":
        if gt & GT_SECURITY:
            die("%s is already a security group" % name)
        m = ldb.Message(ldb.Dn(db, str(g.dn)))
        m["groupType"] = ldb.MessageElement(str(signed32(gt | GT_SECURITY)), ldb.FLAG_MOD_REPLACE, "groupType")
        db.modify(m)
        messages.append("%s is now a security group" % name)
    else:
        die("kind must be security or distribution")
    print(json.dumps({"ok": True, "changed": True, "messages": messages}))


def cmd_group_delete():
    name = ENV("ADORG_NAME", "")
    g = get_group(name)
    if g is None:
        print(json.dumps({"ok": True, "changed": False, "messages": ["group %s did not exist" % name]}))
        return
    rid = int(str(ndr_unpack(security.dom_sid, g["objectSid"][0])).rsplit("-", 1)[1])
    if s(g, "isCriticalSystemObject", "FALSE").upper() == "TRUE" or rid < 1000:
        die("%s is a built-in group" % name)
    n = len(g.get("member", []))
    if n and ENV("ADORG_FORCE") != "1":
        die("%s still has %d member(s)" % (name, n))
    gid = s(g, "gidNumber")
    if gid and db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=user)(gidNumber=%s))" % gid, attrs=["dn"]):
        die("%s is the POSIX primary group of at least one user" % name)
    db.delete(g.dn)
    print(json.dumps({"ok": True, "changed": True,
                      "messages": ["group %s deleted%s" % (name, " (%d membership(s) removed)" % n if n else "")]}))


CONTACT_RE = r"[a-z0-9][a-z0-9._-]{0,62}"


def get_contact(name):
    if not re.fullmatch(CONTACT_RE, name):
        die("bad contact name %r" % name)
    res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE,
                    expression="(&(objectClass=contact)(cn=%s))" % ldb.binary_encode(name),
                    attrs=["cn", "mail", "memberOf"])
    if len(res) > 1:
        die("more than one contact is named %s" % name)
    return res[0] if res else None


def cmd_contact_create():
    name = ENV("ADORG_NAME", "")
    if get_contact(name) is not None:
        die("a contact named %s already exists" % name)
    # one name space with users and groups, so a member name is never ambiguous
    if db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(sAMAccountName=%s)" % ldb.binary_encode(name),
                 attrs=["dn"]):
        die("a user or group named %s already exists" % name)
    mail = ENV("ADORG_MAIL", "")
    check_mail(mail)
    ou = ENV("ADORG_OU", "") or "CN=Users"
    parent = require_target(ou)
    dn = ldb.Dn(db, str(parent))
    if not dn.add_child("CN=X"):
        die("bad target")
    dn.set_component(0, "CN", name)
    msg = {"dn": dn, "objectClass": "contact", "cn": name, "mail": mail,
           "displayName": ENV("ADORG_DISPLAY") or name}
    if ENV("ADORG_DESCRIPTION"):
        msg["description"] = ENV("ADORG_DESCRIPTION")
    db.add(msg)
    print(json.dumps({"ok": True, "changed": True,
                      "messages": ["created mail contact %s <%s> in %s" % (name, mail, rel_of(parent))]}))


def cmd_contact_delete():
    name = ENV("ADORG_NAME", "")
    c = get_contact(name)
    if c is None:
        print(json.dumps({"ok": True, "changed": False, "messages": ["contact %s did not exist" % name]}))
        return
    n = len(c.get("memberOf", []))
    db.delete(c.dn)
    print(json.dumps({"ok": True, "changed": True,
                      "messages": ["mail contact %s deleted%s" % (name, " (removed from %d list(s))" % n if n else "")]}))


def cmd_contact_member():
    g = get_group(ENV("ADORG_NAME", ""))
    if g is None:
        die("no such group: %s" % ENV("ADORG_NAME", ""))
    if int(s(g, "groupType", "0")) & GT_SECURITY:
        die("%s is a security group; a mail contact can only be a member of a distribution list"
            % ENV("ADORG_NAME", ""))
    c = get_contact(ENV("ADORG_MEMBER", ""))
    if c is None:
        die("no such mail contact: %s" % ENV("ADORG_MEMBER", ""))
    add = ENV("ADORG_OP", "add") == "add"
    present = str(c.dn).lower() in {str(v).lower() for v in g.get("member", [])}
    if add == present:
        print(json.dumps({"ok": True, "changed": False,
                          "messages": ["%s is %s a member of %s" % (s(c, "cn"), "already" if add else "not", ENV("ADORG_NAME"))]}))
        return
    m = ldb.Message()
    m.dn = g.dn
    m["member"] = ldb.MessageElement([str(c.dn)], ldb.FLAG_MOD_ADD if add else ldb.FLAG_MOD_DELETE, "member")
    db.modify(m)
    print(json.dumps({"ok": True, "changed": True,
                      "messages": ["mail contact %s %s %s" % (s(c, "cn"), "added to" if add else "removed from", ENV("ADORG_NAME"))]}))


COMMANDS = {
    "contact_create": cmd_contact_create, "contact_delete": cmd_contact_delete, "contact_member": cmd_contact_member,
    "list": cmd_list, "ou_create": cmd_ou_create, "ou_move": cmd_ou_move, "ou_describe": cmd_ou_describe,
    "ou_delete": cmd_ou_delete, "delegate": cmd_delegate, "move_objects": cmd_move_objects,
    "gplink_set": cmd_gplink_set, "group_create": cmd_group_create, "group_convert": cmd_group_convert,
    "group_delete": cmd_group_delete,
}

try:
    fn = COMMANDS.get(ENV("ADORG_CMD", "list"))
    if fn is None:
        die("unknown ADORG_CMD")
    fn()
except ldb.LdbError as e:
    die("directory error: %s" % (e.args[1] if len(e.args) > 1 else e))
