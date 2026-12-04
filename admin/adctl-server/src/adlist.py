# Read-only dump of POSIX-enabled users, POSIX groups and distribution lists
# (groups without the security bit) as JSON. Fed to
# `podman exec -i <dc> python3 -` on stdin by adctl-server (no arguments, no
# secrets). Uses the same local sam.ldb access as adposix.
import json
import ldb
from samba.auth import system_session
from samba.dsdb import UF_ACCOUNTDISABLE
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = db.domain_dn()


def s(m, a, d=""):
    return str(m[a][0]) if a in m else d


groups = list(db.search(base=base, scope=ldb.SCOPE_SUBTREE,
                        expression="(&(objectClass=group)(|(gidNumber=*)(!(groupType:1.2.840.113556.1.4.803:=2147483648))))",
                        attrs=["sAMAccountName", "gidNumber", "member", "description", "groupType", "mail",
                               "managedBy"]))
users = list(db.search(base=base, scope=ldb.SCOPE_SUBTREE,
                       expression="(&(objectClass=user)(!(objectClass=computer))(uidNumber=*))",
                       attrs=["sAMAccountName", "uidNumber", "gidNumber", "unixHomeDirectory",
                              "loginShell", "userAccountControl", "memberOf", "displayName"]))
contacts = list(db.search(base=base, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=contact)(mail=*))",
                          attrs=["cn", "mail", "displayName", "description", "memberOf"]))
contact_by_dn = {str(c.dn).lower(): s(c, "cn") for c in contacts}
name_by_dn = {str(o.dn).lower(): s(o, "sAMAccountName") for o in groups + users}
gid_name = {int(s(g, "gidNumber")): s(g, "sAMAccountName") for g in groups if "gidNumber" in g}


def ou_of(o):
    parent = str(o.dn.parent())
    return parent[: -len(str(base)) - 1] if parent.lower().endswith("," + str(base).lower()) else ""


def short(dn):
    """sAMAccountName for a DN (also for objects outside the POSIX listing)."""
    if not dn:
        return ""
    if dn.lower() in name_by_dn:
        return name_by_dn[dn.lower()]
    try:
        r = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["sAMAccountName"])
        return s(r[0], "sAMAccountName", dn) if r else dn
    except ldb.LdbError:
        return dn



out = {"users": [], "groups": [], "contacts": []}
for c in contacts:
    out["contacts"].append({
        "name": s(c, "cn"),
        "mail": s(c, "mail"),
        "display_name": s(c, "displayName"),
        "description": s(c, "description"),
        "ou": ou_of(c),
        "lists": sorted(short(str(d)) for d in c.get("memberOf", [])),
    })
for u in users:
    gid = int(s(u, "gidNumber", "0"))
    member_of = [name_by_dn.get(str(d).lower(), str(d)) for d in u.get("memberOf", [])]
    primary = gid_name.get(gid)
    if primary and primary not in member_of:
        member_of.insert(0, primary)
    out["users"].append({
        "name": s(u, "sAMAccountName"),
        "uid": int(s(u, "uidNumber", "0")),
        "gid": gid,
        "home": s(u, "unixHomeDirectory"),
        "shell": s(u, "loginShell"),
        "enabled": not (int(s(u, "userAccountControl", "0")) & UF_ACCOUNTDISABLE),
        "groups": sorted(member_of),
        "display_name": s(u, "displayName"),
        "ou": ou_of(u),
    })
for g in groups:
    gt = int(s(g, "groupType", "0")) & 0xFFFFFFFF
    out["groups"].append({
        "kind": "security" if gt & 0x80000000 else "distribution",
        "scope": "universal" if gt & 8 else ("domain_local" if gt & 4 else "global"),
        "mail": s(g, "mail"),
        "managed_by": short(s(g, "managedBy")),
        "ou": ou_of(g),
        "name": s(g, "sAMAccountName"),
        "gid": int(s(g, "gidNumber", "0")),
        "members": sorted(short(str(d)) for d in g.get("member", []) if str(d).lower() not in contact_by_dn),
        "contacts": sorted(contact_by_dn[str(d).lower()] for d in g.get("member", []) if str(d).lower() in contact_by_dn),
        "description": s(g, "description"),
    })
out["users"].sort(key=lambda x: x["name"])
out["groups"].sort(key=lambda x: x["name"])
out["contacts"].sort(key=lambda x: x["name"])
print(json.dumps(out))
