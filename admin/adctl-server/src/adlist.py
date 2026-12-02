# Read-only dump of POSIX-enabled users and groups as JSON. Fed to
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
                        expression="(&(objectClass=group)(gidNumber=*))",
                        attrs=["sAMAccountName", "gidNumber", "member", "description"]))
users = list(db.search(base=base, scope=ldb.SCOPE_SUBTREE,
                       expression="(&(objectClass=user)(!(objectClass=computer))(uidNumber=*))",
                       attrs=["sAMAccountName", "uidNumber", "gidNumber", "unixHomeDirectory",
                              "loginShell", "userAccountControl", "memberOf", "displayName"]))
name_by_dn = {str(o.dn).lower(): s(o, "sAMAccountName") for o in groups + users}
gid_name = {int(s(g, "gidNumber")): s(g, "sAMAccountName") for g in groups}

out = {"users": [], "groups": []}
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
    })
for g in groups:
    out["groups"].append({
        "name": s(g, "sAMAccountName"),
        "gid": int(s(g, "gidNumber", "0")),
        "members": sorted(name_by_dn.get(str(d).lower(), str(d)) for d in g.get("member", [])),
        "description": s(g, "description"),
    })
out["users"].sort(key=lambda x: x["name"])
out["groups"].sort(key=lambda x: x["name"])
print(json.dumps(out))
