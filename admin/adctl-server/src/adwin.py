# Windows computer accounts for adctl-server. Runs inside the DC container as
# `podman exec -i -e ADWIN_CMD=... <dc> python3 -c <this file>`; the only
# stdin content is the one-time machine password (create/setpw). Every
# argument arrives validated through the environment (never argv); output is
# one JSON document on stdout.
#
#   ADWIN_CMD=list                      -> {"domain","netbios","dcs":[...],"computers":[...]}
#   ADWIN_CMD=create ADWIN_NAME ADWIN_OU ADWIN_DESCRIPTION [ADWIN_JOIN_ACCOUNT]
#   ADWIN_CMD=setpw  ADWIN_NAME         (password on stdin)
#   ADWIN_CMD=delete ADWIN_NAME         (account + its DNS A records)
import json
import os
import re
import subprocess
import sys

import ldb
from samba import nttime2unix
from samba.auth import system_session
from samba.dcerpc import dnsp, security
from samba.dsdb import UF_ACCOUNTDISABLE, UF_SERVER_TRUST_ACCOUNT
from samba.ndr import ndr_pack, ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
BASE = str(db.domain_dn())
DOMAIN = db.domain_dns_name().lower()
NETBIOS = lp.get("workgroup")
DNS_ZONE_DN = "DC=%s,CN=MicrosoftDNS,DC=DomainDnsZones,%s" % (DOMAIN, BASE)
COMPUTER_GUID = "bf967a86-0de6-11d0-a285-00aa003049e2"


def s(m, a, d=""):
    return str(m[a][0]) if a in m else d


def nt(m, a):
    v = int(s(m, a, "0"))
    return nttime2unix(v) if v > 0 else None


def gentime(m, a):
    v = s(m, a)
    if len(v) < 14:
        return None
    import calendar
    import time

    return calendar.timegm(time.strptime(v[:14], "%Y%m%d%H%M%S"))


def a_records(label):
    """IPv4 A records of <label>.<domain> in the AD-integrated DNS zone."""
    dn = "DC=%s,%s" % (label.lower(), DNS_ZONE_DN)
    try:
        res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["dnsRecord", "dNSTombstoned"])
    except ldb.LdbError:
        return []
    out = []
    for r in res:
        if s(r, "dNSTombstoned", "FALSE").upper() == "TRUE":
            continue
        for raw in r.get("dnsRecord", []):
            try:
                rec = ndr_unpack(dnsp.DnssrvRpcRecord, bytes(raw))
            except Exception:
                continue
            if rec.wType == dnsp.DNS_TYPE_A:
                out.append(str(rec.data))
    return sorted(set(out))


def dcs():
    out = []
    res = db.search(base="CN=Sites,CN=Configuration," + BASE, scope=ldb.SCOPE_SUBTREE,
                    expression="(objectClass=server)", attrs=["dNSHostName", "name"])
    for r in res:
        fqdn = s(r, "dNSHostName").lower()
        name = s(r, "name").lower()
        ips = a_records(fqdn.split(".")[0]) if fqdn else []
        if not ips and fqdn:
            try:
                import socket

                ips = [socket.gethostbyname(fqdn)]
            except OSError:
                ips = []
        for ip in ips or [""]:
            out.append({"name": name, "fqdn": fqdn, "ip": ip})
    out.sort(key=lambda d: d["name"])
    return out


def computers():
    out = []
    res = db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=computer)",
                    attrs=["sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion",
                           "pwdLastSet", "lastLogonTimestamp", "whenCreated", "description",
                           "userAccountControl", "distinguishedName"])
    for r in res:
        uac = int(s(r, "userAccountControl", "0"))
        if uac & UF_SERVER_TRUST_ACCOUNT:
            continue  # domain controllers are not clients
        dn = str(r.dn)
        name = s(r, "sAMAccountName").rstrip("$")
        parent = dn.split(",", 1)[1] if "," in dn else ""
        ou = parent[: -len(BASE) - 1] if parent.lower().endswith(BASE.lower()) else parent
        out.append({
            "name": name.upper(),
            "dn": dn,
            "ou": ou,
            "description": s(r, "description"),
            "dns_host_name": s(r, "dNSHostName"),
            "operating_system": s(r, "operatingSystem"),
            "operating_system_version": s(r, "operatingSystemVersion"),
            "pwd_last_set": nt(r, "pwdLastSet"),
            "pwd_last_set_raw": int(s(r, "pwdLastSet", "0")),
            "last_logon": nt(r, "lastLogonTimestamp"),
            "when_created": gentime(r, "whenCreated"),
            "dns_a": a_records(name),
            "enabled": not (uac & UF_ACCOUNTDISABLE),
        })
    out.sort(key=lambda c: c["name"])
    return out


def ensure_ou(rel):
    """Create every missing level of a relative OU path (top down). `rel` is
    an escaped RFC 4514 path (adctl-core validate::ou_path); ldb parses it, so
    an escaped character can never split or extend the DN."""
    dn = ldb.Dn(db, rel + "," + BASE)
    if not dn.validate():
        sys.exit("bad OU path")
    chain = []
    cur = ldb.Dn(db, str(dn))
    while str(cur).lower() != BASE.lower():
        if len(chain) > 32 or cur.get_rdn_name().upper() != "OU":
            sys.exit("bad OU path")
        chain.append(ldb.Dn(db, str(cur)))
        cur = cur.parent()
    created = []
    for d in reversed(chain):
        try:
            db.search(base=d, scope=ldb.SCOPE_BASE, attrs=["dn"])
        except ldb.LdbError as e:
            if e.args[0] != ldb.ERR_NO_SUCH_OBJECT:
                raise
            db.add({"dn": d, "objectClass": "organizationalUnit"})
            created.append(str(d))
    return created


def delegate(ou_dn, account):
    """Same ACE pattern as the Linux join OU (seed_join_delegation.py): the
    account may create computer objects in the OU and manage those it owns."""
    res = db.search(base=BASE, expression="(sAMAccountName=%s)" % account, attrs=["objectSid"])
    if not res:
        return "no delegation: account %s does not exist" % account
    sid = str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))
    want_aces = [f"(OA;CI;CCDC;{COMPUTER_GUID};;{sid})", f"(OA;CIIO;CCDCLCSWRPWPDTLOCRSDRCWDWO;;{COMPUTER_GUID};{sid})"]
    cur = db.search(base=ou_dn, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=["sd_flags:1:4"])[0]
    dsid = security.dom_sid(db.get_domain_sid())
    sddl = ndr_unpack(security.descriptor, cur["nTSecurityDescriptor"][0]).as_sddl(dsid)
    dacl = sddl[sddl.index("D:"):].split("S:")[0]
    aces = re.findall(r"\([^()]*\)", dacl)
    head = sddl[: sddl.index("D:")] + "D:" + re.match(r"D:([A-Z]*)", dacl).group(1)
    want = list(dict.fromkeys(aces + want_aces))
    if want == aces:
        return "delegation to %s already present" % account
    new = head + "".join(want) + ("S:" + sddl.split("S:", 1)[1] if "S:" in sddl else "")
    m = ldb.Message(ldb.Dn(db, ou_dn))
    m["nTSecurityDescriptor"] = ldb.MessageElement(
        ndr_pack(security.descriptor.from_sddl(new, dsid)), ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=["sd_flags:1:4"])
    return "delegation to %s set on %s" % (account, ou_dn)


def find(name):
    return db.search(base=BASE, scope=ldb.SCOPE_SUBTREE, expression="(&(objectClass=computer)(sAMAccountName=%s$))" % name,
                     attrs=["pwdLastSet", "distinguishedName"])


def read_password():
    pw = sys.stdin.readline().rstrip("\r\n")
    if not pw:
        sys.exit("no password on stdin")
    return pw


def main():
    cmd = os.environ.get("ADWIN_CMD", "list")
    name = os.environ.get("ADWIN_NAME", "").upper()
    if cmd == "list":
        print(json.dumps({"domain": DOMAIN, "netbios": NETBIOS, "base_dn": BASE, "dcs": dcs(), "computers": computers()}))
        return
    if not re.fullmatch(r"[A-Z0-9-]{1,15}", name):
        sys.exit("bad computer name")
    if cmd == "create":
        ou = os.environ.get("ADWIN_OU", "OU=Windows,OU=Computers")
        description = os.environ.get("ADWIN_DESCRIPTION", "")
        pw = read_password()
        if find(name):
            sys.exit("computer %s already exists" % name)
        messages = ["OU created: " + d for d in ensure_ou(ou)]
        join_account = os.environ.get("ADWIN_JOIN_ACCOUNT", "")
        if join_account:
            messages.append(delegate(ou + "," + BASE, join_account))
        db.transaction_start()
        try:
            db.newcomputer(name, computerou=ou + "," + BASE, description=description or None)
            db.setpassword("(sAMAccountName=%s$)" % name, pw, force_change_at_next_login=False)
            db.transaction_commit()
        except Exception:
            db.transaction_cancel()
            raise
        r = find(name)[0]
        print(json.dumps({"ok": True, "dn": str(r.dn), "pwd_last_set_raw": int(s(r, "pwdLastSet", "0")), "messages": messages}))
        return
    if cmd == "setpw":
        pw = read_password()
        r = find(name)
        if not r:
            sys.exit("computer %s not found" % name)
        db.setpassword("(sAMAccountName=%s$)" % name, pw, force_change_at_next_login=False)
        r = find(name)[0]
        print(json.dumps({"ok": True, "dn": str(r.dn), "pwd_last_set_raw": int(s(r, "pwdLastSet", "0"))}))
        return
    if cmd == "delete":
        r = find(name)
        messages = []
        for ip in a_records(name):
            p = subprocess.run(["samba-tool", "dns", "delete", "127.0.0.1", DOMAIN, name.lower(), "A", ip, "-P"],
                               capture_output=True, text=True)
            messages.append("dns A %s %s: %s" % (name.lower(), ip, "deleted" if p.returncode == 0 else p.stderr.strip() or p.stdout.strip()))
        if r:
            p = subprocess.run(["samba-tool", "computer", "delete", name], capture_output=True, text=True)
            if p.returncode != 0:
                sys.exit("samba-tool computer delete: " + (p.stderr.strip() or p.stdout.strip()))
            messages.append("computer account %s$ deleted" % name)
        else:
            messages.append("computer account %s$ did not exist" % name)
        print(json.dumps({"ok": True, "messages": messages}))
        return
    sys.exit("unknown ADWIN_CMD")


main()
