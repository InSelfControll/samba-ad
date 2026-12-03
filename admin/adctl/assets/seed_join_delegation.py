# Delegated join account + OU delegation. Identical to seed() in
# tests/lab/lab.sh (single source for the SDDL); run inside the DC with
# `python3 -` and the account password on the first stdin line.
# Set JOIN_ACCOUNT to override the account name (default svc-linux-join).
import os
import sys, ldb
JOIN = os.environ.get("JOIN_ACCOUNT", "svc-linux-join")
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.ndr import ndr_unpack
from samba.dcerpc import security
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = str(db.domain_dn())
pw = sys.stdin.readline().strip()
for ou in ("OU=Computers," + base, "OU=Linux,OU=Computers," + base):
    if not db.search(base=base, expression="(distinguishedName=%s)" % ou, attrs=["dn"]):
        db.add({"dn": ou, "objectClass": "organizationalUnit"})
if not db.search(base=base, expression="(sAMAccountName=%s)" % JOIN, attrs=["dn"]):
    db.newuser(JOIN, pw, userou=None)
    db.setexpiry("(sAMAccountName=%s)" % JOIN, 0, no_expiry_req=True)
sid = str(ndr_unpack(security.dom_sid, db.search(base=base, expression="(sAMAccountName=%s)" % JOIN,
                                                  attrs=["objectSid"])[0]["objectSid"][0]))
COMPUTER = "bf967a86-0de6-11d0-a285-00aa003049e2"
ace = [f"(OA;CI;CCDC;{COMPUTER};;{sid})", f"(OA;CIIO;CCDCLCSWRPWPDTLOCRSDRCWDWO;;{COMPUTER};{sid})"]
ou = "OU=Linux,OU=Computers," + base
cur = db.search(base=ou, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=["sd_flags:1:4"])[0]
sddl = ndr_unpack(security.descriptor, cur["nTSecurityDescriptor"][0]).as_sddl(security.dom_sid(db.get_domain_sid()))
import re
aces = re.findall(r"\([^()]*\)", sddl[sddl.index("D:"):].split("S:")[0])
head = sddl[:sddl.index("D:")] + "D:" + re.match(r"D:([A-Z]*)", sddl[sddl.index("D:"):]).group(1)
want = list(dict.fromkeys(aces + ace))   # keep order, add missing, drop duplicates
if want != aces:
    new = head + "".join(want) + ("S:" + sddl.split("S:", 1)[1] if "S:" in sddl else "")
    m = ldb.Message(ldb.Dn(db, ou))
    m["nTSecurityDescriptor"] = ldb.MessageElement(
        __import__("samba.ndr", fromlist=["ndr_pack"]).ndr_pack(security.descriptor.from_sddl(new, security.dom_sid(db.get_domain_sid()))),
        ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=["sd_flags:1:4"])
    print("join delegation set on", ou)
else:
    print("join delegation already present")
