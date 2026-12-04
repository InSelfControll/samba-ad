# Runs inside a DC container (python3 -, as root). Asks every other DC to pull
# the domain partition from this DC now (`samba-tool drs replicate <dest>
# <this> <domain DN>` with the machine account), so a change written here is
# on all DCs before clients are told to re-read. Prints one JSON object.
import json
import subprocess

from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load_default()
sam = SamDB(url=lp.samdb_url(), session_info=system_session(), lp=lp)
base = str(sam.domain_dn())
me = sam.host_dns_name().lower()
res = sam.search(
    base="CN=Sites," + str(sam.get_config_basedn()),
    expression="(objectClass=server)",
    attrs=["dNSHostName"],
)
peers = []
for m in res:
    name = str(m.get("dNSHostName", idx=0) or "").lower()
    if not name or name == me:
        continue
    try:
        r = subprocess.run(
            ["samba-tool", "drs", "replicate", name, me, base, "-P"],
            capture_output=True,
            text=True,
            timeout=25,
        )
        ok = r.returncode == 0
        lines = [x.strip() for x in (r.stderr + "\n" + r.stdout).splitlines() if x.strip()]
        detail = "" if ok else (lines[-1] if lines else "exit %d" % r.returncode)
    except subprocess.TimeoutExpired:
        ok, detail = False, "no answer within 25 s"
    peers.append({"dc": name, "ok": ok, "detail": detail[:300]})
print(json.dumps({"self": me, "peers": peers}))
