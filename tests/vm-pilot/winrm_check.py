#!/usr/bin/env python3
# Pilot helper: run one PowerShell command on a Windows VM over WinRM (HTTPS,
# certificate pinned) as a local account. The password comes from a file.
#   winrm_check.py <address> <user> <password-file> <sha256-fingerprint> '<powershell>'
import sys
from pypsrp.client import Client
from requests.adapters import HTTPAdapter

addr, user, pwfile, pin, script = sys.argv[1:6]
pw = open(pwfile).read().strip("\r\n")
c = Client(addr, username=user, password=pw, port=5986, ssl=True, auth="negotiate", cert_validation=False, connection_timeout=20)


class Pinned(HTTPAdapter):
    def init_poolmanager(self, *a, **kw):
        kw["assert_fingerprint"] = pin.replace(":", "").lower()
        return super().init_poolmanager(*a, **kw)


t = c.wsman.transport
t.session = t._build_session()
t.session.mount("https://", Pinned())
out, streams, bad = c.execute_ps(script)
print(out)
for e in streams.error:
    print("ERROR:", e, file=sys.stderr)
sys.exit(1 if bad else 0)
