# WinRM helper for adctl-server ("Add Windows machine" -> remote mode).
# Run with the Python of the adctl venv (pypsrp installed):
#     python3 -I -c <this file>
# One JSON object on stdin, nothing secret in argv or the environment:
#   {"mode": "probe", "address", "port", "https"}
#       -> one JSON line: {"ok", "https", "port", "fingerprint", "subject", "not_after"}
#   {"mode": "join", "address", "port", "https", "fingerprint", "username",
#    "password", "computer", "domain", "script"}
#       -> progress lines on stdout; exit 0 only when the machine is verified joined
# Security:
#   - HTTPS: the listener certificate is pinned by its SHA-256 fingerprint
#     (trust on first use, confirmed by the administrator like an SSH host key).
#     Every connection of this run must present exactly that certificate.
#   - HTTP: only with message encryption (NTLM or Kerberos session security);
#     Basic authentication is never used, on either scheme.
#   - The password and the join script (one-time machine password) exist only
#     in this process' memory; the script is written on the target into a file
#     only Administrators and SYSTEM can read, and is removed after the join.
import base64
import hashlib
import json
import socket
import ssl
import sys
import time

EXIT_INPUT, EXIT_CONNECT, EXIT_SCRIPT, EXIT_VERIFY, EXIT_PIN = 2, 3, 4, 5, 6


def say(msg):
    print("adctl: " + msg, flush=True)


def die(code, msg):
    say("ERROR: " + msg)
    sys.exit(code)


def fetch_cert(address, port, timeout=10):
    """DER certificate the listener presents (no validation: it is pinned, not trusted)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=None) as tls:
            return tls.getpeercert(binary_form=True)


def describe_cert(der):
    fp = hashlib.sha256(der).hexdigest()
    subject, not_after = "", ""
    try:
        from cryptography import x509

        c = x509.load_der_x509_certificate(der)
        subject = c.subject.rfc4514_string()
        not_after = c.not_valid_after_utc.strftime("%Y-%m-%d")
    except Exception:
        pass
    return fp, subject, not_after


def pretty_fp(fp):
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()


def port_open(address, port, timeout=3):
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe(req):
    address, port, https = req["address"], int(req["port"]), bool(req["https"])
    out = {"ok": False, "https": https, "port": port, "fingerprint": "", "subject": "", "not_after": "", "detail": ""}
    try:
        if https:
            fp, subject, not_after = describe_cert(fetch_cert(address, port))
            out.update(ok=True, fingerprint=fp, subject=subject, not_after=not_after)
        else:
            out["ok"] = port_open(address, port, 5)
            if not out["ok"]:
                out["detail"] = "nothing answers on TCP %d" % port
    except (OSError, ssl.SSLError) as e:
        out["detail"] = "%s: %s" % (type(e).__name__, e)
    print(json.dumps(out), flush=True)


class Remote:
    """One WinRM endpoint; reconnects after a restart with the same pin."""

    def __init__(self, req):
        self.address = req["address"]
        self.port = int(req["port"])
        self.https = bool(req["https"])
        self.pin = (req.get("fingerprint") or "").replace(":", "").lower()
        self.username = req["username"]
        self.password = req["password"]
        self.client = None
        if self.https and len(self.pin) != 64:
            die(EXIT_INPUT, "HTTPS needs the confirmed SHA-256 certificate fingerprint")

    def connect(self):
        from pypsrp.client import Client
        from requests.adapters import HTTPAdapter

        self.close()
        if self.https:
            fp, _, _ = describe_cert(fetch_cert(self.address, self.port))
            if fp != self.pin:
                die(EXIT_PIN, "the WinRM certificate changed: expected %s, got %s. Nothing was sent."
                    % (pretty_fp(self.pin), pretty_fp(fp)))
        # auth "negotiate" = Kerberos or NTLM (never Basic). On HTTP the
        # messages are encrypted with the session key ("always"); on HTTPS TLS
        # protects them and the pin below authenticates the server.
        client = Client(
            self.address, username=self.username, password=self.password, port=self.port, ssl=self.https,
            auth="negotiate", encryption="auto" if self.https else "always", cert_validation=False,
            connection_timeout=20,
        )
        transport = client.wsman.transport
        if self.https:
            pin = self.pin

            class Pinned(HTTPAdapter):
                # urllib3 compares the peer certificate's digest on every new
                # connection and refuses anything else
                def init_poolmanager(self, *a, **kw):
                    kw["assert_fingerprint"] = pin
                    return super().init_poolmanager(*a, **kw)

            transport.session = transport._build_session()
            transport.session.mount("https://", Pinned())
        elif not transport.wrap_required:
            die(EXIT_INPUT, "refusing WinRM over HTTP without message encryption")
        self.client = client

    def close(self):
        if self.client is not None:
            try:
                self.client.wsman.close()
            except Exception:
                pass
            self.client = None

    def ps(self, script):
        """Run a short PowerShell script (PSRP). Returns (stdout, had_errors, errors)."""
        stdout, streams, had_errors = self.client.execute_ps(script)
        return stdout.strip(), had_errors, "; ".join(str(e) for e in streams.error)

    def run(self, exe, args):
        """Run a process (WinRS), printing its output as it arrives. Returns (rc, text)."""
        from pypsrp.shell import CommandState, Process, WinRS

        seen, text = 0, []
        with WinRS(self.client.wsman) as shell:
            proc = Process(shell, exe, args)
            proc.begin_invoke()
            buf = b""
            while True:
                proc.poll_invoke()
                data = proc.stdout[seen:]
                seen = len(proc.stdout)
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    s = line.decode("utf-8", "replace").rstrip("\r")
                    text.append(s)
                    print(s, flush=True)
                if proc.state == CommandState.DONE:
                    break
            proc.end_invoke()
            if buf.strip():
                s = buf.decode("utf-8", "replace").rstrip()
                text.append(s)
                print(s, flush=True)
            err = proc.stderr.decode("utf-8", "replace").strip()
            if err and not err.startswith("#< CLIXML"):
                for line in err.splitlines()[:20]:
                    print("stderr: " + line, flush=True)
            return proc.rc, "\n".join(text)

    def wait_restart(self, boot_before):
        """Wait until the machine is back after a restart (new boot time)."""
        say("waiting for the restart (up to 10 minutes) ...")
        self.close()
        deadline = time.time() + 600
        time.sleep(20)
        last = ""
        while time.time() < deadline:
            if port_open(self.address, self.port):
                try:
                    self.connect()
                    boot, bad, _ = self.ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')")
                    if not bad and boot and boot != boot_before:
                        say("the machine is back (booted %s)" % boot)
                        return
                    last = "still the old boot session"
                except SystemExit:
                    raise
                except Exception as e:  # WinRM not ready yet, or still shutting down
                    last = "%s: %s" % (type(e).__name__, str(e)[:120])
                self.close()
            time.sleep(8)
        die(EXIT_CONNECT, "the machine did not come back within 10 minutes (%s)" % last)


def state_of(remote):
    out, bad, err = remote.ps(
        "$c = Get-CimInstance Win32_ComputerSystem; $o = Get-CimInstance Win32_OperatingSystem; "
        "'{0}|{1}|{2}|{3}|{4}' -f $env:COMPUTERNAME, $c.PartOfDomain, $c.Domain, $o.Caption, $o.LastBootUpTime.ToString('o')"
    )
    if bad or out.count("|") != 4:
        die(EXIT_CONNECT, "cannot read the machine state over WinRM: %s" % (err or out)[:300])
    name, part, domain, caption, boot = out.split("|")
    return {"name": name, "joined": part.strip().lower() == "true", "domain": domain, "os": caption, "boot": boot}


def join(req):
    for k in ("address", "port", "username", "password", "computer", "domain", "script"):
        if not req.get(k):
            die(EXIT_INPUT, "missing %s" % k)
    computer, domain = req["computer"].upper(), req["domain"].lower()
    remote = Remote(req)
    scheme = "https" if remote.https else "http"
    say("connecting to %s://%s:%d as %s (%s)" % (
        scheme, remote.address, remote.port, remote.username,
        "certificate pinned " + pretty_fp(remote.pin)[:23] + "..." if remote.https
        else "no TLS: NTLM/Kerberos message encryption, server identity NOT verified"))
    try:
        remote.connect()
        st = state_of(remote)
    except SystemExit:
        raise
    except Exception as e:
        die(EXIT_CONNECT, "WinRM connection or logon failed: %s: %s" % (type(e).__name__, str(e)[:300]))
    say("connected: %s, %s, %s" % (st["name"], st["os"],
                                   "member of " + st["domain"] if st["joined"] else "workgroup " + st["domain"]))
    if st["joined"] and st["domain"].lower() == domain:
        say("already a member of %s: nothing to do" % domain)
        print("RESULT joined=true computer=%s domain=%s" % (st["name"], st["domain"]), flush=True)
        return
    if st["joined"]:
        die(EXIT_SCRIPT, "the machine is a member of another domain (%s); leave it first" % st["domain"])

    path = "C:\\ProgramData\\adctl\\join-%s.ps1" % computer
    blob = base64.b64encode(req["script"].encode("utf-8-sig")).decode("ascii")
    _, bad, err = remote.ps(
        "$ErrorActionPreference='Stop'; $d='C:\\ProgramData\\adctl'; New-Item -ItemType Directory -Force -Path $d | Out-Null; "
        "$p='%s'; [IO.File]::WriteAllBytes($p, [Convert]::FromBase64String('%s')); "
        "& icacls $p /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' | Out-Null" % (path, blob))
    blob = None
    if bad:
        die(EXIT_SCRIPT, "could not place the join script on the machine: %s" % err[:300])
    say("join script placed in %s (Administrators and SYSTEM only)" % path)

    args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path, "-NoReboot"]
    for attempt in (1, 2, 3):
        say("running the join script (pass %d)" % attempt)
        rc, text = remote.run("powershell.exe", args)
        if rc != 0:
            remote.ps("Remove-Item -Force '%s' -ErrorAction SilentlyContinue; "
                      "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce' -Name 'adctl-join' -ErrorAction SilentlyContinue" % path)
            die(EXIT_SCRIPT, "the join script failed (exit %s); its message is above. The script copy on the machine was removed." % rc)
        boot = state_of(remote)["boot"]
        if "JOINED " in text or "already a member of" in text:
            break
        if "The computer was renamed" in text and attempt < 3:
            say("the computer was renamed to %s; restarting it to apply the name, then the join continues" % computer)
            # adctl continues itself; the RunOnce fallback of the script is not needed
            remote.ps("Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce' -Name 'adctl-join' -ErrorAction SilentlyContinue")
            remote.ps("& shutdown.exe /r /t 3 /f /c 'adctl: applying the new computer name before the domain join' | Out-Null")
            remote.wait_restart(boot)
            continue
        remote.ps("Remove-Item -Force '%s' -ErrorAction SilentlyContinue" % path)
        die(EXIT_SCRIPT, "the join script ended without joining; see its output above. The script copy on the machine was removed.")
    else:
        die(EXIT_SCRIPT, "still not joined after two restarts")

    say("joined; restarting the machine to finish (domain logons work after this restart)")
    boot = state_of(remote)["boot"]
    remote.ps("Remove-Item -Force '%s' -ErrorAction SilentlyContinue" % path)
    remote.ps("& shutdown.exe /r /t 3 /f /c 'adctl: finishing the domain join' | Out-Null")
    remote.wait_restart(boot)
    st = state_of(remote)
    if not (st["joined"] and st["domain"].lower() == domain):
        die(EXIT_VERIFY, "after the restart the machine reports domain=%s joined=%s" % (st["domain"], st["joined"]))
    out, _, _ = remote.ps("& nltest.exe /sc_verify:%s 2>&1 | Out-String" % domain)
    for line in out.splitlines():
        if line.strip():
            print("nltest: " + line.strip(), flush=True)
    left, _, _ = remote.ps("Test-Path '%s'" % path)
    say("verified: %s is a member of %s; join script on the machine: %s" % (
        st["name"], st["domain"], "STILL PRESENT - delete it" if left.strip().lower() == "true" else "removed"))
    remote.close()
    print("RESULT joined=true computer=%s domain=%s" % (st["name"], st["domain"]), flush=True)


def main():
    try:
        req = json.loads(sys.stdin.read())
    except ValueError:
        die(EXIT_INPUT, "bad request")
    mode = req.get("mode")
    if mode == "probe":
        probe(req)
    elif mode == "join":
        try:
            import pypsrp  # noqa: F401
        except ImportError:
            die(EXIT_INPUT, "the Python module pypsrp is not installed in the adctl environment "
                            "(pip install pypsrp in the adctl venv; adctl install does this)")
        join(req)
    else:
        die(EXIT_INPUT, "unknown mode")


main()
