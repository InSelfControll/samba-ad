#!/usr/bin/env python3
"""Password SSH login over a pty, password read from a 0600 file (never argv/env).
Answers every password prompt (SSH keyboard-interactive/password AND a later sudo
prompt) with the same password, at most --prompts times.
  pwssh.py [--prompts N] USER@HOST PASSWORD_FILE 'remote command'
Prints the session output (PAM messages included: the client is not quiet); exit = ssh's."""
import os, pty, select, sys, time
args = sys.argv[1:]
prompts = 1
if args[0] == "--prompts":
    prompts = int(args[1]); args = args[2:]
target, pwfile, cmd = args
pw = open(pwfile).read().rstrip("\r\n")
argv = ["ssh", "-tt", "-o", "PreferredAuthentications=keyboard-interactive,password",
        "-o", "PubkeyAuthentication=no", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=INFO",
        "-o", "ConnectTimeout=15", "-o", "NumberOfPasswordPrompts=1", target, cmd]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", argv)
buf = b""; seen = 0; sent = 0; start = time.time()
while time.time() - start < 60:
    r, _, _ = select.select([fd], [], [], 1)
    if fd not in r:
        continue
    try:
        d = os.read(fd, 4096)
    except OSError:
        break
    if not d:
        break
    buf += d
    low = buf.lower()
    n = low.count(b"password:") + low.count(b"password for")
    if n > seen:
        seen = n
        if sent < prompts:
            os.write(fd, pw.encode() + b"\n"); sent += 1
        else:
            break          # refused and re-prompted (keyboard-interactive retries): give up
import signal
rc = None
for _ in range(20):
    p, status = os.waitpid(pid, os.WNOHANG)
    if p:
        rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 255
        break
    time.sleep(0.1)
if rc is None:              # still asking for a password: the login was refused
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); rc = 255
out = buf.decode("utf-8", "replace").replace("\r", "")
sys.stdout.write("\n".join(l for l in out.split("\n") if "Permanently added" not in l))
sys.exit(rc)
