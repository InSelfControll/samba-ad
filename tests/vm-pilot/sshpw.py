#!/usr/bin/env python3
# Non-interactive SSH password login over a pty (no sshpass).
# usage: sshpw.py USER@HOST PASSWORD_FILE "remote command"
import sys, os, pty, time, select
target, pwfile, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
pw = open(pwfile).read().rstrip("\r\n")
argv = ["ssh","-o","PreferredAuthentications=keyboard-interactive,password",
        "-o","PubkeyAuthentication=no","-o","StrictHostKeyChecking=no",
        "-o","UserKnownHostsFile=/dev/null","-o","ConnectTimeout=15",
        "-o","NumberOfPasswordPrompts=1", target, cmd]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", argv)
buf=b""; sent=False; start=time.time()
while True:
    if time.time()-start > 40: break
    r,_,_ = select.select([fd],[],[],1)
    if fd in r:
        try: d=os.read(fd,4096)
        except OSError: break
        if not d: break
        buf+=d
        low=buf.lower()
        if not sent and (b"password:" in low or b"password for" in low):
            os.write(fd, pw.encode()+b"\n"); sent=True
    else:
        if sent and select.select([fd],[],[],0.2)==([],[],[]):
            pass
try:
    _,status=os.waitpid(pid,0); rc=os.WEXITSTATUS(status)
except Exception: rc=-1
out=buf.decode("utf-8","replace")
# strip the password prompt echo lines
sys.stdout.write(out)
sys.exit(rc)
