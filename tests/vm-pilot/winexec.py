#!/usr/bin/env python3
# Run a PowerShell command inside a pilot Windows VM via the qemu guest agent (LocalSystem).
# Usage: [WINVM=adpilot-win10b] winexec.py 'powershell here'   OR  winexec.py -b64 <base64-utf16le-script>
#        winexec.py -file 'C:\\path\\script.ps1' [args...]   (powershell -File)
import json, os, subprocess, sys, time, base64
VM=os.environ.get('WINVM','adpilot-win10')
URI='qemu+ssh://mc@10.0.11.23/system?keyfile=/root/.ssh/id_rsa&no_tty=1'
def va(cmd):
    p=subprocess.run(['virsh','-c',URI,'qemu-agent-command',VM,json.dumps(cmd)],
                     capture_output=True,text=True,timeout=120)
    if p.returncode!=0: sys.exit('virsh error: '+p.stderr)
    return json.loads(p.stdout)['return']
if sys.argv[1]=='-b64':
    args=['-EncodedCommand', sys.argv[2]]
elif sys.argv[1]=='-file':
    args=['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File']+sys.argv[2:]
else:
    enc=base64.b64encode(("$ProgressPreference='SilentlyContinue';"+sys.argv[1]).encode('utf-16-le')).decode()
    args=['-NoProfile','-NonInteractive','-EncodedCommand',enc]
r=va({'execute':'guest-exec','arguments':{'path':'powershell.exe','arg':args,'capture-output':True}})
pid=r['pid']
for _ in range(int(os.environ.get('WINEXEC_WAIT','300'))):
    st=va({'execute':'guest-exec-status','arguments':{'pid':pid}})
    if st.get('exited'): break
    time.sleep(1)
out=base64.b64decode(st.get('out-data','')).decode('utf-8','replace') if st.get('out-data') else ''
err=base64.b64decode(st.get('err-data','')).decode('utf-8','replace') if st.get('err-data') else ''
sys.stdout.write(out)
if err: sys.stderr.write('\n[stderr]\n'+err)
sys.exit(st.get('exitcode',0))
