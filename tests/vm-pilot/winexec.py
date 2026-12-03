#!/usr/bin/env python3
# Run a PowerShell command inside adpilot-win10 via the qemu guest agent (LocalSystem).
# Usage: winexec.py 'powershell here'   OR  winexec.py -b64 <base64-utf16le-script>
import json, subprocess, sys, time, base64
URI='qemu+ssh://mc@10.0.11.23/system?keyfile=/root/.ssh/id_rsa&no_tty=1'
def va(cmd):
    p=subprocess.run(['virsh','-c',URI,'qemu-agent-command','adpilot-win10',json.dumps(cmd)],
                     capture_output=True,text=True,timeout=120)
    if p.returncode!=0: sys.exit('virsh error: '+p.stderr)
    return json.loads(p.stdout)['return']
if sys.argv[1]=='-b64':
    args=['-EncodedCommand', sys.argv[2]]
else:
    enc=base64.b64encode(("$ProgressPreference='SilentlyContinue';"+sys.argv[1]).encode('utf-16-le')).decode()
    args=['-NoProfile','-NonInteractive','-EncodedCommand',enc]
r=va({'execute':'guest-exec','arguments':{'path':'powershell.exe','arg':args,'capture-output':True}})
pid=r['pid']
for _ in range(300):
    st=va({'execute':'guest-exec-status','arguments':{'pid':pid}})
    if st.get('exited'): break
    time.sleep(1)
out=base64.b64decode(st.get('out-data','')).decode('utf-8','replace') if st.get('out-data') else ''
err=base64.b64decode(st.get('err-data','')).decode('utf-8','replace') if st.get('err-data') else ''
sys.stdout.write(out)
if err: sys.stderr.write('\n[stderr]\n'+err)
sys.exit(st.get('exitcode',0))
