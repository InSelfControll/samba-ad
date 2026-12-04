#!/usr/bin/env python3
# Copy a local file into a pilot Windows VM through the qemu guest agent
# (guest-file-open/write/close as LocalSystem). Usage:
#   WINVM=adpilot-win10b winfile.py <local file> 'C:\ProgramData\adctl\join-X.ps1'
# No network path and no credential involved: the file travels inside the
# libvirt channel, base64 chunked.
import base64, json, os, subprocess, sys
URI='qemu+ssh://mc@10.0.11.23/system?keyfile=/root/.ssh/id_rsa&no_tty=1'
VM=os.environ.get('WINVM','adpilot-win10')
def va(cmd):
    p=subprocess.run(['virsh','-c',URI,'qemu-agent-command',VM,json.dumps(cmd)],capture_output=True,text=True,timeout=120)
    if p.returncode!=0: sys.exit('virsh error: '+p.stderr)
    return json.loads(p.stdout)['return']
src, dst = sys.argv[1], sys.argv[2]
data=open(src,'rb').read()
h=va({'execute':'guest-file-open','arguments':{'path':dst,'mode':'wb'}})
for i in range(0,len(data),32768):
    va({'execute':'guest-file-write','arguments':{'handle':h,'buf-b64':base64.b64encode(data[i:i+32768]).decode()}})
va({'execute':'guest-file-close','arguments':{'handle':h}})
print(f'wrote {len(data)} bytes to {dst} in {VM}')
