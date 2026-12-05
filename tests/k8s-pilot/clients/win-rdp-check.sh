#!/bin/bash
# RDP login of an ADK8S domain user to a Windows pilot VM, headless from the controller:
# xfreerdp under Xvfb, the password on stdin (/from-stdin; never argv), then the session
# is checked ON the machine through the guest agent (quser, Security 4624, LSM 21/22)
# and a screenshot of the Xvfb display is kept.      win-rdp-check.sh VM ADDRESS [USER=k8suser]
set -uo pipefail
. "$(dirname "$0")/env.sh"
vm=$1 addr=$2 user=${3:-k8suser}
W=$REPO/tests/vm-pilot; export WINVM=$vm
shot=$REPO/tests/vm-pilot/shots/$vm-rdp-$user-adk8s.png
log=$CL_DIR/logs/win-rdp-$vm.log; exec > >(tee "$log") 2>&1
echo "== RDP $NETBIOS\\$user -> $vm ($addr)  $(date -u +%FT%TZ)"
start=$(date -u +%FT%TZ)
disp=:$((90 + RANDOM % 9))
Xvfb "$disp" -screen 0 1280x800x24 >/dev/null 2>&1 & xv=$!
sleep 1
( cat "$SEC/user_$user" | DISPLAY=$disp timeout 120 xfreerdp /v:"$addr" /u:"$user" /d:"$NETBIOS" /from-stdin /cert:ignore /sec:nla /size:1280x800 >"$CL_DIR/tmp/xfreerdp-$vm.log" 2>&1 ) & fr=$!
sleep 50
WINEXEC_WAIT=120 "$W/winexec.py" "quser 2>&1; Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | ? { \$_.Properties[5].Value -eq '$user' } | Select-Object -First 1 | % { '4624 logon type ' + \$_.Properties[8].Value + ' ' + \$_.Properties[6].Value + '\\' + \$_.Properties[5].Value }; Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 6 | ? TimeCreated -gt (Get-Date).AddMinutes(-3) | % { \$_.TimeCreated.ToString('HH:mm:ss') + ' id=' + \$_.Id + ' ' + (\$_.Message -split [char]10)[0] }; Test-Path C:\\Users\\$user" > "$CL_DIR/tmp/rdp-$vm.out" 2>&1
cat "$CL_DIR/tmp/rdp-$vm.out"
DISPLAY=$disp import -window root "$shot" 2>/dev/null || xwd -root -display "$disp" 2>/dev/null | convert xwd:- "$shot" 2>/dev/null || true
[[ -s $shot ]] && echo "screenshot: $shot"
kill $fr 2>/dev/null; pkill -P $fr 2>/dev/null; sleep 2; kill $xv 2>/dev/null
grep -iE 'error|fail' "$CL_DIR/tmp/xfreerdp-$vm.log" | grep -viE 'certificate|xkb|keyboard|rail|drdynvc|clipboard' | head -5
if grep -qiE "^ *>?$user +rdp-tcp#[0-9]+ +[0-9]+ +Active" "$CL_DIR/tmp/rdp-$vm.out"; then echo "RDP-OK $NETBIOS\\$user Active on $vm"; else echo "RDP-FAIL"; exit 1; fi
