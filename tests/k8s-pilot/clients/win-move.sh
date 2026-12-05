#!/bin/bash
# Move an EXISTING pilot Windows VM from ADPILOT.INTERNAL to ADK8S.INTERNAL through
# the K8s adctl app's "Add Windows machine" one-time-script flow, driven over the
# qemu guest agent (LocalSystem; tests/vm-pilot/winexec.py, winfile.py):
#   1. check that the local administrator `code` works (password from /root/.win10_pw,
#      copied into the guest as a temp file and deleted at once) - the fallback login
#      once the machine is no longer in a domain;
#   2. leave the old domain locally (Win32_ComputerSystem.UnjoinDomainOrWorkgroup,
#      no domain credentials: the ADPILOT DCs are being retired) and set DNS to the
#      K8s DC pods; reboot;
#   3. POST /api/v1/windows {name} -> pre-staged computer account in
#      OU=Windows,OU=Computers + one-time script URL; download it ONCE into the
#      git-ignored tmp/ (0600; it carries the one-time machine password), copy it into
#      the guest, run it (same name -> no rename pass), delete both copies;
#   4. reboot, GET /api/v1/windows/{name} -> joined; nltest /sc_verify on the machine.
#   win-move.sh VM COMPUTERNAME          e.g. win-move.sh adpilot-win10 ADPILOT-WIN10
set -euo pipefail
. "$(dirname "$0")/env.sh"
vm=$1 cname=${2^^}
case $vm in adpilot-win10|adpilot-win10b) ;; *) echo "refusing $vm" >&2; exit 2;; esac
W=$REPO/tests/vm-pilot; export WINVM=$vm
exec > >(tee "$CL_DIR/logs/win-move-$vm.log") 2>&1
wx() { WINEXEC_WAIT=${WAIT:-300} "$W/winexec.py" "$@"; }
wait_agent() { for _ in $(seq 1 90); do sleep 5; wx '$env:COMPUTERNAME' >/dev/null 2>&1 && return 0; done; echo "guest agent did not come back"; exit 1; }
reboot_vm() { wx 'shutdown /r /t 5 /c adctl-move' >/dev/null || true; sleep 40; wait_agent; }
echo "== $vm ($cname) -> $REALM  $(date -u +%FT%TZ)"
# 1. local admin works
"$W/winfile.py" /root/.win10_pw 'C:\Windows\Temp\lp.txt' >/dev/null
o=$(wx '$p=(Get-Content C:\Windows\Temp\lp.txt -Raw).Trim(); Remove-Item C:\Windows\Temp\lp.txt -Force; Add-Type -AssemblyName System.DirectoryServices.AccountManagement; (New-Object System.DirectoryServices.AccountManagement.PrincipalContext("Machine")).ValidateCredentials("code",$p)')
[[ $o == *True* ]] || { echo "local admin 'code' does not validate: refusing to leave the domain"; exit 1; }
echo "local administrator 'code' validated (Administrators member)"
# 2. leave the old domain, DNS -> the K8s DCs
st=$(wx '$c=Get-CimInstance Win32_ComputerSystem; "$($c.PartOfDomain) $($c.Domain)"')
echo "before: PartOfDomain/Domain = $st"
if [[ $st == *adpilot.internal* ]]; then
  wx '$r=(Get-WmiObject Win32_ComputerSystem).UnjoinDomainOrWorkgroup($null,$null,0); "UnjoinDomainOrWorkgroup rc=$($r.ReturnValue)"; if ($r.ReturnValue -ne 0) { exit 1 }
      $r=(Get-WmiObject Win32_ComputerSystem).JoinDomainOrWorkgroup("WORKGROUP",$null,$null,$null,0); "workgroup rc=$($r.ReturnValue)"'
fi
wx "Get-NetAdapter | ? Status -eq Up | % { Set-DnsClientServerAddress -InterfaceIndex \$_.ifIndex -ServerAddresses ('$DC1_IP','$DC2_IP') }; Clear-DnsClientCache; Get-DnsClientServerAddress -AddressFamily IPv4 | ? ServerAddresses | % { 'dns ' + (\$_.ServerAddresses -join ',') }; (Resolve-DnsName -Type SRV _ldap._tcp.$DOMAIN | ? Type -eq SRV | % NameTarget) -join ' '"
if [[ $st == *adpilot.internal* ]]; then reboot_vm; fi
wx '$c=Get-CimInstance Win32_ComputerSystem; "after leave: $($c.Name) PartOfDomain=$($c.PartOfDomain) Workgroup/Domain=$($c.Domain)"'
# 3. pre-stage in the K8s app, one-time script
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
api GET "/api/v1/windows/$cname" >/dev/null
if [[ $CODE == 200 ]]; then echo "$cname already known to the app: $(cat "$CL_DIR/tmp/out" | cut -c1-200)"; else
  api POST /api/v1/windows "{\"name\":\"$cname\",\"description\":\"pilot VM $vm moved from ADPILOT\"}" > "$CL_DIR/tmp/win-$cname.json"
  [[ $CODE == 201 ]] || { echo "create -> $CODE $(cat "$CL_DIR/tmp/out")"; exit 1; }
fi
[[ -s $CL_DIR/tmp/win-$cname.json ]] || { echo "no script URL (machine pre-staged earlier: regenerate in the app)"; exit 1; }
url=$(jq_ 'd["script_url"]' < "$CL_DIR/tmp/win-$cname.json"); [[ $url == http* ]] && url=${url#"$BASE"}; echo "pre-staged: $(jq_ 'd["machine"]["dn"] if "dn" in d["machine"] else d["machine"]' < "$CL_DIR/tmp/win-$cname.json" | cut -c1-160)"
s=$CL_DIR/tmp/join-$cname.ps1; (umask 077; curl -sk -b "$CJ" -o "$s" -w '%{http_code}\n' "$BASE$url")
grep -q "DnsServers" "$s" && echo "script downloaded once ($(wc -c < "$s") bytes), DNS line: $(grep -m1 '\$DnsServers' "$s" | tr -d '\r')" || { echo "download failed"; rm -f "$s"; exit 1; }
c=$(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' "$BASE$url"); echo "second download -> $c (one-time)"
wx 'New-Item -ItemType Directory -Force C:\ProgramData\adctl | Out-Null' >/dev/null
"$W/winfile.py" "$s" "C:\\ProgramData\\adctl\\join-$cname.ps1"; rm -f "$s"
WAIT=600 wx -file "C:\\ProgramData\\adctl\\join-$cname.ps1" || echo "(script exit $?)"
wx "Remove-Item -Force C:\\ProgramData\\adctl\\join-$cname.ps1 -ErrorAction SilentlyContinue" >/dev/null || true
# 4. reboot, verify
reboot_vm
wx "\$c=Get-CimInstance Win32_ComputerSystem; \"PartOfDomain=\$(\$c.PartOfDomain) Domain=\$(\$c.Domain) Name=\$(\$c.Name)\"; nltest /sc_verify:$DOMAIN | Select-Object -First 4"
sleep 20; api GET "/api/v1/windows/$cname" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("app:", d.get("status"), d.get("dns_host_name"), d.get("dns_a"), d.get("operating_system"))'
