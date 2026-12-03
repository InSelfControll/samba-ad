#!/bin/bash
# Measure SSSD group-change propagation to NEW SSH sessions on the real VMs.
# Toggles dave's membership of linux-app-writers on the PDC and times how long
# until a fresh SSH session for dave reflects the change. 5 trials each way.
cd /root/claude-remote/samba-ad/tests/vm-pilot
DC='root@10.0.11.7'; GRP=linux-app-writers; U=dave
ssh_dc(){ ssh -i /root/.ssh/id_rsa -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no "$DC" "$@"; }
# returns 0 if a NEW ssh session for dave on $1 shows GRP in id
sees(){ SSHPASS="$(tr -d '\r\n' < secrets/user_dave)" sshpass -e ssh -o PreferredAuthentications=keyboard-interactive -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 dave@$1 'id -nG' 2>/dev/null | grep -qw "$GRP"; }
member(){ ssh_dc "podman exec samba-dc adposix member $1 $GRP $U" >/dev/null 2>&1; }
HOST=10.0.11.5   # rocky (SELinux enforcing)
echo "# SSSD group propagation on $HOST (entry_cache_timeout=$(ssh_dc 'true'; echo 300))"
for dir in add remove; do
  echo "== direction: $dir =="
  for t in 1 2 3 4 5; do
    # set the opposite state first and let it settle
    if [ $dir = add ]; then member remove; else member add; fi
    sleep 8
    # ensure baseline reflected (new session shows the pre-state)
    member $dir; T0=$(date +%s)
    want=0; [ $dir = add ] && want=1
    res=timeout
    for s in $(seq 1 80); do
      if sees $HOST; then cur=1; else cur=0; fi
      if [ $cur = $want ]; then res=$(( $(date +%s) - T0 )); break; fi
      sleep 4
    done
    echo "trial $t: ${res}s"
  done
done
# leave dave out of the group at the end
member remove
echo DONE
