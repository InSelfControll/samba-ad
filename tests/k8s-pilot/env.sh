# Shared settings for the K8s / NixOS pilot helpers (source me).
PILOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$PILOT_DIR/../.." && pwd)
export LIBVIRT_DEFAULT_URI='qemu+ssh://mc@10.0.11.23/system?keyfile=/root/.ssh/id_rsa&no_tty=1'
POOL=VMs
POOL_PATH=/home/ofir/Desktop/Sumsong-M.2/VMs
BASE_IMG_LOCAL=$REPO/tests/vm-pilot/images/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2
BASE_VOL=adk8s-base-rocky9.qcow2
SSH_PUBKEY=$(cat /root/.ssh/id_rsa.pub)
K3S_VERSION='v1.37.3+k3s1'
REALM=ADK8S.INTERNAL
DOMAIN=adk8s.internal
NETBIOS=ADK8S
DC1_IP=10.0.11.9
DC2_IP=10.0.11.254
LAN_GW=10.0.11.1
export KUBECONFIG=$PILOT_DIR/secrets/kubeconfig
vssh() { ssh -i /root/.ssh/id_rsa -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 \
  -o UserKnownHostsFile="$PILOT_DIR/known_hosts" -o StrictHostKeyChecking=accept-new "$@"; }
vscp() { scp -i /root/.ssh/id_rsa -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 \
  -o UserKnownHostsFile="$PILOT_DIR/known_hosts" -o StrictHostKeyChecking=accept-new "$@"; }
vm_ip() { # DHCP address of a VM via the qemu guest agent
  virsh domifaddr "$1" --source agent 2>/dev/null | awk '$4 ~ /^10\.0\.11\./ {sub("/.*","",$4); print $4; exit}'; }
# kubectl on the server node (no kubectl binary on the controller); stdin is passed through
k() { local q; q=$(printf '%q ' "$@"); vssh root@"${N1:=$(vm_ip adk8s-n1)}" "kubectl $q"; }
# node addresses (DHCP): cached in tmp/nodes.env, refresh with `rm tmp/nodes.env`
if [[ ! -s $PILOT_DIR/tmp/nodes.env ]]; then
  printf 'N1=%s\nN2=%s\nCLIENT=%s\n' "$(vm_ip adk8s-n1)" "$(vm_ip adk8s-n2)" "$(vm_ip adk8s-client)" > "$PILOT_DIR/tmp/nodes.env"
fi
. "$PILOT_DIR/tmp/nodes.env"
