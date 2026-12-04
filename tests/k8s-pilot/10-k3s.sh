#!/bin/bash
# Install a pinned k3s on the two node VMs: n1 = server (control plane + dc1), n2 = agent (dc2).
# No traefik (no HTTP ingress) and no servicelb (no generic load balancer) — DCs are reached on their own LAN IPs.
set -euo pipefail
. "$(dirname "$0")/env.sh"
N1=$(vm_ip adk8s-n1); N2=$(vm_ip adk8s-n2)
echo "n1=$N1 n2=$N2 k3s=$K3S_VERSION"
for n in $N1 $N2; do
  vssh root@$n 'systemctl is-active chronyd >/dev/null && chronyc tracking | grep -q "Leap status     : Normal"' \
    || { echo "node $n: time not synchronized" >&2; exit 1; }
  vssh root@$n 'mkdir -p /root/k3s-install && curl -sfL -o /root/k3s-install/install.sh https://get.k3s.io && sha256sum /root/k3s-install/install.sh'
done
vssh root@$N1 "INSTALL_K3S_VERSION='$K3S_VERSION' sh /root/k3s-install/install.sh server \
  --disable traefik --disable servicelb --node-ip $N1 --tls-san $N1 \
  --node-label samba-ad/dc-node=dc1 --write-kubeconfig-mode 600"
TOKEN=$(vssh root@$N1 cat /var/lib/rancher/k3s/server/node-token)
vssh root@$N2 "umask 077; mkdir -p /etc/rancher/k3s; cat > /etc/rancher/k3s/agent-token" <<<"$TOKEN"
vssh root@$N2 "INSTALL_K3S_VERSION='$K3S_VERSION' K3S_URL=https://$N1:6443 K3S_TOKEN_FILE=/etc/rancher/k3s/agent-token \
  sh /root/k3s-install/install.sh agent --node-ip $N2 --node-label samba-ad/dc-node=dc2"
umask 077
vssh root@$N1 cat /etc/rancher/k3s/k3s.yaml | sed "s#https://127.0.0.1:6443#https://$N1:6443#" > "$PILOT_DIR/secrets/kubeconfig"
vssh root@$N1 'k3s kubectl get nodes -o wide --show-labels'
