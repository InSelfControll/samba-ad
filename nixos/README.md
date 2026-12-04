# nixos/

Native NixOS client integration for the Samba AD domain. Documentation:
[docs/nixos-client.md](../docs/nixos-client.md); pilot evidence:
[tests/results/nixos-pilot-2026-12-04.md](../tests/results/nixos-pilot-2026-12-04.md).

```
samba-ad-client.nix   the module (services.sambaAdClient.*)
policy/*.json         effective access policies exported from the Ansible data model
                      (ansible/playbooks/export-nixos-policy.yml); never hand-edited
test/eval.nix         evaluation test: nix-instantiate --eval --strict test/eval.nix -A checks
pilot/                the booted pilot VM "adnix-client" (ADPILOT.INTERNAL):
  configuration.nix     VM configuration importing the module
  image.nix             nix-build pilot/image.nix -A image -> result/nixos.qcow2 (unprivileged)
  deploy.sh             nixos-rebuild switch --target-host from the user's PC
  verify.sh             evidence checks (join, identities, logins, sudo, ACLs, break-glass,
                        idempotent rebuild, reboot)
  controller.pub        SSH key authorized for root/breakglass on the pilot VM
```

Quick checks without a VM:

```bash
nix-instantiate --eval --strict nixos/test/eval.nix -A checks   # every value must be true
nix-instantiate nixos/test/eval.nix -A system                   # the system derivation instantiates
```
