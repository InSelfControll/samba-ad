# NixOS client (native module)

> **Status: booted and tested** (2026-12-04) on `adnix-client`, a NixOS 25.11 VM
> built from `nixos/pilot/`, joined to the pilot domain `ADPILOT.INTERNAL`
> alongside the Ansible-managed Rocky 9 and Ubuntu 20.04 clients:
> [tests/results/nixos-pilot-2026-12-04.md](../tests/results/nixos-pilot-2026-12-04.md)
> (24 checks, 0 failures).

The module `nixos/samba-ad-client.nix` is the NixOS counterpart of the four
Ansible roles (`local_breakglass`, `ad_client_join`, `sssd_client`,
`access_policy`). It uses only native options — `services.sssd`,
`security.krb5`, `security.pam`, `security.sudo`, `services.openssh`,
`systemd.services`/`systemd-tmpfiles` — never edits generated files, and
consumes **the same access policy** as the Ansible hosts, exported as JSON:

```bash
cd ansible && ../.venv/bin/ansible-playbook -i <inventory>/hosts.yml playbooks/export-nixos-policy.yml \
   -e nixos_groups=production -e out=$PWD/../nixos/policy/<name>.json
```

The exported file for the pilot inventory is `nixos/policy/adpilot-production.json`
(identical to the example `production.json`).

## Usage

```nix
{ imports = [ /path/to/samba-ad/nixos/samba-ad-client.nix ];
  services.sambaAdClient = {
    enable = true;
    realm = "AD.EXAMPLE.COM";                       # domain defaults to the lower-case realm
    adServers = [ ];                                # [] = DNS SRV discovery
    policyFile = ./policy/production.json;          # exported effective policy
    join = {
      user = "svc-linux-join";
      passwordFile = "/var/lib/samba-ad-join/password";   # RUNTIME path, 0600 root; never the Nix store
      computerOu = "OU=Linux,OU=Computers,DC=ad,DC=example,DC=com";
    };
    loginMessages.disabled = "Your account is disabled. Contact IT.";   # defaults match login_messages.yml
  };
  users.users.breakglass = { isNormalUser = true; extraGroups = [ "wheel" ]; };  # local emergency admin
}
```

The host must resolve through the DCs (`networking.nameservers`), and
`services.openssh.enable = true` for SSH logins.

### What the module configures

| Piece | Option / unit | Notes |
|---|---|---|
| Kerberos | `security.krb5` (libdefaults, domain_realm) | `security.pam.krb5.enable = false`: SSSD is the only AD authentication path (NixOS would otherwise add `pam_krb5` + `pam_ccreds` to every stack) |
| SSSD | `services.sssd.config` | same `sssd.conf` as the role: `id_provider = ad`, `ldap_id_mapping = false`, `access_provider = ad` with `ad_access_filter = ${AD_ACCESS_FILTER}` (or `simple` + `simple_allow_groups` with `accessProvider = "simple"`), `ad_gpo_access_control = disabled`, cache/offline settings, `filter_users/groups` for root and the break-glass user. NixOS additions: `shell_fallback = /run/current-system/sw/bin/bash` (AD `loginShell` is `/bin/bash`, which does not exist here) and `allowed_shells = *`. `sssd.service` has `ConditionPathExists=/etc/krb5.keytab` so an unjoined host is not "degraded" |
| Access filter | `samba-ad-access-filter.service` (oneshot, `Before=sssd.service`, `Requires`d by it) + `.timer` (`accessFilterRefresh`, default `1h`) | runs the same helper as the Ansible role (`ansible/roles/sssd_client/files/ad-access-filter.py`, shipped by `nixos/pilot/deploy.sh`) with `--format env`: resolves the login groups' DNs in AD as the machine (`kinit -k`, `ldapsearch -Y GSSAPI`, `SASL_PATH` to nixpkgs' cyrus-sasl GSSAPI plugin) and writes `/var/lib/samba-ad-client/access-filter.env`, which `services.sssd.environmentFile` substitutes into `sssd.conf` at every SSSD start. Fail-closed: the unit keeps an existing file when no DC answers, `sssd.service` has `AssertPathExists=` on it, so SSSD never runs with an empty filter; the timer restarts SSSD only when a DN changed ([linux-clients.md#access-provider](linux-clients.md#access-provider)) |
| PAM account | `security.pam.services.*.sssdStrictAccess = true` + a `pam_localuser` skip line | the NixOS default `account sufficient pam_sss.so` **ignores an SSSD denial**: an AD user in no login group could log in (found on the pilot). Strict mode makes the denial final; `pam_localuser` lets `/etc/passwd` accounts (root, break-glass) skip `pam_sss` so they do not depend on SSSD running (also found: break-glass locked out with SSSD stopped) |
| Cache / revocation | `revocationWindow` (default 300; `entryCacheTimeout` is the deprecated old name) | the role's `sssd_revocation_window` ([linux-clients.md#revocation](linux-clients.md#revocation)): `entry_cache_timeout`/`memcache_timeout` = window/2, `refresh_expired_interval` = ¾ of that, `pam_id_timeout` = `pac_lifetime` = min(5, window/4), `pam_initgroups_scheme = always`. Found on the pilot with the `ad` access provider: without them a disabled user's **key** login still passed on NixOS (the account state came from a stale cached entry) while every other client refused it |
| Login messages | `pam_echo` after `pam_sss` in the sshd auth stack, `KbdInteractiveAuthentication yes`, `pam_account_expired_message` | identical behaviour to the roles ([linux-clients.md](linux-clients.md#login-messages)); `loginMessages.enable = false` turns it off |
| Home directories | `security.pam.services.{sshd,login}.makeHomeDir`, `homeDirUmask` (default `0077`) | `/home/<user>` from `unixHomeDirectory`, created 0700 on first login |
| Sudo | `security.sudo.extraRules` from the policy; `system.nssDatabases.sudoers = [ "files" ]` | FHS command paths (`/usr/bin/…`) are rewritten to `commandPrefix` (`/run/current-system/sw/bin/`) so one policy serves both worlds; `runas: ALL` → `ALL:ALL` |
| Managed directories | `samba-ad-directories.service` (oneshot, `systemd-tmpfiles --create <generated conf>`) | NOT in the global `systemd.tmpfiles.rules`: that runs at early boot before SSSD can resolve AD groups and would fail. The unit waits for every policy group to resolve, applies mode/owner/group, access ACL and default ACL (non-recursive), re-runs on every boot and whenever the policy changes |
| Join | `samba-ad-join.service` (oneshot, `adcli join --stdin-password`, `--host-fqdn`, `--domain-ou`) | runs when **no keytab exists and the password file is present**; at boot, or started by hand after the secret was delivered (`systemctl start samba-ad-join`). It then restarts SSSD and starts the directories unit. Never re-joins |

## Delivering the join password at run time

The password must not be in the Nix store (the module asserts the path does
not start with `/nix/store`). Options: sops-nix/agenix, a secondary disk/ISO,
or — what the pilot did — `scp` after first boot:

```bash
ssh root@adnix-client 'umask 077; mkdir -p /var/lib/samba-ad-join; cat > /var/lib/samba-ad-join/password' < join_password
ssh root@adnix-client 'systemctl start samba-ad-join && rm /var/lib/samba-ad-join/password'
```

After the join the file can be removed; the unit's condition then reads
"unmet" on every boot, which is the intended steady state.

## Building a VM image without root (what the pilot did)

`nixos/pilot/image.nix` builds a qcow2 (`make-disk-image.nix`, BIOS/GRUB,
single ext4 root, `boot.growPartition`) with `nix-build` as an unprivileged
user; `nixos/pilot/configuration.nix` is the VM's configuration (DHCP, DNS =
the DCs, SSH key, break-glass user, the module). The image was uploaded to
libvirt with `virsh vol-create-as/vol-upload/vol-resize` and defined on the
test VLAN. Later changes go through `nixos-rebuild switch --target-host`
(`nixos/pilot/deploy.sh`). `nixos/pilot/verify.sh` is the evidence script.

## Evaluation test

`nixos/test/eval.nix -A checks` asserts, without a VM, every property the
pilot showed to matter (strict PAM account line, `pam_localuser`, no
`pam_krb5`, `pam_echo` + keyboard-interactive, mkhomedir umask, sssd.conf
contents, rewritten sudo paths, `sudoers: files`, directories unit ordered
after SSSD and absent from boot tmpfiles, join-once conditions, password path
outside the store). `-A system` instantiates the full system derivation.

## Differences from the Ansible-managed clients

- No `oddjob`: `pam_mkhomedir` creates homes (0700, like Debian's
  `pam_mkhomedir` and unlike Rocky's `oddjobd`).
- AD shells: `/bin/bash` from AD becomes `/run/current-system/sw/bin/bash`
  through `shell_fallback`; `getent passwd` shows the NixOS path.
- Sudo is rendered into `/etc/sudoers` by NixOS, not into `/etc/sudoers.d/`.
- Directory ownership/ACLs are applied by a unit after SSSD, not by Ansible at
  play time; the resulting `getfacl` output is identical.
- Revocation/propagation behaviour is SSSD's and unchanged
  ([linux-clients.md](linux-clients.md#revocation)).
