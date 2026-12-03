# Authorization model

**AD stores membership. Ansible stores policy.** Each access rule is written
exactly once, in `ansible/inventories/<env>/group_vars/all/access_policy.yml`:

```yaml
access_policy:
  linux_clients:                      # inventory group: every managed host
    login_groups: [linux-login-all]
  production:
    login_groups: [linux-login-production]
    sudo:
      - group: linux-admins-production
        runas: ALL
        commands: [ALL]
      - group: linux-app-writers
        runas: root
        commands: [/usr/bin/systemctl restart app.service, /usr/bin/systemctl status app.service]
    directories:
      - path: /srv/app
        owner: root
        group: linux-app-writers
        mode: "2770"                  # setgid → new files inherit the group
        acl:                          # applied as access AND default ACL entries
          - {group: linux-app-writers, perms: rwx}
          - {group: linux-app-readers, perms: rx}
```

- Keys are **inventory group names**. A host gets the union of the entries for
  every group it is in. Host membership is defined only in the inventory.
- The `effective_access_policy` filter (`ansible/filter_plugins/access_policy.py`)
  merges and validates the policy. It rejects unknown keys, invalid group
  names, non-absolute sudo commands, `recurse`/`recursive` on directories,
  system paths (`/`, `/etc`, `/usr`, `/var`, `/home`, `/root`) and the same
  directory defined differently by two groups.
- Derived artifacts:
  - `sssd.conf` → `simple_allow_groups` (login)
  - `/etc/sudoers.d/50-ad-access-policy` (validated with `visudo -cf`)
  - directory owner/group/mode + access ACLs + default ACLs (non-recursive)
  - NixOS: `nixos/policy/<group>.json` via `playbooks/export-nixos-policy.yml`
    (same filter, so the same result)

## Login messages (what a refused user sees)

`ansible/inventories/<env>/group_vars/all/login_messages.yml` holds the text
shown on the terminal when SSH refuses an AD account because of its **state**
(disabled, expired). It is deliberately **not** part of `access_policy`:

- It is not an access rule. Who may log in is still decided only by
  `login_groups`; the message never changes a decision.
- SSSD's `[pam]` section and the PAM stack are per host, not per group, so the
  text is **global**. It is a plain Ansible variable, so ordinary inventory
  precedence (`group_vars/<group>/login_messages.yml`) can still give a host
  group its own text without touching the `effective_access_policy` filter,
  whose Python and Rust ports therefore stay unchanged.
- Derived artifacts (`sssd_client` role): `sssd.conf` `pam_account_expired_message`
  / `pam_account_locked_message`, `/etc/security/ad-account-disabled.txt` printed
  by `pam_echo`, and `/etc/ssh/sshd_config.d/40-ad-login-messages.conf`
  (keyboard-interactive on). adctl shows the file read-only on the policy page.

```yaml
login_messages:
  disabled: "Your account is disabled. Contact IT."
  expired: "Your account has expired. Contact IT."
  reveal_before_password: true     # false: show `refused` for disabled accounts
  refused: "Login refused. Contact IT."
```

Measured behaviour and the enumeration trade-off:
[linux-clients.md#login-messages](linux-clients.md#login-messages).

## Groups

| AD group | Purpose |
|---|---|
| `linux-users` | default POSIX primary group for AD users |
| `linux-login-all` | may log in to every managed host |
| `linux-login-production` | may log in to production hosts |
| `linux-admins-production` | full sudo on production |
| `linux-app-readers` / `linux-app-writers` | read / write `/srv/app` |

Use **global security groups** with `gidNumber`. Nested groups work with SSSD's
`ad` provider, but keep nesting shallow and POSIX-enabled at every level.
`adposix audit` flags non-POSIX members of `linux-*` groups.

## Explicit non-rules

- **Domain Admins get no Linux privileges.** Nothing references them. Test B04
  checks that no sudoers file mentions them.
- Sudo rules never come from AD/SSSD (`sudoers: files` in `nsswitch.conf`).
- The break-glass user is local. It is excluded from SSSD lookups
  (`filter_users`) so an AD account with the same name can never shadow it.

## Change flow

1. Membership change (who) → AD (RSAT / `adposix member`). Takes effect within
   the cache window ([linux-clients.md](linux-clients.md#revocation)) with no Ansible run.
2. Policy change (what a group may do, where) → pull request to
   `access_policy.yml` → review → `ansible-playbook playbooks/linux-clients.yml`
   (run `--check --diff` first).
