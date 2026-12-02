# POSIX identities (RFC2307) and `adposix`

## Attributes

| Object | Attribute | Notes |
|---|---|---|
| user | `uidNumber` | unique across the domain; allocated or preserved |
| user | `gidNumber` | primary group; must equal a POSIX group's `gidNumber` |
| user | `unixHomeDirectory` | default `/home/<user>` |
| user | `loginShell` | default `/bin/bash` |
| group | `gidNumber` | unique across the domain |

The domain is provisioned with `--use-rfc2307`. These attributes are in Samba's
stock schema, so there is **no schema extension**. SSSD reads them with
`ldap_id_mapping = false`, and group membership comes from the normal AD
`member` attribute. Objects without `uidNumber`/`gidNumber` are invisible to
Linux, which keeps ordinary Windows-only accounts off Linux hosts.

## `adposix` (runs inside the DC container)

```
podman exec samba-dc adposix [--json] <command>

range set --uid MIN-MAX --gid MIN-MAX [--existing passwd|group file]... [--force]
range show
group ensure NAME [--gid N] [--description TEXT] [--ou OU=...]
user  ensure NAME [--given G] [--surname S] [--uid N] [--primary-group G]
                  [--home PATH] [--shell PATH] [--ou OU=...] [--password-stdin]
user  disable NAME | user enable NAME
member add|remove GROUP MEMBER...
show NAME
audit [--prefix linux-] [--existing passwd|group file]...
```

Every command is idempotent and prints `ok` (nothing to do) or `changed`.
`--json` gives machine-readable output (`changed`, `messages`, attributes) for
Ansible's `command` module. Exit codes: 0 success, 1 error, 3 audit found problems.

### Allocation and concurrency

- The range and counters are stored **in AD**, on the standard RFC2307 NIS
  domain object `CN=<netbios>,CN=ypservers,CN=ypServ30,CN=RpcServices,CN=System,<base>`.
  The counters are `msSFU30MaxUidNumber`/`msSFU30MaxGidNumber` (the same ones
  the old Windows "UNIX Attributes" tab used). The range is a
  `adposix:uid=…;gid=…` token in its `description`.
- Allocation runs **only on the PDC emulator** (`adposix` refuses elsewhere).
  That gives a single writer in a multi-master domain, so two DCs can never
  hand out the same number.
- Inside an ldb transaction, the counter is advanced with a delete-old/add-new
  modify (compare-and-swap). Each candidate is checked for uniqueness in the
  directory, and IDs already used (for example preserved migration IDs inside
  the range) are skipped.
- Measured: 20 parallel `group ensure` calls got 20 distinct GIDs, and the
  audit was clean afterwards.
- Explicit IDs (`--uid`/`--gid`) are for **migration**. They are rejected if
  already in use, and they never overwrite an existing different value.
- After a PDC-emulator FSMO transfer, run `adposix` on the new holder. The
  counters move with the directory.

### Safeguards

- Built-in/critical objects (`isCriticalSystemObject` or RID < 1000:
  Administrator, krbtgt, Domain Admins, …) never get POSIX attributes
  unless `--allow-builtin` is given.
- Names must be valid POSIX names (lowercase, ≤ 32 chars).
- New users get a random 32-character password unless `--password-stdin` is used.
  Passwords are never accepted as arguments.
- `audit` reports duplicate uid/gid numbers, users with partial POSIX
  attributes, primary GIDs without a matching group, non-POSIX members of
  `linux-*` groups, IDs outside the reserved range (informational) and
  collisions with supplied local passwd/group files. Test B10 injects a
  duplicate and expects exit 3.

### Windows-side editing

RSAT → ADUC → *View → Advanced Features* → user/group → **Attribute Editor**
→ `uidNumber`, `gidNumber`, `unixHomeDirectory`, `loginShell`. This is the
supported way since the "UNIX Attributes" tab was removed in Windows Server
2016 RSAT. Manual edits bypass allocation, so run `adposix audit` afterwards
(or schedule it).

## Choosing the range

1. Collect `getent passwd/group` and data ownership from every host ([discovery.md](discovery.md)).
2. Pick a range above every local and existing ID (default proposal `200000-299999`;
   SSSD's own ID-mapping range isn't used because `ldap_id_mapping = false`).
3. `adposix range set --uid … --gid … --existing host1.passwd --existing host1.group …`
   (refuses overlaps).
4. To preserve existing IDs during migration, create users/groups with
   `--uid`/`--gid` equal to their current values. They may be outside the
   range; `audit` lists them as informational.
