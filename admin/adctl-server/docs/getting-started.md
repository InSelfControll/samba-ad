# Getting started

## What adctl is

adctl is the administration console for a Samba Active Directory domain whose
Linux servers get their logins, sudo rights and shared directories from AD
groups. It has three parts that share one JSON API:

- **This web app**: users, groups, the access policy, servers, domain
  controllers, jobs and the audit log.
- **A desktop app** (`adctl-gui`) with the same tabs for admins who prefer a
  native window; it pins the server certificate and needs no access to the
  domain controllers itself.
- **The installer and operator CLI** (`adctl install`, `adctl status`, `adctl
  serve`), one binary that sets up the domain controller container and this
  web service.

Behind the scenes adctl runs the same tools an administrator would run by
hand (`adposix`, `samba-tool`, `ansible-playbook`, `dc-backup.sh`) and shows
you their output. Nothing is hidden: every change is a visible job or a form
whose effect you can verify on the hosts.

## The model: AD stores *who*, the policy stores *what*

Two sources of truth, each with one job:

| Question | Where it is answered | Where you edit it |
|---|---|---|
| Who exists, what are their uid/gid, which groups are they in? | Active Directory (users, groups, memberships, POSIX attributes) | **Users** and **Groups** |
| What may a group do, and on which hosts? | `access_policy.yml` in the Ansible inventory (login groups, sudo rules, directories) | **Policy** |
| Which hosts exist and which host groups are they in? | `hosts.yml` in the Ansible inventory | **Servers** |

A membership change takes effect on the hosts by itself, within the SSSD cache
window (minutes), because the hosts ask AD who is in which group. A policy
change is applied by running the Ansible playbook (**Policy → Apply + commit**),
which rewrites `sssd.conf`, `/etc/sudoers.d/50-ad-access-policy` and the
directory permissions on every managed host and commits the file to git.

**Group permissions** shows both sources joined per AD group: who is in the
group and exactly what that grants, host by host.

Three rules are built in and cannot be switched off:

- Nothing is granted implicitly. Domain Admins have no Linux rights unless an
  AD group they are in is listed in the policy.
- Sudo rules come only from the policy file, never from AD attributes.
- Directory permissions are never applied recursively; existing data is left
  alone.

## Roles

You log in with your AD account and password. Who gets in is decided by two AD
groups (names are server configuration; the defaults are shown):

| Group | Role | Can |
|---|---|---|
| `linux-identity-admins` | **admin** | see everything and change everything: create users, edit groups, edit and apply the policy, add servers, run backups |
| `linux-identity-viewers` | **viewer** | see everything; every write control is greyed out with an explanation |
| anyone else | — | rejected at login (`403`), the attempt is audited |

Disabled accounts are rejected even if they are in a role group. The role is
read at login from direct membership; after you add someone to a role group
they log out and in again.

These groups give rights in adctl only. They grant nothing on the Linux hosts
unless they also appear in the access policy, and they are shown on the Group
permissions page like every other `linux-*` group.

## Your first ten minutes

1. Open the **Dashboard**: DC health, replication, the age of the last backup,
   counts, recent jobs and audit events. Red tiles are things to look at now.
2. Read [Concepts](/help/concepts) once, in particular
   [the policy](/help/concepts#policy) and
   [permissions by group](/help/concepts#permissions-by-group).
3. Walk through the [how-to guides](/help/how-to) for the tasks you will do
   most: create a user, grant login on staging, give sudo for one command.
4. Skim [Limits and known issues](/help/limits) so the behaviour of offline
   hosts and cache timing does not surprise you later.
5. Keep [Troubleshooting](/help/troubleshooting) at hand for the first server
   you join.

Every page header has a **?** button that opens the help topic for that page.

## What the pages show

| Page | Shows | Admin actions |
|---|---|---|
| Dashboard | DC health, replication, last backup, user/group/server counts, recent jobs and audit events | — |
| Users | POSIX-enabled AD users: uid, gid, home, shell, enabled, groups | create, enable/disable, reset password |
| Groups | POSIX-enabled AD groups with gid, description and members | create, add/remove members |
| Policy | `access_policy.yml` per inventory group, the effective policy per host, the login messages | edit rules, Preview (check mode), Apply + commit |
| Group permissions | per AD group: members, login hosts, sudo, directories, adctl role, the policy keys involved | (read-only for everyone) |
| Servers | inventory hosts with live join state and effective policy | add a lab container, add a machine over SSH, join, remove |
| Domain controllers | `dc-health`, replication summary, FSMO owners, backup bundles, POSIX audit | run a backup |
| Jobs | history of playbook and backup runs with live output | — |
| Audit log | who did what, when, from where, with what result | — |
