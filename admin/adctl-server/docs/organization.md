# Organization and OUs

The **Organization** page shows the directory as a tree: the organizational
units (OUs) you created, the built-in containers Active Directory needs, and
how many users, groups and computers sit in each. Select a node to see its
objects, rename or move it, delegate machine joins and manage its
[GPO links](/help/gpo-links).

## What an OU is for

An OU is a folder in the directory. It does three things:

- **Order.** Accounts of one department, one kind of server or one
  [team](/help/teams) are found in one place.
- **Windows policy.** Group Policy objects are linked to OUs; a computer or
  user gets the policies of every OU above it.
- **Delegation.** The right to join machines is given per OU: the join
  account may create computer accounts only where it was delegated.

An OU is **not** a security group. Putting a user into an OU grants nothing
on any Linux host: logins, sudo and file access come only from group
membership and the [access policy](/help/concepts#policy).

## The tree

- Every node shows its object counts. A node with sub-OUs can be collapsed.
- **system** marks built-in containers and OUs (`Users`, `Computers`,
  `Builtin`, `System`, `Domain Controllers`, …). They are shown so you can
  see what is in them and move ordinary objects out of `Users` and
  `Computers`, but adctl never renames, moves or deletes them.
- **protected** marks an OU with *Protect object from accidental deletion*
  set (in *Active Directory Users and Computers*, Object tab). adctl refuses
  to rename, move or delete it until the flag is cleared there.
- **team** marks an OU created by the [team wizard](/help/teams).

## Create, rename, move, delete

- **New OU**: name, parent (the domain root or any OU) and a description.
  Names may contain spaces and most punctuation; `, + " \ < > ; = /` are not
  accepted.
- **Rename or describe** and **Move this OU** keep everything inside the
  OU: objects, sub-OUs, the join delegation and the GPO links on the OU
  itself. GPOs linked to the *old parent* stop applying; those of the new
  parent start applying.
- **Delete OU** works only on an empty OU and asks for confirmation. Move or
  delete the contents first. Nothing is ever deleted recursively.

When an OU that the inventory uses for Linux joins is renamed or moved, adctl
rewrites the affected `ad_computer_ou` values in `hosts.yml`.

## Choosing an OU when you create something

Every form that creates an object has an **Organizational unit** field:

| Form | Default | Setting |
|---|---|---|
| New user | `CN=Users` | `ADCTL_USERS_OU` |
| New group or distribution list | `CN=Users` | `ADCTL_GROUPS_OU` |
| Linux machine (lab container, *Add machine over SSH*) | the inventory's `ad_computer_ou` (`OU=Linux,OU=Computers`) | `ADCTL_LINUX_OU` |
| Windows machine | `OU=Windows,OU=Computers` | `ADCTL_WINDOWS_OU` |
| Team | `OU=Teams` | `ADCTL_TEAMS_OU` |

Next to it, **…or create a new OU inside it** takes the name of an OU that
does not exist yet: it is created inside the selected one and used at once.
The settings are options of the adctl service (`/etc/adctl/adctl.env` on an
installed host).

## An OU for Linux servers

To keep, say, the production application servers in their own OU
`ProdApps`:

1. Create it. Either on **Organization → New OU** (tick *Linux servers* so
   the join account may use it), or simply type `ProdApps` into *…or create a
   new OU inside it* when you add the machine. It can live under
   `OU=Linux,OU=Computers` or anywhere else, for example
   `OU=ProdApps,OU=Servers`.
2. Choose it in **Servers → Add machine over SSH** (or *Add lab container*)
   under *OU for the computer account*. adctl writes
   `ad_computer_ou: OU=ProdApps,…` for that host into `hosts.yml` and gives
   `svc-linux-join` the right to create computer accounts in that OU, the
   same delegation it has on `OU=Linux,OU=Computers`. The join then creates
   the computer account there.
3. To make it the default for a whole inventory group, use **Servers → Where
   Linux machines join**: every machine of that group joined from then on
   lands in the OU.

A server that is **already joined** is moved on the Organization page (see
below); nothing has to be done on the server.

## Moving users, groups and computers

Tick the objects (one or many) on **Users**, **Groups**, in the Windows table
on **Servers**, or in the object list of an OU on this page, pick the target
and confirm. Only the place in the directory changes:

- the account name, password, UID/GID, group memberships and the SID stay
  the same, so Linux logins, sudo rules and file ownership are unaffected;
- a Linux machine keeps working after its computer account moved: SSSD and
  `adcli testjoin` find it by name, not by its place in the tree;
- a Windows machine stays joined; it picks up the GPOs of its new OU at the
  next policy refresh (`gpupdate /force` or a restart).

Built-in accounts and domain controllers cannot be moved from here.

## Not here

- OU-level permissions other than the join delegation (use *Active Directory
  Users and Computers*).
- Deleting a non-empty OU, or anything recursive.
- Creating and editing GPOs (GPMC); see [GPO links](/help/gpo-links).
