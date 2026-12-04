# GPO links

Group Policy is how **Windows** machines and users get their settings. A
Group Policy object (GPO) does nothing until it is **linked** to the domain
or to an OU; it then applies to the computers and users in that container and
below.

Linux hosts never evaluate GPOs: their access rules come from the
[access policy](/help/concepts#policy) only.

## What adctl does, and what it does not

On the [Organization](/help/organization) page, select an OU (or the domain
root) to see its **Group Policy links**:

| Action | Effect |
|---|---|
| **Link GPO** | adds an existing GPO to this OU |
| **Enforce / Stop enforcing** | an enforced link wins over *block inheritance* and over conflicting links further down |
| **Disable link / Enable link** | keeps the link but stops it applying |
| **Unlink** | removes the link; the GPO itself stays |

Each of these changes exactly one attribute of the OU (`gPLink`). Nothing in
SYSVOL changes, so no SYSVOL sync is needed and the change replicates with
the directory.

**Creating and editing GPOs is not done here.** Use *Group Policy
Management* (GPMC) from RSAT on a Windows admin workstation, connected to the
PDC emulator; after editing, the GPO's files must reach the other DC
(`samba-dc-sysvol-sync`). See [Add a Windows machine](/help/windows) for
joining that workstation.

## How links are evaluated

1. Local policy, then site, then domain, then each OU from the top down to
   the one holding the computer or user. Later wins.
2. Within one container the links are applied in list order; adctl appends a
   new link at the end.
3. An **enforced** link cannot be overridden further down.
4. A **disabled** link is skipped.

A machine applies computer policy at start-up and roughly every 90 minutes;
`gpupdate /force` applies it at once and `gpresult /r /scope computer` shows
which GPOs were applied and from where.

A link change is written on one DC and reaches the others with normal
directory replication, usually within seconds. A `gpupdate` run in the very
same moment may still be answered by a DC that has not received it yet: run
it again.

## Typical use

Give a set of workstations their own policy:

1. Create an OU, for example `OU=Kiosks,OU=Windows,OU=Computers`.
2. Move the computers into it (Servers → Windows table, or the OU's object
   list).
3. Select the OU and link the GPO.
4. On a machine: `gpupdate /force`, then `gpresult /r /scope computer`.

## A link to a deleted GPO

If a GPO was deleted in GPMC without removing its links, the link is shown
as **GPO deleted**. Unlink it.
