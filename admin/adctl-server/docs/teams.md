# Teams

A **team** bundles what a group of people usually needs in the directory:

| Part | Name | Purpose |
|---|---|---|
| OU | the team name, under `OU=Teams` (or a parent you choose) | a place for the team's groups and, if you want, its accounts and machines |
| Security group | `team-<slug>` with a POSIX gid | the thing you name in the [access policy](/help/concepts#policy) to give the team login, sudo or directory access |
| Distribution list (optional) | `dl-<slug>`, address `<slug>@<mail domain>` | a mail address for the team; see [Distribution lists](/help/distribution-lists) |
| Manager (optional) | `managedBy` on the OU and the list | who to ask; informational, grants nothing |

## Create a team

**Teams → New team**. Give the name; the *slug* (short lower-case name) is
derived from it unless you type one. Choose the parent OU, tick *Create a
distribution list* if the team needs a mail address, pick a manager and the
initial members.

The wizard then creates the OU, the security group (the gid is allocated by
`adposix`), the list, and adds the members to `team-<slug>`. The list has
that group as its only member, so membership is kept in one place. If a step
fails, the message says what already exists; open the team to finish or
remove it.

A new team has **no rights anywhere** until its group is named in the access
policy: add `team-<slug>` to the login groups, a sudo rule or a directory on
the Policy page, then preview and apply.

The mail domain is the AD domain unless the service is started with
`ADCTL_MAIL_DOMAIN`.

## The team page

Shows the members, the team's groups, what `team-<slug>` may do on which
hosts (with a link to its [Group permissions](/help/concepts#permissions-by-group)
page) and everything else that was put into the team OU. Members are edited
on the Groups page.

Member accounts are **not** moved into the team OU: a person can be in
several teams but an account has only one place. Move accounts there on the
[Organization](/help/organization#moving-users-groups-and-computers) page if
you want Windows policies linked to the team OU to apply to them.

## Remove a team

**Remove this team** deletes the team's groups and the OU, after a
confirmation. It only removes empty structures:

- while `team-<slug>` has members you must tick *Remove the memberships
  first* (the accounts themselves are never deleted);
- other objects in the OU must be moved out: tick *Move the other objects
  out* and choose where they go;
- a group that is still named in the access policy is not removed: take it
  out of the policy and apply first.
