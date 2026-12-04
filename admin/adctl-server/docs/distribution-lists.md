# Distribution lists

Active Directory has two kinds of groups:

| | Security group | Distribution list |
|---|---|---|
| Purpose | access: login, sudo, files, adctl roles | a mail address for several people |
| POSIX `gidNumber` | yes (allocated by `adposix`) | **no** |
| Visible on Linux hosts | yes | no |
| Usable in the access policy | yes | **never** |
| `mail` attribute | not set by adctl | required, unique |

## Create one

**Groups → New group**, choose *Distribution list (mail only)* and give:

- the **mail address** (required; must be unique in the directory);
- the **scope**: *global* (members from this domain; the usual choice) or
  *universal* (needed only in a forest with several domains);
- optionally a description and *Managed by* (a user or group);
- the OU.

Members are added like for any group. A list can contain users, other
groups and [mail contacts](#mail-contacts).

## Mail contacts

A mail contact is an address **outside** your directory (a partner, a
customer, an external mailbox) that should receive the mail of a list. In AD
it is a `contact` object: a name and a mail address, nothing else. It is not
an account. It has no password, cannot log in anywhere, has no uid and is
invisible on Linux hosts.

1. **Groups → New mail contact**: a name (lower-case, like an account name;
   it must differ from every user and group name), the mail address (unique
   in the directory), optionally a display name and the OU.
2. Add it to a distribution list on the **Groups** page: type the contact's
   name into the list's *Add member* field. Contact members are shown with a
   mail icon.
3. **Delete** removes the contact and its memberships.

A contact can only be a member of a **distribution list**; adctl refuses to
put one into a security group, where it could never mean anything.

API: `GET/POST /api/v1/contacts`, `DELETE /api/v1/contacts/{name}`; membership
through the normal `POST /api/v1/groups/{list}/members`.

## Mail is delivered by a mail system, not by adctl

A distribution list is only an entry in the directory. Mail to its address
is delivered when a mail system reads the list:

- **Postfix** (or another MTA) with an LDAP map that expands the `mail`
  address of the group to the `mail` addresses of its members;
- **Microsoft Exchange**, which uses AD distribution groups natively;
- **Microsoft 365** or **Google Workspace** through their directory sync
  (Entra Connect / Google Cloud Directory Sync).

Without one of these the address does not exist for mail. adctl sends no
mail and runs no mail server.

## Lists and the access policy

A distribution list is not part of a user's login token and has no gid, so
it cannot grant anything:

- the policy editor and `PUT /api/v1/policy` **reject** a policy that names
  a distribution list;
- if a list ends up in the policy anyway (a group converted with other
  tools, a hand-edited file), the [Group permissions](/help/concepts#permissions-by-group)
  page flags it in red.

## Converting

A group can be converted on the Groups page (*Convert to …* in its row):

- **Security → distribution list**: the `gidNumber` is removed, so the group
  disappears from Linux hosts and every right it carried is gone. adctl
  refuses while the access policy names the group, while it is the primary
  group of a user, and for the adctl role groups. A mail address is required.
- **Distribution list → security**: the group gets a gid again (when its
  name follows the Linux naming rules) and can be used in the policy. The
  mail address stays.

Both conversions ask for confirmation and are audited.
