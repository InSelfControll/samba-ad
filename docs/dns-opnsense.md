# DNS and OPNsense integration

## Model

- **Samba internal DNS is authoritative** for the AD zone (`ad.example.com`)
  and `_msdcs.ad.example.com`. Records are AD-integrated, replicate with the
  directory, and accept secure (GSS-TSIG) dynamic updates only
  (`fAllowUpdate = DNS_ZONE_UPDATE_SECURE`, verified by test A06).
- **OPNsense Unbound stays the LAN resolver.** DHCP keeps handing out
  OPNsense as DNS server. Nothing about existing DHCP or unrelated DNS changes.
- Unbound **conditionally forwards** the AD zone to the DCs.
- The DCs **forward everything else** to OPNsense (`dns forwarder =` in
  `smb.conf`, set from `DNS_FORWARDERS` at provision time).

There's no forwarding loop: the DCs are authoritative for the AD zone and answer
it themselves (including NXDOMAIN), and OPNsense never forwards non-AD names
back to the DCs.

## OPNsense configuration (Services → Unbound DNS)

**Query Forwarding** (one entry per zone, both DC IPs as servers):

| Domain | Server IPs |
|---|---|
| `ad.example.com` | `192.0.2.10`, `192.0.2.11` |
| `_msdcs.ad.example.com` | `192.0.2.10`, `192.0.2.11` |
| reverse zone, **only if** you create it on the DCs (e.g. `2.0.192.in-addr.arpa`) | DC IPs |

**Required companion settings:**

- *Advanced → Private Domains*: add `ad.example.com`. The zone resolves to
  RFC1918 addresses, and Unbound's DNS-rebind protection would otherwise drop
  those answers.
- *Advanced → Insecure Domains* (domain-insecure): add `ad.example.com`. If the
  parent zone is DNSSEC-signed, Unbound would otherwise try to validate the
  unsigned delegated subzone and SERVFAIL.
- If Unbound has *DNS64*/*DNSSEC stripping* or blocklists, confirm they don't
  match the AD zone.

**Do not** forward a reverse zone to the DCs unless the zone exists on them. If
it doesn't, the DCs forward the query back to OPNsense, and that's a loop.

**Public DNS of the parent domain:** don't publish the AD subdomain publicly.
Optionally, delegate nothing and keep `ad.example.com` internal-only.

## Member configuration

- Linux/Windows members keep using **OPNsense** as their resolver (via DHCP).
  SRV lookups for the AD zone are forwarded to the DCs. Alternative: give
  members the DC IPs directly. Both work; the lab uses direct DC resolvers.
- Members must **not** use a public resolver.
- DC containers resolve via themselves and the peer DC (`dc_resolvers`), never
  through OPNsense. That keeps DC startup independent of OPNsense.

## Verification

```bash
dig @<opnsense> SRV _ldap._tcp.ad.example.com            # via conditional forward
dig @<opnsense> SRV _ldap._tcp.dc._msdcs.ad.example.com
dig @<opnsense> SRV _kerberos._tcp.ad.example.com
dig @<dc1> www.example.org                                 # DC → OPNsense forwarding
dig @<dc1> nonexistent.ad.example.com                      # NXDOMAIN answered by DC, no loop
host client1.ad.example.com <dc1>                          # dynamic registration (SSSD dyndns)
```

## Secure dynamic updates

- Linux: SSSD `dyndns_update = true` (GSS-TSIG with the machine keytab). The
  first update runs a few minutes after SSSD starts (random offset), then every
  `dyndns_refresh_interval` (12 h).
- Windows: native secure update.
- Records are owned by the computer account that created them. A re-created
  computer account with the same name gets `REFUSED` until the old record is
  removed (seen in the lab: tombstoned node owned by the old SID). See
  [linux-clients.md](linux-clients.md#re-joining).
