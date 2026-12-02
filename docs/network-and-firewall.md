# Network ports and access restriction

## Ports served by each DC

| Port | Proto | Service | Needed by |
|---|---|---|---|
| 53 | TCP+UDP | DNS (AD zone, `_msdcs`) | all members, OPNsense forwarder |
| 88 | TCP+UDP | Kerberos | all members |
| 123 | UDP | NTP (chronyd `-x`, MS-SNTP signing) | Windows members (NT5DS) |
| 135 | TCP | RPC endpoint mapper | Windows members, RSAT, DC↔DC |
| 389 | TCP+UDP | LDAP / CLDAP (DC locator) | all members |
| 445 | TCP | SMB (SYSVOL/NETLOGON, GPO, DRS-over-SMB pipes) | Windows members, RSAT |
| 464 | TCP+UDP | kpasswd | password changes |
| 636 | TCP | LDAPS | optional (tools that require TLS) |
| 3268 | TCP | Global Catalog | Windows, SSSD (`ad` provider) |
| 3269 | TCP | Global Catalog over TLS | optional |
| 49152–65535 | TCP | dynamic RPC (Samba `rpc server dynamic port range` default) | Windows members, RSAT, DRS replication DC↔DC |

Disabled on purpose: NetBIOS 137–139 (`disable netbios = yes`, `smb ports = 445`).

Tighter option: set `rpc server dynamic port range = 49152-49300` in
`smb.conf` on every DC, then allow only that range.

## Enforcement: LAN/VPN only

With macvlan, DC traffic bypasses the Podman host's INPUT chain, so a host
firewall does **not** protect the DC. Enforce at the network edge.

**OPNsense** (`Firewall → Rules`):

1. Alias `AD_DCS` = DC IPs. Aliases `AD_TCP` = `53 88 135 389 445 464 636 3268 3269 49152:65535`,
   `AD_UDP` = `53 88 123 389 464`.
2. On each **trusted** interface (LAN VLANs that hold members, the WireGuard/
   Tailscale VPN interface): pass `<net> → AD_DCS` on `AD_TCP`/`AD_UDP`.
3. On **all other** interfaces, especially guest/IoT VLANs: block `any → AD_DCS`
   (explicit rule above the generic allow rules).
4. WAN: no port forwards to DCs. Never expose AD to the Internet.
5. DC↔DC: same L2 segment or a rule pair allowing `AD_DCS → AD_DCS` on all of the above.

If DCs and members share one L2 segment, OPNsense doesn't see that traffic.
Put the DCs in their own VLAN (recommended) so the rules above apply.

**Kubernetes:** a NetworkPolicy does not reliably apply to Multus secondary
interfaces. Use the same OPNsense/VLAN approach.

## Verification (pilot checklist)

- From a trusted VLAN: `nmap -sU -sT -p 53,88,123,389,445,464,3268 <dc-ip>` → open.
- From a guest VLAN / WAN: same scan → filtered.
- `nmap -p 137-139 <dc-ip>` → closed everywhere.
