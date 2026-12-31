# Realms, config requests, transfer and ACLs

Status: designed 2026-12-23. Steps 1 (address checks, transfer), 2 (realms) and 3 (requests) are implemented; step 4 is not. It builds on
`docs/design/jumpers.md` (overlay, mesh, `WGP-FWD`). Keep this file updated when the implementation diverges.

## Why
- Guests live in `10.69.1.0/24` by hand: the admin types the address, and nothing stops two guests from getting the same one.
- Users join through SSO. Their existing configs must become theirs, and new ones need the admin's approval.
- Some users should only get configs in their own part of the network, isolated from the rest, with exceptions.

## Decisions (2026-12-23)
| Question | Decision |
|----------|----------|
| What is a realm? | A named set of subnets on the same server interface, not an interface of its own (that would need a port, a probe peer and exits on every node) |
| A realm is full | It gets another free segment. It never runs on into the next subnet, which may belong to another realm |
| Between realms | Blocked in both directions, unless an ACL allows it |
| Within a realm | Open. `DENY guests -> guests` isolates its peers from each other |
| Transfer | Keeps keys and addresses: it mainly sorts existing configs between users who join through SSO |
| Non-admins | Can only request configs, never create them. `core.self_provisioning_allowed` stays off |
| Guests and `10.69.0.0/24` | Guests use nothing there, so isolation needs no exceptions at rollout |

## Step 1: addresses and transfer (implemented)
- Allocation returns the lowest free address and stops at the end of the subnet with an error. Before, a full
  `10.69.0.0/24` continued with `10.69.1.0`. Until step 2 a full subnet is an error, not a new segment: which segment
  belongs to whom is only known with realms.
- Saving a peer rejects a new address that the interface or another of its peers has. WireGuard would silently move it
  to the peer saved last. Duplicates from before stay editable, so they can be transferred, disabled and fixed.
- `POST /peer/bulk-transfer` (admin), and *Transfer* for the selected peers on the interface page. The target user must
  exist and be enabled. Every change of owner, also through the edit dialog, writes an audit entry with both owners.
- A previous owner who still has the config can keep using it. To prevent that, change the keys in the edit dialog.

## Step 2: realms (implemented)
```go
type Realm struct {
	Id                  string              // random hex, no auto increment (Galera)
	Name                string
	InterfaceIdentifier InterfaceIdentifier
	SubnetsStr          string              // comma separated, in allocation order; grows by itself
}
type RealmUser struct{ RealmId string; UserIdentifier UserIdentifier } // both primary key
```
- **Membership follows the address.** A peer is in the realm whose subnet contains its address; nothing is stored on
  the peer, so the UI and the firewall cannot disagree. Creating `guests` on `10.69.1.0/24` adopts today's guests with
  their configs unchanged. Subnets of realms never overlap. A peer outside every realm counts as `main`.
- **`main` has no row.** It is the interface's default peer networks, minus the subnets of the other realms. Nothing has to
  be migrated, and the default networks in the interface dialog stay the one place to change it.
- **Realm subnets become interface addresses** (`10.69.2.1/24`). The overlay, exit masquerading, anti-spoofing, the DNS
  forwarder and the poll's `Subnets` all derive from the interface addresses, so they follow without changes. If the
  first address is taken by a peer (possible in `10.69.1.0/24`), the lowest free one is used. `JumperIp` is the first
  interface address: it must stay the address of `main` whatever order the database returns.
- **Overflow and new realms use the same search:** the next block of the same size after the realm's last subnet that
  overlaps no realm, interface address, default network, peer address or network behind a peer. For `main` that is
  `10.69.2.0/24` or later, never the guests' `10.69.1.0/24`. It stays inside the private range of the first subnet. The new
  segment is stored on the realm, added to the interface addresses and default allowed IPs, and written to the audit log.
- **Limit of overflow:** plain clients whose config says `AllowedIPs = 10.69.0.0/24` do not reach peers in the new
  segment, and drop packets from them, until they download the config again. Internet access is not affected. The realm
  page shows how full each realm is, so the admin sees it coming.
- **Users:** at most one realm per interface, or `main` if there is none. Transfer ignores this: the admin decides. The
  assignment survives deleting the user, so that someone who is synced again does not end up in `main`.
- **Deleting a realm** puts its peers into `main`, so creating one on an existing subnet can be undone. It is refused while
  peers live in a subnet that was added for the realm, as that is removed with it.
- **Several default networks:** a new peer gets one IPv4 address, from the first network with space, no longer one of each.
- **Moving a peer** to another realm gives it a new address, so its device needs the new config. Keys stay.
- IPv4 only. An interface with IPv6 addresses is refused, as its IPv6 traffic would not be isolated.

### Enforcement
Every jumper enforces, in a new chain `WGP-ACL` that is the first jump in `WGP-FWD`, before every ACCEPT there. It only
returns or rejects, so the anti-spoofing rules still apply after it. One ipset per realm holds its subnets and
the networks behind its peers, and `wgp-vpn4` holds all VPN networks.

1. `ESTABLISHED,RELATED`: return
2. to the tunnel address of an exit: return
3. ACL rules in order (step 4)
4. same realm: return
5. between a realm and any VPN network: REJECT

Internet traffic matches no rule, and neither does traffic to the jumper itself (DNS, portal). WireGuard only accepts a
peer's own addresses as source, so matching on addresses is safe.

- **Chains are replaced atomically** with `iptables-restore`. Flushing and refilling them would open the realms for a
  moment on every change.
- **Masquerading:** `PostUp` only knows the original network, so `WGP-NAT` masquerades every subnet once there are realms.
- **A node that starts from nothing** (host reboot) had `wg0` 0.16 s before the realm rules in the lab, and the first
  handshake after them. Updating the container keeps the interface and the rules.
- **Nodes first:** an older node ignores realms and lets everything through. Nodes that enforce them write
  `RealmsEnforcedAt` with their heartbeat, and the realm page warns about those where it is behind (also after a rollback).
- **Networks behind main peers** (`ExtraAllowedIPs`) are closed to the other realms too. The `PostUp` DROPs did not do that.

## Step 3: requests (implemented)
`PeerRequest`: id, user, interface, realm, name, purpose, status (`pending`, `approved`, `rejected`), decided by and at,
reason, peer. The interface is needed because `main` has no id.

- The user picks a realm in the profile and must state a purpose. All realms of the server interfaces are offered, by
  name only, with the user's own preselected. The admin sees pending requests as a badge in the menu, can change the
  realm, and approves or rejects with a reason. The user sees the decision in the profile.
- **The peer is only created on approval**, with keys and address. A disabled peer waiting for approval would not work:
  with self-provisioning on, a user can enable their own peers.
- **Decided once:** the decision is saved only if the request is still pending, before the peer is created. Two admins
  who approve at the same time cannot create two peers. If creating the peer fails, the request is pending again.
- At most 10 pending requests per user. The form is hidden with self-provisioning on.
- Mail to the admins if mail is set up, and a webhook event (`peer_request`) for the request and the decision.
- Users come from OIDC on the coordinator (since 2026-12-31). Its user identifiers must match the imported ones,
  otherwise people log in as new users without configs (transfer fixes single cases).

## Step 4: ACLs
Ordered rules, first match wins: `ALLOW | DENY`, source and destination each a peer or a realm. Without a match the realm
boundary decides.

- Rules apply to new connections in their direction, replies always pass. `ALLOW main -> guests` lets `main` in without
  letting guests out.
- When rules change, the conntrack entries between VPN addresses are flushed. Otherwise a new DENY would leave open
  connections alone.
- Rules store the peer identifier and follow it when the key changes (`TopicPeerIdentifierUpdated`). Deleting a peer or
  realm deletes its rules.
- A plain client also needs the other realm in its `AllowedIPs`.

## Not planned
Ports and protocols in rules, users as rule subjects, IPv6 realms.

## Production facts (charlie, read-only check 2026-12-23)
- `wg0` has the single address `10.69.0.1/23`, so it already covers the guests. A realm subnet only becomes an interface
  address if no existing one covers it, and `main` must be created as `10.69.0.0/24`, not from the interface address.
- 218 peer addresses in `10.69.0.0/24` (about 35 left) and 49 in `10.69.1.0/24`. `10.69.1.1` is a guest.
- `PostUp` isolates guests: FORWARD drops `10.69.0.0/24` <-> `10.69.1.0/24` after an ESTABLISHED accept.
- **This does not hold between nodes.** `WGP-FWD` is always first and accepts `wg0 -> wgm+` and `wgm+ -> wg0`, so the
  DROPs never see traffic between peers on different nodes. Confirmed with traffic in the VM lab. Until realms
  exist, two DROPs in the mangle table (`-i wg0 -o wgm+`) close it: see *Client isolation* in the HA guide. `WGP-ACL` must therefore come before these ACCEPTs.
- Today guests reach the exits' tunnel addresses, which are in `10.69.0.0/24` (`WGP-FWD` accepts `wgx`). This must stay:
  InnoAccess pings them and falls back to split tunnel when no exit answers. So `WGP-ACL` lets every realm reach exit
  tunnel addresses.
- Remove the `PostUp` DROPs (filter and mangle) once every node enforces realms, not before: they would also block what an ACL allows.
- The default peer network was still `10.69.0.1/23` in the afternoon of 2026-12-23, so allocation runs into the guests
  after `10.69.0.254` until it is a `/24` or the `guests` realm exists.
- The default allowed IPs are `0.0.0.0/0`: configs created with them reach overflow segments and other realms as they
  are. Only configs with a narrower list need a new download.
