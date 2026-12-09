# RFC 003 — Network Engine

> Status: Draft  
> Version: 0.4  
> Related: [Architecture Baseline](./README.md) · [RFC 001 — Core Data Model v0.4](./rfc-001-core-data-model-v0.4.md) · [RFC 002 — WinLab Runtime Isolation](./rfc-002-winlab-runtime-isolation.md) · [RFC 005 — Protocol Services](./rfc-005-protocol-services.md)

## 1. Purpose

This RFC defines the authoritative, Lab-scoped Network Engine used by every Machine Runtime in one Lab.

The first implementation must make two independent WinLab Runtime instances communicate through a shared, explicit network model. It must not infer connectivity by reading another iframe's \`WS.state\`, \`localStorage\`, or legacy \`network.peers\` list.

The Engine is a browser-local simulation. It does not create operating-system network interfaces, raw sockets, a real Ethernet bridge, or Internet connectivity.

## 2. Decisions

1. The Host owns one Network Engine per Lab. Runtime iframes are clients, not network authorities.
2. Network Blueprint and Network Runtime State are separate and versioned.
3. A NIC belongs to one Machine. Its OS-visible IP, DNS-client and route configuration is stored in the canonical Machine Network Runtime State.
4. L2 Segment membership is derived from enabled Network Attachments. A Segment is the broadcast-domain boundary.
5. A Subnet is an L3 prefix definition; it is not implicitly attached to a Segment.
6. The Engine resolves connectivity from topology, interface state, address assignments, route selection and simulated protocol behavior.
7. Every operation is allowlisted, schema-validated, bound to the calling Machine identity, and returns a structured result.
8. GUI and PowerShell must converge on the same Engine operations. A UI must not maintain a second network configuration store.
9. Legacy WinLab \`WS.state.network.lan\` and \`network.peers\` remain Standalone compatibility data. In Hosted mode they are not a source of cross-Machine reachability and must not be treated as the canonical Lab network.
10. Unsupported behavior returns \`NotSupported\`; it must never return a fabricated success.

## 3. Scope

### 3.1 Network Engine v1

The first executable slice supports:

- Multiple Machines and multiple Ethernet NIC definitions.
- Direct NIC-to-Segment Attachments.
- Multiple IPv4 Subnets represented independently from Segments.
- Static IPv4 address assignment and removal.
- NIC administrative up/down state.
- Connected-route derivation and deterministic route lookup.
- IPv4 address and MAC conflict validation within an L2 Segment.
- ARP request / reply on one Segment.
- ICMPv4 Echo Request / Echo Reply between running Machines on the same directly attached L2 Segment, using either a connected route or an explicit on-link static route.
- A bounded, expiring ARP cache per source NIC, with caller-scoped list, remove and clear operations.
- A bounded, Host-only UDP datagram delivery path for registered Protocol Service Instances, using IPv4 direct/on-link reachability only.
- Structured network events and a monotonically increasing network revision.

### 3.2 Explicitly deferred

The following are not implemented by Network Engine v1:

- IPv6 and Neighbor Discovery.
- DHCP server, DHCP lease allocation, renewal or relay.
- DNS queries, DNS forwarding, LLMNR and NetBIOS name resolution.
- Router forwarding between L3 subnets, NAT and dynamic routing.
- Switch devices, VLAN access/trunk behavior, MAC learning and spanning tree.
- Firewall / ACL packet filtering.
- External Internet access, general-purpose UDP sockets, TCP sessions and arbitrary application protocols. Host-only UDP datagram delivery to registered Protocol Service Instances is defined in Section 8.1; it is not a Runtime socket API.
- Packet fragmentation, reassembly and full MTU behavior.
- Real-time packet loss or bandwidth emulation.

The data model reserves the required IDs and records for later RFC 003 increments. Merely storing a Router, Switch, Firewall, NetworkLink or IPv6 value does not make its data plane supported.

## 4. Data Ownership

### 4.1 Blueprint

The following RFC 001 entities remain the authoritative topology definitions:

- \`MachineDefinition\`
- \`NetworkInterfaceDefinition\`
- \`NetworkSegmentDefinition\`
- \`SubnetDefinition\`
- \`NetworkAttachmentDefinition\`
- \`NetworkLinkDefinition\`
- \`NetworkDeviceDefinition\`

For v1, only direct \`machine-nic\` Attachments to Ethernet / isolated Segments participate in packet delivery. NetworkLinks and NetworkDevices are validated as references but are not forwarded by the v1 data plane.

An interface may have at most one enabled direct Attachment in v1. A later Switch implementation may replace this restriction with explicit port/VLAN semantics.

### 4.2 Runtime State

The Host persists one \`MachineNetworkConfig\` per Machine:

~~~typescript
interface MachineNetworkConfig {
  interfaces: Record<NetworkInterfaceId, NetworkInterfaceRuntimeConfig>;
  routes: StaticRouteEntry[];
  arpCache: ArpCacheEntry[];
}

interface ArpCacheEntry {
  interfaceId: NetworkInterfaceId;
  address: string;
  macAddress: string;
  expiresAtSimulated: number;
}

interface RouteEntry {
  id: string;
  destination: string;
  nextHop?: string;
  interface: RoutedInterfaceRef;
  metric: number;
  origin: "static" | "system";
}

type StaticRouteEntry = Omit<RouteEntry, "origin"> & { origin: "static" };
~~~

The RFC 001 \`ArpCacheEntry\` is refined with \`interfaceId\`: a multi-NIC Machine can have different neighbors for the same IPv4 address on different L2 Segments. Route entries receive a stable ID so a static route can be updated or removed without using display text as identity.

Connected routes are derived from active IPv4 assignments. They are not stored as a second mutable copy.

### 4.3 Legacy WinLab State

During this migration, the old \`WS.state.network\` object is retained inside the per-Machine Provider Snapshot so Standalone WinLab remains unchanged. In Hosted mode it is legacy compatibility state only.

The Host-owned Network Engine state is the only authority for shared Lab connectivity. A stale legacy \`network.lan\` or \`network.peers\` entry must never make another Machine reachable.

## 5. IPv4 and Interface Semantics

- v1 accepts IPv4 unicast addresses only.
- Prefix length must be 1 through 30 for Ethernet host assignments. Network and broadcast addresses are rejected.
- Address origin \`static\` is supported. DHCP and IPv6 address origins return \`NotSupported\` until their owning engines are implemented.
- An interface is operational only when its Machine is logically \`running\`, its admin state is \`up\`, its Attachment is enabled, and the Segment exists.
- A stopped or failed Machine cannot answer ARP or ICMP.
- Duplicate IPv4 or MAC addresses are checked within the same L2 Segment. Different isolated Segments may reuse the same address.
- A static address conflict is rejected; the Engine does not silently choose one of the conflicting interfaces.
- The Subnet catalog is used for address planning and validation. Because RFC 001 deliberately does not make Subnet a child of Segment, the Engine does not infer L2 membership from CIDR alone.

## 6. Route Selection

For each active source Machine:

1. Derive connected routes from active interface addresses.
2. Include configured static routes.
3. Match the destination against all candidate prefixes.
4. Select the longest prefix.
5. For equal prefix lengths, select the lowest metric.
6. Use a stable route ID as the final deterministic tie-breaker.

The selected route identifies the egress NIC. If the destination is on that NIC's connected prefix, the next-hop address is the destination itself.

An on-link route (without a next hop) resolves the destination itself through ARP on the selected Segment. This permits an explicit static route to another IPv4 prefix on the same L2 Segment. A route with a next hop can be inspected and validated, but v1 does not forward through a Router. A packet requiring L3 forwarding returns NotSupported with a specific reason; it must not be reported as a successful ping.

If no route matches, return \`NoRoute\`. If the selected egress interface or its Attachment is down, return \`InterfaceDown\`.

## 7. ARP and ICMPv4

### 7.1 ARP

- ARP is scoped to one L2 Segment and one source NIC.
- On a cache miss, the Engine emits an ARP request event and evaluates active attached endpoints on that Segment.
- Only an active NIC configured with the target IPv4 address may answer.
- A successful resolution updates the source Machine's ARP cache with the responding MAC and simulated expiry.
- A cache entry is valid only for its interface and while its simulated expiry is in the future.
- No response returns \`HostUnreachable\`; multiple responders return \`AddressConflict\`.

### 7.2 ICMP Echo

- v1 supports ICMPv4 Echo Request / Echo Reply only.
- A request must resolve a source route and a destination neighbor before an Echo Reply can be generated.
- The destination Machine must be running and its receiving NIC must be operational.
- v1 uses deterministic simulated reply timing; it does not use wall-clock network latency or random packet loss.
- The result includes source address, destination address, selected interface, route, replies, sent/received counts and structured failure information.
- A request count is bounded to 1–4 in v1.

## 8. Runtime Bridge Contract

Runtime requests continue to use RFC 002 \`runtime.engine.request\` and \`runtime.engine.response\` envelopes.

A Network request must include the caller's Machine identity:

~~~typescript
interface NetworkEngineRequest {
  engine: "network";
  operation:
    | "interface.list"
    | "interface.set-admin-state"
    | "address.add"
    | "address.remove"
    | "route.list"
    | "route.add"
    | "route.remove"
    | "route.lookup"
    | "arp.resolve"
    | "arp.list"
    | "arp.remove"
    | "arp.clear"
    | "icmp.echo"
    | "topology.validate";
  target: { machineId: MachineId };
  arguments: Record<string, unknown>;
}
~~~

Rules:

- The Host derives the trusted caller from the current Runtime Adapter identity.
- \`target.machineId\` must equal the Runtime's bound \`machineId\`; a Runtime cannot issue commands as another Machine.
- The operation must exist in the Network Engine allowlist.
- Every operation has its own Zod argument schema.
- The Engine never accepts arbitrary object paths, JavaScript, function names or unbounded query expressions.
- Responses use the existing \`requestId\` and are returned only to the requesting Runtime.
- Network mutations are committed to the Host Lab record before a success response is sent.
- A failed IndexedDB transaction returns \`PersistenceFailed\`; the Runtime must not report the operation as saved.

### 8.1 Host-only UDP Service Delivery

Protocol Services may ask the Host Network Engine to deliver a bounded UDP datagram. This is an internal Host API, not an operation exposed to Runtime iframes.

~~~typescript
type IPv4Address = string & { readonly __kind: "IPv4Address" }; // validated by the Network Engine IPv4 schema

interface HostUdpDeliveryRequest {
  sourceMachineId: MachineId; // supplied by trusted Host orchestration, never by Runtime input
  sourcePort: number;
  destinationAddress: IPv4Address;
  destinationPort: number;
  payload: Uint8Array;
  correlationId: string;
}

interface HostUdpDeliveryResult {
  sourceMachineId: MachineId;
  sourceInterfaceId: NetworkInterfaceId;
  sourceAddress: IPv4Address;
  sourcePort: number;
  destinationMachineId: MachineId;
  destinationInterfaceId: NetworkInterfaceId;
  destinationAddress: IPv4Address;
  destinationPort: number;
}
~~~

Rules:

- Only the Host Protocol Service Engine may invoke this API. Runtime iframes cannot send arbitrary UDP payloads or select another Machine as the source.
- The Engine performs the same route selection, NIC state validation, ARP resolution and destination endpoint checks used by the supported IPv4 data plane.
- A direct connected route or explicit on-link static route may deliver to a Machine NIC on the same L2 Segment. A route requiring a Router returns CommandNotSupported.
- The destination Machine must be running and the destination NIC must be attached and administratively up.
- The Network Engine exposes this as an internal `NetworkEngine.deliverUdp(labId, request)` Host API. It validates the trusted source Machine, source and destination ports, IPv4 destination and byte payload, then performs route selection, source address selection, ARP resolution and active destination NIC validation in one Lab mutation. The returned delivery path contains Machine/NIC identities, addresses, ports, Segment ID and payload length; it never returns or persists the payload bytes. A payload larger than 512 bytes returns `PayloadTooLarge`. The Protocol Service Engine then matches the destination against a running Service Instance binding and dispatches the payload. The Network Engine does not parse DNS or other application payloads.
- Responses use the same path in reverse, initiated by the Host on behalf of the service Machine.
- The initial DNS profile limits UDP payloads to 512 bytes. Fragmentation, reassembly and TCP fallback are not supported.
- Events record addresses, ports, payload length and correlation ID; raw payload bytes are never copied into Network Events.
- The API is not included in `NetworkEngineRequestSchema` and is not reachable through the Runtime MessagePort bridge.

## 9. Initial Operation Contract

| Operation | Arguments | Result |
|---|---|---|
| \`interface.list\` | none | NIC definitions and current runtime configuration for the caller Machine |
| \`interface.set-admin-state\` | \`interfaceId, adminState\` | updated interface state |
| \`address.add\` | \`interfaceId, address, prefixLength\` | address assignment or conflict |
| \`address.remove\` | \`interfaceId, address\` | removed assignment |
| \`route.list\` | none | configured and derived routes |
| \`route.add\` | \`id, destination, nextHop?, interface, metric\` | validated static route |
| \`route.remove\` | \`routeId\` | removed static route |
| \`route.lookup\` | \`destination\` | selected route or \`NoRoute\` |
| \`arp.resolve\` | \`interfaceId, address\` | resolved MAC or structured failure |
| `arp.list` | optional `interfaceId` | unexpired ARP cache entries owned by the caller Machine |
| `arp.remove` | `interfaceId, address` | removed ARP cache entry |
| `arp.clear` | optional `interfaceId` | number of removed ARP cache entries |
| \`icmp.echo\` | \`destination, count?\` | Echo result and per-attempt replies |
| \`topology.validate\` | none | validation issues for the Lab topology |

Operations that mutate network state increment \`networkRevision\`. Read-only operations do not. Every mutation emits typed events with the Lab ID, source Machine ID, correlation ID, and simulated timestamp.

## 10. Error Contract

The Engine uses stable codes, not message-string parsing:

- \`InvalidMessage\`
- \`InvalidReference\`
- \`InvalidAddress\`
- \`AddressConflict\`
- \`MacConflict\`
- \`InterfaceDown\`
- \`MachinePoweredOff\`
- \`NoRoute\`
- \`HostUnreachable\`
- \`GatewayUnreachable\`
- \`CommandNotSupported\`
- \`RevisionConflict\`
- \`PersistenceFailed\`
- \`TransportPayloadTooLarge\`

Each error includes a human-readable message and optional structured details such as conflicting interface IDs, selected route ID or unsupported feature.

## 11. Events and Observability

The initial event types are:

- \`network.interface.state.changed\`
- \`network.address.added\`
- \`network.address.removed\`
- \`network.address.conflict\`
- \`network.route.added\`
- \`network.route.removed\`
- \`network.arp.request\`
- \`network.arp.reply\`
- `network.arp.conflict`
- `network.arp.cache.evicted`
- `network.arp.cache.removed`
- `network.arp.cache.cleared`
- `network.mac.conflict`
- \`network.icmp.echo.request\`
- \`network.icmp.echo.reply\`
- \`network.icmp.echo.failed\`
- \`network.udp.datagram.request\`
- \`network.udp.datagram.delivered\`
- \`network.udp.datagram.failed\`

Events contain no credentials or secrets. A request's correlation ID ties the Runtime command, Engine operation and resulting network events together.

## 12. Migration and WinLab Integration

1. The Host creates canonical NIC, Segment, Attachment and Machine Network Runtime records for each Lab.
2. The existing WinLab Provider Snapshot remains intact for local OS compatibility.
3. The Runtime calls the Host Network Engine through \`WS.runtime.requestEngine()\`.
4. A small Hosted-only \`WS.net.shared\` facade exposes asynchronous operations. It does not read another Runtime's state.
5. Standalone \`WS.net\` retains the existing single-machine simulator behavior.
6. PowerShell and CMD networking commands are migrated incrementally to the asynchronous facade. The first route/ARP command slice includes Get-NetRoute, New-NetRoute, Remove-NetRoute, route print/add/delete, arp -a and arp -d. Static ARP entries, traceroute, netsh interface and DNS query commands remain explicitly unsupported in Hosted mode until their owning Engine or protocol behavior is implemented.
7. DNS and DHCP are integrated only after their respective Protocol Service RFCs define their ownership and request flows.

## 13. Test Plan and Acceptance

### Unit Tests

- Valid and invalid IPv4 / prefix validation.
- Network and broadcast address rejection.
- Duplicate IP and MAC on the same Segment.
- Same address allowed on different isolated Segments.
- Disabled NIC and disabled Attachment behavior.
- Machine power-state behavior.
- Connected-route derivation and longest-prefix / metric selection.
- ARP cache hit, miss, expiry and interface scoping.
- Same-Segment ICMP success.
- Different-Segment ICMP failure without a Router.
- No route, interface down, powered-off target and duplicate address errors.
- Unknown operation and invalid argument rejection.

### Browser Integration Tests

- SERVER01 and SERVER02 receive distinct NIC IDs and MAC addresses.
- Both attach to LAN01 and receive unique static IPv4 addresses.
- SERVER01 can ARP-resolve and ping SERVER02 through the Host Engine.
- SERVER02 can ping SERVER01 after switching the active Runtime.
- Moving one NIC to another isolated Segment removes direct reachability.
- Assigning a duplicate IP on the same Segment is rejected.
- A stale Runtime ID or a request targeting another Machine is rejected.
- Network state survives Host reload and remains independent from Provider Snapshots.

### Acceptance Boundary

Network Engine v1 is complete only when the unit tests and browser integration tests pass. The Host-only UDP service delivery extension does not expose general sockets and does not make DNS, DHCP, routing between subnets, VLAN, firewall, AD DS or arbitrary application protocols complete.

## 14. Implementation Sequence

- **003-A — Canonical Lab Network State:** versioned Lab Blueprint / Runtime State, schema validation and migration from the bootstrap Host record.
- **003-B — L2 / IPv4 Engine:** direct NIC Attachments, address configuration, conflict detection, ARP and same-Segment ICMP.
- **003-C — Runtime Bridge:** per-operation schemas, Machine identity binding, persistence acknowledgement and Hosted \`WS.net.shared\` facade.
- **003-D — Windows Command Integration:** migrate \`ipconfig\`, \`ping\`, \`Get-NetIPAddress\`, \`New-NetIPAddress\`, and \`Test-Connection\` to the asynchronous shared facade.
- **003-E — Router / Switch Expansion:** L3 forwarding, NetworkLinks, Switch Ports, VLAN and device runtime state; specified and tested before claiming support.
- **003-F — Protocol Service Transport:** bounded Host-only UDP path resolution and delivery metadata, with direct/on-link routing, ARP, payload-size enforcement, event redaction and negative-path tests. Protocol binding dispatch and reverse response delivery are completed by the Protocol Service Engine in RFC 005-C.

RFC 003 v0.4 records the Host-only `deliverUdp` API, atomic Lab-owned ARP/event persistence, the 512-byte datagram limit and explicit no-router behavior. The UDP path is not a general Runtime socket API; service binding dispatch remains owned by the Protocol Service Engine.
