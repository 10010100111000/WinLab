# RFC 001 Review — Data Model Audit

> Review status: Completed with required amendments  
> Reviewed revision: RFC 001 v0.1, commit 9c791e9  
> Revised target: RFC 001 v0.2  
> Scope: data ownership, entity boundaries, network topology, AD directory model, WinLab integration, persistence and runtime contracts.

## 1. Executive conclusion

The original RFC has the correct architectural direction: separate Lab, Machine, Network, Domain and Runtime; distinguish Machine from AD Computer Object; separate topology layout from network semantics; and keep UI independent from the simulation core.

However, RFC 001 v0.1 is **not yet a safe implementation contract**. Several ownership ambiguities and duplicated relationships would cause inconsistent state once multiple machines and services are introduced. The document also references a number of undefined types and assumes a Windows Workstation runtime that the current WinLab project does not provide.

RFC 001 v0.2 incorporates the required corrections. RFC 002 should not begin until the revised model is accepted.

## 2. Findings

### P0 — Resolve before implementation

| ID | Finding | Why it matters | Required decision |
|---|---|---|---|
| D001 | Network state ownership is ambiguous | MachineRuntimeState contains NIC IP/DNS/routes while Network Engine is also described as the owner of IP and routing state. | Machine Runtime owns OS-configured interface addresses, DNS client settings and route table. Network Engine owns connectivity evaluation and derived forwarding state. DHCP Service owns leases; the client stores the applied lease reference. |
| D002 | Service state has two owners | MachineRuntimeState.services and LabRuntimeState.services both claim service runtime state. | Use one Lab-level service-instance registry keyed by ServiceInstanceId, with hostMachineId. Machine-local Windows Service Control Manager state remains separate. |
| D003 | Reverse relationships are duplicated | Machine.networkInterfaceIds duplicates NetworkInterface.machineId; Forest.domainIds duplicates Domain.forestId; Domain.domainControllerIds duplicates DomainController.domainId; DC.replicaIds duplicates DirectoryReplica.domainControllerId. | Store each relationship once. Derive reverse indexes and UI lists. |
| D004 | Network Link and Network Segment attachment are conflated | A generic edge between NIC, port and segment does not define whether it is a cable, a virtual-switch attachment or a broadcast-domain membership. | Separate physical/logical point-to-point NetworkLink from NetworkAttachment to an L2 Segment. Keep L3 Subnet independent of the L2 Segment. |
| D005 | Windows Workstation support is implied but not present | WinLab is a Windows Server 2025 simulator. The acceptance example uses Windows 11 WS01 without a Workstation Runtime. | Do not claim Windows 11 support until a separate Workstation Runtime Profile exists. Validate multi-instance first with two independent WinLab Server instances. |
| D006 | Runtime snapshot boundary is too broad | RuntimeAdapter.getSnapshot returns MachineRuntimeState even though that state includes centrally owned network and AD data. | Runtime Adapter exports only machine-local OS state. Network, Directory and Protocol state are persisted by their respective engines. |

### P1 — Required for a coherent extensible model

| ID | Finding | Why it matters | Required decision |
|---|---|---|---|
| D007 | Directory Partition and several referenced types are undefined | Replica, partition, relationship, scenario, service and snapshot types are referenced without complete definitions. | Define core IDs and core record types; mark extension points explicitly rather than implying incomplete snippets compile. |
| D008 | Forest / Domain / DC / Replica reverse lists duplicate ownership | The same relationships are stored in multiple arrays and records. | Use normalized maps as the source of truth; derive membership lists by querying canonical records. |
| D009 | AD object and relationship model is underspecified | A generic string relationship cannot accurately model group membership, GPO links, trust, delegation and schema-backed attributes. | Store directory attributes and typed domain entities as canonical state. Treat BloodHound-style graph edges as derived projections. |
| D010 | GPO storage boundary is incomplete | A GPO has an AD Group Policy Container (GPC) and SYSVOL Group Policy Template (GPT) content. A single Directory Object is insufficient. | Model GPC metadata and SYSVOL content separately; represent GPO links through the directory target object's policy-link data. |
| D011 | ACL representation is too weak for AD learning | A string array of rights cannot express ordered ACEs, access masks, object-specific GUIDs and inheritance flags. | Define typed Security Descriptor / ACE records and preserve ACE order. |
| D012 | DNS AD-integrated data ownership is unclear | DNS zones can be file-backed or stored in AD application partitions. Duplicating records in DNS and AD creates divergent sources of truth. | File-backed zone data belongs to DNS Service state; AD-integrated zone data is stored in a directory partition and served by DNS. |
| D013 | Simulation time is missing | Kerberos ticket lifetime, clock skew, DHCP lease expiry and replication delay need a coherent simulated clock. | Add LabClock and distinguish simulated time from wall-clock audit time. |
| D014 | Revision semantics are ambiguous | Lab revision, blueprint revision, machine revision and command expectedRevision are not scoped. | Define separate blueprint, runtime and layout revisions; command preconditions identify the revision scope. |
| D015 | Snapshot / package structure is unnecessarily recursive | LabPackage contains snapshot metadata while LabSnapshot contains a LabPackage. This is awkward to version and export. | A LabPackage contains current Blueprint, Runtime State and Layout. Snapshots are separate records containing a captured bundle; do not nest snapshot indexes in the package. |
| D016 | Secret handling is not represented | Simulated credentials may be persisted and exported. | Use SecretRef references, explicit export policy and log redaction. Never use real credentials in the simulator. |

### P2 — Clarify to prevent future confusion

| ID | Finding | Required decision |
|---|---|---|
| D017 | Network appliance appears both as MachineKind and NetworkDeviceKind | Keep Router, Switch and Firewall in NetworkDevice; only add a network appliance Machine Profile when it genuinely runs a simulated OS. |
| D018 | AD Site Subnets can be confused with IP Subnets | Model AD Site/Subnet mapping separately and reference the Network Subnet; do not reuse one entity for both meanings. |
| D019 | Global MAC/IP uniqueness is too strict | Detect address conflicts within the relevant L2 broadcast domain; permit intentionally duplicated addresses on isolated segments for training scenarios. |
| D020 | Machine power state and OS boot state overlap | Define lifecycle invariants so stopped machines cannot have a ready OS and starting machines cannot process normal commands. |

## 3. Source inspection

The review compared RFC 001 v0.1 with the current WinLab Fork implementation:

- [WinLab state store](https://github.com/10010100111000/WinLab/blob/main/js/core/state.js): one global WS state object and a fixed persistence key.
- [WinLab system model](https://github.com/10010100111000/WinLab/blob/main/js/model/system.js): current host identity and domain-role state.
- [WinLab network model](https://github.com/10010100111000/WinLab/blob/main/js/model/network.js): its module header explicitly describes one adapter on one simulated lab LAN.
- [WinLab AD model](https://github.com/10010100111000/WinLab/blob/main/js/model/ad.js): AD state is currently a state slice owned by the single WinLab instance.
- [WinLab DNS model](https://github.com/10010100111000/WinLab/blob/main/js/model/dns.js): DNS zones and records are modeled in the current machine state and integrated with the local network resolver.
- [WinLab Hyper-V model](https://github.com/10010100111000/WinLab/blob/main/js/model/hyperv.js): Hyper-V includes a simplified guest lifecycle; this is not equivalent to a separately instantiated full WinLab Runtime.

These observations support reusing WinLab as a single-machine Windows Runtime, but not treating its current global state as a multi-machine lab model.

## 4. Decisions adopted in RFC 001 v0.2

1. Separate Lab Blueprint, Lab Runtime State, Lab Session and Topology Layout.
2. Make Machine-local OS state, Network Engine state, Directory state and Protocol Service state explicit and non-overlapping.
3. Remove persisted reverse-ID arrays when the inverse relationship can be derived.
4. Separate NIC-to-segment attachment from point-to-point network links.
5. Make Subnet an L3 prefix independent from an L2 Segment.
6. Add Directory Partition and Directory Replica as first-class records.
7. Make AD directory attributes canonical; derive graph visualizations from them.
8. Separate GPC metadata from GPT / SYSVOL content.
9. Add typed Security Descriptors and ACEs.
10. Add service-instance ownership and DNS zone storage semantics.
11. Add LabClock, scoped revisions, snapshot bundle and SecretRef.
12. Treat WinLab iframe isolation as a transitional runtime adapter, not a security boundary or the final multi-machine architecture.
13. Remove Windows 11 from the first runtime acceptance promise until a dedicated Workstation Runtime Profile exists.

## 5. Gate for RFC 002

RFC 002 may start when the team accepts these decisions and can answer:

- Which state is owned by WinLab and which state is owned by shared engines?
- How does each WinLab instance receive a unique machine identity and storage namespace?
- How are ADUC and PowerShell AD cmdlets redirected to the shared Directory Engine?
- How are DNS Client settings represented in the machine while DNS zones remain owned by DNS Service / Directory Partition?
- How are runtime events and command results correlated across the host and each iframe?
- What happens when a machine is stopped, reset, restored or removed while another machine has an active protocol request to it?

No multi-machine implementation should begin while these ownership boundaries remain ambiguous.


## 6. v0.2 follow-up consistency checks

A second pass over the revised model identified several details that were tightened before the RFC was treated as the v0.2 baseline:

- Route entries now reference either a Machine NIC or a Network Device port. A route model limited to Machine NIC IDs cannot represent Router forwarding.
- Machine ARP Cache and Switch MAC Forwarding Table now have explicit owners.
- Switch VLAN mode / access VLAN / allowed VLAN are owned by Switch Port Runtime State. Network Attachment no longer duplicates those fields.
- Trust, FSMO, GPO and AD Site query structures are typed projections from their authoritative AD objects / SYSVOL state, not independent mutable copies.
- DirectoryIndexes is a rebuildable in-memory index and is not part of the persisted authoritative LabRuntimeState.
- Service configuration and service runtime data are separate, and service type/configuration-kind consistency must be validated.

These changes preserve the single-source-of-truth rule and prevent the topology editor, Network Engine and Directory Engine from drifting into separate competing models.


## 7. RFC 002 runtime integration findings

The current WinLab source makes several Runtime integration constraints explicit:

- js/main.js calls WS.store.load() before the desktop starts; Hosted mode must wait for Host initialization before loading Machine state.
- The current quick=1 path sets a fixed test Administrator password when OOBE is incomplete. It is a test / preview path and must not be used by Hosted production Runtime.
- WS.sys.onBoot() increments bootCount and runs Boot Hooks. Rehydrating an already-running Machine must not call it.
- WS.shell exposes distinct boot, restart, lock and poweredOff flows; Runtime Mount / Unmount must not be confused with OS Power State.
- The current WinLab Lab Step Snapshot uses IndexedDB key current. It cannot be shared by multiple same-origin Machine iframes.
- The complete legacy WS.state contains both machine-local and future shared-service slices. Until those slices are extracted, it can only be persisted as a per-Machine legacy-isolated Provider Snapshot.

RFC 002 defines the Hosted Bootstrap, Runtime Lifecycle, MessageChannel protocol, Provider Snapshot and Host-owned persistence boundary. Before implementation, the LabPackage schema must explicitly include the provider snapshot representation and define whether it is the authoritative serialized form or a derived cache for each ownership mode.


## 8. RFC 001 v0.3 — Provider Snapshot ownership

RFC 002 exposed a persistence gap: the Lab Package needed to preserve the current WinLab legacy state without duplicating it as independently writable canonical MachineRuntimeState.

RFC 001 v0.3 resolves this with:

- LabRuntimeState.runtimeProviderSnapshots keyed by MachineId.
- MachineRuntimeState as a discriminated union.
- legacy-isolated mode: lifecycle metadata plus a revision reference; the Provider Snapshot is the sole persisted representation of the legacy WinLab WS.state for that Machine.
- canonical mode: typed MachineRuntimeState is authoritative; a duplicate full Provider Snapshot is not retained.
- Explicit migration from legacy-isolated to canonical after Network / Directory / Protocol state is extracted and validated.

RFC 001 v0.2 is marked superseded. New implementation work must use v0.3.
