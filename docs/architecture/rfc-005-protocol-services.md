# RFC 005 — Protocol Services

> Status: Draft
> Version: 0.5
> Related: [Architecture Baseline](./README.md) · [RFC 001 — Core Data Model v0.4](./rfc-001-core-data-model-v0.4.md) · [RFC 002 — WinLab Runtime Isolation](./rfc-002-winlab-runtime-isolation.md) · [RFC 003 — Network Engine](./rfc-003-network-engine.md)

## 1. Purpose

This RFC defines the Lab-scoped Protocol Service Registry and the Host-owned protocol endpoints. DNS v1 is the first generic Service Instance; LDAP v0.3 adds a bounded AD DS endpoint derived from the active Domain Controller.

Protocol Services are not fields inside a Machine Runtime Snapshot. They are Host-owned service instances that listen on explicit Machine NIC bindings and process requests delivered through the Network Engine.

The first DNS slice must support authoritative DNS for standard, file-backed primary zones. It must provide real DNS record and response semantics, rather than returning success from a local record lookup that bypasses network reachability.

## 2. Decisions

1. The Host owns one Protocol Service Registry per Lab. Service instances are stored in Lab Runtime State and referenced by stable IDs.
2. A Service Instance belongs to one host Machine. Its endpoint is defined by explicit NIC, address, port and transport bindings.
3. Windows Service Control Manager state and Protocol Service endpoint state are related through a Service Adapter; they are not two independent sources of truth for whether a protocol endpoint can answer requests.
4. DNS client server lists and search suffixes remain in the canonical Machine Network Runtime State.
5. DNS client cache remains client-local Runtime state. It is not stored in the DNS Server Service Instance.
6. File-backed DNS zones and records are owned by the DNS Service Instance. AD-integrated zones are owned by the Directory Application Partition and are deferred until RFC 004 defines Directory Engine behavior.
7. DNS queries must traverse the Host-only UDP service delivery path defined by RFC 003 v0.3. A Protocol Service must never read another Machine's Runtime Snapshot to answer a query.
8. The Standalone WinLab DNS model remains available for Standalone mode. Hosted mode must use the asynchronous Protocol Service API and must not fall back to WS.state.dns.
9. A Service Instance that is stopped, failed, unbound or unreachable cannot return a successful protocol response.
10. Unsupported DNS behavior returns a structured error or DNS response code; it must not be silently simulated as a successful answer.

## 3. Scope

### 3.1 Protocol Service Registry

The initial registry supports the service kinds already reserved by RFC 001:

- DNS
- DHCP
- LDAP
- Kerberos KDC
- SMB
- RPC
- WinRM

DNS is implemented as a generic Service Instance. LDAP and Kerberos KDC are bounded Host endpoints attached to an active AD DS Domain Controller; neither is an independently configurable generic Service Instance. DHCP, SMB and WinRM remain typed extension points and must not be shown as working services until their own behavior is implemented.

A Lab Runtime State implementation must include:

- A services map keyed by ServiceInstanceId.
- A service revision counter.
- A bounded Protocol Service Event list and monotonic event sequence.
- Schema validation and migration for all persisted service records.

Service state must not be copied into MachineRuntimeState or RuntimeProviderSnapshot. The Host schema migration adds a typed services map, serviceRevision and bounded serviceEvents to LabRuntimeState; the Lab Package schema version must be incremented and old records must migrate to an empty service registry.

### 3.2 DNS v1

DNS v1 supports:

- One DNS Service Instance per host Machine.
- Explicit UDP port 53 bindings to one or more Machine NICs.
- Standard, file-backed primary zones.
- Forward and reverse lookup zones.
- SOA and NS zone-apex records.
- A, AAAA, CNAME, MX, NS, PTR, SRV and TXT resource records.
- Authoritative queries for zones hosted by the selected DNS Service Instance.
- CNAME chaining with a bounded hop count and loop detection.
- NXDOMAIN and NODATA distinction.
- Zone pause, resume, create and delete.
- Resource record add, update and delete.
- Persistence across Host reload.

DNS over UDP uses the standard DNS message format for one IN question. The first slice supports the standard QUERY opcode and the record types listed above. The maximum UDP payload is 512 bytes.

### 3.3 LDAP v0.5 — Bounded Bind, Search and linked membership attributes

The LDAP endpoint is derived from a concrete active Domain Controller Machine, its bound NIC IPv4 address, AD-Domain-Services capability and running NTDS state. It listens on simulated TCP PDU delivery at port 389. It is not a generic Service Instance and is not created by a Runtime request.

The implemented LDAPv3 subset supports:

- Anonymous RootDSE base Search plus BER encoding and decoding of BindRequest / BindResponse, SearchRequest, SearchResultEntry, SearchResultDone and UnbindRequest.
- LDAPv3 Simple Bind using the Host Directory Authentication Engine's PBKDF2-SHA256 password verifier.
- Bind from a member Machine to a Host-validated remote DC endpoint. The Host derives the DC identity from the delivered destination path; the Runtime cannot submit a DC ID.
- Base, One-Level and Subtree Search scopes.
- AND, OR, NOT, Equality, Presence and Substring filters with bounded depth and condition counts.
- Requested-attribute projection, including binary AD objectGUID and objectSid encodings.
- Direct linked-value projection for member / memberOf, including DN equality filters and attribute-specific ACL enforcement. Primary Group membership is not fabricated as memberOf.
- Microsoft Paged Results control with random, bounded, single-use, Host-memory cookies bound to the caller Runtime, authenticated session, DC and query.
- Unbind and revocation when the caller Runtime is unmounted, the identity changes, credentials change, the session expires or the DC becomes unavailable.

LDAP Search calls the existing Directory Engine with the Host Authentication Context. Directory visibility, filter-attribute authorization and returned attributes therefore use the same ACL-aware projection as Hosted ADUC / PowerShell reads. The Host revalidates both the calling Machine Runtime and selected DC Runtime for each Search. Linked membership attributes are resolved from DirectoryReplicaState.linkedValues; incomplete visibility fails closed for filters, including NOT and OR.

Simple Bind carries the password inside the simulated LDAP BindRequest PDU and is not TLS-protected. The Network Engine persists delivery metadata only, not PDU bytes. Do not use real credentials or treat this simulator path as encrypted transport.

The wire codec enforces a 4,280-byte application PDU ceiling. Each LDAP request and response PDU traverses the Network Engine in both directions. The TCP PDU delivery method remains a bounded application-PDU transport abstraction, not a complete TCP stream implementation.

### 3.4 Explicitly Deferred

The following are not implemented by DNS v1 or the current LDAP subset:

- AD-integrated zones and replication scopes. These require RFC 004 Directory Partitions and Replica ownership.
- Secure or non-secure dynamic DNS updates. Secure updates require Kerberos authentication and Directory ACL evaluation.
- Recursive resolution, root hints, general forwarders and conditional forwarders.
- External Internet DNS.
- Secondary and stub zones.
- AXFR, IXFR and NOTIFY.
- DNS over TCP, TCP fallback for truncated responses, EDNS0 and DNSSEC.
- LLMNR and NetBIOS name resolution.
- IPv6 network transport. AAAA records may be stored and returned over IPv4 DNS transport, but IPv6 reachability is not implied.
- LDAP SASL / GSSAPI / NTLM Bind, StartTLS, LDAPS and certificate validation.
- LDAP Add / Modify / Delete / ModifyDN, referrals, extended operations and server-side paging state beyond the bounded Host cursor.
- Full RFC 4511 filter matching rules, extensible match, approximate match, ordering rules, subschema discovery and all LDAP controls.
- Native Windows LDAP client interoperability and live Windows Server packet-capture conformance.
- Native Windows KDC interoperability and complete Windows service authorization; complete MS-PAC NDR coverage, optional PAC fields, NTLM, cross-domain trust and referrals, PKINIT, FAST, S4U / delegation, ticket renewal / validation, password-change protocol and Windows interactive logon. A bounded same-realm AS / TGS implementation with a limited PAC profile is described in §§3.7–3.9; it is not a Windows-compatible KDC.
- TCP stream state, handshake, retransmission, segmentation and TLS. LDAP uses bounded Network Engine application-PDU delivery only.


### 3.5 Kerberos KDC target contract

The KDC is a protocol-backed Host endpoint attached to an active AD DS Domain Controller. The KDC realm is derived from the Directory DNS domain; the krbtgt principal and domain account keys are owned by the Host, not by Runtime state. Requests traverse the Network Engine to the selected DC endpoint on port 88. A Runtime may not submit a DC identity, principal SID, ticket contents or session key as trusted metadata.

The cryptographic profile is AES128-CTS-HMAC-SHA1-96 (etype 17) and AES256-CTS-HMAC-SHA1-96 (etype 18), with RFC 3961 key-usage separation and RFC 3962 string-to-key / CTS behavior. DES and RC4 are not introduced as shortcuts. KILE password conversion and account salt rules follow MS-KILE; user and computer principals use distinct salt construction.

Active Directory PAC is not optional for an AD-compatible KDC: PAC generation and signing must be implemented for TGTs and service tickets, using the domain krbtgt key and the appropriate service key. Until PAC structures and signatures are verified, the implementation is a bounded Kerberos protocol simulator and must not claim Windows KDC compatibility. Initial scope is one domain and one writable DC; cross-domain trust, referrals, PKINIT, FAST, delegation / S4U, password-change protocol, and legacy encryption types remain deferred.

Normative references: [RFC 4120](https://www.rfc-editor.org/rfc/rfc4120.html), [RFC 3961](https://www.rfc-editor.org/rfc/rfc3961.html), [RFC 3962](https://www.rfc-editor.org/rfc/rfc3962.html), [MS-KILE Cryptographic Material](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/7a7b081d-c0c6-46f4-acbf-a439664270b8), and [MS-KILE PAC Generation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/c25d48df-67f0-4c5f-9e46-27a7d5710909).

### 3.6 Kerberos AES cryptography and Key Vault

The Host protocol layer implements the bounded RFC 3961 / RFC 3962 AES profile: n-fold, DR / DK, PBKDF2-HMAC-SHA1 string-to-key, AES128 / AES256 CBC ciphertext stealing, HMAC-SHA1-96 integrity, and key-usage-separated encryption / decryption. It is verified against RFC 3961 n-fold vectors, RFC 3962 AES128 / AES256 string-to-key and CTS vectors, and the Microsoft MS-KILE AES128 key-creation example.

A Host-only Kerberos Key Vault stores AES128 / AES256 principal keysets encrypted with AES-GCM under a non-extractable WebCrypto key. Records are bound to Lab, Domain and principal SID, retain key version numbers (kvno), and expose decrypted keys only through a Host callback that clears transient key buffers after use. Directory password provisioning creates a corresponding keyset tied to the Directory credential reference. The krbtgt principal has a distinct key scope; its random password-derived keyset is generated by the KDC and is not written to Directory attributes or Runtime state. Joined Computer Account service keysets are provisioned lazily only after the Host verifies the membership lifecycle and matching member / DC MachineTrustReference generation. The KDC obtains the DC endpoint machine password only through MachineTrustVault, derives the AES keyset with the computer-account salt, and binds the key reference to that DC endpoint reference. Each accepted machine-password rotation advances kvno; previous keysets remain available for already-issued tickets and are not selected for new tickets.

### 3.7 Kerberos KDC v0.1 — Password-based AS exchange

The first KDC vertical slice implements a bounded RFC 4120 AS exchange for enabled user principals addressed by sAMAccountName. The Host derives the destination DC from the delivered network path and requires the current AD DS role, NTDS service, KDC service, writable Domain Naming Context and a ready DC Machine.

The wire subset includes AS-REQ, AS-REP, KRB-ERROR, EncryptedData, PA-ENC-TS-ENC, METHOD-DATA and ETYPE-INFO2. The Runtime bridge exposes raw DER exchange through `WS.protocol.kerberos.exchangeAs(serverAddress, requestPayload, transport)`. A Host-side `KerberosAsClient` test driver negotiates ETYPE-INFO2, constructs PA-ENC-TIMESTAMP, validates the decrypted AS-REP and retries an oversized UDP request over TCP. The client must prove possession of its AES long-term key with PA-ENC-TIMESTAMP. Requests without pre-authentication receive KDC_ERR_PREAUTH_REQUIRED (25) and ETYPE-INFO2 hints; invalid timestamps / passwords receive KDC_ERR_PREAUTH_FAILED (24). The Host also requires a fresh DC capability snapshot (no older than five minutes), enforces the offered AES encryption types and account enabled state, accepts only the Forwardable and Renewable KDCOptions flags, applies a five-minute clock-skew window and a bounded replay cache, and limits initial tickets to ten hours.

The KDC encrypts the TGT EncTicketPart with the krbtgt key using key usage 2, encrypts the AS-REP EncASRepPart with the client's long-term key using key usage 3, and validates PA-ENC-TIMESTAMP with key usage 1. Tests decrypt both returned encrypted parts and verify that the ticket and AS-REP carry the same session key. The krbtgt keyset is created on first successful AS exchange and stored only in the Host Key Vault. Each issued TGT carries the bounded PAC profile described in §3.9: PAC_LOGON_INFO, PAC_CLIENT_INFO and PAC_REQUESTOR_SID, protected by the krbtgt Server and KDC checksums. PA-PAC-REQUEST remains unsupported and returns KDC_ERR_PADATA_TYPE_NOSUPP (16); the KDC emits the PAC profile without requiring that request.

The endpoint supports UDP 88 and bounded TCP 88 application-PDU delivery. UDP is limited to 512 bytes; if an AS-REP exceeds that size, the KDC returns KRB_ERR_RESPONSE_TOO_BIG (52), and the client retries the identical AS-REQ over TCP. The Host replay cache permits a byte-identical retransmission only from the same source Machine and address and returns the cached AS-REP; a modified request or a request from another source with the same timestamp receives KRB_AP_ERR_REPEAT. TCP uses a four-byte network-order message-length prefix. This is not a full TCP stream implementation.

**Acceptance boundary:** Host tests cover PREAUTH_REQUIRED / ETYPE-INFO2, valid and invalid PA-ENC-TIMESTAMP, disabled accounts, clock skew, replay rejection, TGT issuance, both encryption key usages, TGT PAC contents and krbtgt signatures, UDP response-too-big, TCP framing, and both Network Engine directions. TGS processing, PAC identity validation and service-ticket PAC signing are covered separately in §3.8. Computer-account AS authentication and native Windows KDC interoperability remain deferred. The bounded AS slice alone must not be described as a complete AD KDC.

### 3.8 Kerberos KDC v0.2 — TGS exchange and service-ticket issuance

The second KDC vertical slice implements the bounded RFC 4120 TGS path for same-realm service principals. The Runtime bridge exposes raw DER exchange through `WS.protocol.kerberos.exchangeTgs(serverAddress, requestPayload, transport)`; the Host-side `KerberosTgsClient` builds PA-TGS-REQ / AP-REQ requests from a previously issued TGT and validates the returned TGS-REP.

The wire subset includes TGS-REQ, TGS-REP, AP-REQ, Authenticator, Ticket, EncryptedData and EncTGSRepPart. A TGS request carries one PA-TGS-REQ containing an AP-REQ. The Authenticator is encrypted with the TGT session key using key usage 7 and contains the required keyed checksum over the DER-encoded KDC-REQ-BODY using key usage 6 (AES checksum type 15 for AES128 or 16 for AES256). The KDC decrypts and validates the TGT with the matching krbtgt kvno and key usage 2, verifies the Authenticator identity, timestamp, checksum and replay state, then resolves the requested servicePrincipalName.

Service principal lookup is exact and case-insensitive against the Directory `servicePrincipalName` values. Zero matches return KDC_ERR_MUST_USE_USER2USER (69), following MS-KILE; multiple matches return KDC_ERR_PRINCIPAL_NOT_UNIQUE (8). User service accounts require an enabled account and a Host Key Vault AES keyset bound to the account SID and directory credential reference. Joined Computer accounts are also supported when the membership lifecycle is `joined`, the secure channel is `established`, the computer object and machine state carry a matching member/DC MachineTrustReference generation, and the account is enabled. On the first TGS request for a joined Computer SPN, the KDC obtains the DC endpoint machine password only through the Host MachineTrustVault, derives AES128/AES256 keys with the computer-account salt, and stores the keyset in the Kerberos Key Vault under the DC MachineTrustReference ID. The keyset scope binds Lab, Domain, Computer SID, sAMAccountName, realm and principal kind. Each machine-password rotation creates a new reference and kvno; older keysets are retained for previously issued tickets. Unjoined, disabled or inconsistently bound Computer accounts are rejected.

The KDC encrypts the service-ticket EncTicketPart with the service account key using key usage 2. It encrypts EncTGSRepPart with the TGT session key using key usage 8, or an Authenticator subkey using key usage 9 when supplied. The TGS client validates the reply nonce, realm, client and service principal identities, decrypts EncTGSRepPart, and returns the service-ticket session key. End-to-end tests obtain a TGT through AS, request a service ticket for a registered SPN, decrypt the service ticket with the service account key, and verify that the encrypted ticket and TGS reply contain the same session key.

The TGS endpoint uses the same bounded UDP 88 / TCP 88 Host Network Engine path. A TGS-REQ that exceeds the 512-byte UDP datagram limit is retried over TCP before delivery; if a TGS-REP exceeds the UDP response limit, the KDC returns KRB_ERR_RESPONSE_TOO_BIG (52) and the client retries the byte-identical request over TCP. The TGS replay cache permits only an identical retransmission from the same source Machine and address.

This profile rejects unsupported PA-DATA, including explicit PA-PAC-REQUEST (KDC_ERR_PADATA_TYPE_NOSUPP, 16); the KDC emits its bounded PAC profile without requiring PA-PAC-REQUEST. AS-issued TGTs carry PAC_LOGON_INFO, PAC_CLIENT_INFO and PAC_REQUESTOR_SID plus krbtgt Server and KDC checksums. TGS validates those signatures and binds Requestor SID, Client Info account name and ClientId to the current Directory principal and TGT authentication time. This prevents a still-valid ticket for a deleted or renamed account from being mapped to a newly created account with the same sAMAccountName. Service tickets carry the TGT PAC authorization snapshot and Ticket Checksum, Extended KDC, Server and KDC checksums. The Ticket Checksum is computed over canonical EncTicketPart with the PAC AD-WIN2K-PAC ad-data replaced by a single zero octet; PAC checksum types 15 and 16 use AES HMAC-SHA1-96 key usage 17. PAC_LOGON_INFO is encoded and decoded for the current NDR32 subset, including account/domain RID and primary-group consistency; optional PAC fields, resource groups, delegation data and native Windows interoperability remain outside this profile.

**Acceptance boundary:** Host tests cover valid and malformed AP-REQ / Authenticator DER, checksum usage separation and tamper rejection, TGT kvno and lifetime validation, future and invalid TGT rejection, Authenticator clock skew, disabled principals, exact retransmission idempotency, modified-authenticator replay rejection, cross-account replay isolation, same-name account replacement rejection, PAC buffer layouts and signatures, PAC identity and logon-data binding, user and computer service-key selection, rejection of pre-join Computer accounts, machine-trust password rotation and kvno progression, PAC-bearing service-ticket decryption, unknown and duplicate SPNs, unsupported PA-DATA, oversized TGS-request fallback, and UDP-to-TCP retry. Native Windows KDC interoperability, real Windows service authorization, optional PAC fields and full AD Kerberos semantics are not claimed.

### 3.9 Kerberos PAC v0.1 — Bounded authorization-data profile

The Host KDC now emits PAC data in both AS-issued TGTs and TGS-issued service tickets. The implementation is a deliberately bounded MS-PAC profile, not a complete Windows PAC implementation and not evidence of native Windows KDC interoperability.

The PAC is carried in EncTicketPart.authorization-data as AD-IF-RELEVANT (ad-type 1) containing AD-WIN2K-PAC (ad-type 128). The current profile contains:

- **PAC_LOGON_INFO (1):** NDR32 / Type Serialization 1 KERB_VALIDATION_INFO derived from the Host Directory principal and security-enabled group token. It includes the account and domain identity, user RID, primary group RID, domain group RIDs, account-control flags, logon metadata and the current bounded ExtraSids entry.
- **PAC_CLIENT_INFO (10):** client logon FILETIME and UTF-16 account name.
- **PAC_REQUESTOR_SID (18):** the authenticated principal SID.
- **PAC_SERVER_CHECKSUM (6) and PAC_KDC_CHECKSUM (7):** AES HMAC-SHA1-96 signatures. For a TGT, both are verified with the krbtgt key; for a service ticket, the server checksum uses the service key and the KDC checksum uses the krbtgt key.
- **PAC_TICKET_CHECKSUM (16) and PAC_EXTENDED_KDC_CHECKSUM (19):** service-ticket checksums using the krbtgt key and key usage 17.

The PAC buffer container uses the PACTYPE header and PAC_INFO_BUFFER table, with 8-byte aligned offsets and bounded buffer counts and sizes. The NDR32 encoder and bounded decoder validate the Type Serialization 1 header and object length, unique pointer referents, structure-order referent IDs, depth-first nested referent serialization, conformant Unicode arrays (including non-null zero-length strings), group arrays, conformant RPC_SID sub-authority arrays and supported ExtraSids. Kerberos-specific validation enforces UserFlags D (0x20) when ExtraSids are present and H (0x200) when resource groups are present, plus a zero UserSessionKey and zero SubAuthStatus. On receipt, unknown UserFlags bits and Reserved1 / Reserved3 are retained for diagnostics but not interpreted or rejected, as required by MS-PAC; the encoder still emits zero for those reserved fields and only the KILE D/H flags. The Microsoft [MS-PAC] §3.1 test uses the published KERB_VALIDATION_INFO prefix through LogonDomainId; because that example does not publish the trailing ExtraSids bytes, the fixture clears the corresponding flag / count / pointer fields. Separate hand-assembled NDR fixtures cover two ExtraSids entries, nested RPC_SID pointers, ResourceGroupDomainSid, ResourceGroupIds, depth-first referent ordering, malformed counts, duplicate referents and truncation. Those fixtures are standards-derived test data, not Windows-captured reference vectors. The decoder remains bounded to this profile, not a general-purpose MS-PAC NDR decoder.

TGT PACs are signed with the krbtgt key. Before issuing a service ticket, the TGS KDC validates the TGT PAC signatures and binds Requestor SID, Client Info account name / ClientId, Logon Info account name, domain SID, user RID, primary group and account-enabled state to the current Directory principal and TGT authentication time. This prevents a still-valid TGT for a deleted or renamed account from being remapped to a new object that reuses the old sAMAccountName.

For a service ticket, the KDC copies the verified TGT PAC authorization snapshot, removes the TGT signature buffers and TGT-only identity metadata, then signs the resulting PAC with the selected service key and krbtgt key. In particular, PAC_REQUESTOR_SID is retained and validated in the TGT but omitted from service tickets in accordance with [MS-KILE §3.3.5.6.4.8](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/26d10175-16e6-4d52-9450-d56a692b0d55). PAC_ATTRIBUTES_INFO is also excluded from the service-ticket profile; [MS-KILE §3.3.5.7.9](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/0cac21f1-ec8a-4d58-9071-92dff376932e) specifically requires its removal when domain-local group membership is processed. The Ticket Checksum is calculated over canonical EncTicketPart with the PAC AD-WIN2K-PAC ad-data replaced by a single zero octet. The Extended KDC, Server and KDC checksums are then generated with the profile's key-usage-17 procedure, in the order specified by [MS-PAC §2.8.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/e64cd395-0177-48cc-9b8f-57b5f55c5afa): Ticket, Extended KDC, Server, then KDC counter-signature. The test suite verifies service-ticket PAC signatures with both the service and krbtgt keysets and rejects tampering.

Computer Accounts can authenticate through AS-REQ only from the Machine that owns the Directory computer object. The KDC resolves the caller Machine against the joined DomainMembership, requires an established secure channel and matching member / DC MachineTrustReference pair and generation, and derives the Kerberos AES keyset from the protected DC endpoint password. The AS-REP ETYPE-INFO2 salt uses the computer-account salt; PA-ENC-TIMESTAMP is verified against the current DC-side keyset. TGS requests using a Computer Account TGT repeat the caller-Machine / membership / generation binding, so a copied machine TGT cannot be used from another Lab Machine.

For a Computer Account used as a service principal, the KDC provisions the service keyset from the same current DC MachineTrustReference. The resulting kvno is included in the service ticket. A machine-password rotation creates a new reference and key version; previous keysets are retained for already-issued tickets, while new AS pre-authentication and TGS service-ticket issuance use the current generation. The tests cover pre-join rejection, machine-account AS pre-authentication, self-service HOST ticket issuance, rejection of the previous password after rotation, and successful authentication / ticket issuance with the new generation. A disabled, unjoined or inconsistently bound Computer Account is rejected.

**Acceptance boundary:** Host tests cover PAC buffer layout and bounds, SID encoding, NDR32 KERB_VALIDATION_INFO encode/decode, two-entry ExtraSids arrays, nested SID pointers, resource-group referent ordering, malformed count / pointer / truncation rejection, PAC_CLIENT_INFO / Requestor SID binding, TGT Server / KDC signatures, service Ticket / Extended KDC / Server / KDC signatures, service-key-only PAC signature verification, tamper rejection, TGT-to-TGS PAC identity checks, same-name account replacement rejection, PAC-bearing service-ticket decryption, Computer Account key provisioning and rotation, and replay / account isolation. The Microsoft [MS-PAC] §3.1 sample is tested through its published LogonDomainId prefix; the ExtraSids / resource-group fixtures are independently assembled from the NDR layout and are not Windows-captured reference vectors. Optional PAC fields, resource-group authorization semantics, delegation data, complete MS-PAC coverage and native Windows service acceptance remain unverified and must not be claimed.

### 3.10 Native Windows KDC interoperability probe — client-to-KDC

The optional `host/scripts/windows-kdc-interop.mjs` probe uses the production `KerberosAsClient` and `KerberosTgsClient` modules over real UDP / TCP port 88 to a configured Windows Domain Controller. It performs a password-based AS exchange, requests a same-realm service ticket, derives the known service account AES key, decrypts the service ticket, decodes PAC_LOGON_INFO / PAC_CLIENT_INFO / PAC_REQUESTOR_SID and verifies PAC_SERVER_CHECKSUM with the service key.

The probe derives the service AES key using the documented default salt / iteration convention, with optional exact salt and PBKDF2 iteration overrides for service accounts provisioned with non-default values. The probe deliberately does not obtain the domain krbtgt key. It therefore cannot verify PAC_KDC_CHECKSUM, PAC_TICKET_CHECKSUM or PAC_EXTENDED_KDC_CHECKSUM. A successful probe demonstrates the tested Windows KDC's AS / TGS wire interoperability with the WinLab client and the bounded PAC decoder; it does not establish full PAC verification or native Windows service authorization.

This probe tests the Windows-KDC-to-WinLab-client direction only. The browser-hosted KDC remains an in-process simulated Network Engine endpoint and is not exposed as a real UDP / TCP socket service. Windows acceptance of simulator-issued tickets requires a separate Host socket adapter and a controlled domain key boundary; it remains deferred. CI runs only the no-network module-load check and does not claim a live Windows KDC test.

See [Native Windows KDC interoperability probe](./kerberos-windows-kdc-interop.md) for the test-domain setup, environment variables and acceptance boundary.

## 4. Service Instance Ownership

### 4.1 Generic Service Instance

The registry follows the RFC 001 ServiceInstanceState contract:

~~~typescript
type ProtocolServiceKind =
  | "dns"
  | "dhcp"
  | "ldap"
  | "kerberos-kdc"
  | "smb"
  | "rpc"
  | "winrm";

interface ServiceBinding {
  interfaceId: NetworkInterfaceId;
  address?: string;
  port: number;
  transport: "tcp" | "udp";
}

interface ServiceInstanceState {
  id: ServiceInstanceId;
  hostMachineId: MachineId;
  serviceType: ProtocolServiceKind;
  status: "stopped" | "starting" | "running" | "failed";
  bindings: ServiceBinding[];
  configuration: ServiceConfiguration;
  runtimeData: ServiceRuntimeData;
  revision: number;
}
~~~

The registry enforces at most one DNS Service Instance per host Machine in v1. A binding with no explicit address means all eligible IPv4 addresses on that NIC. Bindings reference stable NIC IDs, never display names.

### 4.2 DNS Service Configuration

~~~typescript
interface DnsServiceConfiguration {
  recursionEnabled: false;
  allowZoneTransfers: false;
  listenOn: "bound-interfaces";
}

interface DnsServiceRuntimeData {
  zones: Record<DnsZoneId, DnsZoneState>;
}

interface ProtocolServiceEvent {
  id: SimulationEventId;
  labId: LabId;
  serviceInstanceId?: ServiceInstanceId;
  hostMachineId?: MachineId;
  correlationId: string;
  sequence: number;
  simulatedAt: number;
  recordedAt: number;
  type: string;
  payload: Record<string, JsonValue>;
}

type DnsZoneId = Id<"DnsZone">;
type DnsRecordId = Id<"DnsRecord">;

interface DnsZoneState {
  id: DnsZoneId;
  name: string;
  kind: "primary";
  storage: "file";
  fileName: string;
  paused: boolean;
  serial: number;
  records: DnsResourceRecord[];
}
~~~

The DNS Service Instance is the authority for file-backed zones. The file name is a stable service-owned path such as the DNS Server data directory. The serialized zone state is authoritative; any virtual filesystem view of the zone file is a projection and must not become a second writable copy.

### 4.3 Resource Record Model

Every record has a stable ID, a relative owner name, a type, a TTL and type-specific validated data.

~~~typescript
interface DnsRecordBase {
  id: DnsRecordId;
  ownerName: string; // "@" represents the zone apex
  ttl: number;
}

type DnsResourceRecord =
  | (DnsRecordBase & { type: "A"; data: { address: string } })
  | (DnsRecordBase & { type: "AAAA"; data: { address: string } })
  | (DnsRecordBase & { type: "CNAME" | "NS" | "PTR"; data: { target: string } })
  | (DnsRecordBase & { type: "MX"; data: { preference: number; exchange: string } })
  | (DnsRecordBase & { type: "SRV"; data: { priority: number; weight: number; port: number; target: string } })
  | (DnsRecordBase & { type: "TXT"; data: { strings: string[] } })
  | (DnsRecordBase & { type: "SOA"; data: { primaryServer: string; responsibleParty: string; refresh: number; retry: number; expire: number; minimum: number } });
~~~

Rules:

- Zone and owner names are canonicalized case-insensitively. FQDNs are returned with a trailing dot at protocol boundaries.
- Every primary zone has exactly one SOA record and at least one apex NS record.
- SOA serial is derived from the zone serial and increases on every successful zone mutation.
- A CNAME owner cannot contain other ordinary record types. A CNAME chain is limited to eight hops and must detect loops.
- Duplicate records are rejected. TTL and numeric record fields are range-validated.
- A and AAAA data are validated as IP addresses; MX, NS, PTR, CNAME and SRV targets are validated as DNS names.
- Dynamic update timestamps are not used in v1 because dynamic DNS updates are deferred.

## 5. DNS Query Semantics

### 5.1 Client Server Selection

A Hosted DNS client resolves through the DNS Server list configured on its Machine NICs:

1. An explicit Server parameter, when present, overrides the configured list.
2. Otherwise, the client uses configured DNS server addresses in deterministic NIC-index and list order.
3. Every candidate server must be reached through the Network Engine. A server address is not trusted merely because it appears in the client configuration.
4. If no DNS Server is configured, return DNS_SERVER_NOT_CONFIGURED.
5. If the selected server has no reachable DNS Service Instance bound to UDP 53, return a structured transport/service error. Do not fall back to the local legacy DNS model.

For a single-label name, the client tries configured search suffixes in order and then the absolute name. A name ending in a dot is treated as absolute. The initial resolver does not implement Windows devolution rules.

### 5.2 Authoritative Lookup

The DNS Service selects the most specific active zone that is authoritative for the queried name.

- A matching record produces an authoritative answer with the configured TTL.
- A CNAME response includes the alias and follows the target within the hosted zones, subject to the hop limit.
- A name that does not exist in an authoritative zone returns NXDOMAIN.
- An existing owner name without the requested type returns NOERROR with an empty answer section (NODATA).
- If no authoritative zone matches and recursion is disabled, return REFUSED.
- A paused zone is not authoritative for the query.
- No response may be fabricated from another Machine's WS.state, localStorage or Provider Snapshot.

The initial DNS server is authoritative-only. It does not query root hints or forwarders.

### 5.3 DNS Wire and Transport

The Host Protocol Service Engine encodes a standard DNS query message, sends it through the RFC 003 Host-only UDP delivery API to the selected server address on port 53, dispatches it to the matching running DNS Service Instance, and returns the encoded response through the reverse delivery path.

The first wire implementation supports:

- Standard QUERY opcode.
- One IN question per request.
- The record types supported by DNS v1.
- Standard response codes, authoritative-answer flag, TTL and truncation flag.
- UDP payloads up to 512 bytes.

EDNS0, multiple questions, DNSSEC, TCP fallback and zone transfer are deferred. If an answer exceeds 512 bytes, the server sets the TC bit and truncates at a resource-record boundary. It must not return a partial answer without setting TC.

The Network Engine validates routing, NIC state, ARP and destination Machine reachability. The Protocol Service Engine performs Service Instance binding lookup and DNS message handling. These responsibilities must remain separate.

## 6. Runtime Bridge Contract

Hosted Runtime requests use the RFC 002 request/response envelope and are bound to the calling Machine identity.

Initial Protocol operations:

| Operation | Arguments | Result |
|---|---|---|
| service.list | none | Service Instances hosted by the calling Machine |
| dns.resolve | name, type, server? | DNS response and typed answer records |
| dns.zone.list | serviceInstanceId | Zones owned by the selected local DNS Service Instance |
| dns.zone.create | serviceInstanceId, name, fileName | New standard primary zone |
| dns.zone.delete | serviceInstanceId, zoneId | Deleted zone |
| dns.zone.pause | serviceInstanceId, zoneId | Paused zone |
| dns.zone.resume | serviceInstanceId, zoneId | Resumed zone |
| dns.record.add | serviceInstanceId, zoneId, record | Added record |
| dns.record.update | serviceInstanceId, zoneId, recordId, changes | Updated record |
| dns.record.remove | serviceInstanceId, zoneId, recordId | Removed record |

Rules:

- The Host derives the caller Machine from the Runtime Adapter identity.
- DNS administration operations may only mutate a Service Instance whose hostMachineId equals the caller Machine in v1. Remote DNS administration is deferred.
- A DNS query may target a remote DNS server, but the request must use the caller Machine's configured DNS server list or an explicit IPv4 Server parameter and must traverse Network Engine UDP delivery.
- Service Instance IDs and Zone IDs are validated against the Lab record. Arbitrary object paths and direct state mutation are forbidden.
- The Runtime receives typed response records and structured errors. It never receives a reference to a mutable Service Instance object.

## 7. Service Lifecycle and Windows Integration

The Windows Service Control Manager remains the OS-visible control plane. The Protocol Service Registry represents the actual protocol endpoint.

A Service Adapter must:

- Create a DNS Service Instance only when the DNS Server role is installed through an authoritative Host-owned role operation.
- Map DNS Server service start/stop to ServiceInstanceState.status.
- Register UDP 53 bindings against stable NIC IDs.
- Make the endpoint unavailable when the Service Instance is stopped, failed, or has no eligible binding.
- Reconcile bindings when NIC addresses or administrative state change.
- Remove or disable the Service Instance when the role is removed.

The Host must not infer installed roles by inspecting an opaque legacy Provider Snapshot. Until the canonical role adapter is implemented, DNS Service Instances used in tests must be explicitly seeded in the Host Lab fixture.

## 8. WinLab Integration

- Standalone mode continues to use the existing WS.dns model.
- Hosted mode uses a new asynchronous WS.protocol.dns facade.
- Resolve-DnsName and nslookup are the first client commands migrated to the Protocol Service Engine.
- Get-DnsClientServerAddress and DNS suffix configuration continue to use the Network Engine as their source of truth.
- ipconfig /all reads DNS server and suffix settings from canonical Machine Network Runtime State.
- DNS Server PowerShell zone and record cmdlets use the same Protocol Service operations as the Host API. They must not keep a second Hosted DNS zone store.
- The Hosted DNS Manager UI is explicitly disabled until its asynchronous UI bridge is migrated; it must not display or mutate the Standalone WS.dns store.
- dnscmd and the full DNS Manager feature set remain deferred.
- A Hosted command or application that is not migrated must return NotSupported rather than use WS.dns.

## 9. Error Contract

Stable service errors include:

- DNS_SERVER_NOT_CONFIGURED
- DNS_NAME_ERROR (NXDOMAIN)
- DNS_NO_DATA
- DNS_REFUSED
- DNS_SERVER_UNAVAILABLE
- DNS_SERVICE_STOPPED
- DNS_PORT_UNREACHABLE
- DNS_INVALID_NAME
- DNS_INVALID_RECORD
- DNS_ZONE_NOT_FOUND
- DNS_RECORD_EXISTS
- DNS_NOT_AUTHORIZED
- DNS_NOT_SUPPORTED
- TRANSPORT_NO_ROUTE
- TRANSPORT_HOST_UNREACHABLE
- TRANSPORT_PAYLOAD_TOO_LARGE

DNS response codes and Host transport errors are distinct. A transport failure must not be converted into NXDOMAIN.

## 10. Events and Observability

Protocol Service Events include:

- protocol.service.registered
- protocol.service.started
- protocol.service.stopped
- protocol.service.failed
- protocol.dns.zone.created
- protocol.dns.zone.deleted
- protocol.dns.zone.paused
- protocol.dns.zone.resumed
- protocol.dns.record.added
- protocol.dns.record.updated
- protocol.dns.record.removed
- protocol.dns.query.received
- protocol.dns.query.answered
- protocol.dns.query.failed

Events include Lab ID, Service Instance ID, host Machine ID, correlation ID and simulated timestamp. DNS query events may record name, type, response code and answer count, but must not store raw packet payloads or credentials.

## 11. Test Plan

### Unit Tests

- DNS name canonicalization and zone selection.
- Record type and data validation.
- SOA / NS zone-apex invariants.
- CNAME exclusivity, chain limit and loop detection.
- A, AAAA, CNAME, MX, NS, PTR, SRV, TXT and SOA encoding / decoding.
- NXDOMAIN, NODATA, REFUSED and truncation behavior.
- Service binding selection and stopped-service behavior.
- Service Instance and zone schema validation.

### Browser Integration Tests

- DC01 hosts a DNS Service Instance bound to its Lab NIC on UDP 53.
- WS01 uses DC01's IP as its configured DNS server.
- WS01 resolves an A record through Network Engine ARP and UDP delivery.
- WS01 resolves a manually registered LDAP/Kerberos SRV record.
- WS01 resolves records created through the Host DNS administration API and DnsServer PowerShell cmdlets.
- Isolated Segment, missing route, stopped DNS service and missing binding each fail with the correct error.
- DNS zones, records and Service Events survive Host reload.
- Zone/record create, list, update, pause, resume and delete operations preserve SOA serial and apex invariants.
- DNS queries never read DC01's Runtime Snapshot directly.
- Standalone DNS tests continue to pass unchanged.

## 12. Implementation Sequence

- **005-A — Service Registry [Implemented]:** typed ServiceInstanceState, Lab persistence, schema migration, bounded events and service revisions. The canonical Windows role/service lifecycle adapter remains deferred.
- **005-B — DNS Data Model [Implemented]:** file-backed primary zones, typed records, SOA/NS invariants, validation, serial handling and Host-owned zone/record CRUD.
- **005-C — DNS Transport [Implemented]:** RFC 003 Host-only UDP delivery, DNS wire encoder/decoder, authoritative query handler, reverse response delivery and bounded payload handling.
- **005-D — Runtime Client Bridge [Implemented]:** WS.protocol.dns, Resolve-DnsName, nslookup, canonical DNS client settings and two-Machine browser verification.
- **005-E — Server Administration Bridge [Partial]:** Host-owned service/zone/record operations and initial DnsServer PowerShell cmdlets are implemented. DNS Manager and dnscmd remain deferred; DNS Service Instance creation still requires the canonical role/service adapter.
- **005-F — AD Integration [Partial]:** Directory-owned DNS zones, DC Locator and CLDAP validation are implemented; automatic DC/KDC SRV registration is tied to the modeled first-DC lifecycle. Secure dynamic DNS updates remain deferred.
- **005-G — LDAP v0.3 [Implemented]:** bounded BER codec, Host-validated remote Simple Bind, ACL-aware Search, Paged Results, Unbind, Runtime client bridge and two-Machine browser acceptance.
- **005-H — LDAP v0.4 [Implemented]:** anonymous RootDSE base Search over the Host-validated DC endpoint, exposing only modeled naming contexts, DC identity, LDAP version and supported AD capabilities.

## 13. Acceptance Boundary

DNS query v1 transport acceptance is met by the two-Machine browser test: a client Machine queries a separate running DNS Service Instance through its configured NIC DNS server list, Network Engine ARP/UDP delivery and a persisted authoritative zone, then repeats the query after Host reload. The initial zone/record administration slice is also exercised through the Runtime bridge and DnsServer PowerShell cmdlets. The overall RFC remains Draft until the canonical role/service lifecycle adapter and DNS Manager administration bridge are complete. A local in-memory lookup or direct read of another Machine's Runtime Snapshot does not satisfy acceptance.

DHCP, secure dynamic DNS updates, Kerberos, SMB, generic RPC services and recursive Internet DNS remain separate implementation milestones. LDAP acceptance is limited to the v0.5 subset below; it is not full Windows LDAP interoperability.


### DNS v1.1 — Directory Application Partition zones

RFC 004 v0.18 introduces Directory-owned DNS zones for the first root-domain DC. DomainDnsZones hosts the domain zone; ForestDnsZones hosts _msdcs.<forest-root>. Both are attached to the owning DC's Application NC Replica. The DNS Service reads the union of its file-backed zones and the active local DC's application-replica zones at query time, using the existing longest-suffix authoritative lookup, DNS wire codec and UDP transport. No copy is persisted in the Service Instance. Removing or restarting the DNS role does not delete the Directory's zones. With NTDS unavailable the directory-backed zone is unavailable (no cached independent replica is simulated).

The initial generated records include SOA, NS, DC/domain A, _msdcs delegation, LDAP/Kerberos/password-change SRV, site-specific DC records, PDC/GC locator records, domain GUID SRV and NTDS Settings GUID CNAME. The DNS server's own address derives from its canonical static bound NIC, and FQDN from Directory DC identity. These are discovery metadata, not proof that the advertised LDAP or Kerberos port implements the corresponding protocol.

Local DNS administration lists integrated zones with storage=directory, partitionId and replicationScope; Get-DnsServerZone exposes IsDsIntegrated and scope. File-backed zones retain their existing CRUD. Manual changes to directory-backed zones and same-name file zones are rejected; authenticated DNS updates, full dnsNode/dnsRecord serialization, additional-record glue, secure dynamic updates, automatic re-registration and multi-DC replication are deferred. First-DC registration and query tests include file-zone conflict, idempotence, authoritative negative response, network delivery, service stop and role removal/re-registration.


### DNS v1.2 — DC Locator candidate discovery

The Host `DcLocatorEngine` implements the DNS-only first phase of DC Locator. `protocol.dc.locate` accepts an explicit DNS domain name, service (dc, pdc, gc, kdc), and optional site (not supported for pdc). For gc the supplied DNS name denotes the forest root in the single-root-domain model. The caller's Machine DNS configuration is authoritative for resolver selection. A valid negative site-specific answer triggers a global SRV query using the same server; no fallback occurs after transport failure, truncation, or unusable DNS response. Each advertised target must have a direct IPv4 A record. At most eight SRV records are processed; priority and weight are preserved but no weighted selection is claimed. Follow-up queries stay pinned to the responding resolver and share one correlation ID.

Results are candidates only: phase=dns-discovery, verified=false, ldapPing=not-implemented. No authentication or direct Directory database lookup is used. Directory membership, service endpoint reachability, actual CLDAP LDAP Ping, DC flags and site determination, caches, NetBIOS discovery, RFC 2782 weighted selection, Domain Join and authentication remain separate work. DNS results never grant trust or create a machine account. The Runtime API is `WS.directory.discoverControllers(args)`; actual Windows nltest and Get-ADDomainController -Discover are not enabled until their additional semantics can be implemented.

Persistence correction: DNS registration compares semantic record content independently of JSON property order and preserves unchanged record IDs. Protocol service events are historical references; removing a service must preserve its event history. Existing service references still validate ownership.

### LDAP v0.1 — CLDAP DC validation

The separate `protocol.dc.validate` / `WS.directory.locateController(args)` operation takes the same arguments as DNS discovery plus optional `expectedDomainGuid`. It repeats DNS discovery using the caller Machine, then probes each bounded candidate IPv4 endpoint on UDP 389. Both directions traverse Host Network Engine delivery; the destination's canonical NTDS/Netlogon state and local Directory replicas are checked only in server dispatch. No external sockets, legacy provider snapshot, fabricated service registry entry, or client-side Directory database lookup is used.

The limited wire codec implements the LDAP rootDSE base SearchRequest with DnsDomain and NtVer equality filters and Netlogon attribute, followed by SearchResultEntry and SearchResultDone. Netlogon uses NETLOGON_SAM_LOGON_RESPONSE_EX (MS-ADTS 6.3.1.9 and 6.3.3), little-endian flags and mixed-endian GUID encoding, eight DNS-style name fields, version 5, and both 0xffff tokens. The encoder emits uncompressed labels; the decoder accepts bounded backward compression pointers. The 512-byte simulated UDP limit is enforced. Only the initial single-root-domain, single-DC model is supported. Single-site client site determination follows MS-ADTS; multi-site subnet mapping is deferred.

A successful result means an acceptable LDAP Ping response, not authenticated identity: phase=ldap-ping, verified=true, authenticated=false, trustEstablished=false. The locator checks returned DNS host/domain, optional expected GUID, advertised site and required service flags. PDC is derived from the single-first-DC bootstrap invariant; GC/KDC flags represent canonical modeled capabilities, not TCP 3268 or Kerberos handshake verification. Candidates are tried in existing deterministic order, up to 32 unique host/address pairs. No weighted selection, timeout/cache, post-ping site fallback, general LDAP bind/search, user lookup, machine-account creation, domain join or secure channel is claimed. The original DNS-only operation remains unchanged. CI acceptance requires wire, negative validation, two-Machine Host and browser bridge tests.

### Netlogon v0.1 — AES negotiation primitives and Host-private semantic core

The implementation follows [MS-NRPC sections 3.1.4.1–3.1.4.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/7b9e31d1-670e-4fc5-ad54-9ffff50755f9), [AES Credential](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/13db7494-6d2c-4448-be8f-cb5ba03e95d6), and [NetrServerAuthenticate3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/3a9ed16f-8014-45ae-80af-c0ecb06e2db9). NTOWFv1 uses MD4 over exact UTF-16LE bytes; MD4 is isolated to this interoperability purpose and is not the user-password storage mechanism. AES session keys use HMAC-SHA256 truncated to 16 bytes, and credentials use AES-128-CFB8. Fixed independent Node/OpenSSL vectors cover empty, multi-block, and non-ASCII password inputs. No weak/legacy negotiation algorithms are implemented.

NetlogonChallengeServer models the NetrServerReqChallenge / NetrServerAuthenticate3 semantics behind a Host-private account resolver and endpoint-specific vault reader. Only enabled workstation trust accounts with a current peer binding are eligible. The resolver is injected for unit tests; it is NOT yet connected to the canonical Directory Engine or Network Engine. A bounded, expiring, one-use challenge table binds each exchange to the Lab, Domain, DC, Machine, member/DC Runtime IDs and account/credential generation. Account identity and credential binding are revalidated before returning success. The server checks the client credential; the independent member-side attempt checks the returned server credential, account RID, AES flag and expiry. Negotiation produces disposable in-memory session key and stored-credential material with no enumerable secret fields. The material is not a signed/sealed RPC security context and must never be serialized through the Runtime bridge. The server supports only AES flag W for this isolated subset; it deliberately does not advertise Secure RPC flag Y.

This milestone has no external socket, RPC endpoint, NDR codec, TCP/SMB delivery, RPC sign/seal, chained authenticators, password rotation or domain-membership activation. The pending join account is still disabled and cannot be authenticated by this core. Fixture-only enabled accounts exercise the negotiation; no fake successful join or new public Runtime operation is added. Before enabling member accounts, implement a canonical account resolver, real simulated RPC delivery and protected operation lifecycle.

### DCE/RPC v0.1 — Bounded connection-oriented association

Implement the DCE/RPC v5 common header and Bind, Bind Ack, Bind Nak (limited reason-only form), Request, Response and Fault PDUs following C706 section 12.6 and [MS-RPCE presentation context negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ca4d3552-4647-4f40-830b-fd2090adec8f). The wire subset accepts only little-endian, unfragmented, unauthenticated NDR32 exchanges, at most 8 contexts/transfer syntaxes and 4280-byte PDUs. NDR32 helpers cover aligned unsigned scalars, mixed-endian syntax UUIDs and bounded conformant varying UTF-16 strings. Auth trailers, fragmentation, object UUID requests, NDR64, arbitrary pointer graphs and concurrent calls are not supported.

RpcEndpointRegistry is Host-private and in-memory. Each registration is scoped to Lab, destination Machine, IPv4 address and TCP port, with explicit interface versions, operation handlers and an availability predicate. No Runtime can register an endpoint or issue arbitrary RPC. RpcEngine connects using a fresh association, negotiates NDR32, tracks context and call IDs, resolves the destination after simulated delivery, checks the reverse path and rejects unregistered interfaces/operations. Network failure closes the association without retrying potentially executed calls.

NetworkEngine.deliverTcpPdu is a bounded application-PDU delivery abstraction over the existing on-link IPv4/ARP path. It is not a TCP segment or stream implementation: no TCP handshake, sequencing, ACKs, retransmission, segmentation, forwarding or firewall semantics are claimed. Both directions pass through NetworkEngine, with metadata-only events. RPC owns association lifetime. The existing DNS/CLDAP UDP limit remains unchanged. The test interface is fixture-only, not a registered Windows service. Endpoint mapper, canonical RPC service lifecycle, NRPC opnum 4/26 NDR stubs and canonical account resolution, signing/sealing and actual domain join remain subsequent work. No pending machine account is enabled by this milestone.

### Netlogon v0.2 — NRPC over the bounded DCE/RPC engine

The Host-private Netlogon RPC adapter registers UUID 12345678-1234-ABCD-EF00-01234567CFFB version 1.0 using an explicit dynamic TCP endpoint, following [MS-NRPC Transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/592edbc8-f6f1-40c0-9ab3-fe6725ac6d7e). NDR32 stubs implement the bounded [NetrServerReqChallenge (4)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/5ad9db9f-7441-4ce5-8c7b-7b771e243d32) and [NetrServerAuthenticate3 (26)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/3a9ed16f-8014-45ae-80af-c0ecb06e2db9) parameters, including the unique PrimaryName pointer, reference strings, NDR16 enum, eight-byte credentials, flags, RID and NTSTATUS. Unsupported/malformed stubs fail through RPC Fault; supported operation errors use NTSTATUS in the response stub. Wire tests use fixed manually specified byte layouts, not external Windows interoperability captures.

The endpoint is registered only by a trusted Host owner against a concrete running DC, NIC and IPv4 address. The adapter checks the current AD DS, NTDS, Netlogon, Runtime and endpoint identity before dispatch. Peer identity derives from the Network Engine delivery path; no caller can select a different Lab or Computer identity. The DC resolver reads the selected writable Domain NC, resolves the member's persistent computer object and matching paired credential references, and checks SAM/DNS names, account type, primary group, domain SID/RID, runtime and disabled state. Challenges also bind to an internal RPC association identity and are discarded on association close. The client driver separately computes and verifies the server credential. Both endpoint session keys are disposed: no authenticated RPC signing/sealing context or durable Secure Channel is established.

Positive two-Machine RPC tests use an explicit enabled fixture account and exercise Bind, opnum 4, opnum 26, both Network Engine directions, cross-association rejection, and challenge reuse rejection. The actual prepared account in the canonical Lab remains disabled, and the integration test requires its challenge to fail without changing membership or Directory revision. No production account can yet pass this flow because the membership lifecycle deliberately does not enable accounts. Explicit registration and client driver are Host-private; automatic service registration, Endpoint Mapper, named pipes, TCP stream semantics, Windows interoperability, Netlogon SSP, RPC message protection and authorized account activation remain deferred. No Runtime-facing arbitrary RPC or full domain join is added.

### Netlogon v0.3 — AES per-message protection foundation

The Host-private NetlogonSspContext implements the [MS-NRPC SHA2 signature token](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/fc77c8aa-6c21-446b-a822-4da26cc8a9a8) and [AES signing/sealing algorithm](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/0593a87c-7a83-4232-80f8-571e34220fed): HMAC-SHA256 truncated checksum, direction-bit sequence, checksum-derived IV for encrypted sequence, random eight-byte confounder, XOR-derived sealing key and AES-128-CFB8 stream over confounder followed by payload. The bounded local profile emits the full 48/56-byte SHA2 signature layout with 24 reserved zero bytes. Independent Node/OpenSSL vectors verify both integrity and privacy operations. The shared per-context sequence is advanced in serialized request/response order; the initiator bit separates directions. Failure or attempted reuse closes and clears the context. No key is an enumerable field or returned by Runtime operations.

RpcProtectedWire adds the [MS-RPCE sec_trailer](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/ab45c6a5-951a-4096-b805-7347674dc6ab), authentication type 0x44, integrity/privacy levels, aligned authentication padding, context ID and bounded authentication token. It protects the stub and auth padding; **RPC header signing is not implemented**. Call metadata and expected direction are checked separately, not asserted to be cryptographically protected. Only unfragmented request/response PDUs are supported, with strict allocation/fragment lengths. The ordinary unprotected decoder still rejects authentication trailers. Tampered payloads, context, token, replay and cross-association tests exercise the new components.

These are independently tested codec and security-context foundations, not the negotiated SSP connection lifecycle: no NL_AUTH_MESSAGE bind handshake, auth context establishment through RpcEngine, secure RPC flag negotiation, live protected operation dispatch, chained NETLOGON_AUTHENTICATOR or joined-state activation yet. The existing NRPC adapter still disposes its negotiated keys and does not advertise Secure RPC. Pending Computer Objects remain disabled. Do not connect the codec to production operations before a canonical SSP handshake and lifecycle bind the correct session to the connection.

### Netlogon v0.4 — Privacy-only SSP bind and protected association foundation

At v0.4 the bind codec was an initial OEM-only subset. The corrected v0.5 codec implements the MS-NRPC A/B/C/E name-buffer layout (NetBIOS domain, NetBIOS computer, DNS domain and UTF-8 computer name) and optional D DNS host name. DNS names use RFC 1035 label encoding; the decoder accepts bounded backward compression pointers. The A+B+C+E encoder matches the published NTDEV/NASKO example. OEM fields are deliberately limited to printable ASCII; arbitrary OEM code pages and unknown future name-buffer layouts remain unsupported. The twelve-byte return token is validated exactly. The token identifies the claimed peer but is not proof of key possession.

NetlogonSecurityContexts stages one-use Host-private server material against Lab, member/DC Machine, endpoint and names with a trusted current authorization callback. Consuming the grant creates an association-bound, fixed Privacy context; the member independently consumes its negotiated material. Expiry, failed revalidation, failed message verification, disconnect or disposal invalidate contexts. The existing RpcEngine now supports a dedicated protected-only endpoint with exactly one pinned operation and a fresh authenticated Bind/Bind Ack; both request and response go through NetworkEngine. This bounded profile checks the expected call ID, direction, presentation context and pinned operation before dispatch, verifies/decrypts the protected stub, and never falls back to unsigned responses or faults. It is not general header signing or arbitrary protected dispatch. No endpoint is made available automatically to Runtime.

NETLOGON_AUTHENTICATOR has separate credential-chain state and bounded NDR32 codec. MS-NRPC 3.1.4.5 low-DWORD addition, AES client credential verification, return credential and serialized client verification are implemented and tested. A five-minute clock window is a local simulator policy. The authenticator chain is not yet attached to a production NRPC method.

The v0.4 tests used an enabled fixture account for protected PDU exchange; at that point Secure RPC flag Y, session handoff and GetCapabilities were still deferred. The v0.5 implementation below supersedes that boundary.

### Netlogon v0.5 — Secure RPC negotiation and capability confirmation

The session-key negotiation now distinguishes AES flag W (`0x01000000`) from Secure RPC flag Y (`0x40000000`). Authenticate3 returns the AES bit plus Y only when the client requests it; the client rejects a downgrade and verifies the selected flags as part of mutual authentication. The server transfers its negotiated session material into a bounded one-use grant only when Y was selected and the current Computer account is enabled. The grant is bound to Lab, member/DC Machine, endpoint, NetBIOS domain/computer, DNS domain/host and credential generation. The existing canonical preparation account remains disabled, so it cannot obtain a grant.

The Netlogon RPC endpoint permits only opnums 4 and 26 on a bootstrap association. A second association must carry an authenticated Privacy Bind with NL_AUTH_MESSAGE. The server consumes the grant once, creates association-bound SSP and NETLOGON_AUTHENTICATOR state, and pins that association to the explicit protected-operation allow-list (opnums 21 and 30). No unprotected request may invoke either protected operation, and no operation outside the endpoint's fixed allow-lists is dispatched. The client independently retains its stored credential, verifies the server credential, creates the Privacy Bind, and verifies the fixed return NL_AUTH_MESSAGE token. The first protected request proves possession of the session key; the name token alone does not.

NetrLogonGetCapabilities (opnum 21) has a bounded NDR32 stub for the generic binding-handle-free ComputerName, input and return NETLOGON_AUTHENTICATOR, QueryLevel and switched ULONG result. QueryLevel 1 returns the negotiated flags; QueryLevel 2 returns the original requested flags. Both sides advance and verify the chained authenticator on each call. QueryLevel is checked before authenticator advancement. The Host-only `NetlogonSecureChannel` wrapper keeps the RPC association and authenticator state together and closes both on failure/disposal.

The v0.5 integration test runs ReqChallenge, Authenticate3, Secure RPC flag negotiation, authenticated Privacy Bind, QueryLevel 1 and 2 through both NetworkEngine PDU directions using an enabled test fixture account. It verifies disabled-account rejection and capability mismatches. This is still a bounded simulator profile, not verified against a live Windows DC or a packet capture. NDR stub layout, SSP token handling and the selected flags require independent Windows interoperability testing before claiming full MS-NRPC conformance. RPC header signing is implemented for the protected single-fragment Request/Response profile: the Netlogon signature covers the complete 24-byte RPC PDU header, protected stub and security trailer, while Privacy seals the stub and authentication padding. The v0.5 milestone itself did not include PasswordSet2 or machine-account activation; those operations are added by v0.6 and integrated into the Host-managed Domain Join lifecycle in RFC 004. Generic NRPC opnum dispatch, arbitrary SSP mechanisms, LDAP bind/search, Kerberos authentication, Windows Interactive Logon and native Windows OS Domain Join remain out of scope.

### Netlogon v0.6 — PasswordSet2 and machine-trust generation lifecycle

The bounded endpoint adds `NetrServerPasswordSet2` (opnum 30) to the authenticated protected allow-list beside `NetrServerGetCapabilities` (opnum 21). It remains unavailable on the bootstrap association and cannot be invoked without the established AES Secure RPC Privacy context, header signing, and the chained `NETLOGON_AUTHENTICATOR`. The NDR32 request codec validates the bounded PrimaryName, AccountName, ComputerName, SecureChannelType, authenticator and fixed 516-byte `NL_TRUST_PASSWORD` structure.

Before dispatch, the server re-resolves the enabled Computer account and checks the authenticated grant against both current endpoint references: member Reference ID, DC Reference ID, Pair ID and Generation. The handler repeats the binding check against the current Lab Membership before creating a new immutable MachineTrustVault pair. The Directory transaction then verifies both old references again before atomically replacing them, updating the machine-password attribute replication metadata / USN and recording the rotation event. If the commit fails because either endpoint reference changed, the handler attempts to delete the uncommitted new pair and leaves the Directory state unchanged. If that storage deletion fails, an unreferenced orphan record can remain; automatic orphan-record reconciliation is not yet implemented. After a successful commit, deletion of the old pair is also best-effort. The old pair is no longer referenced by the Lab, and server-side reference/generation checks reject it even if its sealed record remains. The Membership returns to `account-enabled` / `not-established` until the new generation completes Authenticate3, Privacy Bind and both GetCapabilities queries.

A successful PasswordSet2 invalidates the previous authenticated association. The server permits that operation's final protected response to be encoded, then retires the old SSP and authenticator context. It does not accept subsequent protected calls with the previous session key. A failed PasswordSet2 does not retire a still-current association. The Host client also closes its local channel after verifying the final response.

The combined acceptance path is Workgroup → disabled Computer preparation → authorized account enablement → CLDAP-verified DC → NRPC mutual authentication → authenticated Privacy Bind / header signing → protected GetCapabilities → joined Membership → protected PasswordSet2 → old-generation rejection → re-authentication with the new generation. Tests cover stale member/DC references at the transaction boundary, uncommitted test-pair deletion, and post-rotation association retirement. This remains a Host-managed single-domain / single-DC simulation profile; it is not evidence of interoperability with a live Windows DC or a native Windows OS domain join.

### LDAP v0.2 — Bounded BER codec foundation

A Host-only LDAPv3 BER codec is introduced as an isolated protocol foundation. It supports bounded decoding and encoding of simple BindRequest / BindResponse, SearchRequest, SearchResultEntry, SearchResultDone and UnbindRequest messages. Search filters currently include AND, OR, NOT, equality, presence and substring components. The Microsoft Paged Results control OID is encoded and decoded with a bounded opaque cookie. Active Directory binary GUID and SID value encoders are included for attribute projection.

The codec enforces a 4,280-byte application PDU ceiling, bounded BER lengths, bounded filter depth / condition counts, strict LDAPv3 version checks and fail-closed handling for unsupported authentication choices and critical controls. It does not open external sockets or create a general LDAP endpoint.

**Acceptance boundary:** the BER codec and its byte-level unit tests are implemented. This does not yet implement an LDAP Service Instance, LDAP Bind authentication, LDAP Search dispatch, session lifecycle, ACL-aware attribute projection, Runtime client bridge or end-to-end member-to-DC LDAP traffic. The next implementation slice must connect the codec to the existing Host Network Engine and DirectoryAuthenticationEngine, while preserving the calling Machine identity and ensuring directory reads use the same Host authorization path as ADUC / PowerShell. Until that integration and two-Machine browser tests pass, LDAP Bind / Search remain NotSupported at the Runtime boundary.


### LDAP v0.3 — Host Bind / Search endpoint

The Host registers no Runtime-controlled listener. For each Bind or Search PDU, the service resolves the destination through the Network Engine delivery path and accepts it only when the destination IP belongs to an active DC NIC and the DC Machine, Runtime capability snapshot, AD DS role, NTDS service and writable Domain NC replica are current. The selected DC ID is an internal result of this check, not a request argument.

Simple Bind validates the supplied identity and password through DirectoryAuthenticationEngine against the selected DC's Domain NC replica. A successful session is stored only in Host memory and is bound to Lab, caller Machine / Runtime, selected DC Machine / Runtime, Domain, principal, credential reference and account-control version. The Runtime receives only the public Bind result; it never receives the session ID or token SID set.

Search revalidates the Host session and both Runtime identities, then calls DirectoryEngine.object.get and DirectoryEngine.object.search with the Host Authentication Context. A missing or unreadable search base returns noSuchObject; insufficient rights and unsupported filters return LDAP result codes. Returned attributes are selected from the Directory Engine's ACL-projected object and encoded using LDAP OCTET STRING values. Binary objectGUID and objectSid use the Active Directory wire representations.

Paged Results cookies are random opaque values stored in a bounded Host-memory cursor map. They are single-use, expire after 60 seconds, and are bound to the exact caller, session, DC and query. Replaying a cookie, changing the query, changing identity or using a cookie from another Runtime is rejected. Unbind revokes the local Host session; no LDAP response is sent for UnbindRequest, as required by the protocol.

**Acceptance boundary:** the Host unit tests and Hosted two-Machine Playwright test pass for remote Bind, ACL-projected Search, paged Search, cookie replay rejection, invalid credentials and Unbind. The test does not demonstrate a native Windows LDAP client or live Windows Server interoperability. LDAP SASL / GSSAPI / NTLM, StartTLS, LDAPS, LDAP Modify / Add / Delete / ModifyDN, referrals, extended operations, full RFC 4511 filter and matching-rule coverage, rootDSE discovery through this endpoint, TCP connection state / retransmission, and Kerberos tickets remain unsupported. Simple Bind is a simulator credential-verification path and must not be used with real credentials or treated as encrypted transport.


### LDAP v0.4 — Anonymous RootDSE base Search

The Runtime client exposes \`WS.protocol.ldap.rootDse(serverAddress, attributes)\`. This is a standard LDAP SearchRequest with an empty base DN and base scope; it is not a separate wire operation. It does not require a prior Bind, but it still traverses the caller Machine's configured network path and is accepted only by an active AD DS / NTDS endpoint on the destination IP.

The RootDSE projection is derived from the current Forest, Domain, Directory Partitions, selected DC, NTDS Settings object, server object and DC computer account. It exposes supportedLDAPVersion, supportedControl, supportedCapabilities, defaultNamingContext, rootDomainNamingContext, configurationNamingContext, schemaNamingContext, namingContexts, dnsHostName, serverName, dsServiceName, isSynchronized, isGlobalCatalogReady and highestCommittedUSN when those values exist in the modeled state. Requested-attribute selection and a bounded LDAP filter subset are honored. No data is fabricated from a Runtime-supplied DC ID.

**Acceptance boundary:** Host unit tests and the Hosted two-Machine browser test pass for anonymous RootDSE Search from a member Machine, the correct naming contexts and DC identity, the LDAP version / supported controls, and refusal when the destination is not an active DC. RootDSE is read-only; anonymous directory subtree searches and anonymous object enumeration are not enabled. Subschema discovery, full capability negotiation and native Windows client interoperability remain deferred.

### LDAP v0.5 — Linked membership attribute Search

The Directory Search projection now exposes the AD linked attributes 'member' and 'memberOf' from 'DirectoryReplicaState.linkedValues'. These attributes are not copied into the writable 'DirectoryObjectRecord.attributes' bag and cannot be forged through 'object.create' or 'object.update'. The projection resolves only direct links: a Group's 'member' values are the DNs of its direct linked members, and an object's 'memberOf' values are the DNs of Groups that directly contain it. Primary Group membership is deliberately not emitted as 'memberOf', and nested-group expansion remains the responsibility of the explicit membership APIs.

Authenticated Search checks Read Property on the linked attribute before evaluating any filter expression, including leaves under NOT and OR. The projection also verifies that the related objects are visible and that the relevant Group 'member' path is readable. If the membership projection cannot be read completely, it is omitted; a filter cannot use the hidden values to discover a matching object. LDAP equality filters for 'member' / 'memberOf' use DN syntax and are evaluated against the same linked-value projection returned in SearchResultEntry.

**Acceptance:** Directory Engine tests cover direct 'member' and 'memberOf' filters, returned DN values and exclusion of Primary Group from 'memberOf'. Authentication tests cover attribute-specific Read Property denial for both directions. LDAP Service tests cover remote Bind followed by member / memberOf Search through the Network Engine. The Hosted simulator still does not claim native Windows LDAP client interoperability or full AD matching-rule behavior.

**Simple Bind security boundary:** LDAP Simple Bind places the supplied password in the simulated LDAP BindRequest PDU. The Network Engine persists only delivery metadata, not PDU bytes, and the Host verifies the password against its SecretVault; nevertheless this is not TLS-protected LDAP. Do not use real credentials or treat this simulated path as encrypted transport. StartTLS, LDAPS and SASL/GSSAPI remain unsupported.

### Kerberos AES cryptography and Key Vault foundation

The Host implements the RFC 3961 / RFC 3962 AES128-CTS-HMAC-SHA1-96 (etype 17) and AES256-CTS-HMAC-SHA1-96 (etype 18) profile. Cryptographic tests use published RFC vectors and the Microsoft KILE AES128 key-creation vector. The Key Vault stores per-principal AES keysets with non-extractable AES-GCM wrapping keys, scope binding, kvno and callback-only access. Directory user password provisioning creates the corresponding AES keyset under the credential-reference ID. Plaintext user passwords and krbtgt keys are not persisted in the Directory or Runtime snapshot.

The supported encryption profile deliberately excludes RC4, DES, PKINIT, FAST and other unimplemented pre-authentication mechanisms. This is a bounded teaching implementation, not a complete Windows Kerberos implementation.

### Kerberos KDC v0.1 — Password-based AS exchange

The Host KDC accepts bounded AS-REQ messages over the simulated UDP / TCP port 88 path and derives the target DC from the Network Engine delivery path. It implements ETYPE-INFO2 pre-authentication hints, PA-ENC-TIMESTAMP validation, KRB-ERROR responses, and AS-REP / TGT issuance for enabled user principals and joined Computer Accounts. The client and ticket encryption profile is AES128 / AES256 only. AES key usages 1, 2 and 3 are exercised end-to-end; tests decrypt the AS-REP and TGT encrypted parts and compare their session keys.

Computer Account AS authentication is bound to the calling Lab Machine. The Computer Object must have exactly one owning Machine, the Machine must be joined to the Domain with an established Secure Channel, and its current MachineTrustReference generation must match the DC-side reference. A copied Computer Account password or a request from a different Machine is not sufficient. Password rotation creates a new machine key generation and kvno; stale member-side passwords are rejected.

The issued TGT contains a Directory-derived PAC with PAC_LOGON_INFO, PAC_CLIENT_INFO and PAC_REQUESTOR_SID. The TGT PAC carries the PAC server and KDC checksums and is signed with the krbtgt key. Clock skew, replay, disabled accounts, unsupported etypes, UDP response size and TCP framing are covered. A byte-identical retry after KRB_ERR_RESPONSE_TOO_BIG is accepted only from the same source Machine and address; modified or cross-source replays are rejected.

### Kerberos KDC v0.2 — TGS exchange and service tickets

The Host KDC accepts bounded TGS-REQ messages through the same simulated Network Engine port 88 path. The request must contain exactly one PA-TGS-REQ carrying an AP-REQ. Before issuing a service ticket, the KDC:

1. Decrypts the TGT using the matching krbtgt key version and validates its realm, lifetime and ticket flags.
2. Resolves the client against the current Directory replica and rejects missing, ambiguous or disabled principals.
3. For a Computer Account client, verifies the calling Machine and current joined Secure Channel / MachineTrustReference generation.
4. Parses the TGT PAC, binds its account SID, account name, logon identity and requestor SID to the current Directory object, and verifies both TGT PAC signatures.
5. Decrypts the Authenticator with the TGT session key, validates its client identity and time, verifies the keyed checksum over the DER-encoded KDC-REQ-BODY, and applies the replay policy.
6. Resolves the requested servicePrincipalName case-insensitively. Unknown and duplicate SPNs are rejected; disabled service accounts and accounts without a usable AES key binding cannot receive tickets.

The service principal may be a user service account or a Computer Account. Computer Account service keys are derived from the DC-side machine-trust password only when the owning Machine is joined and its Secure Channel is established. The issued service ticket is encrypted with the service account AES key (key usage 2). The TGS-REP encrypted part uses the TGT session key (key usage 8), or an Authenticator subkey (key usage 9) when one is supplied. The client driver verifies the TGS-REP identity, nonce, realm, service principal and ticket lifetime before returning the service ticket and its session key.

The supported TGS option and ticket-lifetime behavior is intentionally bounded. The KDC enforces the TGT's validity and renewal limits, and does not silently accept unsupported options. UDP-to-TCP fallback preserves the exact same AP-REQ / Authenticator bytes. The replay cache is scoped to the Lab, Domain, client SID, Authenticator time and source Machine / address; only a byte-identical retransmission from the same source is treated as a retry.

### Kerberos KDC v0.3 — PAC issuance and validation

PAC generation and validation are part of the simulator's authorization path, not a separate Windows Server dependency.

- TGT PAC generation creates PAC_LOGON_INFO from the current Directory principal and its security-enabled group memberships, plus PAC_CLIENT_INFO and PAC_REQUESTOR_SID. The TGT PAC is signed with the krbtgt key using the PAC server and KDC checksums.
- TGS processing validates the TGT PAC before trusting its identity or group data. A correctly encrypted TGT with a missing, mismatched or incorrectly signed PAC is rejected.
- Service-ticket PAC generation starts from the verified TGT PAC. It removes the old signature buffers, PAC_REQUESTOR_SID and PAC_ATTRIBUTES_INFO where required by the modeled service-ticket profile, preserves the supported authorization buffers, and signs the new PAC with the service account key and krbtgt key. The service PAC includes PAC_SERVER_CHECKSUM, PAC_KDC_CHECKSUM, PAC_TICKET_CHECKSUM and PAC_EXTENDED_KDC_CHECKSUM.
- The PAC codec supports the bounded PAC_INFO_BUFFER layout, Windows SID representation, PAC_CLIENT_INFO, PAC_REQUESTOR_SID, and NDR32 / Type Serialization 1 KERB_VALIDATION_INFO, including the ExtraSids and resource-group pointer graphs used by the supported profile. It rejects malformed lengths, duplicate or unaligned referents, invalid counts and truncated data.
- Tests verify TGT and service-ticket PAC signatures, reject tampering, and use independently assembled NDR fixtures. The PAC decoder also includes the published [MS-PAC] 3.1 example as a public specification fixture; it is not a capture from a user's or organization's domain.

### Kerberos client drivers and Runtime boundary

The Host-side `KerberosAsClient` performs the two-step password-based AS exchange: it sends an initial AS-REQ, parses ETYPE-INFO2, derives the selected AES key, builds PA-ENC-TIMESTAMP, verifies the AS-REP using key usage 3, and returns the opaque TGT plus an in-memory session key. `KerberosTgsClient` builds the AP-REQ / Authenticator, computes the KDC-REQ-BODY checksum using key usage 6, encrypts the Authenticator using key usage 7, and verifies the TGS-REP using key usage 8.

The Runtime bridge currently exposes the low-level DER exchange operations `WS.protocol.kerberos.exchangeAs()` and `WS.protocol.kerberos.exchangeTgs()`. The high-level `KerberosAsClient` and `KerberosTgsClient` drivers remain Host-side components; the Hosted browser test harness uses them to construct and validate client messages while routing every exchange through the member Machine's Runtime API and the simulated Network Engine. TGT session keys are not serialized into Runtime state. This is an explicit security and ownership boundary, not a claim that browser PowerShell or native Windows logon already exposes a complete Kerberos client.

### Kerberos ticket cache v0.1 — Runtime-scoped credentials

The Host maintains a volatile Kerberos ticket cache for each active Runtime identity, keyed by Lab, Machine and Runtime ID. The cache is owned by the Host Runtime adapter and is not part of `LabRecord`, Machine Provider Snapshots, IndexedDB or Runtime messages. It is cleared when the Runtime adapter is disposed. A Runtime reload creates a new Runtime ID and therefore starts with an empty cache.

One Runtime currently has one active Kerberos principal context. A successful TGT acquisition for a different principal replaces and zeroes the prior TGT and service-ticket buffers. TGT and service-ticket session keys, ticket ciphertext and ticket flags remain Host-owned. Runtime cache queries return only non-secret metadata: client SID / name, realm, server principal, encryption types, kvno, ticket flags and ticket times. The Runtime cannot read or export the ticket bytes or session keys.

The supported command surface is deliberately bounded:

- `kinit <sAMAccountName>` is a WinLab training helper, **not** a built-in Windows command. It prompts for the password without echoing it, requires the calling Machine to be joined with an established Secure Channel, discovers a KDC through the Domain's Kerberos SRV record and validated DC Locator path, then performs the real modeled AS exchange and caches the resulting TGT. Passwords are not stored in the cache or Lab state.
- `klist` lists the current Runtime cache, including TGT and service-ticket metadata.
- `klist get <service/host>` uses the cached TGT to perform a real modeled TGS-REQ / TGS-REP exchange and stores the resulting service ticket.
- `klist purge` zeroes and removes the current Runtime's cached ticket material.

Expired TGTs clear the credential context; expired service tickets are removed when the cache is read. A missing or expired TGT prevents service-ticket acquisition. Cache operations are bound to the calling Runtime identity, and an operation from another Machine or Runtime cannot list, use or purge its entries.

This is not a full Windows Logon Session / LUID implementation. Multiple concurrent logon sessions, `runas` ticket contexts, ticket renewal and delegation remain outside this cache milestone. Hosted joined-member interactive sign-in now obtains a TGT through the modeled AS exchange and creates a Host-managed Kerberos logon context; this is a WinLab simulation, not native Windows LogonUI / LSASS behavior. LDAP Simple Bind remains a separate explicit protocol authentication and does not create a TGT. The learner may also use the WinLab `kinit` helper to bootstrap the Kerberos teaching flow manually. The Host can construct a bounded RFC 4121 GSS AP-REQ from a cached service ticket for the HTTP Negotiate identity endpoint; this is not a general-purpose client-side GSS context API.

### Kerberos AP-REQ service verification v0.1

The Host contains a reusable `KerberosApEngine` verifier for protocol service handlers. The handler supplies its own Machine ID, configured servicePrincipalName and AP-REQ bytes. The verifier does not accept a client-selected service identity as an authorization decision.

The verifier performs the following checks before returning an authenticated identity:

- The ticket realm and server principal match the service's configured SPN, and the SPN resolves to exactly one live Directory account.
- The service ticket is decrypted with the matching service-account key version using Kerberos key usage 2. Retained service-key generations are considered so an unexpired ticket can survive a password/key rotation.
- A Computer Account SPN is accepted only by the Machine that owns the joined computer object and has the matching established Secure Channel / machine-trust generation.
- The AP-REQ Authenticator is decrypted with the service-ticket session key using RFC 4120 key usage 11. The verifier requires the RFC 4121 GSS checksum type `0x8003`, the 16-byte no-channel-binding value, and a sequence number. Only the replay and sequence context flags are accepted. Authenticator subkeys, non-zero channel bindings, delegation, mutual authentication and per-message GSS protection are not supported.
- The Authenticator realm and client principal must match the ticket, and its timestamp must be within the five-minute clock-skew window.
- Client identity is derived from the signed PAC and must match the ticket client principal, realm and authentication time. The PAC's `userAccountControl` snapshot must not mark the account disabled. The service does not re-query the client's current enabled/disabled state: a service ticket already issued by the KDC remains usable until expiry unless another validation rule rejects it. All service, KDC, ticket and extended-KDC PAC signatures are verified using the service key and an available krbtgt key generation.
- A bounded Host replay cache rejects reuse of the same service/client Authenticator timestamp, microsecond value and sequence number. The returned result contains only the authenticated SID, group SIDs and non-secret ticket metadata; ticket ciphertext, session keys and PAC bytes are not returned.

The Host accepts an initial SPNEGO `NegTokenInit` only when Kerberos V5 is the preferred mechanism. Mechanism-list MICs and multi-round negotiation are rejected. This is not a complete GSS-API implementation: mutual authentication / AP-REP, delegation, channel binding, GSS Wrap/MIC message tokens, NTLM fallback and general SPNEGO negotiation are not implemented.

### Host HTTP Negotiate service v0.1

The Host protocol-service registry now supports an HTTP service instance. The IIS Runtime model synchronizes the service when Web Server (IIS) is installed and an HTTP site with a hostname binding on TCP port 80 is started while W3SVC and WAS are running. The service's allowed `HTTP/hostname` SPNs are derived from those active site bindings; the SPNs must also be registered on a live Directory service account with a Kerberos key.

The Host endpoint deliberately has a narrow purpose: `GET /__winlab/whoami`. It returns HTTP 401 with `WWW-Authenticate: Negotiate` when no valid ticket is supplied, HTTP 421 when the Host header does not map to a configured SPN, and HTTP 200 with the authenticated principal SID and PAC group SIDs after successful AP-REQ validation. The response and service events never contain session keys, ticket plaintext, PAC bytes or the Authorization token.

A joined client Machine uses its Runtime-scoped ticket cache. After obtaining a TGT and the HTTP service ticket, the client can call:

```javascript
await WS.protocol.http.whoAmI('192.168.10.10', 'web.corp.example.test');
```

The Host constructs the RFC 4121 Authenticator and SPNEGO token from the cached service ticket, then sends the HTTP request through the Host Network Engine. The service validates the ticket and PAC before returning the identity response. A raw `WS.protocol.http.request(serverAddress, requestPayload)` operation is also available for protocol tests.

**HTTP integration boundary:** this is an authentication proof endpoint, not a general IIS content server. It does not serve the Runtime's website files or execute ASP.NET/PHP. The current transport carries one bounded HTTP/1.1 request/response PDU over the Host TCP-PDU delivery path; it is not a full TCP stream implementation. Only GET, an empty request body, HTTP on port 80 and the single whoami route are supported. HTTPS/TLS, HTTP/2, mutual authentication, AP-REP, GSS message protection and NTLM are outside this slice. The existing IIS website/content simulation remains in the Runtime. SMB has a separate bounded SMB2.1 NEGOTIATE / Kerberos SESSION_SETUP slice described below; Tree Connect and file operations are not implemented.

### Host SMB2.1 Kerberos Session Setup v0.1

The Host protocol-service registry supports an SMB service instance bound to the Machine's active Network Interfaces on TCP port 445. Its allowed service principals use the `CIFS/hostname` form and must resolve to one live Directory service account with an available Kerberos key. The Runtime currently synchronizes the service explicitly through `WS.protocol.smb.syncService()`; automatic synchronization with the Windows `LanmanServer` service lifecycle is not yet wired. The service instance, bindings, ServerGuid and counters are Host-owned Lab service state.

The initial SMB wire profile implements:

- SMB2 NEGOTIATE with dialect selection for SMB 2.1 (`0x0210`) and SMB 2.0.2 (`0x0202`). SMB 3.x negotiate contexts and requests requiring SMB signing are rejected.
- SMB2 SESSION_SETUP with a single SPNEGO NegTokenInit offering Kerberos V5. The server extracts the CIFS SPN from the ticket, checks it against the service instance configuration, and passes the AP-REQ to the shared Host `KerberosApEngine`.
- Successful authentication creates a volatile Host session bound to Lab, client Machine, server Machine, service instance, negotiated dialect and SessionId. The session retains the authenticated SID and PAC group SIDs server-side and expires with the service ticket. It is not persisted in Machine snapshots or exposed to the Runtime.
- The SESSION_SETUP response returns SMB2 STATUS_SUCCESS, the assigned SessionId and a SPNEGO accept-completed response. Authentication failures return STATUS_LOGON_FAILURE and do not create a session. The Host audit event records the authenticated SID, CIFS SPN and group count; it does not record the AP-REQ, PAC bytes or session keys.

The high-level `WS.protocol.smb.sessionSetup(serverAddress, host)` helper first performs NEGOTIATE, then obtains a CIFS service ticket from the caller Runtime's ticket cache and sends SESSION_SETUP through the Host Network Engine. The Host binds the negotiation state to the complete delivered TCP 5-tuple; the helper reuses its ephemeral source port for both PDUs, and a successful SESSION_SETUP consumes the negotiation. The returned client result contains the negotiated dialect and SessionId, not the server-side user's SID or PAC groups.

**SMB integration boundary:** this is not a general SMB file server. Tree Connect, share enumeration, share ACL evaluation, CREATE, READ, WRITE, CLOSE, signing, encryption, SMB 3.x, multichannel, DFS, NTLM and mutual-authentication AP-REP are not implemented. The transport carries one bounded SMB2 application PDU per Host TCP-PDU delivery; it is not a full TCP stream implementation. Native Windows SMB client interoperability is not claimed.

### Kerberos simulator acceptance boundary

The Kerberos implementation is a one-domain / one-writable-DC simulator profile. Its purpose is to let Lab Machines exercise the modeled AS / TGS / PAC state machines through WinLab's simulated network, with Directory-derived identity, MachineTrustVault-backed Computer Accounts and Key Vault-managed AES keys.

Acceptance is based on RFC / Microsoft Open Specifications, published cryptographic vectors, independently constructed wire and PAC fixtures, negative and replay tests, key-rotation tests, Host Network Engine integration tests, and a Hosted two-Machine browser test. The browser test obtains a user TGT from member WS01 and requests a service ticket for its joined Computer Account SPN through `WS.protocol.kerberos.exchangeAs()` / `exchangeTgs()`; the AS/TGS packets traverse the Runtime bridge, Host adapter, simulated Network Engine and modeled DC KDC. It also exercises the Runtime-scoped ticket cache through `kinit`, `klist`, `klist get` and `klist purge`, and confirms that PowerShell reads the same cache metadata as CMD. For HTTP Negotiate, the test provisions a dedicated Directory service account with an `HTTP/web.integration.example.test` SPN and password-derived Host Kerberos key, installs IIS on DC01, and sends requests from WS01 to DC01 over the simulated Network Engine. It verifies the unauthenticated 401 Negotiate challenge, obtains the HTTP service ticket through the member Runtime cache, then calls `WS.protocol.http.whoAmI()` and checks the authenticated SID and PAC group SIDs returned by the HTTP service. The same service account also owns a `CIFS/web.integration.example.test` SPN; WS01 obtains its CIFS service ticket and establishes an SMB2.1 Session Setup with DC01 over TCP 445. The test checks dialect selection and the returned SessionId, and verifies the authenticated SID / SPN only in the Host audit event, not in the SMB client response. No ticket session key, PAC bytes or Authorization token is returned to Runtime. The test exercises UDP-to-TCP retry without exposing TGT session keys to Runtime state. The Host tests cover HTTP SPN binding, request routing, Negotiate challenge, AP-REQ handoff, authenticated identity projection and IIS service removal, alongside cache identity isolation, principal replacement, expiration, purge and metadata-only projections, PAC identity and signatures, duplicate SPNs, cross-account replay isolation, disabled principals, expired or unknown-key-version TGTs, Computer Account authentication and machine-password rotation. A live Windows KDC comparison may be used as optional research, but it is not required for development, CI or release acceptance.

This profile does **not** claim complete Kerberos or native Windows interoperability. Cross-domain referrals, delegation / S4U, FAST, PKINIT, RC4, DES, NTLM, full Windows interactive logon, multi-DC KDC behavior and acceptance of WinLab-issued tickets by native Windows services remain outside the supported teaching scope. Do not claim behavior beyond the explicitly tested simulator profile.

### Kerberos-backed Hosted member interactive logon v0.1

Hosted joined-member interactive sign-in now uses the Host operation `auth.kerberos.authenticate`. The Runtime supplies only the entered account name and password; it cannot submit a principal SID, token SID list, Domain Controller ID or authentication result. The Host validates the joined Machine and its current paired machine-trust generation, locates and CLDAP-validates the Domain Controller through the Machine's configured DNS path, and completes the modeled Kerberos AS exchange through the Network Engine. A successful AS exchange stores the TGT in the Host-owned Runtime-scoped ticket cache. The Host then resolves the verified principal SID against the current writable Domain NC and creates a Directory Authentication Context with `authenticationType=kerberos`, bound to Lab, caller Machine / Runtime, DC Machine / Runtime, Domain, principal object and current account-control version. The resulting logon token is rebuilt from current Directory group and primary-group membership; it is not accepted from Runtime input.

The KDC rejects disabled and locked user accounts. Cryptographically invalid PA-ENC-TIMESTAMP attempts update the modeled `badPwdCount`, `badPasswordTime` and `lockoutTime` according to the effective Domain account-lockout policy; a successful pre-authentication resets those counters. UPN sign-in is accepted only for the joined Domain suffix and is resolved to the account's sAMAccountName for the AS exchange. Logout revokes the Host Directory session and purges the Runtime-scoped Kerberos ticket cache. Offline cached interactive logon remains a separate local credential-verifier path and does not reuse an online TGT.

LDAP Simple Bind remains independently available through the explicit LDAP client API for protocol exercises and directory search. It is no longer used as the Hosted member's interactive Windows-style sign-in. This milestone models WinLab's own interactive sign-in flow; it does **not** implement native Windows LogonUI, LSASS authentication packages, native LSA logon-session objects, native LUID allocation, multiple concurrent logon sessions, native Windows Domain Join, or native Windows acceptance of WinLab-issued tickets.

### Runtime AuthenticationId / LUID projection v0.1

Each successful Runtime desktop logon creates a local simulated Windows `AuthenticationId` in LUID form (`HighPart` / `LowPart`). The Runtime uses a random boot-scoped high part and a monotonically increasing low part; the value is not persisted and is not a credential. `WS.session.authenticationId` carries the LUID, and both the current and linked UAC tokens carry the same AuthenticationId because they belong to the same logon session. Locking and unlocking the existing desktop preserves the value; signing out and creating a new desktop logon allocates a new value. `whoami /logonid` displays the current value in hexadecimal.

This Runtime LUID is deliberately separate from the Host Directory Authentication Context's opaque session UUID. It is an educational projection for token / logon-session reasoning, not an implementation of LSASS LUID allocation, native `TOKEN_STATISTICS`, logon-session reference counting, or multiple simultaneous Windows logon sessions.

### Runtime Windows Logon Type and account authority projection v0.2

The Runtime now keeps two independent identity properties:

- `accountAuthority`: `local` for a local SAM principal, or `domain` for a Directory principal. This selects the account namespace and determines whether member-machine local group expansion is applied.
- `logonType`: the numeric Windows `SECURITY_LOGON_TYPE` value. `logonTypeName` is its readable name; it does not select the account namespace.

The supported numeric values follow the Windows LSA enumeration: Interactive (2), Network (3), Batch (4), Service (5), Proxy (6), Unlock (7), NetworkCleartext (8), NewCredentials (9), RemoteInteractive (10), CachedInteractive (11), CachedRemoteInteractive (12), and CachedUnlock (13). Hosted online domain and local SAM desktop sign-ins use Interactive (2); offline domain credential verification uses CachedInteractive (11); Remote Desktop authorization returns RemoteInteractive (10). Unlock resumes the existing Runtime desktop and retains its AuthenticationId rather than creating a new desktop logon.

User Rights Assignment is evaluated by logon type, with deny rights taking precedence over allow rights:

| Logon type | Allow right | Deny right |
|---|---|---|
| Interactive / CachedInteractive | `SeInteractiveLogonRight` | `SeDenyInteractiveLogonRight` |
| Batch | `SeBatchLogonRight` | `SeDenyBatchLogonRight` |
| Service | `SeServiceLogonRight` | `SeDenyServiceLogonRight` |
| RemoteInteractive / CachedRemoteInteractive | `SeRemoteInteractiveLogonRight` | `SeDenyRemoteInteractiveLogonRight` |

The Runtime projects the corresponding well-known logon group SIDs into the authorization token: Interactive (`S-1-5-4`), Network (`S-1-5-2`), Batch (`S-1-5-3`), Service (`S-1-5-6`), and Remote Interactive (`S-1-5-14`), alongside Everyone and Authenticated Users. Network, NetworkCleartext, NewCredentials, Proxy, Unlock and CachedUnlock are represented in the type catalog; they do not create a desktop logon through this slice and are not treated as Interactive logons.

Service and Batch currently expose the authentication-authorization boundary only. The simulator does not yet create a Windows service process token, schedule a batch task, implement service-account password management, virtual service accounts, or native SCM / Task Scheduler LSA logon packages. The user-right projection is an educational Runtime model, not native LSASS / LSA interoperability.
