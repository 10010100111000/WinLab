import { z } from 'zod';
import type { DnsRecordType } from './DnsWire';

const id = z.string().min(1).max(128);
const dnsName = z.string().min(1).max(253);
const ipv4Text = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/);
const ipv6Text = z.ipv6();
const ownerName = z.string().min(1).max(253);
const ttl = z.number().int().min(0).max(2147483647);

export const DnsResolveRequestSchema = z.object({
  name: dnsName,
  type: z.enum(['A', 'AAAA', 'CNAME', 'NS', 'PTR', 'MX', 'SRV', 'TXT', 'SOA']),
  server: ipv4Text.optional()
}).strict();

// Only the DNS discovery phase of DC Locator is implemented. An explicit
// DNS name is required; NetBIOS name discovery and automatic site discovery
// are not part of this contract.
const hostnameLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
export const DcLocatorRequestSchema = z.object({
  domainDnsName: dnsName.transform(name => name.trim().toLowerCase().replace(/\.$/, '')).refine(name => {
    const labels = name.split('.');
    return labels.length >= 2 && labels.every(label => hostnameLabel.test(label));
  }, 'A DNS domain name with valid hostname labels is required.'),
  service: z.enum(['dc', 'pdc', 'gc', 'kdc']).default('dc'),
  siteName: z.string().max(63).transform(name => name.trim().toLowerCase()).refine(name => hostnameLabel.test(name)).optional()
}).strict().refine(request => request.service !== 'pdc' || !request.siteName,
  'PDC discovery does not have a site-specific SRV name.');


export const KerberosAsExchangeRequestSchema = z.object({
  serverAddress: ipv4Text,
  transport: z.enum(['udp', 'tcp']).default('udp'),
  requestPayload: z.custom<Uint8Array>(value => value instanceof Uint8Array
    && value.length >= 1 && value.length <= 4280)
}).strict();

export const HttpServiceSyncRequestSchema = z.object({
  installed: z.boolean(),
  status: z.enum(['running', 'stopped']),
  servicePrincipalNames: z.array(z.string().trim().min(6).max(512)
    .regex(/^HTTP\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)).max(32).default([])
}).strict();

export const HttpExchangeRequestSchema = z.object({
  serverAddress: ipv4Text,
  requestPayload: z.custom<Uint8Array>(value => value instanceof Uint8Array
    && value.length >= 1 && value.length <= 4280)
}).strict();

export const HttpWhoAmIRequestSchema = z.object({
  serverAddress: ipv4Text,
  host: z.string().trim().min(1).max(253)
    .regex(/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)
}).strict();

export const SmbServiceSyncRequestSchema = z.object({
  installed: z.boolean(),
  status: z.enum(['running', 'stopped']),
  servicePrincipalNames: z.array(z.string().trim().min(6).max(512)
    .regex(/^CIFS\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)).max(32).default([])
}).strict();

export const SmbExchangeRequestSchema = z.object({
  serverAddress: ipv4Text,
  sourcePort: z.number().int().min(49152).max(65535).optional(),
  requestPayload: z.custom<Uint8Array>(value => value instanceof Uint8Array
    && value.length >= 1 && value.length <= 4280)
}).strict();

export const SmbSessionSetupRequestSchema = z.object({
  serverAddress: ipv4Text,
  host: z.string().trim().min(1).max(253)
    .regex(/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i)
}).strict();

export type SmbServiceSyncRequest = z.infer<typeof SmbServiceSyncRequestSchema>;
export type SmbExchangeRequest = z.infer<typeof SmbExchangeRequestSchema>;
export type SmbSessionSetupRequest = z.infer<typeof SmbSessionSetupRequestSchema>;

export type DcLocatorRequest = z.infer<typeof DcLocatorRequestSchema>;
export type HttpServiceSyncRequest = z.infer<typeof HttpServiceSyncRequestSchema>;
export type HttpExchangeRequest = z.infer<typeof HttpExchangeRequestSchema>;
export type HttpWhoAmIRequest = z.infer<typeof HttpWhoAmIRequestSchema>;

export const DnsRecordInputSchema = z.discriminatedUnion('type', [
  z.object({ ownerName, ttl, type: z.literal('A'), data: z.object({ address: ipv4Text }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('AAAA'), data: z.object({ address: ipv6Text }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('CNAME'), data: z.object({ target: dnsName }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('NS'), data: z.object({ target: dnsName }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('PTR'), data: z.object({ target: dnsName }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('MX'), data: z.object({ preference: z.number().int().min(0).max(65535), exchange: dnsName }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('SRV'), data: z.object({
    priority: z.number().int().min(0).max(65535),
    weight: z.number().int().min(0).max(65535),
    port: z.number().int().min(0).max(65535),
    target: dnsName
  }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('TXT'), data: z.object({ strings: z.array(z.string().max(255)).min(1).max(16) }).strict() }).strict(),
  z.object({ ownerName, ttl, type: z.literal('SOA'), data: z.object({
    primaryServer: dnsName,
    responsibleParty: dnsName,
    refresh: z.number().int().min(0).max(2147483647),
    retry: z.number().int().min(0).max(2147483647),
    expire: z.number().int().min(0).max(2147483647),
    minimum: z.number().int().min(0).max(2147483647)
  }).strict() }).strict()
]);

const DnsRecordChangesSchema = z.object({
  ownerName: ownerName.optional(),
  ttl: ttl.optional(),
  data: z.record(z.string(), z.unknown()).optional()
}).strict().refine(changes => Object.keys(changes).length > 0, 'At least one record field must be changed.');

export const ProtocolServiceAdminRequestSchema = z.discriminatedUnion('operation', [
  z.object({ operation: z.literal('dns.service.sync'), installed: z.boolean(), status: z.enum(['running', 'stopped']) }).strict(),
  z.object({ operation: z.literal('service.list') }).strict(),
  z.object({ operation: z.literal('dns.zone.list'), serviceInstanceId: id }).strict(),
  z.object({ operation: z.literal('dns.zone.create'), serviceInstanceId: id, name: dnsName, fileName: z.string().min(1).max(512).optional() }).strict(),
  z.object({ operation: z.literal('dns.zone.delete'), serviceInstanceId: id, zoneId: id }).strict(),
  z.object({ operation: z.literal('dns.zone.pause'), serviceInstanceId: id, zoneId: id }).strict(),
  z.object({ operation: z.literal('dns.zone.resume'), serviceInstanceId: id, zoneId: id }).strict(),
  z.object({ operation: z.literal('dns.record.list'), serviceInstanceId: id, zoneId: id, ownerName: ownerName.optional(), type: z.enum(['A', 'AAAA', 'CNAME', 'NS', 'PTR', 'MX', 'SRV', 'TXT', 'SOA']).optional() }).strict(),
  z.object({ operation: z.literal('dns.record.add'), serviceInstanceId: id, zoneId: id, record: DnsRecordInputSchema }).strict(),
  z.object({ operation: z.literal('dns.record.update'), serviceInstanceId: id, zoneId: id, recordId: id, changes: DnsRecordChangesSchema }).strict(),
  z.object({ operation: z.literal('dns.record.remove'), serviceInstanceId: id, zoneId: id, recordId: id }).strict(),
  z.object({ operation: z.literal('dns.forwarder.list'), serviceInstanceId: id }).strict(),
  z.object({ operation: z.literal('dns.forwarder.set'), serviceInstanceId: id, forwarders: z.array(ipv4Text).max(16) }).strict(),
  z.object({ operation: z.literal('dns.conditional-forwarder.list'), serviceInstanceId: id }).strict(),
  z.object({
    operation: z.literal('dns.conditional-forwarder.set'),
    serviceInstanceId: id,
    domainName: dnsName,
    servers: z.array(ipv4Text).min(1).max(16)
  }).strict(),
  z.object({
    operation: z.literal('dns.conditional-forwarder.remove'),
    serviceInstanceId: id,
    domainName: dnsName
  }).strict()
]);

export type DnsResolveRequest = z.infer<typeof DnsResolveRequestSchema>;
export type ProtocolServiceAdminRequest = z.infer<typeof ProtocolServiceAdminRequestSchema>;
export type DnsRecordInput = z.infer<typeof DnsRecordInputSchema>;
export type { DnsRecordType };
