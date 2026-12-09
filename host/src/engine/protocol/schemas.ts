import { z } from 'zod';
import type { DnsRecordType } from './DnsWire';

const ipv4Text = z.string().regex(/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/);

export const DnsResolveRequestSchema = z.object({
  name: z.string().min(1).max(253),
  type: z.enum(['A', 'AAAA', 'CNAME', 'NS', 'PTR', 'MX', 'SRV', 'TXT', 'SOA']),
  server: ipv4Text.optional()
}).strict();

export type DnsResolveRequest = z.infer<typeof DnsResolveRequestSchema>;
export type { DnsRecordType };
