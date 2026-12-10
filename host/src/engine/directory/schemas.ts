import { z } from 'zod';

const id = z.string().min(1).max(128);
const domainDnsName = z.string().min(1).max(253);
const netbiosName = z.string().min(1).max(15).regex(/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i);
const functionalLevel = z.string().min(1).max(64);

export const DirectoryEngineRequestSchema = z.discriminatedUnion('operation', [
  z.object({
    operation: z.literal('forest.bootstrap'),
    arguments: z.object({
      domainDnsName,
      netbiosName,
      dsrmPassword: z.string().min(8).max(1024),
      functionalLevel: functionalLevel.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('forest.get'),
    arguments: z.object({ forestId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('domain.get'),
    arguments: z.object({ domainId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('partition.list'),
    arguments: z.object({ forestId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.list'),
    arguments: z.object({ domainId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('replica.list'),
    arguments: z.object({ domainControllerId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.activate'),
    arguments: z.object({ domainControllerId: id }).strict()
  }).strict()
]);

export type DirectoryEngineRequest = z.infer<typeof DirectoryEngineRequestSchema>;
