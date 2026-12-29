import { z } from 'zod';

const id = z.string().min(1).max(128);
// Windows GUIDs are 128-bit identifiers; their version and variant bits are not restricted by RFC 4122.
const guidString = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
const domainDnsName = z.string().min(1).max(253);
const netbiosName = z.string().min(1).max(15).regex(/^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/i);
const functionalLevel = z.enum(['WindowsServer2016', 'WindowsServer2025']);
// Local absolute Windows folder path for AD DS database/log/SYSVOL locations.
const windowsFolderPath = z.string().min(3).max(1024)
  .regex(/^[A-Za-z]:\\[^<>:"|?*\u0000-\u001f]*$/, 'must be a local absolute Windows folder path');

const SecurityDescriptorAceInputSchema = z.object({
  aceType: z.enum(['allow', 'deny', 'audit']),
  trusteeSid: z.string().regex(/^S-1-(?:\d+-)*\d+$/i),
  accessMask: z.number().int().min(0).max(0xffffffff),
  objectTypeGuid: guidString.optional(),
  inheritedObjectTypeGuid: guidString.optional(),
  auditFlags: z.array(z.enum(['success', 'failure'])).max(2).optional(),
  inheritanceFlags: z.array(z.enum(['container-inherit', 'object-inherit'])).max(2),
  propagationFlags: z.array(z.enum(['no-propagate', 'inherit-only'])).max(2),
  inherited: z.literal(false)
}).strict().superRefine((ace, context) => {
  if (new Set(ace.inheritanceFlags).size !== ace.inheritanceFlags.length) {
    context.addIssue({ code: 'custom', path: ['inheritanceFlags'], message: 'Inheritance flags must not contain duplicates.' });
  }
  if (new Set(ace.propagationFlags).size !== ace.propagationFlags.length) {
    context.addIssue({ code: 'custom', path: ['propagationFlags'], message: 'Propagation flags must not contain duplicates.' });
  }
  if (ace.propagationFlags.length && !ace.inheritanceFlags.length) {
    context.addIssue({ code: 'custom', path: ['propagationFlags'], message: 'Propagation flags require at least one inheritance flag.' });
  }
  if (ace.auditFlags && (ace.aceType !== 'audit' || new Set(ace.auditFlags).size !== ace.auditFlags.length)) {
    context.addIssue({ code: 'custom', path: ['auditFlags'], message: 'Audit flags must be unique and are valid only on audit ACEs.' });
  }
});

type DirectoryFilter =
  | { op: 'and' | 'or'; filters: DirectoryFilter[] }
  | { op: 'not'; filter: DirectoryFilter }
  | { op: 'eq'; attribute: string; value: { type: string; value: string | number | boolean } }
  | { op: 'present'; attribute: string }
  | { op: 'prefix'; attribute: string; value: string }
  | { op: 'substring'; attribute: string; initial?: string; any: string[]; final?: string };

const DirectoryAttributeValueSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('string'), value: z.string().max(1_000_000) }),
  z.object({ type: z.literal('integer'), value: z.number().int() }),
  z.object({ type: z.literal('boolean'), value: z.boolean() }),
  z.object({ type: z.literal('guid'), value: guidString }),
  z.object({ type: z.literal('sid'), value: z.string().regex(/^S-1-(?:\d+-)*\d+$/i) }),
  z.object({ type: z.literal('dn'), value: z.string().min(1).max(2048) }),
  z.object({ type: z.literal('binary-base64'), value: z.string().max(1_000_000) })
]);

const DirectoryFilterSchema: z.ZodType<DirectoryFilter> = z.lazy(() => z.union([
  z.object({ op: z.literal('and'), filters: z.array(DirectoryFilterSchema).min(1).max(16) }).strict(),
  z.object({ op: z.literal('or'), filters: z.array(DirectoryFilterSchema).min(1).max(16) }).strict(),
  z.object({ op: z.literal('not'), filter: DirectoryFilterSchema }).strict(),
  z.object({ op: z.literal('eq'), attribute: z.string().min(1).max(128), value: DirectoryAttributeValueSchema }).strict(),
  z.object({ op: z.literal('present'), attribute: z.string().min(1).max(128) }).strict(),
  z.object({ op: z.literal('prefix'), attribute: z.string().min(1).max(128), value: z.string().max(1024) }).strict(),
  z.object({ op: z.literal('substring'), attribute: z.string().min(1).max(128), initial: z.string().max(1024).optional(), any: z.array(z.string().max(1024)).max(16), final: z.string().max(1024).optional() })
    .strict().refine(value => value.initial !== undefined || value.any.length > 0 || value.final !== undefined, 'Substring filter must contain at least one component.')
]));

const directoryFilterAttributes = new Set([
  'cn', 'ou', 'name', 'distinguishedname', 'objectclass', 'objectcategory', 'objectguid', 'objectsid',
  'samaccountname', 'userprincipalname', 'displayname', 'description', 'givenname', 'sn',
  'useraccountcontrol', 'primarygroupid', 'member', 'memberof', 'manager', 'dnshostname',
  'serviceprincipalname', 'gplink', 'gpoptions', 'fsmoroleowner', 'gpcfilesyspath',
  'versionnumber', 'flags', 'grouptype', 'dc', 'netbiosname', 'ntsecuritydescriptor'
]);

function validateFilterLimits(filter: DirectoryFilter, depth = 1, counter = { count: 0 }): boolean {
  counter.count += 1;
  if (depth > 8 || counter.count > 64) return false;
  if (filter.op === 'and' || filter.op === 'or') return filter.filters.every(child => validateFilterLimits(child, depth + 1, counter));
  if (filter.op === 'not') return validateFilterLimits(filter.filter, depth + 1, counter);
  if (filter.op === 'eq' || filter.op === 'present' || filter.op === 'prefix' || filter.op === 'substring') {
    return directoryFilterAttributes.has(filter.attribute.toLowerCase());
  }
  return false;
}

const DirectoryAttributeBagSchema = z.record(z.string().min(1).max(128), z.array(DirectoryAttributeValueSchema).max(1000));

const ObjectLookupArgumentsSchema = z.object({
  partitionId: id.optional(),
  objectId: id.optional(),
  objectGuid: guidString.optional(),
  objectSid: z.string().regex(/^S-1-(?:\d+-)*\d+$/i).optional(),
  distinguishedName: z.string().min(1).max(2048).optional()
}).strict().superRefine((value, context) => {
  const identifiers = [value.objectId, value.objectGuid, value.objectSid, value.distinguishedName].filter(Boolean);
  if (identifiers.length !== 1) {
    context.addIssue({ code: 'custom', message: 'Exactly one Directory Object identifier is required.' });
  }
});

const ObjectSearchArgumentsSchema = z.object({
  partitionId: id.optional(),
  baseDn: z.string().min(1).max(2048).optional(),
  scope: z.enum(['base', 'one-level', 'subtree']).default('subtree'),
  filter: DirectoryFilterSchema.optional(),
  pageSize: z.number().int().min(1).max(500).default(100),
  offset: z.number().int().min(0).max(1_000_000).default(0)
}).strict().superRefine((value, context) => {
  if (value.filter && !validateFilterLimits(value.filter)) {
    context.addIssue({ code: 'custom', path: ['filter'], message: 'Directory filter exceeds depth / condition limits or uses an unsupported attribute.' });
  }
});

export const DirectoryEngineRequestSchema = z.discriminatedUnion('operation', [
  z.object({
    operation: z.literal('forest.preflight'),
    arguments: z.object({
      domainDnsName,
      netbiosName,
      functionalLevel: functionalLevel.optional(),
      databasePath: windowsFolderPath.optional(),
      logPath: windowsFolderPath.optional(),
      sysvolPath: windowsFolderPath.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('forest.bootstrap'),
    arguments: z.object({
      domainDnsName,
      netbiosName,
      dsrmPassword: z.string().min(8).max(1024),
      functionalLevel: functionalLevel.optional(),
      databasePath: windowsFolderPath.optional(),
      logPath: windowsFolderPath.optional(),
      sysvolPath: windowsFolderPath.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('forest.optional-feature.enable'),
    arguments: z.object({
      featureGuid: guidString,
      expectedRevision: z.number().int().nonnegative()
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
    operation: z.literal('domain.list'),
    arguments: z.object({ forestId: id.optional() }).strict()
  }).strict(),
  // Read-only child-domain feasibility check. Domain provisioning is not yet exposed.
  z.object({
    operation: z.literal('domain.child.preflight'),
    arguments: z.object({
      parentDomainId: id,
      sourceDcId: id,
      domainDnsName,
      netbiosName
    }).strict()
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
    operation: z.literal('replica.sync'),
    arguments: z.object({
      sourceDcId: id,
      partitionId: id,
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.join.preflight'),
    arguments: z.object({ sourceDcId: id, siteId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.promote'),
    arguments: z.object({
      sourceDcId: id,
      siteId: id.optional(),
      expectedRevision: z.number().int().nonnegative(),
      dsrmPassword: z.string().min(8).max(1024)
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.activate'),
    arguments: z.object({ domainControllerId: id }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.garbage-collect'),
    arguments: z.object({ expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('dc.dns.register'),
    arguments: z.object({ domainControllerId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.get'),
    arguments: ObjectLookupArgumentsSchema
  }).strict(),
  z.object({
    operation: z.literal('object.search'),
    arguments: ObjectSearchArgumentsSchema
  }).strict(),
  z.object({
    operation: z.literal('gpo.list'),
    arguments: z.object({ domainControllerId: id.optional() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.effective'),
    arguments: z.object({
      targetObjectId: id,
      category: z.enum(['user', 'computer']),
      domainControllerId: id.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.process'),
    arguments: z.object({
      targetObjectId: id,
      category: z.enum(['user', 'computer']),
      domainControllerId: id.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.gpt.read'),
    arguments: z.object({
      gpoObjectId: id,
      category: z.enum(['user', 'computer'])
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.create'),
    arguments: z.object({
      displayName: z.string().trim().min(1).max(256),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.copy'),
    arguments: z.object({
      sourceGpoObjectId: id,
      displayName: z.string().trim().min(1).max(256),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.delete'),
    arguments: z.object({
      gpoObjectId: id,
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.scope.options.update'),
    arguments: z.object({
      scopeObjectId: id,
      blockInheritance: z.boolean(),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.status.update'),
    arguments: z.object({
      gpoObjectId: id,
      userDisabled: z.boolean(),
      computerDisabled: z.boolean(),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.gpt.update'),
    arguments: z.object({
      gpoObjectId: id,
      category: z.enum(['user', 'computer']),
      relativePath: z.string().min(1).max(1024),
      contentBase64: z.string().min(1).max(4_000_000),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('gpo.link.mutate'),
    arguments: z.object({
      action: z.enum(['link', 'update', 'unlink']),
      scopeObjectId: id,
      gpoObjectId: id,
      order: z.number().int().positive().max(4096).optional(),
      enabled: z.boolean().optional(),
      enforced: z.boolean().optional(),
      expectedRevision: z.number().int().nonnegative()
    }).strict().superRefine((value, context) => {
      if (value.action === 'unlink' && (value.order !== undefined || value.enabled !== undefined || value.enforced !== undefined)) {
        context.addIssue({ code: 'custom', message: 'Unlink does not accept link property changes.' });
      }
      if (value.action === 'update' && value.order === undefined && value.enabled === undefined && value.enforced === undefined) {
        context.addIssue({ code: 'custom', message: 'Update requires at least one link property.' });
      }
    })
  }).strict(),
  z.object({
    operation: z.literal('object.create'),
    arguments: z.object({
      partitionId: id,
      parentObjectId: id,
      objectClass: z.enum(['user', 'group', 'computer', 'organizationalUnit', 'container']),
      rdnValue: z.string().min(1).max(64),
      attributes: DirectoryAttributeBagSchema.optional().default({}),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.update'),
    arguments: z.object({
      objectId: id,
      attributes: DirectoryAttributeBagSchema.refine(value => Object.keys(value).length > 0, 'At least one attribute change is required.'),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.rename'),
    arguments: z.object({ objectId: id, rdnValue: z.string().min(1).max(64), expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.move'),
    arguments: z.object({ objectId: id, newParentId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.delete'),
    arguments: z.object({ objectId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.restore'),
    arguments: z.object({
      objectId: id,
      targetParentId: id.optional(),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('group.member.add'),
    arguments: z.object({ groupId: id, memberId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('group.member.remove'),
    arguments: z.object({ groupId: id, memberId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('group.members.list'),
    arguments: z.object({ groupId: id, recursive: z.boolean().default(false) }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.memberof.list'),
    arguments: z.object({ objectId: id, recursive: z.boolean().default(false) }).strict()
  }).strict(),
  z.object({
    operation: z.literal('object.primary-group.set'),
    arguments: z.object({ objectId: id, groupId: id, expectedRevision: z.number().int().nonnegative() }).strict()
  }).strict(),
  z.object({
    operation: z.literal('schema.class.list'),
    arguments: z.object({}).strict()
  }).strict(),
  z.object({
    operation: z.literal('schema.class.get'),
    arguments: z.object({ objectClass: z.enum(['user', 'group', 'computer', 'organizationalUnit', 'container']) }).strict()
  }).strict(),
  z.object({
    operation: z.literal('schema.attribute.list'),
    arguments: z.object({}).strict()
  }).strict(),
  z.object({
    operation: z.literal('schema.attribute.get'),
    arguments: z.object({ attribute: z.enum(['sAMAccountName', 'userPrincipalName', 'displayName', 'description', 'givenName', 'sn', 'userAccountControl', 'primaryGroupID', 'groupType', 'dNSHostName', 'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'gPLink', 'gPCFileSysPath', 'versionNumber']) }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.get'),
    arguments: z.object({ objectId: id }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.effective.get'),
    arguments: z.object({ objectId: id }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.access-check'),
    arguments: z.object({
      objectId: id,
      requestedAccessMask: z.number().int().min(1).max(0xffffffff),
      objectTypeGuid: guidString.optional()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.audit-check'),
    arguments: z.object({
      objectId: id,
      requestedAccessMask: z.number().int().min(1).max(0xffffffff),
      outcome: z.enum(['success', 'failure']).default('success'),
      attributeNames: z.array(z.string().min(1).max(128)).max(128).default([])
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.ace.add'),
    arguments: z.object({
      objectId: id,
      section: z.enum(['dacl', 'sacl']),
      ace: SecurityDescriptorAceInputSchema,
      index: z.number().int().min(0).max(4096).optional(),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.ace.remove'),
    arguments: z.object({
      objectId: id,
      section: z.enum(['dacl', 'sacl']),
      index: z.number().int().min(0).max(4096),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.owner.take'),
    arguments: z.object({
      objectId: id,
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict(),
  z.object({
    operation: z.literal('security-descriptor.control-flags.set'),
    arguments: z.object({
      objectId: id,
      controlFlags: z.array(z.enum(['DACL_PRESENT', 'SACL_PRESENT', 'DACL_PROTECTED', 'SACL_PROTECTED'])).max(4)
        .refine(value => new Set(value).size === value.length, 'Security Descriptor control flags must be unique.'),
      expectedRevision: z.number().int().nonnegative()
    }).strict()
  }).strict()
]);

export type DirectoryEngineRequest = z.infer<typeof DirectoryEngineRequestSchema>;
