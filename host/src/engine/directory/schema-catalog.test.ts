import { describe, expect, it } from 'vitest';
import {
  DIRECTORY_ATTRIBUTE_CATALOG,
  DIRECTORY_CLASS_CATALOG,
  DIRECTORY_SCHEMA_CLASS_GUIDS,
  DIRECTORY_LINKED_ATTRIBUTE_SCHEMA,
  DIRECTORY_MEMBERSHIP_READ_GUIDS
} from './schema-catalog';

describe('AD Schema reference catalog', () => {
  it('preserves the distinction between native metadata and supported input constraints', () => {
    expect(DIRECTORY_ATTRIBUTE_CATALOG.description).toMatchObject({
      singleValued: true, adSchema: { isSingleValued: false, rangeUpper: 1024 }
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.sAMAccountName).toMatchObject({ maxLength: 20, adSchema: { rangeUpper: 256 } });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.userPrincipalName).toMatchObject({ maxLength: 256, adSchema: { rangeUpper: 1024 } });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.dNSHostName).toMatchObject({ maxLength: 253, adSchema: { rangeUpper: 2048 } });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.primaryGroupID.writePolicy).toBe('dedicated-operation');
    expect(DIRECTORY_ATTRIBUTE_CATALOG.groupType.writePolicy).toBe('create-only');
    expect(DIRECTORY_ATTRIBUTE_CATALOG.groupType.attributeSecurityGuid).toBeUndefined();
  });

  it('models native tombstone attributes and fPRESERVEONDELETE metadata', () => {
    expect(DIRECTORY_ATTRIBUTE_CATALOG.isDeleted).toMatchObject({
      ldapDisplayName: 'isDeleted',
      attributeSyntax: 'boolean',
      systemOnly: true,
      adSchema: { attributeId: '1.2.840.113556.1.2.48', attributeSyntaxOid: '2.5.5.8', omSyntax: 1 },
      schemaIdGuid: 'bf96798f-0de6-11d0-a285-00aa003049e2'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.isRecycled).toMatchObject({
      ldapDisplayName: 'isRecycled',
      attributeSyntax: 'boolean',
      systemOnly: true,
      adSchema: { attributeId: '1.2.840.113556.1.4.2058', searchFlags: 0x8 },
      schemaIdGuid: '8fb59256-55f1-444b-aacb-f5b482fe3459'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG['msDS-LastKnownRDN']).toMatchObject({
      ldapDisplayName: 'msDS-LastKnownRDN',
      attributeSyntax: 'string',
      systemOnly: true,
      adSchema: { attributeId: '1.2.840.113556.1.4.2067', omSyntax: 64, rangeUpper: 255 },
      schemaIdGuid: '8ab15858-683e-466d-877f-d640e1f9a611'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.lastKnownParent).toMatchObject({
      ldapDisplayName: 'lastKnownParent',
      attributeSyntax: 'dn',
      adSchema: { attributeId: '1.2.840.113556.1.4.781', attributeSyntaxOid: '2.5.5.1', omSyntax: 127 },
      schemaIdGuid: '52ab8670-5709-11d1-a9c6-0000f80367c1'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.systemFlags).toMatchObject({
      ldapDisplayName: 'systemFlags',
      attributeSyntax: 'integer',
      systemOnly: true,
      adSchema: { attributeId: '1.2.840.113556.1.4.375', searchFlags: 0x00000008 },
      schemaIdGuid: 'e0fa1e62-9b45-11d0-afdd-00c04fd930c9',
      attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.systemFlags.adSchema.searchFlags! & 0x8).toBe(0x8);
  });

  it('uses unique schema identities and records official references', () => {
    const attrs = Object.values(DIRECTORY_ATTRIBUTE_CATALOG);
    const classes = Object.values(DIRECTORY_CLASS_CATALOG);
    const identifiers = [...attrs, ...classes].map(item => item.schemaIdGuid);
    expect(new Set(identifiers).size).toBe(identifiers.length);
    for (const attr of attrs) {
      expect(attr.adSchema.source).toMatch(/^https:\/\/learn\.microsoft\.com\//);
      expect(attr.adSchema.attributeId).toMatch(/^\d+(\.\d+)+$/);
    }
    for (const entry of classes) {
      expect(entry.adSchema.source).toContain('/ms-adsc/');
      expect(DIRECTORY_SCHEMA_CLASS_GUIDS[entry.ldapDisplayName.toLowerCase()]).toBe(entry.schemaIdGuid);
      expect(entry.objectClasses).toContain(entry.adSchema.subClassOf);
      expect(entry.rdnAttribute.toLowerCase()).toBe(entry.adSchema.rdnAttId);
    }
    expect(DIRECTORY_CLASS_CATALOG.computer.adSchema.subClassOf).toBe('user');
    expect(DIRECTORY_CLASS_CATALOG.user.adSchema.subClassOf).toBe('organizationalPerson');
  });

  it('matches the native GPO extension and functionality attributes', () => {
    expect(DIRECTORY_ATTRIBUTE_CATALOG.gPCMachineExtensionNames).toMatchObject({
      ldapDisplayName: 'gPCMachineExtensionNames',
      adSchema: { attributeId: '1.2.840.113556.1.4.1348', isSingleValued: true },
      schemaIdGuid: '32ff8ecc-783f-11d2-9916-0000f87a57d4'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.gPCUserExtensionNames).toMatchObject({
      ldapDisplayName: 'gPCUserExtensionNames',
      adSchema: { attributeId: '1.2.840.113556.1.4.1349', isSingleValued: true },
      schemaIdGuid: '42a75fc6-783f-11d2-9916-0000f87a57d4'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.gPCFunctionalityVersion).toMatchObject({
      ldapDisplayName: 'gPCFunctionalityVersion',
      adSchema: { attributeId: '1.2.840.113556.1.4.893', omSyntax: 2 },
      schemaIdGuid: 'f30e3bc0-9ff0-11d1-b603-0000f80367c1'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.flags).toMatchObject({
      ldapDisplayName: 'flags',
      adSchema: { attributeId: '1.2.840.113556.1.4.38', omSyntax: 2, isSingleValued: true },
      schemaIdGuid: 'bf967976-0de6-11d0-a285-00aa003049e2'
    });
    expect(DIRECTORY_ATTRIBUTE_CATALOG.gPOptions).toMatchObject({
      ldapDisplayName: 'gPOptions',
      adSchema: { attributeId: '1.2.840.113556.1.4.892', omSyntax: 2, isSingleValued: true },
      schemaIdGuid: 'f30e3bbf-9ff0-11d1-b603-0000f80367c1'
    });
  });

  it('keeps linked membership metadata separate from the writable catalog', () => {
    expect(DIRECTORY_ATTRIBUTE_CATALOG.member).toBeUndefined();
    expect(DIRECTORY_ATTRIBUTE_CATALOG.memberOf).toBeUndefined();
    expect(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA.member).toMatchObject({ linkId: 2, isSingleValued: false, systemOnly: false });
    expect(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA.memberof).toMatchObject({ linkId: 3, isSingleValued: false, systemOnly: true });
    for (const name of ['member', 'memberof'] as const) {
      const attribute = DIRECTORY_LINKED_ATTRIBUTE_SCHEMA[name];
      expect(DIRECTORY_MEMBERSHIP_READ_GUIDS[name]).toEqual([attribute.attributeSecurityGuid, attribute.schemaIdGuid]);
    }
    expect(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA['msds-enabledfeature']).toMatchObject({
      linkId: 2168, isSingleValued: false, systemOnly: true,
      schemaIdGuid: '5706aeaf-b940-4fb2-bcfc-5268683ad9fe'
    });
    expect(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA['msds-enabledfeaturebl']).toMatchObject({
      linkId: 2169, isSingleValued: false, systemOnly: true,
      schemaIdGuid: 'ce5b01bc-17c6-44b8-9dc1-a9668b00901b'
    });
  });
});
