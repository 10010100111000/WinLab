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
    for (const [name, attribute] of Object.entries(DIRECTORY_LINKED_ATTRIBUTE_SCHEMA)) {
      expect(DIRECTORY_MEMBERSHIP_READ_GUIDS[name]).toEqual([attribute.attributeSecurityGuid, attribute.schemaIdGuid]);
    }
  });
});
