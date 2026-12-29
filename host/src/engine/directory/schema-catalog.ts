// Versioned read-only AD Schema reference for the currently implemented subset.
// Native definitions do not widen the simulator's supported write operations.
// schemaIdGuid / attributeSecurityGuid are native identifiers used by AccessCheck.
// Source: MS-ADA1/2/3 and MS-ADSC; sn is cross-checked against the Win32 AD Schema and MS-ADLS.

export type DirectoryObjectClassName = 'user' | 'group' | 'computer' | 'organizationalUnit' | 'container';
type DirectoryAttributeSyntax = 'string' | 'integer' | 'boolean' | 'dn';

export interface AdAttributeMetadata {
  attributeId: string;
  attributeSyntaxOid: string;
  omSyntax: number;
  isSingleValued: boolean;
  systemOnly: boolean;
  searchFlags?: number;
  rangeLower?: number;
  rangeUpper?: number;
  source: string;
}

export interface AdClassMetadata {
  governsId: string;
  objectClassCategory: number;
  subClassOf: string;
  rdnAttId: string;
  source: string;
}

export interface DirectoryAttributeDefinition {
  // Operational simulator limits and native AD Schema metadata are distinct.
  adSchema: AdAttributeMetadata;
  ldapDisplayName: string;
  attributeSyntax: DirectoryAttributeSyntax;
  singleValued: boolean;
  systemOnly: boolean;
  maxLength?: number;
  schemaIdGuid: string;
  attributeSecurityGuid?: string;
  writePolicy: 'normal' | 'create-only' | 'dedicated-operation';
}

export interface DirectoryObjectClassDefinition {
  adSchema: AdClassMetadata;
  ldapDisplayName: DirectoryObjectClassName;
  category: 'structural';
  schemaIdGuid: string;
  objectClasses: string[];
  rdnAttribute: 'CN' | 'OU';
  mustContain: string[];
  mayContain: string[];
  systemPossSuperiors: string[];
}

export const DIRECTORY_ATTRIBUTE_CATALOG: Record<string, DirectoryAttributeDefinition> = {
  isDeleted: { adSchema: {
      attributeId: '1.2.840.113556.1.2.48',
      attributeSyntaxOid: '2.5.5.8',
      omSyntax: 1,
      isSingleValued: true,
      systemOnly: true,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-isdeleted'
    }, ldapDisplayName: 'isDeleted', attributeSyntax: 'boolean', singleValued: true, systemOnly: true,
    schemaIdGuid: 'bf96798f-0de6-11d0-a285-00aa003049e2', writePolicy: 'dedicated-operation' },
  isRecycled: { adSchema: {
      attributeId: '1.2.840.113556.1.4.2058',
      attributeSyntaxOid: '2.5.5.8',
      omSyntax: 1,
      isSingleValued: true,
      systemOnly: true,
      searchFlags: 0x00000008,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-isrecycled'
    }, ldapDisplayName: 'isRecycled', attributeSyntax: 'boolean', singleValued: true, systemOnly: true,
    schemaIdGuid: '8fb59256-55f1-444b-aacb-f5b482fe3459', writePolicy: 'dedicated-operation' },
  lastKnownParent: { adSchema: {
      attributeId: '1.2.840.113556.1.4.781',
      attributeSyntaxOid: '2.5.5.1',
      omSyntax: 127,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/1f4d6c57-cb7f-4fd4-9f37-d21789f9aa0d'
    }, ldapDisplayName: 'lastKnownParent', attributeSyntax: 'dn', singleValued: true, systemOnly: false,
    schemaIdGuid: '52ab8670-5709-11d1-a9c6-0000f80367c1', writePolicy: 'dedicated-operation' },
  'msDS-OptionalFeatureGUID': { adSchema: {
      attributeId: '1.2.840.113556.1.4.2062', attributeSyntaxOid: '2.5.5.10', omSyntax: 127,
      isSingleValued: true, systemOnly: true, rangeLower: 16, rangeUpper: 16,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-optionalfeatureguid'
    }, ldapDisplayName: 'msDS-OptionalFeatureGUID', attributeSyntax: 'string', singleValued: true, systemOnly: true,
    schemaIdGuid: '9b88bda8-dd82-4998-a91d-5f2d2baf1927', writePolicy: 'dedicated-operation' },
  'msDS-OptionalFeatureFlags': { adSchema: {
      attributeId: '1.2.840.113556.1.4.2063', attributeSyntaxOid: '2.5.5.9', omSyntax: 2,
      isSingleValued: true, systemOnly: true, searchFlags: 0,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/48d03540-ead6-4746-bfde-17a1de88037a'
    }, ldapDisplayName: 'msDS-OptionalFeatureFlags', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: '8a0560c1-97b9-4811-9db7-dc061598965b', writePolicy: 'dedicated-operation' },
  'msDS-RequiredForestBehaviorVersion': { adSchema: {
      attributeId: '1.2.840.113556.1.4.2079', attributeSyntaxOid: '2.5.5.9', omSyntax: 2,
      isSingleValued: true, systemOnly: true, searchFlags: 0,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-requiredforestbehaviorversion'
    }, ldapDisplayName: 'msDS-RequiredForestBehaviorVersion', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: '4beca2e8-a653-41b2-8fee-721575474bec', writePolicy: 'dedicated-operation' },
  'msDS-LastKnownRDN': { adSchema: {
      attributeId: '1.2.840.113556.1.4.2067',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: true,
      rangeLower: 1,
      rangeUpper: 255,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/c9bce56d-5d32-4381-8c2d-fb46e119d7b5'
    }, ldapDisplayName: 'msDS-LastKnownRDN', attributeSyntax: 'string', singleValued: true, systemOnly: true,
    maxLength: 255, schemaIdGuid: '8ab15858-683e-466d-877f-d640e1f9a611', writePolicy: 'dedicated-operation' },
  systemFlags: { adSchema: {
      attributeId: '1.2.840.113556.1.4.375',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: true,
      searchFlags: 0x00000008,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-systemflags'
    }, ldapDisplayName: 'systemFlags', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: 'e0fa1e62-9b45-11d0-afdd-00c04fd930c9',
    attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'dedicated-operation' },
  sAMAccountName: { adSchema: {
      attributeId: '1.2.840.113556.1.4.221',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeLower: 0,
      rangeUpper: 256,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/56d7e9e4-1505-4d9a-b968-3bf0d6b92809'
    }, ldapDisplayName: 'sAMAccountName', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 20, schemaIdGuid: '3e0abfd0-126a-11d0-a060-00aa006c33ed', attributeSecurityGuid: '59ba2f42-79a2-11d0-9020-00c04fc2d3cf', writePolicy: 'normal' },
  userPrincipalName: { adSchema: {
      attributeId: '1.2.840.113556.1.4.656',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeUpper: 1024,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/1f730d08-4f9a-44fc-b638-a5d4a7f19bc3'
    }, ldapDisplayName: 'userPrincipalName', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 256, schemaIdGuid: '28630ebb-41d5-11d1-a9c1-0000f80367c1', attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'normal' },
  displayName: { adSchema: {
      attributeId: '1.2.840.113556.1.2.13',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeLower: 0,
      rangeUpper: 256,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/54c39467-cda2-4af1-9454-13b81d30399a'
    }, ldapDisplayName: 'displayName', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 256, schemaIdGuid: 'bf967953-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: '59ba2f42-79a2-11d0-9020-00c04fc2d3cf', writePolicy: 'normal' },
  description: { adSchema: {
      attributeId: '2.5.4.13',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: false,
      systemOnly: false,
      rangeLower: 0,
      rangeUpper: 1024,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/0b309119-8a93-44b9-838c-8cc46849aef4'
    }, ldapDisplayName: 'description', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 1024, schemaIdGuid: 'bf967950-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'normal' },
  givenName: { adSchema: {
      attributeId: '2.5.4.42',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeLower: 1,
      rangeUpper: 64,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/2f815063-da8b-41ad-a2a8-e55ce3a27139'
    }, ldapDisplayName: 'givenName', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 64, schemaIdGuid: 'f0f8ff8e-1191-11d0-a060-00aa006c33ed', attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'normal' },
  sn: { adSchema: {
      attributeId: '2.5.4.4',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeLower: 1,
      rangeUpper: 64,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adls/a4be7d8d-c09f-44b2-b57c-424e5e0ef116'
    }, ldapDisplayName: 'sn', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 64, schemaIdGuid: 'bf967a41-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'normal' },
  userAccountControl: { adSchema: {
      attributeId: '1.2.840.113556.1.4.8',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/01cf3969-bc7f-4294-9223-f15668557f5f'
    }, ldapDisplayName: 'userAccountControl', attributeSyntax: 'integer', singleValued: true, systemOnly: false, schemaIdGuid: 'bf967a68-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: '4c164200-20c0-11d0-a768-00aa006e0529', writePolicy: 'normal' },
  // Authentication Engine owns these values. Register native attribute identities
  // for ACL-checked reads, but deliberately reject direct object create/update.
  // Timestamp values use Unix milliseconds in WinLab, not native FILETIME.
  badPwdCount: { adSchema: {
      attributeId: '1.2.840.113556.1.4.12',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/16b90560-0dc4-4e36-be2f-f97f5e764a6c'
    }, ldapDisplayName: 'badPwdCount', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: 'bf96792e-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: '5f202010-79a5-11d0-9020-00c04fc2d4cf', writePolicy: 'dedicated-operation' },
  badPasswordTime: { adSchema: {
      attributeId: '1.2.840.113556.1.4.49',
      attributeSyntaxOid: '2.5.5.16',
      omSyntax: 65,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/eaf99523-892c-4c12-be94-d2ba412b04e8'
    }, ldapDisplayName: 'badPasswordTime', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: 'bf96792d-0de6-11d0-a285-00aa003049e2', writePolicy: 'dedicated-operation' },
  lockoutTime: { adSchema: {
      attributeId: '1.2.840.113556.1.4.662',
      attributeSyntaxOid: '2.5.5.16',
      omSyntax: 65,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/aaf0570e-2e1c-4697-882f-719b5f391df4'
    }, ldapDisplayName: 'lockoutTime', attributeSyntax: 'integer', singleValued: true, systemOnly: true,
    schemaIdGuid: '28630ebf-41d5-11d1-a9c1-0000f80367c1', writePolicy: 'dedicated-operation' },
  primaryGroupID: { adSchema: {
      attributeId: '1.2.840.113556.1.4.98',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/e12954a4-6865-4432-94e6-00c310ca87c0'
    }, ldapDisplayName: 'primaryGroupID', attributeSyntax: 'integer', singleValued: true, systemOnly: false, schemaIdGuid: 'bf967a00-0de6-11d0-a285-00aa003049e2', attributeSecurityGuid: '59ba2f42-79a2-11d0-9020-00c04fc2d3cf', writePolicy: 'dedicated-operation' },
  groupType: { adSchema: {
      attributeId: '1.2.840.113556.1.4.750',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/82fafe2d-8c57-47aa-9032-2a6a964983ef'
    }, ldapDisplayName: 'groupType', attributeSyntax: 'integer', singleValued: true, systemOnly: false, schemaIdGuid: '9a9a021e-4a5b-11d1-a9c3-0000f80367c1', writePolicy: 'create-only' },
  dNSHostName: { adSchema: {
      attributeId: '1.2.840.113556.1.4.619',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      rangeLower: 0,
      rangeUpper: 2048,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/a7b140ad-06f1-420d-90b7-704f689e0032'
    }, ldapDisplayName: 'dNSHostName', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 253, schemaIdGuid: '72e39547-7b18-11d1-adef-00c04fd8d5cd', attributeSecurityGuid: '72e39547-7b18-11d1-adef-00c04fd8d5cd', writePolicy: 'normal' },
  servicePrincipalName: { adSchema: {
      attributeId: '1.2.840.113556.1.4.771',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: false,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/0b541500-9735-42c1-ab2d-3bfe3bbd3e0f'
    }, ldapDisplayName: 'servicePrincipalName', attributeSyntax: 'string', singleValued: false, systemOnly: false, maxLength: 256, schemaIdGuid: 'f3a64788-5306-11d1-a9c5-0000f80367c1', attributeSecurityGuid: 'e48d0154-bcf8-11d1-8702-00c04fb96050', writePolicy: 'normal' },
  'msDS-AllowedToDelegateTo': { adSchema: {
      attributeId: '1.2.840.113556.1.4.1782',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: false,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/0c3a500c-1925-445f-841e-d57c862d13d9'
    }, ldapDisplayName: 'msDS-AllowedToDelegateTo', attributeSyntax: 'string', singleValued: false, systemOnly: false, maxLength: 256, schemaIdGuid: '4b6e08c3-df3c-11d1-9c86-006008764d0e', writePolicy: 'normal' },
  'msDS-AllowedToActOnBehalfOfOtherIdentity': { adSchema: {
      attributeId: '1.2.840.113556.1.4.2211',
      attributeSyntaxOid: '2.5.5.15',
      omSyntax: 66,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/11f4048a-f752-415d-883f-f00215370549'
    }, ldapDisplayName: 'msDS-AllowedToActOnBehalfOfOtherIdentity', attributeSyntax: 'string', singleValued: true, systemOnly: false, maxLength: 8192, schemaIdGuid: '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79', writePolicy: 'normal' },
  gPOptions: { adSchema: {
      attributeId: '1.2.840.113556.1.4.892',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/c49c0ddf-aa21-42fd-a0a7-d95d9007b81a'
    }, ldapDisplayName: 'gPOptions', attributeSyntax: 'integer', singleValued: true, systemOnly: false,
    schemaIdGuid: 'f30e3bbf-9ff0-11d1-b603-0000f80367c1', writePolicy: 'dedicated-operation' },
  gPLink: { adSchema: {
      attributeId: '1.2.840.113556.1.4.891',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/83495b95-664f-409a-ba99-8e1d4e704dd7'
    }, ldapDisplayName: 'gPLink', attributeSyntax: 'string', singleValued: true, systemOnly: false,
    schemaIdGuid: 'f30e3bbe-9ff0-11d1-b603-0000f80367c1', writePolicy: 'dedicated-operation' },
  gPCFileSysPath: { adSchema: {
      attributeId: '1.2.840.113556.1.4.894',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/6eb770b7-0c89-4a3e-a41e-2807d46880d8'
    }, ldapDisplayName: 'gPCFileSysPath', attributeSyntax: 'string', singleValued: true, systemOnly: false,
    schemaIdGuid: 'f30e3bc1-9ff0-11d1-b603-0000f80367c1', writePolicy: 'dedicated-operation' },
  flags: { adSchema: {
      attributeId: '1.2.840.113556.1.4.38',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-flags'
    }, ldapDisplayName: 'flags', attributeSyntax: 'integer', singleValued: true, systemOnly: false,
    schemaIdGuid: 'bf967976-0de6-11d0-a285-00aa003049e2', writePolicy: 'dedicated-operation' },
  gPCFunctionalityVersion: { adSchema: {
      attributeId: '1.2.840.113556.1.4.893',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/a5f64bc0-42b7-42b4-8289-9dea23ff8adf'
    }, ldapDisplayName: 'gPCFunctionalityVersion', attributeSyntax: 'integer', singleValued: true, systemOnly: false,
    schemaIdGuid: 'f30e3bc0-9ff0-11d1-b603-0000f80367c1', writePolicy: 'dedicated-operation' },
  gPCMachineExtensionNames: { adSchema: {
      attributeId: '1.2.840.113556.1.4.1348',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/5776d1ab-6b54-47c9-954b-bc49556c0b3e'
    }, ldapDisplayName: 'gPCMachineExtensionNames', attributeSyntax: 'string', singleValued: true, systemOnly: false,
    schemaIdGuid: '32ff8ecc-783f-11d2-9916-0000f87a57d4', writePolicy: 'dedicated-operation' },
  gPCUserExtensionNames: { adSchema: {
      attributeId: '1.2.840.113556.1.4.1349',
      attributeSyntaxOid: '2.5.5.12',
      omSyntax: 64,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada1/7579880c-4bd9-447b-99cf-7b5e17514482'
    }, ldapDisplayName: 'gPCUserExtensionNames', attributeSyntax: 'string', singleValued: true, systemOnly: false,
    schemaIdGuid: '42a75fc6-783f-11d2-9916-0000f87a57d4', writePolicy: 'dedicated-operation' },
  versionNumber: { adSchema: {
      attributeId: '1.2.840.113556.1.4.141',
      attributeSyntaxOid: '2.5.5.9',
      omSyntax: 2,
      isSingleValued: true,
      systemOnly: false,
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/5e517dde-c710-45fa-b694-2704e17b5612'
    }, ldapDisplayName: 'versionNumber', attributeSyntax: 'integer', singleValued: true, systemOnly: false,
    schemaIdGuid: 'bf967a76-0de6-11d0-a285-00aa003049e2', writePolicy: 'dedicated-operation' }
};

export const DIRECTORY_CLASS_CATALOG: Record<DirectoryObjectClassName, DirectoryObjectClassDefinition> = {
  user: {
    adSchema: {
      governsId: '1.2.840.113556.1.5.9',
      objectClassCategory: 1,
      subClassOf: 'organizationalPerson',
      rdnAttId: 'cn',
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/719c0035-2aa4-4ca6-b763-41a758bd2410'
    },
    ldapDisplayName: 'user', category: 'structural', schemaIdGuid: 'bf967aba-0de6-11d0-a285-00aa003049e2',
    objectClasses: ['top', 'person', 'organizationalPerson', 'user'],
    rdnAttribute: 'CN', mustContain: ['sAMAccountName'],
    mayContain: ['sAMAccountName', 'userPrincipalName', 'displayName', 'description', 'givenName', 'sn', 'userAccountControl', 'primaryGroupID', 'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity'],
    systemPossSuperiors: ['domainDNS', 'organizationalUnit', 'container']
  },
  group: {
    adSchema: {
      governsId: '1.2.840.113556.1.5.8',
      objectClassCategory: 1,
      subClassOf: 'top',
      rdnAttId: 'cn',
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/2d27d2b1-8820-475b-85fd-c528b6e12a5d'
    },
    ldapDisplayName: 'group', category: 'structural', schemaIdGuid: 'bf967a9c-0de6-11d0-a285-00aa003049e2',
    objectClasses: ['top', 'group'],
    rdnAttribute: 'CN', mustContain: ['sAMAccountName'],
    mayContain: ['sAMAccountName', 'description', 'groupType'],
    systemPossSuperiors: ['domainDNS', 'organizationalUnit', 'container', 'builtinDomain']
  },
  computer: {
    adSchema: {
      governsId: '1.2.840.113556.1.3.30',
      objectClassCategory: 1,
      subClassOf: 'user',
      rdnAttId: 'cn',
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/142185a8-2e23-4628-b002-cf31d57bb37a'
    },
    ldapDisplayName: 'computer', category: 'structural', schemaIdGuid: 'bf967a86-0de6-11d0-a285-00aa003049e2',
    objectClasses: ['top', 'person', 'organizationalPerson', 'user', 'computer'],
    rdnAttribute: 'CN', mustContain: ['sAMAccountName'],
    mayContain: ['sAMAccountName', 'userPrincipalName', 'displayName', 'description', 'userAccountControl', 'primaryGroupID', 'dNSHostName', 'servicePrincipalName', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity'],
    systemPossSuperiors: ['domainDNS', 'organizationalUnit', 'container']
  },
  organizationalUnit: {
    adSchema: {
      governsId: '2.5.6.5',
      objectClassCategory: 1,
      subClassOf: 'top',
      rdnAttId: 'ou',
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/deb49741-d386-443a-b242-2f914e8f0405'
    },
    ldapDisplayName: 'organizationalUnit', category: 'structural', schemaIdGuid: 'bf967aa5-0de6-11d0-a285-00aa003049e2',
    objectClasses: ['top', 'organizationalUnit'],
    rdnAttribute: 'OU', mustContain: [],
    mayContain: ['description'],
    systemPossSuperiors: ['domainDNS', 'organizationalUnit']
  },
  container: {
    adSchema: {
      governsId: '1.2.840.113556.1.3.23',
      objectClassCategory: 1,
      subClassOf: 'top',
      rdnAttId: 'cn',
      source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/d95e1c0b-0aab-4308-ab09-63058583881c'
    },
    ldapDisplayName: 'container', category: 'structural', schemaIdGuid: 'bf967a8b-0de6-11d0-a285-00aa003049e2',
    objectClasses: ['top', 'container'],
    rdnAttribute: 'CN', mustContain: [],
    mayContain: ['description'],
    systemPossSuperiors: ['domainDNS', 'organizationalUnit', 'container']
  }
};

export const DIRECTORY_SCHEMA_CLASS_GUIDS: Record<string, string> = {
  top: 'bf967ab7-0de6-11d0-a285-00aa003049e2',
  person: 'bf967aa7-0de6-11d0-a285-00aa003049e2',
  organizationalperson: 'bf967aa4-0de6-11d0-a285-00aa003049e2',
  user: DIRECTORY_CLASS_CATALOG.user.schemaIdGuid,
  group: DIRECTORY_CLASS_CATALOG.group.schemaIdGuid,
  computer: DIRECTORY_CLASS_CATALOG.computer.schemaIdGuid,
  organizationalunit: DIRECTORY_CLASS_CATALOG.organizationalUnit.schemaIdGuid,
  container: DIRECTORY_CLASS_CATALOG.container.schemaIdGuid
};

// Membership attributes are represented by linked-value operations, not by
// the writable attribute bag. They remain outside object.create/update.
export const DIRECTORY_LINKED_ATTRIBUTE_SCHEMA = {
  member: {
    ldapDisplayName: 'member',
    attributeId: '2.5.4.31',
    attributeSyntaxOid: '2.5.5.1',
    omSyntax: 127,
    schemaIdGuid: 'bf9679c0-0de6-11d0-a285-00aa003049e2',
    attributeSecurityGuid: 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf',
    isSingleValued: false,
    systemOnly: false,
    linkId: 2,
    source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/763d0861-f4f6-4251-847e-7e8dedcfe73f'
  },
  memberof: {
    ldapDisplayName: 'memberOf',
    attributeId: '1.2.840.113556.1.2.102',
    attributeSyntaxOid: '2.5.5.1',
    omSyntax: 127,
    schemaIdGuid: 'bf967991-0de6-11d0-a285-00aa003049e2',
    attributeSecurityGuid: 'bc0ac240-79a9-11d0-9020-00c04fc2d4cf',
    isSingleValued: false,
    systemOnly: true,
    linkId: 3,
    source: 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/cc24555b-61c7-49a2-9748-167b8ce5a512'
  },
  'msds-enabledfeature': {
    ldapDisplayName: 'msDS-EnabledFeature', attributeId: '1.2.840.113556.1.4.2061',
    attributeSyntaxOid: '2.5.5.1', omSyntax: 127,
    schemaIdGuid: '5706aeaf-b940-4fb2-bcfc-5268683ad9fe', isSingleValued: false,
    systemOnly: true, linkId: 2168,
    source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-enabledfeature'
  },
  'msds-enabledfeaturebl': {
    ldapDisplayName: 'msDS-EnabledFeatureBL', attributeId: '1.2.840.113556.1.4.2069',
    attributeSyntaxOid: '2.5.5.1', omSyntax: 127,
    schemaIdGuid: 'ce5b01bc-17c6-44b8-9dc1-a9668b00901b', isSingleValued: false,
    systemOnly: true, linkId: 2169,
    source: 'https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-enabledfeaturebl'
  }
} as const;

export const DIRECTORY_MEMBERSHIP_READ_GUIDS: Record<string, string[]> = Object.fromEntries(
  (['member', 'memberof'] as const).map(name => {
    const definition = DIRECTORY_LINKED_ATTRIBUTE_SCHEMA[name];
    return [name, [definition.attributeSecurityGuid, definition.schemaIdGuid]];
  })
);
