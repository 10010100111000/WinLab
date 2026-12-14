import { describe, expect, it } from 'vitest';
import { decodeSecurityTemplateBase64, mergeSecurityTemplateEntries, parseSecurityTemplateFile } from './SecurityTemplateFile';

describe('GptTmpl.inf parser', () => {
  it('preserves sectioned settings and comma-delimited SID lists', () => {
    expect(parseSecurityTemplateFile([
      '[Unicode]', 'Unicode=yes', '[System Access]', 'MinimumPasswordLength = 12',
      '[Privilege Rights]', 'SeInteractiveLogonRight = *S-1-5-32-544,*S-1-1-0'
    ].join('\r\n'))).toEqual([
      { section: 'Unicode', name: 'Unicode', value: 'yes' },
      { section: 'System Access', name: 'MinimumPasswordLength', value: '12' },
      { section: 'Privilege Rights', name: 'SeInteractiveLogonRight', value: '*S-1-5-32-544,*S-1-1-0' }
    ]);
  });
  it('accepts Registry Values identifiers and semicolons inside quoted values', () => {
    expect(parseSecurityTemplateFile('[Registry Values]\nMACHINE\\Software\\Example!Text="a;b" ; note')[0])
      .toEqual({ section: 'Registry Values', name: 'MACHINE\\Software\\Example!Text', value: '"a;b"' });
  });
  it('rejects duplicate sections, duplicate keys and malformed values', () => {
    expect(() => parseSecurityTemplateFile('[System Access]\nA=1\n[system access]\nB=2')).toThrow(/duplicate section/i);
    expect(() => parseSecurityTemplateFile('[System Access]\nA=1\na=2')).toThrow(/duplicate setting/i);
    expect(() => parseSecurityTemplateFile('A=1')).toThrow(/before the first section/i);
    expect(() => parseSecurityTemplateFile('[System Access]\nnot a setting')).toThrow(/malformed/i);
  });
  it('decodes UTF-8 and BOM-marked UTF-16LE, rejecting UTF-16BE', () => {
    const utf8 = btoa('[System Access]\nMinimumPasswordLength=8');
    expect(decodeSecurityTemplateBase64(utf8)[0].value).toBe('8');
    const utf16 = new Uint8Array([0xff, 0xfe, 0x5b, 0, 0x53, 0, 0x79, 0, 0x73, 0, 0x74, 0, 0x65, 0, 0x6d, 0, 0x20, 0, 0x41, 0, 0x63, 0, 0x63, 0, 0x65, 0, 0x73, 0, 0x73, 0, 0x5d, 0, 0x0a, 0, 0x4d, 0, 0x69, 0, 0x6e, 0, 0x69, 0, 0x6d, 0, 0x75, 0, 0x6d, 0, 0x50, 0, 0x61, 0, 0x73, 0, 0x73, 0, 0x77, 0, 0x6f, 0, 0x72, 0, 0x64, 0, 0x4c, 0, 0x65, 0, 0x6e, 0, 0x67, 0, 0x74, 0, 0x68, 0, 0x3d, 0, 0x39, 0]);
    let binary = ''; for (const byte of utf16) binary += String.fromCharCode(byte);
    expect(decodeSecurityTemplateBase64(btoa(binary))[0].value).toBe('9');
    expect(() => decodeSecurityTemplateBase64(btoa(String.fromCharCode(0xfe, 0xff, 0)))).toThrow(/UTF-16BE/i);
  });
  it('validates canonical Base64', () => {
    expect(() => decodeSecurityTemplateBase64('%%%')).toThrow(/Base64/i);
  });
});
describe('Resultant GptTmpl.inf', () => {
  it('uses Enforced and link-order precedence consistently with Registry.pol', () => {
    const merged = mergeSecurityTemplateEntries([
      { gpoObjectId: 'enforced-domain', displayName: 'Enforced Domain', applicationOrder: 1, enforced: true, scopeOrder: 0, linkOrder: 1,
        entries: [{ section: 'System Access', name: 'MinimumPasswordLength', value: '8' }] },
      { gpoObjectId: 'ordinary-ou', displayName: 'Ordinary OU', applicationOrder: 2, enforced: false, scopeOrder: 1, linkOrder: 1,
        entries: [{ section: 'System Access', name: 'MinimumPasswordLength', value: '4' }] }
    ]);
    expect(merged[0]).toMatchObject({ value: '8', winningGpoId: 'enforced-domain' });
  });
});
