export interface SecurityTemplateEntry {
  section: string;
  name: string;
  value: string;
}

/**
 * Parse the INI-like GptTmpl.inf security-template file.
 * Values deliberately remain strings: section-specific interpretation (SIDs,
 * integers, audit flags and service descriptors) belongs to the CSE layer.
 */
export function parseSecurityTemplateFile(content: string): SecurityTemplateEntry[] {
  if (typeof content !== 'string' || content.length > 1024 * 1024) {
    throw new Error('GptTmpl.inf is missing or exceeds the supported size.');
  }
  const text = content.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const entries: SecurityTemplateEntry[] = [];
  const sections = new Set<string>();
  const keys = new Set<string>();
  let section = '';
  const lines = text.split('\n');
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index].trim();
    if (!raw || raw.startsWith(';')) continue;
    const header = raw.match(/^\[([^\]\r\n]+)\]$/);
    if (header) {
      section = header[1].trim();
      if (!section || section.length > 128) throw new Error('GptTmpl.inf contains an invalid section name.');
      const id = section.toLowerCase();
      if (sections.has(id)) throw new Error('GptTmpl.inf contains a duplicate section.');
      sections.add(id);
      continue;
    }
    if (!section) throw new Error('GptTmpl.inf contains a setting before the first section.');
    const split = raw.indexOf('=');
    if (split <= 0) throw new Error('GptTmpl.inf contains a malformed setting at line ' + (index + 1) + '.');
    const name = raw.slice(0, split).trim();
    let value = raw.slice(split + 1).trim();
    if (!/^[A-Za-z0-9_.!\\-]{1,1024}$/.test(name)) {
      throw new Error('GptTmpl.inf contains an invalid setting name at line ' + (index + 1) + '.');
    }
    let quoted = false, end = value.length;
    for (let i = 0; i < value.length; i += 1) {
      if (value[i] === '"') quoted = !quoted;
      else if (value[i] === ';' && !quoted) { end = i; break; }
    }
    if (quoted) throw new Error('GptTmpl.inf contains an unterminated quoted value at line ' + (index + 1) + '.');
    value = value.slice(0, end).trim();
    if (value.length > 16384) throw new Error('GptTmpl.inf setting value exceeds the supported length.');
    const id = section.toLowerCase() + '\u0000' + name.toLowerCase();
    if (keys.has(id)) throw new Error('GptTmpl.inf contains a duplicate setting.');
    keys.add(id);
    entries.push({ section, name, value });
  }
  return entries;
}

export function decodeSecurityTemplateBase64(value: string): SecurityTemplateEntry[] {
  let binary: string;
  try { binary = atob(value); } catch { throw new Error('GptTmpl.inf is not valid Base64.'); }
  let canonical = '';
  for (let i = 0; i < binary.length; i += 1) canonical += String.fromCharCode(binary.charCodeAt(i));
  if (btoa(canonical) !== value) throw new Error('GptTmpl.inf Base64 is not canonical.');
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  let content: string;
  try {
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      content = new TextDecoder('utf-16le', { fatal: true }).decode(bytes);
    } else if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      throw new Error('UTF-16BE is not a supported GptTmpl.inf encoding.');
    } else {
      content = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
  } catch (cause) {
    throw new Error(cause instanceof Error && cause.message.includes('UTF-16BE')
      ? cause.message : 'GptTmpl.inf has an unsupported or invalid text encoding.');
  }
  return parseSecurityTemplateFile(content);
}

export interface SecurityTemplateSource {
  gpoObjectId: string;
  displayName: string;
  applicationOrder: number;
  enforced: boolean;
  scopeOrder: number;
  linkOrder: number;
  entries: SecurityTemplateEntry[];
}
export interface ResultantSecurityTemplateEntry extends SecurityTemplateEntry {
  winningGpoId: string;
  winningGpoName: string;
  applicationOrder: number;
}
export function mergeSecurityTemplateEntries(sources: SecurityTemplateSource[]): ResultantSecurityTemplateEntry[] {
  const values = new Map<string, ResultantSecurityTemplateEntry>();
  const ordered = [...sources].sort((a, b) =>
    Number(a.enforced) - Number(b.enforced)
    || a.scopeOrder - b.scopeOrder
    || b.linkOrder - a.linkOrder
    || a.applicationOrder - b.applicationOrder);
  ordered.forEach((source, sourceIndex) => {
    for (const entry of source.entries) {
      values.set(entry.section.toLowerCase() + '\u0000' + entry.name.toLowerCase(), {
        ...entry,
        winningGpoId: source.gpoObjectId,
        winningGpoName: source.displayName,
        applicationOrder: sourceIndex + 1
      });
    }
  });
  return [...values.values()];
}
