import type {
  DirectoryObjectRecord,
  LabRecord
} from "../../types";
import type { DirectoryEngineRequest } from "./schemas";
import { DirectoryAccessMask } from "./access-check";
import { decodeRegistryPolicyBase64, mergeRegistryPolicyEntries } from "./RegistryPolicyFile";
import { decodeSecurityTemplateBase64, mergeSecurityTemplateEntries } from "./SecurityTemplateFile";
import { integerValue, stringValue } from "./DirectoryObjects";
import { prepareGpoLinkChange } from "./DirectoryGpo";
import { findPrimaryGroupByRid, groupTypeInfo, listObjectMemberOfGroups, primaryGroupIdOf } from "./DirectoryGroups";
import { failure, type DirectoryEngineResult } from "./DirectoryResult";
import {
  addDefaultGpoApplyAce, addLinkedValue, addObject, appendDirectoryEvent, checkDirectoryObjectAccess,
  decodeBase64Bytes, decodeBase64Utf8, encodeBase64, findDirectoryReader, findDirectoryWriter,
  makeId, recordDirectoryAttributeReplicationChange, recordObjectReplicationChange,
  synchronizeDirectoryUsn, tombstoneLinkedValue, transformDirectoryObjectToTombstone,
  createDirectoryAccessHelpers, getDirectoryAttributeObjectTypePath, isProtectedDirectoryObject, isRecycleBinEnabled,
  type DirectoryExecutionContext
} from "./DirectoryCore";

const REGISTRY_CSE_GUID = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}';
// MS-GPREG defines both D02B1F7x and 0F6B957x assignments. The latter
// are the older Administrative Plug-in assignment (Windows 2000 through Vista).
const REGISTRY_TOOL_GUID: Record<'user' | 'computer', string> = {
  user: '{D02B1F73-3407-48AE-BA88-E8213C6761F1}',
  computer: '{D02B1F72-3407-48AE-BA88-E8213C6761F1}'
};
const REGISTRY_LEGACY_TOOL_GUID: Record<'user' | 'computer', string> = {
  user: '{0F6B957E-509E-11D1-A7CC-0000F87571E3}',
  computer: '{0F6B957D-509E-11D1-A7CC-0000F87571E3}'
};
function parseGpoExtensionNames(value: string): Array<{ cse: string; tool: string }> | null {
  const pairs: Array<{ cse: string; tool: string }> = [];
  const guid = '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})';
  const pairPattern = new RegExp('^\\[\\{' + guid + '\\}\\{' + guid + '\\}\\]');
  let offset = 0;
  while (offset < value.length) {
    const match = pairPattern.exec(value.slice(offset));
    if (!match) return null;
    pairs.push({ cse: '{' + match[1].toUpperCase() + '}', tool: '{' + match[2].toUpperCase() + '}' });
    offset += match[0].length;
  }
  const unique = new Map(pairs.map(pair => [pair.cse + pair.tool, pair]));
  const compareGuid = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
  return [...unique.values()].sort((a, b) =>
    compareGuid(a.cse + a.tool, b.cse + b.tool));
}

function updateGpoExtensionNames(
  gpo: DirectoryObjectRecord,
  attributeName: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames',
  category: 'user' | 'computer',
  enabled: boolean
): { ok: true; changed: boolean } | { ok: false } {
  const current = gpo.attributes[attributeName];
  if (current && (current.length !== 1 || current[0].type !== 'string')) return { ok: false };
  const pairs = parseGpoExtensionNames(current?.[0]?.type === 'string' ? current[0].value : '');
  if (!pairs) return { ok: false };
  const tool = REGISTRY_TOOL_GUID[category];
  const supportedTools = [tool, REGISTRY_LEGACY_TOOL_GUID[category]];
  const currentRegistryPairs = pairs.filter(pair =>
    pair.cse === REGISTRY_CSE_GUID && supportedTools.includes(pair.tool));
  const alreadyCurrent = currentRegistryPairs.length === 1 && currentRegistryPairs[0].tool === tool;
  if ((enabled && alreadyCurrent) || (!enabled && currentRegistryPairs.length === 0)) {
    return { ok: true, changed: false };
  }
  const retained = pairs.filter(pair =>
    !(pair.cse === REGISTRY_CSE_GUID && supportedTools.includes(pair.tool)));
  const next = enabled
    ? [...retained, { cse: REGISTRY_CSE_GUID, tool }].sort((a, b) => {
      const left = a.cse + a.tool;
      const right = b.cse + b.tool;
      return left < right ? -1 : left > right ? 1 : 0;
    })
    : retained;
  const serialized = next.map(pair => '[' + pair.cse + pair.tool + ']').join('');
  if (serialized) gpo.attributes[attributeName] = stringValue(serialized);
  else delete gpo.attributes[attributeName];
  return { ok: true, changed: true };
}


function isValidRegistryPolicyFile(bytes: Uint8Array): boolean {
  if (bytes.length < 8 || bytes[0] !== 0x50 || bytes[1] !== 0x52
    || bytes[2] !== 0x65 || bytes[3] !== 0x67) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(4, true) !== 1) return false;
  const allowedTypes = new Set([1, 2, 3, 4, 5, 7, 11]);
  let offset = 8;
  const expectWide = (character: string) => {
    if (offset + 2 > bytes.length || bytes[offset] !== character.charCodeAt(0) || bytes[offset + 1] !== 0) return false;
    offset += 2;
    return true;
  };
  const readIdentifier = (kind: 'key' | 'value'): string | null => {
    let value = '';
    while (offset + 1 < bytes.length) {
      const code = bytes[offset] | (bytes[offset + 1] << 8);
      offset += 2;
      if (code === 0) return value;
      const valid = kind === 'key'
        ? (code >= 0x20 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e) || code === 0x5c
        : code >= 0x20 && code <= 0x7e;
      if (!valid) return null;
      value += String.fromCharCode(code);
      if (kind === 'value' && value.length > 259) return null;
    }
    return null;
  };
  while (offset < bytes.length) {
    if (!expectWide('[')) return false;
    const key = readIdentifier('key');
    if (!key || key.split('\\').some(segment => !segment
      || [...segment].some(character => {
        const code = character.charCodeAt(0);
        return !((code >= 0x20 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e));
      }))
      || /^(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)(\\|$)/i.test(key)) return false;
    if (!expectWide(';')) return false;
    const value = readIdentifier('value');
    if (!value || value.length > 259) return false;
    if (!expectWide(';') || offset + 4 > bytes.length) return false;
    const type = view.getUint32(offset, true);
    offset += 4;
    if (!allowedTypes.has(type) || !expectWide(';') || offset + 4 > bytes.length) return false;
    const size = view.getUint32(offset, true);
    offset += 4;
    if (size > 0xffff || !expectWide(';') || offset + size > bytes.length) return false;
    const dataStart = offset;
    offset += size;
    const dataLength = size;
    if ((type === 1 || type === 2) && (dataLength < 2 || dataLength % 2
      || bytes[offset - 2] !== 0 || bytes[offset - 1] !== 0)) return false;
    if (type === 1 || type === 2) {
      for (let index = dataStart; index < offset - 2; index += 2) {
        if (bytes[index] === 0 && bytes[index + 1] === 0) return false;
      }
    }
    if ((type === 4 || type === 5) && dataLength !== 4) return false;
    if (type === 7 && (dataLength < 4 || dataLength % 2
      || bytes[offset - 4] !== 0 || bytes[offset - 3] !== 0
      || bytes[offset - 2] !== 0 || bytes[offset - 1] !== 0)) return false;
    if (type === 7 && dataLength > 4) {
      if (bytes[dataStart] === 0 && bytes[dataStart + 1] === 0) return false;
      for (let index = dataStart; index < offset - 4; index += 2) {
        if (bytes[index] === 0 && bytes[index + 1] === 0
          && bytes[index + 2] === 0 && bytes[index + 3] === 0) return false;
      }
    }
    if (type === 11 && dataLength !== 8) return false;
    if (dataStart + dataLength !== offset || !expectWide(']')) return false;
  }
  return offset === bytes.length;
}


export async function executeGpoMutation(
  ctx: DirectoryExecutionContext,
  request: DirectoryEngineRequest
): Promise<DirectoryEngineResult<unknown> | null> {
  const { labId, callerMachineId, runtimeId, correlationId, authContext } = ctx;
  const { checkAccess, canReadSacl, projectReadableObject, mutationObjectResult } = createDirectoryAccessHelpers(ctx);
    if (request.operation === 'gpo.gpt.update') {
      const updateArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== updateArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: updateArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy updates require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[updateArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; policy updates are not supported for this GPO.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const path = updateArguments.relativePath.replace(/\\/g, '/');
          const segments = path.split('/');
          if (path !== updateArguments.relativePath || segments.length < 2
            || segments.some(segment => !segment || segment === '.' || segment === '..'
              || !/^[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]{0,126}[A-Za-z0-9_.-])?$/.test(segment))
            || segments[0].toLowerCase() !== (updateArguments.category === 'user' ? 'user' : 'machine')
            || segments.some(segment => segment.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO policy paths must be relative to the selected User or Machine GPT folder and cannot contain traversal or reserved file names.'), changed: false };
          }
          const decodedContent = decodeBase64Bytes(updateArguments.contentBase64);
          if (!decodedContent || decodedContent.length > 3_000_000) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The policy content must be canonical Base64 and no larger than 3 MB.'), changed: false };
          }
          const registryPolicyPath = (updateArguments.category === 'user' ? 'User/Registry.pol' : 'Machine/Registry.pol');
          const isRegistryPolicyFile = path.toLowerCase() === registryPolicyPath.toLowerCase();
          let extensionAttribute: 'gPCUserExtensionNames' | 'gPCMachineExtensionNames' | null = null;
          let extensionEnabled = false;
          if (isRegistryPolicyFile) {
            if (!isValidRegistryPolicyFile(decodedContent)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'Registry.pol does not conform to the MS-GPREG version 1 message syntax.'), changed: false };
            }
            extensionAttribute = updateArguments.category === 'user'
              ? 'gPCUserExtensionNames' : 'gPCMachineExtensionNames';
            extensionEnabled = decodedContent.length > 8;
          }
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const currentVersion = versionAttribute?.value;
          if (typeof currentVersion !== 'number' || !Number.isInteger(currentVersion)
            || currentVersion < 0 || currentVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPC versionNumber is missing or invalid.'), changed: false };
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const gptIniPath = 'Policies/' + guidWithBraces + '/GPT.INI';
          const gptIniFile = sysvol.files[gptIniPath];
          const gptIniContent = gptIniFile?.contentBase64 ? decodeBase64Utf8(gptIniFile.contentBase64) : null;
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          if (!gptIniFile || gptIniFile.contentRef || !iniMatch || Number(iniMatch[1]) !== currentVersion
            || gptIniFile.version !== currentVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy updates are blocked until repaired.'), changed: false };
          }
          const versionPath = getDirectoryAttributeObjectTypePath(gpo, 'versionNumber');
          const permission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.WriteProperty, undefined, versionPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the GPC versionNumber attribute.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          let extensionListChanged = false;
          if (extensionAttribute) {
            const extensionPath = getDirectoryAttributeObjectTypePath(gpo, extensionAttribute);
            const extensionPermission = checkAccess(current, writer.replica, gpo,
              DirectoryAccessMask.WriteProperty, undefined, extensionPath);
            if (!extensionPermission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED',
                'The authenticated principal lacks Write Property permission on the GPC ' + extensionAttribute + ' attribute.',
                extensionPermission.result as unknown as Record<string, unknown>), changed: false };
            }
            const extensionUpdate = updateGpoExtensionNames(gpo, extensionAttribute, updateArguments.category, extensionEnabled);
            if (!extensionUpdate.ok) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO extension list is malformed; the Registry policy update was aborted.'), changed: false };
            }
            extensionListChanged = extensionUpdate.changed;
          }
          // MS-GPOL stores the User version in the upper 16 bits and the
          // Computer version in the lower 16 bits. A counter that wraps to
          // zero is reset to one (MS-GPOL 3.3.4.5 / 3.3.5.4).
          const userVersion = Math.floor(currentVersion / 0x10000);
          const computerVersion = currentVersion & 0xffff;
          const incrementVersion = (version: number) => {
            const next = (version + 1) & 0xffff;
            return next === 0 ? 1 : next;
          };
          const nextUserVersion = updateArguments.category === 'user'
            ? incrementVersion(userVersion) : userVersion;
          const nextComputerVersion = updateArguments.category === 'computer'
            ? incrementVersion(computerVersion) : computerVersion;
          const nextVersion = nextUserVersion * 0x10000 + nextComputerVersion;
          const now = ctx.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const relativeFilePath = 'Policies/' + guidWithBraces + '/' + path;
          sysvol.files[relativeFilePath] = {
            path: relativeFilePath,
            contentBase64: updateArguments.contentBase64,
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.files[gptIniPath] = {
            path: gptIniPath,
            contentBase64: encodeBase64('[General]\r\nVersion=' + nextVersion + '\r\n'),
            version: nextVersion,
            modifiedAt: now
          };
          sysvol.version += 1;
          gpo.attributes.versionNumber = integerValue(nextVersion);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':versionnumber';
          const previous = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'versionNumber',
            version: (previous?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          if (extensionAttribute && extensionListChanged) {
            const extensionMetadataKey = gpo.id + ':' + extensionAttribute.toLowerCase();
            const previousExtension = writer.replica.attributeReplicationMetadata[extensionMetadataKey];
            allocator.value += 1;
            writer.replica.attributeReplicationMetadata[extensionMetadataKey] = {
              objectId: gpo.id,
              attributeName: extensionAttribute,
              version: (previousExtension?.version || 0) + 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: allocator.value,
              localUsn: allocator.value
            };
          }
          gpo.usnChanged = allocator.value;
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.policy.updated', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            category: updateArguments.category,
            relativePath: path,
            gpcVersion: nextVersion,
            sysvolPath: relativeFilePath,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                category: updateArguments.category,
                relativePath: path,
                gpcVersion: nextVersion,
                gPCUserExtensionNames: gpo.attributes.gPCUserExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gPCMachineExtensionNames: gpo.attributes.gPCMachineExtensionNames?.find(value => value.type === 'string')?.value ?? null,
                gptIniPath,
                gptIniContentBase64: sysvol.files[gptIniPath].contentBase64,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO policy update could not be persisted.');
      }
    }

    if (request.operation === 'gpo.scope.options.update') {
      const optionsArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== optionsArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: optionsArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Block Inheritance changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[optionsArguments.scopeObjectId];
          if (!scope || scope.lifecycle !== 'live'
            || !scope.objectClasses.some(name => ['domaindns', 'organizationalunit'].includes(name.toLowerCase()))) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED',
              'Block Inheritance is supported only on Domain and Organizational Unit scopes.'), changed: false };
          }
          const optionsPath = getDirectoryAttributeObjectTypePath(scope, 'gPOptions');
          if (!optionsPath.length) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The gPOptions attribute is missing from the supported Directory Schema catalog.'), changed: false };
          const permission = checkAccess(current, writer.replica, scope,
            DirectoryAccessMask.WriteProperty, undefined, optionsPath);
          if (!permission.granted) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'Changing Block Inheritance requires Write Property permission on gPOptions.',
            permission.result as unknown as Record<string, unknown>), changed: false };
          const previousOptions = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
          if (typeof previousOptions !== 'number' || !Number.isInteger(previousOptions)
            || previousOptions < 0 || previousOptions > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The scope gPOptions value is invalid.'), changed: false };
          }
          const nextOptions = (previousOptions & ~1) | (optionsArguments.blockInheritance ? 1 : 0);
          if (nextOptions === previousOptions) {
            return { value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: previousOptions,
              blockInheritance: (previousOptions & 1) !== 0, changed: false
            }, directoryRevision: current.runtimeState.directoryRevision }, changed: false };
          }
          const now = ctx.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          scope.attributes.gPOptions = integerValue(nextOptions);
          scope.modifiedAt = now;
          scope.usnChanged = ++allocator.value;
          const metadataKey = scope.id + ':gpoptions';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: scope.id,
            attributeName: 'gPOptions',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now,
            'directory.gpo.scope.options.updated', {
              scopeObjectId: scope.id,
              previousOptions,
              gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance
            }, writer.dc.id);
          return {
            value: { ok: true, result: {
              scopeObjectId: scope.id, gPOptions: nextOptions,
              blockInheritance: optionsArguments.blockInheritance, changed: true
            }, directoryRevision: current.runtimeState.directoryRevision },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy scope options could not be persisted.');
      }
    }

    if (request.operation === 'gpo.status.update') {
      const statusArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== statusArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: statusArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO status changes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[statusArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          const flagsPath = getDirectoryAttributeObjectTypePath(gpo, 'flags');
          if (!flagsPath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The flags attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, gpo,
            DirectoryAccessMask.WriteProperty, undefined, flagsPath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Changing GPO status requires Write Property permission on the flags attribute.',
              permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const previousFlags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value;
          if (typeof previousFlags !== 'number' || !Number.isInteger(previousFlags)
            || previousFlags < 0 || previousFlags > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO flags attribute is missing or invalid.'), changed: false };
          }
          // Only bits 0 and 1 are defined by MS-GPOL. Preserve any
          // implementation-specific bits so changing one known state does
          // not silently destroy flags owned by a future extension.
          const nextFlags = ((previousFlags & ~3)
            | (statusArguments.userDisabled ? 1 : 0)
            | (statusArguments.computerDisabled ? 2 : 0)) >>> 0;
          if (nextFlags === previousFlags) {
            return {
              value: { ok: true, result: {
                gpoObjectId: gpo.id, flags: previousFlags,
                userDisabled: (previousFlags & 1) !== 0,
                computerDisabled: (previousFlags & 2) !== 0,
                changed: false
              }, directoryRevision: current.runtimeState.directoryRevision },
              changed: false
            };
          }
          const now = ctx.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          gpo.attributes.flags = integerValue(nextFlags);
          gpo.modifiedAt = now;
          gpo.usnChanged = ++allocator.value;
          const metadataKey = gpo.id + ':flags';
          const previousMetadata = writer.replica.attributeReplicationMetadata[metadataKey];
          writer.replica.attributeReplicationMetadata[metadataKey] = {
            objectId: gpo.id,
            attributeName: 'flags',
            version: (previousMetadata?.version || 0) + 1,
            originatingChangeTime: now,
            originatingInvocationId: writer.replica.invocationId,
            originatingUsn: allocator.value,
            localUsn: allocator.value
          };
          writer.replica.highestCommittedUsn = allocator.value;
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.status.updated', {
            gpoObjectId: gpo.id,
            previousFlags,
            flags: nextFlags,
            userDisabled: statusArguments.userDisabled,
            computerDisabled: statusArguments.computerDisabled
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                flags: nextFlags,
                userDisabled: statusArguments.userDisabled,
                computerDisabled: statusArguments.computerDisabled,
                changed: true
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The GPO status could not be persisted.');
      }
    }

    if (request.operation === 'gpo.copy') {
      const copyArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== copyArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: copyArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED',
            'GPO copying requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const source = writer.replica.objects[copyArguments.sourceGpoObjectId];
          if (!source || source.lifecycle !== 'live'
            || !source.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The source Group Policy Container does not exist.'), changed: false };
          }
          const sourceRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadProperty);
          const sourceControlRead = checkAccess(current, writer.replica, source, DirectoryAccessMask.ReadControl);
          if (!sourceRead.granted || !sourceControlRead.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Copying a GPO requires Read Property and Read Control on the source Group Policy Container.',
              { readProperty: sourceRead.result, readControl: sourceControlRead.result }), changed: false };
          }
          const sourceFunctionalityVersion = source.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          const sourceFlags = source.attributes.flags?.find(value => value.type === 'integer')?.value;
          const sourceDescriptor = source.securityDescriptorId
            ? writer.replica.securityDescriptors[source.securityDescriptorId] : undefined;
          if (sourceFunctionalityVersion !== 2 || typeof sourceFlags !== 'number'
            || !Number.isInteger(sourceFlags) || sourceFlags < 0 || sourceFlags > 0xffffffff
            || !sourceDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO functionality version, flags or Security Descriptor is invalid.'), changed: false };
          }
          const policies = source.parentId ? writer.replica.objects[source.parentId] : undefined;
          if (!policies || policies.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          }
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild,
            'f30e3bc2-9ff0-11d1-b603-0000f80367c1');
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.',
              createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const displayName = copyArguments.displayName.trim();
          if (Object.values(writer.replica.objects).some(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()))) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'A Group Policy Object with this display name already exists.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND',
            'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const sourceGuid = '{' + source.objectGuid.toUpperCase() + '}';
          const sourcePrefix = 'Policies/' + sourceGuid + '/';
          const sourceFiles = Object.entries(sysvol.files)
            .filter(([path]) => path.toLowerCase().startsWith(sourcePrefix.toLowerCase()));
          const gptIni = sourceFiles.find(([path]) => path.toLowerCase() === (sourcePrefix + 'GPT.INI').toLowerCase());
          if (!gptIni) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
            'The source GPO has no GPT.INI file in the active SYSVOL Replica.'), changed: false };
          const sourceVersion = source.attributes.versionNumber?.find(value => value.type === 'integer')?.value;
          if (typeof sourceVersion !== 'number' || !Number.isInteger(sourceVersion)
            || sourceVersion < 0 || sourceVersion > 0xffffffff) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO versionNumber attribute is missing or invalid.'), changed: false };
          }
          if (typeof gptIni[1].contentBase64 !== 'string') {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPT.INI content is missing.'), changed: false };
          }
          const gptBytes = decodeBase64Bytes(gptIni[1].contentBase64);
          const gptText = gptBytes ? new TextDecoder().decode(gptBytes) : '';
          const gptMatch = /^\[General\]\r?\nVersion=(\d+)\r?\n?$/.exec(gptText);
          if (!gptMatch || Number(gptMatch[1]) !== sourceVersion) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPC versionNumber and GPT.INI Version do not match.'), changed: false };
          }
          let totalBytes = 0;
          const copiedFiles: Array<{ relativePath: string; contentBase64: string; version: number }> = [];
          const seenRelativePaths = new Set<string>();
          for (const [path, file] of sourceFiles) {
            const relativePath = path.slice(sourcePrefix.length);
            const normalizedPath = relativePath.toLowerCase();
            if (!relativePath || relativePath.split('/').some(segment =>
              !segment || segment === '.' || segment === '..' || segment.includes('\\'))
              || seenRelativePaths.has(normalizedPath)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains an unsafe or duplicate case-insensitive relative path.'), changed: false };
            }
            seenRelativePaths.add(normalizedPath);
            if (typeof file.contentBase64 !== 'string' || typeof file.version !== 'number'
              || !Number.isInteger(file.version) || file.version < 0) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source SYSVOL file tree contains missing content or invalid file metadata.'), changed: false };
            }
            const bytes = decodeBase64Bytes(file.contentBase64);
            if (!bytes) return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source SYSVOL file tree contains non-canonical Base64 content.'), changed: false };
            if ((normalizedPath === 'user/registry.pol' || normalizedPath === 'machine/registry.pol')
              && !isValidRegistryPolicyFile(bytes)) {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
                'The source GPO contains a Registry.pol file that does not conform to MS-GPREG.'), changed: false };
            }
            totalBytes += bytes.length;
            if (totalBytes > 20_000_000 || copiedFiles.length >= 2048) {
              return { value: failure('DIRECTORY_NOT_SUPPORTED',
                'The source GPO exceeds the supported copy limits (20 MB / 2048 files).'), changed: false };
            }
            copiedFiles.push({
              relativePath,
              contentBase64: relativePath.toLowerCase() === 'gpt.ini'
                ? encodeBase64('[General]\r\nVersion=0\r\n') : file.contentBase64,
              version: relativePath.toLowerCase() === 'gpt.ini' ? 0 : file.version
            });
          }
          if (!copiedFiles.some(file => file.relativePath.toLowerCase() === 'gpt.ini')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The source GPO file tree does not contain a valid GPT.INI entry.'), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const destinationPrefix = 'Policies/' + guidWithBraces + '/';
          const guidCollision = Object.values(writer.replica.objects).some(object =>
            object.objectGuid.toLowerCase() === guid)
            || Object.keys(sysvol.files).some(path => path.toLowerCase().startsWith(destinationPrefix.toLowerCase()));
          if (guidCollision) {
            return { value: failure('DIRECTORY_OBJECT_EXISTS',
              'The generated GPO identifier already exists in the Directory or SYSVOL.'), changed: false };
          }
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const now = ctx.now();
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const copiedAttributes: DirectoryObjectRecord['attributes'] = {
            displayName: stringValue(displayName),
            gPCFileSysPath: stringValue(domainPath),
            versionNumber: integerValue(0),
            gPCFunctionalityVersion: integerValue(2),
            flags: integerValue(sourceFlags)
          };
          for (const attribute of ['description', 'gPCUserExtensionNames', 'gPCMachineExtensionNames'] as const) {
            const values = source.attributes[attribute];
            if (values) copiedAttributes[attribute] = structuredClone(values);
          }
          const copied = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, now,
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, copiedAttributes,
            { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          const targetDescriptor = copied.securityDescriptorId
            ? writer.replica.securityDescriptors[copied.securityDescriptorId] : undefined;
          if (!targetDescriptor) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION',
              'The newly created GPO has no Security Descriptor.'), changed: false };
          }
          writer.replica.securityDescriptors[targetDescriptor.id] = {
            ...structuredClone(sourceDescriptor),
            id: targetDescriptor.id,
            revision: 1,
            sacl: canReadSacl() ? structuredClone(sourceDescriptor.sacl) : []
          };
          for (const [attribute, values] of Object.entries(copiedAttributes)) {
            const metadataKey = copied.id + ':' + attribute.toLowerCase();
            writer.replica.attributeReplicationMetadata[metadataKey] = {
              objectId: copied.id,
              attributeName: attribute,
              version: 1,
              originatingChangeTime: now,
              originatingInvocationId: writer.replica.invocationId,
              originatingUsn: copied.usnChanged,
              localUsn: copied.usnChanged
            };
          }
          const copiedPaths: string[] = [];
          for (const file of copiedFiles) {
            const path = sourcePrefix.replace(sourceGuid, guidWithBraces) + file.relativePath;
            sysvol.files[path] = {
              path,
              contentBase64: file.contentBase64,
              version: file.version,
              modifiedAt: now
            };
            copiedPaths.push(path);
          }
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.copied', {
            sourceGpoObjectId: source.id,
            gpoObjectId: copied.id,
            sourceObjectGuid: source.objectGuid,
            objectGuid: copied.objectGuid,
            displayName,
            copiedSysvolPaths: copiedPaths,
            copiedLinkCount: 0,
            versionNumber: 0,
            flags: copied.attributes.flags?.[0]?.value ?? 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                sourceGpoObjectId: source.id,
                object: copied,
                copiedSysvolPaths: copiedPaths,
                copiedLinkCount: 0,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED',
          cause instanceof Error ? cause.message : 'The Group Policy Object could not be copied.');
      }
    }

    if (request.operation === 'gpo.delete') {
      const deleteArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== deleteArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: deleteArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO deletion requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const gpo = writer.replica.objects[deleteArguments.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist.'), changed: false };
          }
          if (isProtectedDirectoryObject(gpo)) {
            return { value: failure('DIRECTORY_OBJECT_PROTECTED', 'The selected Group Policy Container is protected from deletion.'), changed: false };
          }
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const gpoParent = gpo.parentId ? writer.replica.objects[gpo.parentId] : undefined;
          const deleteObjectPermission = checkAccess(current, writer.replica, gpo, DirectoryAccessMask.Delete);
          const deleteChildPermission = gpoParent
            ? checkAccess(current, writer.replica, gpoParent, DirectoryAccessMask.DeleteChild,
              'f30e3bc2-9ff0-11d1-b603-0000f80367c1')
            : { granted: false };
          if (!deleteObjectPermission.granted && !deleteChildPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED',
              'Deleting a GPO requires Delete on the Group Policy Container or Delete Child for groupPolicyContainer on its parent.',
              { deleteObject: deleteObjectPermission.result, deleteChild: deleteChildPermission.result }), changed: false };
          }
          const relatedLinks = Object.values(writer.replica.linkedValues)
            .filter(link => link.kind === 'gpo-link' && link.targetObjectId === gpo.id);
          for (const link of relatedLinks) {
            const scope = writer.replica.objects[link.sourceObjectId];
            if (!scope || scope.lifecycle !== 'live') {
              return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'A GPO link references a missing or deleted scope; deletion was aborted.'), changed: false };
            }
            const path = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
            const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty, undefined, path);
            if (!permission.granted) {
              return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'Removing this GPO requires Write Property permission on gPLink at every linked scope.', {
                scopeObjectId: scope.id,
                accessCheck: permission.result
              }), changed: false };
            }
          }
          const guidWithBraces = '{' + gpo.objectGuid.toUpperCase() + '}';
          const prefix = 'Policies/' + guidWithBraces + '/';
          const ownedPaths = Object.keys(sysvol.files).filter(path => path.toLowerCase().startsWith(prefix.toLowerCase()));
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const now = ctx.now();
          const partition = current.runtimeState.directoryPartitions[gpo.partitionId];
          if (!partition || !gpoParent) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The GPO Naming Context or parent object is unavailable.'), changed: false };
          }
          const recycleBinEnabled = isRecycleBinEnabled(current, writer.dc.id, callerDomain.forestId);
          const tombstone = transformDirectoryObjectToTombstone(
            writer.replica, partition, callerDomain.domainSid, gpo, gpoParent, allocator, now, recycleBinEnabled
          );
          if (!tombstone.ok) {
            return { value: failure('DIRECTORY_REPLICA_UNAVAILABLE', tombstone.message), changed: false };
          }
          for (const path of ownedPaths) delete sysvol.files[path];
          if (ownedPaths.length) sysvol.version += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, now, 'directory.gpo.deleted', {
            gpoObjectId: gpo.id,
            objectGuid: gpo.objectGuid,
            displayName: gpo.attributes.displayName?.find(value => value.type === 'string')?.value || gpo.rdnValue,
            removedLinkIds: relatedLinks.map(link => link.id),
            removedSysvolPaths: ownedPaths,
            sysvolReplicaVersion: sysvol.version
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: {
                gpoObjectId: gpo.id,
                removedLinkCount: relatedLinks.length,
                removedSysvolFileCount: ownedPaths.length,
                sysvolReplicaVersion: sysvol.version
              },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be deleted.');
      }
    }

    if (request.operation === 'gpo.create') {
      const createArguments = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== createArguments.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: createArguments.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO creation requires an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const displayName = createArguments.displayName.trim();
          const sysvol = current.runtimeState.sysvolReplicas[writer.dc.id];
          if (!sysvol) return { value: failure('DIRECTORY_NOT_FOUND', 'The active Domain Controller has no SYSVOL Replica.'), changed: false };
          const policies = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live' && object.rdnValue.toLowerCase() === 'policies'
            && !!object.parentId && writer.replica.objects[object.parentId]?.rdnValue.toLowerCase() === 'system');
          if (!policies) return { value: failure('DIRECTORY_NOT_FOUND', 'The domain Policies container does not exist.'), changed: false };
          const existing = Object.values(writer.replica.objects).find(object =>
            object.lifecycle === 'live'
            && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')
            && object.attributes.displayName?.some(value => value.type === 'string'
              && value.value.toLowerCase() === displayName.toLowerCase()));
          if (existing) return { value: failure('DIRECTORY_OBJECT_EXISTS', 'A Group Policy Object with this display name already exists.'), changed: false };
          const classGuid = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1';
          const createPermission = checkAccess(current, writer.replica, policies, DirectoryAccessMask.CreateChild, classGuid);
          if (!createPermission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Create Child permission for groupPolicyContainer objects in the Policies container.', createPermission.result as unknown as Record<string, unknown>), changed: false };
          }
          const guid = crypto.randomUUID().toLowerCase();
          const guidWithBraces = '{' + guid.toUpperCase() + '}';
          const domainPath = '\\\\' + callerDomain.dnsName + '\\SYSVOL\\' + callerDomain.dnsName
            + '\\Policies\\' + guidWithBraces;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const object = addObject(writer.replica, writer.replica.partitionId, callerDomain.domainSid, ctx.now(),
            allocator, ['top', 'groupPolicyContainer'], 'CN', guidWithBraces, policies, {
              displayName: stringValue(displayName),
              gPCFileSysPath: stringValue(domainPath),
              versionNumber: integerValue(0),
              gPCFunctionalityVersion: integerValue(2),
              flags: integerValue(0)
            }, { objectGuid: guid, ownerSid: authContext?.principalSid || callerDomain.domainSid + '-512' });
          addDefaultGpoApplyAce(writer.replica, object);
          const relativePath = 'Policies/' + guidWithBraces + '/GPT.INI';
          sysvol.files[relativePath] = {
            path: relativePath,
            contentBase64: encodeBase64('[General]\r\nVersion=0\r\n'),
            version: 0,
            modifiedAt: ctx.now()
          };
          sysvol.version += 1;
          writer.replica.highestCommittedUsn = allocator.value;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), 'directory.gpo.created', {
            gpoObjectId: object.id,
            objectGuid: object.objectGuid,
            displayName,
            sysvolPath: relativePath,
            versionNumber: 0
          }, writer.dc.id);
          return {
            value: {
              ok: true,
              result: { object, sysvolFiles: [sysvol.files[relativePath]], sysvolReplicaVersion: sysvol.version },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The Group Policy Object could not be created.');
      }
    }

    if (request.operation === 'gpo.link.mutate') {
      const argumentsValue = request.arguments;
      try {
        return await ctx.repository.mutateLab<DirectoryEngineResult<unknown>>(labId, current => {
          if (current.runtimeState.directoryRevision !== argumentsValue.expectedRevision) {
            return { value: failure('DIRECTORY_REVISION_CONFLICT', 'The Directory changed since the caller loaded it.', {
              expectedRevision: argumentsValue.expectedRevision,
              actualRevision: current.runtimeState.directoryRevision
            }), changed: false };
          }
          const callerDc = Object.values(current.runtimeState.domainControllers)
            .find(candidate => candidate.machineId === callerMachineId);
          const callerDomain = callerDc ? current.runtimeState.domains[callerDc.domainId] : undefined;
          if (!callerDomain) return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'GPO link writes require an active Domain Controller Runtime.'), changed: false };
          const writer = findDirectoryWriter(current, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!writer.ok) return { value: { ok: false, error: writer.error }, changed: false };
          const scope = writer.replica.objects[argumentsValue.scopeObjectId];
          const gpo = writer.replica.objects[argumentsValue.gpoObjectId];
          if (!scope || scope.lifecycle !== 'live' || !gpo || gpo.lifecycle !== 'live') {
            return { value: failure('DIRECTORY_NOT_FOUND', 'The GPO or target scope does not exist on the active Domain Controller.'), changed: false };
          }
          if (scope.partitionId !== writer.replica.partitionId || gpo.partitionId !== writer.replica.partitionId) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'GPO links must target objects in the same Domain Naming Context.'), changed: false };
          }
          const scopeClasses = scope.objectClasses.map(value => value.toLowerCase());
          if (!scopeClasses.includes('domaindns') && !scopeClasses.includes('organizationalunit')) {
            return { value: failure('DIRECTORY_NOT_SUPPORTED', 'GPO links currently support Domain and OU scopes. AD Sites are not implemented yet.'), changed: false };
          }
          if (!gpo.objectClasses.some(value => value.toLowerCase() === 'grouppolicycontainer')) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The target object is not a Group Policy Container.'), changed: false };
          }
          const gPLinkObjectTypePath = getDirectoryAttributeObjectTypePath(scope, 'gPLink');
          if (!gPLinkObjectTypePath.length) {
            return { value: failure('DIRECTORY_SCHEMA_VIOLATION', 'The gPLink attribute is missing from the supported Directory Schema catalog.'), changed: false };
          }
          const permission = checkAccess(current, writer.replica, scope, DirectoryAccessMask.WriteProperty,
            undefined, gPLinkObjectTypePath);
          if (!permission.granted) {
            return { value: failure('DIRECTORY_NOT_AUTHORIZED', 'The authenticated principal lacks Write Property permission on the gPLink attribute of the target scope.', permission.result as unknown as Record<string, unknown>), changed: false };
          }
          const action = argumentsValue.action;
          const plan = prepareGpoLinkChange(writer.replica.linkedValues, scope.id, gpo.id, action, argumentsValue.order);
          if (!plan.ok) return { value: { ok: false, error: plan.error }, changed: false };
          const { links, existing, requestedOrder } = plan;
          const allocator = { value: Math.max(0, ...Object.values(current.runtimeState.directoryReplicas)
            .filter(replica => replica.domainControllerId === writer.dc.id)
            .map(replica => replica.highestCommittedUsn)) };
          const originalOptions = existing?.options || 0;
          const originalOrders = new Map(links.map(link => [link.id, link.order || 1]));
          if (action === 'unlink') {
            tombstoneLinkedValue(writer.replica, existing!.id, allocator, ctx.now());
            links.splice(links.findIndex(link => link.id === existing!.id), 1);
          } else if (action === 'link') {
            const flags = (argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0);
            addLinkedValue(writer.replica, writer.replica.partitionId, writer.replica.invocationId, allocator,
              scope.id, gpo.id, 'gpo-link', { order: requestedOrder, flags }, ctx.now());
            const created = Object.values(writer.replica.linkedValues).find(link =>
              link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id)!;
            links.splice(requestedOrder - 1, 0, created);
          } else {
            const flags = ((argumentsValue.enabled ?? ((existing!.options || 0) & 1) === 0) ? 0 : 1)
              | ((argumentsValue.enforced ?? ((existing!.options || 0) & 2) !== 0) ? 2 : 0);
            existing!.options = flags;
            const oldIndex = links.findIndex(link => link.id === existing!.id);
            links.splice(oldIndex, 1);
            links.splice(requestedOrder - 1, 0, existing!);
          }
          for (let index = 0; index < links.length; index += 1) {
            const link = links[index];
            const order = index + 1;
            const flags = link.options || 0;
            const isNewLink = action === 'link' && link.targetObjectId === gpo.id;
            const optionsChanged = link.id === existing?.id && action === 'update' && originalOptions !== flags;
            const changed = !isNewLink && (originalOrders.get(link.id) !== order || optionsChanged);
            if (changed) {
              link.order = order;
              link.version += 1;
              link.originatingChangeTime = ctx.now();
              link.originatingInvocationId = writer.replica.invocationId;
              link.originatingUsn = ++allocator.value;
              link.localUsn = link.originatingUsn;
            }
            // Options are encoded as bit 0 = disabled and bit 1 = enforced.
            link.options = flags;
          }
          writer.replica.highestCommittedUsn = Math.max(writer.replica.highestCommittedUsn, allocator.value);
          writer.replica.revision += 1;
          synchronizeDirectoryUsn(current, writer.dc.id, allocator);
          current.runtimeState.directoryRevision += 1;
          current.metadata.runtimeRevision += 1;
          const eventType = action === 'link' ? 'directory.gpo.linked'
            : action === 'unlink' ? 'directory.gpo.unlinked' : 'directory.gpo.link.updated';
          appendDirectoryEvent(current, callerMachineId, correlationId, ctx.now(), eventType, {
            scopeObjectId: scope.id,
            gpoObjectId: gpo.id,
            action,
            order: action === 'unlink' ? null : requestedOrder,
            options: action === 'unlink' ? null : (action === 'link'
              ? ((argumentsValue.enabled === false ? 1 : 0) | (argumentsValue.enforced === true ? 2 : 0))
              : (existing!.options || 0))
          }, writer.dc.id);
          const resultLink = Object.values(writer.replica.linkedValues).find(link =>
            link.kind === 'gpo-link' && link.sourceObjectId === scope.id && link.targetObjectId === gpo.id);
          return {
            value: {
              ok: true,
              result: { action, scopeObjectId: scope.id, gpoObjectId: gpo.id, link: resultLink || null },
              directoryRevision: current.runtimeState.directoryRevision
            },
            changed: true
          };
        });
      } catch (cause) {
        return failure('DIRECTORY_PERSISTENCE_FAILED', cause instanceof Error ? cause.message : 'The GPO link mutation could not be persisted.');
      }
    }

  return null;
}

export async function executeGpoRead(
  ctx: DirectoryExecutionContext,
  lab: LabRecord,
  request: DirectoryEngineRequest
): Promise<DirectoryEngineResult<unknown> | null> {
  const { labId, callerMachineId, runtimeId, correlationId, authContext } = ctx;
  const { checkAccess, projectReadableObject } = createDirectoryAccessHelpers(ctx);
  switch (request.operation) {
        case 'gpo.gpt.read': {
          const args = request.arguments;
          const callerDc = Object.values(lab.runtimeState.domainControllers).find(candidate =>
            candidate.machineId === callerMachineId && candidate.promotionState === 'active' && candidate.ntdsServiceState === 'running');
          if (!callerDc) return failure('DIRECTORY_NOT_AUTHORIZED', 'GPO policy reads require an active Domain Controller Runtime.');
          const callerDomain = lab.runtimeState.domains[callerDc.domainId];
          if (!callerDomain) return failure('DIRECTORY_PARTITION_NOT_FOUND', 'The caller Domain Controller has no active Domain.');
          const reader = findDirectoryReader(lab, callerMachineId, runtimeId, callerDomain.namingContextPartitionId);
          if (!reader.ok) return { ok: false, error: reader.error };
          const gpo = reader.replica.objects[args.gpoObjectId];
          if (!gpo || gpo.lifecycle !== 'live'
            || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
            return failure('DIRECTORY_NOT_FOUND', 'The requested Group Policy Container does not exist on the active Domain Controller.');
          }
          const functionalityVersion = gpo.attributes.gPCFunctionalityVersion?.find(value => value.type === 'integer')?.value;
          if (functionalityVersion !== 2) {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'The GPO functionality version is not 2; Group Policy protocol processing must deny this GPO.');
          }
          const visible = projectReadableObject(lab, reader.replica, gpo);
          if (!visible) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires Read access to the Group Policy Container.');
          }
          const visibleVersion = visible.attributes.versionNumber?.find(value => value.type === 'integer');
          const versionAttribute = gpo.attributes.versionNumber?.find(value => value.type === 'integer');
          const gpcVersion = versionAttribute?.value;
          if (!visibleVersion || typeof gpcVersion !== 'number' || !Number.isInteger(gpcVersion)
            || gpcVersion < 0 || gpcVersion > 0xffffffff || visibleVersion.value !== gpcVersion) {
            return failure('DIRECTORY_NOT_AUTHORIZED', 'Reading GPO policy data requires permission to read the GPC versionNumber attribute.');
          }
          const sysvol = lab.runtimeState.sysvolReplicas[reader.dc.id];
          if (!sysvol) return failure('DIRECTORY_REPLICA_UNAVAILABLE', 'The active Domain Controller has no SYSVOL Replica.');
          const guid = gpo.objectGuid.toUpperCase();
          const prefix = 'Policies/{' + guid + '}/';
          const gptIniPath = prefix + 'GPT.INI';
          const gptIniFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === gptIniPath.toLowerCase());
          if (gptIniFiles.length !== 1 || gptIniFiles[0].contentRef || typeof gptIniFiles[0].contentBase64 !== 'string') {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO GPT.INI file is missing, duplicated or unavailable for reading.');
          }
          const gptIniContent = decodeBase64Utf8(gptIniFiles[0].contentBase64);
          const iniMatch = gptIniContent?.match(/^\[General\]\r?\nVersion=(\d+)\r?\n?$/);
          const gptIniVersion = iniMatch ? Number(iniMatch[1]) : NaN;
          if (!Number.isSafeInteger(gptIniVersion) || gptIniVersion !== gpcVersion || gptIniFiles[0].version !== gpcVersion) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'GPC versionNumber and SYSVOL GPT.INI are inconsistent; policy data cannot be read safely.');
          }
          const policyPath = prefix + (args.category === 'user' ? 'User' : 'Machine') + '/Registry.pol';
          const policyFiles = Object.values(sysvol.files).filter(file => file.path.toLowerCase() === policyPath.toLowerCase());
          if (policyFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate Registry.pol paths with different casing.');
          }
          const policyFile = policyFiles[0];
          if (policyFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The Registry.pol content is stored in an external content reference that this Host cannot materialize.');
          }
          if (policyFile) {
            const policyBytes = typeof policyFile.contentBase64 === 'string'
              ? decodeBase64Bytes(policyFile.contentBase64) : null;
            if (!policyBytes) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol content is missing or is not canonical Base64.');
            }
            if (!isValidRegistryPolicyFile(policyBytes)) {
              return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO Registry.pol file does not conform to the MS-GPREG version 1 message syntax.');
            }
          }
          const policyEntries = policyFile && typeof policyFile.contentBase64 === 'string'
            ? decodeRegistryPolicyBase64(policyFile.contentBase64) : [];
          const securityTemplatePath = prefix + 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf';
          const securityTemplateFiles = args.category === 'computer'
            ? Object.values(sysvol.files).filter(file => file.path.toLowerCase() === securityTemplatePath.toLowerCase()) : [];
          if (securityTemplateFiles.length > 1) {
            return failure('DIRECTORY_SCHEMA_VIOLATION', 'The GPO contains duplicate GptTmpl.inf paths with different casing.');
          }
          const securityTemplateFile = securityTemplateFiles[0];
          if (securityTemplateFile?.contentRef) {
            return failure('DIRECTORY_NOT_SUPPORTED', 'The GptTmpl.inf content is stored in an external content reference that this Host cannot materialize.');
          }
          const securityTemplateEntries = securityTemplateFile
            ? typeof securityTemplateFile.contentBase64 === 'string'
              ? decodeSecurityTemplateBase64(securityTemplateFile.contentBase64)
              : (() => { throw new Error('GptTmpl.inf content is missing or is not canonical Base64.'); })()
            : [];
          return {
            ok: true,
            result: {
              object: visible,
              domainControllerId: reader.dc.id,
              category: args.category,
              path: policyFile?.path || policyPath,
              exists: !!policyFile,
              contentBase64: policyFile?.contentBase64 ?? null,
              policyEntries,
              securityTemplatePath: securityTemplateFile?.path || securityTemplatePath,
              securityTemplateExists: !!securityTemplateFile,
              securityTemplateEntries,
              securityTemplateFileVersion: securityTemplateFile?.version ?? null,
              fileVersion: policyFile?.version ?? null,
              modifiedAt: policyFile?.modifiedAt ?? null,
              gpcVersion,
              gptIniVersion,
              gptIniPath,
              sysvolReplicaVersion: sysvol.version
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.process': {
          const args = request.arguments;
          // Reuse the authoritative target-token, scope, inheritance and ACL evaluation.
          const effective = await executeGpoRead(
            { ...ctx, correlationId: correlationId + ':effective' },
            lab,
            { operation: 'gpo.effective', arguments: { targetObjectId: args.targetObjectId, category: args.category, domainControllerId: args.domainControllerId } }
          );
          if (!effective) return failure('DIRECTORY_NOT_SUPPORTED', 'gpo.effective failed.');
          if (!effective.ok) return effective;
          const effectiveResult = effective.result as {
            targetObjectId: string;
            targetDomainControllerId: string;
            category: 'user' | 'computer';
            scopeChain: Array<{ objectId: string }>;
            appliedGpos: Array<{ gpoObject: DirectoryObjectRecord; applicationOrder: number; scopeObjectId: string; linkOrder: number; enforced: boolean }>;
            ignoredGpos: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }>;
          };
          const policyDc = lab.runtimeState.domainControllers[effectiveResult.targetDomainControllerId];
          const policyDcFacts = policyDc
            ? lab.runtimeState.machineCapabilities[policyDc.machineId] : undefined;
          if (!policyDc || policyDc.promotionState !== 'active'
            || policyDc.ntdsServiceState !== 'running' || !policyDcFacts) {
            return failure('DIRECTORY_DC_SOURCE_UNAVAILABLE',
              'The Domain Controller selected for Group Policy processing is unavailable.');
          }
          const policyRuntimeId = policyDcFacts.runtimeId;
          const policySources: Array<{
            gpoObjectId: string;
            displayName: string;
            applicationOrder: number;
            enforced: boolean;
            scopeOrder: number;
            linkOrder: number;
            entries: ReturnType<typeof decodeRegistryPolicyBase64>;
            securityEntries: ReturnType<typeof decodeSecurityTemplateBase64>;
          }> = [];
          // The Group Policy client may be a domain member, not a DC. GPO
          // scope and security filtering were already evaluated against the
          // target token above; fetch GPT data from the selected DC replica.
          for (const applied of effectiveResult.appliedGpos) {
            const read = await executeGpoRead(
              { ...ctx, callerMachineId: policyDc.machineId, runtimeId: policyRuntimeId, correlationId: correlationId + ':gpt:' + applied.gpoObject.id, authContext: undefined },
              lab,
              { operation: 'gpo.gpt.read', arguments: { gpoObjectId: applied.gpoObject.id, category: args.category } }
            );
            if (!read) return failure('DIRECTORY_NOT_SUPPORTED', 'gpo.gpt.read failed.');
            if (!read.ok) return read;
            const gpt = read.result as {
              exists: boolean; contentBase64: string | null; domainControllerId: string;
              securityTemplateEntries?: ReturnType<typeof decodeSecurityTemplateBase64>;
            };
            if (gpt.domainControllerId !== effectiveResult.targetDomainControllerId) {
              return failure('DIRECTORY_REPLICA_UNAVAILABLE',
                'The GPO scope result and SYSVOL policy data were read from different Domain Controller replicas.');
            }
            const displayName = applied.gpoObject.attributes.displayName?.find(value => value.type === 'string')?.value
              || applied.gpoObject.objectGuid;
            policySources.push({
              gpoObjectId: applied.gpoObject.id,
              displayName,
              applicationOrder: applied.applicationOrder,
              enforced: applied.enforced,
              scopeOrder: effectiveResult.scopeChain.findIndex(scope => scope.objectId === applied.scopeObjectId),
              linkOrder: applied.linkOrder,
              entries: gpt.exists && gpt.contentBase64 ? decodeRegistryPolicyBase64(gpt.contentBase64) : [],
              securityEntries: gpt.securityTemplateEntries || []
            });
          }
          const merged = mergeRegistryPolicyEntries(policySources);
          const resultantSecurityTemplate = mergeSecurityTemplateEntries(policySources.map(source => ({
            gpoObjectId: source.gpoObjectId, displayName: source.displayName,
            applicationOrder: source.applicationOrder, enforced: source.enforced,
            scopeOrder: source.scopeOrder, linkOrder: source.linkOrder,
            entries: source.securityEntries
          })));
          return {
            ok: true,
            result: {
              targetObjectId: effectiveResult.targetObjectId,
              targetDomainControllerId: effectiveResult.targetDomainControllerId,
              category: effectiveResult.category,
              appliedGpos: policySources.map(({ entries, securityEntries, ...source }) => ({
                ...source,
                registryPolicyEntryCount: entries.length
              })),
              ignoredGpos: effectiveResult.ignoredGpos,
              resultantPolicy: merged.values,
              resultantSecurityTemplate,
              deletedValues: merged.deletedValues,
              unsupportedDirectives: merged.unsupportedDirectives
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.effective': {
          const target = Object.values(lab.runtimeState.directoryReplicas)
            .filter(replica => request.arguments.domainControllerId
              ? replica.domainControllerId === request.arguments.domainControllerId
              : (!authContext || replica.domainControllerId === authContext.domainControllerId))
            .flatMap(replica => Object.values(replica.objects).map(object => ({ replica, object })))
            .find(entry => entry.object.id === request.arguments.targetObjectId);
          if (!target || target.object.lifecycle !== 'live') {
            return failure('DIRECTORY_NOT_FOUND', 'The Group Policy target object does not exist.');
          }
          const targetClasses = target.object.objectClasses.map(name => name.toLowerCase());
          const isComputer = targetClasses.includes('computer');
          const isUser = targetClasses.includes('user') && !isComputer;
          if ((request.arguments.category === 'computer' && !isComputer)
            || (request.arguments.category === 'user' && !isUser)) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The requested policy category does not match the target object class.');
          }
          if (lab.runtimeState.directoryPartitions[target.replica.partitionId]?.kind !== 'domain') {
            return failure('DIRECTORY_NOT_SUPPORTED',
              'Group Policy scope resolution is currently supported for domain naming contexts only.');
          }
          const scopes: typeof target.object[] = [];
          const visited = new Set<string>([target.object.id]);
          let parentId = target.object.parentId;
          while (parentId) {
            if (visited.has(parentId)) return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain contains a cycle.');
            visited.add(parentId);
            const parent = target.replica.objects[parentId];
            if (!parent || parent.lifecycle !== 'live') return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target parent chain references a missing or deleted object.');
            const parentClasses = parent.objectClasses.map(name => name.toLowerCase());
            if (parentClasses.includes('domaindns') || parentClasses.includes('organizationalunit')) {
              scopes.push(parent);
            }
            parentId = parent.parentId;
            if (visited.size > 257) return failure('DIRECTORY_NOT_SUPPORTED',
              'The Group Policy target parent chain exceeds the supported depth limit.');
          }
          scopes.reverse();
          if (!scopes.some(scope => scope.objectClasses.some(name => name.toLowerCase() === 'domaindns'))) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target is not beneath a Domain scope.');
          }
          const targetDomain = Object.values(lab.runtimeState.domains)
            .find(domain => domain.namingContextPartitionId === target.replica.partitionId);
          if (!targetDomain || !target.object.objectSid) {
            return failure('DIRECTORY_SCHEMA_VIOLATION',
              'The Group Policy target must have a valid domain SID and objectSid.');
          }
          // Build the target principal's security token from this DC replica,
          // never from the administrator who happens to be querying GPMC.
          const targetTokenSids = new Set<string>([
            'S-1-1-0',       // Everyone
            'S-1-5-11'       // Authenticated Users
          ]);
          targetTokenSids.add(target.object.objectSid.toUpperCase());
          if (request.arguments.category === 'user') targetTokenSids.add('S-1-5-4'); // Interactive
          const targetMemberships = listObjectMemberOfGroups(
            target.replica, target.object, targetDomain.domainSid, true);
          for (const membership of targetMemberships) {
            const groupType = groupTypeInfo(membership.group);
            if (groupType?.securityEnabled && membership.group.objectSid) {
              targetTokenSids.add(membership.group.objectSid.toUpperCase());
            }
          }
          // Primary-group membership is not represented by a member link.
          // Resolve it explicitly so computer accounts include Domain Computers
          // and users include their configured primary security group.
          const targetPrimaryGroupRid = primaryGroupIdOf(target.object);
          if (targetPrimaryGroupRid != null) {
            const primaryGroup = findPrimaryGroupByRid(
              target.replica, targetDomain.domainSid, targetPrimaryGroupRid);
            // primaryGroupID is validated on write to reference a
            // security-enabled Global Group, so its SID belongs in the token.
            if (primaryGroup?.objectSid) {
              targetTokenSids.add(primaryGroup.objectSid.toUpperCase());
            }
          }
          const targetToken = [...targetTokenSids].sort();
          const effective: Array<{
            gpoObject: DirectoryObjectRecord;
            scopeObject: DirectoryObjectRecord;
            linkOrder: number;
            linkOptions: number;
            enforced: boolean;
            precedence: number;
          }> = [];
          const ignored: Array<{ gpoObjectId: string; scopeObjectId: string; reason: string }> = [];
          for (const scope of scopes) {
            const options = scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0;
            if (typeof options !== 'number' || !Number.isInteger(options) || options < 0 || options > 0xffffffff) {
              return failure('DIRECTORY_SCHEMA_VIOLATION',
                'A Group Policy scope has an invalid gPOptions attribute.');
            }
            if ((options & 1) !== 0) {
              const blockedLinks = effective.filter(entry => !entry.enforced);
              for (const entry of blockedLinks) {
                ignored.push({
                  gpoObjectId: entry.gpoObject.id,
                  scopeObjectId: entry.scopeObject.id,
                  reason: 'blocked-by-inheritance'
                });
              }
              for (let index = effective.length - 1; index >= 0; index -= 1) {
                if (!effective[index].enforced) effective.splice(index, 1);
              }
            }
            const links = Object.values(target.replica.linkedValues)
              .filter(link => link.kind === 'gpo-link' && link.sourceObjectId === scope.id)
              .sort((a, b) => (b.order || 1) - (a.order || 1));
            for (const link of links) {
              const linkOptions = link.options || 0;
              if ((linkOptions & 1) !== 0) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'link-disabled' });
                continue;
              }
              const gpo = target.replica.objects[link.targetObjectId];
              if (!gpo || gpo.lifecycle !== 'live'
                || !gpo.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer')) {
                ignored.push({ gpoObjectId: link.targetObjectId, scopeObjectId: scope.id, reason: 'gpo-unavailable' });
                continue;
              }
              const flags = gpo.attributes.flags?.find(value => value.type === 'integer')?.value ?? 0;
              if (typeof flags !== 'number' || !Number.isInteger(flags) || flags < 0 || flags > 0xffffffff) {
                return failure('DIRECTORY_SCHEMA_VIOLATION', 'A linked GPO has an invalid flags attribute.');
              }
              const categoryDisabled = request.arguments.category === 'user'
                ? (flags & 1) !== 0 : (flags & 2) !== 0;
              if (categoryDisabled) {
                ignored.push({
                  gpoObjectId: gpo.id, scopeObjectId: scope.id,
                  reason: request.arguments.category + '-configuration-disabled'
                });
                continue;
              }
              const functionalityVersion = gpo.attributes.gPCFunctionalityVersion
                ?.find(value => value.type === 'integer')?.value;
              if (functionalityVersion !== 2) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'unsupported-gpo-functionality' });
                continue;
              }
              const descriptor = gpo.securityDescriptorId
                ? target.replica.securityDescriptors[gpo.securityDescriptorId] : undefined;
              if (!descriptor) {
                return failure('DIRECTORY_SCHEMA_VIOLATION',
                  'A linked GPO has no Security Descriptor; security filtering cannot be evaluated safely.');
              }
              // Security filtering goes through the unified directory
              // access entry, so inherited ACEs on the GPO container
              // chain apply exactly as for any other directory check.
              // The target token is built from membership on this
              // replica; it carries no deny-only groups.
              const targetContext = {
                principalSid: target.object.objectSid!,
                tokenSids: targetToken,
                denyOnlySids: [] as string[]
              };
              const readAccess = checkDirectoryObjectAccess(
                target.replica, gpo, targetContext, DirectoryAccessMask.GenericRead);
              if (!readAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-read' });
                continue;
              }
              const applyAccess = checkDirectoryObjectAccess(
                target.replica, gpo, targetContext, DirectoryAccessMask.ControlAccess,
                'edacfd8f-ffb3-11d1-b41d-00a0c968f939');
              if (!applyAccess.granted) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'security-filter-no-apply' });
                continue;
              }
              const visible = projectReadableObject(lab, target.replica, gpo);
              if (!visible) {
                ignored.push({ gpoObjectId: gpo.id, scopeObjectId: scope.id, reason: 'query-principal-cannot-read' });
                continue;
              }
              effective.push({
                gpoObject: visible,
                scopeObject: scope,
                linkOrder: link.order || 1,
                linkOptions,
                enforced: (linkOptions & 2) !== 0,
                precedence: effective.length + 1
              });
            }
          }
          return {
            ok: true,
            result: {
              targetObjectId: target.object.id,
              targetDomainControllerId: target.replica.domainControllerId,
              category: request.arguments.category,
              scopeChain: scopes.map(scope => ({
                objectId: scope.id,
                distinguishedName: scope.distinguishedName,
                objectClass: scope.objectClasses.find(name =>
                  ['domainDNS', 'organizationalUnit'].includes(name)) || 'unknown',
                gPOptions: scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0,
                blockInheritance: ((scope.attributes.gPOptions?.find(value => value.type === 'integer')?.value ?? 0) & 1) !== 0
              })),
              appliedGpos: effective.map((entry, index) => ({
                gpoObject: entry.gpoObject,
                scopeObjectId: entry.scopeObject.id,
                scopeDistinguishedName: entry.scopeObject.distinguishedName,
                linkOrder: entry.linkOrder,
                linkOptions: entry.linkOptions,
                enforced: entry.enforced,
                applicationOrder: index + 1
              })),
              ignoredGpos: ignored
            },
            directoryRevision: lab.runtimeState.directoryRevision
          };
        }
        case 'gpo.list': {
          const replicas = Object.values(lab.runtimeState.directoryReplicas).filter(replica =>
            (!request.arguments.domainControllerId || replica.domainControllerId === request.arguments.domainControllerId)
            && lab.runtimeState.directoryPartitions[replica.partitionId]?.kind === 'domain');
          const inventory = [];
          for (const replica of replicas) {
            const sysvol = lab.runtimeState.sysvolReplicas[replica.domainControllerId];
            const gpcs = Object.values(replica.objects).filter(object =>
              object.lifecycle === 'live' && object.objectClasses.some(name => name.toLowerCase() === 'grouppolicycontainer'));
            for (const object of gpcs) {
              const visible = projectReadableObject(lab, replica, object);
              if (!visible) continue;
              const links = Object.values(replica.linkedValues)
                .filter(link => link.kind === 'gpo-link' && link.targetObjectId === object.id)
                .map(link => {
                  const scope = replica.objects[link.sourceObjectId];
                  const projectedScope = scope ? projectReadableObject(lab, replica, scope) : null;
                  return projectedScope ? {
                    sourceObject: projectedScope,
                    order: link.order || 1,
                    options: link.options || 0,
                    version: link.version
                  } : null;
                }).filter((link): link is NonNullable<typeof link> => link !== null)
                .sort((a, b) => a.order - b.order);
              const guid = object.objectGuid.toUpperCase();
              const prefix = 'Policies/{' + guid + '}/';
              const files = Object.values(sysvol?.files || {}).filter(file =>
                file.path.toLowerCase().startsWith(prefix.toLowerCase()))
                .map(file => ({
                  path: file.path,
                  version: file.version,
                  modifiedAt: file.modifiedAt
                })).sort((a, b) => a.path.localeCompare(b.path));
              inventory.push({
                domainControllerId: replica.domainControllerId,
                partitionId: replica.partitionId,
                object: visible,
                links,
                sysvolFiles: files,
                sysvolReplicaVersion: sysvol?.version ?? null
              });
            }
          }
          return { ok: true, result: inventory, directoryRevision: lab.runtimeState.directoryRevision };
        }
    default:
      return null;
  }
}
