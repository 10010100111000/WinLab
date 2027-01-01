import type { LabPackageSpec } from '../schema';
import { WINDOWS_USERS_GROUPS_LAB } from './windows-users-groups';
import { WINDOWS_SID_LAB } from './windows-sid';
import { WINDOWS_FILESYSTEM_LAB } from './windows-filesystem';
import { WINDOWS_ACCESS_LAB } from './windows-access';
import { WINDOWS_PROCESSES_LAB } from './windows-processes';
import { WINDOWS_UAC_LAB } from './windows-uac';
import { WINDOWS_SERVICES_LAB } from './windows-services';
import { WINDOWS_REGISTRY_LAB } from './windows-registry';
import { WINDOWS_SCHEDULED_TASKS_LAB } from './windows-scheduled-tasks';
import { WINDOWS_ENVIRONMENT_LAB } from './windows-environment';
import { WINDOWS_SYSTEM_INFO_LAB } from './windows-system-info';
import { WINDOWS_TOKEN_LAB } from './windows-token';
import { WINDOWS_PRIVILEGES_LAB } from './windows-privileges';
import { WINDOWS_SECURITY_DESCRIPTOR_LAB } from './windows-security-descriptor';
import { WINDOWS_DACL_LAB } from './windows-dacl';
import { WINDOWS_SACL_LAB } from './windows-sacl';
import { WINDOWS_INHERITANCE_LAB } from './windows-inheritance';
import { WINDOWS_MIC_LAB } from './windows-mic';
import { WINDOWS_SAM_LAB } from './windows-sam';
import { WINDOWS_LSA_LAB } from './windows-lsa';
import { WINDOWS_LOGON_TYPES_LAB } from './windows-logon-types';
import { WINDOWS_LOGON_SESSION_LAB } from './windows-logon-session';
import { WINDOWS_IMPERSONATION_LAB } from './windows-impersonation';
import { WINDOWS_NETWORK_LAB } from './windows-network';
import { WINDOWS_SMB_LAB } from './windows-smb';
import { WINDOWS_SHARE_NTFS_LAB } from './windows-share-ntfs';
import { WINDOWS_RPC_LAB } from './windows-rpc';
import { WINDOWS_RDP_LAB } from './windows-rdp';
import { WINDOWS_WINRM_LAB } from './windows-winrm';

/**
 * Lab preset registry. The URL selects a lab with ?lab=<id>;
 * unknown or missing ids fall back to the default (Lab 01).
 * Machine config and check rules live in the TS preset; lesson text
 * lives in docs/labs/*.md and is rendered to HTML at build time.
 */
export const LAB_PRESETS: readonly LabPackageSpec[] = [
  WINDOWS_USERS_GROUPS_LAB,
  WINDOWS_SID_LAB,
  WINDOWS_FILESYSTEM_LAB,
  WINDOWS_ACCESS_LAB,
  WINDOWS_PROCESSES_LAB,
  WINDOWS_UAC_LAB,
  WINDOWS_SERVICES_LAB,
  WINDOWS_REGISTRY_LAB,
  WINDOWS_SCHEDULED_TASKS_LAB,
  WINDOWS_ENVIRONMENT_LAB,
  WINDOWS_SYSTEM_INFO_LAB,
  WINDOWS_TOKEN_LAB,
  WINDOWS_PRIVILEGES_LAB,
  WINDOWS_SECURITY_DESCRIPTOR_LAB,
  WINDOWS_DACL_LAB,
  WINDOWS_SACL_LAB,
  WINDOWS_INHERITANCE_LAB,
  WINDOWS_MIC_LAB,
  WINDOWS_SAM_LAB,
  WINDOWS_LSA_LAB,
  WINDOWS_LOGON_TYPES_LAB,
  WINDOWS_LOGON_SESSION_LAB,
  WINDOWS_IMPERSONATION_LAB,
  WINDOWS_NETWORK_LAB,
  WINDOWS_SMB_LAB,
  WINDOWS_SHARE_NTFS_LAB,
  WINDOWS_RPC_LAB,
  WINDOWS_RDP_LAB,
  WINDOWS_WINRM_LAB
];

export const DEFAULT_LAB_PRESET: LabPackageSpec = WINDOWS_USERS_GROUPS_LAB;

export function resolveLabPreset(id: string | null | undefined): LabPackageSpec {
  if (!id) return DEFAULT_LAB_PRESET;
  return LAB_PRESETS.find(spec => spec.id === id) || DEFAULT_LAB_PRESET;
}

export function labPresetIdFromUrl(search: string): string | null {
  try {
    return new URLSearchParams(search).get('lab');
  } catch {
    return null;
  }
}
