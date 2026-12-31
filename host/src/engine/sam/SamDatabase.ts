import type { LocalSamState } from '../../types';
import { createMachineSid } from './Sid';

// Built-in local groups by OS profile. Windows 11 Pro ships 21; Windows
// Server 2025 ships the same set plus Storage Replica Administrators.
// Sources: iTechtics clean-install enumeration of Windows 11 Pro 26H2
// (21 groups) and Home (14); Microsoft well-known SIDs (S-1-5-32-*) for
// RIDs/descriptions. OpenSSH Users is created by the OpenSSH feature and
// carries a machine-SID RID, not a BUILTIN SID.
interface BuiltinGroupSpec { name: string; rid: number | null; description: string; workstation: boolean; server: boolean }
const BUILTIN_GROUPS: BuiltinGroupSpec[] = [
  { name: 'Access Control Assistance Operators', rid: 579, description: 'Members of this group can remotely query authorization attributes and permissions for resources on this computer.', workstation: true, server: true },
  { name: 'Administrators', rid: 544, description: 'Administrators have complete and unrestricted access to the computer/domain', workstation: true, server: true },
  { name: 'Backup Operators', rid: 551, description: 'Backup Operators can override security restrictions for the sole purpose of backing up or restoring files', workstation: true, server: true },
  { name: 'Cryptographic Operators', rid: 569, description: 'Members are authorized to perform cryptographic operations.', workstation: true, server: true },
  { name: 'Device Owners', rid: 583, description: 'Members of this group can change system-wide settings.', workstation: true, server: true },
  { name: 'Distributed COM Users', rid: 562, description: 'Members are allowed to launch, activate and use Distributed COM objects on this machine.', workstation: true, server: true },
  { name: 'Event Log Readers', rid: 573, description: 'Members of this group can read event logs from local machine', workstation: true, server: true },
  { name: 'Guests', rid: 546, description: 'Guests have the same access as members of the Users group by default, except for the Guest account which is further restricted', workstation: true, server: true },
  { name: 'Hyper-V Administrators', rid: 578, description: 'Members of this group have complete and unrestricted access to all features of Hyper-V', workstation: true, server: true },
  { name: 'IIS_IUSRS', rid: 568, description: 'Built-in group used by Internet Information Services.', workstation: true, server: true },
  { name: 'Network Configuration Operators', rid: 556, description: 'Members in this group can have some administrative privileges to manage configuration of networking features', workstation: true, server: true },
  { name: 'OpenSSH Users', rid: null, description: 'Members of this group may connect to this computer using SSH.', workstation: true, server: true },
  { name: 'Performance Log Users', rid: 559, description: 'Members of this group may schedule logging of performance counters, enable trace providers, and collect event traces both locally and via remote access to this computer', workstation: true, server: true },
  { name: 'Performance Monitor Users', rid: 558, description: 'Members of this group can access performance counter data locally and remotely', workstation: true, server: true },
  { name: 'Power Users', rid: 547, description: 'Power Users are included for backwards compatibility and possess limited administrative powers', workstation: true, server: true },
  { name: 'Remote Desktop Users', rid: 555, description: 'Members in this group are granted the right to logon remotely', workstation: true, server: true },
  { name: 'Remote Management Users', rid: 580, description: 'Members of this group can access WMI resources over management protocols (such as WS-Management via the Windows Remote Management service). This only applies to WMI namespaces that grant access to the user.', workstation: true, server: true },
  { name: 'Replicator', rid: 552, description: 'Supports file replication in a domain', workstation: true, server: true },
  { name: 'Storage Replica Administrators', rid: 582, description: 'Members of this group have complete and unrestricted access to all features of Storage Replica', workstation: false, server: true },
  { name: 'System Managed Accounts Group', rid: 581, description: 'Members of this group are managed by the system.', workstation: true, server: true },
  { name: 'User Mode Hardware Operators', rid: 584, description: 'Members of this group may operate hardware from user mode.', workstation: true, server: true },
  { name: 'Users', rid: 545, description: 'Users are prevented from making accidental or intentional system-wide changes and can run most applications', workstation: true, server: true },
];

export function buildDefaultSam(machineId: string, workstation = false): LocalSamState {
  // Generated once for this installation, persisted with the SAM.
  const machineSid = createMachineSid();
  const adminSid = `${machineSid}-500`;
  const guestSid = `${machineSid}-501`;
  const initialMembers = new Map<number, string[]>([
    [544, [adminSid]], [545, ['S-1-5-4', 'S-1-5-11']], [546, [guestSid]],
    [581, [`${machineSid}-503`]]
  ]);
  return {
    machineSid,
    nextRid: 1002,
    users: Object.fromEntries([
      // Built-in accounts (RID 500/501/503/504). Workstation: all disabled
      // (OOBE creates a separate admin). Server: Administrator enabled.
      { name: 'Administrator', rid: 500, description: 'Built-in account for administering the computer/domain', enabled: !workstation },
      { name: 'Guest', rid: 501, description: 'Built-in account for guest access to the computer/domain', enabled: false },
      { name: 'DefaultAccount', rid: 503, description: 'A user account managed by the system.', enabled: false },
      { name: 'WDAGUtilityAccount', rid: 504, description: 'A user account managed and used by the system for Windows Defender Application Guard scenarios.', enabled: false }
    ].map(u => [u.name.toLowerCase(), {
      id: `sam-user-${machineId}-${u.rid}`,
      name: u.name,
      fullName: u.rid === 501 ? '' : u.name,
      description: u.description,
      sid: `${machineSid}-${u.rid}`,
      enabled: u.enabled,
      passwordNeverExpires: true
    }])),
    groups: Object.fromEntries(
      BUILTIN_GROUPS
        .filter(g => (workstation ? g.workstation : g.server))
        .map(g => {
          const sid = g.rid === null ? `${machineSid}-1001` : `S-1-5-32-${g.rid}`;
          return [g.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), {
            id: `sam-group-${machineId}-${g.rid ?? 1001}`,
            name: g.name,
            description: g.description,
            sid,
            builtIn: true,
            members: g.rid === null ? [] : initialMembers.get(g.rid) ?? []
          }];
        })
    )
  };
}


import type { HiveState } from '../objects/registry/RegistryHive';
import { loadSamFromHive, saveSamToHive } from './SamHive';

/**
 * The sole local account database, persisted inside the SAM hive container
 * of the machine registry state. SAMR (MachineSamEngine) and the HKLM\SAM
 * registry view read this same container; there is no second copy to sync.
 */
export class SamDatabase {
  constructor(
    private readonly hive: HiveState,
    private readonly dirty: () => void,
    private readonly now: () => number
  ) {}
  load(): LocalSamState | null { return loadSamFromHive(this.hive); }
  save(sam: LocalSamState): void {
    saveSamToHive(this.hive, sam, this.now());
    this.dirty();
  }
}
