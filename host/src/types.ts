export type MachinePowerState = 'stopped' | 'starting' | 'running' | 'stopping' | 'error';

export type MachineOwnershipMode = 'legacy-isolated' | 'canonical';

export interface MachineRecord {
  id: string;
  displayName: string;
  osProfileId: string;
  osProfileVersion: string;
  powerState: MachinePowerState;
  ownershipMode: MachineOwnershipMode;
}

export interface LabRecord {
  id: string;
  name: string;
  schemaVersion: 1;
  machines: MachineRecord[];
  activeMachineId: string;
  updatedAt: number;
}
