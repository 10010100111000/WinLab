import { describe, expect, it } from 'vitest';
import { createDefaultLab } from '../storage/LabRepository';
import { LabRecordSchema } from '../storage/lab-schema';
import { applyMachineLifecycle } from './MachineLifecycle';

describe('machine lifecycle transitions', () => {
  it('accepts every phase of a normal reboot without schema errors', () => {
    const lab = createDefaultLab();
    const machineId = Object.keys(lab.runtimeState.machines)[0];
    applyMachineLifecycle(lab, machineId, { machinePowerState: 'running', bootState: 'ready' });
    expect(LabRecordSchema.safeParse(lab).success).toBe(true);
    // Guest restart sequence: stopping/restarting, then starting/booting,
    // then running/ready. Host keeps powerState running through the
    // transition; none of these phases may fail validation.
    for (const event of [
      { machinePowerState: 'stopping', bootState: 'restarting' },
      { machinePowerState: 'starting', bootState: 'booting' },
      { machinePowerState: 'running', bootState: 'ready' }
    ] as const) {
      applyMachineLifecycle(lab, machineId, event);
      const parsed = LabRecordSchema.safeParse(lab);
      expect(parsed.success, JSON.stringify(event)).toBe(true);
    }
  });

  it('accepts a normal shutdown sequence', () => {
    const lab = createDefaultLab();
    const machineId = Object.keys(lab.runtimeState.machines)[0];
    applyMachineLifecycle(lab, machineId, { machinePowerState: 'running', bootState: 'ready' });
    for (const event of [
      { machinePowerState: 'stopping', bootState: 'off' },
      { machinePowerState: 'stopped', bootState: 'off' }
    ] as const) {
      applyMachineLifecycle(lab, machineId, event);
      expect(LabRecordSchema.safeParse(lab).success, JSON.stringify(event)).toBe(true);
    }
  });

  it('still rejects steady-state contradictions', () => {
    for (const [powerState, bootState] of [
      ['stopped', 'ready'],
      ['stopped', 'booting'],
      ['running', 'failed'],
      ['error', 'ready'],
      ['starting', 'ready']
    ] as const) {
      const lab = createDefaultLab();
      const machineId = Object.keys(lab.runtimeState.machines)[0];
      lab.runtimeState.machines[machineId].powerState = powerState;
      lab.runtimeState.machines[machineId].bootState = bootState;
      const parsed = LabRecordSchema.safeParse(lab);
      expect(parsed.success, `${powerState}+${bootState}`).toBe(false);
      if (!parsed.success) {
        expect(parsed.error.issues.some(issue => issue.message.includes('inconsistent'))).toBe(true);
      }
    }
  });
});
