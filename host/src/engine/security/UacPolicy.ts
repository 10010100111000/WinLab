import { RegistryEngine } from '../objects/registry/RegistryEngine';
import { SYSTEM } from '../objects/registry/RegistryAccess';
import type { MachineKernel } from '../machine/MachineKernel';
import type { LogonTokenPolicy } from './LogonTokenFactory';

/**
 * M5 UAC policy authority. The values live where real Windows keeps
 * them — HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
 * (Group Policy writes the same key) — and the host reads them from the
 * machine registry. There is no separate UAC settings store and the
 * guest never decides policy. This is distinct from the M3 SECURITY
 * container, which owns account policy and user rights.
 */
export const UAC_POLICY_KEY =
  'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';

export interface UacPolicyValues {
  EnableLUA: number;
  FilterAdministratorToken: number;
  ConsentPromptBehaviorAdmin: number;
  ConsentPromptBehaviorUser: number;
  PromptOnSecureDesktop: number;
  LocalAccountTokenFilterPolicy: number;
  EnableVirtualization: number;
}

export const UAC_POLICY_DEFAULTS: Readonly<UacPolicyValues> = Object.freeze({
  EnableLUA: 1,
  FilterAdministratorToken: 0,
  ConsentPromptBehaviorAdmin: 5,
  ConsentPromptBehaviorUser: 3,
  PromptOnSecureDesktop: 1,
  LocalAccountTokenFilterPolicy: 0,
  EnableVirtualization: 1
});

export interface UacPolicySnapshot {
  /** Values currently configured in the registry (defaults when absent). */
  configured: UacPolicyValues;
  /**
   * Values in force for this boot. EnableLUA is captured at boot:
   * changing it only takes effect after a restart. Every other value
   * applies immediately (FilterAdministratorToken at the next logon of
   * the built-in Administrator, when its token pair is rebuilt).
   */
  effective: UacPolicyValues;
  rebootRequired: boolean;
  /** The prompt is drawn by the desktop UI; no isolation is claimed. */
  secureDesktopSimulated: true;
}

const boolField = (value: unknown, fallback: number) =>
  typeof value === 'number' && Number.isFinite(value) ? (value === 0 ? 0 : 1) : fallback;
const enumField = (value: unknown, allowed: number[], fallback: number) =>
  typeof value === 'number' && allowed.includes(value) ? value : fallback;

export function sanitizeUacPolicy(raw: Partial<Record<keyof UacPolicyValues, unknown>>): UacPolicyValues {
  const d = UAC_POLICY_DEFAULTS;
  return {
    EnableLUA: boolField(raw.EnableLUA, d.EnableLUA),
    FilterAdministratorToken: boolField(raw.FilterAdministratorToken, d.FilterAdministratorToken),
    ConsentPromptBehaviorAdmin: enumField(raw.ConsentPromptBehaviorAdmin, [0, 1, 2, 3, 4, 5], d.ConsentPromptBehaviorAdmin),
    ConsentPromptBehaviorUser: enumField(raw.ConsentPromptBehaviorUser, [0, 1, 3], d.ConsentPromptBehaviorUser),
    PromptOnSecureDesktop: boolField(raw.PromptOnSecureDesktop, d.PromptOnSecureDesktop),
    LocalAccountTokenFilterPolicy: boolField(raw.LocalAccountTokenFilterPolicy, d.LocalAccountTokenFilterPolicy),
    EnableVirtualization: boolField(raw.EnableVirtualization, d.EnableVirtualization)
  };
}

/** Configured policy straight from the machine registry. Read-only:
 *  defaults are seeded at registry initialization, never written here. */
export function readConfiguredUacPolicy(machine: MachineKernel): UacPolicyValues {
  const registry = new RegistryEngine(machine);
  const caller = { subject: SYSTEM, userSid: null };
  try {
    const raw: Record<string, unknown> = {};
    for (const name of Object.keys(UAC_POLICY_DEFAULTS)) {
      try { raw[name] = registry.getValue(UAC_POLICY_KEY, name, caller)?.data; }
      catch { raw[name] = undefined; }
    }
    return sanitizeUacPolicy(raw);
  } finally { registry.dispose(); }
}

/**
 * Tracks the boot-effective EnableLUA per machine. LabServices captures
 * the snapshot eagerly when a machine appears and drops it when the
 * machine's volatile state is cleared (shutdown), so a registry change
 * made while running reports rebootRequired instead of silently
 * applying, and the next boot picks the configured value up.
 */
export class UacPolicyAuthority {
  private readonly bootEnableLUA = new Map<string, { bootId: number; enableLUA: number }>();

  snapshot(machine: MachineKernel): UacPolicySnapshot {
    const configured = readConfiguredUacPolicy(machine);
    let boot = this.bootEnableLUA.get(machine.id);
    if (!boot || boot.bootId !== machine.bootId) {
      boot = { bootId: machine.bootId, enableLUA: configured.EnableLUA };
      this.bootEnableLUA.set(machine.id, boot);
    }
    const effective = { ...configured, EnableLUA: boot.enableLUA };
    return Object.freeze({
      configured: Object.freeze(configured),
      effective: Object.freeze(effective),
      rebootRequired: configured.EnableLUA !== boot.enableLUA,
      secureDesktopSimulated: true as const
    });
  }

  /** Filtering inputs for LogonTokenFactory, from the effective policy. */
  tokenPolicy(machine: MachineKernel): LogonTokenPolicy {
    const { effective } = this.snapshot(machine);
    return {
      enableLUA: effective.EnableLUA !== 0,
      filterAdministratorToken: effective.FilterAdministratorToken !== 0,
      localAccountTokenFilterPolicy: effective.LocalAccountTokenFilterPolicy !== 0,
      enableVirtualization: effective.EnableVirtualization !== 0
    };
  }

  clear(machineId: string): void {
    this.bootEnableLUA.delete(machineId);
  }
}
