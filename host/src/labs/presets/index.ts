import type { LabPackageSpec } from '../schema';
import { AGDLP_LAB } from './agdlp';
import { FIRST_DOMAIN_LAB } from './first-domain';
import { ADD_SECOND_DC_LAB } from './add-second-dc';

/**
 * Lab preset registry. The URL selects a lab with ?lab=<id>;
 * unknown or missing ids fall back to the default (first-domain,
 * the entry-level promote + join lab). Add new presets here only —
 * App, TaskPanel and LabEvaluator consume spec.tasks generically.
 */
export const LAB_PRESETS: readonly LabPackageSpec[] = [
  FIRST_DOMAIN_LAB,
  AGDLP_LAB,
  ADD_SECOND_DC_LAB
];

export const DEFAULT_LAB_PRESET: LabPackageSpec = FIRST_DOMAIN_LAB;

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
