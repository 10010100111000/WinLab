import type { LabRecord } from '../../types';
import type { RuntimeInspectionSnapshot, RuntimeProviderSnapshot } from '../../storage/snapshot-schema';
import type { CheckRule } from '../../labs/schema';
import type { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';

export interface CheckItemResult {
  label: string;
  passed: boolean;
  detail?: string;
}

export interface CheckEvaluationResult {
  passed: boolean;
  items: CheckItemResult[];
}

export interface EvaluationContext {
  capabilities?: readonly string[];
  lab: LabRecord;
  /** Live inspection for the currently mounted machine, if available. */
  inspectMachine: (machineId: string) => Promise<RuntimeInspectionSnapshot | null>;
  /** Stored snapshot fallback for background (unmounted) machines. */
  getStoredSnapshot: (machineId: string) => Promise<RuntimeProviderSnapshot | null>;
}

const eqIgnoreCase = (a?: string | null, b?: string | null): boolean =>
  String(a ?? '').trim().toLowerCase() === String(b ?? '').trim().toLowerCase();

async function resolveMachineInspection(
  machineId: string,
  ctx: EvaluationContext,
  cache: Map<string, RuntimeInspectionSnapshot | null>
): Promise<RuntimeInspectionSnapshot | null> {
  if (cache.has(machineId)) return cache.get(machineId) ?? null;

  // 1. Try live runtime inspection first (for active mounted machine)
  try {
    const live = await ctx.inspectMachine(machineId);
    if (live) {
      cache.set(machineId, live);
      return live;
    }
  } catch {
    // Fall back to stored snapshot + capabilities
  }

  // 2. Fallback to persisted RuntimeProviderSnapshot + Host machineCapabilities
  const snapshot = await ctx.getStoredSnapshot(machineId);
  const caps = ctx.lab.runtimeState.machineCapabilities[machineId];
  if (!snapshot && !caps) {
    cache.set(machineId, null);
    return null;
  }

  const data = (snapshot?.data ?? {}) as Record<string, unknown>;
  const sys = (data.system ?? {}) as Record<string, unknown>;
  const rawFeatures = (data.features ?? {}) as Record<string, unknown>;
  const featureSet = new Set<string>(caps?.installedRoles ?? []);
  for (const [id, val] of Object.entries(rawFeatures)) {
    if (val === 'Installed' || val === true || (typeof val === 'object' && val !== null && (val as { state?: string }).state === 'Installed')) {
      featureSet.add(id);
    }
  }

  const services: Record<string, string> = {};
  if (caps?.windowsServices) {
    for (const [k, v] of Object.entries(caps.windowsServices)) services[k] = v;
  }
  const rawServices = (data.services ?? {}) as Record<string, unknown>;
  for (const [k, v] of Object.entries(rawServices)) {
    if (typeof v === 'object' && v !== null && 'status' in v) {
      services[k] = String((v as { status: unknown }).status).toLowerCase();
    }
  }

  const fallback: RuntimeInspectionSnapshot = {
    machineId,
    computerName: String(sys.computerName ?? ctx.lab.blueprint.machines[machineId]?.displayName ?? ''),
    pendingComputerName: sys.pendingRename ? String(sys.pendingRename) : undefined,
    domain: sys.domain ? String(sys.domain) : undefined,
    workgroup: sys.workgroup ? String(sys.workgroup) : undefined,
    installedFeatures: [...featureSet],
    services,
    openWindows: []
  };
  cache.set(machineId, fallback);
  return fallback;
}

async function evalRule(
  rule: CheckRule,
  ctx: EvaluationContext,
  cache: Map<string, RuntimeInspectionSnapshot | null>
): Promise<CheckEvaluationResult> {
  switch (rule.type) {
    case 'custom': {
      const capabilities = ctx.capabilities ?? [];
      const handler = capabilities.some(id => id.toLowerCase() === rule.capability.toLowerCase())
        ? hostPlugins.getCheckHandler(rule.handler, [rule.capability]) : undefined;
      if (!handler) return { passed: false, items: [{ label: rule.label, passed: false, detail: 'Check capability or handler is unavailable.' }] };
      try {
        // A Check is read-only: plugin code must not mutate the lab used by later rules.
        return await handler(structuredClone(rule.parameters), { ...ctx, lab: structuredClone(ctx.lab) });
      } catch (error) {
        return { passed: false, items: [{ label: rule.label, passed: false, detail: error instanceof Error ? error.message : String(error) }] };
      }
    }
    case 'none':
      return { passed: true, items: [] };

    case 'all': {
      const results = await Promise.all(rule.rules.map(r => evalRule(r, ctx, cache)));
      return {
        passed: results.every(r => r.passed),
        items: results.flatMap(r => r.items)
      };
    }

    case 'any': {
      const results = await Promise.all(rule.rules.map(r => evalRule(r, ctx, cache)));
      const passed = results.some(r => r.passed);
      return {
        passed,
        items: rule.label
          ? [{ label: rule.label, passed, detail: passed ? undefined : 'None of the alternative conditions were met.' }]
          : results.flatMap(r => r.items)
      };
    }

    case 'not': {
      const inner = await evalRule(rule.rule, ctx, cache);
      const passed = !inner.passed;
      return {
        passed,
        items: [{ label: rule.label || 'Negated condition', passed }]
      };
    }

    case 'nicConfig': {
      const net = ctx.lab.runtimeState.machineNetworks[rule.machine];
      if (!net) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" has no network configuration.` }]
        };
      }
      const nics = Object.values(net.interfaces);
      const allIps = nics.flatMap(n => n.addresses.map(a => a.address));
      const allDns = nics.flatMap(n => n.dnsServers);

      const ipOk = !rule.ip || allIps.some(ip => eqIgnoreCase(ip, rule.ip));
      const dnsOk = !rule.dnsIncludes || rule.dnsIncludes.every(want => allDns.some(d => eqIgnoreCase(d, want)));
      const passed = ipOk && dnsOk;

      const reasons: string[] = [];
      if (!ipOk) reasons.push(`IP is [${allIps.join(', ') || 'none'}], expected ${rule.ip}`);
      if (!dnsOk) reasons.push(`DNS is [${allDns.join(', ') || 'none'}], expected ${rule.dnsIncludes?.join(', ')}`);

      return {
        passed,
        items: [{ label: rule.label, passed, detail: passed ? undefined : reasons.join('; ') }]
      };
    }

    case 'adForest': {
      const domains = Object.values(ctx.lab.runtimeState.domains);
      const match = domains.find(
        d => eqIgnoreCase(d.dnsName, rule.domainName) && (!rule.netbios || eqIgnoreCase(d.netbiosName, rule.netbios))
      );
      const passed = !!match;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Domain "${rule.domainName}" not found in Active Directory (${domains.map(d => d.dnsName).join(', ') || 'no domains yet'}).`
          }
        ]
      };
    }

    case 'adDomainController': {
      const domains = Object.values(ctx.lab.runtimeState.domains);
      const targetDomain = domains.find(d => eqIgnoreCase(d.dnsName, rule.domainName));
      if (!targetDomain) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Domain "${rule.domainName}" has not been created yet.` }]
        };
      }
      const dcs = Object.values(ctx.lab.runtimeState.domainControllers);
      const match = dcs.find(
        dc =>
          dc.machineId === rule.machine &&
          dc.domainId === targetDomain.id &&
          (rule.isGlobalCatalog == null || dc.isGlobalCatalog === rule.isGlobalCatalog)
      );
      const passed = !!match;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `Machine "${rule.machine}" is not promoted as a DC for ${rule.domainName}.`
          }
        ]
      };
    }

    case 'adObject': {
      const domains = Object.values(ctx.lab.runtimeState.domains);
      const targetDomain = domains.find(d => eqIgnoreCase(d.dnsName, rule.domainName));
      if (!targetDomain) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Domain "${rule.domainName}" does not exist.` }]
        };
      }
      const replicas = Object.values(ctx.lab.runtimeState.directoryReplicas);
      const wantedClass = rule.objectType === 'ou' ? 'organizationalUnit' : rule.objectType;
      let found = false;
      for (const replica of replicas) {
        for (const obj of Object.values(replica.objects)) {
          const objClass = obj.objectClasses.map(c => c.toLowerCase());
          if (!objClass.includes(wantedClass.toLowerCase())) continue;
          const nameAttr = obj.attributes.name?.[0] ?? obj.attributes.cn?.[0] ?? obj.attributes.ou?.[0] ?? obj.attributes.sAMAccountName?.[0];
          const nameStr = typeof nameAttr?.value === 'string' ? nameAttr.value : '';
          if (eqIgnoreCase(nameStr, rule.name)) {
            if (!rule.parentOu || obj.distinguishedName.toLowerCase().includes(`ou=${rule.parentOu.toLowerCase()}`)) {
              found = true;
              break;
            }
          }
        }
        if (found) break;
      }
      return {
        passed: found,
        items: [
          {
            label: rule.label,
            passed: found,
            detail: found ? undefined : `${rule.objectType} "${rule.name}" was not found in ${rule.domainName}.`
          }
        ]
      };
    }

    case 'gpo': {
      const domains = Object.values(ctx.lab.runtimeState.domains);
      const targetDomain = domains.find(d => eqIgnoreCase(d.dnsName, rule.domainName));
      if (!targetDomain) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Domain "${rule.domainName}" does not exist.` }]
        };
      }
      let gpoFound = false;
      let linkFound = !rule.linkedToOu;
      for (const replica of Object.values(ctx.lab.runtimeState.directoryReplicas)) {
        const gpos = Object.values(replica.objects).filter(obj =>
          obj.objectClasses.some(c => eqIgnoreCase(c, 'groupPolicyContainer')) &&
          eqIgnoreCase(
            typeof obj.attributes.displayName?.[0]?.value === 'string'
              ? obj.attributes.displayName[0].value
              : '',
            rule.name
          )
        );
        if (gpos.length) gpoFound = true;
        if (rule.linkedToOu && gpos.length) {
          const gpoIds = new Set(gpos.map(gpo => gpo.id));
          const scope = Object.values(replica.objects).find(obj =>
            obj.objectClasses.some(c => eqIgnoreCase(c, 'organizationalUnit')) &&
            eqIgnoreCase(
              typeof obj.attributes.ou?.[0]?.value === 'string' ? obj.attributes.ou[0].value : '',
              rule.linkedToOu
            )
          );
          if (scope && Object.values(replica.linkedValues ?? {}).some(link =>
            link.kind === 'gpo-link' &&
            link.sourceObjectId === scope.id &&
            gpoIds.has(link.targetObjectId)
          )) {
            linkFound = true;
          }
        }
        if (gpoFound && linkFound) break;
      }
      const passed = gpoFound && linkFound;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : !gpoFound
                ? `GPO "${rule.name}" was not found in ${rule.domainName}.`
                : `GPO "${rule.name}" exists but is not linked to OU "${rule.linkedToOu}".`
          }
        ]
      };
    }

    case 'adReplication': {
      const dcs = Object.values(ctx.lab.runtimeState.domainControllers);
      const src = dcs.find(dc => dc.machineId === rule.sourceDc);
      const dst = dcs.find(dc => dc.machineId === rule.targetDc);
      const passed = !!src && !!dst && src.domainId === dst.domainId;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `Both ${rule.sourceDc} and ${rule.targetDc} must be DCs in ${rule.domainName}.`
          }
        ]
      };
    }

    case 'dnsZone': {
      const services = Object.values(ctx.lab.runtimeState.services);
      const dnsService = services.find(s => s.serviceType === 'dns' && s.hostMachineId === rule.machine);
      if (!dnsService || dnsService.serviceType !== 'dns') {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `No DNS service is running on "${rule.machine}".` }]
        };
      }
      const zones = Object.values(dnsService.runtimeData.zones);
      const match = zones.find(z => eqIgnoreCase(z.name.replace(/\.$/, ''), rule.zoneName.replace(/\.$/, '')));
      const passed = !!match;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `DNS zone "${rule.zoneName}" not found on ${rule.machine}.`
          }
        ]
      };
    }

    case 'dnsRecord': {
      const services = Object.values(ctx.lab.runtimeState.services);
      const dnsService = services.find(s => s.serviceType === 'dns' && s.hostMachineId === rule.machine);
      if (!dnsService || dnsService.serviceType !== 'dns') {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `No DNS service is running on "${rule.machine}".` }]
        };
      }
      const zone = Object.values(dnsService.runtimeData.zones).find(z =>
        eqIgnoreCase(z.name.replace(/\.$/, ''), rule.zoneName.replace(/\.$/, ''))
      );
      if (!zone) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `DNS zone "${rule.zoneName}" not found on ${rule.machine}.` }]
        };
      }
      const match = zone.records.find(rec => {
        if (!eqIgnoreCase(rec.type, rule.recordType)) return false;
        if (!rec.ownerName.toLowerCase().includes(rule.name.toLowerCase())) return false;
        if (rule.targetIncludes && !JSON.stringify(rec.data).toLowerCase().includes(rule.targetIncludes.toLowerCase())) {
          return false;
        }
        return true;
      });
      const passed = !!match;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `${rule.recordType} record "${rule.name}" not found in zone ${rule.zoneName}.`
          }
        ]
      };
    }

    case 'computerName': {
      const info = await resolveMachineInspection(rule.machine, ctx, cache);
      if (!info) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" has not been started yet.` }]
        };
      }
      const applied = eqIgnoreCase(info.computerName, rule.equals);
      const pending = !rule.requireApplied && eqIgnoreCase(info.pendingComputerName, rule.equals);
      const passed = applied || pending;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Current name is "${info.computerName || 'unknown'}"${info.pendingComputerName ? ` (pending reboot: ${info.pendingComputerName})` : ''}, expected "${rule.equals}".`
          }
        ]
      };
    }

    case 'featureInstalled': {
      const info = await resolveMachineInspection(rule.machine, ctx, cache);
      if (!info) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" has not been started yet.` }]
        };
      }
      const passed = info.installedFeatures.some(f => eqIgnoreCase(f, rule.featureId));
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `Feature "${rule.featureId}" is not installed on ${rule.machine}.`
          }
        ]
      };
    }

    case 'serviceState': {
      const info = await resolveMachineInspection(rule.machine, ctx, cache);
      if (!info) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" has not been started yet.` }]
        };
      }
      const entry = Object.entries(info.services).find(([k]) => eqIgnoreCase(k, rule.serviceName));
      const actualStatus = entry?.[1];
      const passed = !!entry && (!rule.status || eqIgnoreCase(actualStatus, rule.status));
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Service "${rule.serviceName}" is "${actualStatus ?? 'not found'}", expected "${rule.status ?? 'present'}".`
          }
        ]
      };
    }

    case 'windowOpen': {
      const info = await resolveMachineInspection(rule.machine, ctx, cache);
      if (!info) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Switch to ${rule.machine} and start it first.` }]
        };
      }
      const passed = info.openWindows.some(
        w => eqIgnoreCase(w.appId, rule.appId) || w.title.toLowerCase().includes(rule.appId.toLowerCase())
      );
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Window "${rule.appId}" is not currently open on ${rule.machine}.`
          }
        ]
      };
    }
  }
}

export async function evaluateCheckRule(
  rule: CheckRule,
  ctx: EvaluationContext
): Promise<CheckEvaluationResult> {
  const cache = new Map<string, RuntimeInspectionSnapshot | null>();
  return evalRule(rule, ctx, cache);
}

/**
 * Single-runtime stateless evaluator that reads directly from LabWorld / MachineKernel
 * in memory (zero RPC, zero stale snapshot fallback).
 */
export async function evaluateWorldCheckRule(
  rule: CheckRule,
  world: LabWorld
): Promise<CheckEvaluationResult> {
  switch (rule.type) {
    case 'none':
      return { passed: true, items: [] };

    case 'all': {
      const results = await Promise.all(rule.rules.map(r => evaluateWorldCheckRule(r, world)));
      return {
        passed: results.every(r => r.passed),
        items: results.flatMap(r => r.items)
      };
    }

    case 'any': {
      const results = await Promise.all(rule.rules.map(r => evaluateWorldCheckRule(r, world)));
      const passed = results.some(r => r.passed);
      return {
        passed,
        items: rule.label
          ? [{ label: rule.label, passed, detail: passed ? undefined : 'None of the alternative conditions were met.' }]
          : results.flatMap(r => r.items)
      };
    }

    case 'not': {
      const inner = await evaluateWorldCheckRule(rule.rule, world);
      return {
        passed: !inner.passed,
        items: [{ label: rule.label || 'Negated condition', passed: !inner.passed }]
      };
    }

    case 'custom': {
      const handler = hostPlugins.getWorldCheck(rule.handler, world.capabilities);
      if (!handler) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `World check handler "${rule.handler}" is unavailable or disabled.` }]
        };
      }
      try {
        return await handler(structuredClone(rule.parameters), world);
      } catch (err) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: err instanceof Error ? err.message : String(err) }]
        };
      }
    }

    case 'nicConfig': {
      const machine = world.getMachine(rule.machine);
      if (!machine) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" does not exist.` }]
        };
      }
      const nics = machine.net.listNics();
      const ips = nics.map(n => n.ip).filter((ip): ip is string => Boolean(ip));
      const dns = nics.flatMap(n => n.dnsServers);
      const ipOk = !rule.ip || ips.includes(rule.ip);
      const dnsOk = !rule.dnsIncludes || rule.dnsIncludes.every(d => dns.includes(d));
      const passed = ipOk && dnsOk;
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Observed IPs=[${ips.join(', ')}], DNS=[${dns.join(', ')}] on ${rule.machine}.`
          }
        ]
      };
    }

    case 'computerName': {
      const machine = world.getMachine(rule.machine);
      if (!machine) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" does not exist.` }]
        };
      }
      const actual = machine.identity.computerName;
      const passed = eqIgnoreCase(actual, rule.equals);
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `Expected computer name "${rule.equals}", got "${actual}".`
          }
        ]
      };
    }

    case 'featureInstalled': {
      const machine = world.getMachine(rule.machine);
      if (!machine) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" does not exist.` }]
        };
      }
      const canonical = hostPlugins.getRolePlugin(rule.featureId, world.capabilities)?.id ?? rule.featureId;
      const passed = machine.hasRole(rule.featureId) || machine.hasRole(canonical);
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Role/feature "${rule.featureId}" is not installed on ${rule.machine} (installed: [${machine.listRoles().join(', ')}]).`
          }
        ]
      };
    }

    case 'serviceState': {
      const machine = world.getMachine(rule.machine);
      if (!machine) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" does not exist.` }]
        };
      }
      const svc = machine.services.get(rule.serviceName);
      const expected = rule.status ?? 'running';
      const passed = Boolean(svc && svc.status === expected);
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Service "${rule.serviceName}" on ${rule.machine} is "${svc?.status ?? 'not installed'}" (expected "${expected}").`
          }
        ]
      };
    }

    case 'windowOpen': {
      const machine = world.getMachine(rule.machine);
      if (!machine) {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `Machine "${rule.machine}" does not exist.` }]
        };
      }
      const openIds = machine.getVolatile<string[]>('ui.openWindows') ?? [];
      const passed = openIds.some(id => eqIgnoreCase(id, rule.appId));
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed ? undefined : `Window "${rule.appId}" is not open on ${rule.machine}.`
          }
        ]
      };
    }

    default: {
      // Allow capability-registered world check plugins to evaluate domain/DNS rules dynamically
      const pluginHandler = hostPlugins.getWorldCheck(rule.type, world.capabilities);
      if (pluginHandler) {
        return pluginHandler(rule as unknown as Record<string, unknown>, world);
      }
      return {
        passed: false,
        items: [
          {
            label: 'label' in rule && rule.label ? rule.label : rule.type,
            passed: false,
            detail: `Check rule "${rule.type}" has no world check plugin registered yet.`
          }
        ]
      };
    }
  }
}
