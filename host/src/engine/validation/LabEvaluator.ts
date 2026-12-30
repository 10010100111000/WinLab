import type { LabRecord } from '../../types';
import type { CheckRule } from '../../labs/schema';
import type { LabWorld } from '../world/LabWorld';
import { serviceZones } from '../protocol/DnsServiceEngine';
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
  world?: LabWorld;
}

const eqIgnoreCase = (a?: string | null, b?: string | null): boolean =>
  String(a ?? '').trim().toLowerCase() === String(b ?? '').trim().toLowerCase();

async function evalRule(rule: CheckRule, ctx: EvaluationContext): Promise<CheckEvaluationResult> {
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
      const results = await Promise.all(rule.rules.map(r => evalRule(r, ctx)));
      return {
        passed: results.every(r => r.passed),
        items: results.flatMap(r => r.items)
      };
    }

    case 'any': {
      const results = await Promise.all(rule.rules.map(r => evalRule(r, ctx)));
      const passed = results.some(r => r.passed);
      return {
        passed,
        items: rule.label
          ? [{ label: rule.label, passed, detail: passed ? undefined : 'None of the alternative conditions were met.' }]
          : results.flatMap(r => r.items)
      };
    }

    case 'not': {
      const inner = await evalRule(rule.rule, ctx);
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
          dc.promotionState === 'active' && dc.ntdsServiceState === 'running' &&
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
      const replicas = Object.values(ctx.lab.runtimeState.directoryReplicas)
        .filter(replica => replica.partitionId === targetDomain.namingContextPartitionId);
      const membership = rule.joinedMachine ? ctx.lab.runtimeState.machines[rule.joinedMachine]?.domainMembership : undefined;
      if (rule.joinedMachine && (membership?.phase !== 'joined' || membership.secureChannelState !== 'established'
        || membership.domainId !== targetDomain.id)) {
        return { passed: false, items: [{ label: rule.label, passed: false,
          detail: `${rule.joinedMachine} has no established domain membership in ${rule.domainName}.` }] };
      }
      // A completed join still needs the member restart before the new
      // membership takes effect on the machine (the guest records this as a
      // pending 'domain-membership' reboot). The check must not pass while
      // that restart is outstanding, even though the secure channel exists.
      if (rule.joinedMachine && ctx.world) {
        const settings = ctx.world.getMachine(rule.joinedMachine)
          ?.getExtensionState<{ pendingReboot?: unknown }>('os.settings');
        const pending = Array.isArray(settings?.pendingReboot) ? settings.pendingReboot : [];
        if (pending.includes('domain-membership')) {
          return { passed: false, items: [{ label: rule.label, passed: false,
            detail: `${rule.joinedMachine} joined ${rule.domainName} but has not restarted yet; restart it to complete the domain join.` }] };
        }
      }
      const wantedClass = rule.objectType === 'ou' ? 'organizationalUnit' : rule.objectType;
      let found = false;
      for (const replica of replicas) {
        for (const obj of Object.values(replica.objects)) {
          if (obj.lifecycle !== 'live' || (membership && membership.computerObjectId !== obj.id)) continue;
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
        if (replica.partitionId !== targetDomain.namingContextPartitionId) continue;
        const gpos = Object.values(replica.objects).filter(obj =>
          obj.lifecycle === 'live' && obj.objectClasses.some(c => eqIgnoreCase(c, 'groupPolicyContainer')) &&
          eqIgnoreCase(
            typeof obj.attributes.displayName?.[0]?.value === 'string'
              ? obj.attributes.displayName[0].value
              : '',
            rule.name
          )
        );
        if (gpos.length) gpoFound = true;
        if (rule.linkedToOu && gpos.length) {
          const linkedOu = rule.linkedToOu;
          const gpoIds = new Set(gpos.map(gpo => gpo.id));
          const scopeIds = new Set(Object.values(replica.objects).filter(obj =>
            obj.lifecycle === 'live' && obj.objectClasses.some(c => eqIgnoreCase(c, 'organizationalUnit')) &&
            eqIgnoreCase(obj.rdnAttribute, 'ou') && eqIgnoreCase(obj.rdnValue, linkedOu)
          ).map(obj => obj.id));
          if (Object.values(replica.linkedValues ?? {}).some(link =>
            link.kind === 'gpo-link' && !link.timeDeleted && !link.deactivatedByDeletionOf?.length &&
            scopeIds.has(link.sourceObjectId) &&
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
      if (!dnsService || dnsService.serviceType !== 'dns' || dnsService.status !== 'running') {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `No DNS service is running on "${rule.machine}".` }]
        };
      }
      const match = serviceZones(ctx.lab, dnsService).find(zone =>
        !zone.paused && eqIgnoreCase(zone.name.replace(/\.$/, ''), rule.zoneName.replace(/\.$/, ''))
        && (rule.adIntegrated == null || (zone.storage === 'directory') === rule.adIntegrated));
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
      if (!dnsService || dnsService.serviceType !== 'dns' || dnsService.status !== 'running') {
        return {
          passed: false,
          items: [{ label: rule.label, passed: false, detail: `No DNS service is running on "${rule.machine}".` }]
        };
      }
      const zone = serviceZones(ctx.lab, dnsService).find(z =>
        !z.paused && eqIgnoreCase(z.name.replace(/\.$/, ''), rule.zoneName.replace(/\.$/, ''))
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

    case 'computerName':
    case 'featureInstalled':
    case 'serviceState':
    case 'windowOpen':
      return ctx.world ? evaluateWorldCheckRule(rule, ctx.world) : {
        passed: false, items: [{ label: rule.label, passed: false, detail: 'No live LabWorld is available.' }]
      };
  }
}

export async function evaluateCheckRule(
  rule: CheckRule,
  ctx: EvaluationContext
): Promise<CheckEvaluationResult> {
  return evalRule(rule, ctx);
}

/**
 * Single-runtime stateless evaluator that reads directly from LabWorld / MachineKernel
 * in memory (zero RPC, zero stale snapshot fallback).
 */
export async function evaluateWorldCheckRule(
  rule: CheckRule,
  world: LabWorld,
  lab?: LabRecord
): Promise<CheckEvaluationResult> {
  switch (rule.type) {
    case 'none':
      return { passed: true, items: [] };

    case 'all': {
      const results = await Promise.all(rule.rules.map(r => evaluateWorldCheckRule(r, world, lab)));
      return {
        passed: results.every(r => r.passed),
        items: results.flatMap(r => r.items)
      };
    }

    case 'any': {
      const results = await Promise.all(rule.rules.map(r => evaluateWorldCheckRule(r, world, lab)));
      const passed = results.some(r => r.passed);
      return {
        passed,
        items: rule.label
          ? [{ label: rule.label, passed, detail: passed ? undefined : 'None of the alternative conditions were met.' }]
          : results.flatMap(r => r.items)
      };
    }

    case 'not': {
      const inner = await evaluateWorldCheckRule(rule.rule, world, lab);
      return {
        passed: !inner.passed,
        items: [{ label: rule.label || 'Negated condition', passed: !inner.passed }]
      };
    }

    case 'custom': {
      const handler = hostPlugins.getWorldCheck(rule.handler, world.capabilities);
      if (!handler) {
        if (lab) return evalRule(rule, { lab, world, capabilities: world.capabilities });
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
      const osFeatures = machine.getExtensionState<string[]>('os.features') ?? [];
      const targetLower = rule.featureId.trim().toLowerCase();
      const passed =
        machine.hasRole(rule.featureId) ||
        machine.hasRole(canonical) ||
        osFeatures.some(f => f.toLowerCase() === targetLower);
      return {
        passed,
        items: [
          {
            label: rule.label,
            passed,
            detail: passed
              ? undefined
              : `Role/feature "${rule.featureId}" is not installed on ${rule.machine} (installed: [${[...machine.listRoles(), ...osFeatures].join(', ')}]).`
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
      if (lab) return evalRule(rule, { lab, world, capabilities: world.capabilities });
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
