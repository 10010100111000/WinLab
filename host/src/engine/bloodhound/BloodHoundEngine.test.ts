import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { ADD_SECOND_DC_LAB } from '../../labs/presets/add-second-dc';
import { getMachineRecords } from '../../types';
import {
  exportToOpenGraphJson,
  projectLabToBloodHoundGraph,
  type BhGraph
} from './DirectoryToGraphProjector';
import { findShortestPath, runBuiltInQuery } from './AttackPathEngine';

describe('BloodHound Projector & AttackPathEngine', () => {
  it('projects only real machines and no relationships before AD promotion', () => {
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const machines = getMachineRecords(lab);
    const graph = projectLabToBloodHoundGraph(lab, machines);

    expect(graph.hasDomain).toBe(false);
    expect(graph.domainName).toBe('');
    // No fabricated domain / group / user nodes, and no relationship edges.
    expect(graph.nodes.every(n => n.kind === 'Computer')).toBe(true);
    expect(graph.nodes.some(n => n.id.startsWith('preview-'))).toBe(false);
    expect(graph.edges).toEqual([]);
    expect(graph.nodes.filter(n => n.kind === 'Computer')).toHaveLength(2);
    expect(graph.nodes.some(n => n.label === 'SERVER01')).toBe(true);
    expect(graph.nodes.some(n => n.label === 'SERVER02')).toBe(true);
    expect(graph.nodes.every(n => machines.some(m => m.id === n.machineId))).toBe(true);
  });

  it('projects real DirectoryEngine objects, MemberOf links, and ACL edges into BloodHound graph', () => {
    const lab = buildLabRecordFromSpec(ADD_SECOND_DC_LAB);
    const now = Date.now();
    lab.runtimeState.domains['dom-1'] = {
      id: 'dom-1',
      forestId: 'forest-1',
      kind: 'forest-root',
      namingContextPartitionId: 'part-dom-1',
      rootObjectId: 'obj-domain',
      dnsName: 'contoso.local',
      netbiosName: 'CONTOSO',
      domainGuid: 'guid-dom-1',
      domainSid: 'S-1-5-21-100-200-300',
      functionalLevel: '2016',
      ridAllocation: {
        nextRid: 1100,
        poolStart: 1100,
        poolEnd: 1599,
        ridMasterDcId: 'dc-1'
      }
    };
    lab.runtimeState.directoryReplicas['rep-1'] = {
      id: 'rep-1',
      partitionId: 'part-dom-1',
      domainControllerId: 'dc-1',
      mode: 'writable',
      invocationId: 'inv-1',
      highestCommittedUsn: 10,
      upToDatenessVector: {},
      objectReplicationMetadata: {},
      attributeReplicationMetadata: {},
      revision: 1,
      securityDescriptors: {
        'sd-da': {
          id: 'sd-da',
          revision: 1,
          controlFlags: [],
          dacl: [
            {
              aceType: 'allow',
              trusteeSid: 'S-1-5-21-100-200-300-1105',
              accessMask: 0x00040000, // WriteDacl
              inheritanceFlags: [],
              propagationFlags: [],
              inherited: false
            }
          ],
          sacl: []
        }
      },
      objects: {
        'obj-domain': {
          id: 'obj-domain',
          objectGuid: 'g-dom',
          objectSid: 'S-1-5-21-100-200-300',
          partitionId: 'part-dom-1',
          objectClasses: ['top', 'domain', 'domainDNS'],
          rdnAttribute: 'dc',
          rdnValue: 'contoso',
          namingContextRoot: true,
          distinguishedName: 'DC=contoso,DC=local',
          attributes: {},
          lifecycle: 'live',
          createdAt: now,
          modifiedAt: now,
          usnCreated: 1,
          usnChanged: 1
        },
        'obj-da': {
          id: 'obj-da',
          objectGuid: 'g-da',
          objectSid: 'S-1-5-21-100-200-300-512',
          partitionId: 'part-dom-1',
          objectClasses: ['top', 'group'],
          rdnAttribute: 'cn',
          rdnValue: 'Domain Admins',
          namingContextRoot: false,
          distinguishedName: 'CN=Domain Admins,CN=Users,DC=contoso,DC=local',
          parentId: 'obj-domain',
          securityDescriptorId: 'sd-da',
          attributes: { cn: [{ type: 'string', value: 'Domain Admins' }] },
          lifecycle: 'live',
          createdAt: now,
          modifiedAt: now,
          usnCreated: 2,
          usnChanged: 2
        },
        'obj-helpdesk': {
          id: 'obj-helpdesk',
          objectGuid: 'g-hd',
          objectSid: 'S-1-5-21-100-200-300-1105',
          partitionId: 'part-dom-1',
          objectClasses: ['top', 'group'],
          rdnAttribute: 'cn',
          rdnValue: 'Helpdesk',
          namingContextRoot: false,
          distinguishedName: 'CN=Helpdesk,DC=contoso,DC=local',
          parentId: 'obj-domain',
          attributes: { cn: [{ type: 'string', value: 'Helpdesk' }] },
          lifecycle: 'live',
          createdAt: now,
          modifiedAt: now,
          usnCreated: 3,
          usnChanged: 3
        },
        'obj-alice': {
          id: 'obj-alice',
          objectGuid: 'g-alice',
          objectSid: 'S-1-5-21-100-200-300-1106',
          partitionId: 'part-dom-1',
          objectClasses: ['top', 'person', 'user'],
          rdnAttribute: 'cn',
          rdnValue: 'alice',
          namingContextRoot: false,
          distinguishedName: 'CN=alice,DC=contoso,DC=local',
          parentId: 'obj-domain',
          attributes: {
            cn: [{ type: 'string', value: 'alice' }],
            sAMAccountName: [{ type: 'string', value: 'alice' }],
            servicePrincipalName: [{ type: 'string', value: 'MSSQLSvc/sql01.contoso.local:1433' }]
          },
          lifecycle: 'live',
          createdAt: now,
          modifiedAt: now,
          usnCreated: 4,
          usnChanged: 4
        }
      },
      linkedValues: {
        'lv-1': {
          id: 'lv-1',
          partitionId: 'part-dom-1',
          sourceObjectId: 'obj-helpdesk',
          targetObjectId: 'obj-alice',
          kind: 'member',
          version: 1,
          originatingInvocationId: 'inv-1',
          originatingUsn: 5,
          localUsn: 5
        }
      },
      deletedLinkedValues: {}
    };

    const graph = projectLabToBloodHoundGraph(lab, getMachineRecords(lab));
    expect(graph.hasDomain).toBe(true);
    expect(graph.domainName).toBe('contoso.local');

    // Alice -> MemberOf -> Helpdesk -> WriteDacl -> Domain Admins
    const path = findShortestPath(graph, 'obj-alice', 'obj-da');
    expect(path).not.toBeNull();
    expect(path!.hops).toBe(2);
    expect(path!.nodeIds.has('obj-helpdesk')).toBe(true);

    // Kerberoastable detection
    const kerb = runBuiltInQuery(graph, 'kerberoastable');
    expect(kerb.visibleNodeIds.has('obj-alice')).toBe(true);

    // OpenGraph JSON export
    const exported = exportToOpenGraphJson(graph) as { metadata: { domain: string }; graph: { nodes: unknown[] } };
    expect(exported.metadata.domain).toBe('contoso.local');
    expect(exported.graph.nodes).toHaveLength(4);
  });

  it('returns null when no path exists between disconnected nodes', () => {
    const graph: BhGraph = {
      domainName: 'test.local',
      hasDomain: true,
      nodes: [
        { id: 'a', kind: 'User', label: 'A', sublabel: 'User', highValue: false, riskFlags: [], properties: {} },
        { id: 'b', kind: 'Group', label: 'B', sublabel: 'Group', highValue: true, riskFlags: [], properties: {} }
      ],
      edges: []
    };
    expect(findShortestPath(graph, 'a', 'b')).toBeNull();
  });
});
