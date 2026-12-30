import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { AGDLP_CHECK } from '../../engine/validation/AgdlpCheck';

const machineId = 'dc-01';
const domainName = 'contoso.local';
const root = 'DC=contoso,DC=local';
const staff = 'OU=Staff,' + root;
const resource = 'OU=Research,' + root;
const parameters = {
  machineId, domainName,
  userDn: 'CN=alice,' + staff,
  globalGroupDn: 'CN=GG-Research,' + staff,
  domainLocalGroupDn: 'CN=DL-Research-Editors,' + staff,
  resourceDn: resource
};

function agdlp(step: 'groups' | 'membership' | 'permission', label: string): CheckRule {
  return { type: 'custom', capability: 'ad', handler: AGDLP_CHECK, parameters: { ...parameters, step }, label };
}

export const AGDLP_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'agdlp',
  title: 'Lab: Organize Accounts and Delegate Access with AGDLP',
  summary: 'Create an OU and user, nest security groups by scope, and delegate access to a resource OU.',
  domain: domainName,
  difficulty: 'beginner',
  estimatedMinutes: 20,
  topology: {
    segments: [{ id: 'lan', name: 'Lab LAN', cidr: '192.168.10.0/24' }],
    machines: [{
      id: machineId, displayName: 'DC01', kind: 'windows-server', osProfileId: 'windows-server-2025',
      osProfileVersion: 'winlab-1', roleBadge: 'DC · DNS',
      nics: [{ name: 'Ethernet', segmentId: 'lan', ip: '192.168.10.10', prefixLength: 24, dns: ['192.168.10.10'] }],
      initialPower: 'running'
    }]
  },
  credentials: [{ machine: 'DC01', username: 'Administrator', password: 'Password123!' }],
  setup: {
    steps: [{ action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'DC01', adminPassword: 'Password123!', skipOobe: true } }]
  },
  tasks: [
    {
      id: 'prepare-domain', title: 'Prepare contoso.local on DC01', targetMachine: machineId,
      body: 'Install Active Directory Domain Services with its management tools. Create the contoso.local forest with DNS enabled, restart DC01, then sign in as CONTOSO\\Administrator.',
      code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools\nInstall-ADDSForest -DomainName contoso.local',
      hint: 'Use the same promotion workflow as Lab 1. Provide a DSRM password when prompted.',
      check: { type: 'adDomainController', machine: machineId, domainName, label: 'DC01 is active in contoso.local' }
    },
    {
      id: 'create-ous', title: 'Create the Staff and Research OUs', targetMachine: machineId,
      body: 'Under the domain root, create Staff for the training accounts and groups, and Research as the resource OU.',
      code: 'New-ADOrganizationalUnit -Name Staff\nNew-ADOrganizationalUnit -Name Research',
      check: { type: 'all', rules: [
        { type: 'adObject', domainName, objectType: 'ou', name: 'Staff', label: 'Staff OU exists' },
        { type: 'adObject', domainName, objectType: 'ou', name: 'Research', label: 'Research OU exists' }
      ] }
    },
    {
      id: 'create-account', title: 'Create the alice account', targetMachine: machineId,
      body: 'Create alice in Staff, set a password that meets domain policy, and enable the account.',
      code: `New-ADUser -Name alice -Path "${staff}"\nSet-ADAccountPassword -Identity alice -Reset\nEnable-ADAccount -Identity alice`,
      check: { type: 'adObject', domainName, objectType: 'user', name: 'alice', parentOu: 'Staff', label: 'alice exists in Staff' }
    },
    {
      id: 'create-security-groups', title: 'Create Global and Domain Local security groups', targetMachine: machineId,
      body: 'In Staff, create GG-Research as a Global security group and DL-Research-Editors as a Domain Local security group.',
      code: `New-ADGroup -Name GG-Research -GroupScope Global -GroupCategory Security -Path "${staff}"\nNew-ADGroup -Name DL-Research-Editors -GroupScope DomainLocal -GroupCategory Security -Path "${staff}"`,
      check: agdlp('groups', 'Security groups have the required scopes')
    },
    {
      id: 'nest-groups', title: 'Nest the account and groups', targetMachine: machineId,
      body: 'Add alice to GG-Research, then add GG-Research to DL-Research-Editors. Open BloodHound from the topology panel to inspect the two MemberOf edges.',
      code: 'Add-ADGroupMember -Identity GG-Research -Members alice\nAdd-ADGroupMember -Identity DL-Research-Editors -Members GG-Research',
      check: agdlp('membership', 'The directory contains both direct membership links')
    },
    {
      id: 'delegate-access', title: 'Delegate Write Property on Research', targetMachine: machineId,
      body: 'In ADUC, open Security for the Research OU, select Advanced, and add an Allow entry for DL-Research-Editors with access mask 0x00000020 and scope This object only. Keep the GUIDs blank and use the default insertion index.',
      hint: 'The check reads the explicit permission and evaluates Write Property with the live token derived from alice’s nested membership.',
      check: agdlp('permission', 'alice receives Write Property through AGDLP')
    }
  ]
});
