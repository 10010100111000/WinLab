import { LabPackageSpecSchema, type LabPackageSpec } from '../schema';

/**
 * Declarative Lab Package for "Adding a Second Domain Controller".
 * Matches the default 2-server topology (server-01 / server-02) with
 * real per-task automated validation rules.
 */
export const ADD_SECOND_DC_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'ad-lab-default',
  title: 'Lab: Adding a Second Domain Controller',
  summary: 'Configure the network, install AD DS, and promote a domain controller in Active Directory.',
  domain: 'contoso.local',
  difficulty: 'intermediate',
  estimatedMinutes: 25,
  topology: {
    segments: [
      {
        id: 'seg-lan-01',
        name: 'Default LAN',
        cidr: '192.168.10.0/24',
        gateway: '192.168.10.1'
      }
    ],
    machines: [
      {
        id: 'server-01',
        displayName: 'SERVER01',
        kind: 'windows-server',
        osProfileId: 'windows-server-2025',
        osProfileVersion: 'winlab-1',
        roleBadge: 'DC · DNS',
        nics: [
          {
            name: 'Ethernet',
            segmentId: 'seg-lan-01',
            ip: '192.168.10.10',
            prefixLength: 24,
            dns: ['127.0.0.1']
          }
        ],
        initialPower: 'stopped'
      },
      {
        id: 'server-02',
        displayName: 'SERVER02',
        kind: 'windows-server',
        osProfileId: 'windows-server-2025',
        osProfileVersion: 'winlab-1',
        roleBadge: 'Server',
        nics: [
          {
            name: 'Ethernet',
            segmentId: 'seg-lan-01',
            ip: '192.168.10.11',
            prefixLength: 24,
            dns: ['192.168.10.10']
          }
        ],
        initialPower: 'stopped'
      }
    ]
  },
  credentials: [
    { machine: 'SERVER01', username: 'Administrator', password: 'Password123!' },
    { machine: 'SERVER02', username: 'Administrator', password: 'Password123!' }
  ],
  setup: {
    steps: [
      {
        action: 'machine.setIdentity',
        machineId: 'server-01',
        parameters: {
          computerName: 'SERVER01',
          adminPassword: 'Password123!',
          skipOobe: true
        }
      },
      {
        action: 'machine.setIdentity',
        machineId: 'server-02',
        parameters: {
          computerName: 'SERVER02',
          adminPassword: 'Password123!',
          skipOobe: true
        }
      }
    ]
  },
  tasks: [
    {
      id: 'welcome',
      title: 'Welcome: Prepare Your Active Directory Lab',
      targetMachine: 'server-01',
      body: 'Use the machine tabs at the top to switch between SERVER01 and SERVER02. Each task below verifies the real simulated system state when you click Check.',
      challengeBody: 'Build a working Active Directory domain on SERVER01 and prepare SERVER02 as a second domain controller.',
      hint: 'Click Check on this welcome step to begin, or open All tasks to jump to any step.',
      check: { type: 'none' }
    },
    {
      id: 'verify-dc1-network',
      title: 'Verify Static IP Configuration on SERVER01',
      targetMachine: 'server-01',
      body: 'Confirm that SERVER01 has static IP 192.168.10.10 configured on its network adapter.',
      challengeBody: 'Ensure SERVER01 is reachable at static IP 192.168.10.10.',
      code: 'ncpa.cpl',
      hint: 'Check Network Connections (ncpa.cpl) or run ipconfig in PowerShell.',
      check: {
        type: 'nicConfig',
        machine: 'server-01',
        ip: '192.168.10.10',
        label: 'SERVER01 IPv4 address is 192.168.10.10'
      }
    },
    {
      id: 'install-adds-dc1',
      title: 'Install AD DS Role on SERVER01',
      targetMachine: 'server-01',
      body: 'Install Active Directory Domain Services along with its management tools on SERVER01.',
      challengeBody: 'Install the AD DS role and management tools on SERVER01.',
      code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools',
      hint: 'Open Server Manager → Manage → Add Roles and Features, or run the PowerShell command above.',
      check: {
        type: 'all',
        rules: [
          {
            type: 'featureInstalled',
            machine: 'server-01',
            featureId: 'AD-Domain-Services',
            label: 'AD-Domain-Services role is installed on SERVER01'
          },
          {
            type: 'featureInstalled',
            machine: 'server-01',
            featureId: 'RSAT-ADDS-Tools',
            label: 'RSAT-ADDS-Tools management tools are installed on SERVER01'
          }
        ]
      }
    },
    {
      id: 'promote-dc1',
      title: 'Promote SERVER01 to Domain Controller (contoso.local)',
      targetMachine: 'server-01',
      body: 'Promote SERVER01 as the first domain controller of a new forest named contoso.local with DNS enabled.',
      challengeBody: 'Create a new Active Directory forest named contoso.local on SERVER01.',
      code: 'Install-ADDSForest -DomainName contoso.local',
      hint: 'In Server Manager, click the yellow notification flag → Promote this server to a domain controller → Add a new forest.',
      check: {
        type: 'all',
        rules: [
          {
            type: 'adForest',
            domainName: 'contoso.local',
            label: 'Forest root domain contoso.local exists'
          },
          {
            type: 'adDomainController',
            machine: 'server-01',
            domainName: 'contoso.local',
            label: 'SERVER01 is a Domain Controller for contoso.local'
          }
        ]
      }
    },
    {
      id: 'verify-dns-zone',
      title: 'Verify AD-Integrated DNS Zone for contoso.local',
      targetMachine: 'server-01',
      body: 'Confirm that SERVER01 hosts the Active Directory-integrated DNS zone for contoso.local.',
      challengeBody: 'Verify the contoso.local forward lookup zone is hosted on SERVER01.',
      code: 'dnsmgmt.msc',
      hint: 'Open DNS Manager (dnsmgmt.msc) from Server Manager → Tools → DNS.',
      check: {
        type: 'dnsZone',
        machine: 'server-01',
        zoneName: 'contoso.local',
        label: 'DNS zone contoso.local is active on SERVER01'
      }
    },
    {
      id: 'open-aduc',
      title: 'Open Active Directory Users and Computers',
      targetMachine: 'server-01',
      body: 'Launch Active Directory Users and Computers (ADUC) on SERVER01 to inspect your new domain.',
      challengeBody: 'Open Active Directory Users and Computers on SERVER01.',
      code: 'dsa.msc',
      hint: 'Server Manager → Tools → Active Directory Users and Computers, or run dsa.msc.',
      check: {
        type: 'windowOpen',
        machine: 'server-01',
        appId: 'aduc',
        label: 'Active Directory Users and Computers is open on SERVER01'
      }
    },
    {
      id: 'configure-dc2-network',
      title: 'Configure Network & DNS on SERVER02',
      targetMachine: 'server-02',
      body: 'Switch to SERVER02 and ensure its static IP is 192.168.10.11 with preferred DNS pointing to SERVER01 (192.168.10.10).',
      challengeBody: 'Configure SERVER02 IPv4 and point preferred DNS at SERVER01.',
      code: 'ncpa.cpl',
      hint: 'Promotion lives and dies by DNS — SERVER02 must point its preferred DNS server to 192.168.10.10.',
      check: {
        type: 'nicConfig',
        machine: 'server-02',
        ip: '192.168.10.11',
        dnsIncludes: ['192.168.10.10'],
        label: 'SERVER02 has IP 192.168.10.11 and DNS pointing to 192.168.10.10'
      }
    },
    {
      id: 'install-adds-dc2',
      title: 'Install AD DS Role on SERVER02',
      targetMachine: 'server-02',
      body: 'On SERVER02, install Active Directory Domain Services and management tools.',
      challengeBody: 'Install AD DS and management tools on SERVER02.',
      code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools',
      hint: 'Switch to SERVER02, open PowerShell or Server Manager, and install AD-Domain-Services.',
      check: {
        type: 'featureInstalled',
        machine: 'server-02',
        featureId: 'AD-Domain-Services',
        label: 'AD-Domain-Services role is installed on SERVER02'
      }
    },
    {
      id: 'promote-dc2',
      title: 'Promote SERVER02 as Additional Domain Controller',
      targetMachine: 'server-02',
      body: 'Promote SERVER02 as a second domain controller in the existing contoso.local domain.',
      challengeBody: 'Join and promote SERVER02 as an additional DC in contoso.local.',
      code: 'Install-ADDSDomainController -DomainName contoso.local',
      hint: 'Choose "Add a domain controller to an existing domain" rather than creating a new forest.',
      check: {
        type: 'adDomainController',
        machine: 'server-02',
        domainName: 'contoso.local',
        label: 'SERVER02 is promoted as a Domain Controller in contoso.local'
      }
    }
  ]
});
