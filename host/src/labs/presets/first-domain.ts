import { LabPackageSpecSchema, type LabPackageSpec } from '../schema';

/**
 * Declarative Lab Package for "Create Your First Domain".
 * The entry-level lab: promote SERVER01 as the first DC of a new forest,
 * then join workstation WS01 to the domain and create basic AD objects.
 * Every task check reads real simulated state via LabEvaluator rules.
 */
export const FIRST_DOMAIN_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'first-domain',
  title: 'Lab: Create Your First Domain',
  summary: 'Promote the first domain controller of a new forest and join a workstation to the domain.',
  domain: 'contoso.local',
  difficulty: 'beginner',
  estimatedMinutes: 20,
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
        roleBadge: 'Server',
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
        id: 'ws-01',
        displayName: 'WS01',
        kind: 'windows-workstation',
        osProfileId: 'windows-11-workstation',
        osProfileVersion: 'winlab-1',
        roleBadge: 'Workstation',
        nics: [
          {
            name: 'Ethernet',
            segmentId: 'seg-lan-01',
            ip: '192.168.10.20',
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
    { machine: 'WS01', username: 'Administrator', password: 'Password123!' }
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
        machineId: 'ws-01',
        parameters: {
          computerName: 'WS01',
          adminPassword: 'Password123!',
          skipOobe: true
        }
      }
    ]
  },
  tasks: [
    {
      id: 'welcome',
      title: 'Welcome: Create Your First Domain',
      targetMachine: 'server-01',
      body: 'SERVER01 will become the first domain controller of a new forest, contoso.local. Afterwards you will join workstation WS01 to the domain. Each task verifies real simulated system state when you click Check.',
      challengeBody: 'Build contoso.local on SERVER01 and join WS01 to it.',
      hint: 'Use the machine tabs at the top to switch between SERVER01 and WS01.',
      check: { type: 'none' }
    },
    {
      id: 'verify-server-network',
      title: 'Verify Static IP Configuration on SERVER01',
      targetMachine: 'server-01',
      body: 'Confirm SERVER01 has static IP 192.168.10.10. A domain controller must never rely on a changing address.',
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
      id: 'install-adds',
      title: 'Install AD DS Role on SERVER01',
      targetMachine: 'server-01',
      body: 'Install Active Directory Domain Services together with its management tools on SERVER01.',
      challengeBody: 'Install the AD DS role and management tools on SERVER01.',
      code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools',
      hint: 'Server Manager → Manage → Add Roles and Features, or run the PowerShell command above.',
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
      id: 'promote-first-dc',
      title: 'Promote SERVER01 to Domain Controller (contoso.local)',
      targetMachine: 'server-01',
      body: 'Promote SERVER01 as the first domain controller of a new forest named contoso.local, with DNS enabled. This creates the domain itself.',
      challengeBody: 'Create a new Active Directory forest named contoso.local on SERVER01.',
      code: 'Install-ADDSForest -DomainName contoso.local',
      hint: 'Server Manager → yellow notification flag → Promote this server to a domain controller → Add a new forest.',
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
      body: 'Confirm SERVER01 hosts the Active Directory-integrated DNS zone for contoso.local. Domain members find the DC through DNS.',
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
      id: 'verify-ldap-srv',
      title: 'Verify LDAP SRV Record for the Domain Controller',
      targetMachine: 'server-01',
      body: 'Confirm DNS publishes the LDAP SRV record clients use to locate a domain controller.',
      challengeBody: 'Verify the _ldap SRV record for contoso.local exists.',
      code: 'nslookup -type=SRV _ldap._tcp.dc._msdcs.contoso.local',
      hint: 'The answer should name SERVER01.contoso.local.',
      check: {
        type: 'dnsRecord',
        machine: 'server-01',
        zoneName: 'contoso.local',
        name: '_ldap._tcp.dc._msdcs',
        recordType: 'SRV',
        targetIncludes: 'SERVER01',
        label: 'LDAP SRV record points at SERVER01'
      }
    },
    {
      id: 'open-aduc',
      title: 'Open Active Directory Users and Computers',
      targetMachine: 'server-01',
      body: 'Launch Active Directory Users and Computers (ADUC) on SERVER01 and inspect the new domain.',
      challengeBody: 'Open Active Directory Users and Computers on SERVER01.',
      code: 'dsa.msc',
      hint: 'Server Manager → Tools → Active Directory Users and Computers, or run dsa.msc.',
      check: {
        type: 'windowOpen',
        machine: 'server-01',
        appId: 'dsa',
        label: 'Active Directory Users and Computers is open on SERVER01'
      }
    },
    {
      id: 'configure-ws-network',
      title: 'Configure Network & DNS on WS01',
      targetMachine: 'ws-01',
      body: 'Switch to WS01. Its preferred DNS server must point at SERVER01 (192.168.10.10), or it will never find the domain.',
      challengeBody: 'Point WS01 preferred DNS at SERVER01.',
      code: 'ncpa.cpl',
      hint: 'Domain join lives and dies by DNS — WS01 must resolve contoso.local through SERVER01.',
      check: {
        type: 'nicConfig',
        machine: 'ws-01',
        ip: '192.168.10.20',
        dnsIncludes: ['192.168.10.10'],
        label: 'WS01 has IP 192.168.10.20 and DNS pointing to 192.168.10.10'
      }
    },
    {
      id: 'join-domain',
      title: 'Join WS01 to contoso.local',
      targetMachine: 'ws-01',
      body: 'Join WS01 to the contoso.local domain using a domain administrator account, then restart WS01.',
      challengeBody: 'Join WS01 to contoso.local and restart.',
      code: 'Add-Computer -DomainName contoso.local -Credential (Get-Credential) -Restart',
      hint: 'System Properties → Change → Domain: contoso.local. A computer account for WS01 should appear in AD.',
      check: {
        type: 'adObject',
        domainName: 'contoso.local',
        objectType: 'computer',
        name: 'WS01',
        joinedMachine: 'ws-01',
        label: 'WS01 has an established domain membership in contoso.local'
      }
    },
    {
      id: 'create-ou',
      title: 'Create an Organizational Unit',
      targetMachine: 'server-01',
      body: 'Back on SERVER01, create an organizational unit named Staff in contoso.local. OUs are where users, computers and GPO links are organized.',
      challengeBody: 'Create the Staff OU in contoso.local.',
      code: 'New-ADOrganizationalUnit -Name Staff',
      hint: 'In ADUC, right-click contoso.local → New → Organizational Unit.',
      check: {
        type: 'adObject',
        domainName: 'contoso.local',
        objectType: 'ou',
        name: 'Staff',
        label: 'Organizational unit Staff exists in contoso.local'
      }
    },
    {
      id: 'create-user',
      title: 'Create a Domain User',
      targetMachine: 'server-01',
      body: 'Create a domain user named alice in the Staff OU. This is the account you would sign in with on WS01.',
      challengeBody: 'Create user alice in the Staff OU.',
      code: [
        'New-ADUser -Name alice -Path "OU=Staff,DC=contoso,DC=local"',
        'Set-ADAccountPassword -Identity alice -Reset',
        'Enable-ADAccount -Identity alice'
      ].join('\n'),
      hint: 'In ADUC, right-click the Staff OU → New → User. Set a password that meets the domain policy and enable the account.',
      check: {
        type: 'adObject',
        domainName: 'contoso.local',
        objectType: 'user',
        name: 'alice',
        parentOu: 'Staff',
        label: 'User alice exists in the Staff OU'
      }
    },
    {
      id: 'create-gpo',
      title: 'Create a Group Policy Object',
      targetMachine: 'server-01',
      body: 'Open Group Policy Management and create a GPO named Staff Policy. A GPO holds settings; it does nothing until linked to a scope.',
      challengeBody: 'Create the Staff Policy GPO.',
      code: 'New-GPO -Name "Staff Policy"',
      hint: 'gpmc.msc → Forest → Domains → contoso.local → Group Policy Objects → New.',
      check: {
        type: 'gpo',
        domainName: 'contoso.local',
        name: 'Staff Policy',
        label: 'GPO "Staff Policy" exists in contoso.local'
      }
    },
    {
      id: 'link-gpo',
      title: 'Link the GPO to the Staff OU',
      targetMachine: 'server-01',
      body: 'Link Staff Policy to the Staff OU so its settings apply to the users in that OU, then run gpupdate on WS01 and sign in as alice to see policy processing.',
      challengeBody: 'Link Staff Policy to the Staff OU.',
      code: 'New-GPLink -Name "Staff Policy" -Target "OU=Staff,DC=contoso,DC=local"',
      hint: 'In gpmc.msc, right-click the Staff OU → Link an Existing GPO → Staff Policy.',
      check: {
        type: 'gpo',
        domainName: 'contoso.local',
        name: 'Staff Policy',
        linkedToOu: 'Staff',
        label: 'GPO "Staff Policy" is linked to the Staff OU'
      }
    }
  ]
});
