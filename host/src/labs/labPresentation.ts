export interface LabCredential {
  machine: string;
  username: string;
  password: string;
}

export interface LabTaskItem {
  id: string;
  title: string;
  body: string;
  challengeBody?: string;
  code?: string;
  hint?: string;
}

export interface LabPresentation {
  id: string;
  title: string;
  domain: string;
  credentials: LabCredential[];
  tasks: LabTaskItem[];
}

export type LabMode = 'guided' | 'challenge';

export interface ModeProgress {
  idx: number;
  done: number[];
}

export interface LabProgressState {
  guided: ModeProgress;
  challenge: ModeProgress;
}

export function createFreshProgress(): ModeProgress {
  return { idx: 0, done: [] };
}

export function createFreshLabProgress(): LabProgressState {
  return {
    guided: createFreshProgress(),
    challenge: createFreshProgress()
  };
}

/**
 * Default presentation curriculum ported from LabYeMianFuKe.html.
 * Will be replaced by declarative LabPackageSpec JSON in Phase 2.
 */
export const DEFAULT_LAB_PRESENTATION: LabPresentation = {
  id: 'ad-lab-default',
  title: 'Lab: Adding a Second Domain Controller',
  domain: 'serveracademy.local',
  credentials: [
    { machine: 'SERVER01', username: 'Administrator', password: 'Set on first boot' },
    { machine: 'SERVER02', username: 'Administrator', password: 'Set on first boot' }
  ],
  tasks: [
    {
      id: 'welcome',
      title: 'Welcome to the Lab: Adding a Second Domain Controller',
      body: 'Use the machine tabs at the top to switch between servers in this lab. Complete each step and click Check to verify.',
      challengeBody: 'Prepare the second server and promote it as an additional domain controller.',
      hint: 'Use the machine tabs at the top to switch servers.'
    },
    {
      id: 'open-sysdm',
      title: 'Open System Properties on the second server',
      body: 'On the second server, open System Properties.',
      challengeBody: 'Open System Properties on the second server.',
      code: 'sysdm.cpl',
      hint: 'Press Windows + R, type the command, press Enter.'
    },
    {
      id: 'rename',
      title: 'Change the Computer Name',
      body: 'Rename the new server to SADC02.',
      challengeBody: 'Rename the second server to SADC02.',
      code: 'SADC02',
      hint: 'Computer Name tab, then Change.'
    },
    {
      id: 'restart',
      title: 'Restart the Server',
      body: 'Restart the server so the new name takes effect, then sign back in.',
      challengeBody: 'Restart the server and sign back in.',
      hint: 'Sign in with the local Administrator account.'
    },
    {
      id: 'network',
      title: 'Configure the Network Adapter',
      body: 'Set the server static IP and point its preferred DNS server at the primary domain controller.',
      challengeBody: 'Configure static IPv4 and point preferred DNS at the primary domain controller.',
      code: 'ncpa.cpl',
      hint: 'Promotion lives and dies by DNS — it must point at the primary domain controller.'
    },
    {
      id: 'verify-dns',
      title: 'Verify DNS Resolution',
      body: 'Prove the second server can resolve the domain before installing AD DS.',
      challengeBody: 'Verify domain DNS resolution from the second server.',
      code: 'nslookup serveracademy.local',
      hint: 'It should answer with the primary domain controller IP.'
    },
    {
      id: 'install-adds',
      title: 'Install Active Directory Domain Services',
      body: 'Install the AD DS role, including management tools, on the second server.',
      challengeBody: 'Install AD DS and its management tools on the second server.',
      code: 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools',
      hint: 'Server Manager → Manage → Add Roles and Features.'
    },
    {
      id: 'promote-dc',
      title: 'Promote to a Domain Controller',
      body: 'Add the server as an additional DC in the existing domain.',
      challengeBody: 'Promote the server as an additional domain controller in the existing domain.',
      hint: 'Existing domain this time, not a new forest.'
    },
    {
      id: 'verify-aduc',
      title: 'Verify the New Domain Controller in ADUC',
      body: 'Confirm both domain controllers appear in the Domain Controllers OU.',
      challengeBody: 'Confirm both DCs are present in the Domain Controllers OU.',
      hint: 'If it is missing, give replication a moment and refresh.'
    },
    {
      id: 'verify-sites',
      title: 'Verify Domain Controller Objects in AD Sites and Services',
      body: 'Confirm both DCs have server objects with NTDS Settings.',
      challengeBody: 'Verify NTDS Settings objects for both DCs.',
      code: 'dssite.msc',
      hint: 'Sites → Default-First-Site-Name → Servers.'
    },
    {
      id: 'verify-srv',
      title: 'Verify SRV Records in DNS',
      body: 'Confirm DNS has SRV records pointing at both domain controllers.',
      challengeBody: 'Verify LDAP SRV records for both domain controllers.',
      code: 'nslookup -type=SRV _ldap._tcp.dc._msdcs.serveracademy.local',
      hint: 'You want records for both domain controllers.'
    },
    {
      id: 'verify-repl',
      title: 'Verify Active Directory Replication',
      body: 'Prove the directory replicates cleanly between the two DCs.',
      challengeBody: 'Verify Active Directory replication health between both DCs.',
      code: 'repadmin /replsummary',
      hint: 'Zero failures on both servers.'
    },
    {
      id: 'test-dns-dc2',
      title: 'Test DNS Resolution from the New Domain Controller',
      body: 'Prove the second domain controller itself can answer DNS queries for the domain.',
      challengeBody: 'Query the second DC directly to verify it serves domain DNS records.',
      code: 'nslookup serveracademy.local 192.168.10.11',
      hint: 'Querying the second DC IP directly proves it answers DNS queries.'
    }
  ]
};
