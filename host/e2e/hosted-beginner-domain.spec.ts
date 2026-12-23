import { expect, test, type Frame, type Page } from '@playwright/test';

const domain = 'classroom.example.test';
const dcAddress = '192.168.10.10';
const dcPassword = 'Practice-Directory!42';
const memberPassword = 'Practice-Desktop!83';

async function selectMachine(page: Page, name: 'SERVER01' | 'SERVER02'): Promise<Frame> {
  await page.locator('.machine-tab').filter({ has: page.getByText(name, { exact: true }) }).click();
  await expect(page.locator('.runtime-status')).toHaveText('已连接', { timeout: 60_000 });
  const frame = page.frameLocator('iframe.runtime-frame');
  await expect(frame.locator('#screen')).toBeVisible();
  const machineId = name === 'SERVER01' ? 'server-01' : 'server-02';
  await expect(page.locator('iframe.runtime-frame')).toHaveAttribute('src', new RegExp('machineId=' + machineId));
  return page.frames().find(candidate => candidate.url().includes('machineId=' + machineId))!;
}

async function signIn(frame: Frame, password: string, user?: string, expectedDefault?: string) {
  await frame.locator('#overlays .overlay.lock').click();
  const login = frame.locator('#overlays .overlay.login');
  const userField = login.getByPlaceholder('User name', { exact: true });
  if (expectedDefault && await userField.isVisible()) await expect(userField).toHaveValue(expectedDefault);
  else if (expectedDefault) await expect(login.locator('.name')).toHaveText(expectedDefault);
  if (user) await userField.fill(user);
  await login.getByPlaceholder('Password', { exact: true }).fill(password);
  await login.getByTitle('Submit').click();
  try {
    await expect(login).toHaveCount(0, { timeout: 25_000 });
  } catch (cause) {
    const diagnostic = await frame.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      const safeJoinStatus = await ws.directory.joinStatus().then((value: any) => value,
        (error: any) => ({ error: error?.code || error?.message || String(error) }));
      return {
        message: document.querySelector('#overlays .overlay.login .msg')?.textContent || '',
        systemDomain: ws.state.system.domain,
        domainRole: ws.state.system.domainRole,
        runtimeStatus: ws.runtime?.status,
        runtimeMachineId: ws.runtime?.initPayload?.machineId,
        netbiosDomain: ws.sys.netbiosDomain?.(),
        joinStatus: safeJoinStatus,
        directorySession: await ws.directory.session().catch((error: any) => ({ error: error?.code || error?.message || String(error) })),
        session: { loggedIn: ws.session?.loggedIn, principalSid: ws.session?.principalSid,
          principalName: ws.session?.principalName, authenticationType: ws.session?.authenticationType },
        signInError: ws.directory.getLastSignInError()
      };
    });
    throw new Error('Interactive sign-in did not complete: ' + JSON.stringify(diagnostic), { cause });
  }
  await expect(frame.locator('#taskbar')).toBeVisible();
}

async function firstSignIn(frame: Frame, password: string) {
  const oobe = frame.locator('#overlays .overlay.oobe');
  await expect(oobe).toBeVisible();
  await oobe.locator('input[type="password"]').nth(0).fill(password);
  await oobe.locator('input[type="password"]').nth(1).fill(password);
  await oobe.getByRole('button', { name: 'Finish', exact: true }).click();
  await signIn(frame, password);
}

async function runApp(frame: Frame, app: string) {
  // Focus the simulated desktop first so Win+R is sent to that Runtime.
  await frame.locator('#taskbar').press('Meta+r');
  const run = frame.locator('.run-win');
  const input = run.locator('.run-input');
  await input.fill(app);
  await run.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(run).toHaveCount(0);
}

async function command(frame: Frame, line: string, prompt = /^PS /) {
  // Playwright fill emits the same input event as typing into the console.
  const terminal = frame.locator('.term-page:visible .term-kbd');
  await expect(frame.locator('.term-page:visible .term-line')).toContainText(prompt);
  await terminal.fill(line);
  await terminal.press('Enter');
}

function dialog(frame: Frame, title: string) {
  return frame.locator('#dialogs .dlg').filter({
    has: frame.getByText(title, { exact: true }).and(frame.locator('.dlg-ttext'))
  });
}

async function openJoin(frame: Frame, selectDomain: boolean) {
  const properties = dialog(frame, 'System Properties');
  const membership = dialog(frame, 'Computer Name/Domain Changes');
  if (selectDomain) {
    await properties.getByRole('button', { name: 'Change...', exact: true }).click();
    await membership.getByRole('radio', { name: 'Domain:', exact: true }).check();
    await membership.locator('input[type="text"]').nth(1).fill(domain);
  }
  await membership.getByRole('button', { name: 'OK', exact: true }).click();
  const credentials = dialog(frame, 'Windows Security');
  await credentials.locator('input[type="text"]').fill('Administrator');
  await credentials.locator('input[type="password"]').fill(dcPassword);
  await credentials.getByRole('button', { name: 'OK', exact: true }).click();
  return membership;
}

async function promoteController(page: Page, netbios = 'TRAINING') {
  await page.goto('/');
  const dc = await selectMachine(page, 'SERVER01');
  await firstSignIn(dc, dcPassword);
  await runApp(dc, 'powershell');
  const dcOutput = dc.locator('.term-page:visible .term-out');
  await command(dc, 'Install-WindowsFeature AD-Domain-Services -IncludeManagementTools');
  await expect(dcOutput).toContainText('Active Directory Domain Services');
  await command(dc, "Install-ADDSForest -DomainName " + domain + " -DomainNetbiosName " + netbios + " -SafeModeAdministratorPassword (ConvertTo-SecureString 'Practice-Recovery!62' -AsPlainText -Force) -InstallDns -Force -NoRebootOnCompletion");
  await expect(dcOutput).toContainText('Restart the server before you use it as a domain controller.');
  await command(dc, 'Restart-Computer -Force');
  await expect(dc.locator('#overlays .overlay.lock')).toBeVisible();
  return dc;
}

test('a learner promotes a server and joins a second machine after setting DNS', async ({ page }) => {
  test.setTimeout(160_000);
  await promoteController(page);

  let member = await selectMachine(page, 'SERVER02');
  await firstSignIn(member, memberPassword);
  await runApp(member, 'cmd');
  await command(member, 'hostname', /^[A-Z]:/i);
  const localOutput = member.locator('.term-page:visible .term-out');
  // SERVER02 is a Host tab label, not the Windows computer name.
  const hostnameLine = /^[A-Z][A-Z\d-]{1,62}\r?$/im;
  await expect(localOutput).toContainText(hostnameLine);
  const hostname = (await localOutput.textContent())!.match(hostnameLine)![0].trim().toLowerCase();
  const localAccount = hostname + '\\administrator';
  await command(member, 'whoami', /^[A-Z]:/i);
  await expect(localOutput).toContainText(localAccount);
  await command(member, 'whoami /user', /^[A-Z]:/i);
  const localSidLine = new RegExp('^' + hostname + '\\\\administrator[ \\t]+(S-1-5-21-(?:\\d+-){3}500)\\r?$', 'm');
  await expect(localOutput).toContainText(localSidLine);
  const localSid = (await localOutput.textContent())!.match(localSidLine)![1];
  await command(member, 'cls', /^[A-Z]:/i);
  await command(member, 'whoami /groups', /^[A-Z]:/i);
  await expect(localOutput).toContainText(/^BUILTIN\\Administrators[ \t]+S-1-5-32-544(?:[ \t]+.*)?\r?$/m);
  await expect(localOutput).not.toContainText(localSid);
  await command(member, 'exit', /^[A-Z]:/i);
  await expect(localOutput).toHaveCount(0);
  await runApp(member, 'sysdm.cpl');
  const memberProperties = dialog(member, 'System Properties');
  await expect(memberProperties.locator('.member')).toHaveText('WORKGROUP');
  const failed = await openJoin(member, true);
  const failureMessage = dialog(member, 'Computer Name/Domain Changes').filter({ has: member.locator('.msgbox-text') }).last();
  try {
    await expect(failureMessage.locator('.msgbox-text')).toContainText(/DNS server/i, { timeout: 10_000 });
  } catch (cause) {
    const diagnostic = await member.evaluate(async () => {
      const ws = (window as typeof window & { WS: any }).WS;
      return {
        dialogs: Array.from(document.querySelectorAll('#dialogs .dlg')).map(element => ({
          title: element.querySelector('.dlg-ttext')?.textContent || '',
          text: element.querySelector('.msgbox-text')?.textContent || element.textContent || ''
        })),
        domain: ws.state.system.domain,
        joinStatus: await ws.directory.joinStatus().catch((error: any) => ({ error: error?.code || error?.message || String(error) })),
        interfaces: await ws.net.shared.listInterfaces().catch((error: any) => ({ error: error?.code || error?.message || String(error) })),
        dnsServers: ws.net.dnsServers?.() || null,
        runtimeStatus: ws.runtime?.status
      };
    });
    throw new Error('Expected DNS discovery failure dialog was not shown: ' + JSON.stringify(diagnostic), { cause });
  }
  await failureMessage.getByRole('button', { name: 'OK', exact: true }).click();
  // The unchanged membership dialog returns after a DNS discovery failure.
  await failed.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(memberProperties.locator('.member')).toHaveText('WORKGROUP');
  await memberProperties.getByRole('button', { name: 'OK', exact: true }).click();

  await runApp(member, 'powershell');
  await command(member, 'Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses ' + dcAddress);
  await command(member, 'Get-DnsClientServerAddress -InterfaceAlias Ethernet');
  const output = member.locator('.term-page:visible .term-out');
  await expect(output).toContainText(new RegExp('\\{' + dcAddress.replaceAll('.', '\\.') + '\\}'));
  await command(member, 'Resolve-DnsName -Name _ldap._tcp.dc._msdcs.' + domain + ' -Type SRV | Select-Object -ExpandProperty NameTarget');
  await expect(output).toContainText('server01.' + domain);
  await runApp(member, 'sysdm.cpl');
  const joined = await openJoin(member, true);
  await expect(joined.locator('.msgbox-text')).toContainText('Welcome to the ' + domain + ' domain.');
  await joined.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(memberProperties.locator('.member')).toHaveText(domain);
  const joinedComputerIdentity = await member.evaluate(async () => {
    const ws = (window as typeof window & { WS: any }).WS;
    const status = await ws.directory.joinStatus();
    const computer = (await ws.directory.get({ objectId: status.computerObjectId })).result;
    const values = (name: string) => {
      const key = Object.keys(computer.attributes || {}).find(value => value.toLowerCase() === name.toLowerCase());
      return key ? computer.attributes[key].map((value: any) => value.value) : [];
    };
    return {
      runtimeName: ws.sys.name,
      samAccountName: values('sAMAccountName')[0],
      dnsHostName: values('dNSHostName')[0],
      servicePrincipalNames: values('servicePrincipalName')
    };
  });
  expect(joinedComputerIdentity.runtimeName).toBe(hostname.toUpperCase());
  expect(joinedComputerIdentity.samAccountName).toBe(hostname.toUpperCase() + '
  await expect(member.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(member, dcPassword, undefined, 'TRAINING\\Administrator');
  await runApp(member, 'powershell');
  await command(member, 'whoami');
  const domainOutput = member.locator('.term-page:visible .term-out');
  await expect(domainOutput).toContainText('training\\administrator');
  await command(member, 'whoami /user');
  const domainSidLine = /^training\\administrator[ \t]+(S-1-5-21-(?:\d+-){3}500)\r?$/m;
  await expect(domainOutput).toContainText(domainSidLine);
  expect((await domainOutput.textContent())!.match(domainSidLine)![1]).not.toBe(localSid);
  await expect(domainOutput).not.toContainText(localAccount);

  // Reload the Host itself, not only the selected Windows desktop.
  await page.reload();
  member = await selectMachine(page, 'SERVER02');
  await signIn(member, dcPassword, 'Administrator@' + domain, 'TRAINING\\Administrator');
  await runApp(member, 'sysdm.cpl');
  await expect(dialog(member, 'System Properties').locator('.member')).toHaveText(domain);
});

test('a learner manages direct and nested group membership from ADUC after reload', async ({ page }) => {
  test.setTimeout(180_000);
  let dc = await promoteController(page);

  async function openAd(newFrame: Frame) {
    await signIn(newFrame, dcPassword, undefined, 'TRAINING\\Administrator');
    await runApp(newFrame, 'dsa.msc');
    const aduc = newFrame.locator('.hosted-aduc');
    const tree = aduc.locator('.mmc-tree');
    await tree.getByText(domain, { exact: true }).click();
    return { aduc, tree, list: aduc.locator('.mmc-listwrap'), form: newFrame.locator('.aduc-dlg') };
  }
  let { aduc, tree, list, form } = await openAd(dc);
  const ou = 'GUI-Training';
  const user = 'GUI-Student';
  const child = 'GUI-Students';
  const parent = 'GUI-Resource-Readers';
  const dn = (name: string) => 'CN=' + name + ',OU=' + ou + ',DC=classroom,DC=example,DC=test';

  async function create(kind: 'organizational unit' | 'user' | 'group', name: string, scope?: string) {
    await aduc.getByTitle('Create a new ' + kind + ' in the current container', { exact: true }).click();
    await form.getByLabel('name', { exact: true }).fill(name);
    if (scope) await form.getByLabel('scope', { exact: true }).selectOption(scope);
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function membership(name: string, direction: 'Member Of' | 'Members') {
    await list.getByText(name, { exact: true }).click({ button: 'right' });
    await dc.locator('.menu-item').getByText(direction + '...', { exact: true }).click();
    await expect(form).toContainText(name + ' - ' + direction);
    return form.locator('textarea[readonly]');
  }
  async function change(field: 'addMember' | 'removeMember', name: string) {
    await form.getByLabel(field, { exact: true }).selectOption({ label: dn(name) });
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function closeMembership() {
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(form).toHaveCount(0);
  }

  await create('organizational unit', ou);
  await tree.getByText(ou, { exact: true }).click();
  await create('user', user);
  await create('group', child);
  await create('group', parent, 'DomainLocal');

  await membership(user, 'Member Of');
  await change('addMember', child);
  await membership(child, 'Member Of');
  await change('addMember', parent);

  // A complete Host reload must retain directory objects and membership links.
  await page.reload();
  dc = await selectMachine(page, 'SERVER01');
  ({ aduc, tree, list, form } = await openAd(dc));
  await tree.getByText(ou, { exact: true }).click();
  await expect(list.getByText(user, { exact: true })).toBeVisible();
  await expect(await membership(child, 'Member Of')).toHaveValue(dn(parent));
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
  // Non-recursive Members shows the directly nested group, not its user.
  await expect(await membership(parent, 'Members')).toHaveValue(dn(child));
  await closeMembership();

  await membership(child, 'Member Of');
  await change('removeMember', parent);
  await expect(await membership(parent, 'Members')).toHaveValue('');
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
});

test('whoami /groups reports the captured logon token rather than current ADUC membership', async ({ page }) => {
  const dc = await promoteController(page);
  const admin = 'TRAINING\\Administrator';
  const group = 'Token-Readers';
  const groupLine = /^TRAINING\\Token-Readers[ \t]+S-1-5-21-(?:\d+-){3}\d+(?:[ \t]+.*)?\r?$/m;

  async function readGroups(expected: 'before-change' | 'same-session' | 'new-session') {
    await runApp(dc, 'cmd');
    const output = dc.locator('.term-page:visible .term-out');
    await command(dc, 'whoami /groups', /^[A-Z]:/i);
    await expect(output).toContainText(/^Everyone[ \t]+S-1-1-0(?:[ \t]+.*)?\r?$/m);
    if (expected === 'new-session') await expect(output).toContainText(groupLine);
    else await expect(output).not.toContainText(group);
    const text = await output.textContent();
    await command(dc, 'exit', /^[A-Z]:/i);
    await expect(output).toHaveCount(0);
    return text;
  }

  await signIn(dc, dcPassword, undefined, admin);
  const before = await readGroups('before-change');

  await runApp(dc, 'dsa.msc');
  const aduc = dc.locator('.hosted-aduc');
  const tree = aduc.locator('.mmc-tree');
  const form = dc.locator('.aduc-dlg');
  await tree.getByText(domain, { exact: true }).click();
  await tree.getByText('Users', { exact: true }).click();
  await aduc.getByTitle('Create a new group in the current container', { exact: true }).click();
  await form.getByLabel('name', { exact: true }).fill(group);
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  const adminDn = 'CN=Administrator,CN=Users,DC=classroom,DC=example,DC=test';
  await form.getByLabel('addMember', { exact: true }).selectOption({ label: adminDn });
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  await expect(form.locator('textarea[readonly]')).toHaveValue(adminDn);
  await form.getByRole('button', { name: 'Cancel', exact: true }).click();

  expect(await readGroups('same-session')).toBe(before);
  await dc.getByTitle('Start', { exact: true }).click();
  await dc.locator('.start-user').click();
  await dc.locator('.menu-item').getByText('Sign out', { exact: true }).click();
  await expect(dc.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(dc, dcPassword, undefined, admin);
  await readGroups('new-session');
});
);
  expect(joinedComputerIdentity.dnsHostName).toBe(hostname + '.' + domain);
  expect(joinedComputerIdentity.servicePrincipalNames).toEqual(expect.arrayContaining([
    'HOST/' + hostname,
    'HOST/' + hostname + '.' + domain,
    'RestrictedKrbHost/' + hostname,
    'RestrictedKrbHost/' + hostname + '.' + domain
  ]));
  await memberProperties.getByRole('button', { name: 'OK', exact: true }).click();
  await dialog(member, 'Microsoft Windows').getByRole('button', { name: 'Restart Now', exact: true }).click();
  await expect(member.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(member, dcPassword, undefined, 'TRAINING\\Administrator');
  await runApp(member, 'powershell');
  await command(member, 'whoami');
  const domainOutput = member.locator('.term-page:visible .term-out');
  await expect(domainOutput).toContainText('training\\administrator');
  await command(member, 'whoami /user');
  const domainSidLine = /^training\\administrator[ \t]+(S-1-5-21-(?:\d+-){3}500)\r?$/m;
  await expect(domainOutput).toContainText(domainSidLine);
  expect((await domainOutput.textContent())!.match(domainSidLine)![1]).not.toBe(localSid);
  await expect(domainOutput).not.toContainText(localAccount);

  // Reload the Host itself, not only the selected Windows desktop.
  await page.reload();
  member = await selectMachine(page, 'SERVER02');
  await signIn(member, dcPassword, 'Administrator@' + domain, 'TRAINING\\Administrator');
  await runApp(member, 'sysdm.cpl');
  await expect(dialog(member, 'System Properties').locator('.member')).toHaveText(domain);
});

test('a learner manages direct and nested group membership from ADUC after reload', async ({ page }) => {
  test.setTimeout(180_000);
  let dc = await promoteController(page);

  async function openAd(newFrame: Frame) {
    await signIn(newFrame, dcPassword, undefined, 'TRAINING\\Administrator');
    await runApp(newFrame, 'dsa.msc');
    const aduc = newFrame.locator('.hosted-aduc');
    const tree = aduc.locator('.mmc-tree');
    await tree.getByText(domain, { exact: true }).click();
    return { aduc, tree, list: aduc.locator('.mmc-listwrap'), form: newFrame.locator('.aduc-dlg') };
  }
  let { aduc, tree, list, form } = await openAd(dc);
  const ou = 'GUI-Training';
  const user = 'GUI-Student';
  const child = 'GUI-Students';
  const parent = 'GUI-Resource-Readers';
  const dn = (name: string) => 'CN=' + name + ',OU=' + ou + ',DC=classroom,DC=example,DC=test';

  async function create(kind: 'organizational unit' | 'user' | 'group', name: string, scope?: string) {
    await aduc.getByTitle('Create a new ' + kind + ' in the current container', { exact: true }).click();
    await form.getByLabel('name', { exact: true }).fill(name);
    if (scope) await form.getByLabel('scope', { exact: true }).selectOption(scope);
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function membership(name: string, direction: 'Member Of' | 'Members') {
    await list.getByText(name, { exact: true }).click({ button: 'right' });
    await dc.locator('.menu-item').getByText(direction + '...', { exact: true }).click();
    await expect(form).toContainText(name + ' - ' + direction);
    return form.locator('textarea[readonly]');
  }
  async function change(field: 'addMember' | 'removeMember', name: string) {
    await form.getByLabel(field, { exact: true }).selectOption({ label: dn(name) });
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function closeMembership() {
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(form).toHaveCount(0);
  }

  await create('organizational unit', ou);
  await tree.getByText(ou, { exact: true }).click();
  await create('user', user);
  await create('group', child);
  await create('group', parent, 'DomainLocal');

  await membership(user, 'Member Of');
  await change('addMember', child);
  await membership(child, 'Member Of');
  await change('addMember', parent);

  // A complete Host reload must retain directory objects and membership links.
  await page.reload();
  dc = await selectMachine(page, 'SERVER01');
  ({ aduc, tree, list, form } = await openAd(dc));
  await tree.getByText(ou, { exact: true }).click();
  await expect(list.getByText(user, { exact: true })).toBeVisible();
  await expect(await membership(child, 'Member Of')).toHaveValue(dn(parent));
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
  // Non-recursive Members shows the directly nested group, not its user.
  await expect(await membership(parent, 'Members')).toHaveValue(dn(child));
  await closeMembership();

  await membership(child, 'Member Of');
  await change('removeMember', parent);
  await expect(await membership(parent, 'Members')).toHaveValue('');
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
});

test('whoami /groups reports the captured logon token rather than current ADUC membership', async ({ page }) => {
  const dc = await promoteController(page);
  const admin = 'TRAINING\\Administrator';
  const group = 'Token-Readers';
  const groupLine = /^TRAINING\\Token-Readers[ \t]+S-1-5-21-(?:\d+-){3}\d+(?:[ \t]+.*)?\r?$/m;

  async function readGroups(expected: 'before-change' | 'same-session' | 'new-session') {
    await runApp(dc, 'cmd');
    const output = dc.locator('.term-page:visible .term-out');
    await command(dc, 'whoami /groups', /^[A-Z]:/i);
    await expect(output).toContainText(/^Everyone[ \t]+S-1-1-0(?:[ \t]+.*)?\r?$/m);
    if (expected === 'new-session') await expect(output).toContainText(groupLine);
    else await expect(output).not.toContainText(group);
    const text = await output.textContent();
    await command(dc, 'exit', /^[A-Z]:/i);
    await expect(output).toHaveCount(0);
    return text;
  }

  await signIn(dc, dcPassword, undefined, admin);
  const before = await readGroups('before-change');

  await runApp(dc, 'dsa.msc');
  const aduc = dc.locator('.hosted-aduc');
  const tree = aduc.locator('.mmc-tree');
  const form = dc.locator('.aduc-dlg');
  await tree.getByText(domain, { exact: true }).click();
  await tree.getByText('Users', { exact: true }).click();
  await aduc.getByTitle('Create a new group in the current container', { exact: true }).click();
  await form.getByLabel('name', { exact: true }).fill(group);
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  const adminDn = 'CN=Administrator,CN=Users,DC=classroom,DC=example,DC=test';
  await form.getByLabel('addMember', { exact: true }).selectOption({ label: adminDn });
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  await expect(form.locator('textarea[readonly]')).toHaveValue(adminDn);
  await form.getByRole('button', { name: 'Cancel', exact: true }).click();

  expect(await readGroups('same-session')).toBe(before);
  await dc.getByTitle('Start', { exact: true }).click();
  await dc.locator('.start-user').click();
  await dc.locator('.menu-item').getByText('Sign out', { exact: true }).click();
  await expect(dc.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(dc, dcPassword, undefined, admin);
  await readGroups('new-session');
});
);
  expect(joinedComputerIdentity.dnsHostName).toBe(hostname + '.' + domain);
  expect(joinedComputerIdentity.servicePrincipalNames).toEqual(expect.arrayContaining([
    'HOST/' + hostname,
    'HOST/' + hostname + '.' + domain,
    'RestrictedKrbHost/' + hostname,
    'RestrictedKrbHost/' + hostname + '.' + domain
  ]));
  await memberProperties.getByRole('button', { name: 'OK', exact: true }).click();
  await dialog(member, 'Microsoft Windows').getByRole('button', { name: 'Restart Now', exact: true }).click();
  await expect(member.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(member, dcPassword, undefined, 'TRAINING\\Administrator');
  await runApp(member, 'powershell');
  await command(member, 'whoami');
  const domainOutput = member.locator('.term-page:visible .term-out');
  await expect(domainOutput).toContainText('training\\administrator');
  await command(member, 'whoami /user');
  const domainSidLine = /^training\\administrator[ \t]+(S-1-5-21-(?:\d+-){3}500)\r?$/m;
  await expect(domainOutput).toContainText(domainSidLine);
  expect((await domainOutput.textContent())!.match(domainSidLine)![1]).not.toBe(localSid);
  await expect(domainOutput).not.toContainText(localAccount);

  // Reload the Host itself, not only the selected Windows desktop.
  await page.reload();
  member = await selectMachine(page, 'SERVER02');
  await signIn(member, dcPassword, 'Administrator@' + domain, 'TRAINING\\Administrator');
  await runApp(member, 'sysdm.cpl');
  await expect(dialog(member, 'System Properties').locator('.member')).toHaveText(domain);
});

test('a learner manages direct and nested group membership from ADUC after reload', async ({ page }) => {
  test.setTimeout(180_000);
  let dc = await promoteController(page);

  async function openAd(newFrame: Frame) {
    await signIn(newFrame, dcPassword, undefined, 'TRAINING\\Administrator');
    await runApp(newFrame, 'dsa.msc');
    const aduc = newFrame.locator('.hosted-aduc');
    const tree = aduc.locator('.mmc-tree');
    await tree.getByText(domain, { exact: true }).click();
    return { aduc, tree, list: aduc.locator('.mmc-listwrap'), form: newFrame.locator('.aduc-dlg') };
  }
  let { aduc, tree, list, form } = await openAd(dc);
  const ou = 'GUI-Training';
  const user = 'GUI-Student';
  const child = 'GUI-Students';
  const parent = 'GUI-Resource-Readers';
  const dn = (name: string) => 'CN=' + name + ',OU=' + ou + ',DC=classroom,DC=example,DC=test';

  async function create(kind: 'organizational unit' | 'user' | 'group', name: string, scope?: string) {
    await aduc.getByTitle('Create a new ' + kind + ' in the current container', { exact: true }).click();
    await form.getByLabel('name', { exact: true }).fill(name);
    if (scope) await form.getByLabel('scope', { exact: true }).selectOption(scope);
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function membership(name: string, direction: 'Member Of' | 'Members') {
    await list.getByText(name, { exact: true }).click({ button: 'right' });
    await dc.locator('.menu-item').getByText(direction + '...', { exact: true }).click();
    await expect(form).toContainText(name + ' - ' + direction);
    return form.locator('textarea[readonly]');
  }
  async function change(field: 'addMember' | 'removeMember', name: string) {
    await form.getByLabel(field, { exact: true }).selectOption({ label: dn(name) });
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function closeMembership() {
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(form).toHaveCount(0);
  }

  await create('organizational unit', ou);
  await tree.getByText(ou, { exact: true }).click();
  await create('user', user);
  await create('group', child);
  await create('group', parent, 'DomainLocal');

  await membership(user, 'Member Of');
  await change('addMember', child);
  await membership(child, 'Member Of');
  await change('addMember', parent);

  // A complete Host reload must retain directory objects and membership links.
  await page.reload();
  dc = await selectMachine(page, 'SERVER01');
  ({ aduc, tree, list, form } = await openAd(dc));
  await tree.getByText(ou, { exact: true }).click();
  await expect(list.getByText(user, { exact: true })).toBeVisible();
  await expect(await membership(child, 'Member Of')).toHaveValue(dn(parent));
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
  // Non-recursive Members shows the directly nested group, not its user.
  await expect(await membership(parent, 'Members')).toHaveValue(dn(child));
  await closeMembership();

  await membership(child, 'Member Of');
  await change('removeMember', parent);
  await expect(await membership(parent, 'Members')).toHaveValue('');
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
});

test('whoami /groups reports the captured logon token rather than current ADUC membership', async ({ page }) => {
  const dc = await promoteController(page);
  const admin = 'TRAINING\\Administrator';
  const group = 'Token-Readers';
  const groupLine = /^TRAINING\\Token-Readers[ \t]+S-1-5-21-(?:\d+-){3}\d+(?:[ \t]+.*)?\r?$/m;

  async function readGroups(expected: 'before-change' | 'same-session' | 'new-session') {
    await runApp(dc, 'cmd');
    const output = dc.locator('.term-page:visible .term-out');
    await command(dc, 'whoami /groups', /^[A-Z]:/i);
    await expect(output).toContainText(/^Everyone[ \t]+S-1-1-0(?:[ \t]+.*)?\r?$/m);
    if (expected === 'new-session') await expect(output).toContainText(groupLine);
    else await expect(output).not.toContainText(group);
    const text = await output.textContent();
    await command(dc, 'exit', /^[A-Z]:/i);
    await expect(output).toHaveCount(0);
    return text;
  }

  await signIn(dc, dcPassword, undefined, admin);
  const before = await readGroups('before-change');

  await runApp(dc, 'dsa.msc');
  const aduc = dc.locator('.hosted-aduc');
  const tree = aduc.locator('.mmc-tree');
  const form = dc.locator('.aduc-dlg');
  await tree.getByText(domain, { exact: true }).click();
  await tree.getByText('Users', { exact: true }).click();
  await aduc.getByTitle('Create a new group in the current container', { exact: true }).click();
  await form.getByLabel('name', { exact: true }).fill(group);
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  const adminDn = 'CN=Administrator,CN=Users,DC=classroom,DC=example,DC=test';
  await form.getByLabel('addMember', { exact: true }).selectOption({ label: adminDn });
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  await expect(form.locator('textarea[readonly]')).toHaveValue(adminDn);
  await form.getByRole('button', { name: 'Cancel', exact: true }).click();

  expect(await readGroups('same-session')).toBe(before);
  await dc.getByTitle('Start', { exact: true }).click();
  await dc.locator('.start-user').click();
  await dc.locator('.menu-item').getByText('Sign out', { exact: true }).click();
  await expect(dc.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(dc, dcPassword, undefined, admin);
  await readGroups('new-session');
});
);
  expect(joinedComputerIdentity.dnsHostName).toBe(hostname + '.' + domain);
  expect(joinedComputerIdentity.servicePrincipalNames).toEqual(expect.arrayContaining([
    'HOST/' + hostname,
    'HOST/' + hostname + '.' + domain,
    'RestrictedKrbHost/' + hostname,
    'RestrictedKrbHost/' + hostname + '.' + domain
  ]));
  await memberProperties.getByRole('button', { name: 'OK', exact: true }).click();
  await dialog(member, 'Microsoft Windows').getByRole('button', { name: 'Restart Now', exact: true }).click();
  await expect(member.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(member, dcPassword, undefined, 'TRAINING\\Administrator');
  await runApp(member, 'powershell');
  await command(member, 'whoami');
  const domainOutput = member.locator('.term-page:visible .term-out');
  await expect(domainOutput).toContainText('training\\administrator');
  await command(member, 'whoami /user');
  const domainSidLine = /^training\\administrator[ \t]+(S-1-5-21-(?:\d+-){3}500)\r?$/m;
  await expect(domainOutput).toContainText(domainSidLine);
  expect((await domainOutput.textContent())!.match(domainSidLine)![1]).not.toBe(localSid);
  await expect(domainOutput).not.toContainText(localAccount);

  // Reload the Host itself, not only the selected Windows desktop.
  await page.reload();
  member = await selectMachine(page, 'SERVER02');
  await signIn(member, dcPassword, 'Administrator@' + domain, 'TRAINING\\Administrator');
  await runApp(member, 'sysdm.cpl');
  await expect(dialog(member, 'System Properties').locator('.member')).toHaveText(domain);
});

test('a learner manages direct and nested group membership from ADUC after reload', async ({ page }) => {
  test.setTimeout(180_000);
  let dc = await promoteController(page);

  async function openAd(newFrame: Frame) {
    await signIn(newFrame, dcPassword, undefined, 'TRAINING\\Administrator');
    await runApp(newFrame, 'dsa.msc');
    const aduc = newFrame.locator('.hosted-aduc');
    const tree = aduc.locator('.mmc-tree');
    await tree.getByText(domain, { exact: true }).click();
    return { aduc, tree, list: aduc.locator('.mmc-listwrap'), form: newFrame.locator('.aduc-dlg') };
  }
  let { aduc, tree, list, form } = await openAd(dc);
  const ou = 'GUI-Training';
  const user = 'GUI-Student';
  const child = 'GUI-Students';
  const parent = 'GUI-Resource-Readers';
  const dn = (name: string) => 'CN=' + name + ',OU=' + ou + ',DC=classroom,DC=example,DC=test';

  async function create(kind: 'organizational unit' | 'user' | 'group', name: string, scope?: string) {
    await aduc.getByTitle('Create a new ' + kind + ' in the current container', { exact: true }).click();
    await form.getByLabel('name', { exact: true }).fill(name);
    if (scope) await form.getByLabel('scope', { exact: true }).selectOption(scope);
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function membership(name: string, direction: 'Member Of' | 'Members') {
    await list.getByText(name, { exact: true }).click({ button: 'right' });
    await dc.locator('.menu-item').getByText(direction + '...', { exact: true }).click();
    await expect(form).toContainText(name + ' - ' + direction);
    return form.locator('textarea[readonly]');
  }
  async function change(field: 'addMember' | 'removeMember', name: string) {
    await form.getByLabel(field, { exact: true }).selectOption({ label: dn(name) });
    await form.getByRole('button', { name: 'OK', exact: true }).click();
    await expect(form).toHaveCount(0);
  }
  async function closeMembership() {
    await form.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(form).toHaveCount(0);
  }

  await create('organizational unit', ou);
  await tree.getByText(ou, { exact: true }).click();
  await create('user', user);
  await create('group', child);
  await create('group', parent, 'DomainLocal');

  await membership(user, 'Member Of');
  await change('addMember', child);
  await membership(child, 'Member Of');
  await change('addMember', parent);

  // A complete Host reload must retain directory objects and membership links.
  await page.reload();
  dc = await selectMachine(page, 'SERVER01');
  ({ aduc, tree, list, form } = await openAd(dc));
  await tree.getByText(ou, { exact: true }).click();
  await expect(list.getByText(user, { exact: true })).toBeVisible();
  await expect(await membership(child, 'Member Of')).toHaveValue(dn(parent));
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
  // Non-recursive Members shows the directly nested group, not its user.
  await expect(await membership(parent, 'Members')).toHaveValue(dn(child));
  await closeMembership();

  await membership(child, 'Member Of');
  await change('removeMember', parent);
  await expect(await membership(parent, 'Members')).toHaveValue('');
  await closeMembership();
  await expect(await membership(child, 'Members')).toHaveValue(dn(user));
  await closeMembership();
});

test('whoami /groups reports the captured logon token rather than current ADUC membership', async ({ page }) => {
  const dc = await promoteController(page);
  const admin = 'TRAINING\\Administrator';
  const group = 'Token-Readers';
  const groupLine = /^TRAINING\\Token-Readers[ \t]+S-1-5-21-(?:\d+-){3}\d+(?:[ \t]+.*)?\r?$/m;

  async function readGroups(expected: 'before-change' | 'same-session' | 'new-session') {
    await runApp(dc, 'cmd');
    const output = dc.locator('.term-page:visible .term-out');
    await command(dc, 'whoami /groups', /^[A-Z]:/i);
    await expect(output).toContainText(/^Everyone[ \t]+S-1-1-0(?:[ \t]+.*)?\r?$/m);
    if (expected === 'new-session') await expect(output).toContainText(groupLine);
    else await expect(output).not.toContainText(group);
    const text = await output.textContent();
    await command(dc, 'exit', /^[A-Z]:/i);
    await expect(output).toHaveCount(0);
    return text;
  }

  await signIn(dc, dcPassword, undefined, admin);
  const before = await readGroups('before-change');

  await runApp(dc, 'dsa.msc');
  const aduc = dc.locator('.hosted-aduc');
  const tree = aduc.locator('.mmc-tree');
  const form = dc.locator('.aduc-dlg');
  await tree.getByText(domain, { exact: true }).click();
  await tree.getByText('Users', { exact: true }).click();
  await aduc.getByTitle('Create a new group in the current container', { exact: true }).click();
  await form.getByLabel('name', { exact: true }).fill(group);
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  const adminDn = 'CN=Administrator,CN=Users,DC=classroom,DC=example,DC=test';
  await form.getByLabel('addMember', { exact: true }).selectOption({ label: adminDn });
  await form.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(form).toHaveCount(0);
  await aduc.locator('.mmc-listwrap').getByText(group, { exact: true }).click({ button: 'right' });
  await dc.locator('.menu-item').getByText('Members...', { exact: true }).click();
  await expect(form.locator('textarea[readonly]')).toHaveValue(adminDn);
  await form.getByRole('button', { name: 'Cancel', exact: true }).click();

  expect(await readGroups('same-session')).toBe(before);
  await dc.getByTitle('Start', { exact: true }).click();
  await dc.locator('.start-user').click();
  await dc.locator('.menu-item').getByText('Sign out', { exact: true }).click();
  await expect(dc.locator('#overlays .overlay.lock')).toBeVisible();
  await signIn(dc, dcPassword, undefined, admin);
  await readGroups('new-session');
});
