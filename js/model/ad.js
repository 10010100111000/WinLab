/* AD DS forest promotion through the machine directory client. */
(function () {
  'use strict';
  const WS = window.WS, U = WS.util;
  const LEVELS = { win2016: 'Windows2016Forest', winthreshold: 'Windows2016Forest', '7': 'Windows2016Forest', windows2016forest: 'Windows2016Forest', windows2016domain: 'Windows2016Forest',
    win2025: 'Windows2025Forest', '10': 'Windows2025Forest', windows2025forest: 'Windows2025Forest', windows2025domain: 'Windows2025Forest' };

  function validateDomainName(name) {
    name = String(name || '').trim().replace(/\.$/, '');
    if (!name) return 'You must specify a domain name.';
    if (!name.includes('.')) return `The domain name "${name}" is a single-label DNS name. Single-label domain names are not supported. Specify a fully qualified domain name, for example contoso.com.`;
    if (name.length > 64 || !name.split('.').every(l => /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l)) || /^\d+$/.test(name.split('.').pop())) {
      return `The domain name "${name}" is not a valid DNS domain name. DNS names can contain letters (a-z, A-Z), numbers (0-9) and hyphens, separated by periods.`;
    }
    return null;
  }
  const defaultNetbios = domain => String(domain).split('.')[0].toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 15);

  const promotionPending = () => (WS.sys.view().hostedPromotion?.status === 'pending');
  let hostedPromotionBusy = false;

  /** The wizard's Prerequisites Check page: { errors[], warnings[] } */
  function prereqCheck(o = {}) {
    const errors = [], warnings = [];
    if (!WS.features.isInstalled('AD-Domain-Services')) errors.push('The Active Directory Domain Services role is not installed on this server.');
    if (WS.sys.isDC() && !promotionPending()) errors.push('This server is already a domain controller.');
    if (WS.sys.restartPending()) errors.push('A restart is pending on this server. Restart the server before you promote it to a domain controller.');
    const dErr = validateDomainName(o.domainName);
    if (o.domainName !== undefined && dErr) errors.push(dErr);
    const nb = o.netbios || (o.domainName ? defaultNetbios(o.domainName) : '');
    if (o.domainName !== undefined && (!nb || nb.length > 15 || /[.\\/:*?"<>|]/.test(nb))) errors.push(`The NetBIOS domain name "${nb}" is not valid.`);
    if (o.safeModePassword !== undefined) {
      if (!o.safeModePassword) errors.push('You must supply a Directory Services Restore Mode (DSRM) password.');
      else if (U.checkPassword(o.safeModePassword, { minLength: (8) })) errors.push('Verification of the Directory Services Restore Mode (DSRM) password failed. The password does not meet the length, complexity, or history requirements of the domain.');
    }

    warnings.push('Windows Server 2025 domain controllers have a default for the security setting named "Allow cryptography algorithms compatible with Windows NT 4.0" that prevents weaker cryptography algorithms when establishing security channel sessions.\n\nFor more information about this setting, see Knowledge Base article 942564 (http://go.microsoft.com/fwlink/?LinkId=104751).');

    if (o.installDns !== false) warnings.push('A delegation for this DNS server cannot be created because the authoritative parent zone cannot be found or it does not run Windows DNS server. If you are integrating with an existing DNS infrastructure, you should manually create a delegation to this DNS server in the parent zone to ensure reliable name resolution from outside the domain "' + (o.domainName || '') + '". Otherwise, no action is required.');
    return { errors, warnings };
  }

  // Shared production path for the GUI wizard and ADDSDeployment cmdlets.
  // Host prerequisite checks are read-only and do not send DSRM credentials.
  async function checkForestPrerequisites(o = {}) {
    const check = prereqCheck(o);

    const { errors, warnings } = check;
    const forestMode = LEVELS[String(o.forestMode || 'Win2025').toLowerCase()];
    const domainMode = LEVELS[String(o.domainMode || o.forestMode || 'Win2025').toLowerCase()];
    if (!forestMode || !domainMode || forestMode !== domainMode) {
      errors.push('Hosted promotion supports matching Windows Server 2016 or Windows Server 2025 forest and domain functional levels.');
    }
    // Real AD allows custom database/log/SYSVOL folders; the Host records
    // the chosen locations on the DC state instead of rejecting them.
    for (const key of ['databasePath', 'logPath', 'sysvolPath']) {
      if (o[key] && !/^[A-Za-z]:\\[^<>:"|?*]*$/.test(String(o[key]).trim())) {
        errors.push('The ' + key + ' "' + o[key] + '" is not valid. Specify a folder on a local fixed NTFS volume.');
      }
    }
    if (o.safeModePassword !== undefined && String(o.safeModePassword).length > 1024) errors.push('The DSRM password is too long.');
    if (!promotionAdministratorPassword()) errors.push('Sign in as the lab’s local Administrator before promoting the server.');
    if (errors.length) return check;
    const request = {
      domainDnsName: String(o.domainName).trim().replace(/\.$/, '').toLowerCase(),
      netbiosName: (o.netbios || defaultNetbios(o.domainName)).toUpperCase(),
      functionalLevel: forestMode === 'Windows2016Forest' ? 'WindowsServer2016' : 'WindowsServer2025'
    };
    for (const key of ['databasePath', 'logPath', 'sysvolPath']) {
      if (o[key]) request[key] = String(o[key]).trim();
    }
    try {
      await WS.runtime.publishMachineFactsAndWait();
      const preflight = await WS.directory.preflight(request);
      const pending = WS.sys.view().hostedPromotion;
      if (preflight.result.mode === 'resume') {
        const { domain, domainController: dc } = preflight.result;
        if (dc.promotionState === 'active' && !promotionPending()) {
          errors.push('This Domain Controller is already active; a new promotion is not permitted.');
        } else if (pending && (pending.domainId !== domain.id || pending.domainControllerId !== dc.id)) {
          errors.push('The saved promotion reference does not match the Host Directory.');
        } else {
          warnings.push('An interrupted promotion for this Forest will be resumed. Its original DSRM credential is retained.');
        }
      } else if (pending) {
        errors.push('The saved promotion reference no longer exists in the Host Directory.');
      }
      return { ...check, request, preflight };
    } catch (cause) {
      errors.push((cause.code ? cause.code + ': ' : '') + (cause.message || 'Host prerequisite validation failed.'));
      return check;
    }
  }

  function promotionAdministratorPassword() {
    const preset = WS.runtime.autoLogon;
    const session = WS.session;
    if (session?.loggedIn && /-500$/.test(session.principalSid || '') && preset?.username.toLowerCase() === 'administrator') {
      return preset.password;
    }
    return null;
  }

  async function installForest(o) {
    if (hostedPromotionBusy) return { ok: false, code: 'PromotionInProgress', error: 'A promotion is already running.' };
    hostedPromotionBusy = true;
    const administratorPassword = promotionAdministratorPassword();
    try {
      const check = await checkForestPrerequisites(o);
      if (check.errors.length) return { ok: false, code: 'Prerequisites', error: check.errors[0], errors: check.errors, warnings: check.warnings };
      if (!o.safeModePassword || String(o.safeModePassword).length < 8) {
        return { ok: false, code: 'Prerequisites', error: 'A DSRM password of at least eight characters is required.' };
      }
      const D = WS.directory;
      const fail = (code, message) => { const e = new Error(message); e.code = code; return e; };
      const resuming = check.preflight?.result?.mode === 'resume';
      const provision = resuming ? check.preflight : await D.bootstrap({ ...check.request, dsrmPassword: o.safeModePassword });
      const { domain, domainController: dc } = provision?.result || {};
      if (!domain?.id || !domain.dnsName || !dc?.id) {
        throw fail('PromotionContract', 'The Host did not return the provisioned domain and domain controller references.');
      }

      // Persist the promotion reference on the machine so interrupted activation can resume.
      const promotion = {
        status: 'pending', domainId: domain.id, domainControllerId: dc.id,
        dnsName: domain.dnsName, netbiosName: domain.netbiosName
      };
      WS.kvm.machine().setDomain(domain.dnsName);
      WS.sys.update({ hostedPromotion: promotion });
      WS.store.machineDomain('firewall').networkCategory = 'DomainAuthenticated';
      const netlogon = WS.svc.setStartup('Netlogon', 'Automatic');
      if (!netlogon.ok) throw new Error(netlogon.error);
      for (const name of ['NTDS', 'Kdc', 'ADWS', 'Netlogon']) {
        const result = await WS.svc.start(name);
        if (!result.ok) throw new Error(result.error || ('Could not start ' + name));
      }
      if (o.installDns !== false) {
        const installed = await WS.features.install(['DNS'], { includeManagementTools: true });
        if (!installed.ok) throw new Error(installed.error || 'DNS role installation failed.');
        if (!WS.features.isInstalled('DNS')) throw new Error('Restart the server to finish DNS role installation, then resume promotion.');
        const running = await WS.svc.start('DNS');
        if (!running.ok) throw new Error(running.error || 'DNS service could not be started.');
        await WS.protocol.dns.syncService();
      }
      WS.store.changed('system', 'services', 'firewall');
      if (await WS.store.save() === false) throw new Error('The Host could not persist the pending Machine configuration.');
      await WS.runtime.publishMachineFactsAndWait();
      const smb = await WS.features.install(['FS-FileServer']);
      if (!smb.ok) throw fail(smb.code || 'PromotionSmb', smb.error);
      const lanmanServer = await WS.svc.start('LanmanServer');
      if (!lanmanServer.ok) throw fail(lanmanServer.code || 'PromotionSmb', lanmanServer.error);
      await WS.protocol.smb.syncService(true, 'running', ['CIFS/' + WS.sys.fqdn()]);
      const activation = await D.activate(dc.id);
      let directoryRevision = activation.directoryRevision;
      if (o.installDns !== false) {
        const registration = await D.registerDns(dc.id, directoryRevision);
        directoryRevision = registration.directoryRevision;
        // Set the DC's own DNS client to its registered static address using
        // the canonical Network Engine, never the standalone DNS model.
        const endpoint = registration?.result?.endpoints?.[0];
        if (!endpoint?.interfaceId || !endpoint.address) {
          throw fail('PromotionContract', 'The Host did not return a registered DNS endpoint for this domain controller.');
        }
        const nic = WS.net.adapters().find(adapter => adapter.ip === endpoint.address);
        if (!nic) throw fail('PromotionContract', 'The registered DNS endpoint is not assigned to this machine.');
        const configured = WS.net.setDnsServers(nic.interfaceId, [endpoint.address]);
        if (!configured.ok) throw fail(configured.code || 'PromotionDns', configured.error);
      }
      try {
        // Match the existing standalone simulator's initial Administrator
        // behavior without creating a local copy of the Host directory.
        await D.initializeAdministrator(administratorPassword, directoryRevision);
      } catch (cause) {
        if (!resuming || cause.code !== 'DIRECTORY_NOT_AUTHORIZED') throw cause;
        // A previous attempt may have committed the initial verifier but lost
        // its response. Prove that the password is already valid; never reset it.
        await D.signIn('Administrator', administratorPassword);
        await D.signOut();
      }

      WS.features.completePostTask('adds');
      promotion.status = 'complete';
      WS.sys.update({ hostedPromotion: promotion });
      WS.sys.requireReboot('adds');
      WS.store.changed('system', 'features', 'services');
      if (await WS.store.save() === false) {
        promotion.status = 'pending';
        WS.sys.update({ hostedPromotion: promotion, pendingReboot: WS.sys.view().pendingReboot.filter(tag => tag !== 'adds') });
        throw new Error('The Host could not persist the completed Machine configuration. Resume promotion to verify the existing Forest.');
      }
      if (!o.noReboot) setTimeout(() => WS.shell.restart(), 0);
      return { ok: true, warnings: check.warnings, restartNeeded: true, domainId: domain.id, domainControllerId: dc.id };
    } catch (cause) {
      WS.store.changed('system', 'services', 'firewall');
      return { ok: false, code: cause.code || 'PromotionFailed', error: cause.message || 'Host promotion failed.' };
    } finally {
      hostedPromotionBusy = false;
    }
  }

  /** installForest({ domainName, netbios, safeModePassword, forestMode, domainMode, installDns = true, noReboot,
   *                 databasePath, logPath, sysvolPath }) - paths default to C:\Windows\NTDS and C:\Windows\SYSVOL. */
  WS.ad = { validateDomainName, defaultNetbios, prereqCheck, checkForestPrerequisites, promotionPending, installForest };
})();
