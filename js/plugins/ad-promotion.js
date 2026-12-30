/* AD DS promotion plugin for the machine bound to this desktop. */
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

  const promotionPending = () => (WS.sys.view().dcPromotion?.status === 'pending');
  const machine = WS.kvm.machine();
  const busyKey = 'ad.promotion.inProgress';
  const rebootKey = 'ad.promotion.rebootRequired';
  const services = ['NTDS', 'Kdc', 'ADWS', 'Netlogon'];
  const savedPromotion = () => WS.sys.view().dcPromotion;
  const fail = (code, message) => Object.assign(new Error(message), { code });

  function promotionStatus() {
    const record = savedPromotion();
    if (!record) return { phase: 'idle', restartRequired: false };
    return {
      operationId: record.domainControllerId, domainId: record.domainId, dcId: record.domainControllerId,
      domainName: record.dnsName, phase: record.phase || (record.status === 'pending' ? 'directory-prepared' : 'complete'),
      restartRequired: record.phase === 'awaiting-reboot' || WS.sys.view().pendingReboot.includes('adds'),
      ...(record.failure ? { failure: record.failure } : {})
    };
  }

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
  async function preflight(o = {}, credentials = {}) {
    o = { ...o, safeModePassword: credentials.dsrmPassword ?? o.safeModePassword };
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
    if (!administratorAuthorized()) errors.push('Sign in as Administrator on this machine before promoting or resuming.');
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
      const preflight = await WS.directory.preflight(request);
      const pending = WS.sys.view().dcPromotion;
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

  function administratorAuthorized() {
    const session = WS.session;
    return !!(session?.loggedIn && /-500$/.test(session.principalSid || '') &&
      (session.accountAuthority === 'local' || (promotionPending() && session.accountAuthority === 'domain')));
  }

  async function checkpoint(record, patch) {
    if (WS.context.signal.aborted) throw fail('RuntimeNotReady', 'The machine desktop has closed.');
    Object.assign(record, patch);
    WS.sys.update({ dcPromotion: record });
    await WS.runtime.flush();
  }

  function promoteForest(options, credentials = {}) {
    return runPromotion(options, credentials);
  }

  async function resumePromotion(operationId, credentials = {}, controls = {}) {
    const record = savedPromotion();
    if (!record || !promotionPending() || record.domainControllerId !== operationId) {
      return { ok: false, code: 'PromotionNotFound', error: 'There is no matching pending promotion.' };
    }
    return runPromotion({ ...record.options, domainName: record.dnsName, netbios: record.netbiosName,
      ...(record.options ? {} : controls.options), noReboot: controls.noReboot }, credentials);
  }

  async function runPromotion(options, credentials) {
    if (machine.getVolatile(busyKey)) {
      return { ok: false, code: 'PromotionInProgress', error: 'A promotion is already running.' };
    }
    machine.setVolatile(busyKey, true);
    const { safeModePassword, noReboot, ...o } = options;
    const dsrmPassword = credentials.dsrmPassword ?? safeModePassword;
    let record = promotionPending() ? savedPromotion() : null;
    let step = 'preflight';
    try {
      const check = await preflight(o, { dsrmPassword });
      if (check.errors.length) {
        return { ok: false, code: 'Prerequisites', error: check.errors[0], errors: check.errors, warnings: check.warnings };
      }
      const preset = WS.runtime.autoLogon;
      const administratorPassword = credentials.administratorPassword ??
        (preset?.username.toLowerCase() === 'administrator' ? preset.password : undefined);
      step = 'prepare-administrator';
      if (!record?.administratorReady && !administratorPassword) {
        throw fail('AdministratorCredentialRequired', 'Supply the current Administrator credential to continue promotion.');
      }
      step = 'prepare-directory';
      const D = WS.directory;
      const resuming = check.preflight.result.mode === 'resume';
      if (!resuming && !dsrmPassword) throw fail('Prerequisites', 'A DSRM password is required to create the forest.');
      const provision = resuming ? check.preflight : await D.bootstrap({ ...check.request, dsrmPassword });
      const { domain, domainController: dc } = provision.result;
      if (!domain?.id || !domain.dnsName || !dc?.id) throw fail('PromotionContract', 'Directory provisioning returned incomplete references.');
      record = {
        ...record, status: 'pending', phase: record?.phase || 'directory-prepared',
        domainId: domain.id, domainControllerId: dc.id, dnsName: domain.dnsName, netbiosName: domain.netbiosName,
        options: record?.options || {
          forestMode: o.forestMode, domainMode: o.domainMode, installDns: o.installDns !== false,
          databasePath: check.request.databasePath, logPath: check.request.logPath, sysvolPath: check.request.sysvolPath
        }
      };
      await checkpoint(record, { failure: undefined });

      step = 'start-services';
      for (const name of services) {
        machine.services.setStartupType(name, 'auto');
        await machine.services.start(name);
      }
      if (record.options.installDns !== false) {
        const installed = await WS.features.install(['DNS'], { includeManagementTools: true });
        if (!installed.ok) throw fail(installed.code || 'PromotionDns', installed.error);
        if (!WS.features.isInstalled('DNS')) throw fail('RestartRequired', 'Restart to finish DNS installation, then resume promotion.');
        await machine.services.start('DNS');
        await WS.protocol.dns.syncService();
      }
      const smb = await WS.features.install(['FS-FileServer']);
      if (!smb.ok) throw fail(smb.code || 'PromotionSmb', smb.error);
      await machine.services.start('LanmanServer');
      await WS.protocol.smb.syncService(true, 'running', ['CIFS/' + machine.identity.computerName + '.' + domain.dnsName]);
      await WS.runtime.flush();

      step = 'prepare-administrator';
      if (!record.administratorReady) {
        if (dc.promotionState === 'active') {
          // Recover saves made by the previous workflow, which activated before setting the password.
          try {
            await D.initializeAdministrator(administratorPassword, provision.directoryRevision);
          } catch (error) {
            if (error.code !== 'DIRECTORY_NOT_AUTHORIZED') throw error;
            if (WS.session.accountAuthority !== 'domain') {
              await D.signIn('Administrator', administratorPassword);
              await D.signOut();
            }
          }
        } else {
          await D.prepareForestAdministrator(administratorPassword, provision.directoryRevision);
        }
        await checkpoint(record, { phase: 'administrator-prepared', administratorReady: true });
      }

      step = 'activate-directory';
      const activation = await D.activate(dc.id);
      machine.setDomain(domain.dnsName);
      WS.store.machineDomain('firewall').networkCategory = 'DomainAuthenticated';
      WS.store.changed('firewall');
      await checkpoint(record, { phase: 'directory-active' });
      step = 'register-dns';
      if (record.options.installDns !== false) {
        const registration = await D.registerDns(dc.id, activation.directoryRevision);
        const endpoint = registration?.result?.endpoints?.[0];
        if (!endpoint?.interfaceId || !endpoint.address) throw fail('PromotionContract', 'DNS registration returned no endpoint.');
        const nic = WS.net.adapters().find(adapter => adapter.ip === endpoint.address);
        if (!nic) throw fail('PromotionContract', 'The registered DNS address is not assigned to this machine.');
        const configured = WS.net.setDnsServers(nic.interfaceId, [endpoint.address]);
        if (!configured.ok) throw fail(configured.code || 'PromotionDns', configured.error);
      }

      step = 'save-restart-required';
      machine.setVolatile(rebootKey, true);
      WS.sys.requireReboot('adds');
      await checkpoint(record, { status: 'awaiting-reboot', phase: 'awaiting-reboot' });
      if (!noReboot) setTimeout(() => WS.shell.restart().catch(WS.runtime.reportError), 0);
      return { ...promotionStatus(), ok: true, warnings: check.warnings, restartNeeded: true, domainControllerId: dc.id };
    } catch (error) {
      const code = error.code || 'PromotionFailed';
      if (record && !WS.context.signal.aborted) {
        try {
          await checkpoint(record, { status: 'pending', failure: { code, step, retryable: true } });
        } catch (persistError) {
          WS.runtime.reportError(persistError);
        }
      }
      return { ...promotionStatus(), ok: false, code, error: error.message };
    } finally {
      machine.deleteVolatile(busyKey);
    }
  }

  async function finishPromotionAfterBoot() {
    const record = savedPromotion();
    if (record?.status === 'pending') {
      const { result: controllers } = await WS.directory.controllers({ domainId: record.domainId });
      if (controllers.some(dc => dc.id === record.domainControllerId && dc.promotionState === 'active')) {
        machine.setDomain(record.dnsName);
      }
    }
    if (record?.phase !== 'awaiting-reboot' || machine.getVolatile(rebootKey)) return;
    const required = record.options?.installDns === false ? services : [...services, 'DNS'];
    const stopped = [...required, 'LanmanServer'].find(name => machine.services.get(name)?.status !== 'running');
    if (stopped) throw fail('PromotionServiceNotRunning', stopped + ' failed to start after promotion.');
    WS.features.completePostTask('adds');
    await checkpoint(record, { status: 'complete', phase: 'complete', failure: undefined });
  }

  WS.ad = WS.plugins.registerMachinePlugin('ad-promotion', {
    validateDomainName, defaultNetbios, prereqCheck, promotionPending, promotionStatus,
    preflight, promoteForest, resumePromotion, finishPromotionAfterBoot,
    checkForestPrerequisites: preflight, installForest: promoteForest
  });
})();
