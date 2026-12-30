/* Entry point for one machine desktop. */
(function () {
  'use strict';
  const WS = window.WS;

  function showRuntimeError(error) {
    const screen = document.getElementById('screen') || document.body;
    const panel = document.createElement('div');
    panel.style.cssText = 'position:absolute;inset:0;z-index:99999;background:#101820;color:#f4f7fb;display:flex;align-items:center;justify-content:center;font:14px Segoe UI,Arial,sans-serif;padding:24px;box-sizing:border-box';
    const card = document.createElement('div');
    card.style.cssText = 'max-width:620px;background:#1b2935;border:1px solid #415365;border-radius:10px;padding:24px;box-shadow:0 18px 50px #0008';
    const title = document.createElement('h1');
    title.textContent = 'Unable to start Windows Desktop';
    title.style.cssText = 'font-size:20px;margin:0 0 12px';
    const detail = document.createElement('p');
    detail.textContent = error && error.message ? error.message : String(error);
    detail.style.cssText = 'line-height:1.6;color:#d4dde6;margin:0';
    card.append(title, detail);
    panel.appendChild(card);
    screen.appendChild(panel);
  }

  WS.startDesktop = async function () {
    try {
      const init = await WS.runtime.start();
      if (WS.plugins && typeof WS.plugins.configure === 'function') {
        WS.plugins.configure(init.labCapabilities);
      }
      WS.store.load(init.desktopState);
      try {
        await WS.ad?.finishPromotionAfterBoot?.();
      } catch (error) {
        WS.runtime.reportError(error);
      }
      if (WS.sam.available()) await WS.sam.refresh();
      const machine = WS.kvm.machine();
      if (WS.sys && typeof WS.sys.onBoot === 'function') {
        WS.sys.onBoot();
      }

      const cred = WS.runtime.autoLogon;
      if (cred?.username && cred.password) {
        try {
          if (WS.sys.isDC()) {
            // Promotion seeds the domain Administrator with the preset password.
            // Use the directory sign-in path so ADUC shares the interactive session.
            const [authority, account] = cred.username.split('\\');
            const localPreset = (account === undefined && !cred.username.includes('@'))
              || authority === '.' || authority.toLowerCase() === machine.identity.computerName.toLowerCase();
            const username = localPreset
              ? WS.sys.netbiosDomain() + '\\' + (account || authority) : cred.username;
            const domain = await WS.directory.signIn(username, cred.password);
            if (!domain.authenticated || !domain.principalName || !domain.principalSid
              || !domain.domainNetbiosName || !domain.domainDnsName || !domain.logonId
              || !domain.tokenSids?.includes(domain.principalSid)) {
              await WS.directory.signOut();
              throw new Error('The domain logon did not return a complete interactive identity.');
            }
            WS.shell.startSession(domain.principalName, {
              accountAuthority: 'domain',
              domain: domain.domainDnsName,
              domainNetbiosName: domain.domainNetbiosName,
              principalName: domain.principalName,
              principalSid: domain.principalSid,
              tokenSids: domain.tokenSids,
              logonId: domain.logonId,
              authenticationType: domain.authenticationType
            });
            return;
          }

          const logon = await WS.runtime.requestEngine({
            engine: 'auth',
            operation: 'interactive.logon',
            arguments: { username: cred.username, password: cred.password }
          });
          if (!logon.ok) throw new Error(logon.error.message);
          const { principal, logonId, authPackage, authority } = logon.result;
          if (!principal?.name || !principal.sid || !principal.tokenSids?.includes(principal.sid) || !logonId
            || !['domain', 'local'].includes(authority)) {
            throw new Error('Automatic logon did not return a complete interactive identity.');
          }
          WS.shell.startSession(principal.name, {
            accountAuthority: authority,
            domain: authority === 'domain' ? machine.identity.domain : machine.identity.computerName,
            ...(authority === 'domain' ? { domainNetbiosName: principal.domain } : {}),
            principalName: principal.name,
            principalSid: principal.sid,
            tokenSids: principal.tokenSids,
            logonId,
            authenticationType: authPackage === 'Kerberos' ? 'kerberos' : 'ntlm'
          });
          return;
        } catch (error) {
          WS.runtime.reportError(error);
        }
      }

      // No valid credential or real authentication failed -> show real login screen
      if (WS.shell && typeof WS.shell.lock === 'function') {
        WS.shell.lock();
      } else if (WS.shell && typeof WS.shell.boot === 'function') {
        await WS.shell.boot();
      }
    } catch (error) {
      if (WS.runtime && typeof WS.runtime.reportError === 'function') {
        WS.runtime.reportError(error);
      }
      showRuntimeError(error);
    }
  };
})();
