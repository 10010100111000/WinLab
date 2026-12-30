/* Entry point.
 * - KVM single-runtime mode (window.__WINLAB_KVM__): mounts directly in the same JS space
 *   and authenticates via the real InteractiveLogonEngine (MachineSamEngine / Kerberos).
 * - Standalone mode (?quick=1): preserves standalone local desktop testing.
 */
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

  async function startKvm() {
    try {
      const init = await WS.runtime.start();
      if (WS.plugins && typeof WS.plugins.configure === 'function') {
        WS.plugins.configure(init.labCapabilities || null);
      }
      WS.store.load(init.providerSnapshot ? init.providerSnapshot.data : null);
      if (WS.state && WS.state.meta) {
        WS.state.meta.oobeDone = true;
      }
      const machine = WS.kvm.machine();
      if (machine) {
        WS.kvm.attachMachine(machine);
      }
      if (WS.sys && typeof WS.sys.onBoot === 'function') {
        WS.sys.onBoot();
      }

      // Authenticate strictly through the real InteractiveLogonEngine (SAM or Kerberos).
      // Never bypass logon or invent a fake SID.
      const cred = WS.runtime.autoLogon;
      if (cred && cred.username && cred.password) {
        const logonResp = await WS.runtime.requestEngine({
          engine: 'auth',
          operation: 'interactive.logon',
          arguments: { username: cred.username, password: cred.password }
        });
        if (logonResp && logonResp.ok && logonResp.result && logonResp.result.principal) {
          const { principal, logonId, authPackage, authority } = logonResp.result;
          WS.shell.startSession(principal.name || principal.username || cred.username, {
            accountAuthority: authority === 'domain' ? 'domain' : 'local',
            domain: principal.domain || machine?.identity.domain || machine?.identity.computerName,
            principalSid: principal.sid,
            tokenSids: Array.isArray(principal.tokenSids) ? principal.tokenSids : [principal.sid],
            logonId,
            authenticationType: authPackage === 'Kerberos' ? 'kerberos' : 'ntlm'
          });
          return;
        }
        WS.runtime.reportError(
          new Error(
            (logonResp && logonResp.error && logonResp.error.message) ||
              'Automatic logon failed authentication.'
          )
        );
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
  }

  if (WS.kvm && typeof WS.kvm.isActive === 'function' && WS.kvm.isActive()) {
    startKvm();
    return;
  }

  // Standalone desktop path
  WS.store.load();
  const params = new URLSearchParams(location.search);
  if (params.get('quick') === '1') {
    if (!WS.state.meta.oobeDone) {
      WS.sys.update({ adminPassword: 'P@ssw0rd!' });
      WS.state.meta.oobeDone = true;
    }
    WS.sys.onBoot();
    WS.shell.startSession('Administrator');
  } else {
    WS.shell.boot();
  }
})();
