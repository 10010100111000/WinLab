/* Entry point. ?quick=1 skips boot/OOBE/lock and signs straight in (used for headless testing).
 * Hosted mode waits for the trusted Lab Host before loading any Machine state.
 */
(function () {
  'use strict';
  const WS = window.WS;

  function showRuntimeError(error) {
    const screen = document.getElementById('screen') || document.body;
    const panel = document.createElement('div');
    panel.style.cssText = 'position:fixed;inset:0;z-index:99999;background:#101820;color:#f4f7fb;display:flex;align-items:center;justify-content:center;font:14px Segoe UI,Arial,sans-serif;padding:24px;box-sizing:border-box';
    const card = document.createElement('div');
    card.style.cssText = 'max-width:620px;background:#1b2935;border:1px solid #415365;border-radius:10px;padding:24px;box-shadow:0 18px 50px #0008';
    const title = document.createElement('h1');
    title.textContent = 'Unable to start Windows Runtime';
    title.style.cssText = 'font-size:20px;margin:0 0 12px';
    const detail = document.createElement('p');
    detail.textContent = error && error.message ? error.message : String(error);
    detail.style.cssText = 'line-height:1.6;color:#d4dde6;margin:0';
    card.append(title, detail);
    panel.appendChild(card);
    screen.appendChild(panel);
  }

  function applyProvisionSteps(steps) {
    if (!Array.isArray(steps) || !steps.length || !WS.state) return;
    for (const step of steps) {
      if (!step || typeof step !== 'object') continue;
      if (step.action === 'os.setIdentity') {
        if (typeof step.computerName === 'string' && step.computerName) {
          WS.state.system.computerName = step.computerName;
        }
        if (typeof step.adminPassword === 'string' && step.adminPassword) {
          WS.state.system.adminPassword = step.adminPassword;
        }
        if (typeof step.workgroup === 'string' && step.workgroup) {
          WS.state.system.workgroup = step.workgroup;
        }
        if (step.skipOobe !== false) {
          WS.state.meta.oobeDone = true;
        }
      } else if (step.action === 'os.installFeatures' && Array.isArray(step.features)) {
        if (WS.features && typeof WS.features.install === 'function') {
          WS.features.install(step.features, { includeManagementTools: step.includeManagementTools !== false });
        }
      }
    }
  }

  async function startHosted() {
    try {
      const init = await WS.runtime.start();
      if (WS.plugins && typeof WS.plugins.configure === 'function') {
        WS.plugins.configure(init.labCapabilities || null);
      }
      WS.store.load(init.providerSnapshot ? init.providerSnapshot.data : null);
      if (!init.providerSnapshot && Array.isArray(init.provisionSteps)) {
        applyProvisionSteps(init.provisionSteps);
      }
      if (init.machineState && WS.runtime && typeof WS.runtime.applyMachineProjection === 'function') {
        WS.runtime.applyMachineProjection(init.machineState, { notify: false });
      }
      await WS.runtime.attachStore(WS.state);

      switch (init.startupMode) {
        case 'first-boot':
          await WS.shell.boot();
          break;
        case 'locked':
          // Page refresh / re-mount of a running machine: recovery, not a
          // manual lock, so auto-logon straight to the desktop.
          if (WS.shell.restoreSession) WS.shell.restoreSession();
          else WS.shell.lockSession();
          break;
        case 'powered-off':
          WS.shell.poweredOff();
          break;
        default:
          throw new Error('Unsupported Hosted Runtime startup mode.');
      }
    } catch (error) {
      if (WS.runtime && WS.runtime.reportError) WS.runtime.reportError(error);
      showRuntimeError(error);
    }
  }

  if (WS.runtime && WS.runtime.hosted) {
    startHosted();
    return;
  }

  // Standalone WinLab path: preserve the existing local state and quick test behavior.
  WS.store.load();
  const params = new URLSearchParams(location.search);
  if (params.get('quick') === '1') {
    if (!WS.state.meta.oobeDone) { WS.state.system.adminPassword = 'P@ssw0rd!'; WS.state.meta.oobeDone = true; }
    WS.sys.onBoot();
    WS.shell.startSession('Administrator');
  } else {
    WS.shell.boot();
  }
})();
