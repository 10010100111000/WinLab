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

  async function startHosted() {
    try {
      const init = await WS.runtime.start();
      WS.store.load(init.providerSnapshot ? init.providerSnapshot.data : null);
      await WS.runtime.attachStore(WS.state);

      switch (init.startupMode) {
        case 'first-boot':
          await WS.shell.boot();
          await WS.store.save();
          WS.runtime.publishLifecycle({
            runtimeStatus: 'ready',
            machinePowerState: 'running',
            bootState: 'ready',
            stateRevision: WS.runtime.snapshotRevision
          });
          break;
        case 'locked':
          WS.shell.lock();
          WS.runtime.publishLifecycle({
            runtimeStatus: 'ready',
            machinePowerState: 'running',
            bootState: 'ready',
            stateRevision: WS.runtime.snapshotRevision
          });
          break;
        case 'powered-off':
          WS.shell.poweredOff();
          WS.runtime.publishLifecycle({
            runtimeStatus: 'ready',
            machinePowerState: 'stopped',
            bootState: 'off',
            stateRevision: WS.runtime.snapshotRevision
          });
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
