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
      // The TypeScript RegistryEngine owns the machine state. Seed once after SAM refresh.
      if (!WS.registry) throw new Error('Machine RegistryEngine was not mounted.');
      WS.registry.initialize();
      if (WS.fs && typeof WS.fs.ensureLabFixtures === 'function') WS.fs.ensureLabFixtures();
      WS.sec?.initializeFixtures?.();
      WS.svc?.initialize?.();
      WS.remote?.initialize?.();
      WS.tasks?.initialize?.();
      if (WS.sys && typeof WS.sys.onBoot === 'function') {
        WS.sys.onBoot();
      }

      WS.shell.lock();
    } catch (error) {
      if (WS.runtime && typeof WS.runtime.reportError === 'function') {
        WS.runtime.reportError(error);
      }
      showRuntimeError(error);
    }
  };
})();
