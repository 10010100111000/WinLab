/* Windows Update: what Settings > Windows Update, Server Manager's Local Server, Get-HotFix, systeminfo and
 * Programs and Features > Installed Updates show. Checking needs the update service to be reachable (DNS + a route to the
 * Internet); downloads and installs take simulated time; the cumulative update finishes at the next restart and raises the
 * OS build, as on a real server. Events go to the System log as Microsoft-Windows-WindowsUpdateClient (19, 20, 43, 44).
 *   WS.wu.state() -> { status, lastChecked, lastInstalled, items[], error }
 *   check() -> Promise<{ ok, error, code }>; install() -> Promise<{ ok, restartRequired }>; hotfixes(); history();
 *   policy() -> null | { text, auto } from Configure Automatic Updates; timeScale (tests set it below 1).
 * State: state.updates. */
(function () {
  'use strict';
  const WS = window.WS, U = WS.util;

  /** Offered in this order. kind: what Get-HotFix calls it (null: not a hotfix, e.g. definitions). */
  const CATALOG = [
    { kb: 'KB5046617', kind: 'Security Update', restart: true, mb: 712, build: '26100.2314', title: '2024-11 Cumulative Update for Microsoft server operating system version 24H2 for x64-based Systems (KB5046617)' },
    { kb: 'KB5045934', kind: 'Update', restart: false, mb: 68, title: '2024-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Microsoft server operating system version 24H2 for x64 (KB5045934)' },
    { kb: 'KB2267602', kind: null, restart: false, mb: 92, title: 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.1405.0) - Current Channel (Broad)' },
    { kb: 'KB890830', kind: null, restart: false, mb: 59, title: 'Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)' }
  ];
  /** Packages already in the installation image (they show in Get-HotFix but not in the update history). */
  const BASELINE = [['KB5044026', 'Update'], ['KB5044284', 'Security Update']];

  WS.store.init('updates', s => {
    s.updates = { installed: BASELINE.map(([kb, kind]) => ({ kb, kind, installedOn: null, by: 'NT AUTHORITY\\SYSTEM' })), history: [], pendingRestart: [], lastChecked: null, lastInstalled: null };
  });
  const S = () => WS.store.machineDomain('updates');
  /** Runtime only: what this session found and how far each item has got. */
  const fresh = () => ({ status: 'idle', items: [], error: null, busy: null });
  const runtime = () => (WS.store.machineRuntime('updates', fresh));

  function startTask(task) {
    const rt = runtime();
    if (rt.busy) return rt.busy;
    const machine = (WS.kvm.machine());
    const assertActive = () => {
      if (machine && machine.getVolatile('os.updates') !== rt) {
        throw Object.assign(new Error('Windows Update was interrupted by a machine switch or restart.'), { code: 'OperationCanceled' });
      }
    };
    const pause = async ms => {
      await sleep(ms);
      assertActive();
    };
    rt.busy = Promise.resolve().then(() => {
      assertActive();
      return task(rt, pause);
    }).catch(error => {
      rt.status = 'error';
      rt.error = { code: error.code, error: error.message };
      return { ok: false, ...rt.error };
    }).finally(() => {
      rt.busy = null;
      if (!WS.context.signal.aborted) emit();
    });
    return rt.busy;
  }
  const listeners = [];
  const emit = () => { for (const fn of listeners) { try { fn(); } catch (e) { console.error(e); } } WS.store.changed('updates'); };

  const done = kb => S().installed.some(x => x.kb === kb) || S().pendingRestart.includes(kb) || S().history.some(x => x.kb === kb && x.result === 'Succeeded');
  const sleep = ms => new Promise(r => setTimeout(r, Math.max(1, ms * WU.timeScale)));
  const wuEvent = (id, msg, level) => WS.evt.write('System', { id, source: 'Microsoft-Windows-WindowsUpdateClient', level: level || 'Information', task: 'Windows Update Agent', message: msg });

  async function unreachable() {
    try {
      const result = await WS.net.resolve('windowsupdate.microsoft.com');
      if (result.ok) return { code: 'NotSupported', error: 'This lab has no Windows Update service endpoint.' };
      return { code: '0x8024402c', error: 'The Windows Update service name could not be resolved.' };
    } catch (error) {
      return { code: error.code || '0x8024402c', error: error.message };
    }
  }

  function check() {
    return startTask(async (rt, pause) => {
      rt.status = 'checking'; rt.error = null; emit();
      await pause(2500);
      const bad = await unreachable();
      S().lastChecked = new Date().toISOString();
      if (bad) {
        rt.status = 'error'; rt.error = bad;
        wuEvent(20, `Installation Failure: Windows failed to install the following update with error ${bad.code}: Windows Update scan.`, 'Error');
        return { ok: false, ...bad };
      }
      const pending = S().pendingRestart;
      rt.items = CATALOG.filter(c => !done(c.kb) || pending.includes(c.kb)).map(c => ({ ...c, state: pending.includes(c.kb) ? 'restart' : 'pending', pct: 0 }));
      rt.status = pending.length ? 'restart' : rt.items.length ? 'available' : 'uptodate';
      return { ok: true, count: rt.items.length };
    });
  }

  /** Download and install everything found by the last check. */
  function install() {
    return startTask(async (rt, pause) => {
      const todo = rt.items.filter(i => i.state === 'pending' || i.state === 'failed');
      rt.status = 'installing'; emit();
      for (const it of todo) {
        it.state = 'downloading';
        for (const pct of [0, 25, 60, 100]) { it.pct = pct; emit(); await pause(700); }
      }
      for (const it of todo) {
        it.state = 'installing'; it.pct = 0; emit();
        wuEvent(43, `Installation Started: Windows has started installing the following update: ${it.title}`);
        for (const pct of [10, 50, 100]) { it.pct = pct; emit(); await pause(700); }
        if (it.restart) {
          it.state = 'restart';
          if (!S().pendingRestart.includes(it.kb)) S().pendingRestart.push(it.kb);
          WS.sys.requireReboot('updates');
        } else {
          it.state = 'installed';
          finish(it);
        }
        wuEvent(19, `Installation Successful: Windows successfully installed the following update: ${it.title}`);
      }
      const restart = rt.items.some(i => i.state === 'restart');
      rt.status = restart ? 'restart' : 'uptodate';
      if (!restart) rt.items = [];
      if (restart && WS.shell && WS.shell.toast) WS.shell.toast({ app: 'Windows Update', title: 'Restart required', text: 'Your device needs to restart to finish installing updates. Restart outside of active hours.', action: () => WS.apps.launch('settings', { page: 'windowsupdate' }) });
      return { ok: true, restartRequired: restart };
    });
  }

  function finish(c) {
    const s = S(), now = new Date().toISOString();
    if (c.kind && !s.installed.some(x => x.kb === c.kb)) s.installed.push({ kb: c.kb, kind: c.kind, installedOn: now, by: 'NT AUTHORITY\\SYSTEM' });
    s.history.unshift({ kb: c.kb, title: c.title, result: 'Succeeded', date: now, kind: c.kind });
    s.lastInstalled = now;
  }

  /* the cumulative update completes during the restart */
  WS.sys.on('boot', () => {
    const s = S();
    if (!s || !s.pendingRestart.length) return;
    for (const kb of s.pendingRestart) {
      const c = CATALOG.find(x => x.kb === kb);
      if (!c) continue;
      finish(c);
      if (c.build) { WS.sys.update({ build: c.build });
        try { WS.registry.setValue('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'UBR', 'REG_DWORD', Number(c.build.split('.')[1]), { system: true }); } catch (e) {} }
    }
    s.pendingRestart = [];
    reset();
    WS.store.changed('updates', 'system');
  });

  /** Configure Automatic Updates, as Settings and Server Manager describe it. */
  function policy() {
    if (!WS.gpo) return null;
    const v = WS.gpo.effective('computer', 'NoAutoUpdate');
    if (!v || !v.state || v.state === 'Not Configured') return null;
    if (v.state === 'Disabled') return { auto: false, text: 'Never check for updates (not recommended)' };
    const opt = Number(v.options && v.options.AUOptions) || 3;
    return { auto: true, opt, text: { 2: 'Notify for download and notify for install', 3: 'Download updates only, using Windows Update', 4: 'Install updates automatically using Windows Update', 5: 'Local admin chooses setting', 7: 'Notify for install and notify for restart' }[opt] || 'Download updates only, using Windows Update' };
  }

  function reset() {
    WS.kvm.machine().setVolatile('os.updates', fresh());
  }

  const WU = {
    CATALOG, timeScale: 1,
    state() {
      const rt = runtime(), state = S();
      return { status: rt.status === 'idle' && state.pendingRestart.length ? 'restart' : rt.status,
        lastChecked: state.lastChecked, lastInstalled: state.lastInstalled, items: rt.items.slice(),
        error: rt.error, pendingRestart: state.pendingRestart.slice() };
    },
    check, install, policy, unreachable,
    /** Installed packages, as Get-HotFix lists them: { kb, kind, installedOn (Date), by } */
    hotfixes: () => S().installed.map(x => ({ ...x, installedOn: new Date(x.installedOn || WS.sys.view().installDate) })),
    /** CBS package projection for DISM /Online /Get-Packages: installed
     * KB packages are Installed, restart-pending ones Install Pending.
     * Not a 1:1 KB list (definitions/MSRT are not CBS packages here). */
    packages() {
      const s = S();
      const out = s.installed.map(x => ({
        identity: `Package_for_${x.kb}~31bf3856ad364e35~amd64~~26100.1.0`,
        state: 'Installed', releaseType: x.kind === 'Security Update' ? 'Security Update' : 'Update',
        installTime: x.installedOn || WS.sys.view().installDate || null }));
      for (const kb of s.pendingRestart) out.push({
        identity: `Package_for_${kb}~31bf3856ad364e35~amd64~~26100.1.0`,
        state: 'Install Pending', releaseType: 'Security Update', installTime: null });
      return out;
    },
    history: () => S().history.slice(),
    onChange: fn => { listeners.push(fn); return () => listeners.splice(listeners.indexOf(fn), 1); },
    /** Forget this session's scan (a reboot does the same). */
    reset
  };
  WS.wu = WU;
})();
