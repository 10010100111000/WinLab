import { desktopTokenAccess } from '../engine/security/DesktopTokenAccess';
import type { MachineKernel } from '../engine/machine/MachineKernel';
import type { HostPluginRegistry } from '../engine/plugins/PluginRegistry';
import type { LabWorld } from '../engine/world/LabWorld';
import type { LabServices } from '../engine/world/LabServices';
import { decodeHttpResponse } from '../engine/protocol/HttpWire';
import { RegistryEngine } from '../engine/objects/registry/RegistryEngine';
import * as registryFile from '../engine/objects/registry/RegistryRegFile';
import { LsaProvider } from '../engine/lsa/LsaProvider';
import { LsaAuthenticationEngine } from '../engine/lsa/AuthenticationEngine';
import type { LabCredentialSpec } from '../labs/schema';

export interface DesktopControls {
  lockScreen(): void;
  sendCtrlAltDel(): void;
}

interface DesktopApplication {
  context: object;
  startDesktop?: () => Promise<void>;
  store?: { save(): Promise<boolean> };
  kvm?: DesktopControls;
}

export type DesktopStartupPhase = 'loading' | 'starting' | 'ready' | 'failed';

interface DesktopOptions {
  world: LabWorld;
  machine: MachineKernel;
  registry: HostPluginRegistry;
  labServices: LabServices;
  credentials: readonly LabCredentialSpec[];
  reportError: (message: string) => void;
  onStartupPhase: (phase: DesktopStartupPhase) => void;
}

function scopedBrowser(root: HTMLElement, shadow: ShadowRoot, signal: AbortSignal) {
  const listeners = new Set<number>();
  const browserEvents = new EventTarget();
  const addListener = (target: EventTarget) => (type: string, fn: EventListenerOrEventListenerObject, options?: boolean | AddEventListenerOptions) =>
    target.addEventListener(type, fn, { ...(typeof options === 'boolean' ? { capture: options } : options), signal });
  const select = () => (shadow as ShadowRoot & { getSelection?: () => Selection | null }).getSelection?.() ?? window.getSelection();
  const localDocument = new Proxy({}, {
    get(_target, key) {
      switch (key) {
        case 'body': case 'documentElement': return root;
        case 'head': return shadow;
        case 'activeElement': return shadow.activeElement;
        case 'getElementById': return shadow.getElementById.bind(shadow);
        case 'querySelector': return shadow.querySelector.bind(shadow);
        case 'querySelectorAll': return shadow.querySelectorAll.bind(shadow);
        case 'getSelection': return select;
        case 'addEventListener': return (type: string, fn: EventListener, options?: boolean | AddEventListenerOptions) =>
          addListener(type === 'selectionchange' ? document : shadow)(type, fn, options);
        case 'removeEventListener': return (type: string, fn: EventListener, options?: boolean | EventListenerOptions) =>
          (type === 'selectionchange' ? document : shadow).removeEventListener(type, fn, options);
      }
      const value = Reflect.get(document, key) as unknown;
      return typeof value === 'function' ? value.bind(document) : value;
    }
  }) as Document;
  const resize = new ResizeObserver(() => browserEvents.dispatchEvent(new Event('resize')));
  resize.observe(root);
  window.addEventListener('blur', () => browserEvents.dispatchEvent(new Event('blur')), { signal });
  const clear = (id?: number) => {
    if (id === undefined) return;
    listeners.delete(id);
    window.clearTimeout(id);
    window.clearInterval(id);
  };
  signal.addEventListener('abort', () => {
    for (const id of listeners) clear(id);
    resize.disconnect();
  }, { once: true });
  return {
    document: localDocument,
    window(app: DesktopApplication) {
      return new Proxy({ WS: app }, {
        get(target, key) {
          switch (key) {
            case 'WS': return target.WS;
            case 'document': return localDocument;
            case 'innerWidth': return root.clientWidth;
            case 'innerHeight': return root.clientHeight;
            case 'getSelection': return select;
            case 'addEventListener': return addListener(browserEvents);
            case 'removeEventListener': return browserEvents.removeEventListener.bind(browserEvents);
            case 'dispatchEvent': return browserEvents.dispatchEvent.bind(browserEvents);
          }
          const value = Reflect.get(window, key) as unknown;
          return typeof value === 'function' ? value.bind(window) : value;
        }
      });
    },
    setTimeout(fn: TimerHandler, timeout?: number, ...args: unknown[]) {
      if (signal.aborted || typeof fn !== 'function') return 0;
      const id = window.setTimeout(() => { listeners.delete(id); fn(...args); }, timeout);
      listeners.add(id);
      return id;
    },
    setInterval(fn: TimerHandler, timeout?: number, ...args: unknown[]) {
      if (signal.aborted || typeof fn !== 'function') return 0;
      const id = window.setInterval(fn, timeout, ...args);
      listeners.add(id);
      return id;
    },
    clearTimeout: clear,
    clearInterval: clear
  };
}

const desktopMarkup = `
  <div id="screen">
    <div id="desktop">
      <div id="wallpaper"></div><div id="desktop-icons"></div><div id="watermark"></div><div id="windows"></div>
    </div>
    <div id="taskbar"></div><div id="flyouts"></div><div id="overlays"></div>
  </div>`;

function afterDesktopPaint(): Promise<void> {
  return new Promise(resolve => {
    // A task queued from the frame callback runs after the pending paint.
    // Hidden tabs may suspend frame callbacks entirely.
    if (document.hidden) {
      window.setTimeout(resolve, 0);
      return;
    }
    const fallback = window.setTimeout(() => {
      window.cancelAnimationFrame(frame);
      resolve();
    }, 100);
    const frame = window.requestAnimationFrame(() => {
      window.clearTimeout(fallback);
      window.setTimeout(resolve, 0);
    });
  });
}

export function mountMachineDesktop(container: HTMLElement, options: DesktopOptions): () => void {
  const { world, machine, registry, labServices, credentials, reportError, onStartupPhase } = options;
  const abort = new AbortController();
  const { signal } = abort;
  const shadow = container.shadowRoot ?? container.attachShadow({ mode: 'open' });
  const report = (error: unknown) => reportError(error instanceof Error ? error.message : String(error));
  const registryEngine = new RegistryEngine(machine);
  const accessTokens = desktopTokenAccess(labServices.lsassSessionEngine, world.id, machine,
    labServices.appInfo);
  const lsaProvider = new LsaProvider(machine);
  const lsaAuthentication = new LsaAuthenticationEngine(lsaProvider);
  const app: DesktopApplication = {
    context: {
      registryEngine, registryFile, accessTokens,
      // The host supplies the authenticated identity and group SIDs from
      // LSASS; the desktop cannot forge an offline admin token in the cache.
      lsaCache: {
        trim: (maximum: number) => lsaProvider.applyCachedLogonPolicy(maximum),
        record: (hint: { principalSid: string; domain: string }, password: string, maximum: number) => {
          const active = labServices.lsassSessionEngine.getCurrentInteractiveSession(world.id, machine.id);
          const domain = machine.identity.domain;
          if (!active || active.logonType !== 'Interactive' ||
            (active.authPackage !== 'Kerberos' && active.authPackage !== 'Negotiate') ||
            !Array.isArray(active.tokenSids) || !active.tokenSids.length ||
            active.principalSid.toUpperCase() !== hint?.principalSid?.toUpperCase() ||
            !domain || domain.toLowerCase() !== hint?.domain?.toLowerCase())
            throw Object.assign(new Error('A verified domain logon is required.'), {code:'AuthenticationRequired'});
          lsaProvider.applyCachedLogonPolicy(maximum);
          return lsaAuthentication.cacheSuccessfulDomainLogon({
            accountAuthority:'domain',domain,principalName:active.username,
            principalSid:active.principalSid,tokenSids:active.tokenSids
          }, password, lsaProvider.cachedLogonPolicyLimit());
        }
      },
      // Account policy / user rights live in the SECURITY container. The
      // desktop gets frozen read projections; edits (secpol/gpedit/GPO
      // application, lab fixtures) write only through these host entries.
      securityPolicy: {
        accountPolicy: () => Object.freeze(lsaProvider.accountPolicy()),
        updateAccountPolicy: (update: Record<string, unknown>) =>
          Object.freeze(lsaProvider.updateAccountPolicy(update)),
        userRights: () => Object.freeze(Object.fromEntries(Object.entries(lsaProvider.userRights())
          .map(([name, entries]) => [name, Object.freeze(entries)]))),
        replaceUserRights: (rights: Record<string, string[]>) => lsaProvider.replaceUserRights(rights),
        updateUserRights: (update: Record<string, string[] | null>) => lsaProvider.updateUserRights(update)
      },
      machine, labId: world.id, capabilities: world.capabilities, registry, credentials,
      client: labServices.clientFor(machine), signal, decodeHttpResponse,
      flush: () => world.persistence.flush(),
      reportError: report
    }
  };

  void (async () => {
    const loadingStarted = performance.now();
    const [assets] = await Promise.all([import('virtual:winlab-desktop'), labServices.ensureReady()]);
    if (signal.aborted) return;
    performance.measure('winlab:desktop-assets:' + machine.id, { start: loadingStarted });
    onStartupPhase('starting');
    await afterDesktopPaint();
    if (signal.aborted) return;
    const desktopStarted = performance.now();
    const style = document.createElement('style');
    style.textContent = assets.styleText;
    const root = document.createElement('div');
    root.className = 'desktop-scope';
    root.tabIndex = -1;
    root.innerHTML = desktopMarkup;
    shadow.replaceChildren(style, root);
    const browser = scopedBrowser(root, shadow, signal);
    const scripts = assets.initialize({ ...browser, window: browser.window(app) });
    let batchStarted = performance.now();
    while (!scripts.next().done) {
      if (signal.aborted) return;
      if (performance.now() - batchStarted >= 8) {
        await afterDesktopPaint();
        if (signal.aborted) return;
        batchStarted = performance.now();
      }
    }
    await app.startDesktop?.();
    if (signal.aborted) return;
    performance.measure('winlab:desktop-startup:' + machine.id, { start: desktopStarted });
    if (app.kvm) machine.setVolatile('ui.desktopControls', app.kvm);
    onStartupPhase('ready');
  })().catch(error => {
    if (signal.aborted) return;
    onStartupPhase('failed');
    report(error);
  });

  return () => {
    abort.abort();
    accessTokens.dispose();
    registryEngine.dispose();
    if (machine.getVolatile('ui.desktopControls') === app.kvm) machine.deleteVolatile('ui.desktopControls');
    if (app.store) void app.store.save().catch(report);
    shadow.replaceChildren();
  };
}
