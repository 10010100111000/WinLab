import type { MachineKernel } from '../engine/machine/MachineKernel';
import type { HostPluginRegistry } from '../engine/plugins/PluginRegistry';
import type { LabWorld } from '../engine/world/LabWorld';

import type { GuestMachineClient, LabServices } from '../engine/world/LabServices';
import type { LabCredentialSpec } from '../labs/schema';

export interface WinLabKvmGlobal {
  readonly labId: string;
  flushPersistence: () => Promise<void>;
  readonly registry: HostPluginRegistry;
  readonly credentials: readonly LabCredentialSpec[];
  getActiveMachine: () => MachineKernel | null;
  getCapabilities: () => readonly string[];
  activeGuestClient: () => GuestMachineClient | null;
  reportError: (error: unknown) => void;
  onActiveMachineChange: (listener: (machine: MachineKernel | null) => void) => () => void;
}

declare global {
  interface Window {
    __WINLAB_KVM__?: WinLabKvmGlobal;
    WS?: {
      kvm?: {
        attachMachine: (machine: MachineKernel | null) => void;
        lockScreen?: () => void;
        sendCtrlAltDel?: () => void;
      };
      [key: string]: unknown;
    };
  }
}

export const DESKTOP_STYLESHEETS: readonly string[] = [
  '/desktop/css/base.css',
  '/desktop/css/ui.css',
  '/desktop/css/shell.css',
  '/desktop/css/apps/aduc.css',
  '/desktop/css/apps/adsiedit.css',
  '/desktop/css/apps/dnsmgmt.css',
  '/desktop/css/apps/dhcpmgmt.css',
  '/desktop/css/apps/diskmgmt.css',
  '/desktop/css/apps/compmgmt.css',
  '/desktop/css/apps/wf.css',
  '/desktop/css/apps/ncpa.css',
  '/desktop/css/apps/explorer.css',
  '/desktop/css/apps/eventvwr.css',
  '/desktop/css/apps/servermanager.css',
  '/desktop/css/apps/gpmc.css',
  '/desktop/css/apps/taskmgr.css',
  '/desktop/css/apps/settings.css',
  '/desktop/css/apps/control.css',
  '/desktop/css/apps/edge.css',
  '/desktop/css/apps/inetmgr.css',
  '/desktop/css/apps/terminal.css'
];

export const DESKTOP_SCRIPTS: readonly string[] = [
  // Core
  '/desktop/js/core/i18n.js',
  '/desktop/js/core/util.js',
  '/desktop/js/core/plugins.js',
  '/desktop/js/core/runtime-config.js',
  '/desktop/js/core/runtime-bootstrap.js',
  '/desktop/js/core/state.js',
  '/desktop/js/core/icons.js',
  // Models (thin adapters over LabWorld.activeMachine)
  '/desktop/js/model/catalog.js',
  '/desktop/js/model/system.js',
  '/desktop/js/model/events.js',
  '/desktop/js/model/features.js',
  '/desktop/js/model/services.js',
  '/desktop/js/model/network.js',
  '/desktop/js/model/security.js',
  '/desktop/js/model/fs.js',
  '/desktop/js/model/storage.js',
  '/desktop/js/model/spaces.js',
  '/desktop/js/model/dns.js',
  '/desktop/js/model/dhcp.js',
  '/desktop/js/model/ad.js',
  '/desktop/js/model/directory-client.js',
  '/desktop/js/model/domain-facade.js',
  '/desktop/js/model/gpo-catalog.js',
  '/desktop/js/model/registry-pol.js',
  '/desktop/js/model/registry.js',
  '/desktop/js/model/gpo.js',
  '/desktop/js/model/gpo-report.js',
  '/desktop/js/model/gpp.js',
  '/desktop/js/model/processes.js',
  '/desktop/js/model/personal.js',
  '/desktop/js/model/updates.js',
  '/desktop/js/model/programs.js',
  '/desktop/js/model/iis.js',
  // Window manager + shell
  '/desktop/js/core/wm.js',
  '/desktop/js/core/snap.js',
  '/desktop/js/core/ui.js',
  '/desktop/js/core/ui-views.js',
  '/desktop/js/core/ui-sheets.js',
  '/desktop/js/core/ui-pickers.js',
  '/desktop/js/core/mmc.js',
  '/desktop/js/shell/shell.js',
  '/desktop/js/shell/shell-dialogs.js',
  '/desktop/js/shell/flyouts.js',
  '/desktop/js/shell/hostbar.js',
  // Terminal engines
  '/desktop/js/term/console.js',
  '/desktop/js/term/ps-parser.js',
  '/desktop/js/term/ps-runtime.js',
  '/desktop/js/term/ps-format.js',
  '/desktop/js/term/natives.js',
  '/desktop/js/term/cmd.js',
  '/desktop/js/term/ps-cmdlets-core.js',
  '/desktop/js/term/ps-registry-provider.js',
  '/desktop/js/term/ps-cmdlets-net.js',
  '/desktop/js/term/ps-cmdlets-ad.js',
  '/desktop/js/term/ps-cmdlets-gp.js',
  '/desktop/js/term/ps-cmdlets-iis.js',
  '/desktop/js/term/sconfig.js',
  // Apps
  '/desktop/js/apps/servermanager.js',
  '/desktop/js/apps/sm-roles-wizard.js',
  '/desktop/js/apps/sm-adds-wizard.js',
  '/desktop/js/apps/sm-dhcp-wizard.js',
  '/desktop/js/apps/sm-fss.js',
  '/desktop/js/apps/sm-spaces.js',
  '/desktop/js/apps/cpl.js',
  '/desktop/js/apps/services.js',
  '/desktop/js/apps/aduc.js',
  '/desktop/js/apps/adsiedit.js',
  '/desktop/js/apps/aduc-properties.js',
  '/desktop/js/apps/eventvwr.js',
  '/desktop/js/apps/dnsmgmt.js',
  '/desktop/js/apps/dhcpmgmt.js',
  '/desktop/js/apps/diskmgmt.js',
  '/desktop/js/apps/fsmgmt.js',
  '/desktop/js/apps/lusrmgr.js',
  '/desktop/js/apps/compmgmt.js',
  '/desktop/js/apps/wf.js',
  '/desktop/js/apps/firewallcpl.js',
  '/desktop/js/apps/ncpa.js',
  '/desktop/js/apps/explorer.js',
  '/desktop/js/apps/notepad.js',
  '/desktop/js/apps/gpmc.js',
  '/desktop/js/apps/gpme.js',
  '/desktop/js/apps/gpme-prefs.js',
  '/desktop/js/apps/taskmgr.js',
  '/desktop/js/apps/settings.js',
  '/desktop/js/apps/control.js',
  '/desktop/js/apps/edge.js',
  '/desktop/js/apps/inetmgr.js',
  '/desktop/js/apps/terminal.js',
  // Plugins + entrypoint
  '/desktop/js/plugins/security-acl-tab.js',
  '/desktop/js/main.js'
];

let desktopLoadPromise: Promise<void> | null = null;

function ensureStylesheetsLoaded(): void {
  for (const href of DESKTOP_STYLESHEETS) {
    if (document.querySelector(`link[data-winlab-desktop-css="${href}"]`)) continue;
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = href;
    link.dataset.winlabDesktopCss = href;
    document.head.appendChild(link);
  }
}

function loadScriptSequential(src: string): Promise<void> {
  if (document.querySelector(`script[data-winlab-desktop-js="${src}"]`)) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    const script = document.createElement('script');
    script.src = src;
    script.async = false;
    script.dataset.winlabDesktopJs = src;
    script.onload = () => resolve();
    script.onerror = () => reject(new Error(`Failed to load WinLab desktop script: ${src}`));
    document.body.appendChild(script);
  });
}

export function bindWorldToKvmGlobal(
  world: LabWorld,
  registry: HostPluginRegistry,
  labServices: LabServices,
  credentials: readonly LabCredentialSpec[] = [],
  onError?: (message: string) => void
): void {
  window.__WINLAB_KVM__ = {
    labId: world.id,
    flushPersistence: () => world.persistence.flush(),
    registry,
    credentials,
    getActiveMachine: () => world.getActiveMachine(),
    getCapabilities: () => world.capabilities,
    activeGuestClient: () => {
      const machine = world.getActiveMachine();
      if (!machine) return null;
      const client = labServices.clientFor(machine);
      const local = (channel: keyof GuestMachineClient): GuestMachineClient[typeof channel] => request => {
        if (world.getActiveMachine() !== machine) {
          return Promise.resolve({ ok: false, error: { code: 'InvalidReference', message: 'The active desktop machine has changed.' } });
        }
        return client[channel](request);
      };
      return { auth: local('auth'), directory: local('directory'), machine: local('machine'),
        network: local('network'), protocol: local('protocol'), security: local('security') };
    },
    reportError: error => {
      onError?.(error instanceof Error ? error.message : String(error));
    },
    onActiveMachineChange: listener =>
      world.on('active-machine:changed', e => {
        listener(e.activeMachineId ? world.getMachine(e.activeMachineId) ?? null : null);
      })
  };
}

export function ensureDesktopDom(container: HTMLElement): HTMLElement {
  let screen = container.querySelector<HTMLElement>('#screen');
  if (!screen) {
    screen = document.createElement('div');
    screen.id = 'screen';
    screen.innerHTML = [
      '<div id="desktop">',
      '  <div id="wallpaper"></div>',
      '  <div id="desktop-icons"></div>',
      '  <div id="watermark"></div>',
      '  <div id="windows"></div>',
      '</div>',
      '<div id="taskbar"></div>',
      '<div id="flyouts"></div>',
      '<div id="overlays"></div>'
    ].join('\n');
    container.appendChild(screen);
  }
  return screen;
}

/**
 * Mounts the existing Windows desktop shell into the same JS memory space (no iframe).
 * Idempotent: stylesheets and scripts are loaded once per browser session.
 */
export async function mountSameSpaceDesktop(
  container: HTMLElement,
  world: LabWorld,
  registry: HostPluginRegistry,
  labServices: LabServices,
  credentials: readonly LabCredentialSpec[] = [],
  onError?: (message: string) => void
): Promise<void> {
  bindWorldToKvmGlobal(world, registry, labServices, credentials, onError);
  await labServices.ensureReady();
  ensureDesktopDom(container);
  ensureStylesheetsLoaded();

  if (!desktopLoadPromise) {
    desktopLoadPromise = (async () => {
      for (const src of DESKTOP_SCRIPTS) {
        await loadScriptSequential(src);
      }
    })().catch(err => {
      desktopLoadPromise = null;
      throw err;
    });
  }

  await desktopLoadPromise;
  attachMachineToDesktop(world.getActiveMachine());
}

export function attachMachineToDesktop(machine: MachineKernel | null): void {
  window.WS?.kvm?.attachMachine(machine);
}
