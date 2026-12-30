/* Icons: WS.icons.<name> is an inline SVG string. Most wrap a real extracted Windows icon
 * (assets/icons/<name>-32.png, sources in assets/icons/README.md); the rest are original
 * simplified SVG drawings (tray/command glyphs that need currentColor or have no source).
 * Gradients live once in a shared, never-hidden <defs> sprite (#ws-svg-defs) and are referenced as
 * url(#wsg-...). Icons must not define their own ids: a duplicate id inside an element that is later
 * hidden (display:none) breaks every other copy of the icon.
 * Shell icons are 32-unit; the console set (tree/list/toolbar/actions) is drawn on a 16-unit grid. */
(function () {
  'use strict';
  const WS = window.WS;

  const DEFS = `
    <linearGradient id="wsg-folder" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffd768"/><stop offset="1" stop-color="#f2b631"/></linearGradient>
    <linearGradient id="wsg-folder-back" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e9a917"/><stop offset="1" stop-color="#d79512"/></linearGradient>
    <linearGradient id="wsg-blue" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#5aa9f0"/><stop offset="1" stop-color="#1f6fc4"/></linearGradient>
    <linearGradient id="wsg-gray" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f4f6f8"/><stop offset="1" stop-color="#c9d0d8"/></linearGradient>
    <linearGradient id="wsg-green" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6fd36f"/><stop offset="1" stop-color="#1f9b3b"/></linearGradient>
    <linearGradient id="wsg-person" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#9db9d9"/><stop offset=".55" stop-color="#5d84b4"/><stop offset="1" stop-color="#3c5f8a"/></linearGradient>
    <linearGradient id="wsg-person-back" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#c3d2e4"/><stop offset="1" stop-color="#7e9bbd"/></linearGradient>
    <linearGradient id="wsg-disk" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e6eaef"/><stop offset="1" stop-color="#9aa6b3"/></linearGradient>`;
  function installDefs() {
    if (document.getElementById('ws-svg-defs')) return;
    const holder = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    holder.setAttribute('id', 'ws-svg-defs');
    holder.setAttribute('aria-hidden', 'true');
    holder.setAttribute('style', 'position:absolute;width:0;height:0;overflow:hidden');
    holder.innerHTML = '<defs>' + DEFS + '</defs>';
    document.body.insertBefore(holder, document.body.firstChild);
  }
  if (document.body) installDefs(); else document.addEventListener('DOMContentLoaded', installDefs);

  const s16 = body => `<svg viewBox="0 0 16 16">${body}</svg>`;
  // Real Windows icons extracted to assets/icons/<key>-{16,32}.png (see assets/icons/README.md).
  // Wrapped in <svg> so every existing CSS size rule for svg icons keeps applying unchanged;
  // the 32px source is referenced so the icon stays sharp when shown larger than 16px.
  const png = (name, size = 16) => `<svg viewBox="0 0 ${size} ${size}"><image href="assets/icons/${name}-32.png" width="${size}" height="${size}"/></svg>`;
  const folderBody = '<path d="M1 3.5a1 1 0 0 1 1-1h4l1.5 1.5H14a1 1 0 0 1 1 1V13a1 1 0 0 1-1 1H2a1 1 0 0 1-1-1z" fill="url(#wsg-folder-back)"/><path d="M1 6h14v7a1 1 0 0 1-1 1H2a1 1 0 0 1-1-1z" fill="url(#wsg-folder)"/>';
  const person = (fill, x = 0) => `<circle cx="${8 + x}" cy="5" r="2.8" fill="${fill}" stroke="#3d546e" stroke-width=".7"/><path d="M${2.5 + x} 14.5c.4-3.4 2.6-5 5.5-5s5.1 1.6 5.5 5z" fill="${fill}" stroke="#3d546e" stroke-width=".7"/>`;
  const badge = {
    down: '<path d="M10.4 7.8h3.4v3.1h1.9L12.1 15.4 8.5 10.9h1.9z" fill="#c42b1c" stroke="#fff" stroke-width=".9" stroke-linejoin="round"/>',
    check: '<circle cx="12" cy="12" r="3.6" fill="#fff"/><circle cx="12" cy="12" r="3" fill="#0f7b0f"/><path d="M10.6 12.1l1 1 1.9-2" stroke="#fff" stroke-width="1" fill="none"/>',
    block: '<circle cx="12" cy="12" r="3.6" fill="#fff"/><circle cx="12" cy="12" r="3" fill="#c42b1c"/><path d="M10.5 12h3" stroke="#fff" stroke-width="1.3"/>'
  };

  const I = {
    /* ---- shell (32-unit) ---- */
    winlogo: png('winlogo', 32),
    winlogoWhite: '<svg viewBox="0 0 32 32"><g fill="#4cc2ff"><rect x="2" y="2" width="13.4" height="13.4"/><rect x="16.6" y="2" width="13.4" height="13.4"/><rect x="2" y="16.6" width="13.4" height="13.4"/><rect x="16.6" y="16.6" width="13.4" height="13.4"/></g></svg>',
    servermanager: png('servermanager', 32),
    explorer: png('explorer', 32),
    powershell: png('powershell', 32),
    edge: png('edge', 32),
    recycle: png('recycle', 32),
    search: s16('<circle cx="6.5" cy="6.5" r="4.5" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10 10l4.5 4.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
    user: png('user', 32),
    power: s16('<path d="M8 1.5v6" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/><path d="M4.5 3.8a5.5 5.5 0 1 0 7 0" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>'),
    net: s16('<rect x="1.5" y="2" width="13" height="9" rx="1" fill="none" stroke="currentColor"/><path d="M8 11v3M5 14h6" stroke="currentColor"/>'),
    vol: s16('<path d="M2 6h3l4-3v10L5 10H2z" fill="none" stroke="currentColor"/><path d="M11 5.5a3.5 3.5 0 0 1 0 5M12.5 3.5a6 6 0 0 1 0 9" fill="none" stroke="currentColor"/>'),
    lab: '<svg viewBox="0 0 32 32"><path d="M5 5h10a3 3 0 0 1 3 3v19a3 3 0 0 0-3-3H5z" fill="#2f7fd8"/><path d="M27 5H17a3 3 0 0 0-1 1v21a3 3 0 0 1 2-3h9z" fill="#5aa2ee"/></svg>',
    info: png('info'),

    /* ---- console objects (16-unit) ---- */
    folder: png('folder'),
    folderOpen: png('folderOpen'),
    container: png('container'),
    ou: png('ou'),
    builtin: png('builtin'),
    domain: png('domain'),
    adRoot: png('adRoot'),
    savedQueries: png('savedQueries'),
    adUser: png('adUser'),
    adUserDisabled: png('adUserDisabled'),
    adGroup: png('adGroup'),
    adComputer: png('adComputer'),
    adComputerDisabled: png('adComputerDisabled'),
    contact: png('contact'),
    fsp: png('fsp'),
    server: png('server'),
    computer: png('computer'),
    gear: png('gear'),
    service: png('service'),
    services: png('services'),
    mmc: png('mmc'),
    drive: png('drive'),
    driveSystem: png('driveSystem'),
    cdrom: png('cdrom'),
    disk: png('disk'),
    thisPC: png('thisPC'),
    file: png('file'),
    fileText: png('fileText'),
    fileExe: png('fileExe'),
    share: png('share'),
    zone: png('zone'),
    dnsServer: png('dnsServer'),
    record: png('record'),
    scope: png('scope'),
    lease: png('lease'),
    log: png('log'),
    eventInfo: png('eventInfo'),
    eventWarning: png('eventWarning'),
    eventError: png('eventError'),
    eventCritical: png('eventCritical'),
    auditSuccess: png('auditSuccess'),
    auditFailure: png('auditFailure'),
    shield: png('shield'),
    ruleAllow: png('ruleAllow'),
    ruleBlock: png('ruleBlock'),
    ruleOff: s16('<path d="M8 1l5.5 2v4.5c0 3.2-2.3 5.9-5.5 7-3.2-1.1-5.5-3.8-5.5-7V3z" fill="#c8ced6"/>'),
    adapter: png('adapter'),
    key: png('key'),
    gpo: png('gpo'),
    gpmc: png('gpmc'),
    forest: png('forest'),
    sites: png('sites'),
    wmiFilter: png('wmiFilter'),
    starterGpo: png('starterGpo'),
    gpModeling: png('gpModeling'),
    gpResults: png('gpResults'),
    dns: png('dns'),
    aduc: png('aduc'),
    task: png('task'),
    dhcp: png('dhcp'),
    eventvwr: png('eventvwr'),
    compmgmt: png('compmgmt'),
    diskmgmt: png('diskmgmt'),
    taskmgr: png('taskmgr'),
    cmd: png('cmd'),
    notepad: png('notepad'),
    control: png('control', 32),
    settings: png('settings', 32),

    /* ---- commands (toolbar / Actions pane, 16-unit, monochrome-ish) ---- */
    back: s16('<circle cx="8" cy="8" r="6.8" fill="url(#wsg-blue)"/><path d="M9.5 4.5L6 8l3.5 3.5" fill="none" stroke="#fff" stroke-width="1.7"/>'),
    forward: s16('<circle cx="8" cy="8" r="6.8" fill="url(#wsg-blue)"/><path d="M6.5 4.5L10 8l-3.5 3.5" fill="none" stroke="#fff" stroke-width="1.7"/>'),
    up: s16(folderBody + '<path d="M8 13V8M5.8 10l2.2-2.2 2.2 2.2" fill="none" stroke="#1f6fc4" stroke-width="1.4"/>'),
    refresh: s16('<path d="M13 8a5 5 0 1 1-1.5-3.6" fill="none" stroke="#2f7fd8" stroke-width="1.6"/><path d="M12.6 1.6v3.6H9" fill="none" stroke="#2f7fd8" stroke-width="1.6"/>'),
    exportList: s16('<rect x="2" y="1.5" width="9" height="13" rx="1" fill="#fff" stroke="#6b7c8f"/><path d="M4 5h5M4 7.5h5M4 10h3" stroke="#8a97a6"/><path d="M9 11h6M12.5 8.5L15 11l-2.5 2.5" fill="none" stroke="#2fb34b" stroke-width="1.4"/>'),
    help: png('help'),
    properties: s16('<rect x="2" y="1.5" width="12" height="13" rx="1" fill="#fff" stroke="#6b7c8f"/><path d="M4.5 4.5h1.5M7.5 4.5h4M4.5 7.5h1.5M7.5 7.5h4M4.5 10.5h1.5M7.5 10.5h4" stroke="#2f7fd8" stroke-width="1.2"/>'),
    showTree: s16('<rect x="1.5" y="2" width="13" height="12" rx="1" fill="#fff" stroke="#6b7c8f"/><rect x="1.5" y="2" width="4.5" height="12" fill="#cfe4f7" stroke="#6b7c8f"/>'),
    showActions: s16('<rect x="1.5" y="2" width="13" height="12" rx="1" fill="#fff" stroke="#6b7c8f"/><rect x="10" y="2" width="4.5" height="12" fill="#cfe4f7" stroke="#6b7c8f"/>'),
    play: png('play'),
    stop: png('stop'),
    pause: png('pause'),
    restart: s16('<rect x="2" y="4" width="2.5" height="8" fill="#3a3a3a"/><path d="M6 3v10l8-5z" fill="#2fb34b"/>'),
    delete: s16('<path d="M4 4l8 8M12 4l-8 8" stroke="#c42b1c" stroke-width="2.2" stroke-linecap="round"/>'),
    newItem: s16('<path d="M8 1.5l1.3 4.2 4.2 1.3-4.2 1.3L8 12.5 6.7 8.3 2.5 7l4.2-1.3z" fill="#f2b631"/>'),
    newUser: png('newUser'),
    newGroup: png('newGroup'),
    newOU: png('newOU'),
    find: png('find'),
    filter: s16('<path d="M1.5 2.5h13L9.5 8.5v5l-3-1.5V8.5z" fill="url(#wsg-blue)"/>'),
    rename: s16('<rect x="1.5" y="5" width="13" height="6" rx="1" fill="#fff" stroke="#6b7c8f"/><path d="M4 6.5v3M3 6.5h2M3 9.5h2" stroke="#1b1b1b"/>'),
    view: s16('<rect x="1.5" y="2.5" width="13" height="11" rx="1" fill="#fff" stroke="#6b7c8f"/><path d="M3.5 5.5h9M3.5 8h9M3.5 10.5h9" stroke="#8a97a6"/>'),
    link: s16('<path d="M6.5 9.5l3-3" stroke="#2f7fd8" stroke-width="1.5"/><path d="M7.5 4.5l1.3-1.3a2.5 2.5 0 0 1 3.5 3.5L11 8M8.5 11.5l-1.3 1.3a2.5 2.5 0 0 1-3.5-3.5L5 8" fill="none" stroke="#2f7fd8" stroke-width="1.5"/>'),
    move: s16('<path d="M2 8h11M10 5l3 3-3 3" fill="none" stroke="#2f7fd8" stroke-width="1.6"/>'),
    enable: png('enable'),
    disable: png('disable'),
    resetPassword: s16('<circle cx="5" cy="8" r="3.2" fill="none" stroke="#c99a00" stroke-width="1.6"/><path d="M8 8h6.5M12 8v2.5" stroke="#c99a00" stroke-width="1.6"/>'),
    chevronRight: s16('<path d="M6 3.5L10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="1.3"/>'),
    chevronDown: s16('<path d="M3.5 6L8 10.5 12.5 6" fill="none" stroke="currentColor" stroke-width="1.3"/>'),
    check: s16('<path d="M3 8.5l3.2 3.2L13 4.8" fill="none" stroke="currentColor" stroke-width="1.5"/>'),
    dot: s16('<circle cx="8" cy="8" r="2.6" fill="currentColor"/>')
  };

  /** Look up an icon by name, falling back to a plain document so missing names are visible but harmless. */
  I.get = name => I[name] || I.file;
  I.installDefs = installDefs;
  WS.icons = I;
})();
