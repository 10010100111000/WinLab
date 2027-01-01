import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const i18nSource = fs.readFileSync(path.join(here, '../js/core/i18n.js'), 'utf8');
const utilSource = fs.readFileSync(path.join(here, '../js/core/util.js'), 'utf8');

class TextNode {
  constructor(value) { this.nodeType = 3; this.nodeValue = value; this.parentNode = null; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return !!n.isRoot; }
}

class Element {
  constructor(tag) {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.childNodes = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.title = '';
    this.placeholder = '';
    const classes = new Set();
    this.classList = {
      add: (...cs) => cs.forEach(c => classes.add(c)),
      remove: (...cs) => cs.forEach(c => classes.delete(c)),
      contains: c => classes.has(c),
      toggle: (c, force) => { if (force) classes.add(c); else classes.delete(c); }
    };
    this._classes = classes;
  }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return !!n.isRoot; }
  get children() { return this.childNodes.filter(n => n.nodeType === 1); }
  appendChild(node) { node.parentNode = this; this.childNodes.push(node); return node; }
  removeChild(node) {
    this.childNodes = this.childNodes.filter(n => n !== node);
    node.parentNode = null;
    return node;
  }
  get firstChild() { return this.childNodes[0] || null; }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'class') String(v).split(/\s+/).filter(Boolean).forEach(c => this._classes.add(c));
  }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener() {}
  set textContent(v) {
    this.childNodes = [];
    if (v !== '') this.appendChild(new TextNode(String(v)));
  }
  get textContent() {
    return this.childNodes.map(n => n.nodeType === 3 ? n.nodeValue : n.textContent).join('');
  }
  set innerHTML(v) {
    this.childNodes = [];
    if (v) this.appendChild(new Element('svg'));
  }
  get innerHTML() { return ''; }
  querySelectorAll(selector) {
    const out = [];
    const match = el => {
      if (selector.startsWith('.')) return el._classes.has(selector.slice(1));
      const m = selector.match(/^\[([\w-]+)\]$/);
      if (m) return el.getAttribute(m[1]) != null;
      return el.tagName === selector.toUpperCase();
    };
    const walk = node => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (match(child)) out.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return out;
  }
}

function createGuest(initialLang) {
  const store = new Map(initialLang ? [['winlab.guest.lang', initialLang]] : []);
  const documentElement = new Element('html');
  documentElement.isRoot = true;
  const body = new Element('body');
  documentElement.appendChild(body);
  const document = {
    documentElement,
    body,
    createElement: tag => new Element(tag),
    createElementNS: (ns, tag) => new Element(tag),
    createTextNode: v => new TextNode(String(v)),
    querySelectorAll: sel => documentElement.querySelectorAll(sel)
  };
  // refreshDom(document) walks scope.childNodes; give document a root node.
  document.childNodes = [documentElement];
  const window = {};
  const sandbox = {
    window,
    document,
    localStorage: {
      getItem: k => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v))
    },
    Node: Element,
    console
  };
  window.WS = {};
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(i18nSource, sandbox);
  vm.runInContext(utilSource, sandbox);
  return { WS: window.WS, document, body, h: window.WS.h };
}

test('language switch re-renders icon+label taskbar search in place', () => {
  const { WS, body, h } = createGuest('zh');
  const search = h('div.tb-search', { html: '<svg></svg>' }, 'Search');
  body.appendChild(search);
  assert.equal(search.textContent, '搜索');

  WS.i18n.setLang('en');
  assert.equal(search.textContent, 'Search');
  assert.equal(search.children.length, 1, 'icon element preserved, no reload/rebuild');

  WS.i18n.setLang('zh');
  assert.equal(search.textContent, '搜索');
});

test('switch re-renders bound titles, placeholders and multi-child labels', () => {
  const { WS, body, h } = createGuest('en');
  const btn = h('button', { title: 'Refresh' }, h('span', 'Server Manager'), ' ', h('span', 'Dashboard'));
  const input = h('input', { placeholder: 'Search' });
  body.appendChild(btn);
  body.appendChild(input);

  WS.i18n.setLang('zh');
  assert.equal(btn.title, '刷新');
  assert.equal(btn.textContent, '服务器管理器 仪表板');
  assert.equal(input.placeholder, '搜索');

  WS.i18n.setLang('en');
  assert.equal(btn.title, 'Refresh');
  assert.equal(btn.textContent, 'Server Manager Dashboard');
  assert.equal(input.placeholder, 'Search');
});

test('switch translates unbound rendered text and composite window titles', () => {
  const { WS, body, h } = createGuest('zh');
  const title = h('div.win-title');
  title.textContent = '服务器管理器 · 仪表板';
  const direct = h('div');
  direct.textContent = '本地服务器';
  body.appendChild(title);
  body.appendChild(direct);

  WS.i18n.setLang('en');
  assert.equal(title.textContent, 'Server Manager · Dashboard');
  assert.equal(direct.textContent, 'Local Server');

  WS.i18n.setLang('zh');
  assert.equal(title.textContent, '服务器管理器 · 仪表板');
  assert.equal(direct.textContent, '本地服务器');
});

test('switch leaves terminal output and editable content untouched', () => {
  const { WS, body, h } = createGuest('zh');
  const term = h('div.term-out');
  term.textContent = '正在运行';
  const note = h('textarea');
  note.textContent = '搜索';
  body.appendChild(term);
  body.appendChild(note);

  WS.i18n.setLang('en');
  assert.equal(term.textContent, '正在运行');
  assert.equal(note.textContent, '搜索');
});

test('tray indicator and html lang follow the switch', () => {
  const { WS, body, document, h } = createGuest('zh');
  const tray = h('div.tray-item.tray-lang', '中');
  body.appendChild(tray);

  WS.i18n.toggle();
  assert.equal(tray.textContent, 'EN');
  assert.equal(document.documentElement.lang, 'en');

  WS.i18n.toggle();
  assert.equal(tray.textContent, '中');
  assert.equal(document.documentElement.lang, 'zh-CN');
});

test('batch 1: shell, picker and inspector strings translate; English stays clean', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('The account is locked. Contact your network administrator.'),
    '帐户已锁定。请与网络管理员联系。');
  assert.equal(t('Large icons'), '大图标');
  assert.equal(t('Taskbar settings'), '任务栏设置');
  assert.equal(t('Terminal (Admin)'), '终端（管理员）');
  assert.equal(t('Do not disturb'), '请勿打扰');
  assert.equal(t('Select Users, Contacts, Computers, Service Accounts, or Groups'),
    '选择用户、联系人、计算机、服务帐户或组');
  assert.equal(t('Check Names'), '检查名称');
  assert.equal(t('Token Inspector (WinLab teaching tool)'), '令牌观察器（WinLab 教学工具）');
  assert.equal(t('Run alice Low probe'), '运行 alice Low 探针');
  assert.equal(t('Close requests'), '关闭请求');
  WS.i18n.setLang('en');
  assert.equal(t('Large icons'), 'Large icons');
  assert.equal(t('Token Inspector (WinLab teaching tool)'),
    'Token Inspector (WinLab teaching tool)');
});

test('batch 1: composite security titles pattern-translate, names stay data', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Advanced Security Settings for report.txt'), 'report.txt 的高级安全设置');
  assert.equal(t('Permissions for Users'), 'Users 的权限');
  assert.equal(t('Permission Entry for alice'), 'alice 的权限条目');
  assert.equal(t('Auditing Entry for report.txt'), 'report.txt 的审核条目');
  assert.equal(t('Set Password for Guest'), '为 Guest 设置密码');
  assert.equal(t('Users Properties'), 'Users 属性');
  assert.equal(t('System Properties'), '系统属性');
  assert.equal(t('Speakers: 50%'), '扬声器: 50%');
  assert.equal(WS.i18n.isDataName('Users'), true);
  assert.equal(WS.i18n.isDataName('Guest'), true);
  // Reverse: switching back restores the English composite title.
  assert.equal(WS.i18n.translateRendered('report.txt 的高级安全设置', 'en'),
    'Advanced Security Settings for report.txt');
  assert.equal(WS.i18n.translateRendered('Users 的权限', 'en'), 'Permissions for Users');
  assert.equal(WS.i18n.translateRendered('为 Guest 设置密码', 'en'), 'Set Password for Guest');
});

test('batch 1: Zone is never 区域 and UAC uses 帐户', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Forward Lookup Zones'), '正向查找 Zone');
  assert.equal(t('New Zone...'), '新建 Zone...');
  assert.equal(t('Zone name:'), 'Zone 名称：');
  assert.equal(t('Language & region'), '语言和区域');
  assert.equal(t('User Account Control'), '用户帐户控制');
});

test('batch 2: taskmgr / explorer / notepad strings translate; English stays clean', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Processes'), '进程');
  assert.equal(t('App history'), '应用历史记录');
  assert.equal(t('Startup apps'), '启动应用');
  assert.equal(t('End task'), '结束任务');
  assert.equal(t('Run new task'), '运行新任务');
  assert.equal(t('Memory (active private working set)'), '内存(活动的专用工作集)');
  assert.equal(t('Command line'), '命令行');
  assert.equal(t('Efficiency mode'), '效率模式');
  assert.equal(t('Up time'), '正常运行时间');
  assert.equal(t('Devices and drives'), '设备和驱动器');
  assert.equal(t('Original Location'), '原始位置');
  assert.equal(t('Contains:'), '包含：');
  assert.equal(t('Read-only'), '只读');
  assert.equal(t("Don't Save"), '不保存');
  assert.equal(t('Go To Line'), '转到行');
  assert.equal(t('Select All'), '全选');
  assert.equal(t('Time/Date'), '时间/日期');
  assert.equal(t('The user name or password is incorrect.'), '用户名或密码不正确。');
  WS.i18n.setLang('en');
  assert.equal(t('Processes'), 'Processes');
  assert.equal(t('End task'), 'End task');
  assert.equal(t("Don't Save"), "Don't Save");
});

test('batch 2: composite strings pattern-translate, data segments stay data', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Do you want to end explorer.exe?'), '是否结束 explorer.exe？');
  assert.equal(t('Do you want to end the process tree of svchost.exe?'),
    '是否结束 svchost.exe 的进程树？');
  assert.equal(t('Service Host: Windows Update'), '服务主机：Windows 更新');
  assert.equal(t('Disk 0 (C:)'), '磁盘 0 (C:)');
  assert.equal(t('Apps (3)'), '应用 (3)');
  assert.equal(t('Background processes (12)'), '后台进程 (12)');
  // A data name ending in a count is not a group header.
  assert.equal(t('report (2)'), 'report (2)');
  assert.equal(t('3 items    1 item selected'), '3 个项目    1 个项目被选中');
  assert.equal(t('12.3 GB free of 40.0 GB'), '12.3 GB 可用，共 40.0 GB');
  assert.equal(t('1,024 Files, 3 Folders'), '1,024 个文件，3 个文件夹');
  assert.equal(t('You need permission to perform this action.\n\nreport.txt'),
    '你需要权限才能执行此操作。\n\nreport.txt');
  assert.equal(t('Untitled - Notepad'), '无标题 - 记事本');
  assert.equal(t('*note.txt - Notepad'), '*note.txt - 记事本');
  assert.equal(t('Do you want to save changes to C:\\Users\\Guest\\note.txt?'),
    '是否将更改保存到 C:\\Users\\Guest\\note.txt？');
  assert.equal(t('Ln 3, Col 5      100%'), '第 3 行，第 5 列      100%');
  assert.equal(t('Filtered: Log: System; Levels: Error, Warning; Source: ; Event ID: 7036. Number of events: 1,234'),
    '已筛选：日志：系统；级别：错误，警告；来源：；事件 ID：7036。事件数：1,234');
  assert.equal(t('Copy Details as Text'), '将详细信息复制为文本');
  assert.equal(t('Event Xml:'), '事件 Xml：');
  // Reverse: switching back restores the exact English composites.
  assert.equal(WS.i18n.translateRendered('应用 (3)', 'en'), 'Apps (3)');
  assert.equal(WS.i18n.translateRendered('是否结束 explorer.exe？', 'en'),
    'Do you want to end explorer.exe?');
  assert.equal(WS.i18n.translateRendered('无标题 - 记事本', 'en'), 'Untitled - Notepad');
  assert.equal(WS.i18n.translateRendered(
    '已筛选：日志：系统；级别：错误，警告；来源：；事件 ID：7036。事件数：1,234', 'en'),
    'Filtered: Log: System; Levels: Error, Warning; Source: ; Event ID: 7036. Number of events: 1,234');
});

test('batch 2: gpme/secpol Lab subset names, values and window name', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Local Security Policy'), '本地安全策略');
  assert.equal(t('Security Options'), '安全选项');
  assert.equal(t('Enforce password history'), '强制密码历史');
  assert.equal(t('Account lockout threshold'), '帐户锁定阈值');
  assert.equal(t('Audit logon events'), '审核登录事件');
  assert.equal(t('Allow log on locally'), '允许在本地登录');
  assert.equal(t('Deny log on as a batch job'), '拒绝作为批处理作业登录');
  assert.equal(t('Take ownership of files or other objects'), '取得文件或其他对象的所有权');
  assert.equal(t('User Account Control: Run all administrators in Admin Approval Mode'),
    '用户帐户控制: 以管理员批准模式运行所有管理员');
  assert.equal(t('Prompt for consent on the secure desktop'), '在安全桌面上提示同意');
  assert.equal(t('42 days'), '42 天');
  assert.equal(t('5 invalid logon attempts'), '5 次无效登录尝试');
  assert.equal(t('Change the time zone Properties'), '更改时区 属性');
  // Account/group names are data, never translated.
  assert.equal(t('Guest'), 'Guest');
  assert.equal(t('Users Properties'), 'Users 属性');
  WS.i18n.setLang('en');
  assert.equal(t('Local Security Policy'), 'Local Security Policy');
  assert.equal(t('Allow log on locally'), 'Allow log on locally');
});

test('batch 3: regedit / taskschd / msinfo32 / mstsc strings translate; English stays clean', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('Confirm Value Delete'), '确认数值删除');
  assert.equal(t('Are you sure you want to delete this value?'), '确定要删除此数值吗？');
  assert.equal(t('(Default)'), '(默认)');
  assert.equal(t('(value not set)'), '(数值未设置)');
  assert.equal(t('String Value'), '字符串值');
  assert.equal(t('Export Registry File'), '导出注册表文件');
  assert.equal(t('About Registry Editor'), '关于注册表编辑器');
  assert.equal(t('Task Scheduler Library'), '任务计划程序库');
  assert.equal(t('Next Run Time'), '下次运行时间');
  assert.equal(t('Last Run Result'), '上次运行结果');
  assert.equal(t('Author'), '作者');
  assert.equal(t('Triggers'), '触发器');
  assert.equal(t('Conditions'), '条件');
  assert.equal(t('History'), '历史记录');
  assert.equal(t('Create Task'), '创建任务');
  assert.equal(t('Run with highest privileges'), '使用最高权限运行');
  assert.equal(t('Program/script:'), '程序或脚本：');
  assert.equal(t('OS Name'), '操作系统名称');
  assert.equal(t('System Summary'), '系统摘要');
  assert.equal(t('Installed Physical Memory (RAM)'), '已安装的物理内存(RAM)');
  assert.equal(t('Item'), '项目');
  assert.equal(t('Log off'), '注销');
  assert.equal(t('No Remote Desktop session.'), '无远程桌面会话。');
  WS.i18n.setLang('en');
  assert.equal(t('Create Task'), 'Create Task');
  assert.equal(t('OS Name'), 'OS Name');
  assert.equal(t('Log off'), 'Log off');
});

test('batch 3: cpl / control / settings strings translate, data names stay data', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  assert.equal(t('System Properties'), '系统属性');
  assert.equal(t('Computer Name'), '计算机名');
  assert.equal(t('Environment Variables...'), '环境变量...');
  assert.equal(t('Environment Variables'), '环境变量');
  assert.equal(t('New System Variable'), '新建系统变量');
  assert.equal(t('Variable name:'), '变量名：');
  assert.equal(t('Computer Name/Domain Changes'), '计算机名/域更改');
  assert.equal(t('Member of'), '隶属于');
  assert.equal(t('Credential Manager'), '凭据管理器');
  assert.equal(t('Devices and Printers'), '设备和打印机');
  assert.equal(t('Programs and Features'), '程序和功能');
  assert.equal(t('User Accounts'), '用户帐户');
  assert.equal(t('Windows Tools'), 'Windows 工具');
  assert.equal(t('All Control Panel Items'), '所有控制面板项');
  assert.equal(t('Installed Updates'), '已安装的更新');
  assert.equal(t('Other users'), '其他用户');
  assert.equal(t('Advanced network settings'), '高级网络设置');
  assert.equal(t('Device specifications'), '设备规格');
  assert.equal(t('Rename this PC'), '重命名此电脑');
  assert.equal(t('Ways to sign in'), '登录方式');
  assert.equal(t('Local Account'), '本地帐户');
  // Account/group names are data, never translated; only the
  // trailing-space label keys translate.
  assert.equal(t('Guest'), 'Guest');
  assert.equal(t('Administrator'), 'Administrator');
  assert.equal(t('Administrator '), '管理员');
  assert.equal(t('Remote Desktop Users'), 'Remote Desktop Users');
  assert.equal(t('Remote Desktop Users '), '远程桌面用户');
  assert.equal(t('Users Properties'), 'Users 属性');
  WS.i18n.setLang('en');
  assert.equal(t('System Properties'), 'System Properties');
  assert.equal(t('Credential Manager'), 'Credential Manager');
  assert.equal(t('Administrator '), 'Administrator ');
});

test('batch 3: composite strings pattern-translate both ways, data segments stay data', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  const back = s => WS.i18n.translateRendered(s, 'en');
  assert.equal(t('Cannot find HKEY_LOCAL_MACHINE\\SOFTWARE\\Nope.'), '找不到 HKEY_LOCAL_MACHINE\\SOFTWARE\\Nope。');
  assert.equal(t('Value name: (Default)\nValue data:'), '数值名称：(默认)\n数值数据：');
  assert.equal(t('Owner: Administrators'), '所有者：Administrators');
  assert.equal(t('FullControl, ReadKey (inherited)'), 'FullControl, ReadKey (继承)');
  assert.equal(t('\\WinLab\\  3 task(s)'), '\\WinLab\\  3 个任务');
  assert.equal(t('Daily 09:00; Daily 10:30 (disabled)'), '每天 09:00; 每天 10:30 (已禁用)');
  assert.equal(t('Daily at 09:00 — Enabled'), '每天 09:00 — 已启用');
  assert.equal(t('Run as WS01\\alice, LogonType Interactive, RunLevel Highest'),
    '以 WS01\\alice 运行，LogonType Interactive，RunLevel Highest');
  assert.equal(t('Start a program: C:\\Windows\\System32\\cmd.exe /c echo hi (Start in: C:\\Temp)'),
    '启动程序：C:\\Windows\\System32\\cmd.exe /c echo hi（起始于：C:\\Temp）');
  assert.equal(t('Enabled: Yes'), '已启用：是');
  assert.equal(t('Do you want to delete this task?\n\\WinLab\\BatchReport'),
    '是否删除此任务？\n\\WinLab\\BatchReport');
  assert.equal(t('10.0.26100 Build 26100'), '10.0.26100 内部版本 26100');
  assert.equal(t('Intel Xeon ~2300 Mhz, 2 Core(s), 4 Logical Processor(s)'),
    'Intel Xeon ~2300 Mhz，2 个内核，4 个逻辑处理器');
  assert.equal(t('alice  RDP-Tcp#0  ID=2  State=Active  LogonTime=2027-01-01 09:00'),
    'alice  RDP-Tcp#0  ID=2  状态=Active  登录时间=2027-01-01 09:00');
  assert.equal(t('Connected: alice session 2 (RemoteInteractive, type 10).'),
    '已连接：alice 会话 2（RemoteInteractive，类型 10）。');
  assert.equal(t('Connection failed: The user name or password is incorrect.'),
    '连接失败：用户名或密码不正确。');
  assert.equal(t('User variables for alice'), 'alice 的用户变量');
  assert.equal(t('Welcome to the contoso.local domain.'), '欢迎加入 contoso.local 域。');
  assert.equal(t('WS01\\Administrator already has access.'), 'WS01\\Administrator 已具有访问权限。');
  assert.equal(t('Search Results for "firewall"'), '“firewall”的搜索结果');
  assert.equal(t('Security Update for Microsoft Windows (KB5000001)'),
    '适用于 Microsoft Windows 的安全更新 (KB5000001)');
  assert.equal(t('Last checked: Never'), '上次检查时间：从不');
  assert.equal(t('100% (Recommended)'), '100%（推荐）');
  assert.equal(t('12.3 GB used of 40.0 GB · 27.7 GB free'), '已用 12.3 GB，共 40.0 GB · 可用 27.7 GB');
  assert.equal(t('Enabled · IP: 192.168.50.10/24 · DNS: None'), '已启用 · IP：192.168.50.10/24 · DNS：无');
  // Reverse: switching back restores the exact English composites.
  assert.equal(back('找不到 HKEY_LOCAL_MACHINE\\SOFTWARE\\Nope。'), 'Cannot find HKEY_LOCAL_MACHINE\\SOFTWARE\\Nope.');
  assert.equal(back('\\WinLab\\  3 个任务'), '\\WinLab\\  3 task(s)');
  assert.equal(back('每天 09:00; 每天 10:30 (已禁用)'), 'Daily 09:00; Daily 10:30 (disabled)');
  assert.equal(back('alice 的用户变量'), 'User variables for alice');
  assert.equal(back('已连接：alice 会话 2（RemoteInteractive，类型 10）。'),
    'Connected: alice session 2 (RemoteInteractive, type 10).');
  assert.equal(back('连接失败：用户名或密码不正确。'),
    'Connection failed: The user name or password is incorrect.');
  assert.equal(back('上次检查时间：从不'), 'Last checked: Never');
  assert.equal(back('已启用 · IP：192.168.50.10/24 · DNS：无'),
    'Enabled · IP: 192.168.50.10/24 · DNS: None');
  assert.equal(back('系统属性'), 'System Properties');
});

test('batch 4: service logon accounts translate in display, stay data as principals', () => {
  const { WS } = createGuest('zh');
  const t = WS.i18n.t;
  // services.msc "Log On As" column values.
  assert.equal(t('Network Service'), '网络服务');
  assert.equal(t('Local Service'), '本地服务');
  assert.equal(t('Local System'), '本地系统');
  // Principal-name context: the account name itself is data, untranslated.
  assert.equal(WS.i18n.isDataName('Network Service'), true);
  assert.equal(WS.i18n.isDataName('Local Service'), true);
  assert.equal(t('Permissions for Network Service'), 'Network Service 的权限');
  assert.equal(t('NT AUTHORITY\\NETWORK SERVICE'), 'NT AUTHORITY\\NETWORK SERVICE');
  assert.equal(t('Guest'), 'Guest');
  // Shutdown tracker + bugcheck strings.
  assert.equal(t('Shutdown Event Tracker'), '关机事件跟踪器');
  assert.equal(t('Hardware: Maintenance (Planned)'), '硬件：维护（计划内）');
  assert.equal(t('45% complete'), '已完成 45%');
  assert.equal(WS.i18n.translateRendered('45% complete', 'zh'), '已完成 45%');
  assert.equal(WS.i18n.translateRendered('已完成 45%', 'en'), '45% complete');
  assert.equal(WS.i18n.translateRendered('Stop code: CRITICAL_PROCESS_DIED', 'zh'),
    '终止代码：CRITICAL_PROCESS_DIED');
  assert.equal(WS.i18n.translateRendered('终止代码：CRITICAL_PROCESS_DIED', 'en'),
    'Stop code: CRITICAL_PROCESS_DIED');
  assert.equal(WS.i18n.translateRendered(
    'Choose a reason that best describes why you want to restart this computer', 'zh'),
    '选择最能说明你要重新启动此计算机的原因');
  assert.equal(WS.i18n.translateRendered(
    'The previous system shutdown at 9:41:07 AM on 1/1/2027 was unexpected.', 'zh'),
    '上一次系统关机（1/1/2027 9:41:07 AM）是意外的。');
  assert.equal(WS.i18n.translateRendered(
    '上一次系统关机（1/1/2027 9:41:07 AM）是意外的。', 'en'),
    'The previous system shutdown at 9:41:07 AM on 1/1/2027 was unexpected.');
  // English mode stays clean.
  WS.i18n.setLang('en');
  assert.equal(t('Network Service'), 'Network Service');
  assert.equal(t('Local Service'), 'Local Service');
  assert.equal(t('Shutdown Event Tracker'), 'Shutdown Event Tracker');
});

test('batch 4: filled templates and multi-line inspector output re-render on switch', () => {
  const { WS, body, h } = createGuest('zh');
  const tr = WS.i18n.translateRendered;
  // Filled {placeholder} template lines match in both directions; the
  // captured UI word translates, account names stay data.
  assert.equal(tr('Thread B (alice): read = allowed', 'zh'),
    '线程 B（alice）：读取 = 允许');
  assert.equal(tr('线程 B（alice）：读取 = 允许', 'en'),
    'Thread B (alice): read = allowed');
  assert.equal(tr('Demo failed: Access is denied.', 'zh'),
    '演示失败：拒绝访问。');
  assert.equal(tr('Demo failed: some raw error 0x5', 'zh'),
    '演示失败：some raw error 0x5');
  // Inspector output is one multi-line text node: each line translates,
  // data lines (SID / account) pass through verbatim.
  const out = h('div.insp-out');
  out.textContent = '线程 B（alice）：读取 = 允许\nS-1-5-21-1001 alice\n演示失败：boom';
  body.appendChild(out);
  WS.i18n.setLang('en');
  assert.equal(out.textContent,
    'Thread B (alice): read = allowed\nS-1-5-21-1001 alice\nDemo failed: boom');
  WS.i18n.setLang('zh');
  assert.equal(out.textContent,
    '线程 B（alice）：读取 = 允许\nS-1-5-21-1001 alice\n演示失败：boom');
});

test('batch 4: onChange listeners fire after switch and unsubscribe cleanly', () => {
  const { WS, body, h } = createGuest('zh');
  const seen = [];
  const off = WS.i18n.onChange(lang => seen.push(lang));
  WS.i18n.setLang('en');
  assert.deepEqual(seen, ['en']);
  off();
  WS.i18n.setLang('zh');
  assert.deepEqual(seen, ['en'], 'unsubscribed listener not called again');
  // rerenderOnChange stops once the surface leaves the document.
  const el = h('div');
  body.appendChild(el);
  let renders = 0;
  WS.i18n.rerenderOnChange(el, () => { renders++; });
  WS.i18n.setLang('en');
  assert.equal(renders, 1);
  body.removeChild(el);
  WS.i18n.setLang('zh');
  WS.i18n.setLang('en');
  assert.equal(renders, 1, 'disconnected surface unsubscribes itself');
});
