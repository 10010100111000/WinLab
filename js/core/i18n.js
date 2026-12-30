/* Guest UI language (English / 简体中文). Dictionary keys are the English
 * source strings; t() returns the translation or the source unchanged.
 * Command output, logs and protocol strings never pass through here.
 *
 * English-only scopes: management-tool windows (MMC consoles, Server
 * Manager and their wizards/dialogs) stay English even when the guest
 * language is Chinese, because the dictionary only covers a fraction of
 * their strings and partial translation reads as a mix. Such a subtree is
 * marked with data-i18n-exclude (WS.i18n.markEnglishOnly); bound nodes in
 * it render their English source, refreshDom leaves its text alone, and a
 * MutationObserver reverts nodes built (and pre-translated by h()) before
 * being attached into the scope. The shell (desktop, Start, taskbar,
 * Settings, Explorer) is unmarked and keeps switching. The host UI has
 * its own i18n (host/src/i18n.ts) and is unaffected. */
(function () {
  'use strict';
  const WS = window.WS = window.WS || {};
  const KEY = 'winlab.guest.lang';
  let lang = 'en';
  try { lang = localStorage.getItem(KEY) === 'zh' ? 'zh' : 'en'; } catch (e) { /* file:// may deny */ }

  const ZH = {
    // common buttons / dialogs
    'OK': '确定', 'Cancel': '取消', 'Yes': '是', 'No': '否', 'Next': '下一步', 'Back': '上一步',
    'Finish': '完成', 'Apply': '应用', 'Close': '关闭', 'Save': '保存', 'Delete': '删除',
    'Remove': '删除', 'Add': '添加', 'Add...': '添加...', 'Edit': '编辑', 'Refresh': '刷新',
    'Rename': '重命名', 'Properties': '属性', 'Search': '搜索', 'Browse...': '浏览...',
    'Select': '选择', 'Open': '打开', 'New': '新建', 'Copy': '复制', 'Paste': '粘贴', 'Cut': '剪切',
    'Warning': '警告', 'Error': '错误', 'Information': '信息', 'Confirm': '确认',
    'To continue, click Next.': '要继续，请单击“下一步”。', 'Install': '安装', 'Uninstall': '卸载',
    'Enable': '启用', 'Disable': '禁用', 'Enabled': '已启用', 'Disabled': '已禁用',
    'Start': '启动', 'Stop': '停止', 'Restart': '重新启动', 'Pause': '暂停', 'Resume': '继续',
    'Restore': '还原', 'Reset': '重置', 'Replace': '替换', 'Retry': '重试', 'Continue': '继续',
    'Sign in': '登录', 'Sign out': '注销', 'Lock': '锁定', 'Shut down': '关机', 'Sleep': '睡眠',
    'User name': '用户名', 'Password': '密码', 'Name': '名称', 'Name:': '名称：',
    'Description': '描述', 'Description:': '描述：', 'Type': '类型', 'Type:': '类型：',
    'Status': '状态', 'General': '常规', 'Security': '安全', 'Advanced': '高级', 'Details': '详细信息',
    'Created': '创建时间', 'Created:': '创建时间：', 'Modified': '修改时间', 'Modified:': '修改时间：',
    'Running': '正在运行', 'Stopped': '已停止', 'Paused': '已暂停', 'Saved': '已保存', 'Off': '关闭',
    'Automatic': '自动', 'Manual': '手动', 'None': '无', 'Inherited': '继承', 'Domain': '域',
    'Computer': '计算机', 'User': '用户', 'Group': '组', 'Users': '用户', 'Groups': '组',
    'Computers': '计算机', 'System': '系统', 'Network': '网络', 'Settings': '设置',
    // lock / sign-in
    'Press Ctrl+Alt+Delete to unlock.': '按 Ctrl+Alt+Delete 解锁。',
    '(In the browser: click, press any key, or use Ctrl+Alt+End)': '（在浏览器中：单击、按任意键，或使用 Ctrl+Alt+End）',
    'Click or press any key to sign in.': '单击或按任意键登录。',
    'Other user': '其他用户', 'Show password': '显示密码', 'Hide password': '隐藏密码', 'Log on to': '登录到',
    'Forgot your password? See Credentials above the lab.': '忘记密码请查看实验上方的“凭据”。', 'Sign-in options': '登录选项', 'I forgot my password': '我忘记了密码',
    'Customize settings': '自定义设置', 'Reenter password': '重新输入密码',
    'Type a password for the built-in administrator account that you can use to sign in to this computer.':
      '为内置管理员帐户键入一个密码，你可以使用该密码登录到此计算机。',
    // desktop / taskbar / start
    'Recycle Bin': '回收站', 'This PC': '此电脑', 'File Explorer': '文件资源管理器',
    'Task Manager': '任务管理器', 'Control Panel': '控制面板', 'Windows PowerShell': 'Windows PowerShell',
    'Command Prompt': '命令提示符', 'Notepad': '记事本', 'Registry Editor': '注册表编辑器',
    'View': '查看', 'Sort by': '排序方式', 'Group by': '分组依据', 'Refresh desktop': '刷新',
    'Display settings': '显示设置', 'Personalize': '个性化', 'Open in Terminal': '在终端中打开',
    'Show more options': '显示更多选项', 'Pinned': '已固定', 'Recommended': '推荐的项目',
    'All apps': '所有应用', 'Power': '电源', 'Notifications': '通知', 'Quick settings': '快速设置',
    'Type here to search': '在此处键入以搜索', 'Search the web and Windows': '搜索 Web 和 Windows',
    'Run': '运行', 'Type the name of a program, folder, document, or Internet resource, and Windows will open it for you.':
      '键入程序、文件夹、文档或 Internet 资源的名称，Windows 将为你打开它。',
    // explorer
    'Home': '主页', 'Desktop': '桌面', 'Documents': '文档', 'Downloads': '下载', 'Pictures': '图片',
    'Music': '音乐', 'Videos': '视频', 'Local Disk (C:)': '本地磁盘 (C:)', 'Network locations': '网络位置',
    'Size': '大小', 'Date modified': '修改日期', 'Item type': '项目类型', 'Free space': '可用空间',
    'Delete File': '删除文件', 'Delete Folder': '删除文件夹', 'New folder': '新建文件夹',
    'Folder': '文件夹', 'Text Document': '文本文档', 'Shortcut': '快捷方式',
    'This folder is empty.': '此文件夹为空。', 'items': '个项目', 'item': '个项目',
    // server manager
    'Server Manager': '服务器管理器', 'Dashboard': '仪表板', 'Local Server': '本地服务器',
    'All Servers': '所有服务器', 'Manage': '管理', 'Tools': '工具', 'Add Roles and Features': '添加角色和功能',
    'Remove Roles and Features': '删除角色和功能', 'Add Servers': '添加服务器',
    'Promote this server to a domain controller': '将此服务器提升为域控制器',
    'Add a new forest': '添加新林', 'Add a domain controller to an existing domain': '将域控制器添加到现有域',
    'Add a new domain to an existing forest': '将新域添加到现有林',
    'Root domain name': '根域名', 'Domain name': '域名', 'Deployment Configuration': '部署配置',
    'Domain Controller Options': '域控制器选项', 'Additional Options': '其他选项',
    'Paths': '路径', 'Prerequisites Check': '先决条件检查', 'Installation': '安装',
    'Results': '结果', 'Confirmation': '确认', 'Select destination server': '选择目标服务器',
    'Select server roles': '选择服务器角色', 'Select features': '选择功能',
    'Before You Begin': '开始之前', 'Installation Type': '安装类型', 'Server Selection': '服务器选择',
    'Role-based or feature-based installation': '基于角色或基于功能的安装',
    'Active Directory Domain Services': 'Active Directory 域服务',
    'DNS Server': 'DNS 服务器', 'DHCP Server': 'DHCP 服务器', 'File and Storage Services': '文件和存储服务',
    'Web Server (IIS)': 'Web 服务器(IIS)', 'Remote Desktop Services': '远程桌面服务',
    'Windows Server Update Services': 'Windows Server 更新服务',
    'Restart the destination server automatically if required': '如果需要，自动重新启动目标服务器',
    'Properties for': '属性', 'Events': '事件', 'Services': '服务', 'Performance': '性能',
    'Best Practices Analyzer': '最佳做法分析器', 'Roles and Server Groups': '角色和服务器组',
    'Computer name': '计算机名称', 'Workgroup': '工作组', 'Remote management': '远程管理',
    'Windows Defender Firewall': 'Windows Defender 防火墙', 'Windows Update': 'Windows 更新',
    'Last installed updates': '上次安装的更新', 'IE Enhanced Security Configuration': 'IE 增强的安全配置',
    'Time zone': '时区', 'Product ID': '产品 ID', 'Processors': '处理器', 'Installed RAM': '已安装的内存',
    'Total disk space': '磁盘空间总计', 'On': '打开', 'Never': '从不', 'Not configured': '未配置',
    // ADUC
    'Active Directory Users and Computers': 'Active Directory 用户和计算机',
    'Active Directory Domains and Trusts': 'Active Directory 域和信任关系',
    'Active Directory Sites and Services': 'Active Directory 站点和服务',
    'New Object - User': '新建对象 - 用户', 'New Object - Group': '新建对象 - 组',
    'New Object - Computer': '新建对象 - 计算机', 'New Object - Organizational Unit': '新建对象 - 组织单位',
    'Organizational Unit': '组织单位', 'Organizational Units': '组织单位',
    'Reset Password': '重置密码', 'Enable Account': '启用帐户', 'Disable Account': '禁用帐户',
    'Add to a group...': '添加到组...', 'Move...': '移动...', 'Find...': '查找...',
    'Advanced Features': '高级功能', 'Delegate Control...': '委派控制...',
    'Change Domain Controller...': '更改域控制器...', 'Operations Master...': '操作主机...',
    'Member Of': '隶属于', 'Members': '成员', 'Managed By': '管理者', 'Account': '帐户',
    'Profile': '配置文件', 'Telephones': '电话', 'Organization': '单位', 'Address': '地址',
    'Operating System': '操作系统', 'Object': '对象', 'Attribute Editor': '属性编辑器',
    'First name': '名', 'Last name': '姓', 'Display name': '显示名称', 'Logon name': '登录名',
    'User logon name': '用户登录名', 'Account is disabled': '帐户已禁用',
    'User must change password at next logon': '用户下次登录时须更改密码',
    'User cannot change password': '用户不能更改密码', 'Password never expires': '密码永不过期',
    'Confirm Deletion': '确认删除', 'Builtin': 'Builtin', 'Users and Groups': '用户和组',
    'Entire Directory': '整个目录', 'Find Users and Groups': '查找用户和组',
    'Group scope': '组作用域', 'Group type': '组类型', 'Global': '全局', 'Universal': '通用',
    'Domain local': '本地域', 'Security group': '安全组', 'Distribution group': '通讯组',
    'Domain Admins': 'Domain Admins', 'Domain Users': 'Domain Users', 'Administrators': 'Administrators',
    'Account options': '帐户选项', 'Logon hours': '登录时间', 'Log On To': '登录到',
    'Unlock account': '解锁帐户', 'This account supports Kerberos AES 128 bit encryption': '此帐户支持 Kerberos AES 128 位加密',
    // GPMC
    'Group Policy Management': '组策略管理', 'Group Policy Objects': '组策略对象',
    'Group Policy Results': '组策略结果', 'Group Policy Modeling': '组策略建模',
    'New Group Policy Object': '新建组策略对象', 'Link Enabled': '已启用链接',
    'Enforced': '强制', 'Block Inheritance': '阻止继承', 'GPO Status': 'GPO 状态',
    'Edit...': '编辑...', 'Back Up...': '备份...', 'Restore from Backup...': '从备份还原...',
    'Import Settings...': '导入设置...', 'Save Report...': '保存报告...',
    'WMI Filter': 'WMI 筛选器', 'Starter GPOs': '起始 GPO', 'Domains': '域', 'Sites': '站点',
    'Forest': '林', 'Default Domain Policy': 'Default Domain Policy',
    'Default Domain Controllers Policy': 'Default Domain Controllers Policy',
    'Computer Configuration': '计算机配置', 'User Configuration': '用户配置',
    'Policies': '策略', 'Preferences': '首选项', 'Administrative Templates': '管理模板',
    'Windows Settings': 'Windows 设置', 'Software Settings': '软件设置',
    'Security Settings': '安全设置', 'Account Policies': '帐户策略', 'Local Policies': '本地策略',
    'Audit Policy': '审核策略', 'User Rights Assignment': '用户权限分配',
    'Password Policy': '密码策略', 'Account Lockout Policy': '帐户锁定策略',
    'Not Defined': '未定义', 'Define this policy setting': '定义此策略设置',
    'Explain': '说明', 'Setting': '设置', 'Policy': '策略', 'Comment': '注释',
    'Link an Existing GPO...': '链接现有 GPO...', 'Create a GPO in this domain, and Link it here...': '在此域中创建 GPO 并在此处链接...',
    // DNS / DHCP / services / misc MMC
    'DNS Manager': 'DNS 管理器', 'Forward Lookup Zones': '正向查找区域', 'Reverse Lookup Zones': '反向查找区域',
    'New Zone...': '新建区域...', 'New Host (A or AAAA)...': '新建主机(A 或 AAAA)...',
    'DHCP': 'DHCP', 'IPv4': 'IPv4', 'Scope': '作用域', 'Address Pool': '地址池',
    'Address Leases': '地址租约', 'Reservations': '保留', 'Scope Options': '作用域选项',
    'Server Options': '服务器选项', 'Computer Management': '计算机管理',
    'Event Viewer': '事件查看器', 'Windows Logs': 'Windows 日志', 'Application': '应用程序',
    'Local Users and Groups': '本地用户和组', 'Disk Management': '磁盘管理',
    'Device Manager': '设备管理器', 'Task Scheduler': '任务计划程序',
    'Startup type': '启动类型', 'Log On As': '登录为', 'Dependencies': '依存关系',
    'Recovery': '恢复', 'Service name': '服务名称', 'Display name:': '显示名称：',
    'Path to executable': '可执行文件的路径', 'Service status': '服务状态',
    // settings
    'Time & language': '时间和语言', 'Date & time': '日期和时间', 'Language & region': '语言和区域',
    'Language': '语言', 'Windows display language': 'Windows 显示语言',
    'Preferred languages': '首选语言', 'Regional format': '区域格式',
    'Accounts': '帐户', 'Accessibility': '辅助功能', 'Privacy & security': '隐私和安全性',
    'Network & internet': '网络和 Internet', 'Personalization': '个性化', 'Apps': '应用',
    'Bluetooth & devices': '蓝牙和其他设备', 'Gaming': '游戏', 'Update history': '更新历史记录',
    'Check for updates': '检查更新', 'Your info': '你的信息', 'Sign-in options': '登录选项',
    'Related settings': '相关设置', 'Ethernet': '以太网', 'Proxy': '代理', 'Internet': 'Internet',
    'Not connected': '未连接', 'No internet': '无 Internet', 'Connected': '已连接',
    'Background': '背景', 'Colors': '颜色', 'Themes': '主题', 'Lock screen': '锁屏界面',
    'Start menu': '开始菜单', 'Taskbar': '任务栏', 'Fonts': '字体', 'Light': '浅色', 'Dark': '深色',
    'Find a setting': '查找设置', 'Home page': '主页', 'About': '关于', 'Storage': '存储',
    'Power & battery': '电源和电池', 'Display': '显示', 'Sound': '声音', 'Multitasking': '多任务处理',
    'Activation': '激活', 'Troubleshoot': '疑难解答', 'Recovery options': '恢复选项',
    'Windows Security': 'Windows 安全中心', 'Virus & threat protection': '病毒和威胁防护',
    'Firewall & network protection': '防火墙和网络保护', 'Remote Desktop': '远程桌面',
    'English (United States)': '英语(美国)', 'Chinese (Simplified, China)': '中文(简体，中国)',
    'Windows features like Settings and File Explorer will appear in this language':
      '设置和文件资源管理器等 Windows 功能将以此语言显示',
    // misc shell dialogs
    'Switch user': '切换用户', 'Change a password': '更改密码', 'Task Manager options': '任务管理器选项',
    'Are you sure you want to sign out?': '确实要注销吗？', 'Please wait': '请稍候',
    'Getting Windows ready': '正在准备 Windows', 'Restarting': '正在重新启动',
    'Shutting down': '正在关机', 'Welcome': '欢迎', 'Preparing your desktop': '正在准备桌面',
    'Lab Guide': '实验指南', 'Windows Server 2025': 'Windows Server 2025'
  };

  function has(s) {
    if (typeof s !== 'string') return false;
    if (ZH[s]) return true;
    if (s.includes('&')) {
      const plain = s.replace(/&(?=[A-Za-z])/, '');
      if (ZH[plain]) return true;
    }
    return false;
  }

  function t(s) {
    if (lang !== 'zh' || typeof s !== 'string') return s;
    if (ZH[s]) return ZH[s];
    // Menu labels carry & accelerator markers (e.g. 'Rena&me'); translate the
    // plain form and drop the marker in Chinese, as Windows zh-CN does.
    if (s.includes('&')) {
      const plain = s.replace(/&(?=[A-Za-z])/, '');
      if (ZH[plain]) return ZH[plain];
    }
    return s;
  }

  // Reverse map for already-rendered text that was never bound (direct
  // textContent / innerHTML writes). First key wins on duplicate values;
  // bound nodes below keep their exact key and never go through this map.
  const EN = {};
  for (const k of Object.keys(ZH)) if (!(ZH[k] in EN)) EN[ZH[k]] = k;

  // Bound text nodes / attributes, registered by the element builder for
  // every translatable string regardless of siblings or icons. WeakRefs so
  // discarded UI does not leak; dead entries are pruned on refresh.
  const boundText = new Set();
  const boundAttr = new Set();
  // Node -> key lookups so an English-only fixup walks only the subtree
  // being attached instead of scanning every bound node in the guest.
  const boundTextByNode = new WeakMap();
  const boundAttrByEl = new WeakMap();

  function bindText(node, key) {
    if (node && has(key)) {
      boundText.add({ ref: new WeakRef(node), key });
      boundTextByNode.set(node, key);
    }
  }
  function bindAttr(el, attr, key) {
    if (el && has(key)) {
      boundAttr.add({ ref: new WeakRef(el), attr, key });
      const byAttr = boundAttrByEl.get(el) || {};
      byAttr[attr] = key;
      boundAttrByEl.set(el, byAttr);
    }
  }

  // Translate a rendered string in either direction: exact dictionary match
  // (English key or Chinese value), or ' · '-joined segments that are all
  // known (window titles like 'Server Manager · Dashboard'). Surrounding
  // whitespace is preserved. Returns null when nothing is known.
  // forceLang ('en' | 'zh') overrides the current language; English-only
  // scopes use it to revert already-translated chrome attributes.
  function translateRendered(s, forceLang) {
    if (typeof s !== 'string') return null;
    const target = forceLang === 'zh' || forceLang === 'en' ? forceLang : lang;
    const m = s.match(/^(\s*)([\s\S]*?)(\s*)$/);
    const core = m[2];
    if (!core) return null;
    const one = part => {
      if (ZH[part]) return target === 'zh' ? ZH[part] : part;
      if (EN[part]) return target === 'zh' ? part : EN[part];
      return null;
    };
    const direct = one(core);
    if (direct != null) return m[1] + direct + m[3];
    if (core.includes('·')) {
      const parts = core.split(/\s*·\s*/);
      const out = parts.map(one);
      if (out.every(p => p != null)) return m[1] + out.join(' · ') + m[3];
    }
    return null;
  }

  // Subtrees whose text is user/command content, never UI chrome.
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'PRE', 'CODE']);
  function isSkipped(el) {
    if (!el || el.nodeType !== 1) return false;
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.getAttribute && el.getAttribute('contenteditable') === 'true') return true;
    if (el.classList && el.classList.contains('term-out')) return true;
    return false;
  }

  /* ---------------- English-only scopes ---------------- */
  const EXCLUDE_ATTR = 'data-i18n-exclude';
  function isExcluded(node) {
    const el = node && node.nodeType === 1 ? node : node && node.parentElement;
    return !!(el && el.closest && el.closest('[' + EXCLUDE_ATTR + ']'));
  }

  // Revert chrome attributes (title/placeholder/aria-label) that were
  // translated before the element entered an English-only scope. Text
  // nodes are deliberately not reverse-translated here: h()-built text is
  // bound and reverted by key below, while unbound text inside a tool is
  // either already-English source or user data (an OU named like a
  // dictionary value must not be rewritten).
  function revertChromeAttrs(el) {
    if (!el || el.nodeType !== 1 || isSkipped(el)) return;
    for (const attr of ['title', 'placeholder', 'aria-label']) {
      const cur = attr === 'aria-label'
        ? (el.getAttribute && el.getAttribute(attr)) : el[attr];
      if (!cur) continue;
      const next = translateRendered(cur, 'en');
      if (next != null && next !== cur) {
        if (attr === 'aria-label') el.setAttribute(attr, next);
        else el[attr] = next;
      }
    }
  }

  // Force every bound / data-i18n string under root that sits in an
  // English-only scope back to its English source. Needed because h()
  // translates at build time, before the node is attached anywhere that
  // could tell it which scope it belongs to. Walks only root's subtree.
  function fixEnglishSubtree(root) {
    if (!root || root.nodeType !== 1) return;
    const walk = (node, excluded) => {
      for (const child of Array.from(node.childNodes || [])) {
        if (child.nodeType === 3) {
          if (!excluded) continue;
          const key = boundTextByNode.get(child);
          if (key != null && child.nodeValue !== key) child.nodeValue = key;
        } else if (child.nodeType === 1) {
          walk(child, excluded || child.hasAttribute(EXCLUDE_ATTR));
        }
      }
      if (node.nodeType !== 1 || !excluded) return;
      const byAttr = boundAttrByEl.get(node);
      if (byAttr) {
        for (const attr of Object.keys(byAttr)) {
          if (node[attr] !== byAttr[attr]) node[attr] = byAttr[attr];
        }
      }
      const key = node.getAttribute('data-i18n');
      if (key != null && !node.children.length && node.textContent !== key) node.textContent = key;
      const title = node.getAttribute('data-i18n-title');
      if (title != null) node.title = title;
      const ph = node.getAttribute('data-i18n-placeholder');
      if (ph != null) node.placeholder = ph;
      revertChromeAttrs(node);
    };
    walk(root, isExcluded(root));
  }

  function markEnglishOnly(el) {
    if (!el || el.nodeType !== 1) return el;
    el.setAttribute(EXCLUDE_ATTR, '');
    fixEnglishSubtree(el);
    return el;
  }

  // Content is often built detached and attached into a tool window or
  // dialog afterwards (list rows, property-sheet tabs, wizard pages), so
  // marking alone cannot catch it. Watch insertions and revert whatever
  // lands in an English-only scope; insertions elsewhere are ignored
  // after a closest() check. Only childList + chrome attributes are
  // observed, so the reverts themselves do not retrigger text handling.
  let observerStarted = false;
  function startObserver() {
    if (observerStarted || typeof MutationObserver === 'undefined') return;
    const target = document.documentElement || document.body;
    if (!target) return;
    observerStarted = true;
    new MutationObserver(mutations => {
      const roots = [];
      for (const m of mutations) {
        if (m.type === 'attributes') {
          if (isExcluded(m.target)) revertChromeAttrs(m.target);
          continue;
        }
        for (const node of m.addedNodes) {
          const el = node.nodeType === 1 ? node : node.parentElement;
          if (el && isExcluded(el)) roots.push(el);
        }
      }
      // Skip roots already covered by an ancestor root in this batch
      // (e.g. a list container and its rows appended in one task).
      const rootSet = new Set(roots);
      for (const r of rootSet) {
        let covered = false;
        for (let p = r.parentElement; p; p = p.parentElement) {
          if (rootSet.has(p)) { covered = true; break; }
        }
        if (!covered) fixEnglishSubtree(r);
      }
    }).observe(target, {
      childList: true, subtree: true,
      attributes: true, attributeFilter: ['title', 'placeholder', 'aria-label']
    });
  }
  if (typeof document !== 'undefined') {
    if (document.documentElement) startObserver();
    else document.addEventListener('DOMContentLoaded', startObserver);
  }

  function refreshDom(root) {
    const scope = root || document;
    if (!scope) return;
    for (const entry of boundText) {
      const node = entry.ref.deref();
      if (!node || node.isConnected === false) { boundText.delete(entry); continue; }
      node.nodeValue = isExcluded(node) ? entry.key : t(entry.key);
    }
    for (const entry of boundAttr) {
      const el = entry.ref.deref();
      if (!el || el.isConnected === false) { boundAttr.delete(entry); continue; }
      el[entry.attr] = isExcluded(el) ? entry.key : t(entry.key);
    }
    if (!scope.querySelectorAll) return;
    scope.querySelectorAll('[data-i18n]').forEach(el => {
      const key = el.getAttribute('data-i18n');
      if (key != null && !el.children.length) el.textContent = isExcluded(el) ? key : t(key);
    });
    scope.querySelectorAll('[data-i18n-title]').forEach(el => {
      const key = el.getAttribute('data-i18n-title');
      if (key != null) el.title = isExcluded(el) ? key : t(key);
    });
    scope.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (key != null) el.placeholder = isExcluded(el) ? key : t(key);
    });
    // Fallback for unbound rendered UI text (direct textContent/innerHTML).
    // Inside an English-only scope the text is left exactly as written
    // (English source or user data); only chrome attributes are reverted.
    const walk = (node, excluded) => {
      for (const child of Array.from(node.childNodes || [])) {
        if (child.nodeType === 3) {
          if (excluded) continue;
          const next = translateRendered(child.nodeValue);
          if (next != null && next !== child.nodeValue) child.nodeValue = next;
        } else if (child.nodeType === 1 && !isSkipped(child)) {
          const childExcluded = excluded || child.hasAttribute(EXCLUDE_ATTR);
          for (const attr of ['title', 'placeholder', 'aria-label']) {
            const cur = attr === 'aria-label'
              ? (child.getAttribute && child.getAttribute(attr)) : child[attr];
            if (cur) {
              const next = translateRendered(cur, childExcluded ? 'en' : undefined);
              if (next != null && next !== cur) {
                if (attr === 'aria-label') child.setAttribute(attr, next);
                else child[attr] = next;
              }
            }
          }
          walk(child, childExcluded);
        }
      }
    };
    walk(scope, isExcluded(scope));
    scope.querySelectorAll('.tray-lang').forEach(el => {
      el.textContent = lang === 'zh' ? '中' : 'EN';
    });
    if (document.documentElement) document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  }

  WS.i18n = {
    t,
    has,
    lang: () => lang,
    dictSize: () => Object.keys(ZH).length,
    bindText,
    bindAttr,
    translateRendered,
    refreshDom,
    isExcluded,
    markEnglishOnly,
    setLang(next) {
      const target = next === 'zh' ? 'zh' : 'en';
      if (target === lang) return;
      lang = target;
      try { localStorage.setItem(KEY, lang); } catch (e) { /* ignore */ }
      refreshDom(document);
      if (WS.bus && typeof WS.bus.emit === 'function') {
        WS.bus.emit('i18n:changed', lang);
      }
    },
    toggle() { WS.i18n.setLang(lang === 'zh' ? 'en' : 'zh'); }
  };
})();
