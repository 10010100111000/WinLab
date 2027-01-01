import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { queryAudit, fsState, fsFileText } from './labAudit';

export const SMB_LAB_CHECK = 'machine.smbLab';
const parametersSchema = z.object({
  mode: z.enum(['access', 'services', 'shares', 'create-share', 'stages',
    'identity', 'open-files', 'mapping', 'signing', 'investigate'])
});

const WS = 'ws-01', SERVER = 'server-01';
interface Stage { stage: string; ok: boolean; detail?: string; at: number }
interface Share { name: string; path: string; special?: boolean; encryptData?: boolean;
  access?: Array<{ account: string; right: string; type: string }> }

/** Lab 26 checkpoints: SMB stage traces from the workgroup engine,
 * guest tool audit, live share table, server sessions/open files and
 * the 4624 network logon event. */
export const checkSmbLab: CustomCheckHandler = async (input, { world }) => {
  const { mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const audit = (id: string) => queryAudit(world, id);
  const ran = (id: string, action: string, ...parts: string[]) =>
    audit(id).some(a => a.action === action && a.ok
      && parts.every(p => (a.detail || '').toLowerCase().includes(p.toLowerCase())));
  const clientStages: Stage[] = world?.getMachine(WS)
    ?.getVolatile<{ stages?: Stage[] }>('lab.smbClient')?.stages ?? [];
  const serverState = world?.getMachine(SERVER)?.getVolatile<{
    sessions?: Array<{ sessionId: string; clientUserName: string; clientComputerName: string }>;
    openFiles?: Array<{ fileId: string; sessionId: string; path: string }>;
    stages?: Stage[];
  }>('lab.smbServer');
  const stage = (name: string, ok: boolean, part?: string) =>
    clientStages.some(s => s.stage === name && s.ok === ok
      && (!part || (s.detail || '').toLowerCase().includes(part.toLowerCase())));
  const shares: Share[] = world?.getMachine(SERVER)
    ?.getExtensionState<{ shares?: Share[] }>('os.smb')?.shares ?? [];
  const share = (name: string) => shares.find(s => s.name.toLowerCase() === name.toLowerCase());

  switch (mode) {
    case 'access': {
      item('Test-NetConnection SERVER01 445 成功', audit(WS).some(a =>
        a.action === 'test-netconnection' && (a.detail || '').includes('tcp=true')
        && (a.detail || '').toLowerCase().includes('server01')),
        '运行 Test-NetConnection SERVER01 -Port 445（TCP 通不等于认证通）。');
      item('已连接 Public 共享', stage('tree-connect', true, 'Public'),
        '在资源管理器打开 \\\\SERVER01\\Public 并输入 SERVER01\\Alice 凭据。');
      item('已读取 welcome.txt', stage('read', true, 'welcome') || stage('create', true, 'welcome'),
        '打开 Public 中的 welcome.txt。');
      break;
    }
    case 'services': {
      item('Get-Service LanmanServer 已运行', ran(SERVER, 'get-service', 'LanmanServer'),
        '在 SERVER01 运行 Get-Service -Name LanmanServer,LanmanWorkstation。');
      item('Get-Service LanmanWorkstation 已运行', ran(WS, 'get-service', 'LanmanWorkstation'),
        '在 WS01 运行 Get-Service -Name LanmanWorkstation。');
      item('445 监听已查', ran(SERVER, 'get-nettcpconnection'),
        '在 SERVER01 运行 Get-NetTCPConnection -LocalPort 445 -State Listen。');
      break;
    }
    case 'shares': {
      item('Get-SmbShare 已运行', ran(SERVER, 'get-smbshare'), '在 SERVER01 运行 Get-SmbShare。');
      item('net share 已运行', ran(SERVER, 'net-share'), '在 SERVER01 运行 net share。');
      item('net view 已运行', ran(WS, 'net-view', 'SERVER01'), '在 WS01 运行 net view \\\\SERVER01。');
      item('Public/Reports 与系统共享并存',
        !!share('Public') && !!share('Reports') && !!share('C$') && !!share('IPC$'),
        'Public、Reports、C$、ADMIN$、IPC$ 应同时存在。');
      break;
    }
    case 'create-share': {
      const hand = share('Handouts');
      item('Handouts 共享已创建', !!hand && /Handouts/i.test(hand.path),
        '用高级共享或 New-SmbShare 创建 Handouts（C:\\WinLab\\Handouts）。');
      item('共享权限仅 Alice 读取（加管理）', !!hand
        && !!hand.access?.some(a => /alice/i.test(a.account) && a.right === 'Read' && a.type === 'Allow')
        && !(hand.access?.some(a => /everyone|bob/i.test(a.account) && a.type === 'Allow') ?? false),
        'Handouts 共享权限只给 SERVER01\\Alice 读取与必要管理。');
      item('Get-SmbShareAccess 已运行', ran(SERVER, 'get-smbshareaccess', 'Handouts'),
        '运行 Get-SmbShareAccess -Name Handouts。');
      item('WS01 已读 lesson.txt', stage('read', true, 'lesson') || stage('create', true, 'lesson'),
        '在 WS01 读取 \\\\SERVER01\\Handouts\\lesson.txt。');
      item('WS01 写 Handouts 被拒', stage('write', false, 'Handouts') || stage('create', false, 'Handouts'),
        '在 WS01 向 Handouts 写 test.txt 应失败（只读共享）。');
      break;
    }
    case 'stages': {
      item('NEGOTIATE 成功', stage('negotiate', true), '访问 Public 触发协商。');
      item('SESSION_SETUP 成功', stage('session-setup', true), '用 Alice 凭据建立会话。');
      item('TREE_CONNECT 成功', stage('tree-connect', true, 'Public'), '连接 Public 共享。');
      item('不存在共享在 TREE_CONNECT 失败', stage('tree-connect', false, 'NotPresent'),
        '访问 \\\\SERVER01\\NotPresent，比较失败阶段（不是密码错误）。');
      item('Get-SmbConnection 已运行', ran(WS, 'get-smbconnection'), '在 WS01 运行 Get-SmbConnection。');
      break;
    }
    case 'identity': {
      item('Get-SmbSession 已运行', ran(SERVER, 'get-smbsession'), '在 SERVER01 运行 Get-SmbSession。');
      item('服务端会话身份为 Alice', !!serverState?.sessions?.some(s => /alice/i.test(s.clientUserName)),
        'SERVER01 会话列表应出现 SERVER01\\Alice。');
      const events = world?.getMachine(SERVER)?.getExtensionState<{
        logs?: Record<string, Array<{ id: number; message?: string }>>;
      }>('os.events');
      const security = events?.logs?.Security ?? [];
      item('4624 网络登录事件存在', security.some(e => e.id === 4624
        && /Logon Type:\s*3/.test(e.message || '')),
        '事件查看器安全日志查 4624，LogonType 3。');
      item('Bob 可读 Public、Reports 被拒',
        stage('tree-connect', true, 'Public')
        && clientStages.some(s => s.stage === 'tree-connect' && !s.ok
          && /Reports/i.test(s.detail || '')),
        'Bob 独立上下文访问 Public 成功、Reports 授权失败。');
      break;
    }
    case 'open-files': {
      item('Get-SmbOpenFile 已运行', ran(SERVER, 'get-smbopenfile'),
        '在 SERVER01 运行 Get-SmbOpenFile。');
      item('打开文件句柄已建立并关闭',
        stage('create', true, 'welcome') && stage('close', true),
        'WS01 用 [System.IO.File]::OpenRead 保持句柄，观察后 Dispose。');
      item('关句柄后会话仍在', !!serverState?.sessions?.some(s => /alice/i.test(s.clientUserName)),
        '关闭句柄不必结束会话；Get-SmbSession 应仍有 Alice 会话。');
      break;
    }
    case 'mapping': {
      item('R: 已映射到 Public', audit(WS).some(a => a.action === 'net-use' && a.ok
        && /R:/i.test(a.detail || '')) || ran(WS, 'new-smbmapping'),
        '映射 R: 到 \\\\SERVER01\\Public（不勾登录时重新连接）。');
      item('映射已删除', ran(WS, 'net-use-delete', 'R:'),
        '运行 net use R: /delete。');
      const netuse = world?.getMachine(WS)?.getExtensionState<{
        drives?: Record<string, unknown>;
      }>('os.netuse');
      item('R: 映射不再存在', !netuse?.drives?.R, '删除后 net use 不应再列出 R:。');
      break;
    }
    case 'signing': {
      item('Get-SmbServerConfiguration 已运行', ran(SERVER, 'get-smbserverconfiguration'),
        '在 SERVER01 运行 Get-SmbServerConfiguration。');
      item('Get-SmbClientConfiguration 已运行', ran(WS, 'get-smbclientconfiguration'),
        '在 WS01 运行 Get-SmbClientConfiguration。');
      item('Handouts 已要求加密', share('Handouts')?.encryptData === true,
        '运行 Set-SmbShare -Name Handouts -EncryptData $true -Force。');
      item('重连后连接为加密状态', clientStages.some(s => s.stage === 'tree-connect' && s.ok
        && /Handouts/i.test(s.detail || '') && /encrypted=true/i.test(s.detail || '')),
        '断开 Handouts 后重连，Get-SmbConnection 应显示 Encrypted。');
      break;
    }
    case 'investigate': {
      const record = fsFileText(fsState(world, WS), 'C:\\WinLab\\smb-investigation.txt') ?? '';
      item('调查记录已提交', record.length > 40 && /445/.test(record)
        && /(alice|bob|身份)/i.test(record) && /(阶段|tree|session|negotiate)/i.test(record),
        '把调查记录写到 WS01 的 C:\\WinLab\\smb-investigation.txt，含 TCP 445、身份与失败阶段。');
      const history = [WS, SERVER, 'dns-01'].flatMap(id =>
        world?.getMachine(id)?.getVolatile<{ history?: Array<{ fault: string | null }> }>('lab.controller')?.history ?? []);
      item('随机故障已注入并恢复', history.some(h => h.fault)
        && history[history.length - 1]?.fault === null,
        '教学控制器注入随机故障，最小修复后在控制器恢复。');
      item('Handouts 教学共享已清理', !share('Handouts'),
        '运行 Remove-SmbShare -Name Handouts。');
      item('Public/Reports/系统共享未删', !!share('Public') && !!share('Reports') && !!share('C$'),
        '不得删除 Public、Reports 与系统共享。');
      break;
    }
  }
  return done();
};
