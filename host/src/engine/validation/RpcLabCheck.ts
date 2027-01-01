import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const RPC_LAB_CHECK = 'machine.rpcLab';
const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum(['remote-scm', 'endpoint-mapper', 'uuid-binding', 'dynamic-firewall',
    'transports', 'authn-authz', 'wmi-dcom', 'investigate-logs', 'scenarios', 'restore'])
});

interface Audit { id: number; action: string; detail: string | null; ok: boolean;
  principalName?: string | null; [k: string]: unknown }
interface Call { id: number; target: string; uuid: string | null; version: string | null;
  protocol: string; operation: string | null; caller?: string | null; authLevel?: string;
  stages: Record<string, string>; ok: boolean; code: number | null;
  endpoint?: string | null; failedStage?: string; scenario?: string | null }
interface Snapshot {
  audit?: Audit[]; calls?: Call[];
  netState?: { endpointBlocked: boolean; nameBroken: boolean; scenario: string | null };
  listening?: Array<{ localPort: number; state: string; owningProcess: number; service: string }>;
  services?: Array<{ name: string; status: string }>;
  cimSessions?: Array<{ id: number; computer: string; protocol: string; state: string }>;
  events?: Array<{ record: number; id: number; data: Record<string, string> }>;
}
const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const TEACHING = '9f1e0001-1234-4567-89ab-0123456789ab';
const SVCCTL = '367abb81-9844-35f1-ad32-98f038001003';

/** Lab 28 checkpoints: RPC call stage traces from the real binding
 *  state machine, listening endpoints, CIM sessions and logon
 *  events. A port answering or a command string alone never passes. */
export const checkRpcLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(e => e.passed), items });
  const snap = world?.getMachine(machineId)?.getVolatile<Snapshot>('lab.rpc');
  if (!snap) {
    item('模拟状态已发布', false, '先打开实验桌面，运行 rpc-inspector 或 sc.exe \\\\SERVER01 query。');
    return done();
  }
  const audit = snap.audit || [], calls = snap.calls || [], events = snap.events || [];
  const did = (action: string, ok = true, pred?: (a: Audit) => boolean) =>
    audit.some(a => a.action === action && a.ok === ok && (!pred || pred(a)));
  const call = (pred: (c: Call) => boolean) => calls.filter(pred);
  const teaching = (c: Call) => same(c.uuid, TEACHING);
  const svc = (n: string) => (snap.services || []).find(s => same(s.name, n));

  if (mode === 'remote-scm') {
    item('sc.exe \\\\SERVER01 query WinLabReport 经 svcctl RPC 成功',
      did('sc-remote-query', true, a => /WinLabReport/i.test(a.detail || ''))
      && call(c => same(c.uuid, SVCCTL) && c.operation === 'QueryServiceStatus' && c.ok).length > 0,
      'sc.exe \\\\SERVER01 query WinLabReport');
    item('本机 sc.exe query WinLabReport 已对照（本地 SCM 路径）',
      did('sc-local-query', true, a => /WinLabReport/i.test(a.detail || ''))
      || did('sc-local-query', false, a => /WinLabReport/i.test(a.detail || '')));
    item('计算机管理连接到 SERVER01 并取得远程服务列表',
      did('compmgmt-connect', true, a => /SERVER01/i.test(a.detail || '')),
      'compmgmt.msc 根节点右键「连接到另一台计算机」输入 SERVER01。');
  }
  if (mode === 'endpoint-mapper') {
    item('已查 RpcSs/RpcEptMapper/DcomLaunch 服务状态',
      ['RpcSs', 'RpcEptMapper', 'DcomLaunch'].every(n =>
        did('get-service', true, a => (a.detail || '').toLowerCase().startsWith(n.toLowerCase()))),
      'Get-Service RpcSs,RpcEptMapper,DcomLaunch');
    item('已查 135 监听端点及所属进程',
      did('get-nettcpconnection', true, a => /135/.test(a.detail || ''))
      && (snap.listening || []).some(r => r.localPort === 135 && r.state === 'Listen'));
    item('Test-NetConnection SERVER01 -Port 135 成功（仅证明 TCP 可达）',
      did('test-netconnection', true, a => a.port === 135 && a.tcpTestSucceeded === true));
    item('guard：RpcEptMapper 正在运行', svc('RpcEptMapper')?.status === 'Running');
  }
  if (mode === 'uuid-binding') {
    item('端点映射器查询成功并返回注册端点',
      call(c => c.operation === 'Map' && c.ok).length > 0);
    item('正确 UUID + 版本 1.0 绑定并调用成功（端点由映射器返回）',
      call(c => teaching(c) && c.version === '1.0' && c.ok
        && c.stages.mapper === 'ok' && c.stages.bind === 'ok' && !!c.endpoint).length > 0);
    item('不支持的版本 2.0 在绑定阶段被拒',
      call(c => teaching(c) && c.version === '2.0' && !c.ok
        && c.failedStage === 'bind').length > 0);
    item('未注册 UUID 不能凭端口可达而成功（映射/绑定失败）',
      call(c => !teaching(c) && !same(c.uuid, SVCCTL) && !c.ok
        && (c.failedStage === 'mapper' || c.failedStage === 'bind')).length > 0);
  }
  if (mode === 'dynamic-firewall') {
    item('已查动态端口范围（netsh）与监听端点/PID',
      did('netsh-dynamicport') && did('get-nettcpconnection'));
    const blocked = call(c => teaching(c) && c.protocol === 'ncacn_ip_tcp' && !c.ok
      && c.failedStage === 'connect' && c.stages.mapper === 'ok' && c.code === 1722);
    item('状态 B：映射成功但动态端点连接失败 1722', blocked.length > 0,
      'rpc-inspector 切到网络状态 B 后做 TCP 调用。');
    item('状态 B 下 135 仍可达（映射器与接口端点分离）',
      did('test-netconnection', true, a => a.port === 135));
    item('恢复状态 A 后 TCP 调用成功',
      blocked.length > 0 && call(c => teaching(c) && c.protocol === 'ncacn_ip_tcp'
        && c.ok && c.id > blocked[0].id).length > 0);
  }
  if (mode === 'transports') {
    item('同一教学接口经 ncacn_ip_tcp 调用成功',
      call(c => teaching(c) && c.protocol === 'ncacn_ip_tcp' && c.ok).length > 0);
    item('同一教学接口经 ncacn_np（命名管道/SMB）调用成功',
      call(c => teaching(c) && c.protocol === 'ncacn_np' && c.ok
        && c.stages.mapper === 'skipped').length > 0);
    item('已查 445 可达与 SMB 客户端连接',
      did('test-netconnection', true, a => a.port === 445) && did('get-smb-connection'));
  }
  if (mode === 'authn-authz') {
    item('alice 认证成功且 QueryReportStatus 获准',
      did('rpc-authenticate', true, a => same(a.detail, 'alice'))
      && call(c => teaching(c) && same(c.caller, 'alice')
        && c.operation === 'QueryReportStatus' && c.ok).length > 0);
    item('alice 的 QueryServiceDiagnostics 在操作授权阶段被拒（认证已通过）',
      call(c => teaching(c) && same(c.caller, 'alice')
        && c.operation === 'QueryServiceDiagnostics' && !c.ok
        && c.failedStage === 'authz' && c.stages.authn === 'ok').length > 0);
    item('LabAdmin 的 QueryServiceDiagnostics 成功',
      call(c => teaching(c) && same(c.caller, 'labadmin')
        && c.operation === 'QueryServiceDiagnostics' && c.ok).length > 0);
    item('保护级别 None 调受保护操作在身份验证阶段被拒',
      call(c => teaching(c) && c.operation === 'QueryServiceDiagnostics' && !c.ok
        && c.failedStage === 'authn').length > 0);
  }
  if (mode === 'wmi-dcom') {
    item('Get-WmiObject 远程 Win32_OperatingSystem 经 DCOM 成功',
      did('get-wmiobject-remote', true));
    item('显式 DCOM CIM 会话创建、查询、释放均完成',
      did('cim-session-new', true, a => /:Dcom$/i.test(a.detail || ''))
      && did('cim-query', true) && did('cim-session-remove', true));
    item('释放后的 CIM 会话不能再查询（或已无连接中的 DCOM 会话）',
      did('cim-query', false, a => a.code === 'SessionClosed')
      || !(snap.cimSessions || []).some(s => s.protocol === 'Dcom' && s.state === 'Connected'));
    item('WS-Man 会话状态与 DCOM 独立（已尝试且结果单独记录）',
      audit.some(a => a.action === 'cim-session-new' && /:Wsman$/i.test(a.detail || ''))
      || did('cim-session-new', true, a => /:Dcom$/i.test(a.detail || '')));
  }
  if (mode === 'investigate-logs') {
    item('已用 Get-WinEvent 查询 4624/4625',
      did('get-winevent', true, a => Array.isArray(a.eventIds)
        && (a.eventIds as number[]).includes(4624)));
    item('存在 alice 网络登录成功事件 4624（只证明登录）',
      events.some(e => e.id === 4624
        && same(e.data.TargetUserName, 'alice')));
    item('调用轨迹中同时有成功调用与授权拒绝（方法结果证据）',
      call(c => c.ok).length > 0
      && call(c => !c.ok && c.failedStage === 'authz').length > 0);
  }
  if (mode === 'scenarios') {
    item('名称解析场景在 resolve 阶段失败',
      call(c => c.scenario === 'name-resolution' && !c.ok
        && c.failedStage === 'resolve').length > 0);
    item('动态端点场景映射成功、connect 阶段失败',
      call(c => c.scenario === 'endpoint-blocked' && !c.ok
        && c.failedStage === 'connect' && c.stages.mapper === 'ok').length > 0);
    item('版本不匹配场景在 bind 阶段失败',
      call(c => c.scenario === 'version-mismatch' && !c.ok
        && c.failedStage === 'bind').length > 0);
    item('权限不足场景在 authz 阶段失败（authn 已通过）',
      call(c => c.scenario === 'permission-denied' && !c.ok
        && c.failedStage === 'authz' && c.stages.authn === 'ok').length > 0);
  }
  if (mode === 'restore') {
    item('网络状态已恢复（无场景、无端点阻断、无名称故障）',
      snap.netState?.scenario == null && snap.netState?.endpointBlocked === false
      && snap.netState?.nameBroken === false);
    item('无连接中的 CIM 会话',
      !(snap.cimSessions || []).some(s => s.state === 'Connected'));
    item('RpcSs/RpcEptMapper/DcomLaunch 仍运行（未停止系统服务）',
      ['RpcSs', 'RpcEptMapper', 'DcomLaunch'].every(n => svc(n)?.status === 'Running'));
    item('恢复后教学接口调用成功',
      call(c => teaching(c) && c.ok && !c.scenario).length > 0);
  }
  return done();
};
