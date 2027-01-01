import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB28_DOC_SECTIONS } from '../generated/lab28Doc';

/**
 * Lab 28：RPC 远程过程调用 (docs/labs/WinLab-Lab28.md, adapted to the
 * single SERVER01 loopback machine: the caller identity and the RPC
 * server registry/service database are on this machine; remote calls
 * still walk resolve -> endpoint mapper -> connect -> bind (UUID +
 * version) -> authentication level -> operation authorization ->
 * dispatch, and sc.exe \\SERVER01 no longer strips the server name
 * and queries locally). WinLabReport is the lesson's fictional
 * teaching interface, labelled as such in the RPC Observer.
 * Checks read machine lab.rpc (call stage traces, listening
 * endpoints, CIM sessions, 4624/4625 events).
 */
const machineId = 'server-01';
function rpcLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.rpcLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB28_DOC_SECTIONS[title], body, code, check: rpcLab(mode, label)
});

export const WINDOWS_RPC_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-rpc',
  title: 'Lab 28：RPC 远程过程调用',
  summary: '远程管理是接口调用而非桌面传输：端点映射器只负责找端点，UUID+版本决定绑定，身份验证与操作授权分开，135 可达不证明 RPC 可用。WinLab 单机 loopback 适配：调用方身份与服务端注册表/服务数据库在本机，sc.exe \\\\SERVER01 真走 svcctl RPC 阶段机。',
  difficulty: 'advanced',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.50.0/24', gateway: '192.168.50.1' }],
    machines: [{
      id: machineId, displayName: 'SERVER01', kind: 'windows-server',
      osProfileId: 'windows-server-2025', osProfileVersion: 'winlab-1', roleBadge: 'Server',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.50.10', prefixLength: 24, dns: [] }],
      initialServices: { WinLabReport: 'running' },
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'SERVER01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（授权管理会话）' },
    { machine: 'SERVER01', username: 'alice', password: 'WinLab2026!', note: '普通用户，教学接口普通查询' }
  ],
  setup: { steps: [{ action: 'machine.setIdentity', machineId,
    parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } }] },
  tasks: [
    task('remote-scm', 'Task 1：远程管理究竟在做什么',
      '计算机管理根节点右键「连接到另一台计算机」输入 SERVER01，看返回的远程服务列表；再 sc.exe \\\\SERVER01 query WinLabReport 与本机 sc.exe query WinLabReport 对照。远程查询走 svcctl RPC 接口读服务端服务数据库，不传输桌面。',
      'sc.exe \\\\SERVER01 query WinLabReport\nsc.exe query WinLabReport\ncompmgmt.msc',
      'remote-scm', '远程服务查询经 RPC 读服务端数据库，与本机查询路径分离'),
    task('endpoint-mapper', 'Task 2：认识 RPC Endpoint Mapper',
      '查看 RpcSs、RpcEptMapper、DcomLaunch 服务（不要停止），查 135 监听与所属进程，再 Test-NetConnection SERVER01 -Port 135。TCP 成功只证明连接，不证明接口注册、认证或授权。',
      'Get-Service RpcSs,RpcEptMapper,DcomLaunch\nGet-NetTCPConnection -State Listen -LocalPort 135\nTest-NetConnection SERVER01 -Port 135',
      'endpoint-mapper', '映射器服务与 135 监听独立核实'),
    task('uuid-binding', 'Task 3：接口 UUID、版本和绑定',
      'rpc-inspector 中做端点映射器查询、正确 UUID+版本 1.0 调用、不支持的版本 2.0、未注册 UUID。端口相同不代表接口相同；绑定失败阶段要记录。',
      'rpc-inspector',
      'uuid-binding', '正确 UUID/版本绑定成功，版本不符与未注册接口在绑定/映射阶段失败'),
    task('dynamic-firewall', 'Task 4：动态端口与防火墙',
      'netsh 查动态端口范围，Get-NetTCPConnection 看监听端点与 PID。观察器切到网络状态 B（映射器放行、动态端点阻断）：135 仍通但 TCP 调用在 connect 阶段失败 1722；切回状态 A 后调用成功。',
      'netsh int ipv4 show dynamicport tcp\nGet-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess\nTest-NetConnection SERVER01 -Port 135\nrpc-inspector',
      'dynamic-firewall', '映射成功与调用成功分离，端点阻断时 135 仍可达'),
    task('transports', 'Task 5：RPC 不只使用 TCP 135',
      '观察器比较同一教学接口的 ncacn_ip_tcp 与 ncacn_np（命名管道，经 SMB）两种绑定；Test-NetConnection 445 与 Get-SmbConnection 观察 SMB 侧。不要按工具名推断传输。',
      'Test-NetConnection SERVER01 -Port 445\nGet-SmbConnection\nrpc-inspector',
      'transports', 'TCP 与命名管道两种传输均完成同一接口调用'),
    task('authn-authz', 'Task 6：身份验证、保护级别和操作权限',
      '观察器中 alice 认证后 QueryReportStatus 成功、QueryServiceDiagnostics 被操作授权拒绝；LabAdmin 诊断成功；以 auth None 调诊断在身份验证级别阶段被拒。认证成功不等于操作获准。',
      'rpc-inspector',
      'authn-authz', '普通查询与受限查询授权分离，保护级别不足被拒'),
    task('wmi-dcom', 'Task 7：WMI、DCOM 与 WinRM 的关系',
      'Get-WmiObject 远程查 Win32_OperatingSystem（DCOM）；再用显式 DCOM CIM 会话查询并释放；最后试 WS-Man 会话（独立于 DCOM，依赖 WinRM）。返回相似信息不证明传输相同。',
      "Get-WmiObject -Class Win32_OperatingSystem -ComputerName SERVER01\n$opt = New-CimSessionOption -Protocol Dcom\n$s = New-CimSession -ComputerName SERVER01 -SessionOption $opt\nGet-CimInstance -ClassName Win32_OperatingSystem -CimSession $s | Select-Object CSName,Caption,Version\nRemove-CimSession $s",
      'wmi-dcom', 'DCOM 远程查询与 CIM 会话释放真实，WS-Man 状态独立'),
    task('investigate-logs', 'Task 8：从客户端和服务端调查失败',
      '查 Security 日志 4624/4625 关联一次成功查询与一次权限拒绝：4624 只证明登录，不证明具体 RPC 方法成功；方法结果以调用轨迹为准（教学遥测已标注）。',
      "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-10)} | Select-Object TimeCreated,Id,RecordId\nrpc-inspector",
      'investigate-logs', '登录事件与 RPC 调用结果分别取证'),
    task('scenarios', 'Task 9：独立调查',
      '观察器依次应用四个单故障场景（名称解析、动态端点不可达、接口版本不匹配、操作权限不足），每个场景重复教学调用并记录失败阶段。不能把未观察的阶段写成失败，也不能只凭错误码断定根因。',
      'rpc-inspector',
      'scenarios', '四场景分别在 resolve/connect/bind/authz 阶段定位'),
    task('restore', 'Task 10：恢复与结课',
      '观察器恢复网络状态，释放 CIM 会话，确认 RpcSs/RpcEptMapper/DcomLaunch 仍运行且教学调用恢复成功。不得停止系统 RPC 服务或修改全局 DCOM 策略。',
      'Get-Service RpcSs,RpcEptMapper,DcomLaunch\nrpc-inspector',
      'restore', '网络状态恢复、会话释放、系统服务未动')
  ]
});
