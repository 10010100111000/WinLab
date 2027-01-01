import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB25_DOC_SECTIONS } from '../generated/lab25Doc';

/**
 * Lab 25：Windows 网络配置 (docs/labs/WinLab-Lab25.md).
 * Topology follows the lesson: WS01 .50.20, SERVER01 .50.10 (HTTP
 * 8080 teaching service + DHCP teaching pool on a second NIC),
 * GW01 .50.1/.60.1, DNS01 .50.53 (lab.test), REMOTE01 .60.10.
 * Adaptations, examination points unchanged: GW01 is a real machine
 * holding the gateway addresses so ARP learns the gateway MAC, while
 * forwarding itself is the VirtualNetwork segment model with return
 * route validation; the DHCP teaching pool lives on SERVER01's
 * second NIC (192.168.70.1) instead of a separate DHCP server;
 * LabDHCP starts static with no address (setup step) so Task 6
 * switches it to automatic; faults are injected by the labelled
 * WinLab Teaching Controller (labctl) changing real state.
 * Checks bind to guest tool audit + live kernel NIC/ARP state.
 */
function networkLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.networkLab',
    parameters: { mode }, label };
}
const task = (id: string, title: string, targetMachine: string,
  body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine,
  docHtml: LAB25_DOC_SECTIONS[title], body, code, check: networkLab(mode, label)
});
const server = (id: string, displayName: string, nics: object[], extra: object = {}) => ({
  id, displayName, kind: 'windows-server', osProfileId: 'windows-server-2025',
  osProfileVersion: 'winlab-1', roleBadge: 'Server', nics, initialPower: 'running', ...extra
});

export const WINDOWS_NETWORK_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-network',
  title: 'Lab 25：Windows 网络配置',
  summary: '接口与 ifIndex、IPv4 前缀、网关与路由、ARP 下一跳、DNS 与 hosts、DHCP 租约、监听绑定、分层诊断与防火墙 profile，全部在真实多机拓扑上验证。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [
      { id: 'seg-lan', name: 'Lab LAN 192.168.50.0/24', cidr: '192.168.50.0/24', gateway: '192.168.50.1' },
      { id: 'seg-remote', name: 'Remote 192.168.60.0/24', cidr: '192.168.60.0/24', gateway: '192.168.60.1' },
      { id: 'seg-dhcp', name: 'DHCP teaching 192.168.70.0/24', cidr: '192.168.70.0/24' }
    ],
    machines: [
      { id: 'ws-01', displayName: 'WS01', kind: 'windows-workstation',
        osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
        nics: [
          { name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.20', prefixLength: 24,
            gateway: '192.168.50.1', dns: ['192.168.50.53'] },
          { name: 'LabDHCP', segmentId: 'seg-dhcp', prefixLength: 24, dns: [] }
        ],
        initialPower: 'running' },
      server('server-01', 'SERVER01', [
        { name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.10', prefixLength: 24,
          gateway: '192.168.50.1', dns: ['192.168.50.53'] },
        { name: 'LabDHCP', segmentId: 'seg-dhcp', ip: '192.168.70.1', prefixLength: 24, dns: [] }
      ], { initialRoles: ['dhcp'], initialServices: { WinLabHttp: 'running', DHCPServer: 'running' } }),
      server('gw-01', 'GW01', [
        { name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.1', prefixLength: 24, dns: [] },
        { name: 'Ethernet 2', segmentId: 'seg-remote', ip: '192.168.60.1', prefixLength: 24, dns: [] }
      ]),
      server('dns-01', 'DNS01', [
        { name: 'Ethernet', segmentId: 'seg-lan', ip: '192.168.50.53', prefixLength: 24,
          gateway: '192.168.50.1', dns: [] }
      ], { initialRoles: ['dns'], initialServices: { DNS: 'running' } }),
      server('remote-01', 'REMOTE01', [
        { name: 'Ethernet', segmentId: 'seg-remote', ip: '192.168.60.10', prefixLength: 24,
          gateway: '192.168.60.1', dns: ['192.168.50.53'] }
      ], { initialServices: { WinLabHttp: 'running' } })
    ]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '普通用户，查询优先用普通用户' },
    { machine: 'SERVER01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' },
    { machine: 'GW01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' },
    { machine: 'DNS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' },
    { machine: 'REMOTE01', username: 'labadmin', password: 'Password123!', administrator: true, note: '本机管理员' }
  ],
  setup: { steps: [
    { action: 'machine.setIdentity', machineId: 'ws-01',
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'server-01',
      parameters: { computerName: 'SERVER01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'gw-01',
      parameters: { computerName: 'GW01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'dns-01',
      parameters: { computerName: 'DNS01', adminPassword: 'Password123!', skipOobe: true } },
    { action: 'machine.setIdentity', machineId: 'remote-01',
      parameters: { computerName: 'REMOTE01', adminPassword: 'Password123!', skipOobe: true } },
    // LabDHCP starts static with no address; Task 6 switches it to DHCP.
    { action: 'network.configureNic', machineId: 'ws-01',
      parameters: { interfaceId: 'nic-ws-01-1', dhcp: false, ip: null, gateway: null, dns: [] } },
    // Second NICs must not inherit a segment gateway.
    { action: 'network.configureNic', machineId: 'server-01',
      parameters: { interfaceId: 'nic-server-01-1', gateway: null } },
    { action: 'network.configureNic', machineId: 'gw-01',
      parameters: { interfaceId: 'nic-gw-01-0', gateway: null } },
    { action: 'network.configureNic', machineId: 'gw-01',
      parameters: { interfaceId: 'nic-gw-01-1', gateway: null } }
  ] },
  tasks: [
    task('interfaces', 'Task 1：先认识自己的网络接口', 'ws-01',
      'ncpa.cpl 双击 Ethernet 看详细信息；PowerShell 查接口名、ifIndex、状态、MAC 与链路速率。Name 不是设备型号，Up 不等于远端可达。',
      'ncpa.cpl\nGet-NetAdapter | Format-Table Name, InterfaceDescription, ifIndex, Status, MacAddress, LinkSpeed\nipconfig /all',
      'interfaces', '接口、ifIndex 与状态已核对'),
    task('subnet', 'Task 2：IPv4 地址与子网前缀', 'ws-01',
      '查 IPv4 地址与前缀长度；/24 的网络地址、广播地址与可用范围；比较 .50.10、.60.10 与 127.0.0.1 是否同子网。ncpa IPv4 属性只看不改。',
      'Get-NetIPAddress -AddressFamily IPv4\nGet-NetIPConfiguration -InterfaceIndex <实际 ifIndex>',
      'subnet', '地址与前缀已核对'),
    task('gateway', 'Task 3：默认网关与路由选择', 'ws-01',
      '看路由表与 Find-NetRoute 结果；清空默认网关后同网段仍通、远端不通，恢复 192.168.50.1 后复测。',
      'route print -4\nGet-NetRoute -AddressFamily IPv4\nFind-NetRoute -RemoteIPAddress 192.168.60.10\nTest-NetConnection 192.168.50.10 -Port 8080\nTest-NetConnection 192.168.60.10 -Port 8080',
      'gateway', '无网关时远端失败、恢复后成功'),
    task('arp', 'Task 4：ARP 与下一跳', 'ws-01',
      'ping SERVER01 后看 ARP；访问远端 HTTP 后比较：ARP 里解析的是网关 MAC，不是远端 MAC。Stale 不等于离线。',
      'ping -4 -n 2 192.168.50.10\narp -a\nGet-NetNeighbor -AddressFamily IPv4',
      'arp', 'ARP 解析下一跳而非远端'),
    task('dns-hosts', 'Task 5：DNS、名称解析与 hosts', 'ws-01',
      '查 DNS 服务器与 server01.lab.test 解析；hosts 加 localalias.lab.test 别名验证后删除并 flushdns；指定 DNS 查询别名应不存在。',
      'Get-DnsClientServerAddress -AddressFamily IPv4\nResolve-DnsName server01.lab.test -Type A\nnslookup server01.lab.test 192.168.50.53\nipconfig /flushdns\nTest-NetConnection localalias.lab.test -Port 8080',
      'dns-hosts', 'DNS 与 hosts 可区分且已清理'),
    task('dhcp', 'Task 6：静态配置、DHCP 与地址异常', 'ws-01',
      'LabDHCP 网卡在 IPv4 属性选自动获得 IP 与 DNS，取得 192.168.70.0/24 租约（池不发网关）；release/renew 观察租约。教学控制器可停 DHCP 服务观察 APIPA，再恢复续租。',
      'Get-NetIPInterface -AddressFamily IPv4\nipconfig /all\nipconfig /release "LabDHCP"\nipconfig /renew "LabDHCP"',
      'dhcp', 'DHCP 租约真实取得'),
    task('listen', 'Task 7：TCP、UDP、监听地址与端口', 'server-01',
      'SERVER01 看 8080 监听与 OwningProcess、UDP 端点；教学控制器改 127.0.0.1 绑定后本机通、WS01 远端不通，恢复 0.0.0.0。监听不等于对外开放。',
      'Get-NetTCPConnection -State Listen\nGet-NetUDPEndpoint\nnetstat -ano\nlabctl',
      'listen', '回环绑定拒绝远端、恢复后成功'),
    task('diagnose', 'Task 8：分层诊断网络故障', 'ws-01',
      '同套分层检查：解析→ping→TCP 详细→HTTP→tracert。教学控制器依次注入 DNS 记录错误（DNS01 上）、服务停止（SERVER01 上）、仅阻断 ICMP，每次比较并恢复。不关整个防火墙排查。',
      'Resolve-DnsName server01.lab.test -Type A\nping -4 -n 2 server01.lab.test\nTest-NetConnection server01.lab.test -Port 8080 -InformationLevel Detailed\nInvoke-WebRequest -Uri http://server01.lab.test:8080/ -UseBasicParsing\ntracert -d 192.168.60.10\nlabctl',
      'diagnose', '三类故障分层定位并恢复'),
    task('firewall', 'Task 9：认识 Windows 防火墙与网络配置文件', 'server-01',
      '看连接 profile、防火墙 profile 与 WinLab HTTP 8080 规则及端口过滤器；禁用规则后监听仍在但 WS01 TCP 失败，重新启用复测。',
      "Get-NetConnectionProfile\nGet-NetFirewallProfile\nGet-NetFirewallRule -DisplayName 'WinLab HTTP 8080'\nGet-NetFirewallRule -DisplayName 'WinLab HTTP 8080' | Get-NetFirewallPortFilter\nwf.msc",
      'firewall', '规则禁用阻断入站、启用恢复'),
    task('investigate', 'Task 10：独立调查与恢复', 'ws-01',
      '教学控制器注入随机故障（在对应机器上打开 labctl 注入）。调查记录写到 WS01 的 C:\\WinLab\\network-investigation.txt：接口地址、解析、路由与源地址、TCP、服务端监听与规则、证据与修复复测，每条注明机器，至少一条排除性证据。不得重置全部网络；恢复后本地与远端 HTTP 均通。',
      'labctl\nTest-NetConnection 192.168.50.10 -Port 8080\nTest-NetConnection 192.168.60.10 -Port 8080',
      'investigate', '调查记录与恢复复测完成')
  ]
});
