import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import { queryAudit, fsState, fsFileText, type QueryAuditEntry } from './labAudit';

export const NETWORK_LAB_CHECK = 'machine.networkLab';
const parametersSchema = z.object({
  mode: z.enum(['interfaces', 'subnet', 'gateway', 'arp', 'dns-hosts',
    'dhcp', 'listen', 'diagnose', 'firewall', 'investigate'])
});

const WS = 'ws-01', SERVER = 'server-01';
const ALL = [WS, SERVER, 'gw-01', 'dns-01', 'remote-01'];

/** Lab 25 checkpoints: guest tool audit (real commands run) plus live
 * kernel NIC/route/ARP state, firewall extension and controller
 * fault history. No preset state passes on its own. */
export const checkNetworkLab: CustomCheckHandler = async (input, { world }) => {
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
  const tcpSeq = (target: string) => audit(WS)
    .filter(a => a.action === 'test-netconnection'
      && (a.detail || '').toLowerCase().includes(target.toLowerCase()))
    .map(a => (a.detail || '').includes('tcp=true'));
  const failThenPass = (target: string) => {
    const seq = tcpSeq(target);
    const fail = seq.indexOf(false);
    return fail >= 0 && seq.slice(fail + 1).includes(true);
  };
  const wsNics = world?.getMachine(WS)?.net.listNics() ?? [];
  const eth = wsNics.find(n => n.name === 'Ethernet') ?? wsNics[0];
  const controllerHistory = ALL.flatMap(id =>
    world?.getMachine(id)?.getVolatile<{ history?: Array<{ fault: string | null }> }>('lab.controller')?.history ?? []);
  const injected = (fault: string) => controllerHistory.some(h => h.fault === fault);
  const restoredAfter = (fault: string) => {
    const i = controllerHistory.findIndex(h => h.fault === fault);
    return i >= 0 && controllerHistory.slice(i + 1).some(h => h.fault === null);
  };

  switch (mode) {
    case 'interfaces': {
      item('Get-NetAdapter 已运行', ran(WS, 'get-netadapter'), '在 WS01 运行 Get-NetAdapter。');
      item('ipconfig /all 已运行', ran(WS, 'ipconfig', '/all'), '在 WS01 运行 ipconfig /all。');
      item('Ethernet 为 192.168.50.20/24', eth?.ip === '192.168.50.20' && eth?.prefixLength === 24,
        'Ethernet 应保持静态 192.168.50.20/24。');
      break;
    }
    case 'subnet': {
      item('Get-NetIPAddress 已运行', ran(WS, 'get-netipaddress'), '运行 Get-NetIPAddress -AddressFamily IPv4。');
      item('Get-NetIPConfiguration 已运行', ran(WS, 'get-netipconfiguration'),
        '运行 Get-NetIPConfiguration -InterfaceIndex <实际 ifIndex>。');
      item('前缀仍为 /24', eth?.prefixLength === 24, '不要改动 Ethernet 前缀。');
      break;
    }
    case 'gateway': {
      item('route print 已运行', ran(WS, 'route'), '运行 route print -4。');
      item('Find-NetRoute 已运行', ran(WS, 'find-netroute', '192.168.60.10'),
        '运行 Find-NetRoute -RemoteIPAddress 192.168.60.10。');
      item('清空网关后远端 TCP 失败、恢复后成功', failThenPass('192.168.60.10'),
        '清空默认网关后测 192.168.60.10:8080 应失败，恢复 192.168.50.1 后复测成功。');
      item('同网段 TCP 成功', tcpSeq('192.168.50.10').includes(true),
        'Test-NetConnection 192.168.50.10 -Port 8080 应成功。');
      item('默认网关已恢复 192.168.50.1', eth?.gateway === '192.168.50.1',
        '把 Ethernet 默认网关恢复为 192.168.50.1。');
      break;
    }
    case 'arp': {
      item('ping SERVER01 成功', audit(WS).some(a => a.action === 'ping' && a.ok
        && (a.detail || '').includes('192.168.50.10')), '运行 ping -4 -n 2 192.168.50.10。');
      item('arp -a 已运行', ran(WS, 'arp'), '运行 arp -a。');
      item('Get-NetNeighbor 已运行', ran(WS, 'get-netneighbor'), '运行 Get-NetNeighbor -AddressFamily IPv4。');
      const arp = world?.getMachine(WS)?.net.listArpCache() ?? [];
      item('ARP 中有网关 192.168.50.1 的 MAC', arp.some(e => e.ip === '192.168.50.1'),
        '先访问远端 192.168.60.10，再看 ARP：解析的是网关 MAC，不是远端 MAC。');
      item('ARP 中没有远端 192.168.60.10 的 MAC', !arp.some(e => e.ip === '192.168.60.10'),
        '远端地址不应出现在本机 ARP 表中。');
      break;
    }
    case 'dns-hosts': {
      item('Resolve-DnsName 经 DNS 成功', audit(WS).some(a => a.action === 'resolve-dnsname' && a.ok
        && (a.detail || '').toLowerCase().includes('server01.lab.test')
        && (a.detail || '').includes('192.168.50.10')),
        '运行 Resolve-DnsName server01.lab.test -Type A。');
      item('nslookup 指定 DNS 已运行', ran(WS, 'nslookup', '192.168.50.53'),
        '运行 nslookup server01.lab.test 192.168.50.53。');
      item('hosts 别名 localalias 解析并连通', tcpSeq('localalias.lab.test').includes(true),
        'hosts 加 192.168.50.10 localalias.lab.test 后 Test-NetConnection localalias.lab.test -Port 8080。');
      item('ipconfig /flushdns 已运行', ran(WS, 'ipconfig', '/flushdns'), '运行 ipconfig /flushdns。');
      const hosts = fsFileText(fsState(world, WS), 'C:\\Windows\\System32\\drivers\\etc\\hosts') ?? '';
      item('hosts 已清理 localalias 行', !/localalias/i.test(hosts),
        '删除 hosts 中的 localalias.lab.test 行并再次 flushdns。');
      break;
    }
    case 'dhcp': {
      const lab = wsNics.find(n => n.name === 'LabDHCP');
      item('ipconfig /release LabDHCP 已运行', ran(WS, 'ipconfig', '/release'),
        '运行 ipconfig /release "LabDHCP"。');
      item('ipconfig /renew LabDHCP 已运行', ran(WS, 'ipconfig', '/renew'),
        '运行 ipconfig /renew "LabDHCP"。');
      item('LabDHCP 已取得 192.168.70.0/24 租约',
        !!lab?.dhcp && !!lab.ip?.startsWith('192.168.70.'),
        'LabDHCP 应自动获得 192.168.70.100-150 的地址（教学 DHCP 池不发网关）。');
      item('LabDHCP 无默认网关', !lab?.gateway, '教学池不提供网关，LabDHCP 不应有默认网关。');
      break;
    }
    case 'listen': {
      item('Get-NetTCPConnection 已运行', ran(SERVER, 'get-nettcpconnection'),
        '在 SERVER01 运行 Get-NetTCPConnection -State Listen。');
      item('Get-NetUDPEndpoint 已运行', ran(SERVER, 'get-netudpendpoint'),
        '在 SERVER01 运行 Get-NetUDPEndpoint。');
      item('netstat 已运行', ran(SERVER, 'netstat'), '在 SERVER01 运行 netstat -ano。');
      item('回环绑定时远端失败、恢复后成功', failThenPass('192.168.50.10'),
        '教学控制器改 127.0.0.1 绑定后 WS01 测 8080 应失败，恢复 0.0.0.0 后成功。');
      const ext = world?.getMachine(SERVER)?.getExtensionState<{ bindAddress?: string }>('os.winlabHttp');
      item('绑定已恢复 0.0.0.0', (ext?.bindAddress ?? '0.0.0.0') === '0.0.0.0',
        '把教学服务绑定恢复为 0.0.0.0。');
      break;
    }
    case 'diagnose': {
      item('分层检查已运行（解析/ping/TCP/HTTP/tracert）',
        ran(WS, 'resolve-dnsname', 'server01.lab.test')
        && audit(WS).some(a => a.action === 'ping' && (a.detail || '').toLowerCase().includes('server01'))
        && tcpSeq('server01.lab.test').includes(true)
        && ran(WS, 'invoke-webrequest', '8080')
        && ran(WS, 'tracert', '192.168.60.10'),
        '依次运行 Resolve-DnsName、ping、Test-NetConnection -InformationLevel Detailed、Invoke-WebRequest、tracert -d。');
      for (const [fault, label] of [['dns-wrong', 'DNS 记录错误'], ['service-stop', '服务停止'],
        ['icmp-block', '仅阻断 ICMP']] as const) {
        item(`故障「${label}」已注入并恢复`, injected(fault) && restoredAfter(fault),
          `用教学控制器注入「${label}」，同套检查比较后恢复。`);
      }
      break;
    }
    case 'firewall': {
      item('Get-NetConnectionProfile 已运行', ran(SERVER, 'get-netconnectionprofile') || ran(WS, 'get-netconnectionprofile'),
        '运行 Get-NetConnectionProfile。');
      item('Get-NetFirewallProfile 已运行', ran(SERVER, 'get-netfirewallprofile'),
        '在 SERVER01 运行 Get-NetFirewallProfile。');
      item('Get-NetFirewallRule 已运行', ran(SERVER, 'get-netfirewallrule'),
        "运行 Get-NetFirewallRule -DisplayName 'WinLab HTTP 8080'。");
      item('Get-NetFirewallPortFilter 已运行', ran(SERVER, 'get-netfirewallportfilter'),
        '把规则管道给 Get-NetFirewallPortFilter。');
      item('禁用规则后 TCP 失败、重新启用后成功', failThenPass('192.168.50.10')
        && ran(SERVER, 'disable-netfirewallrule', 'WinLab HTTP 8080')
        && ran(SERVER, 'enable-netfirewallrule', 'WinLab HTTP 8080'),
        '禁用 WinLab HTTP 8080 后 WS01 测 TCP 应失败（监听仍在），重新启用后成功。');
      const fw = world?.getMachine(SERVER)?.getExtensionState<{ rules?: Array<{ displayName: string; enabled: boolean }> }>('os.firewall');
      item('WinLab HTTP 8080 规则已启用',
        !!fw?.rules?.some(r => r.displayName === 'WinLab HTTP 8080' && r.enabled),
        '重新启用 WinLab HTTP 8080 规则。');
      break;
    }
    case 'investigate': {
      const record = fsFileText(fsState(world, WS), 'C:\\WinLab\\network-investigation.txt') ?? '';
      item('调查记录已提交', record.length > 40
        && /192\.168\./.test(record) && /(dns|解析)/i.test(record)
        && /(tcp|8080)/i.test(record) && /(路由|网关|gateway)/i.test(record),
        '把调查记录写到 WS01 的 C:\\WinLab\\network-investigation.txt，含地址、解析、路由/网关、TCP 证据并注明机器。');
      item('随机故障已注入并恢复', controllerHistory.some(h => h.fault)
        && controllerHistory[controllerHistory.length - 1]?.fault === null,
        '教学控制器注入随机故障，修复后在控制器恢复。');
      item('本地与远端 HTTP 均复测成功',
        tcpSeq('192.168.50.10').slice(-1)[0] === true
        && tcpSeq('192.168.60.10').slice(-1)[0] === true,
        '恢复后复测 192.168.50.10:8080 与 192.168.60.10:8080 均成功。');
      item('静态配置已恢复', eth?.ip === '192.168.50.20' && eth?.gateway === '192.168.50.1',
        'Ethernet 恢复 192.168.50.20/24、网关 192.168.50.1。');
      break;
    }
  }
  return done();
};
