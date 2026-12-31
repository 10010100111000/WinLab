import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB19_DOC_SECTIONS } from '../generated/lab19Doc';

/**
 * Lab 19：强制完整性控制 MIC (docs/labs/WinLab-Lab19.md, adapted
 * to the single WS01 workstation: Windows 11 Pro, workgroup,
 * labadmin desktop with filtered Medium / elevated High tokens,
 * alice/bob standard runas logons). C:\WinLab-MIC files share one
 * DACL shape (alice Modify, denied-low/report-b Read only) and
 * differ only in mandatory label (Low/Medium/High NW, private
 * High NW+NR, unlabeled = effective Medium). MIC Probe runs real
 * I/O under an alice Low teaching token through the same
 * access-check engine. Checks read machine lab.mic (descriptors,
 * contents, operation audit, probe demos).
 */
const machineId = 'ws-01';

function micLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.micLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB19_DOC_SECTIONS[title], body, code, check: micLab(mode, label)
});

export const WINDOWS_MIC_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-mic',
  title: 'Lab 19：Windows 强制完整性控制（MIC）',
  summary: '完整性标签在 SACL 中，NW/NR/NX 决定低完整性主体被挡的访问类别，无标签按 Medium；MIC 通过不代表 DACL 通过，High 不等于 SYSTEM。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体，普通 Medium / 提升 High）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置标准用户，WinLab-MIC 文件 Modify' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户，无 WinLab-MIC 文件授权' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('identity', 'Task 1：同一个用户，不同的完整性级别',
      'labadmin 普通窗口 whoami /user、/groups（Medium S-1-16-8192，Administrators deny-only）；Start-Process powershell -Verb RunAs 提升后重复（High S-1-16-12288，用户 SID 不变）。',
      'whoami /user\nwhoami /groups\nStart-Process powershell -Verb RunAs\n# 提升窗口重复:\nwhoami /user\nwhoami /groups',
      'identity', '同 SID，Medium 与 High 双令牌'),
    task('processes', 'Task 2：从进程列表观察完整性级别',
      '两个窗口 $PID、Get-Process 核对进程；打开 mic-probe 点「显示令牌 / UIPI」（Show tokens / UIPI），看 alice Low 教学令牌（S-1-16-4096）与 alice Medium、桌面令牌对照。',
      '$PID\nGet-Process -Id $PID | Select-Object Id,ProcessName,SessionId\nmic-probe',
      'processes', '令牌完整性来自令牌字段，不由进程名推测'),
    task('label-location', 'Task 3：对象的完整性标签保存在哪里',
      'icacls 逐个查询 low/medium/high/private/unlabeled 五个文件（alice (M) + 各自标签，unlabeled 无显式标签）；Get-Acl 对照 high.txt。MIC Probe 描述符表只作对照，不替代逐个查询。',
      "icacls.exe 'C:\\WinLab-MIC\\low.txt'\nicacls.exe 'C:\\WinLab-MIC\\medium.txt'\nicacls.exe 'C:\\WinLab-MIC\\high.txt'\nicacls.exe 'C:\\WinLab-MIC\\private.txt'\nicacls.exe 'C:\\WinLab-MIC\\unlabeled.txt'\nGet-Acl -LiteralPath 'C:\\WinLab-MIC\\high.txt' | Format-List Owner,AccessToString,Sddl",
      'label-location', '标签是 SACL 中的 ML ACE，无标签按 Medium'),
    task('no-write-up', 'Task 4：No Write Up 实际限制了什么',
      'alice 读 high.txt 成功、追加失败；labadmin 提升窗口追加成功。MIC Probe 点「运行 alice Low 探针」（Run alice Low probe）：Low 读全部（private 除外）、追加仅 low.txt 成功。',
      "runas /user:WS01\\alice powershell\nGet-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt'\nAdd-Content -LiteralPath 'C:\\WinLab-MIC\\high.txt' -Value 'medium test'\nmic-probe",
      'no-write-up', 'NW 挡向上写，不挡向上读'),
    task('no-read-execute', 'Task 5：No Read Up 与 No Execute Up',
      'alice 读 private.txt（High NW+NR）失败，labadmin 提升窗口读取成功；MIC Probe 点「运行执行演示」（Run execute demo） 对比 NW 与 NW+NX 的执行访问。',
      "Get-Content -LiteralPath 'C:\\WinLab-MIC\\private.txt'\nmic-probe",
      'no-read-execute', 'NR 挡向上读，NX 挡向上执行'),
    task('set-label', 'Task 6：使用原生工具调整教学文件标签',
      'alice 尝试 icacls medium.txt /setintegritylevel L 应被拒绝（Modify 不含 WRITE_OWNER，设置强制标签需要 WRITE_OWNER）；提升窗口改 L 后 MIC Probe 低探针追加 medium.txt 成功；提升窗口恢复 M 后低探针追加再次失败。DACL 全程不变。',
      "# alice 窗口（应被拒绝）:\nicacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel L\n# 提升窗口改 L，MIC Probe 点「运行 alice Low 探针」（Run alice Low probe）:\nicacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel L\nmic-probe\n# 提升窗口恢复 M，再点「运行 alice Low 探针」（Run alice Low probe）:\nicacls.exe 'C:\\WinLab-MIC\\medium.txt' /setintegritylevel M\nmic-probe",
      'set-label', '改标签不改 DACL，恢复后拒绝回来'),
    task('mic-vs-dacl', 'Task 7：MIC 通过不代表 DACL 通过',
      'alice 追加 denied-low.txt（Low、仅 Read）失败、追加 low.txt 成功；MIC Probe 点「运行 bob High 探针」（Run bob High probe），bob High 教学令牌读 low.txt 仍被 DACL 拒绝。',
      "Add-Content -LiteralPath 'C:\\WinLab-MIC\\denied-low.txt' -Value 'alice test'\nAdd-Content -LiteralPath 'C:\\WinLab-MIC\\low.txt' -Value 'alice test'\nmic-probe",
      'mic-vs-dacl', 'MIC 与 DACL 独立判定'),
    task('uac-uipi', 'Task 8：MIC、UAC 与应用隔离',
      'labadmin 普通与提升窗口 whoami /all 对比组属性/特权/标签；token-inspector 看 TokenIntegrityLevel 与 TokenMandatoryPolicy；MIC Probe「显示令牌 / UIPI」（Show tokens / UIPI） 看 UIPI 边界。',
      'whoami /all\ntoken-inspector\nmic-probe',
      'uac-uipi', 'UAC 差异不止完整性 SID，UIPI 不是 DACL'),
    task('investigate', 'Task 9：独立调查一次访问失败',
      'alice 依次读取并追加 report-a/b/c.txt，记录结果；icacls 核对三者 DACL 与标签；labadmin 提升窗口追加 report-a.txt 对照。不要修改权限掩盖问题。',
      "Get-Content C:\\WinLab-MIC\\report-a.txt; Add-Content C:\\WinLab-MIC\\report-a.txt -Value 'alice test'\nGet-Content C:\\WinLab-MIC\\report-b.txt; Add-Content C:\\WinLab-MIC\\report-b.txt -Value 'alice test'\nGet-Content C:\\WinLab-MIC\\report-c.txt; Add-Content C:\\WinLab-MIC\\report-c.txt -Value 'alice test'\nicacls C:\\WinLab-MIC\\report-a.txt; icacls C:\\WinLab-MIC\\report-b.txt; icacls C:\\WinLab-MIC\\report-c.txt",
      'investigate', 'MIC 挡 / DACL 挡 / 两者允许三案例'),
    task('restore', 'Task 10：恢复环境与模块回顾',
      'icacls 逐个核对五文件标签与 alice DACL 完好、medium.txt 为 Medium、alice 可读 medium.txt；完整恢复用实验重置，不要改全局 UAC 策略。',
      "icacls.exe 'C:\\WinLab-MIC\\low.txt'\nicacls.exe 'C:\\WinLab-MIC\\medium.txt'\nicacls.exe 'C:\\WinLab-MIC\\high.txt'\nicacls.exe 'C:\\WinLab-MIC\\private.txt'\nicacls.exe 'C:\\WinLab-MIC\\unlabeled.txt'\n# alice 窗口:\nGet-Content -LiteralPath 'C:\\WinLab-MIC\\medium.txt'",
      'restore', '标签与授权恢复初始状态')
  ]
});
