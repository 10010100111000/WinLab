# Lab 17：Windows 系统访问控制列表（SACL）

> 模块：Windows 安全模型｜建议时间：120–150 分钟｜前置：Lab 13–16

你打开了一份公司的内部报告。Windows 允许你读取它，但管理员希望知道谁在什么时候读取过这份报告。如果有人尝试修改报告却被拒绝，管理员也希望留下记录。

上一课中的 DACL 能够决定是否允许这些操作，却不能单独解决记录问题。Windows 使用安全描述符中的 SACL 表达对象级审计要求，并结合系统审计策略决定是否生成安全事件。

本课只使用隔离实验机和无害文本文件。所有输出均为教学示例，事件编号和字段是教学依据，具体句柄、时间、进程编号及事件数量以实际环境为准。

## 实验环境

- SERVER01：Windows Server 2025 Desktop Experience，Windows PowerShell 5.1，NTFS，独立工作组。
- LabAdmin：本地管理员，管理操作使用提升后的 PowerShell。
- Alice：普通用户，可以读取报告，不可以写入报告。
- Bob：普通用户，可以读取和写入报告。
- `C:\WinLab-Audit\report.txt`：内容为 `Quarterly report`，DACL 显式允许上述操作，管理员和 SYSTEM 保留完全控制。
- `C:\WinLab-Audit\quiet.txt`：对 Alice、Bob 的 DACL 与 report.txt 相同，但没有文件访问审计 ACE。
- `C:\WinLab-Audit\practice.txt`：独立练习文件，初始 DACL 与 report.txt 相同。
- 父目录允许两名普通用户遍历和读取必要属性，不允许删除子文件或改变其权限；实验文件不继承其他审计 ACE。
- 初始高级审计策略中的 File System 子类别成功、失败审计均关闭；初始安全日志状态由实验快照确定。

每次切换身份均通过独立登录会话完成。不要在生产计算机上修改审计策略，也不要清除安全日志。

## Task 1：允许访问和记录访问是两回事

先以 Alice 登录，打开 PowerShell：

```powershell
whoami
Get-Content -LiteralPath C:\WinLab-Audit\report.txt
Add-Content -LiteralPath C:\WinLab-Audit\report.txt -Value 'Alice test'
```

示例结果：

```text
server01\alice
Quarterly report
Add-Content : Access to the path ... is denied.
```

`-LiteralPath` 将路径按字面值处理；`-Value` 指定追加的内容。这里使用追加而不是覆盖，便于观察文件是否发生变化。

切换 LabAdmin，打开「事件查看器 → Windows 日志 → 安全」，选择右侧「筛选当前日志」，在事件 ID 中输入 `4656,4663`。不要仅凭列表中出现某个事件就认定它属于刚才的操作，应检查对象名称、主体和时间。

此时实验尚未启用文件系统审计，刚才的读取和失败写入不应产生由本实验文件审计配置触发的对应事件。安全日志仍可能包含其他类别的事件。

DACL 是自主访问控制列表，描述哪些主体被允许或拒绝请求哪些访问权。SACL 是系统访问控制列表，可以包含系统审计 ACE，也可以包含强制完整性标签等其他系统 ACE。不能把整个 SACL 等同于日志配置。

**动手检查：** Alice 的读取是否成功？追加是否成功？管理员是否能仅凭没有 4663 事件就断定 Alice 没有读取过文件？最后一个问题的答案是否定的：日志的存在依赖审计配置和记录条件。

## Task 2：在图形界面中配置审计 ACE

以 LabAdmin 打开文件资源管理器，右键 report.txt，选择「属性 → 安全 → 高级 → 审核」。不同语言包可能将 Auditing 翻译为审核或审计。

「权限」选项卡展示 DACL，「审核」选项卡展示审计规则。两者的主体都可以使用用户或组，但规则的用途不同。

在审核页面选择「添加 → 选择主体」，输入 Alice，检查名称并确认。将类型设置为「全部」（成功和失败），应用于此文件。打开高级权限，选择「读取数据」和「写入数据」「追加数据」，不要选择完全控制。保存后重新打开页面核实。

审核条目包含以下信息：

| 字段 | 本实验含义 |
|---|---|
| 主体 | Alice 的 SID，而非单纯显示名称 |
| 类型 | 成功、失败或两者 |
| 访问掩码 | 希望审计的具体访问位 |
| 应用于 | 当前对象或可继承到子对象的范围 |
| 继承来源 | 显式规则或继承规则 |

使用提升后的 PowerShell 查询：

```powershell
$acl = Get-Acl -LiteralPath C:\WinLab-Audit\report.txt -Audit
$acl.Audit | Format-Table IdentityReference,FileSystemRights,AuditFlags,IsInherited
```

- `-Audit` 请求获取审核信息；普通 `Get-Acl` 不应被当成完整 SACL 查询。
- `IdentityReference` 是规则关联的身份。
- `FileSystemRights` 是文件对象权限集合。
- `AuditFlags` 表示 Success、Failure 或两者。
- `IsInherited` 表示规则是否继承而来。

示例：

```text
IdentityReference FileSystemRights                  AuditFlags       IsInherited
----------------- ----------------                  ----------       -----------
SERVER01\Alice    ReadData, WriteData, AppendData   Success, Failure False
```

实际枚举值可能使用等价的组合名称。应比较访问掩码，而非要求字符串逐字相同。

重新以 Alice 执行 Task 1。读取仍然成功，追加仍然失败。由于审计策略仍关闭，添加审计 ACE 并不足以生成预期的文件系统审计事件。

**思考：** 为什么添加成功审计规则并不会让 Alice 获得写入权限？因为审计 ACE 不是授权 ACE。

## Task 3：高级审计策略与对象 SACL

打开「本地安全策略 → 高级审核策略配置 → 系统审核策略 → 对象访问 → 审核文件系统」。勾选配置以下审核事件，并启用成功与失败。

也可以在提升后的命令行使用 `auditpol.exe`。先查看子类别名称及 GUID：

```cmd
auditpol /list /subcategory:* /v
auditpol /get /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}
auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
```

- `/list` 列出审计类别或子类别；`/v` 显示详细信息，包括 GUID。
- `/get` 查询当前有效审计策略。
- `/set` 修改审计策略。
- `/subcategory` 指定子类别；这里的 GUID 对应 File System，避免依赖系统显示语言。
- `/success`、`/failure` 分别控制成功和失败审计。

再次使用 `/get` 核实。若实验扩展到域成员机，需要考虑域 GPO 和高级审计策略覆盖传统类别策略的配置；本课使用独立工作组和明确的有效策略。

文件访问审计通常需要同时满足：有效审计策略允许对应结果、对象存在适用的审计规则、主体及访问位匹配、操作进入相应审计路径。全局对象访问审计等机制也可能提供规则，本实验关闭这些额外来源。

记录当前时间，重新登录 Alice，读取 report.txt，再尝试追加；随后读取 quiet.txt。两份文件读取结果相同，但预期只有 report.txt 的读取命中本课配置的审计规则。

| 文件系统成功审计 | 匹配成功 ACE | 成功读取的预期审计 |
|---|---|---|
| 关闭 | 有 | 不产生对应文件审计 |
| 开启 | 无 | 不产生对应文件审计 |
| 开启 | 有 | 产生适用事件 |

这里讨论的是本实验对象审计来源，不是整个安全日志是否出现任何记录。

## Task 4：读取安全事件，而不是只记事件 ID

以 LabAdmin 打开「事件查看器 → Windows 日志 → 安全」，筛选 4656、4663。双击事件，在「常规」和「详细信息 → XML 视图」之间切换。

也可使用 PowerShell：

```powershell
$since = (Get-Date).AddMinutes(-10)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4656,4663
    StartTime = $since
} | Select-Object TimeCreated,Id,RecordId,Message
```

- `-FilterHashtable` 将日志名称、事件 ID 和时间等条件交给事件查询机制。
- `LogName` 指定安全日志；`Id` 可以接收多个编号。
- `StartTime` 限定时间范围，避免扫描全部历史记录。
- `Select-Object` 选择需要展示的属性。

没有匹配事件时，Get-WinEvent 可能报告未找到事件；这不同于没有权限读取日志。检查错误类型，不要一律忽略错误。

典型事件字段：

| XML 字段 | 如何理解 |
|---|---|
| SubjectUserSid | 执行相关操作的安全主体 SID |
| SubjectUserName | 主体名称 |
| SubjectLogonId | 登录会话标识，可辅助关联其他事件 |
| ObjectType | 对象类型，例如 File |
| ObjectName | 对象名称或路径 |
| HandleId | 相关句柄标识，失败时可能为零 |
| ProcessId | 相关进程编号，常以十六进制表示 |
| ProcessName | 相关进程映像路径 |
| AccessMask | 请求或使用的访问位，须结合事件类型解释 |
| AccessList | 访问权描述，可能包含消息资源标识 |

4656 表示请求对象句柄，可记录成功或失败的访问请求；4663 表示对象访问权被实际使用，不是失败访问事件。一次应用层操作可能引发多次打开和访问，不能假设一条命令对应一条事件。

示例：Alice 读取报告时，4663 中可能看到 ObjectName 为报告路径，AccessMask 包含 `0x1`（FILE_READ_DATA）。实际还可能出现其他访问位或其他事件。Alice 的失败追加应检查失败的 4656，而不是寻找失败的 4663。

在 XML 中查看 System/Keywords 或事件查看器的关键字，区分审核成功与审核失败。不要将事件级别 Information 当成访问成功的证据。

**练习：** 找到 Alice 的一条读取事件，记录时间、SID、对象路径、进程路径、访问掩码。再找出失败追加对应的请求事件，说明两者证据强度的区别。

## Task 5：按访问位和主体进行对照实验

现在以 Bob 登录，执行：

```powershell
Get-Content -LiteralPath C:\WinLab-Audit\report.txt
Add-Content -LiteralPath C:\WinLab-Audit\report.txt -Value 'Bob test'
```

Bob 的两项操作都应成功，但原来的审计 ACE 只匹配 Alice。管理员在审核页面新增 Bob 的成功审核规则，仅选择写入数据和追加数据。

再次以 Bob 执行两项操作。预期纯读取不命中 Bob 的写入审计规则，而追加操作在实际使用相应访问位时产生适用的 4663。

注意：某些程序在执行读取时可能额外请求写权限，某些程序在追加时也会读取属性。判断依据是事件中的实际访问掩码，而不是命令名称。

将 Alice 的审计类型改为仅失败，再执行成功读取与失败追加。比较结果，确认成功和失败审计是两个独立维度。

| 主体 | 操作 | DACL 结果 | 匹配的审计规则 |
|---|---|---|---|
| Alice | 读取 | 允许 | 无（仅失败） |
| Alice | 追加 | 拒绝 | 失败 |
| Bob | 读取 | 允许 | 无（纯读取） |
| Bob | 追加 | 允许 | 成功 |

**独立判断：** 如果管理员希望记录 Alice 成功读取、但不记录 Bob 成功读取，应该改变 DACL 还是 SACL？请实际调整并核实，不要改变两人的文件访问能力。

## Task 6：谁可以读取和修改 SACL

回顾 Lab 14：SeSecurityPrivilege 对应「管理审核和安全日志」。在普通用户 PowerShell 中执行：

```powershell
whoami /priv
Get-Acl -LiteralPath C:\WinLab-Audit\report.txt
Get-Acl -LiteralPath C:\WinLab-Audit\report.txt -Audit
```

普通用户可能有权读取 DACL，却没有权读取 SACL。后一个命令应在本实验普通用户配置下失败。不能因为查询失败就判断对象没有 SACL。

切换到提升后的 LabAdmin PowerShell，查询 `whoami /priv`，再执行 `Get-Acl -Audit`。管理员令牌中的 SeSecurityPrivilege 可能显示 Disabled；支持审计信息查询的工具可以在自身执行期间按需启用已有特权，因此命令执行前后的 whoami 输出不能证明工具从未启用特权。

底层访问权 `ACCESS_SYSTEM_SECURITY` 为 `0x01000000`。读取或设置普通审计 SACL 的典型 API 路径需要相应访问权，并在获取该访问权时启用 SeSecurityPrivilege。`READ_CONTROL`、`WRITE_DAC` 与它不是同一个权限。强制完整性标签等特定安全信息有另外的访问规则，不能把所有 SACL 相关 API 操作一概而论。

在 Token Inspector 教学观察器（待实现）中比较三种状态：没有特权、具有但禁用、具有且启用。请求一个新的审计信息句柄，观察返回结果；然后关闭句柄。已有句柄的授权与重新打开对象时的检查需要分别处理。

**思考：** 文件所有者是否自然拥有读取审计 SACL 的能力？为什么管理员组成员身份与当前令牌中的特权状态都需要核实？

## Task 7：用 PowerShell 阅读审计规则与 SDDL

以提升后的 LabAdmin 查询：

```powershell
$acl = Get-Acl -LiteralPath C:\WinLab-Audit\report.txt -Audit
$sddl = $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::All)
$sddl
$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl)
$raw.SystemAcl | Format-List AceType,AceFlags,AccessMask,SecurityIdentifier
```

`S:` 是 SDDL 中的 SACL 部分。假设某个示例片段如下（WD 表示 Everyone，仅用于语法阅读，不是要求将本实验规则改为 Everyone）：

```text
S:(AU;SAFA;0x7;;;WD)
```

| 片段 | 含义 |
|---|---|
| AU | SYSTEM_AUDIT_ACE |
| SA | 成功访问审核标志 |
| FA | 失败访问审核标志（此处位于 ACE flags 字段） |
| 0x7 | 读取数据、写入数据、追加数据 |
| WD | Everyone SID 的 SDDL 缩写 |

ACE 字段的位置决定缩写含义。例如 FA 在权限字段中可以表示文件完全访问，而在上述标志字段中表示失败审核。

在真实对象上可能还存在 `ML` 类型的强制完整性标签 ACE。它与 AU 的用途不同；不要将所有 SystemAcl 中的 ACE 都作为审计规则执行。

**练习：** 找出 Alice 和 Bob 的实际 SID、审核标志和掩码，写下哪些访问位会触发成功审核，哪些会触发失败审核。若输出包含额外系统 ACE，单独标注，不要擅自删除。

## Task 8：权限变更事件与句柄关联

先由 LabAdmin 在 report.txt 的审核页面新增对 LabAdmin 的成功审核规则，选择「更改权限」（WRITE_DAC）。确认文件系统成功审核仍启用。

在文件属性的高级安全设置中，给 Alice 增加一项无害的读取属性权限（实验初始配置需确保该权限尚未被显式授予且变更确实改变 DACL）。保存后查询 4670：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4670
    StartTime = (Get-Date).AddMinutes(-10)
} | Select-Object TimeCreated,RecordId,Message
```

4670 表示对象权限发生变化。是否生成取决于适用的审计条件；本实验专门配置 WRITE_DAC 成功审核。查看 OldSd、NewSd（旧、新安全描述符）、主体、对象和进程字段，比较变化的 DACL 部分。

如果变更没有产生预期事件，先确认实际 DACL 是否改变，再确认有效策略和适用的审计 ACE，不要重复无意义的保存操作。

4658 表示对象句柄关闭，通常还涉及 Handle Manipulation 审计配置。本课不强制启用该子类别，因此不要求每次出现 4658。若教师扩展实验，应独立配置该策略。

关联事件时使用同一计算机、合理时间范围、SubjectLogonId、ProcessId、HandleId 和对象名称等字段。句柄和 PID 会被复用，不能把相同数字当成全局唯一关联键。

## Task 9：独立调查——谁访问了报告？

教师预置 practice.txt 的规则：Alice 成功读取、失败追加；Bob 成功追加。有效文件系统审计成功和失败均启用。教师或模拟环境分别以真实的 Alice、Bob 登录上下文执行读取、失败追加和成功追加，另安排一次对 quiet.txt 的读取作为干扰。

学员不直接查看教师操作脚本，只从文件权限、审核配置和安全事件调查。可以使用 XML 结构化字段筛选，避免依赖本地化消息文本：

```powershell
$path = 'C:\WinLab-Audit\practice.txt'
Get-WinEvent -FilterHashtable @{
    LogName='Security'; Id=4656,4663,4670
    StartTime=(Get-Date).AddMinutes(-30)
} | ForEach-Object {
    $event = $_
    $xml = [xml]$event.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $data[[string]$field.Name] = [string]$field.'#text'
    }
    if ($data.ObjectName -eq $path) {
        [pscustomobject]@{
            Time=$event.TimeCreated; Id=$event.Id
            RecordId=$event.RecordId; User=$data.SubjectUserName
            SID=$data.SubjectUserSid; Mask=$data.AccessMask
            Process=$data.ProcessName; Handle=$data.HandleId
            Keywords=($event.KeywordsDisplayNames -join ', ')
        }
    }
} | Format-Table -AutoSize
```

如果事件使用设备路径等不同表示，应核实实际对象路径后调整匹配条件；不要简单按文件名匹配所有对象。`ToXml()` 返回事件 XML，按 Data 的 Name 属性提取字段，比固定属性数组索引更容易阅读和维护。

提交一份简短调查记录，包含：

- 当前有效审计策略与 practice.txt 的 DACL、审计 ACE。
- Alice 成功读取的证据、失败追加的证据，以及 Bob 成功追加的证据，各附 RecordId 和访问掩码。
- 哪些事件只证明请求，哪些证明访问权被使用；哪些结论不能由现有日志证明。
- quiet.txt 的读取为何没有对应对象审计记录（依据配置说明，而不是声称没有发生）。

审计事件不能单独证明用户阅读了文件的全部内容、理解了内容或将内容传输到其他位置。安全调查需要明确证据边界。

## Task 10：恢复实验与总结

管理员先保存需要的实验记录，再恢复实验快照中的审计策略和文件安全描述符。不要清空安全日志，也不要删除不属于本实验的审计 ACE。若采用命令恢复，只恢复本课明确修改的 File System 子类别，并核对初始值；本课初始成功和失败均关闭。

```cmd
auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:disable /failure:disable
```

恢复后核实 Alice 仍可读取但不能追加、Bob 仍可读取和追加。审计配置恢复不应改变 DACL 授权结果。

结课时应能够解释：审计规则属于对象安全描述符，审计策略属于系统有效配置，访问事件来自实际操作；三者不能互相替代。日志缺失并不自动意味着操作未发生。

---

## 开发者附录（不进入学员正文）

### 底层能力与数据模型

1. 安全描述符沿用 Lab 15 的统一模型，保留 SACL 存在标志、NULL/空状态及有序 ACE；区分 SYSTEM_AUDIT_ACE 与 SYSTEM_MANDATORY_LABEL_ACE。审核 ACE 保存 SID、mask、成功/失败标志和继承标志。
2. 审计策略按子类别 GUID 保存有效成功/失败位，GUI 和 auditpol 共用数据源。支持本地化名称但不以名称作为主键。
3. 文件打开与使用分离：打开阶段执行真实访问检查，记录请求掩码和授权结果；使用阶段检查句柄 GrantedAccess，记录实际使用的访问位。不能由 Get-Content 命令字符串直接生成固定事件。
4. 审计匹配使用实际安全上下文、主体 SID/组属性、对象类型、适用 ACE 和访问位。继承规则按实际对象上的有效 ACE 处理；不适用当前对象的 inherit-only ACE 不直接匹配。
5. 4656 由适用的对象访问请求路径产生，4663 由成功使用访问权的路径产生；不要为失败操作生成失败 4663。4670 由真实安全描述符变更及适用审核条件触发。事件数量和去重策略应与参考 Windows 行为核实，不强制每次操作一条。
6. 事件记录保存 provider、channel、event ID、record ID、时间、关键词、主体 SID、登录 ID、对象名称、进程及句柄标识、访问掩码；4670 保存旧新描述符。GUI、Get-WinEvent、XML 使用同一事件记录。
7. SACL 查询与修改应执行对应安全信息权限和特权检查。工具按需启用特权的行为与普通令牌状态区分。事件日志读取权限独立于文件 SACL 查询权限。
8. 教学观察器可显示有效策略、匹配 ACE、请求/实际访问位、事件生成或未生成原因；必须从真实模拟操作追踪数据生成，不能单独伪造结论。
9. 独立练习通过实际用户上下文执行文件操作，预置状态与事件由同一引擎生成。教师可重置练习但不得把静态示例输出当作通过依据。

### 验收条件

| 编号 | 操作 | 预期 |
|---|---|---|
| A01 | Alice 读取、追加 | 读取成功、追加失败，独立于审核策略 |
| A02 | 策略关闭且有匹配 ACE | 不生成对应文件访问审核 |
| A03 | 策略开启但无匹配 ACE | 不生成对应文件访问审核 |
| A04 | 成功策略及成功 ACE 匹配 | 实际读取产生适用成功事件 |
| A05 | 失败策略及失败 ACE 匹配 | 拒绝请求产生适用失败 4656，不产生失败 4663 |
| A06 | 仅成功策略，失败请求 | 不产生对应失败审核 |
| A07 | Bob 访问仅审核 Alice 的对象 | 不因 Alice ACE 产生事件 |
| A08 | 仅审核写入位，纯读取 | 不匹配写入审核 ACE |
| A09 | 普通用户查询 DACL/SACL | 前者按 READ_CONTROL 判断，后者按审计安全信息权限判断 |
| A10 | 管理员工具按需启用已有特权 | 能读取审计信息；不存在特权时不能凭空启用 |
| A11 | 适用审核下真实修改 DACL | 4670 的旧新描述符反映真实变化 |
| A12 | 仅打开句柄而不使用数据访问权 | 不伪造对应数据访问 4663 |
| A13 | GUI、PowerShell、XML 查询 | 同一 RecordId 对应一致事件内容 |
| A14 | 修改 SACL 或审计策略 | 不改变普通 DACL 授权结果 |
| A15 | 恢复初始配置 | 策略和对象配置恢复，历史事件不被任意删除 |

### 待验证事项

本教案依据 Windows 安全模型设计，未进行 Windows 实机或 WinLab E2E 验证。实施时优先验证 PowerShell 文件操作实际请求掩码、4656/4663 的生成与去重、4670 的触发条件、审计信息查询时工具的特权调整，以及中文界面名称。参考 Windows 版本和策略必须固定。不得为了匹配示例事件数量而改变真实访问检查语义。

参考阅读（官方文档入口）：

- https://learn.microsoft.com/windows/win32/secauthz/audit-generation
- https://learn.microsoft.com/windows/win32/secauthz/sacl-access-right
- https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4656
- https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4663
- https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4670
- https://learn.microsoft.com/windows-server/administration/windows-commands/auditpol
