# Lab 15：Windows 安全描述符（Security Descriptor）

预计时间：120 分钟。前置课程：Lab 04、08、13、14。

## 实验环境

WS01，Windows 11 Pro，工作组环境。桌面主体为 labadmin（本地管理员），alice、bob 为普通用户（凭据见实验凭据面板，用 runas 打开各自的窗口）。所有操作限定于 `C:\WinLab-SD`，不修改系统目录或真实业务对象。命令输出均为教学示例，SID、顺序和本地化名称以实际环境为准。

实验预置 `report.txt`、`private.txt`、`audit.txt`、`owner-test.txt`、`inherit-test.txt`，本地组 WinLabReaders（alice 是成员，bob 不是）。report.txt 由 labadmin 所有，SYSTEM 和 Administrators 完全控制，WinLabReaders 读取，父目录允许两名用户遍历。private.txt 不向两名普通用户授予读取权。audit.txt 与 report.txt 的 DACL 相同，另配置针对 WinLabReaders 的成功读取审计，对象访问审核策略已启用。安全描述符观察器为 WinLab 教学工具，命令 `sd-inspector` 打开。

## Task 1：一个文件如何知道谁可以访问它？

Alice 和 Bob 登录同一台计算机，看到同一个文件，但读取结果不同。文件内容没有变化，文件名也没有变化。差异来自调用者的安全上下文和文件的安全配置。

分别以 Alice、Bob 登录，打开 PowerShell：

```powershell
whoami /user
whoami /groups
Get-Content C:\WinLab-SD\report.txt
```

- `/user`：显示当前安全上下文的用户 SID。
- `/groups`：显示令牌中的组 SID 及属性。
- `Get-Content`：读取文件内容；这里实际请求文件读取访问，而非仅查看文件名称。

预期 Alice 读取成功，Bob 收到拒绝访问。注意两人的令牌应在组成员配置完成后重新登录取得。

Windows 将对象的安全信息组织为安全描述符（Security Descriptor，SD）。它并不是用户的访问令牌，也不是文件内容的一部分。NTFS 可以保存文件的安全描述符，其他对象管理组件则使用各自的存储与管理机制。

访问检查的输入包括有效安全上下文、请求的访问权、对象安全描述符，以及适用的特权、完整性策略等。不能仅凭用户名或某条 ACE 判断最终结果。

**练习：** 记录两人的用户 SID、WinLabReaders 是否存在于令牌中、实际读取结果。解释为什么 Bob 能看到文件名称却不能读取内容。目录列举与文件读取是不同的访问操作。

## Task 2：在图形界面中认识安全描述符

以 LabAdmin 打开「文件资源管理器」，定位到 report.txt，右键「属性 → 安全 → 高级」。

观察顶部的「所有者」，以及「权限」「审核」「有效访问」选项卡。不同系统语言和版本的文字可能略有区别。

安全描述符的主要组成如下：

| 组成 | 含义 |
|---|---|
| Owner | 对象所有者 SID |
| Group | 对象主要组 SID |
| DACL | 自主访问控制列表，描述允许或拒绝的访问 |
| SACL | 系统访问控制列表，承载审计、强制标签等系统安全 ACE |
| Control | 描述列表是否存在、继承保护、存储格式等状态的标志 |
| Revision | 安全描述符结构版本 |

「有效访问」是计算指定主体访问权的辅助界面，不是安全描述符中的一个字段。它也不等同于实际打开文件的结果，例如共享权限、应用层限制和当前令牌状态可能造成差异。

打开 PowerShell：

```powershell
$sd = Get-Acl -LiteralPath 'C:\WinLab-SD\report.txt'
$sd | Format-List Owner,Group,AccessToString,Sddl
$sd.Access | Format-Table IdentityReference,FileSystemRights,AccessControlType,IsInherited
```

- `-LiteralPath`：按字面路径定位对象，不解释通配符。
- `Format-List`：以属性列表显示对象。
- `Access`：返回 DACL 中可由该 .NET 对象表示的访问规则。
- `IdentityReference`：规则关联的安全主体。
- `FileSystemRights`：文件系统访问权集合。
- `AccessControlType`：Allow 或 Deny。
- `IsInherited`：规则是否为继承所得。

`Get-Acl` 默认查询的内容不应被视为完整 SACL。读取审计信息需要额外请求和适当权限，后续 Task 会验证。

**练习：** 将图形界面中的所有者和三条权限规则与命令输出对应起来。不要把 GUI 中的权限摘要当作底层结构的完整展示。

## Task 3：所有者与主要组

所有者是安全描述符中的 SID，而不是一个固定用户名字符串。名称解析失败时，工具可能直接显示 SID。

```powershell
$sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
$sd.GetGroup([System.Security.Principal.SecurityIdentifier]).Value
```

这两个方法分别返回所有者和主要组的 SID。主要组字段具有历史及互操作用途，在常规 Windows DACL 检查中不会仅因它出现在 Group 字段就自动授予该组访问权。

### 所有者是否一定能读取文件？

管理员预置 `owner-test.txt`，所有者为 Alice，DACL 仅授予 SYSTEM 和 Administrators 完全控制，不包含 Alice 的读取授权。以普通 Alice 登录，执行：

```powershell
Get-Content C:\WinLab-SD\owner-test.txt
Get-Acl C:\WinLab-SD\owner-test.txt | Format-List Owner,AccessToString
```

预期读取文件数据失败，但在没有 OWNER RIGHTS ACE 等特殊约束时，所有者通常具有隐含的 READ_CONTROL 和 WRITE_DAC 权利，可以读取安全描述符的相关部分并修改 DACL。这不意味着拥有 FILE_READ_DATA、WRITE_OWNER 或 ACCESS_SYSTEM_SECURITY。

本实验只观察，不要求 Alice 修改权限。管理员在高级安全设置中核对所有者。理解所有者与完全控制不是同义词。

**练习：** 分别指出谁是所有者、谁拥有读取权、谁可以修改 DACL。说明为什么这三种身份可能不同。

## Task 4：DACL、ACE 与访问掩码

DACL 是 ACL 的一种。ACL 包含若干访问控制项（ACE），每条常见允许或拒绝 ACE 包含类型、标志、访问掩码和安全主体 SID。对象特定 ACE 还可能包含 GUID 等字段。

```powershell
icacls C:\WinLab-SD\report.txt
$sd.Access | ForEach-Object {
    [pscustomobject]@{
        Identity = $_.IdentityReference
        Type = $_.AccessControlType
        Rights = $_.FileSystemRights
        Mask = ('0x{0:X8}' -f [int]$_.FileSystemRights)
        Inherited = $_.IsInherited
    }
}
```

`icacls` 无修改参数时用于显示文件 DACL；它不是完整安全描述符查看器。常见缩写 F 为完全控制，M 为修改，RX 为读取和执行，R 为读取，W 为写入。

访问掩码是位集合。例如文件对象的 FILE_READ_DATA 为 0x00000001，READ_CONTROL 为 0x00020000，WRITE_DAC 为 0x00040000。相同低位在其他对象类型中可能有不同含义。通用访问权 GENERIC_READ 等还需根据对象类型映射。

不要将 `Read` 或 `FullControl` 当作单一布尔值。它们通常是多个访问权的组合。访问检查针对调用者实际请求的访问掩码进行。

**对照实验：** Alice 使用 Get-Content 读取 report.txt，再尝试向同一文件追加一行。预期读取成功、写入失败。文件仍然是同一个对象，变化的是请求的访问权。若写入意外成功，应先核对实验 ACL，不要继续覆盖文件。

**练习：** 解释为什么某个主体具有 READ_CONTROL 却不一定具有 FILE_READ_DATA。下一课将深入分析 ACE 顺序与访问检查算法。

## Task 5：不存在的 DACL、NULL DACL 与空 DACL

这三种状态必须区分。它们不能简单表示成同一个空数组。

| 状态 | DACL 层面的含义 |
|---|---|
| DACL 不存在 | 没有 DACL 提供自主访问限制 |
| DACL 存在但指针为空（NULL DACL） | 不通过 DACL 限制访问 |
| DACL 存在且包含零条 ACE | 不授予任何由 DACL 决定的访问权 |

上述含义只针对自主访问控制；所有者隐含权利、特权、强制完整性控制等仍可能影响最终结果。对象创建时未指定 DACL 也不等于最终对象具有 NULL DACL，系统可能从继承规则和令牌默认 DACL 构建安全描述符。

使用 WinLab 安全描述符观察器（教学工具，非 Windows 原生命令，命令 `sd-inspector`，点「DACL 三种状态」（DACL three states））打开三个隔离的虚拟对象，观察 DACL_PRESENT、DACL 指针状态和 ACE 数量。选择普通非所有者 Bob，请求 FILE_READ_DATA，其他限制保持一致。

预期前两种状态通过 DACL 检查，第三种失败。禁止将 NULL DACL 应用于真实业务文件；这里仅使用独立的教学对象。

**练习：** 说明为什么界面显示“0 条规则”不足以判断访问结果。记录三个对象的结构状态，而不是只记录结果。

## Task 6：SACL 与审计不是访问授权

在 audit.txt 的「属性 → 安全 → 高级 → 审核」查看预置审核项。管理员需要具备适当的 SeSecurityPrivilege，并启用相应的高级审核策略（对象访问 → 审核文件系统）。本实验由管理员预先配置成功审核。

```powershell
$auditSd = Get-Acl -LiteralPath 'C:\WinLab-SD\audit.txt' -Audit
$auditSd.Audit | Format-List IdentityReference,FileSystemRights,AuditFlags,IsInherited
```

- `-Audit`：请求审核规则信息。
- `AuditFlags`：成功、失败或两者。

Alice 读取 report.txt 和 audit.txt。两个文件 DACL 相同，因此读取均成功；只有 audit.txt 配置了对应成功审核规则。管理员打开「事件查看器 → Windows 日志 → 安全」，在实验时间范围内查看 4663 等对象访问事件，核对 ObjectName、SubjectUserSid、AccessMask。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4663;StartTime=(Get-Date).AddMinutes(-10)} |
    Where-Object { $_.Message -like '*WinLab-SD*' } |
    Select-Object TimeCreated,Id,Message
```

`-FilterHashtable` 在日志查询阶段筛选；`Where-Object` 对返回对象继续筛选。4663 表示实际使用了某项访问权，不是所有打开请求或所有拒绝操作的通用事件。失败打开通常需结合 4656 等事件及审核配置调查。

SACL 不仅包含审核 ACE，也可以包含强制完整性标签等其他系统安全 ACE。不要将所有 SACL 内容解释为日志规则。

**练习：** 说明为何添加成功审核规则不会赋予 Bob 读取权限。若没有日志，检查策略、SACL、访问类型、时间范围与查询权限，而不是直接断言访问未发生。

## Task 7：阅读 SDDL

Security Descriptor Definition Language（SDDL）是安全描述符的文本表示形式，适合比较配置和传递安全信息，但不是内存结构本身。

以下为简化的独立教学字符串，不是 report.txt 的完整实际输出：

```text
O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)
```

| 片段 | 解释 |
|---|---|
| O:BA | 所有者为内置 Administrators |
| G:SY | 主要组为 Local System |
| D:P | DACL 受到继承保护 |
| (A;;FA;;;SY) | 允许 SYSTEM 文件完全访问 |
| (A;;FR;;;BU) | 允许内置 Users 文件读取 |

常见 ACE 文本字段依次为类型、标志、权限、对象类型 GUID、继承对象类型 GUID、主体 SID；部分扩展 ACE 还有额外字段。空字段不能随意删除。

```powershell
$sddl = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)'
$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($sddl)
$raw.Owner.Value
$raw.Group.Value
$raw.ControlFlags
$raw.DiscretionaryAcl | Format-List AceType,AceFlags,AccessMask,SecurityIdentifier
```

这段命令只解析字符串，不会修改任何对象。BA、SY、BU 分别是常见 SID 别名。FR 和 FA 是文件对象相关的权限缩写，不应照搬到所有对象类型。

再执行 `(Get-Acl C:\WinLab-SD\report.txt).Sddl`，找出 O、G、D 等部分。未显示 S 部分不代表对象没有 SACL，可能只是本次查询未获取它。

**练习：** 解析 `D:P(A;;FR;;;BU)`，指出它没有表达所有者和主要组；不要将缺失字段自动解释为某个默认 SID。比较实际文件输出与示例，说明不同表示不一定意味着不同的有效权限。

## Task 8：Control Flags 与继承保护

```powershell
$sd = Get-Acl C:\WinLab-SD\report.txt
$sd.AreAccessRulesProtected
$sd.AreAccessRulesCanonical
$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($sd.Sddl)
$raw.ControlFlags
```

- AreAccessRulesProtected：DACL 是否受到继承保护。
- AreAccessRulesCanonical：访问规则是否处于该 ACL 类型的规范顺序。
- ControlFlags：解析后的安全描述符控制标志。

常见标志包括 SE_DACL_PRESENT、SE_SACL_PRESENT、SE_DACL_PROTECTED、SE_SACL_PROTECTED、SE_DACL_AUTO_INHERITED、SE_SELF_RELATIVE。注意从 SDDL 重新解析得到的标志不保证保留原始二进制描述符的全部状态。

管理员在独立文件 `inherit-test.txt` 的高级安全设置中选择「禁用继承」，选择将继承的权限转换为显式权限（也可用提升窗口执行 `icacls C:\WinLab-SD\inherit-test.txt /inheritance:d`）。操作前后记录 DACL 保护状态、ACE 的 IsInherited 和 Alice 的读取结果。

预期保护状态改变，原继承 ACE 转为显式 ACE；在访问掩码与主体等有效规则保持一致的情况下，Alice 的读取结果不变。禁用继承不等于清空 DACL，也不必然拒绝所有用户。

**练习：** 解释 DACL 保护与拒绝 ACE 的区别。Lab 18 将详细讨论容器继承、传播和继承范围。

## Task 9：绝对格式与自相对格式

安全描述符有两种常见二进制表示。绝对格式的 Owner、Group、SACL、DACL 字段使用指针；自相对格式使用相对于结构起始位置的偏移量，将相关数据组织在一个缓冲区中。后者便于保存与传递。

自相对格式头部为 20 字节：Revision（1）、Sbz1（1）、Control（2）、Owner offset（4）、Group offset（4）、SACL offset（4）、DACL offset（4）。各组件位置由偏移确定，不保证按字段顺序排列。绝对格式的结构大小则受指针宽度和对齐影响。

```powershell
$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new('O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;BU)')
$bytes = New-Object byte[] $raw.BinaryLength
$raw.GetBinaryForm($bytes,0)
Format-Hex -InputObject $bytes
[pscustomobject]@{
    Revision = $bytes[0]
    Control = ('0x{0:X4}' -f [BitConverter]::ToUInt16($bytes,2))
    OwnerOffset = [BitConverter]::ToUInt32($bytes,4)
    GroupOffset = [BitConverter]::ToUInt32($bytes,8)
    SaclOffset = [BitConverter]::ToUInt32($bytes,12)
    DaclOffset = [BitConverter]::ToUInt32($bytes,16)
}
```

这里观察的是 .NET 序列化产生的自相对格式缓冲区，不是直接读取内核内存。Control 的 0x8000 位对应 SE_SELF_RELATIVE。偏移为零时需要结合对应 PRESENT 标志解释，不能仅凭零偏移判断空 ACL。

相关 Windows API：GetSecurityInfo、GetNamedSecurityInfo 用于获取安全信息；MakeSelfRelativeSD 与 MakeAbsoluteSD 用于格式转换；GetSecurityDescriptorDacl 用于查询 DACL 是否存在、指针及默认状态。读取哪些组件取决于请求标志和访问权。

**练习：** 找出 DACL 偏移并验证它位于缓冲区内。将二进制重新解析为 RawSecurityDescriptor，比较 Owner、Group 和 ACE。不要假定不同序列化实现一定产生逐字节相同的布局。

## Task 10：独立调查三个对象

管理员预置三个文件，分别体现普通读取授权、所有者但无数据读取权、审核规则存在但无额外授权。学员以 Alice 身份完成调查，再由管理员提供必要的审核信息。

提交以下记录：对象完整路径、Owner SID、Group SID、DACL 状态、每条相关 ACE 的主体与访问掩码、继承状态、SACL 查询是否成功、当前用户与组 SID、实际读取结果及解释。不能查询的字段标注“未获取”，不能填“无”。

再选择一个注册表项或服务，使用只读命令观察安全配置：

```powershell
Get-Acl 'HKLM:\SOFTWARE' | Format-List Owner,Group,Sddl
sc.exe sdshow WinLabDemo
```

WinLabDemo 为预置教学服务。`sdshow` 查询服务对象安全描述符，权限不足时记录错误。服务 ACE 的访问掩码应按服务对象权限解释，不能套用 NTFS 权限名称。

最后回答：安全描述符与令牌分别描述什么？所有者是否必然可以读取数据？为什么 DACL 相同的对象可能产生不同审核记录？为什么不能仅凭 SDDL 中的某个权限缩写判断所有对象的能力？

管理员恢复 inherit-test.txt 的初始 ACL，清理教学文件和临时审核配置。不得清除安全日志。

---

## 开发者附录（不面向学员）

### 模拟模型

安全描述符应成为可保护对象的统一结构，包含 revision、ownerSid、groupSid、controlFlags、dacl、sacl。ACL 状态至少区分 absent、null、present（含空数组）；ACE 保存类型、flags、mask、SID 和可选 GUID。访问掩码使用无符号 32 位语义。名称解析与 SID 存储分离。文件、注册表、服务使用各自的 generic mapping 和权限名称。

GUI 高级安全设置、Get-Acl、icacls、sc sdshow、SDDL 观察器读取同一对象状态。不得为每种工具维护独立的固定输出。查询安全描述符时按组件检查权限；SACL 查询须体现 ACCESS_SYSTEM_SECURITY 与相应特权条件。未请求、拒绝访问和实际不存在是不同状态。

安全描述符观察器为待实现教学工具，应支持结构树、SID 解析、ACL 三态、ACE 掩码、控制标志、SDDL 解析及自相对缓冲区观察。教学对象的 NULL DACL 不传播到系统对象。PowerShell/.NET 命令若暂未支持，应明确标记缺失，不伪造执行结果。

访问检查复用令牌模型与对象权限引擎。所有者隐含权利应考虑 OWNER RIGHTS ACE；DACL 与 SACL 独立；审核事件由实际访问操作、审核策略和匹配规则共同产生。继承保护变更应更新控制标志和 ACE 属性，不应硬编码访问结果。

### 验收条件

| 编号 | 正反向验收 |
|---|---|
| 1 | Alice 可读 report.txt，Bob 不可读；更换实际令牌后结果随之变化 |
| 2 | Alice 可读但不可追加；访问掩码不同导致结果不同 |
| 3 | owner-test.txt 的所有者可读取相关安全信息但不能读取文件数据 |
| 4 | 主要组字段单独变化不产生普通 DACL 授权 |
| 5 | absent、null、empty 三种 DACL 状态可分别查询，不能合并 |
| 6 | 普通非所有者读取教学空 DACL 对象失败，NULL DACL 对象通过 DACL 检查 |
| 7 | SACL 读取权限不足时返回明确错误，不返回伪造空列表 |
| 8 | 成功审核仅在策略、ACE 和访问匹配时产生事件；不改变授权结果 |
| 9 | SDDL 解析保留 SID、掩码、ACE 类型与支持的标志，非法输入明确拒绝 |
| 10 | 自相对缓冲区偏移有效，往返解析保留支持的语义 |
| 11 | 转换继承 ACE 后保护状态与 ACE 属性变化，等价授权仍然有效 |
| 12 | GUI 和命令查询同一状态；服务权限与文件权限采用不同映射 |
| 13 | 任务完成依据实际对象与操作结果，不依据打开窗口或输入命令次数 |

本教案以真实 Windows 安全模型为目标，未执行 Windows 实机验证，也未验证当前 WinLab 对全部命令的支持。预置文件、审核策略和观察器均属于后续实现要求。
