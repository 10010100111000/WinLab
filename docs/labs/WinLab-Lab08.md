# Lab 08：Windows 注册表

**模块：** Windows 系统管理  
**建议时间：** 90–120 分钟  
**前置知识：** 用户与组、SID、文件访问权限、进程、UAC、Windows 服务

## 实验介绍

在 Windows 中修改桌面设置、安装软件或配置服务后，即使重新启动计算机，许多设置仍然有效。这些配置有的保存在普通文件中，有的保存在注册表中。注册表不是程序运行日志，也不是所有系统配置的唯一来源，而是 Windows 和应用程序使用的一种分层配置存储机制。

本实验使用 SERVER01（Windows Server 2025 Desktop Experience，64 位 Windows PowerShell 5.1），准备普通账户 Alice、Bob 和独立管理员账户。所有写入操作限制在 `Software\WinLab\Registry` 教学分支。系统配置只读查询。命令输出为教学示例，实际值随系统变化；不要求真实机器与示例逐字一致。

## Task 1：从一个配置认识注册表

打开“开始”，搜索“注册表编辑器”，或者按 Win+R 输入 `regedit`。如果出现 UAC 提示，先观察提示要求的是同意还是其他账户凭据。管理员使用自己的会话打开编辑器；普通用户的 HKCU 实验稍后在其自己的命令行中进行，避免误把管理员的 HKCU 当作普通用户的配置。

在左侧展开 `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion`。右侧可以看到名称、类型、数据三列。找到 `ProductName` 和 `CurrentBuild`（如果存在）。不要修改这些值。

在 CMD 中查询同一位置：

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild
```

- `reg query`：查询注册表键或值。
- `HKLM`：HKEY_LOCAL_MACHINE 的命令行缩写。
- `/v CurrentBuild`：只查询指定名称的值，而不是列出整个键。

示例：

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    CurrentBuild    REG_SZ    26100
```

这里的 `CurrentBuild` 是值名称，`REG_SZ` 是数据类型，`26100` 是数据。即使数据看起来像数字，也不能据此判断它是整数类型。注册表中保存的产品名称也不一定准确反映当前系统的营销名称；调查系统版本时应与其他来源交叉核对。

注册表的键（Key）类似目录，可以包含子键和值（Value）。值由名称、类型和数据组成，但它不是文件。一个键还可以具有无名称的默认值；编辑器显示“(默认)”并不意味着已经为其设置了数据。

**练习：** 在同一个键中选择另一个值，记录其完整键路径、值名称、类型和数据，并用 `reg query` 单独查询它。

## Task 2：认识根键、配置单元与用户范围

注册表编辑器显示的根键是访问注册表的逻辑入口，不应把每一个根键理解为一个独立磁盘文件。

| 根键 | 含义 |
|---|---|
| HKEY_LOCAL_MACHINE（HKLM） | 计算机范围的配置 |
| HKEY_CURRENT_USER（HKCU） | 当前用户上下文对应的配置 |
| HKEY_USERS（HKU） | 已加载的用户配置单元等 |
| HKEY_CLASSES_ROOT（HKCR） | 用户与计算机类注册信息的合并视图 |
| HKEY_CURRENT_CONFIG（HKCC） | 当前硬件配置文件的视图 |

配置单元（Hive）是注册表中一组键、子键和值及其支持文件组成的逻辑集合。常见持久化文件包括 `%SystemRoot%\System32\config\SYSTEM`、`SOFTWARE`、`SAM`、`SECURITY`，以及用户配置文件中的 `NTUSER.DAT`。并非所有注册表数据都以同样方式持久化。不要尝试直接修改这些文件。

使用 Alice 的普通 CMD 执行：

```cmd
whoami /user
reg add "HKCU\Software\WinLab\Registry" /v Theme /t REG_SZ /d Blue /f
reg query "HKCU\Software\WinLab\Registry" /v Theme
reg query HKU
```

- `reg add`：创建键或设置值。
- `/t REG_SZ`：指定字符串类型。
- `/d Blue`：指定数据。
- `/f`：覆盖时不再要求确认；这里只用于专用实验键。

将 `whoami /user` 返回的实际 SID 代入下面的路径（不要照抄占位符）：

```cmd
reg query "HKU\<Alice的SID>\Software\WinLab\Registry" /v Theme
```

在正常交互登录、配置单元已加载的情况下，这两个查询应返回相同数据。HKCU 是访问当前用户配置的入口，不是所有用户共享的一份设置。线程模拟和预定义键缓存存在更复杂的 API 行为，本课限定普通交互进程。

让 Bob 独立登录，使用自己的普通 CMD 执行：

```cmd
reg query "HKCU\Software\WinLab\Registry" /v Theme
reg add "HKCU\Software\WinLab\Registry" /v Theme /t REG_SZ /d Green /f
```

第一次查询应找不到 Alice 创建的值；创建后 Bob 看到 Green，Alice 仍看到 Blue。切回 Alice 验证。HKU 不一定列出所有本地账户，因为未加载的用户配置单元不一定可见。

**调查习惯：** 记录注册表配置时同时记录账户身份。通过远程管理工具或其他账户启动的进程查询 HKCU，结果不一定属于当前桌面用户。

## Task 3：创建键和值，理解数据类型

继续使用 Alice 的普通 PowerShell：

```powershell
$p = 'HKCU:\Software\WinLab\Registry'
New-Item -Path $p -Force | Out-Null
New-ItemProperty -Path $p -Name RetryCount -PropertyType DWord -Value 3 -Force
New-ItemProperty -Path $p -Name LogPath -PropertyType ExpandString -Value '%TEMP%\WinLab.log' -Force
New-ItemProperty -Path $p -Name Servers -PropertyType MultiString -Value @('server01','server02') -Force
New-ItemProperty -Path $p -Name Marker -PropertyType Binary -Value ([byte[]](0x41,0x42)) -Force
Get-ItemProperty -Path $p
```

- `-Path`：注册表键路径；PowerShell 注册表提供程序使用 `HKCU:` 和 `HKLM:` 驱动器。
- `-Name`：值名称。
- `-PropertyType`：创建值时指定的数据类型。
- `-Value`：数据。
- `-Force`：允许覆盖现有属性等操作，不会绕过访问控制。

| 注册表类型 | 用途 |
|---|---|
| REG_SZ | 普通字符串 |
| REG_EXPAND_SZ | 可包含环境变量引用的字符串 |
| REG_DWORD | 32 位整数 |
| REG_QWORD | 64 位整数 |
| REG_MULTI_SZ | 多个字符串 |
| REG_BINARY | 二进制数据 |

在 CMD 查询 `RetryCount`：

```cmd
reg query "HKCU\Software\WinLab\Registry" /v RetryCount
```

示例输出为 `RetryCount    REG_DWORD    0x3`。十六进制 0x3 与十进制 3 表示相同数值。类型仍然是 DWORD，而不是字符串。

用 PowerShell 比较原始数据与展开后的数据：

```powershell
$key = Get-Item -Path $p
$key.GetValueKind('LogPath')
$key.GetValue('LogPath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$key.GetValue('LogPath')
```

第一个调用返回 ExpandString；第二个返回包含 `%TEMP%` 的原始字符串；第三个通常返回当前进程环境中展开后的路径。环境变量是否展开以及何时展开取决于读取 API 和使用程序，不是注册表在写入时自动替换。

**练习：** 将 RetryCount 改为 10，保持 DWORD 类型，再用 CMD 和 PowerShell 分别查询。解释为何 CMD 可能显示 0xa。

## Task 4：枚举、筛选与修改配置

在 Alice 的 CMD 中创建一个子键：

```cmd
reg add "HKCU\Software\WinLab\Registry\Client" /v Enabled /t REG_DWORD /d 1 /f
reg query "HKCU\Software\WinLab\Registry" /s
reg query "HKCU\Software\WinLab\Registry" /s /f Enabled /e
```

- `/s`：递归查询子键和值。
- `/f Enabled`：搜索匹配内容。
- `/e`：要求精确匹配。

PowerShell 中的 `Get-ChildItem` 主要枚举子键，`Get-ItemProperty` 查询键的值。不要把两者混为一谈。

```powershell
Get-ChildItem -Path $p -Recurse
Get-ItemProperty -Path "$p\Client" -Name Enabled
Set-ItemProperty -Path "$p\Client" -Name Enabled -Value 0
Get-ItemProperty -Path "$p\Client" -Name Enabled
```

设置 Enabled 为 0 只改变了注册表数据。由于本实验没有消费该配置的实际应用程序，因此不会自动停止任何程序。真实软件也可能只在启动时读取配置，或缓存配置直到刷新。

删除值与删除键是不同操作：

```cmd
reg delete "HKCU\Software\WinLab\Registry\Client" /v Enabled /f
reg query "HKCU\Software\WinLab\Registry\Client"
```

此时 Client 键仍然存在。不要在系统根键上执行递归删除。

**练习：** 创建一个名为 Mode 的字符串值，查询后删除它，证明父键仍然存在。

## Task 5：计算机范围配置与注册表访问权限

管理员在提升后的 CMD 创建实验键：

```cmd
reg add "HKLM\SOFTWARE\WinLab\Registry" /v Policy /t REG_SZ /d ReadOnly /f
```

管理员打开“注册表编辑器”，定位该键，右键选择“权限”，进入“高级”。实验初始化应保证 SYSTEM 和 Administrators 具有完全控制，Users 具有读取权限，普通用户没有设置值或创建子键的权限。必要时仅在该实验键调整继承和显式权限，不修改上级系统键。

在 Alice 的普通 CMD 中执行：

```cmd
reg query "HKLM\SOFTWARE\WinLab\Registry" /v Policy
reg add "HKLM\SOFTWARE\WinLab\Registry" /v Policy /t REG_SZ /d Changed /f
```

第一条应成功，第二条应返回访问被拒绝。管理员再次查询，确认数据仍为 ReadOnly。不能只根据命令报错判断状态，必须确认实际数据没有改变。

管理员在 PowerShell 查看 ACL：

```powershell
$a = Get-Acl 'HKLM:\SOFTWARE\WinLab\Registry'
$a.Owner
$a.Access | Format-Table IdentityReference,RegistryRights,AccessControlType,IsInherited
```

- `IdentityReference`：ACE 对应的安全主体。
- `RegistryRights`：注册表访问权。
- `AccessControlType`：允许或拒绝。
- `IsInherited`：是否继承。

注册表键的安全描述符控制键的访问。查询值需要 QueryValues，设置值需要 SetValue，创建子键需要 CreateSubKey。注册表值通常没有各自独立的 DACL。Lab 04 的 SID、ACE 和访问令牌仍然适用，但访问掩码与文件对象不同。

管理员仅在实验键的权限窗口为 Alice 增加允许“设置值”的高级权限，保留原有读取权。Alice 再执行前面的修改命令，应成功；尝试创建子键仍应被拒绝。管理员撤销新增 ACE，Alice 再次修改应失败。这里改变的是对象 ACL，不是组成员关系，因此不需要为此重新登录；已打开且已获授权的句柄可能保留原访问权，本实验每次使用新的 reg.exe 调用。

**练习：** 解释为什么能够读取 HKLM 下某个键，不代表可以修改它；也解释为什么不能把 HKLM 所有位置都概括为普通用户不可写。

## Task 6：32 位与 64 位注册表视图

在 64 位 Windows 中，部分注册表位置存在 WOW64 重定向。不同位数的应用程序可能在相同逻辑路径下读取到不同配置。不是所有键都被重定向。

管理员使用提升后的 CMD：

```cmd
reg add "HKLM\SOFTWARE\WinLab\Registry\ViewDemo" /v Architecture /t REG_SZ /d Native64 /f /reg:64
reg add "HKLM\SOFTWARE\WinLab\Registry\ViewDemo" /v Architecture /t REG_SZ /d Compat32 /f /reg:32
reg query "HKLM\SOFTWARE\WinLab\Registry\ViewDemo" /v Architecture /reg:64
reg query "HKLM\SOFTWARE\WinLab\Registry\ViewDemo" /v Architecture /reg:32
```

- `/reg:64`：显式访问 64 位视图。
- `/reg:32`：显式访问 32 位视图。

在此预设的重定向路径中，两个查询应分别得到 Native64 和 Compat32。64 位注册表编辑器通常可在 `HKLM\SOFTWARE\WOW6432Node` 下观察到相应的 32 位配置，但程序应使用受支持的视图选择机制，而不是硬编码物理映射路径。

在 PowerShell 中检查当前进程位数：

```powershell
[Environment]::Is64BitOperatingSystem
[Environment]::Is64BitProcess
```

系统为 64 位不代表当前进程一定为 64 位。调查软件配置时，记录操作系统架构、查询工具位数及显式选择的视图。HKCU 下本课的普通 Software 实验键不应被简单模拟成两份独立数据。

**练习：** 解释为什么两个查询使用相同字符串路径却返回不同数据，以及如何避免把另一视图中的值误判为不存在。

## Task 7：关联 Windows 服务配置

回顾 Lab 07。选择实验环境中存在的 Windows Event Log 服务，只读查询：

```cmd
sc.exe qc EventLog
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog" /v ImagePath
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog" /v Start
reg query "HKLM\SYSTEM\CurrentControlSet\Services\EventLog" /v ObjectName
```

`CurrentControlSet` 指向当前使用的控制集。常见 Start 数值：0 Boot、1 System、2 Automatic、3 Demand、4 Disabled；前两项主要涉及驱动程序。延迟自动启动、触发启动等还需要结合其他配置判断。ImagePath 可能包含环境变量和参数，ObjectName 描述配置的服务账户。实际运行身份仍应通过进程信息确认。

对照 `sc.exe qc` 的 BINARY_PATH_NAME、START_TYPE、SERVICE_START_NAME。两类查询分别从服务管理接口和配置存储观察同一服务，不能认为直接写入注册表就等价于通过 SCM 修改服务，更不能认为运行中的进程会立即更新。

**练习：** 查询另一个已存在的非关键教学服务，记录其服务名称、启动类型、程序路径及配置账户。只读操作，不停止或修改系统服务。

## Task 8：认识程序自启动配置与证据边界

打开任务管理器的“启动应用”（不同 Server 版本可能不提供该页面），观察系统如何展示启动项。然后只读查询：

```cmd
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /reg:64
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /reg:32
```

某些键可能不存在或没有值，这是正常结果。Run 是登录启动机制之一，并不是所有自启动程序的完整清单。值名称只是配置名称，数据通常描述命令行。存在某个值并不能证明程序已经执行，也不能证明它具有管理员权限。

本课不向真实 Run 键写入任何内容。管理员预置一份无执行行为的样例在 `HKLM\SOFTWARE\WinLab\Registry\StartupExample`，值名 `ReportViewer`，数据 `"C:\Program Files\WinLab\viewer.exe" --report`，类型 REG_SZ。该位置不是 Windows 自启动入口。

学员应识别程序路径、参数、引号以及配置所属范围，并说明还需要哪些证据才能确认程序存在、运行身份及执行情况。结合 Lab 03 和 Lab 05，文件存在、注册表配置存在、进程正在运行是三种不同事实。

## Task 9：导出、恢复与独立调查

Alice 在自己的 CMD 中导出教学分支：

```cmd
mkdir "%TEMP%\WinLabRegistry"
reg export "HKCU\Software\WinLab\Registry" "%TEMP%\WinLabRegistry\backup.reg" /y
notepad "%TEMP%\WinLabRegistry\backup.reg"
```

- `reg export`：将指定键及其子键导出为 .reg 文件。
- `/y`：覆盖已有导出文件。

观察文件头、键路径、字符串和 DWORD 的表示形式。导出文件不是完整配置单元备份，通常不包含键的安全描述符。不要导入不可信的 .reg 文件。

在教学键中将 Theme 改为 Orange，并额外创建 Extra 值，再执行：

```cmd
reg import "%TEMP%\WinLabRegistry\backup.reg"
reg query "HKCU\Software\WinLab\Registry" /v Theme
reg query "HKCU\Software\WinLab\Registry" /v Extra
```

Theme 恢复为导出时的数据，但 Extra 仍然存在。普通导入是合并操作，不是将整个键回滚到快照。

### 独立调查

教师预置 `HKLM\SOFTWARE\WinLab\Registry\Inventory`，包含一个字符串、一个 DWORD、一个可展开字符串，并在两个注册表视图中放置不同的 InventoryVersion；Alice 和 Bob 的 HKCU 下各有独立 Inventory 配置。普通用户对计算机范围 Inventory 只有读取权限。

学员自行选择工具，提交以下证据：

1. 当前账户及 SID、当前查询进程位数。
2. 用户范围和计算机范围的完整键路径、值名称、类型及数据。
3. 两个视图的 InventoryVersion 对照结果。
4. 可展开字符串的原始数据与展开结果。
5. 一次被拒绝的计算机范围修改及修改后数据未变的证据。
6. 一段解释：为什么不能仅凭注册表值推断程序已经执行。

不要求固定工具或固定命令顺序。实验结束由教师重置快照；如需手动清理，仅删除本课创建的 WinLab 教学分支（分别处理两个 HKLM 视图及各用户 HKCU），不要删除系统配置。

---

## 开发者附录（不向学员展示）

### 底层能力

- 每台 Machine 具有独立注册表状态；键、子键、值、类型、原始数据、安全描述符分别建模。名称比较不区分大小写；保留显示名称。区分不存在、空字符串、未设置默认值。
- HKCU 按调用上下文解析到已加载的用户配置；HKU 使用真实用户 SID。切换账户不得复制或覆盖另一用户数据。HKCR 合并规则、HKCC 和 CurrentControlSet 如尚未实现，标明能力缺口，不伪造查询。
- WOW64 视图根据路径类别和进程架构解析；显式视图参数优先。共享路径不重复存储。32 位与 64 位实验键 ACL 均需独立正确初始化。
- GUI、reg.exe、PowerShell Registry Provider 与 .NET RegistryKey 教学接口使用同一状态。类型转换、递归枚举、默认值、环境变量展开均应遵守各接口语义。
- 使用访问令牌与键安全描述符执行 QueryValues、SetValue、CreateSubKey、EnumerateSubKeys、READ_CONTROL、WRITE_DAC 等访问检查；拒绝操作不得改变状态。不要用用户名或管理员布尔值代替访问检查。
- SCM 与服务注册表配置建立一致的持久化关系，同时区分运行状态和配置状态；不把任意注册表写入直接当作服务控制命令。
- .reg 导出与导入支持本课类型、转义和合并语义；导出不冒充完整 Hive 备份。教学 StartupExample 不得触发执行。

### 验收与 Task 检查

| Task | 正向验收 | 负向或对照验收 |
|---|---|---|
| 1 | GUI 与 CMD 读取同一值 | 查询不存在的值返回明确错误 |
| 2 | Alice 的 HKCU 与其 HKU 路径一致 | Bob 不读取 Alice 的 HKCU 数据 |
| 3 | DWORD、Binary、MultiString 等类型持久化 | 字符串 3 不等同 DWORD 3；原始环境变量保留 |
| 4 | 递归查询包含 Client；修改值生效 | 删除值后键仍存在 |
| 5 | Alice 获 SetValue 后修改成功 | 授权前及撤销后失败；无 CreateSubKey 时创建失败 |
| 6 | 两视图返回不同 Architecture | 共享路径不被错误拆分 |
| 7 | SCM 配置与注册表读数一致 | 只读查询不改变服务状态 |
| 8 | 学员正确区分配置和进程证据 | StartupExample 不创建进程 |
| 9 | 导入恢复 Theme | Extra 不被删除；拒绝写入不改变 Inventory |

检查规则应读取真实 Machine/LabWorld 状态。只读调查任务可使用结构化答案或查询证据，不以打开窗口、输入固定命令作为唯一通过条件。重置实验必须恢复所有用户、视图及 ACL 的初始状态。本文是教学设计，未执行 Windows 实机或 WinLab E2E 验证；尚未实现的接口属于后续模拟能力需求。
