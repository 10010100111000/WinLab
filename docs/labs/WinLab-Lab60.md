# Lab 60 — Windows 注册表与注册表安全模型

## 实验介绍

Windows 的许多配置并不是保存在普通文本文件中，而是由注册表统一组织。服务管理器、应用程序和用户桌面都可能读取注册表，但注册表本身并不负责执行程序。理解配置的消费者，才能判断修改一项配置会产生什么影响。

本实验使用 WinLab 模拟 Windows Server 2019 的注册表行为。所有账户、配置和文件均为独立教学数据。命令输出为预期观察，不是实机采集结果。

## 实验环境

- WS01：域成员计算机，64 位 Windows 模型。
- CORP\alice、CORP\bob：普通用户，拥有独立用户配置单元。
- CORP\admin01：启用管理员批准模式的管理员。
- RegistryDemo：教学应用，读取自己的配置并显示主题和刷新间隔。
- 初始快照：两个用户的 Theme 均为 Light；机器级 RefreshInterval 为 30。
- 所有写入限定于 Software\WinLab\RegistryDemo 教学分支。

## Task 01 — 认识注册表的组织结构

打开开始菜单，搜索“注册表编辑器”，或者运行 `regedit.exe`。左侧显示键的树形结构，右侧显示当前键中的值。键可以包含子键和值；值具有名称、类型和数据。

常见预定义根键：

| 根键 | 用途 |
|---|---|
| HKEY_LOCAL_MACHINE (HKLM) | 计算机级配置 |
| HKEY_CURRENT_USER (HKCU) | 当前用户配置视图 |
| HKEY_USERS (HKU) | 已加载的用户配置单元 |
| HKEY_CLASSES_ROOT (HKCR) | 类注册信息的合并视图 |
| HKEY_CURRENT_CONFIG (HKCC) | 当前硬件配置视图 |

注册表配置单元（Hive）是由系统管理的一组键和值及其支持数据。预定义根键并不全部对应独立磁盘文件。例如 HKCU 通常映射到当前用户 SID 对应的已加载配置单元。

### 操作

1. 展开 HKLM 和 HKCU，分别找到 Software\WinLab\RegistryDemo。
2. 观察右侧的名称、类型、数据列。
3. 在命令提示符执行：

```cmd
reg query "HKCU\Software\WinLab\RegistryDemo"
reg query "HKLM\Software\WinLab\RegistryDemo"
```

`reg query` 查询键及其值；参数为完整键路径。包含空格的路径应使用引号。

### 观察与练习

找出 Theme 和 RefreshInterval 分别位于哪个根键。尝试查询不存在的子键，观察错误与空键的区别。

教师答案：Theme 属于用户配置，RefreshInterval 属于机器配置；不存在的键应返回查询失败，而不是伪造空结果。

## Task 02 — 创建、修改与删除注册表值

注册表值具有明确类型。字符串 `30` 与 DWORD 数字 30 不是同一种数据。应用程序可以依据类型决定是否接受配置。

| 类型 | 含义 |
|---|---|
| REG_SZ | 普通字符串 |
| REG_EXPAND_SZ | 可包含环境变量的字符串，由消费者按需展开 |
| REG_DWORD | 32 位整数 |
| REG_QWORD | 64 位整数 |
| REG_MULTI_SZ | 多字符串 |
| REG_BINARY | 二进制数据 |

### 操作

在 alice 的普通命令提示符执行：

```cmd
reg add "HKCU\Software\WinLab\RegistryDemo" /v Theme /t REG_SZ /d Dark /f
reg query "HKCU\Software\WinLab\RegistryDemo" /v Theme
reg add "HKCU\Software\WinLab\RegistryDemo" /v Preview /t REG_DWORD /d 1 /f
reg delete "HKCU\Software\WinLab\RegistryDemo" /v Preview /f
```

参数说明：

- `/v`：指定值名称。
- `/t`：指定数据类型。
- `/d`：指定写入数据。
- `/f`：不再请求覆盖或删除确认。

打开注册表编辑器并刷新，确认 Theme 已改变，Preview 已删除，而父键仍存在。

### 练习

通过图形界面新建名为 Sample 的 DWORD 值，设置为十进制 42，再使用命令查询并删除它。

教师答案：查询结果可使用十六进制显示 0x2a；删除单个值不应删除整个键。图形界面与命令行必须共享底层状态。

## Task 03 — 用户配置与 SID 映射

HKCU 不是所有用户共享的固定目录。对普通交互式进程而言，它通常指向该用户已加载的配置单元。相同的路径在不同用户的上下文中可以对应不同数据。

### 操作

1. 以 alice 登录，执行 `whoami /user`，记录账户 SID。
2. 查询 HKCU 下的 Theme，确认其为 Dark。
3. 使用 WinLab 会话切换功能登录 bob，执行同样的命令。
4. 在管理员观察界面查看已加载的用户配置单元，并对照两个 SID。
5. 切回 alice，确认 Theme 仍为 Dark。

`whoami /user` 显示当前安全上下文的用户名与用户 SID。

### 练习

bob 将自己的 Theme 改为 Blue。预测 alice 再次查询时的结果，并实际验证。

教师答案：alice 仍为 Dark，bob 为 Blue。用户注销后配置可以持久保存；配置单元是否立即卸载取决于引用和系统行为，不能简单等同于注销。

实现边界：第一版只模拟普通交互式进程的 HKCU 映射，不将线程模拟身份自动等同于所有预定义键句柄的重新映射。

## Task 04 — 注册表键的访问控制

注册表键是具有安全描述符的安全对象。访问控制针对键，而不是给每个值单独配置 DACL。查询值、设置值、创建子键和修改权限属于不同的访问权利。

| 权利 | 用途 |
|---|---|
| KEY_QUERY_VALUE | 查询值 |
| KEY_SET_VALUE | 设置或删除值 |
| KEY_CREATE_SUB_KEY | 创建子键 |
| KEY_ENUMERATE_SUB_KEYS | 枚举子键 |
| READ_CONTROL | 读取安全描述符的相关部分 |
| WRITE_DAC | 修改 DACL |
| WRITE_OWNER | 修改所有者（仍受相关规则约束） |

### 操作

1. alice 查询 HKLM 教学键的 RefreshInterval。
2. 尝试通过注册表编辑器修改该值，观察拒绝访问。
3. 管理员以提升后的身份打开注册表编辑器，右键教学键，选择“权限”。
4. 打开“高级”，观察所有者、继承来源和访问控制项。
5. 在 PowerShell 查询安全描述符：

```powershell
Get-Acl -Path 'HKLM:\Software\WinLab\RegistryDemo' | Format-List Owner,Access
```

`-Path` 指定 PowerShell 注册表提供程序路径；`Format-List` 以列表方式显示指定属性。

### 练习

教师预置 RegistryReaders 组拥有查询权限但没有设置值权限。让学员判断组成员能否读取、修改和创建子键。

教师答案：读取已授权的值可以成功，设置值和创建子键需要各自的权限。访问检查应使用实际有效令牌及键 DACL，而不是只检查账户名称。

## Task 05 — UAC 与注册表访问

管理员账户在普通桌面程序中可能使用筛选令牌。提升后的程序使用不同的令牌，因此同一账户访问同一个键可能得到不同结果。

### 操作

1. admin01 打开普通 PowerShell，执行 `whoami /groups`。
2. 在注册表编辑器或命令行尝试修改机器级教学配置，记录结果。
3. 右键 PowerShell，选择“以管理员身份运行”，完成 UAC 授权。
4. 再次查看组属性，并执行：

```cmd
reg add "HKLM\Software\WinLab\RegistryDemo" /v RefreshInterval /t REG_DWORD /d 60 /f
reg query "HKLM\Software\WinLab\RegistryDemo" /v RefreshInterval
```

### 练习

解释为什么两个窗口的用户 SID 相同，而访问结果不同。

教师答案：普通进程与提升进程使用不同访问令牌；管理员组属性及完整性级别可能不同。提升不意味着可以无条件修改所有注册表键。

本实验命令使用不发生注册表虚拟化的预设程序上下文，避免将兼容性重定向误认为写入 HKLM 成功。

## Task 06 — 32 位与 64 位注册表视图

64 位 Windows 为部分注册表路径提供不同的 32 位与 64 位视图。并不是所有键都被重定向，也不是所有应用配置都存在两份。

### 操作

实验预置 HKLM\Software\WinLab\RegistryDemo 在两个视图中分别包含 Architecture= x86 与 x64。

```cmd
reg query "HKLM\Software\WinLab\RegistryDemo" /v Architecture /reg:32
reg query "HKLM\Software\WinLab\RegistryDemo" /v Architecture /reg:64
```

- `/reg:32`：请求 32 位注册表视图。
- `/reg:64`：请求 64 位注册表视图。

### 练习

分别启动教学应用的 x86 和 x64 实例，观察它们读取的 Architecture。解释为什么同一个文本路径能够返回不同数据。

教师答案：访问路径还需要结合注册表视图解析。两个视图的教学键独立存储；共享键不能被错误地复制成两个对象。

## Task 07 — 注册表配置如何影响程序行为

写入注册表只是修改数据。程序必须读取并解释这些数据，配置才会产生实际效果。不同程序可能在启动时读取，也可能定期刷新或订阅变化通知。

### 操作

1. 启动 RegistryDemo，记录当前主题和刷新间隔。
2. 修改 HKCU 中 Theme 为 Light。
3. 观察运行中的应用：本实验应用只在启动时读取主题，因此界面暂不变化。
4. 关闭并重新打开应用，观察主题变化。
5. 管理员将机器级 RefreshInterval 恢复为 30，重新启动应用并验证。
6. 将自己的 Theme 设置为不受支持的值，观察应用回退到默认主题并显示配置警告，随后恢复有效值。

### 练习

判断注册表写入成功是否足以证明应用配置已经生效。

教师答案：不能。需要验证消费者读取的路径、用户上下文、注册表视图、数据类型和刷新时机。应用行为应由真实模拟配置驱动，而不是由命令直接修改界面。

## Task 08 — 注册表审核与综合排查

Windows 可以对注册表对象的访问进行审核。需要有效审核策略及适用的 SACL；并非每次写入都会自动生成完整的安全事件。

### 操作

1. 管理员打开“本地安全策略”，进入高级审核策略配置中的对象访问类别，启用注册表成功和失败审核。
2. 在教学键的高级安全设置中配置针对实验账户的设置值审核项。
3. 使用 alice 执行一次允许的用户配置写入和一次拒绝的机器配置写入（两个键均预置相应审核项）。
4. 打开“事件查看器” → Windows 日志 → 安全。
5. 查询注册表相关事件：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4657,4656,4663} -MaxEvents 20
```

- `-FilterHashtable`：按日志名称和事件 ID 筛选。
- `-MaxEvents`：限制返回事件数量。

| 事件 | 含义 |
|---|---|
| 4656 | 请求对象句柄，符合审核条件时记录 |
| 4663 | 使用了对象访问权利，符合审核条件时记录 |
| 4657 | 注册表值被修改，符合审核条件时记录 |

拒绝访问不应被伪造成成功修改事件。真实事件是否产生及其字段取决于操作方式和审核配置。

### 综合任务

bob 报告应用主题与 alice 不同，且不能修改机器刷新间隔。要求学员使用 whoami、reg query、Get-Acl 和事件查看器定位原因，并恢复自己的主题配置。

教师答案：用户配置独立；机器级键的 DACL 限制普通用户写入；审核记录用于佐证操作，而不是替代权限检查。

## WinLab 底层设计

- RegistryKey：稳定对象 ID、父键、名称、视图、所属配置单元、安全描述符。
- RegistryValue：所属键、名称、类型、数据；不单独设置 DACL。
- Hive：加载状态、持久化数据、用户 SID 映射。
- RegistryHandle：对象引用、已授予访问掩码、调用上下文。
- RegistryResolver：根键映射、路径解析、大小写不敏感名称比较、视图选择。
- RegistryAccess：复用令牌、MIC、DACL 和审核引擎；区分打开句柄时的授权与后续句柄操作。
- RegistryDemo：通过注册表接口读取配置，验证类型和取值范围。
- 教学观察器：显示解析后的键、视图、有效令牌、授权结果及事件来源，明确标记为 WinLab 专用工具。

第一版不要求真实 hive 二进制格式、事务注册表、远程注册表协议、完整 HKCR 合并规则、注册表虚拟化或真实内核 API。未实现的命令参数应明确报告不支持。

## E2E 验收标准

1. 图形界面和 reg query 返回同一份状态。
2. 不存在的键返回错误。
3. REG_SZ 与 REG_DWORD 保持类型差异。
4. 修改值后刷新界面可见新数据。
5. 删除值不删除父键。
6. alice 与 bob 的 HKCU 数据隔离。
7. 重新登录后用户配置仍保留。
8. HKU 映射与账户 SID 一致。
9. 普通用户能够查询预设机器配置。
10. 未授权写入失败且数据不变。
11. 查询权利不隐含设置值权利。
12. 普通与提升管理员令牌产生预期不同访问结果。
13. 两个注册表视图可返回独立数据。
14. 共享路径不会被错误拆分。
15. 应用重新启动后读取实际配置。
16. 无效配置触发应用预设回退行为。
17. 审核策略与 SACL 控制事件生成；失败操作不生成虚假成功修改事件。
18. 重置实验恢复初始配置、权限、会话及日志状态。

## 下一节

Lab 61 — Windows 进程、线程与进程对象安全。
