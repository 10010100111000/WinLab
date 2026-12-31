# Lab 74 — Active Directory 安全审计与目录服务事件日志

## 实验环境

建议使用独立快照：corp.example.com、DC01（域控制器）、WS01（成员计算机）、Employees OU、普通用户 alice、运维用户 bob，以及独立的测试安全组 GG-AuditTest。使用域管理员配置审核；使用普通账户或已委派账户产生测试操作。所有输出均为预期行为，不是实机采集结果。

## Task 1 — 为什么需要审核？

打开“Active Directory 用户和计算机”，查看 alice 的描述属性。以管理员身份修改描述，再重新打开属性窗口。你可以看到新值，却不能从该窗口确定是谁修改了它，也不能可靠地恢复旧值。

目录对象保存当前状态，事件日志记录符合审核条件的历史操作。DACL 决定访问是否允许，SACL 则可以指定哪些访问需要审核。审核本身不会授予或拒绝访问。

**知识验证：** 如果 bob 没有属性写入权限，为该属性配置成功审核是否会让他获得写入权限？

## Task 2 — 配置高级审核策略

在 DC01 上打开“组策略管理”，创建独立的 AD Audit Lab Policy，并链接到 Domain Controllers OU。编辑：计算机配置 → 策略 → Windows 设置 → 安全设置 → 高级审核策略配置 → 审核策略 → DS 访问。

启用“审核目录服务更改”的成功审核，以及“审核目录服务访问”的成功和失败审核。另在“账户管理”类别启用安全组管理成功审核。确保实验 GPO 不被其他策略覆盖。

在 DC01 的提升权限终端执行：

```cmd
gpupdate /force
auditpol /get /category:*
```

- `/force`：重新应用全部组策略设置。
- `/get`：查询当前审核策略。
- `/category:*`：列出全部审核类别及子类别。

检查实际审核状态，而不是仅查看 GPO 的配置。审核策略作用于产生事件的域控制器；在 WS01 执行 gpupdate 并不能替代 DC01 上的刷新。

**知识验证：** 为什么启用审核后不一定马上出现 5136？

## Task 3 — 配置对象的 SACL

在“Active Directory 用户和计算机”中选择“查看 → 高级功能”。打开 alice 的属性 → 安全 → 高级 → 审核。以具备管理审核和安全日志权限的管理员添加实验审核项：主体为 bob（或独立实验操作组），类型为成功，应用于此对象，选择描述属性的写入权限。再添加对应失败审核项用于后续实验。

在 PowerShell 中查看审核规则：

```powershell
Import-Module ActiveDirectory
$dn = (Get-ADUser alice).DistinguishedName
$acl = Get-Acl -Path "AD:\$dn" -Audit
$acl.Audit | Format-List IdentityReference,AuditFlags,ActiveDirectoryRights,ObjectType,IsInherited
```

- `-Audit`：请求读取 SACL 审核信息，需要相应权限。
- `AuditFlags`：成功或失败审核条件。
- `ObjectType`：对象特定权限所对应的 GUID。
- `IsInherited`：规则是否来自继承。

比较 `$acl.Access` 与 `$acl.Audit`，前者是访问控制规则，后者是审核规则。读取 SACL 失败不能直接解释为 SACL 为空。

## Task 4 — 观察属性修改事件（5136）

管理员先确认 bob 已具有 description 属性的写入权限。以 bob 身份连接 DC01，执行：

```powershell
Set-ADUser -Identity alice -Description 'Audit lab: first change' -Server DC01
Set-ADUser -Identity alice -Description 'Audit lab: second change' -Server DC01
Get-ADUser alice -Properties description -Server DC01
```

`-Identity` 指定目标账户；`-Description` 设置描述属性；`-Server` 指定处理请求的目录服务器。

在 DC01 打开“事件查看器 → Windows 日志 → 安全”，选择“筛选当前日志”，输入事件 ID 5136。

检查 Subject（操作主体）、Object DN（目标对象）、Attribute LDAP Display Name（属性名）、Attribute Value（属性值）、Operation Type（操作类型）和 Correlation ID（关联标识）。替换已有属性值时，可能出现删除旧值与添加新值的两条关联记录；不要假设所有属性都产生相同数量的事件。

**练习：** 根据事件找出第二次修改的主体、属性名称和新旧值。

## Task 5 — 观察目录访问事件（4662）

保持审核设置不变，撤销 bob 对 alice 的实验性 description 写入授权，保留审核 ACE。以 bob 身份再次提交修改请求，确认请求被拒绝且属性未改变。

在 DC01 查询 4662，并检查 Subject、Object Name、Access Mask、Properties 及成功或失败审核关键字。是否产生失败事件取决于审核子类别、匹配的 SACL 和实际访问路径。4662 描述被审核的对象访问，不应直接当成属性修改成功的证明。

常见访问掩码：0x10 为 Read Property，0x20 为 Write Property，0x100 为 Control Access。Properties 中的 GUID 可结合 Lab 72 的 Schema 查询进行解释。

**知识验证：** 为什么失败的写入请求不能产生表示该属性已经改变的 5136？

## Task 6 — 观察对象创建与删除

管理员在 Employees OU 上配置针对实验对象创建和删除的匹配审核规则，并确认目录服务更改成功审核已启用。创建一个专用测试用户，然后删除它：

```powershell
New-ADUser -Name 'AuditTemp' -SamAccountName AuditTemp -Path 'OU=Employees,DC=corp,DC=example,DC=com' -Server DC01
Get-ADUser AuditTemp -Server DC01
Remove-ADUser -Identity AuditTemp -Server DC01
```

删除前确认目标确实为实验对象。观察 5137（目录对象创建）与 5141（目录对象删除）。如有需要，可额外配置移动审核并观察 5139。对象类别、SACL 继承范围和实际操作均会影响记录。

## Task 7 — 安全组成员变化

以管理员身份将 alice 加入独立的全局安全组 GG-AuditTest，再移除她。确认安全组管理审核已经启用。

```powershell
Add-ADGroupMember -Identity GG-AuditTest -Members alice -Server DC01
Remove-ADGroupMember -Identity GG-AuditTest -Members alice -Server DC01
```

观察 4728（加入全局安全组）与 4729（移出全局安全组）。本地域安全组对应 4732/4733，通用安全组对应 4756/4757。检查操作主体、成员 SID 和目标组。

账户管理审核与目录服务更改审核是不同的审核子类别；如果 member 属性也配置了匹配的目录更改审核，同一次业务操作还可能产生 5136。

## Task 8 — 使用命令查询安全日志

在 DC01 上以具有安全日志读取权限的账户执行：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4662,5136,5137,5141,4728,4729
    StartTime = (Get-Date).AddMinutes(-30)
} | Select-Object TimeCreated,Id,RecordId,Message
```

- `-FilterHashtable`：在事件查询阶段应用筛选条件。
- `LogName`：指定安全日志。
- `Id`：指定事件 ID 集合。
- `StartTime`：限制查询时间范围。
- `Select-Object`：选择输出字段。

也可以使用 wevtutil：

```cmd
wevtutil qe Security /q:"*[System[(EventID=5136)]]" /rd:true /c:10 /f:text
```

- `qe`：查询事件。
- `/q`：XPath 筛选表达式。
- `/rd:true`：从较新的事件开始读取。
- `/c:10`：最多返回十条事件。
- `/f:text`：以文本格式输出。

选取一条 5136，使用事件对象的 ToXml() 方法查看结构化 EventData。不同语言的 Message 文本可能不同，自动化分析优先使用结构化字段。

## Task 9 — 综合调查

教师准备独立快照，在不同时间使用两个已授权实验账户修改 alice 的描述，并使用管理员修改 GG-AuditTest 成员。学员不查看操作脚本，仅根据安全日志回答：

1. 哪个账户修改了 alice？
2. 修改了哪个属性？能够恢复哪些旧值和新值？
3. 哪个账户修改了安全组成员？
4. 操作由哪台域控制器记录？
5. 是否存在失败访问？失败访问是否改变了目录状态？
6. 如果缺少日志，应检查哪些审核配置？

提交事件 ID、RecordId、时间、主体 SID、目标对象和判断依据。证据不足时明确写出无法确定，不根据当前目录状态推断历史操作者。

## 教师参考答案

- Task 1：不会。SACL 与 DACL 分别承担审核和授权职责。
- Task 2：还需要实际操作、匹配的对象审核规则，以及处理请求的 DC 上有效的审核策略。
- Task 3：审核 ACE 描述记录条件，访问 ACE 描述授权条件。
- Task 4：使用 Subject、Object DN、属性名称和关联标识关联记录。
- Task 5：失败访问未提交目录修改；4662 与 5136 不能互相替代。
- Task 6：5137 与 5141 分别记录符合审核条件的创建和删除。
- Task 7：事件 ID 随组作用域变化；不能只搜索 4728。
- Task 8：优先按事件 ID、时间与结构化字段筛选。
- Task 9：具体答案由教师快照实际产生的事件决定，不预设固定 RecordId 或时间。

## 环境恢复

使用管理员恢复 alice 原描述和原始权限，移除实验审核 ACE、测试组成员及临时对象，删除实验 GPO 链接和 GPO，刷新 DC01 策略并核对审核状态。不要清空安全日志作为恢复手段。建议每次实验使用独立快照。

## WinLab 底层能力与验收

1. 审核策略按计算机及子类别维护成功/失败状态，并与 GPO 结果一致。
2. SACL 独立于 DACL，支持主体 SID、访问掩码、对象 GUID、继承及审核标志。
3. 读取和修改 SACL 必须检查相应权限。
4. 目录操作产生真实访问检查结果，审核记录由该结果驱动。
5. 失败写入不改变持久化目录状态，不生成虚假的成功更改事件。
6. 5136 由实际属性变化产生，记录旧值、新值及关联标识（按支持的事件语义）。
7. 5137、5141 由真实对象生命周期操作产生。
8. 安全组管理事件按组作用域和成员操作产生。
9. 事件包含真实模拟主体、目标、时间、记录编号和处理节点。
10. 事件查看器、Get-WinEvent、wevtutil 共用同一日志存储，不使用固定输出。
11. 支持事件 ID、时间范围、记录数量筛选及日志读取权限检查。
12. 验收覆盖审核关闭、SACL 不匹配、成功访问、失败访问、权限不足和状态恢复等反例。

本教案以 Windows Server 2019 为教学参考。新增日志模型及命令能力尚未核对 WinLab 仓库源码、CI 或真实 Windows 实机，所有实验结果均为待验证的设计要求。
