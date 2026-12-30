# Lab 41：Active Directory 内置组与特权组

企业通常不会让每位 IT 员工都使用域管理员账户工作。负责创建员工账户的人员、维护 DNS 的人员以及管理文件服务器的人员，需要的权限并不相同。Windows 和 Active Directory 提供了一系列预定义安全组，用于承担不同的管理职责。

本节将通过查询组对象、比较 SID、检查成员关系以及执行授权对照实验，理解这些组的权限从何而来。上一节介绍的组作用域和访问令牌仍然适用，但部分预定义组还具有特殊的系统行为。

> 参考 Windows Server 2019。所有实验均在独立的 WinLab 模拟快照内进行。文中的预期行为是教学与开发验收依据，并非已验证的模拟器输出。

## 实验环境

| 对象 | 配置 |
|---|---|
| SRV01 | 域控制器、DNS，192.168.10.10 |
| WS01 | 域成员客户端，192.168.10.20 |
| FS01 | 成员文件服务器，192.168.10.30 |
| 域 | corp.example.com（CORP），单域林 |
| 用户 | alice、bob、helpdesk01，初始均为普通域用户 |
| 管理会话 | 预置域管理账户，与学员普通用户会话分离 |
| OU | Employees、IT、Groups，位于域根下 |

预置 Employees 中的测试账户 alice、bob，以及 IT 中的 helpdesk01。所有测试账户均为可丢弃的实验对象。实验结束后恢复快照。以下管理命令在 SRV01 的授权管理会话中执行，除非另有说明。图形化界面与命令行是两种操作方式，不需要重复执行创建或修改操作。

## Task 1：认识预定义安全组

创建 AD 域时，系统会建立一批用于基本管理和访问控制的组。它们与上一节手动创建的 GG_Finance 一样，可以具有成员和 SID，但部分组在系统默认配置中已经获得了特定权限。

例如，Domain Users 用于组织域用户，Domain Admins 用于域管理。两者都属于安全组，但权限完全不同。这说明安全组类别只决定组能否参与安全授权，不决定授权的具体内容。

### 查看目录中的组

在 SRV01 打开“服务器管理器”→“工具”→“Active Directory 用户和计算机”（`dsa.msc`）。展开 corp.example.com，分别查看 Builtin 和 Users 容器。

Builtin 与 Users 是容器，不是组织单位。它们的 DN 通常以 CN 开头，而不是 OU。预定义组分布在不同容器中，并非所有系统创建的组都位于 Builtin。

```powershell
Get-ADGroup -Filter * -SearchBase 'CN=Builtin,DC=corp,DC=example,DC=com' |
    Select-Object Name,GroupScope,SID
Get-ADGroup -Filter * -SearchBase 'CN=Users,DC=corp,DC=example,DC=com' |
    Select-Object Name,GroupScope,SID
```

- `-Filter *`：匹配搜索范围内所有组。
- `-SearchBase`：指定搜索起点的 DN。
- `Select-Object`：选择需要显示的属性，不会修改目录对象。
- `GroupScope`：组作用域。
- `SID`：安全标识符，用于识别安全主体。

观察 Administrators、Account Operators 与 Domain Admins 所在的容器。中文系统可能显示本地化名称，后续使用 SID 查询以减少名称差异带来的影响。

### 练习

1. Builtin 是否属于一种组作用域？
2. Domain Admins 与 Domain Users 都是安全组，为什么权限不同？
3. 在图形化工具中找到 Domain Admins，记录其所在容器。

## Task 2：通过 SID 识别特权组

Windows 的授权判断依赖 SID，而不是组的显示名称。即使管理员重命名一个组，原来针对该 SID 设置的访问控制项也不会因此自动失效。

SID 可以包含域标识与相对标识符（RID）。例如 Domain Admins 的 RID 为 512。两个不同域都可以存在 RID 为 512 的组，但完整 SID 不同，因此不是同一个安全主体。

Builtin 中的一些组使用 S-1-5-32 命名空间。例如 Administrators 的 SID 是 S-1-5-32-544。不同计算机上出现相同的内置组 SID，并不表示它们共享同一份成员列表。

### 查询域 SID 和组 SID

```powershell
$domain = Get-ADDomain
$domain.DomainSID.Value
Get-ADGroup -Identity "$($domain.DomainSID.Value)-512"
Get-ADGroup -Identity 'S-1-5-32-544'
```

- `Get-ADDomain`：读取当前 AD 域的信息。
- `DomainSID`：域 SID，不包含某个账户或组的 RID。
- `-Identity`：按名称、DN、GUID 或 SID 等标识查询组。
- `$()`：在双引号字符串中求值表达式。

| 组 | 标识 | 默认作用域 |
|---|---|---|
| Domain Admins（域管理员） | 域 SID + 512 | 全局 |
| Domain Users（域用户） | 域 SID + 513 | 全局 |
| Domain Computers（域计算机） | 域 SID + 515 | 全局 |
| Domain Controllers（域控制器） | 域 SID + 516 | 全局 |
| Schema Admins（架构管理员） | 林根域 SID + 518 | 通用 |
| Enterprise Admins（企业管理员） | 林根域 SID + 519 | 通用 |
| Group Policy Creator Owners（组策略创建者所有者） | 域 SID + 520 | 全局 |
| Administrators（管理员） | S-1-5-32-544 | 域本地（AD 内置组） |
| Account Operators（账户操作员） | S-1-5-32-548 | 域本地 |
| Server Operators（服务器操作员） | S-1-5-32-549 | 域本地 |
| Backup Operators（备份操作员） | S-1-5-32-551 | 域本地 |

表中的作用域以现代 AD 默认配置为准。成员服务器的本地 Administrators 不属于 AD 目录组。

### 练习

1. 查询本实验域的 Domain Admins 完整 SID。
2. 如果另一个域也存在 RID 512，能否仅凭 RID 判断两个组相同？
3. 为什么查询组时使用 SID 比依赖英文名称更可靠？

## Task 3：域管理员、企业管理员与架构管理员

Domain Admins 是每个域中的全局安全组。在默认配置下，它属于该域 Builtin Administrators，并通常在计算机加入域时被加入成员计算机的本地 Administrators。因此，域管理员通常可以管理域控制器和本域成员计算机。成员计算机的本地组配置仍可被策略或管理员修改。

Enterprise Admins 只存在于林根域，用于林范围管理，默认属于林内各域的 Builtin Administrators。Schema Admins 同样位于林根域，主要负责修改 AD 架构。架构定义了目录允许存储哪些对象类别及属性，其修改可能影响整个林。

这些组的管理职责并不完全相同。组作用域描述成员和授权范围的规则，而不是权限等级。

### 比较三个组

```powershell
$root = Get-ADDomain -Identity (Get-ADForest).RootDomain
512,518,519 | ForEach-Object {
    Get-ADGroup -Identity "$($root.DomainSID.Value)-$_" -Server $root.PDCEmulator
} | Select-Object Name,GroupScope,SID
```

- `Get-ADForest`：查询当前林信息。
- `RootDomain`：林根域的 DNS 名称。
- `PDCEmulator`：承担 PDC 模拟器角色的域控制器名称，此处仅用于指定查询服务器。
- `ForEach-Object`：逐项处理管道输入，`$_` 表示当前输入。
- `-Server`：指定 AD 查询目标。

在图形化工具中打开三个组的属性，查看“成员”和“隶属于”选项卡。不要为了观察而将普通账户加入这些组。

### 练习

1. 一个林包含三个域，通常存在几个 Domain Admins 组？几个 Enterprise Admins 组？
2. 哪个组主要承担架构修改职责？
3. 通用组是否天然具有林管理权限？

## Task 4：域中的 Administrators 与计算机本地 Administrators

成员计算机拥有自己的本地安全账户数据库。FS01 的本地 Administrators 与 WS01 的本地 Administrators 可以包含不同成员。域控制器上的 Builtin Administrators 则是 AD 中的组对象，在同域域控制器之间通过目录复制保持一致。

因此，用户拥有一台成员服务器的本地管理权限，并不等于拥有域管理权限。

### 比较成员关系

在 SRV01 执行：

```powershell
Get-ADGroupMember -Identity 'S-1-5-32-544' |
    Select-Object Name,ObjectClass,SID
```

在 FS01 和 WS01 分别打开“计算机管理”→“本地用户和组”→“组”，查看 Administrators。也可以在各自的 64 位 Windows PowerShell 会话执行：

```powershell
Get-LocalGroupMember -SID 'S-1-5-32-544'
```

- `Get-ADGroupMember`：读取 AD 组成员。
- `Get-LocalGroupMember`：读取当前成员计算机的本地组成员。
- `-SID`：按本地组 SID 指定查询对象。

### 对照实验

由实验管理员仅在 FS01 的本地 Administrators 中添加 CORP\\helpdesk01，不修改任何 AD 特权组。使用 helpdesk01 分别在 FS01 与 WS01 建立新的交互式登录会话，查看：

```cmd
whoami /user
whoami /groups
```

`/user` 显示当前账户 SID；`/groups` 显示当前访问令牌中的组及属性。若启用了 UAC，FS01 的普通桌面令牌可能将 Administrators 标为仅用于拒绝（deny-only）；经授权提升后的令牌才具有启用的管理员组。不要把组 SID 出现在输出中直接等同于当前进程已提升。

在 FS01 使用授权提升会话打开本地组管理工具，验证可管理本地组；在 WS01 使用同一域账户检查相同操作，预期不具有本地管理权限。随后在 SRV01 查询该用户的 AD 组关系，确认没有新增域特权组成员关系。

### 练习

1. 为什么两台机器的 Administrators SID 相同，但 helpdesk01 的权限不同？
2. 为什么 UAC 未提升令牌中的 Administrators 可能显示为 deny-only？
3. FS01 本地管理员是否必然能够修改 AD 用户对象？

## Task 5：具有专门职责的预定义组

不是所有管理工作都需要完整管理员权限。AD 预定义组还提供了账户管理、服务器操作、备份和策略创建等能力。它们的权限可能来自目录 ACL、用户权限分配或服务自身的授权逻辑。

| 组 | 典型默认职责 | 需要注意的边界 |
|---|---|---|
| Account Operators | 管理许多普通域账户和组 | 不能据此管理受保护的管理账户及组 |
| Server Operators | 在域控制器上执行部分服务器维护工作 | 不等于通用域管理权限，但安全影响较大 |
| Backup Operators | 执行备份和还原相关操作 | 备份/还原特权与普通文件读取权限不同 |
| Group Policy Creator Owners | 创建域 GPO | 不自动获得编辑所有 GPO 或链接 GPO 的权限 |
| DnsAdmins | 管理相应 DNS 服务 | 实际权限依赖 DNS 服务及配置 |
| Remote Desktop Users | 在满足登录策略等条件时使用远程桌面 | 不是管理员组，且组成员身份不保证允许登录 |

### 查看用户权限分配

在 SRV01 打开“组策略管理”（`gpmc.msc`），查看作用于 Domain Controllers OU 的策略。在策略编辑器中展开“计算机配置”→“策略”→“Windows 设置”→“安全设置”→“本地策略”→“用户权限分配”。观察“备份文件和目录”“还原文件和目录”等设置，不修改默认域控制器策略。

```cmd
whoami /priv
```

`/priv` 显示当前令牌包含的特权及其状态。特权处于 Disabled 状态表示当前未启用，不表示令牌没有该特权。普通访问检查使用对象 ACL，而特定系统操作还可能使用令牌特权。两者不是同一个概念。

本实验只检查配置和令牌，不读取受保护数据。若模拟器尚未实现备份语义，不能用普通文件读取成功来替代备份权限验收。

### 练习

1. Group Policy Creator Owners 成员是否必然能够修改默认域策略？
2. 备份权限与文件 ACL 中的读取权限有什么区别？
3. Remote Desktop Users 成员为何仍可能无法远程登录？

## Task 6：直接成员、间接成员与有效权限

在目录中查看某个用户的 memberOf 属性，只能看到直接成员关系（不包含通过 primaryGroupID 表示的主组）。如果组之间存在嵌套，用户可能通过间接关系获得权限。

例如，一个 IT 支持组可以被加入 FS01 的本地 Administrators。用户加入 IT 支持组后，即使其名称没有直接出现在本地 Administrators 的成员列表中，也可能在新登录会话中获得本地管理能力。

### 建立实验关系

先由管理员移除 Task 4 中 helpdesk01 的直接本地管理员成员身份。然后在 SRV01 创建一个专用于实验的全局安全组：

```powershell
New-ADGroup -Name GG_FS01_Support -GroupScope Global -GroupCategory Security `
    -Path 'OU=Groups,DC=corp,DC=example,DC=com'
Add-ADGroupMember -Identity GG_FS01_Support -Members helpdesk01
Get-ADUser helpdesk01 -Properties memberOf | Select-Object -ExpandProperty memberOf
```

- `-GroupScope Global`：创建全局组。
- `-GroupCategory Security`：创建安全组。
- `-Members`：指定要添加的成员。
- `-ExpandProperty`：展开属性值，而非显示包含该属性的对象。

由管理员在 FS01 执行：

```powershell
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'CORP\GG_FS01_Support'
Get-LocalGroupMember -SID 'S-1-5-32-544'
```

让 helpdesk01 完整注销并重新登录 FS01，再比较 `whoami /groups` 的结果。此时本地组成员列表显示域支持组，而不是直接显示 helpdesk01，但新令牌应反映有效成员关系。UAC 仍然适用。

然后在 SRV01 移除 helpdesk01 的支持组成员身份：

```powershell
Remove-ADGroupMember -Identity GG_FS01_Support -Members helpdesk01 -Confirm:$false
```

`-Confirm:$false` 跳过确认提示，仅用于本实验中已明确授权的测试对象。比较已有进程令牌与完整注销后重新登录的令牌。目录修改不会直接重写已有进程的访问令牌。

### 练习

1. 画出 helpdesk01 到 FS01 本地 Administrators 的成员关系。
2. 为什么只检查本地组直接成员不足以判断某用户是否拥有管理能力？
3. 移除成员后，为什么已有进程与新登录会话可能出现不同结果？

## Task 7：受保护账户与 AdminSDHolder

管理员账户通常不应继承普通员工 OU 中的所有委派权限。例如，帮助台人员可以重置普通员工密码，但不应因此能够重置域管理员密码。

AD 使用 AdminSDHolder 和 SDProp 机制保护特定管理账户及组。AdminSDHolder 是位于域 System 容器中的对象，其安全描述符用于保护对象的权限模板。SDProp 在承担 PDC 模拟器角色的域控制器上周期性运行，默认间隔通常为 60 分钟。受保护对象的 ACL 继承会被禁用，并按照保护机制维护其安全描述符。

adminCount 是相关的目录属性，但它不是当前特权成员身份的可靠判据。账户离开受保护组后，adminCount 和禁用继承的状态可能仍然保留；新加入受保护组的账户也可能尚未经过周期处理。

### 只读观察

```powershell
Get-ADObject -Identity 'CN=AdminSDHolder,CN=System,DC=corp,DC=example,DC=com'
Get-ADUser -LDAPFilter '(adminCount=1)' -Properties adminCount |
    Select-Object SamAccountName,adminCount,DistinguishedName
```

- `Get-ADObject`：查询通用目录对象。
- `-LDAPFilter`：使用 LDAP 筛选表达式。
- `(adminCount=1)`：匹配属性值为 1 的用户对象，不代表查询了所有管理员。

在“Active Directory 用户和计算机”中启用“查看”→“高级功能”。查看预置管理员与 alice 的属性→“安全”→“高级”，比较继承状态。只读检查，不修改受保护对象 ACL。

如果 WinLab 没有 SDProp 定时机制，使用预置的历史保护账户展示 adminCount 与当前成员关系不一致的情况；明确标注为教学快照，不伪装成实际定时任务结果。

### 练习

1. 为什么普通 OU 委派不应自动影响受保护管理员账户？
2. adminCount=1 是否足以证明账户目前是域管理员？
3. adminCount 未设置是否足以证明账户没有高权限？

## Task 8：从安全评估角度识别特权关系

安全评估需要区分三类证据：目录中的组关系、目标计算机上的本地组配置，以及某次登录产生的有效令牌。单独一类证据不足以证明所有实际权限。

### 在普通域用户会话中查询

```powershell
$domain = Get-ADDomain
Get-ADGroupMember -Identity "$($domain.DomainSID.Value)-512"
Get-ADGroupMember -Identity "$($domain.DomainSID.Value)-512" -Recursive
```

- `-Recursive`：递归展开组成员，适合查看嵌套后的成员对象；它不保留完整的中间成员路径，也不是完整的有效权限计算器。

普通域用户在默认目录读取权限下通常可以查询许多组和成员信息，但不因此拥有修改权限。ActiveDirectory 模块及 AD Web Services 可用性是上述命令的前提；查询失败不应直接解释为组不存在。

学员需要结合前面实验结果填写下表：

| 证据 | 能证明什么 | 不能单独证明什么 |
|---|---|---|
| Domain Admins 成员列表 | 目录中该组的成员关系 | 任意目标上当前进程的实际权限 |
| FS01 本地 Administrators | FS01 的本地组配置 | WS01 或域控制器的管理权限 |
| whoami /groups | 当前进程令牌中的组及属性 | 其他登录会话的令牌状态 |
| adminCount=1 | 对象存在相关保护属性 | 当前一定属于特权组 |

### 综合练习

管理员交给你一份测试环境的权限清单：Alice 属于 Domain Users；Bob 属于一个普通全局组；helpdesk01 通过支持组获得 FS01 本地管理权限；另有一个 adminCount=1 但不再属于受保护组的历史账户。

请分别判断哪些证据需要从目录查询、哪些需要在 FS01 查询、哪些必须检查实际登录令牌。说明为什么不能将所有账户简单划分为“域管理员”和“普通用户”。

## 教师参考答案

| Task | 参考答案 |
|---|---|
| 1 | Builtin 是容器；组权限来自授权和系统行为；Domain Admins 默认位于 Users。 |
| 2 | 完整 SID 由实际域 SID 与 RID 512 组成；RID 不具有跨域唯一性；名称可能本地化或被修改。 |
| 3 | 三个 Domain Admins、一个 Enterprise Admins；Schema Admins 管理架构；通用作用域不代表管理权限。 |
| 4 | 本地成员关系由各计算机维护；UAC 过滤令牌可将管理员 SID 标为 deny-only；本地管理不自动授予目录写权限。 |
| 5 | GPO 创建不等于任意编辑或链接；特权与 ACL 是不同授权机制；远程登录还受用户权限分配、拒绝策略和服务配置约束。 |
| 6 | 用户→全局支持组→FS01 本地 Administrators；必须考虑嵌套；已有令牌是登录时生成的状态快照。 |
| 7 | 保护机制限制普通委派的影响；adminCount 可能残留或尚未设置，不能单独判定当前权限。 |
| 8 | 目录、目标本地配置和当前令牌分别取证；权限具有资源范围和会话范围。 |

## WinLab 开发者附录

### 状态模型

- 目录组：保存 objectGUID、SID、RID、DN、组作用域、组类别和直接成员关系。
- 本地组：以计算机标识和组 SID 联合定位；禁止将所有 S-1-5-32-544 对象合并为一个全局组。
- 令牌：保存账户 SID、组 SID 及属性、特权及启用状态、登录会话标识；区分过滤令牌和提升令牌。
- 授权：目录 ACL、目标本地授权、用户权限分配分别计算；不通过组名称字符串硬编码所有管理能力。
- 保护机制：保存 adminCount、ACL 继承标志、保护模板及上次处理状态；定时处理未实现时标记能力缺失。

### 自动判题与 E2E 验收

| Task | 判题依据 | 必须包含的反向验证 |
|---|---|---|
| 1–2 | 学员查询正确容器与组 SID | 改变组显示名称不改变 SID 查询结果 |
| 3 | 正确识别林根域组及作用域 | 普通通用组没有林管理能力 |
| 4 | FS01 本地授权与 WS01 隔离 | WS01 拒绝相同管理操作；目录组未变化 |
| 5 | 正确读取特权配置及令牌状态 | 未授予特权的普通账户不能凭名称获得特权 |
| 6 | 递归成员关系影响新登录令牌 | 移除成员后旧令牌不被原地改写，新令牌不再获得该组能力 |
| 7 | 区分保护属性与当前成员关系 | 历史 adminCount=1 不被判为当前域管理员 |
| 8 | 正确区分三类证据 | 只提供组名称或 adminCount 不得通过综合判题 |

判题应读取实际状态和授权结果，而非检查学员是否输入了预设命令。GUI 和 CLI 应共享底层数据。每个 Task 使用可重复的初始化条件，避免前序实验失败污染后续实验。

### 发布边界

本节核心实验仅依赖单域林。多域默认组分布作为概念教学，不要求创建真实子域。SDProp、UAC 双令牌、用户权限分配等能力若尚未实现，应明确标记对应实验未通过，不得返回预制成功结果。当前未核对 WinLab 仓库，以上是拟定的教学与验收契约。
