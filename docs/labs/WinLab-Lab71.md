# Lab 71 — AdminSDHolder、SDProp 与受保护账户

## 实验介绍

帮助台可以管理 Employees OU 中的普通员工账户，但同一个 OU 中也可能存在特权账户。OU 的位置并不能完整说明一个账户的安全边界。本实验研究 AD 如何保护这些对象，以及如何识别保护机制留下的历史状态。

建议用时：50–70 分钟。前置知识：Lab 68–70 的安全描述符、ACE、继承与委派。

## 实验环境

使用独立快照，以下名称为教学设计，不要求继承上一节的修改状态。

| 对象 | 用途 |
|---|---|
| corp.example.com | 实验域 |
| DC01 | 持有 PDC Emulator 角色的域控制器 |
| Employees OU | 普通员工所在 OU |
| alice | 普通账户 |
| lab-admin | 专用特权测试账户，不用于日常登录 |
| GG-Helpdesk | 已获 Employees OU 用户 description 写入权限的安全组 |
| helpdesk01 | 帮助台测试账户 |

由实验初始化器预置 lab-admin 的受保护组成员关系。学员不需要修改生产特权组。所有操作仅在模拟域中进行。

## Task 1 — 观察普通对象的继承权限

打开“Active Directory 用户和计算机”（dsa.msc），在“查看”菜单启用“高级功能”。进入 Employees OU，打开 alice 的属性，选择“安全”→“高级”。

查看所有者、权限条目、继承来源以及适用范围。若按钮显示“禁用继承”，说明当前继承已启用；若显示“启用继承”，则当前继承已禁用。

在 PowerShell 中查看相同信息：

```powershell
Import-Module ActiveDirectory
$alice = Get-ADUser alice
$acl = Get-Acl -Path ("AD:" + $alice.DistinguishedName)
$acl | Select-Object Owner, AreAccessRulesProtected
$acl.Access | Select-Object IdentityReference, ActiveDirectoryRights, IsInherited
```

- `DistinguishedName`：对象在目录中的完整名称。
- `AreAccessRulesProtected`：DACL 是否受到保护，即是否阻止自动继承。
- `IsInherited`：当前 ACE 是否由父对象继承。

预期：alice 的 DACL 允许继承，帮助台授权条目来自 Employees OU。

知识验证：DACL 受到保护是否意味着所有用户都无法修改对象？不是，它表示继承状态，而非拒绝所有访问。

## Task 2 — 认识受保护对象

打开 lab-admin 的属性，查看“隶属于”选项卡。对比 alice 的组成员关系。

```powershell
Get-ADUser lab-admin -Properties memberOf,adminCount |
    Select-Object SamAccountName,memberOf,adminCount
```

`memberOf` 显示直接组成员关系，不应将其当作完整的传递成员关系；它也不包含主组关系。

Domain Admins、Enterprise Admins、Administrators 等特定组及符合保护条件的成员属于受保护对象。嵌套组成员关系也可能影响保护范围。具体集合受 Windows Server 版本及配置影响，并不是所有名字包含 Admin 的组都会受到保护。

知识验证：一个普通用户位于 Domain Controllers OU 是否足以证明其受到 AdminSDHolder 保护？不能，OU 位置不是该机制的判定依据。

## Task 3 — 找到 AdminSDHolder

在“Active Directory 用户和计算机”中展开域下的 System 容器，找到 AdminSDHolder 对象，打开高级安全设置。仅查看，不修改权限。

```powershell
$domain = Get-ADDomain
$holder = 'CN=AdminSDHolder,CN=System,' + $domain.DistinguishedName
Get-ADObject -Identity $holder
Get-Acl -Path ('AD:' + $holder) | Select-Object Owner,AreAccessRulesProtected
```

AdminSDHolder 是域内用于保护特定对象的安全描述符模板对象。它不是一个安全组，也不是一个可以登录的用户。

每个域拥有自己的 AdminSDHolder。不要将它理解为整个林共用的一张权限表。

知识验证：为什么普通 OU 上的委派不能直接改变 AdminSDHolder 的权限？因为它是另一个目录对象，具有独立的安全描述符和访问检查。

## Task 4 — 观察 SDProp 的周期性保护

SDProp 在此处指由持有 PDC Emulator 角色的域控制器执行的受保护对象安全描述符维护过程。默认通常约每 60 分钟运行一次，并非每次登录时执行。

```powershell
Get-ADDomain | Select-Object DNSRoot,PDCEmulator
```

在 WinLab 教学面板记录当前模拟时间、lab-admin 的 DACL 继承状态和 adminCount。使用教学面板推进模拟时钟至下一次保护周期，再重新读取对象。

```powershell
$u = Get-ADUser lab-admin -Properties adminCount
Get-Acl -Path ('AD:' + $u.DistinguishedName) |
    Select-Object Owner,AreAccessRulesProtected
$u | Select-Object SamAccountName,adminCount
```

预期：保护周期完成后，符合保护条件的账户 DACL 按模板维护，自动继承被禁用，adminCount 通常为 1。

注意：推进模拟时间是 WinLab 教学功能，不是 Windows 原生命令。真实域中的目录复制和执行周期可能导致不同 DC 上的观察时间不同。

## Task 5 — 比较普通账户与受保护账户

以 helpdesk01 身份打开两个账户的属性，尝试修改 description 为无敏感含义的实验备注。先确认当前身份：

```powershell
whoami
whoami /groups
```

在同一身份下分别测试 alice 与 lab-admin 的 description 写入。不要进行密码重置或特权组修改。

| 对象 | 预期结果 |
|---|---|
| alice | 成功，来自 OU 的委派仍有效 |
| lab-admin | 拒绝，实验模板不包含该帮助台授权 |

上述结果以没有其他显式授权为前提。受保护账户并非绝对不可管理；具有相应有效权限的主体仍可以执行操作。

重新读取两个对象的 description，确认失败操作没有改变持久化状态。

## Task 6 — 理解 adminCount 的局限

```powershell
Get-ADUser -LDAPFilter '(adminCount=1)' -Properties adminCount |
    Select-Object SamAccountName,adminCount,DistinguishedName
```

- `-LDAPFilter` 使用 LDAP 筛选表达式。
- `(adminCount=1)` 匹配该属性等于 1 的对象。
- `-Properties` 请求默认属性集合之外的属性。

该查询适合发现需要进一步检查的账户，但不能单独证明账户当前具有特权，也不能保证发现所有刚加入受保护组的账户。

对照组成员关系、DACL 继承状态与保护周期，记录三类证据。不要将 adminCount 当作授权开关。

## Task 7 — 观察退出保护范围后的历史状态

使用教师预置的第二个快照：lab-admin 已不再满足任何受保护组成员条件，但曾经经过保护周期。

重复 Task 2 和 Task 4 的只读检查。预期：adminCount 可能仍为 1，DACL 继承仍可能禁用。退出受保护组不会自动恢复原来的普通对象权限。

在报告中说明为什么帮助台权限可能仍未恢复。恢复前必须由授权管理员确认传递成员关系、历史显式 ACE 和预期委派范围。清理 adminCount 与恢复继承是不同的操作，不能相互替代。

## Task 8 — 综合审计练习

教师提供三个只读对象快照：普通账户、当前受保护账户、历史受保护账户。学员填写下表，不允许仅凭单个属性下结论。

| 账户 | 当前保护条件 | adminCount | DACL 继承 | 结论与依据 |
|---|---|---|---|---|
| A | 待查 | 待查 | 待查 | 待填 |
| B | 待查 | 待查 | 待查 | 待填 |
| C | 待查 | 待查 | 待查 | 待填 |

提交对象 DN、直接及传递成员关系的证据、继承状态和观察时间。若证据不足，明确写出尚不能判断的原因。

## 教师参考答案

- A：普通账户，未满足保护条件，adminCount 可未设置，继承通常启用。
- B：当前受保护账户，保护周期完成后通常 adminCount=1，继承禁用。
- C：历史受保护账户，已退出保护范围，但可能保留 adminCount=1 与禁用继承状态。
- adminCount 不是访问令牌中的权限，也不是保护机制的唯一判定条件。
- OU 委派是否生效取决于最终有效权限，而非 OU 名称。

## 环境恢复

恢复实验初始快照，清除本节测试备注和模拟时钟变化。不得将实验中的特权账户或模板修改带入其他 Lab。

## WinLab 底层实现与验收

以下为设计要求，尚未核对仓库实现或 CI。

1. 每域存在独立 AdminSDHolder 目录对象及安全描述符。
2. 支持读取 PDC Emulator 角色归属。
3. 根据版本配置及直接、传递成员关系计算受保护集合，而非根据账户名称判断。
4. 使用可控模拟时钟触发保护周期；登录不能替代周期执行。
5. 保护周期维护目标 DACL、继承保护状态及 adminCount，所有者等字段的行为须按目标版本验证，不盲目复制整个描述符。
6. 普通对象保持原有继承行为，不被保护周期误修改。
7. 退出保护集合不自动清除历史 adminCount 或恢复继承。
8. adminCount 的单独变化不得直接授予或撤销访问权限。
9. GUI、PowerShell 和 LDAP 查询使用同一目录状态。
10. 帮助台的属性写入经过统一访问检查，拒绝时无持久化副作用。
11. 重复运行保护周期具有幂等性，快照恢复包含时钟和目录状态。
12. 教学面板明确标注模拟功能，输出不得冒充真实 Windows 实测记录。

## 延伸阅读

Microsoft Learn：Appendix C: Protected Accounts and Groups in Active Directory；MS-ADTS 中有关受保护对象及安全描述符的规范。本文未进行目标版本实机核验。
