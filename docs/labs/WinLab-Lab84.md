# Lab 84 — 多域环境中的 AGUDLP 权限管理

## 实验背景

总部和研发子域都有财务人员，需要读取总部文件服务器上的财务报表。管理员不应逐个维护文件 ACL，而应将人员归入业务角色，再将角色映射到资源权限。本实验使用 AGUDLP 完成这一过程。

## 实验环境

独立快照；同林双域，双向传递信任正常，DNS、GC、Kerberos 正常。

| 对象 | 配置 |
|---|---|
| CORP | corp.example.com，DC01，GC |
| DEV | dev.corp.example.com，DC02，GC |
| FS01 | CORP 成员服务器，FS01.corp.example.com |
| CORP\\alice | 总部财务人员 |
| DEV\\bob | 研发域财务人员 |
| DEV\\carol | 非财务人员，负向对照 |
| Finance | FS01 上的测试共享，D:\\Shares\\Finance |

三名用户均为普通用户。共享允许 Authenticated Users 读取，NTFS 保留 SYSTEM 和管理员完全控制，不允许普通用户通过其他 ACE 读取。教师预建两域的 Groups OU 和 report.txt。操作管理员与测试用户分离。

## Task 1 — 认识组作用域

打开“服务器管理器 → 工具 → Active Directory 用户和计算机”（dsa.msc）。分别连接两个域，查看安全组属性中的组作用域和组类型。

| 作用域 | 可包含的常见成员 | 可授予权限的位置 |
|---|---|---|
| 全局组 Global | 本域账户、本域全局组 | 本域及信任允许的其他域 |
| 通用组 Universal | 同林各域账户、全局组、通用组 | 本林及信任允许的其他林 |
| 域本地组 Domain Local | 受信任域账户、全局组、通用组，以及本域域本地组 | 本域资源 |

安全组可用于 ACL；通讯组不能用于常规安全授权。组作用域不等于组类型。

在管理终端执行：

```powershell
Get-ADGroup -Filter * -Server dc01.corp.example.com |
    Select-Object Name,GroupScope,GroupCategory
```

- `-Filter *`：查询所有组。
- `-Server`：指定查询的目录服务器。
- `Select-Object`：只显示需要观察的属性。

问题：能否把 DEV 的用户直接加入 CORP 的全局组？为什么？

## Task 2 — 建立账户与全局组（A → G）

在 CORP 的 Groups OU 新建安全组 GG-CORP-Finance，作用域为全局；添加 alice。在 DEV 建立 GG-DEV-Finance，添加 bob，不添加 carol。

对应 PowerShell 操作（使用具备对应域管理权限的会话）：

```powershell
New-ADGroup -Name GG-CORP-Finance -GroupScope Global -GroupCategory Security -Path 'OU=Groups,DC=corp,DC=example,DC=com' -Server dc01.corp.example.com
Add-ADGroupMember -Identity GG-CORP-Finance -Members alice -Server dc01.corp.example.com
New-ADGroup -Name GG-DEV-Finance -GroupScope Global -GroupCategory Security -Path 'OU=Groups,DC=dev,DC=corp,DC=example,DC=com' -Server dc02.dev.corp.example.com
Add-ADGroupMember -Identity GG-DEV-Finance -Members bob -Server dc02.dev.corp.example.com
```

- `-GroupScope`：组作用域。
- `-GroupCategory`：安全组或通讯组。
- `-Path`：新对象所在容器的 DN。
- `-Identity`：目标组标识。
- `-Members`：待加入的主体。

打开全局组的“成员”选项卡确认结果。尝试通过对象选择器把另一域的普通账户加入全局组；记录界面限制或服务端拒绝，不要求固定错误文字。

## Task 3 — 聚合跨域业务角色（G → U）

在 CORP 建立通用安全组 UG-Finance，将两个全局组加入其中。图形化工具中通过“成员 → 添加 → 位置”选择相应域，并检查名称。

```powershell
$corp = 'dc01.corp.example.com'
$dev = 'dc02.dev.corp.example.com'
New-ADGroup -Name UG-Finance -GroupScope Universal -GroupCategory Security -Path 'OU=Groups,DC=corp,DC=example,DC=com' -Server $corp
$g1 = Get-ADGroup GG-CORP-Finance -Server $corp
$g2 = Get-ADGroup GG-DEV-Finance -Server $dev
Add-ADGroupMember -Identity UG-Finance -Members $g1,$g2 -Server $corp
Get-ADGroupMember UG-Finance -Server $corp
```

`Get-ADGroupMember` 默认查看直接成员。使用 `-Recursive` 可观察递归展开后的成员，但不应把它的输出直接当成某次登录的访问令牌。

预期：通用组直接包含两个全局组，递归成员包含 alice 和 bob，不包含 carol。等待相关目录与 GC 数据收敛。

## Task 4 — 将业务角色映射到资源组（U → DL）

在 CORP 新建域本地安全组 DL-FS01-Finance-Read，将 UG-Finance 加入其中。

```powershell
New-ADGroup -Name DL-FS01-Finance-Read -GroupScope DomainLocal -GroupCategory Security -Path 'OU=Groups,DC=corp,DC=example,DC=com' -Server $corp
Add-ADGroupMember -Identity DL-FS01-Finance-Read -Members UG-Finance -Server $corp
Get-ADGroupMember DL-FS01-Finance-Read -Server $corp
```

业务角色 UG-Finance 不描述具体服务器权限；资源组 DL-FS01-Finance-Read 则明确对应服务器、目录和访问级别。域本地组不是成员服务器的本地 SAM 组。

## Task 5 — 配置资源权限（DL → P）

在 FS01 打开文件夹属性 → 安全 → 编辑 → 添加，选择 CORP 域，添加 DL-FS01-Finance-Read，授予读取和执行权限。确认继承范围包含文件。

也可在 FS01 的管理终端执行：

```cmd
icacls D:\Shares\Finance /grant "CORP\DL-FS01-Finance-Read:(OI)(CI)RX"
icacls D:\Shares\Finance
```

- `/grant`：增加指定主体的允许 ACE。
- `(OI)`：文件继承。
- `(CI)`：子目录继承。
- `RX`：读取和执行。

不使用 `/reset` 或清除整个 ACL。检查共享权限与 NTFS 权限，两层均需允许目标访问。

## Task 6 — 验证跨域授权

分别使用 alice、bob、carol 的独立登录会话。每次使用新的 SMB 会话，避免复用其他账户连接。

```cmd
whoami /user
whoami /groups
klist get cifs/FS01.corp.example.com
klist
type \\FS01.corp.example.com\Finance\report.txt
```

`whoami /user` 显示当前用户 SID；`/groups` 显示当前本地访问令牌的组；`klist get` 请求指定 SPN 的服务票据。`type` 读取测试文件。

| 用户 | 预期读取 | 原因 |
|---|---|---|
| alice | 成功 | CORP 全局组 → 通用组 → CORP 域本地组 |
| bob | 成功 | DEV 全局组 → 通用组 → CORP 域本地组 |
| carol | 拒绝 | 不属于授权链 |

在 WinLab 服务端令牌观察器中检查 FS01 网络登录令牌，确认授权 SID 与 ACL 中的 SID 匹配。客户端 whoami 输出不能代替服务端令牌证据。三人均可能成功获得服务票据，资源授权仍可不同。

## Task 7 — 观察权限变更与令牌生命周期

管理员从 DEV 全局组移除 bob：

```powershell
Remove-ADGroupMember -Identity GG-DEV-Finance -Members bob -Server $dev
Get-ADGroupMember GG-DEV-Finance -Server $dev
```

`Remove-ADGroupMember` 移除成员关系；确认提示后继续。等待复制完成。

先观察原有会话，再注销并重新登录，建立新的 SMB 会话并重复读取测试。已有令牌或会话可能保留旧权限；新身份验证应反映已收敛的成员关系。`klist purge` 仅清除当前登录会话的票据缓存，不会重建现有进程令牌，也不会自动关闭所有 SMB 会话。

最后将 bob 加回全局组，完成相同的刷新和验证。文件 ACL 不需要修改。

## Task 8 — 综合排查与知识验证

教师从以下情况中选择一种作为故障：bob 未加入全局组；全局组未加入通用组；通用组未加入资源组；NTFS ACE 缺失；共享权限不允许；旧会话尚未刷新。

学员按身份 → 组成员关系 → 复制状态 → 票据 → 服务端令牌 → 共享及 NTFS ACL 的顺序排查。每一步记录观察证据，不以重新授予所有人权限作为修复。

提交：两域组成员关系、资源 ACL、三个账户访问结果、故障根因及修复后验证。

## 教师参考答案

1. 全局组只能包含本域账户和本域全局组，不能直接加入其他域账户。
2. 通用组用于聚合同林多个域的业务角色；并非所有跨域授权都必须使用通用组。
3. 域本地组用于本域资源授权，不能与 FS01 本地 SAM 组混淆。
4. GC 参与通用组成员关系查询；通用组成员关系变化涉及 GC 复制。将人员变更限制在全局组有助于减少通用组直接成员变动。
5. bob 获得服务票据不代表拥有文件读取权限。
6. 删除组成员不会立即撤销所有已存在的票据、令牌或打开的文件句柄。
7. AGUDLP 适用于同林多域场景；跨林时不能直接把外林全局组加入本林通用组，可在信任允许的条件下使用资源域域本地组承接外林主体。

## 环境恢复

关闭测试 SMB 会话，注销测试用户，恢复实验快照。若采用手动恢复，仅删除本实验创建的组和 ACE，恢复 bob 的初始成员关系及原始共享配置，不影响其他目录对象。

## WinLab 底层验收要求

- [ ] 两域拥有独立 SID 和命名上下文。
- [ ] 安全组保存真实 groupType 语义及成员链接。
- [ ] 服务端拒绝违反组作用域限制的成员写入。
- [ ] 支持跨域对象选择与 SID/DN 解析。
- [ ] 通用组成员关系可通过 GC 模型查询并反映复制延迟。
- [ ] 递归成员展开具有循环防护。
- [ ] 组查询与登录令牌快照分别建模。
- [ ] 跨域身份验证保留原始用户 SID。
- [ ] 资源域域本地组参与服务端授权令牌构建。
- [ ] ACL 按 SID 而非显示名称执行访问检查。
- [ ] 共享权限与 NTFS 权限独立生效。
- [ ] 成员变更不直接改写既有令牌和会话。
- [ ] 三名用户正负向访问结果可重复验证。
- [ ] 图形化工具与命令读取同一目录状态。

本教案为目标行为设计，未核对当前 WinLab 源码、CI 或真实 Windows Server 2019 输出。服务端令牌观察器是拟议的模拟教学功能，不是 Windows 原生命令。
