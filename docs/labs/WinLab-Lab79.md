# Lab 79 — FSMO 五大操作主机角色

## 实验介绍

AD 的普通目录更新采用多主复制，但部分操作需要唯一的协调者。FSMO 角色并不意味着只有一台 DC 能够处理登录或创建用户。本实验通过观察角色归属、独立 RID 池和角色转移理解这一点。

## 实验环境

- 域及林：corp.example.com，单域林。
- DC01、DC02：Windows Server 2019 行为模型，可写域控制器，均为 GC。
- PC01：域成员计算机，安装 RSAT 或提供等效模拟工具。
- 初始五个角色均由 DC01 持有；两台 DC 已完成复制。
- 使用独立实验快照；仅在模拟环境中进行故障实验。
- 下列输出均为预期结果，不是实机测试记录。

## Task 1 — 认识五大角色

打开服务器管理器，选择“工具”。观察 Active Directory 用户和计算机、Active Directory 域和信任关系等管理工具。

FSMO 角色分为林级与域级。每个林有一个架构主机和一个域命名主机，每个域有自己的另外三个角色。

| 角色 | 范围 | 职责 |
|---|---|---|
| Schema Master（架构主机） | 林 | 协调架构更新 |
| Domain Naming Master（域命名主机） | 林 | 协调林中域及相关目录分区的添加和删除 |
| RID Master（RID 主机） | 域 | 向可写 DC 分配 RID 池 |
| PDC Emulator（PDC 模拟器） | 域 | 密码更新协调、账户锁定、时间层级等 |
| Infrastructure Master（基础结构主机） | 域 | 维护跨域对象引用的信息 |

在本实验的单域林中，基础结构主机的跨域引用维护职责无法通过真实跨域对象展示；不要制造虚假的跨域实验。

知识验证：一个拥有三个域的林共有多少个 FSMO 角色实例？

## Task 2 — 查询角色持有者

打开“Active Directory 用户和计算机”，右键单击域节点，选择“操作主机”。观察 RID、PDC 和基础结构三个选项卡。

打开“Active Directory 域和信任关系”，右键单击控制台根节点，选择“操作主机”，查看域命名主机。架构主机可通过已安装并注册的 Active Directory 架构 MMC 管理单元查看。

在 PowerShell 中执行：

```powershell
Get-ADDomain | Select-Object RIDMaster,PDCEmulator,InfrastructureMaster
Get-ADForest | Select-Object SchemaMaster,DomainNamingMaster
netdom query fsmo
```

- `Get-ADDomain`：获取域对象及域级角色信息。
- `Get-ADForest`：获取林对象及林级角色信息。
- `Select-Object`：选择需要显示的属性。
- `netdom query fsmo`：查询当前域及其所属林的角色持有者。

记录五个角色的持有者。角色持有者是目录中的角色归属，并不等于当前客户端使用的 DC。

## Task 3 — RID 主机与安全主体 SID

在两台 DC 上分别创建独立测试用户：

```powershell
New-ADUser -Name rid-test01 -SamAccountName rid-test01 -Server DC01.corp.example.com
New-ADUser -Name rid-test02 -SamAccountName rid-test02 -Server DC02.corp.example.com
Get-ADUser rid-test01 -Server DC01.corp.example.com | Select-Object SID
Get-ADUser rid-test02 -Server DC02.corp.example.com | Select-Object SID
```

`-Server` 指定接受目录请求的服务器；`-SamAccountName` 指定账户登录名称。这里创建的是默认禁用的测试账户，无需设置密码。

比较 SID 的最后一个数字。两者的域 SID 部分相同，RID 不同。RID 主机分配的是 RID 池，而不是为每次用户创建实时分配一个 RID。

在 WinLab 的教学观察面板查看两台 DC 的 RID 池范围及剩余数量。该面板不是 Windows 原生界面。

知识验证：为什么 DC02 不持有 RID 主机角色，也能够创建用户？

## Task 4 — RID 主机离线

保存快照。确认 DC02 有剩余 RID，并在模拟拓扑中暂停 DC01。

在 DC02 上创建一个新的禁用测试用户，并读取 SID：

```powershell
New-ADUser -Name rid-offline -SamAccountName rid-offline -Server DC02.corp.example.com
Get-ADUser rid-offline -Server DC02.corp.example.com | Select-Object SID
```

预期：只要 DC02 仍有可用 RID，创建操作可以成功。

通过教学面板将实验 RID 池推进到耗尽状态，不需要批量创建大量真实账户。预期：无法取得新 RID 池时，需要分配新 SID 的对象创建失败；普通属性修改仍可执行。

恢复 DC01，等待或请求 RID 池补充，再次尝试创建。记录失败与恢复的状态。恢复实验快照。

## Task 5 — PDC 模拟器与域时间

在 PC01 执行：

```cmd
nltest /dsgetdc:corp.example.com /pdc
w32tm /query /source
w32tm /query /status
```

- `/pdc`：要求 DC Locator 定位 PDC 模拟器。
- `/query /source`：查看当前时间源。
- `/query /status`：查看 Windows 时间服务状态。

PDC 模拟器并不是所有客户端的直接时间源。域成员通常遵循域时间层级，林根域的 PDC 模拟器位于该层级顶部，通常配置可靠的外部时间源。

观察 PC01 当前时间源与 PDC 角色持有者是否一致。即使不一致，也不能直接判断为故障。

教师扩展：密码更改通常会优先通知 PDC；其他 DC 在密码验证失败时可能向 PDC 查询。该机制不是所有认证都必须经过 PDC。此节只要求概念理解，完整密码协调留待独立实验。

## Task 6 — 林级角色与基础结构主机

查询角色对应的目录对象：

```powershell
$r = Get-ADRootDSE
Get-ADObject -Identity $r.schemaNamingContext -Properties fSMORoleOwner
Get-ADObject -Identity "CN=Partitions,$($r.configurationNamingContext)" -Properties fSMORoleOwner
Get-ADObject -Identity "CN=Infrastructure,$($r.defaultNamingContext)" -Properties fSMORoleOwner
```

`fSMORoleOwner` 指向持有角色的 NTDS Settings 对象，而不是普通用户账户。记录返回的 DN，并与 Task 2 对照。

架构主机不可用不意味着普通用户无法创建；域命名主机不可用也不意味着现有域立即停止工作。本节不执行真实架构扩展或创建新域。

基础结构主机主要维护跨域引用。传统部署中需考虑其与 GC 的关系；单域林或所有 DC 均为 GC 等情况下，不存在传统的角色放置冲突。

## Task 7 — 正常转移 FSMO 角色

确保两台 DC 在线、复制正常，并使用具备相应权限的实验管理员账户。

在“Active Directory 用户和计算机”中先连接到 DC02，再打开域的“操作主机”对话框，选择 PDC 选项卡，确认当前持有者与目标服务器后执行更改。

也可在恢复初始快照后使用等效 PowerShell 操作：

```powershell
Move-ADDirectoryServerOperationMasterRole -Identity DC02 -OperationMasterRole PDCEmulator
Get-ADDomain -Server DC02.corp.example.com | Select-Object PDCEmulator
```

- `-Identity`：指定接收角色的域控制器。
- `-OperationMasterRole`：指定要转移的角色。

等待复制完成后分别查询两台 DC，确认角色归属收敛。检查其他四个角色没有变化。

正常转移与强制夺取不同。强制夺取仅用于原角色持有者无法恢复等灾难恢复场景；本实验只介绍概念，不执行强制夺取。

## Task 8 — 综合故障判断

根据下列独立场景填写故障报告，指出相关角色、受影响操作及不受影响的操作。

1. RID 主机离线，但 DC02 仍有 RID。
2. RID 主机离线且 DC02 RID 池耗尽。
3. 架构主机离线，管理员尝试扩展架构。
4. 域命名主机离线，现有域用户正常登录。
5. PDC 角色已转移，但客户端仍使用其他 DC 登录。

要求提供角色查询结果、实际操作结果（若模拟器支持）及解释。不能仅根据某个角色离线就断定整个域不可用。

## 教师参考答案

- Task 1：2 + 3 × 3 = 11 个角色实例。
- Task 3：DC02 从预先分配的 RID 池中取值，无需逐次联系 RID 主机。
- Task 4：有剩余 RID 时可创建安全主体；耗尽且无法补充时失败，普通属性更新不因此停止。
- Task 5：当前时间源不一定是 PDC，需结合域时间层级判断。
- Task 6：角色归属记录指向 NTDS Settings 对象；单域环境不能证明跨域引用维护行为。
- Task 7：只有 PDC 角色发生转移，其他角色保持原归属。
- Task 8：场景 1 创建可成功；场景 2 新 SID 分配受阻；场景 3 架构更新受阻；场景 4 普通登录不因域命名主机离线而停止；场景 5 正常，PDC 不垄断登录服务。

## 环境恢复

优先恢复独立实验快照。若保留环境，确保两台 DC 在线并复制正常，将 PDC 正常转回 DC01，删除本节创建的测试账户，核对五个角色及复制状态。不要将已分配 RID 回退或重新用于其他安全主体。

## WinLab 底层验收要求

1. 林级与域级角色归属分别存储，单域林具有五个角色实例。
2. 角色归属关联真实模拟 NTDS Settings 对象。
3. GUI、PowerShell、netdom 查询使用统一角色数据。
4. 两台 DC 拥有独立且不重叠的 RID 池。
5. 创建安全主体时分配唯一 SID；失败操作不产生半成品对象。
6. RID 主机离线不阻止已有 RID 池的使用。
7. RID 池耗尽且无法补充时返回明确失败，普通属性修改仍可执行。
8. 恢复连接后可补充 RID 池，已分配 RID 不被重用。
9. DC Locator 的 PDC 查询与角色归属一致。
10. 正常角色转移验证授权、目标 DC 和源角色可用性。
11. 转移仅改变指定角色，角色归属通过复制收敛。
12. 无权限操作不得改变持久化状态。
13. 模拟时间源、RID 池面板与故障开关明确标记为教学辅助功能。
14. 未实现的架构更新、跨域引用、时间同步协议及强制夺取不得伪造成功结果。

本教案是目标行为设计，尚未核对当前 WinLab 源码、CI 或 Windows Server 2019 实机结果。完整 DRS RPC、跨域基础结构维护、真实时间同步与灾难恢复不属于本节最低验收范围。
