# Lab 24：Windows 身份模拟（Impersonation）

> 验收说明：各 task 以实际操作证据（查询、访问结果、事件、状态改变）验收；文中练习/思考及完成条件中的解释部分为自查，不提交报告、不计验收。

## 实验介绍

假设公司有一个文档服务。Alice 可以阅读财务报告，Bob 不可以。服务进程自身却可以阅读这份报告。如果服务收到任何请求都使用自己的身份打开文件，Bob 也可能获得报告。服务需要一种机制，使系统能够按照请求者的安全上下文检查访问权限。这就是本课要学习的身份模拟。

身份模拟不是修改账户，也不是把整个服务进程变成另一个用户。Windows 允许线程持有模拟令牌，在适用的操作中使用该令牌作为有效安全上下文。

预计用时：120–150 分钟。前置课程：Lab 13–16、20–23。

## 实验环境

- WS01：Windows 11 Pro，工作组，64 位 Windows PowerShell 5.1。桌面主体 labadmin 为本地管理员，alice、bob 为普通用户，DocService 为专用普通服务账户，凭据见实验凭据面板。
- `C:\WinLab-Impersonation\report.txt`：无敏感内容的教学文件。预置 DACL 允许 alice 和 DocService 读取，不允许 bob 读取；管理员及 SYSTEM 保留维护权限。文件系统成功与失败审计及报告 SACL 已预置。
- WinLabDocService、Impersonation Inspector（`impersonation-inspector`）是 WinLab 教学组件，不是 Windows 自带程序。只提供固定报告读取、身份观察和恢复操作，不提供任意命令执行、外部连接或凭据导出。
- 所有输出均为教学预期示例，SID、PID、LUID 以实际环境为准。

## Task 1：服务为什么需要代表客户端访问文件

先回顾 Lab 16：系统执行访问检查时，需要调用者的有效令牌、目标对象安全描述符以及请求的访问权。服务收到客户端的用户名，并不意味着系统会自动使用这个用户的令牌。

在管理员 PowerShell 中查看实验文件：

```powershell
icacls 'C:\WinLab-Impersonation\report.txt'
Get-Acl -LiteralPath 'C:\WinLab-Impersonation\report.txt' | Format-List Owner,AccessToString
```

- `icacls`：显示文件 DACL；此处不带修改参数。
- `-LiteralPath`：按字面路径定位对象，不解释通配符。
- `Format-List`：按属性逐项展示结果，不改变对象。

在 Alice 与 Bob 各自的教学终端执行：

```powershell
whoami /user
Get-Content -LiteralPath 'C:\WinLab-Impersonation\report.txt'
```

`/user` 显示当前命令安全主体的 SID；`Get-Content` 尝试读取文件内容。预期 Alice 成功，Bob 被拒绝。不要为了让 Bob 通过而修改文件权限。

打开 Impersonation Inspector（`impersonation-inspector`），分别提交 Alice 和 Bob 的固定报告请求。先选择“使用服务自身身份”模式。两次请求均可能成功，因为文件访问检查使用 DocService 的令牌。这不是 Bob 的 DACL 被修改，而是服务没有以 Bob 的身份访问文件。

再选择“代表已验证客户端访问”模式。预期 Alice 成功、Bob 被拒绝。记录两种模式中的实际有效 SID。

**思考（自查，不计验收）：** 如果服务只是把客户端传来的用户名写入日志，但访问文件仍使用服务账户，日志中的名字能证明访问检查使用了客户端身份吗？不能，必须观察实际安全上下文。

## Task 2：进程令牌与线程令牌

打开「任务管理器 → 详细信息」，右键列标题，选择「选择列」，启用用户名和 PID（具体列名称随系统语言版本变化）。找到教学服务进程。也可以使用：

```powershell
Get-CimInstance -ClassName Win32_Service -Filter "Name='WinLabDocService'" |
    Select-Object Name,StartName,State,ProcessId
```

- `-ClassName`：指定 CIM 类。
- `-Filter`：在提供程序侧按 WQL 条件筛选。
- `StartName`：服务配置的启动账户，不等于每个线程此刻的有效身份。
- `ProcessId`：服务运行时关联的进程标识；停止时可能为 0。

在 Impersonation Inspector 中选择该进程，查看 Primary Token，再展开两个工作线程。

| 对象 | 预期身份 | 令牌类型 |
|---|---|---|
| 服务进程 | DocService | Primary |
| 工作线程 A（处理 Alice 请求） | Alice | Impersonation |
| 工作线程 B（空闲） | 无独立线程令牌 | 使用进程令牌作为默认上下文 |

Primary Token 描述进程的主要安全上下文。线程可以附加 Impersonation Token；对使用线程有效令牌的访问检查而言，它优先于进程令牌。不是所有 API 都遵循同一种身份选择规则，具体应查看 API 契约。

`whoami` 是独立命令进程，不能用它证明另一个服务线程当前正在模拟谁。观察器应直接展示目标线程的令牌，而不是启动一个子进程替代观察。

完成条件：指出进程 PID、两个线程 ID、进程用户 SID 与线程有效用户 SID，并解释为什么任务管理器中的用户名没有随请求变化。

## Task 3：从请求到恢复身份

使用 Impersonation Inspector：先试未认证用户名请求（只有用户名、没有已认证上下文，不能换令牌），再单步执行 Alice 的固定报告请求。本 task 必须重新执行，Task 1 的请求不计。

1. 接收请求：服务尚未获得可信客户端身份，不能相信请求正文中的用户名。
2. 身份验证：由教学认证组件确认客户端安全上下文。
3. 附加模拟令牌：工作线程进入 Alice 的模拟上下文。
4. 打开报告：按 Alice 的有效安全上下文执行访问检查。
5. 关闭文件句柄并恢复身份：线程不再持有模拟令牌。

观察器预期轨迹：

| 阶段 | 进程 SID | 线程有效 SID |
|---|---|---|
| 等待请求 | DocService | DocService |
| 模拟期间 | DocService | Alice |
| 恢复之后 | DocService | DocService |

再执行 Bob 的请求。即使文件打开失败，也必须恢复身份。异常处理不能跳过清理步骤，否则线程池下一次处理请求时可能沿用错误的身份。

认识 API（只理解契约，不编写程序）：

- `ImpersonateLoggedOnUser`：在满足调用条件时，让调用线程模拟指定令牌所代表的安全上下文；不是身份验证 API。
- `RevertToSelf`：终止调用线程的模拟。调用失败时不能假定已经恢复；服务应停止继续使用不确定的安全上下文。
- `OpenThreadToken`：打开线程令牌，受请求的令牌访问权等条件约束；无令牌时可能返回 ERROR_NO_TOKEN。
- `OpenProcessToken`：打开进程主令牌，不是查询任意线程当前模拟身份的替代品。

完成条件：成功与失败请求均出现恢复记录，后续空闲线程有效身份为 DocService。

## Task 4：四种身份模拟级别

模拟令牌不一定允许线程以客户端身份访问资源。它还具有 SECURITY_IMPERSONATION_LEVEL 属性。

| 级别 | 数值 | 含义 |
|---|---:|---|
| SecurityAnonymous | 0 | 服务不能据此获得正常客户端身份信息 |
| SecurityIdentification | 1 | 可识别客户端并进行适用的身份或授权判断，但不能作为客户端执行普通资源访问 |
| SecurityImpersonation | 2 | 可在本机代表客户端执行适用操作 |
| SecurityDelegation | 3 | 在认证协议和策略允许时可代表客户端访问远程资源 |

在 Impersonation Inspector 中选择四种预置的已认证教学上下文，分别尝试“显示身份”“以客户端身份读取本地报告”“检查远程委派条件”。远程步骤只展示条件判断，不建立真实网络连接。

预期：Identification 可以用于识别 Alice，却不足以让线程以 Alice 的身份执行普通文件访问；Impersonation 允许适用的本地操作，但不能据此保证第二跳访问；Delegation 也不是远程访问成功的保证，仍需要适用协议、凭据、策略与目标授权。

注意：不能把级别数字理解成管理员等级。普通用户的 Delegation 令牌不会因此获得管理员的 DACL 权限。模拟级别也不能通过简单修改显示字段任意提升。

完成条件：解释 Identification 与 Impersonation 的区别，以及为什么 Delegation 不等于任意网络访问。

## Task 5：SeImpersonatePrivilege 与 SeAssignPrimaryTokenPrivilege

打开「本地安全策略 → 本地策略 → 用户权限分配」。观察“身份验证后模拟客户端”与“替换进程级令牌”两项策略（中文名称可能随版本略有变化）。不修改系统策略。注意 SeImpersonatePrivilege 的分配包含 SERVICE（S-1-5-6）：DocService 是服务账户，其令牌带 SERVICE SID，因此获得该特权；普通 Users 组不在分配中。SeAssignPrimaryTokenPrivilege 的分配不含 SERVICE。

在自己的终端执行：

```powershell
whoami /priv
```

`/priv` 显示当前命令令牌中的特权及状态。未列出、已禁用、已启用是不同状态；此输出不能证明服务令牌具有相同特权。

| 特权 | 主要用途 |
|---|---|
| SeImpersonatePrivilege | 在适用条件下模拟已认证客户端 |
| SeAssignPrimaryTokenPrivilege | 在适用条件下为进程分配主令牌 |
| SeIncreaseQuotaPrivilege | 某些进程创建操作涉及的配额调整 |

模拟调用是否成功还取决于令牌来源、级别、访问权以及 API 的其他条件。Windows 对某些模拟场景存在例外，例如使用显式凭据创建的令牌或相同身份等；不能把 SeImpersonatePrivilege 描述为所有模拟操作的绝对前提。

本课不提供获取其他进程令牌、诱导高权限客户端认证或提升权限的操作步骤。安全评估时，发现某个特权仅表示需要调查其用途、实际状态及信任边界，不等于已获得更高权限。

完成条件：解释两个特权为什么不能互相替代，并指出登录权利与令牌特权的区别。

## Task 6：令牌复制、类型与访问权

在 Impersonation Inspector 中查看一个预置的 Alice 模拟令牌和它的教学副本。记录 User SID、AuthenticationId、TokenId、TokenType、ImpersonationLevel。

`DuplicateTokenEx` 可以在满足源令牌访问权及其他条件时创建主令牌或模拟令牌。复制不等于重新验证密码，也不意味着获得更高权限。源句柄需要 TOKEN_DUPLICATE；目标句柄请求的访问权仍受相关安全检查约束。

| 字段 | 预期比较 |
|---|---|
| User SID | 保持相同 |
| AuthenticationId | 通常保持关联原登录会话 |
| TokenId | 新令牌具有自己的标识 |
| TokenType | 取决于合法复制请求 |
| ImpersonationLevel | 对模拟令牌有意义，不能任意越过来源限制 |

令牌对象的访问权与令牌内的用户权限不是一回事。TOKEN_QUERY 允许查询适用令牌信息，不代表允许复制、调整或模拟该令牌。

`CreateProcessAsUser` 等进程创建接口需要适用的主令牌及其他条件；线程模拟成功不代表新建进程自动使用模拟身份。普通 CreateProcess 通常使用调用进程的主令牌。

完成条件：从观察结果判断哪些字段标识账户、登录会话和令牌实例，并解释为什么复制令牌不是一次新登录。

## Task 7：使用日志调查服务代表谁访问了资源

回顾 Lab 17。实验预置报告文件的适用审计 ACE 和文件系统成功、失败审计策略。先记录当前时间，再执行一次 Alice 成功请求与一次 Bob 失败请求。

在管理员 PowerShell 查询：

```powershell
$start = (Get-Date).AddMinutes(-10)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4663; StartTime=$start} |
    ForEach-Object {
        $event = $_
        $data = @{}
        ([xml]$event.ToXml()).Event.EventData.Data | ForEach-Object {
            $data[$_.Name] = $_.'#text'
        }
        if ($data.ObjectName -eq 'C:\WinLab-Impersonation\report.txt') {
            [pscustomobject]@{
                Time = $event.TimeCreated
                Id = $event.Id
                User = $data.SubjectUserName
                LogonId = $data.SubjectLogonId
                Process = $data.ProcessName
                Mask = $data.AccessMask
            }
        }
    }
```

- `-FilterHashtable`：按日志名、事件编号和起始时间过滤。
- `ToXml()`：读取结构化事件字段，避免依赖显示语言。
- `SubjectUserName`：事件记录的主体名称。
- `SubjectLogonId`：用于关联本机登录会话。
- `ProcessName`：执行操作的进程映像路径，不一定与主体用户名对应。
- `AccessMask`：请求或使用的访问位，具体语义取决于事件类型。

教学预期：Alice 的成功文件读取可产生 4663；Bob 的失败打开可产生失败 4656。实际数量取决于操作、审计策略和 SACL。不要期待失败 4663，也不要假定每次模拟都产生一次新的 4624。

将事件与观察器中的请求 ID、时间和有效令牌关联。请求 ID 属于教学服务日志，不是 Windows 安全事件的原生字段。

完成条件：说明为什么同一个服务进程可以在文件访问审计中对应不同主体，以及缺少日志时应检查哪些审计前提。

## Task 8：独立调查——线程池中的身份混淆

Impersonation Inspector 提供三段预置轨迹，学员不修改真实服务。

A：Alice 请求，线程模拟 Alice，读取成功，恢复 DocService。

B：Bob 请求，线程模拟 Bob，读取失败，恢复 DocService。

C：Bob 请求，线程开始时仍显示 Alice 的模拟令牌；读取阶段尚未执行，观察器阻止继续。

请判断哪一段存在安全上下文管理问题，并说明为什么仅凭服务进程的用户名无法发现它。提出正确的生命周期要求：每次请求必须建立可信上下文，模拟范围应明确，成功或失败均应清理，恢复失败时停止继续处理。

进一步判断：如果 Alice 在模拟期间打开了报告句柄，恢复身份后是否意味着句柄自动失效？通常不会。句柄授权与后续操作的具体检查规则应分别分析。因此教学服务应在适当范围内关闭资源，不把已授权句柄随意交给其他请求。

## Task 9：结课与恢复

在 Impersonation Inspector 中关闭请求，确认所有工作线程无残留模拟令牌，教学报告句柄全部关闭。由实验重置功能恢复预置状态，不修改宿主机账户、系统服务或安全策略。

回答：

1. 为什么进程用户名与线程有效用户名可以不同？
2. Identification 为什么不等于 Impersonation？
3. 模拟是否必然建立新登录会话？
4. 为什么 SeImpersonatePrivilege 不等于管理员权限？
5. 为什么恢复身份不能代替关闭资源句柄？
6. 如何结合安全日志与线程观察结果判断一次访问的实际主体？

## 开发者附录（不向学员展示）

本课采用真实 Windows 行为作为设计基准，不假定 WinLab 已具备这些能力。教学观察器必须读取统一运行时模型，不根据按钮直接伪造结果。

### 模型要求

进程持有主令牌引用，线程持有可空模拟令牌引用。令牌包含用户 SID、组及属性、特权、AuthenticationId、TokenId、类型和适用的模拟级别。句柄访问权与令牌内容分离。登录会话引用生命周期沿用 Lab 23。教学服务仅支持固定资源与受控客户端上下文；不接受任意 SID 作为认证证明。模拟附加、恢复、访问检查和事件生成必须经过统一安全模型。

### 验收条件

1. Alice 与 Bob 直接读取报告结果不同。
2. 服务自身身份读取结果符合其 DACL。
3. 模拟 Alice 后实际访问检查使用 Alice 的令牌。
4. 模拟 Bob 后读取被拒绝。
5. 两个线程的模拟状态互相独立。
6. 模拟不改变进程主令牌。
7. 无线程令牌时查询返回适用的无令牌状态。
8. Identification 不允许普通模拟文件访问。
9. 模拟级别不能通过 UI 任意提升。
10. Delegation 不自动授予远程权限。
11. 查询句柄不自动具有复制权限。
12. 合法令牌副本保留登录会话关联并获得独立 TokenId。
13. 成功请求清理线程令牌和资源句柄。
14. 失败请求同样执行清理。
15. 恢复失败阻止线程继续处理请求。
16. 未认证请求不能通过提交用户名获得令牌。
17. 安全事件依据实际访问主体、进程及审计条件生成。
18. 不因每次模拟而伪造新登录事件。
19. 普通子进程创建不自动继承线程模拟身份。
20. 重置后不存在教学请求残留状态。

### 实现前核实

在 Windows Server 2025 隔离环境核对模拟 API 的具体前提、级别限制、服务身份配置、线程令牌查询行为及事件字段。本文未进行实机或 WinLab E2E 验证。教学服务及观察器为拟实现组件；本次仅编写教案，不修改仓库。

### 官方文档索引（供实现阶段核对）

- Microsoft Learn：Impersonation Levels、Client Impersonation、Access Tokens。
- Microsoft Learn：ImpersonateLoggedOnUser、RevertToSelf、OpenThreadToken、DuplicateTokenEx、CreateProcessAsUser。
- Microsoft Learn：Event 4656、Event 4663。
