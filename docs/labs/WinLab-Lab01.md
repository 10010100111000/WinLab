# Lab 01：Windows 用户与组

- 难度：入门
- 建议时间：30–40 分钟
- 实验环境：独立 Windows 11 Pro 工作站 WS01，工作组 WORKGROUP，以预置本地管理员帐户 labadmin 登录；内置 Administrator 默认禁用；未加入域。

本实验先建立一个贯穿全课的认识：Windows 做访问判断时看的不是“坐在键盘前的人”，而是进程携带的身份。身份来自帐户，帐户存在帐户数据库里，登录时系统把帐户和它所属的组装进访问令牌。后面所有权限、令牌、UAC 的内容，都是在这条链上展开。

顺序是：先确认自己是谁，再看这台机器上有哪些帐户和组，然后亲手创建帐户、建组、禁用和启用，最后回到令牌，看帐户数据库里的成员关系和当前令牌里的组为什么不是同一件事。

## Task 1：认识当前用户身份

### 知识介绍

Windows 是多用户操作系统。每个帐户有自己的配置文件目录、自己的权限边界；同一个人在不同帐户下登录，系统眼里是两个不同的主体。

判断当前身份不能只看用户名。`labadmin` 这个名字可以同时存在于本机、另一台机器和域里，它们是三个不同的帐户。完整身份写成 `计算机名\用户名` 或 `域名\用户名`，反斜杠前面的部分叫帐户的颁发机构（authority），说明这个帐户由谁管理、在哪里验证密码。本实验是工作组机器，没有域，所以前缀是本机名 WS01。

两个命令分工不同：`hostname` 回答“我在哪台机器上”，`whoami` 回答“我现在以谁的身份运行”。`whoami` 读的是当前进程的访问令牌，不是重新去帐户数据库查询——这一点在 Task 10 会变得重要。

### 任务

打开命令提示符（CMD），执行：

```cmd
hostname
whoami
```

预期输出（大小写以实际为准，`whoami` 通常小写）：

```text
WS01
ws01\labadmin
```

- `hostname`：显示当前计算机的主机名，无参数。
- `whoami`：无参数时显示当前令牌的用户，格式为 `authority\用户名`。

确认两行输出互相印证：`whoami` 的前缀应与 `hostname` 的结果一致，说明 labadmin 是这台机器的本地帐户。

## Task 2：枚举本地用户

### 知识介绍

本地帐户存在安全帐户管理器（Security Account Manager，SAM）数据库里。SAM 是注册表的一个受限 hive（`HKLM\SAM`），普通用户甚至管理员都不能直接打开它读密码哈希；帐户的增删改查只能通过系统提供的接口进行，`net user` 和“本地用户和组”都是这些接口的客户端。

枚举出来的是这台机器的全部本地帐户，包括你从没登录过的内置帐户：

| 帐户 | 用途 |
| --- | --- |
| Administrator | 内置管理员帐户，默认禁用，RID 固定为 500 |
| Guest | 内置来宾帐户，默认禁用 |
| DefaultAccount | 系统管理的帐户，默认禁用 |
| WDAGUtilityAccount | Windows Defender Application Guard 使用，默认禁用 |
| labadmin | 本实验预置的管理员帐户，你当前登录的身份 |

帐户名本身不说明权限。叫 Administrator 的帐户可能被禁用，叫 labadmin 的帐户可能拥有管理员权限——权限来自组成员关系和令牌，不来自名字。是否存在 DefaultAccount、WDAGUtilityAccount 取决于系统版本和功能，以实际枚举结果为准。

### 任务

执行：

```cmd
net user
```

- `net user`：不带用户名时列出本地帐户数据库中的全部用户；带用户名时显示该帐户详情（Task 3）。

输出以 `User accounts for \\WS01` 开头，帐户名分三列排列，末尾是 `The command completed successfully.`

再按 `Win + R`，输入 `lusrmgr.msc` 打开“本地用户和组”，选择左侧“用户（Users）”。对照两处列表：图形界面和命令行读的是同一份 SAM 数据，应当一致。注意 lusrmgr.msc 只在专业版以上版本提供，家庭版没有这个管理单元。

## Task 3：查看帐户属性

### 知识介绍

帐户不只是一个名字，它是一条带属性的记录：是否启用、密码何时设置、何时过期、属于哪些组。排错时最常看的字段是 `Account active`：`Yes` 表示可以用来登录，`No` 表示帐户存在但被禁用，登录会被拒绝。

禁用和删除是两件事。禁用保留帐户、它的 SID、组成员关系和文件所有权，只是阻止新的登录；删除则连身份一起抹掉，原帐户拥有的文件会留下一个无法解析的 SID。员工离职、临时停用都应该先禁用而不是删除。

`Local Group Memberships` 字段列出帐户所属的本地组，组名前带 `*`。这是帐户数据库里的记录，反映“下次登录时令牌里会有什么”，不等于当前已登录会话的令牌内容。

### 任务

执行：

```cmd
net user Administrator
net user Guest
```

重点看这些字段：

| 字段 | 含义 |
| --- | --- |
| User name | 帐户名 |
| Full Name | 全名，可为空 |
| Account active | 是否启用，`Yes` / `No` |
| Password last set | 最近一次设置密码的时间 |
| Password expires | 密码过期时间，`Never` 表示不过期 |
| Last logon | 最近一次成功登录时间 |
| Local Group Memberships | 所属本地组，`*` 前缀 |

确认 Administrator 和 Guest 的 `Account active` 都是 `No`。再在“本地用户和组”中双击 Guest，属性对话框里“帐户已禁用”应为勾选状态——和命令行看到的是同一个字段。

## Task 4：认识本地组

### 知识介绍

权限不应该逐个发给人。十名研究部门员工都要读同一份资料时，逐个授权意味着人员变动时要改十处；建一个组、把权限授给组，人员变动只改成员名单。组是权限的收纳容器，本身不登录、没有密码。

Windows 预置了一批内置组，各自对应一类系统能力：

| 组 | 主要用途 |
| --- | --- |
| Administrators | 本机完全管理权限 |
| Users | 普通用户，登录后默认所属 |
| Guests | 受限的来宾访问 |
| Remote Desktop Users | 满足其他登录条件时可远程桌面登录 |
| Backup Operators | 备份和还原，绕过部分文件权限检查 |
| Event Log Readers | 读取事件日志 |

加入某个组不等于立刻能做某件事。最终访问判断还要看令牌里这个组是否被启用、目标对象上的权限、以及登录类型等条件。组只是链条的一环，但它是管理员日常操作的那一环。

### 任务

执行：

```cmd
net localgroup
```

- `net localgroup`：不带组名时列出全部本地组，每行一个、组名前带 `*`；带组名时显示该组成员（Task 5）。

输出以 `Aliases for \\WS01` 开头。找到 Administrators 和 Users，确认它们都在列表中。再在“本地用户和组”中选择“组（Groups）”，对照图形界面的组列表。

## Task 5：查看组成员

### 知识介绍

“谁是管理员”这个问题的准确问法是“Administrators 组的成员是谁”。成员可以是本地帐户，也可以是域帐户或域组（本实验只有本地帐户）。判断一个帐户有没有管理员权限，看它在不在这个组里，不看名字像不像管理员。

组成员关系是双向可查的同一份数据：查组能看到成员名单，查用户能在 `Local Group Memberships` 里看到所属组。Task 7 会让你两个方向都查一遍。

组名包含空格时，命令行必须加引号，否则空格后的部分会被当成另一个参数。这不只是 net 命令的规矩，所有命令行工具都按空格切分参数。

### 任务

执行：

```cmd
net localgroup Administrators
net localgroup "Remote Desktop Users"
```

- `net localgroup <组名>`：显示组名、注释和成员名单，成员每行一个。
- `"Remote Desktop Users"`：引号把带空格的组名作为一个参数传递。

确认 labadmin 在 Administrators 成员名单中——这是你能做后续管理操作的原因。再在图形界面双击 Administrators，对照成员列表。

## Task 6：创建本地用户

### 知识介绍

创建帐户是修改 SAM，属于管理操作，需要提升后的令牌。你以 labadmin 登录，但普通窗口里 Administrators 组是 deny-only 的过滤令牌（Task 10 解释），直接在普通窗口创建帐户会被拒绝。正确做法是以管理员身份运行终端并通过 UAC 同意提示，或者在图形界面操作时响应 UAC 弹窗。

新建帐户的几个选项要理解再填：

- 全名和描述是说明文字，不影响权限，但决定了日后能不能认出这个帐户是谁的。
- “用户下次登录时须更改密码”是给真实交付场景的：管理员设初始密码，用户首次登录必须改掉。本实验为了简化不勾选，真实环境不要这样做。
- 密码要满足本机密码策略，太短或太简单会被拒绝。

命令行用 `*` 代替明文密码，命令会交互式提示输入两次。把密码直接写在命令行里会留在命令历史和进程列表中，是明确的坏习惯。

### 任务

先以管理员身份打开 PowerShell 并同意 UAC：

```powershell
Start-Process powershell -Verb RunAs
```

- `Start-Process powershell -Verb RunAs`：以提升权限启动新的 PowerShell 窗口，触发 UAC 同意提示。

在提升窗口中创建 alice：

```cmd
net user alice * /add /fullname:"Alice" /comment:"Research employee"
```

- `alice`：用户名。
- `*`：交互式输入密码，实验密码用 `WinLab2026!`，需输入两次确认。
- `/add`：创建帐户；不带 `/add` 时 `net user alice` 是查询。
- `/fullname:"Alice"`：设置全名。
- `/comment:"Research employee"`：设置描述。

也可以在“本地用户和组 → 用户”右键“新用户”用图形界面创建，字段与上表对应：用户名 alice、全名 Alice、描述 Research employee、密码 `WinLab2026!`、不勾选“帐户已禁用”、不勾选“用户下次登录时须更改密码”。两种方式选一种即可，不要重复创建。

创建后确认：

```cmd
net user alice
```

确认 `Account active` 为 `Yes`，全名和描述正确。

## Task 7：创建组并管理成员

### 知识介绍

建组和加成员是两个独立操作，`net localgroup` 用参数个数区分：只有组名加 `/add` 是建组，组名后面再跟成员名加 `/add` 是加成员。看懂这个区别，就不会把“组已存在”的报错误读成权限问题。

新组刚创建时是空的，不自动包含创建者，也不自动获得任何资源权限。组只有在被写进某个对象的权限列表（DACL）之后才产生实际效果，那是 NTFS 权限实验的内容。本实验先把成员关系本身做对。

成员关系改动只影响之后的登录。alice 现在还没登录过，所以不存在旧令牌问题；如果她已经登录，新增的组要等她重新登录才会出现在令牌里。

### 任务

在提升窗口执行：

```cmd
net localgroup Research /add
net localgroup Research alice /add
net localgroup Research
```

- `net localgroup Research /add`：创建名为 Research 的本地组。
- `net localgroup Research alice /add`：把 alice 加入 Research。
- `net localgroup Research`：查看成员，确认 alice 在名单中。

再从用户方向验证同一份关系：

```cmd
net user alice
```

确认 `Local Group Memberships` 中包含 `*Research`。最后在“本地用户和组 → 组”双击 Research，确认图形界面里 alice 也在成员列表中。

## Task 8：禁用帐户

### 知识介绍

禁用是停用帐户的标准动作：阻止新登录，保留身份和成员关系。alice 暂时离职时禁用她，她的文件、组关系、SID 都还在，回来启用即可无缝恢复；如果删除再重建同名帐户，新帐户是新 SID，原来的权限一条都继承不了。

两个边界要知道：禁用不终止已经存在的登录会话，已登录的会话会继续运行到注销为止；禁用也不改组成员关系，alice 禁用期间仍然是 Research 的成员，只是无法用这个身份登录。

### 任务

在提升窗口执行：

```cmd
net user alice /active:no
net user alice
net localgroup Research
```

- `/active:no`：禁用帐户。
- 随后两条查询确认：`Account active` 变为 `No`，且 Research 成员名单中仍有 alice。

先点检查确认禁用状态，再进入下一 Task。验收看的是当前 SAM 状态，跳过这一步直接启用，无法证明禁用发生过。

## Task 9：重新启用帐户

### 知识介绍

启用是禁用的逆操作，同样只改 `Account active` 一个字段，不重建帐户、不动成员关系。alice 回来后启用，她的 SID、组关系和文件所有权都与禁用前一致，这正是当初选择禁用而非删除的回报。

验收会核对操作记录：帐户最终处于启用状态，既可能来自“禁用后启用”，也可能来自“从未禁用”。只有状态快照区分不了这两种历史，所以检查同时要求存在禁用记录。

### 任务

在提升窗口执行：

```cmd
net user alice /active:yes
net user alice
net localgroup Research
```

- `/active:yes`：启用帐户。
- 确认 `Account active` 回到 `Yes`，Research 成员名单中仍有 alice。

## Task 10：认识当前登录身份的组

### 知识介绍

前面查的都是帐户数据库：帐户存在哪些组里。现在查的是另一回事——当前进程的访问令牌里有哪些组、每个组处于什么状态。

登录时系统根据帐户的成员关系生成令牌。管理员帐户登录时，UAC 会生成两个令牌：普通窗口用的是过滤令牌，其中 Administrators 组被标记为 deny-only（`Group used for deny only`），只能匹配拒绝访问的权限条目，不能匹配允许访问的条目；以管理员身份运行并通过 UAC 后，进程才拿到完整令牌。这就是为什么 labadmin 明明在 Administrators 组里，普通窗口创建帐户仍被拒绝。

`whoami /groups` 显示令牌中的组名、SID 和属性。Administrators 的 SID 固定为 `S-1-5-32-544`，所有 Windows 机器上都一样，`S-1-5-32` 是内置组的前缀，544 是 Administrators 的固定 RID。

最后记住令牌是快照：修改组成员关系不会更新已登录会话的令牌。要让新成员关系生效，必须重新登录。查帐户所属组和查令牌中的组，回答的是两个不同的问题。

### 任务

回到普通（未提升）窗口执行：

```cmd
whoami /groups
```

- `/groups`：显示当前令牌中的组信息，包括组名、SID 和属性（Attributes）。

找到 `BUILTIN\Administrators` 一行，确认 SID 为 `S-1-5-32-544`，属性包含 `Group used for deny only`。再对照 Task 5 的结果：labadmin 在 Administrators 成员名单中，但当前令牌里这个组是 deny-only——这正是 UAC 过滤令牌的特征。

## 综合练习

### 知识介绍

综合练习不引入新概念，把前面十个 Task 的操作串起来独立完成一遍：确认身份、创建帐户、建组加成员（Research 已存在则直接加成员）、禁用、启用。验收只看真实状态和操作记录，不看你用了图形界面还是命令行。

### 任务

不看前面的操作步骤，完成：

1. 查看当前主机名与用户身份。
2. 在提升窗口创建一个名为 bob 的本地用户，确认其已启用。
3. 将 bob 加入 Research 组，查询 Research 的全部成员。
4. 禁用 bob，确认其仍然属于 Research 组，并先点检查确认禁用状态。
5. 重新启用 bob。

---

## 教学实施附录（供 WinLab 开发者使用，不属于学员正文）

本教案为 Lab 01 精修样板：每 Task 两段式（知识介绍 → 任务），观察类验收绑命令执行证据（hostname/whoami/net user/net localgroup 的 recordQuery 审计），状态类验收读真实 SAM，重新启用要求禁用记录。不再使用 answers 提交文件。

| Task | 验收证据 |
| --- | --- |
| 1 | hostname + whoami 执行记录 |
| 2 | net user 枚举记录 + lusrmgr 窗口打开 |
| 3 | net user Administrator、Guest 查询记录 + Guest 保持禁用 |
| 4 | net localgroup 枚举记录 |
| 5 | net localgroup Administrators 查询记录 |
| 6 | alice 存在、启用、全名/描述正确、未要求下次改密 |
| 7 | alice 是 Research 成员 |
| 8 | alice 已禁用且成员关系保留 |
| 9 | alice 已启用、成员关系保留、有禁用记录 |
| 10 | 普通窗口 whoami /groups 执行记录（非提升） |
| 综合练习 | bob 启用且属 Research；禁用状态；启用且有禁用记录 |
