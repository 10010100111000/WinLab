# Lab 01：Windows 用户与组

- 难度：入门
- 建议时间：30–40 分钟
- 实验环境：独立 Windows 11 Pro 工作站（WS01），工作组 WORKGROUP，使用预置本地管理员帐户 labadmin 登录（内置 Administrator 默认禁用），未加入域。

## Task 1：认识当前用户身份

Windows 是一个多用户操作系统。不同用户可以使用同一台计算机，但拥有不同的身份和访问权限。

打开命令提示符（CMD），执行：

```cmd
hostname
whoami
```

`hostname` 显示当前计算机的主机名，`whoami` 显示当前安全上下文中的用户身份。

示例：

```text
WS01
ws01\labadmin
```

`WS01\labadmin` 中，反斜杠前面是帐户所属的计算机，后面是用户名。以后接触域帐户时，这个前缀也可能是域名。因此，在进入一台陌生的 Windows 计算机后，不要仅凭用户名判断自己的身份。

**练习：** 把当前主机名和完整用户身份写入提交文件 `C:\Users\labadmin\lab01-answers.txt` 的 T1 行，验收与真实状态核对。

## Task 2：枚举本地用户

Windows 使用安全帐户管理器（Security Account Manager，SAM）管理本地用户和组的帐户数据库。

执行：

```cmd
net user
```

不指定用户名时，该命令列出本地用户帐户。常见内置帐户包括：

| 帐户 | 用途 |
| --- | --- |
| Administrator | 内置管理员帐户 |
| Guest | 来宾帐户，通常默认禁用 |
| DefaultAccount | 系统管理的帐户，是否存在取决于系统配置 |
| WDAGUtilityAccount | 与 Windows Defender Application Guard 有关，是否存在取决于系统版本和功能 |

按下 `Win + R`，输入 `lusrmgr.msc`，打开“本地用户和组”，选择左侧的“用户（Users）”。也可以通过“计算机管理 → 系统工具 → 本地用户和组”进入。

比较图形化界面与命令行中的帐户列表。帐户名称并不能直接证明帐户的用途或权限，后续还需要查看帐户属性和组成员关系。

**练习：** 把枚举到的本地用户写入提交文件 T2 行（本地帐户数据库由 SAM 管理，正文已说明）。

## Task 3：查看帐户属性

执行：

```cmd
net user Administrator
net user Guest
```

`net user [username]` 在指定用户名时显示该帐户的详细信息。重点观察：

| 字段 | 含义 |
| --- | --- |
| User name | 用户名 |
| Full Name | 用户全名 |
| Account active | 帐户是否启用 |
| Password last set | 最近一次设置密码的时间 |
| Password expires | 密码过期时间 |
| Last logon | 最近登录时间 |
| Local Group Memberships | 本地组成员关系 |

在“本地用户和组”中双击 Guest，查看帐户属性。帐户被禁用并不意味着帐户被删除；其身份仍然存在，但通常无法使用该帐户建立新的登录会话。

**练习：** 判断 Guest 是否启用，把结论与支持该判断的字段（Account active）写入提交文件 T3 行。

## Task 4：认识本地组

假设公司研究部门有十名员工。如果需要让他们读取同一份资料，逐个给每名员工分配权限会增加管理成本。更方便的做法是创建一个组，将员工加入该组，再将资源权限授予组。

执行：

```cmd
net localgroup
```

该命令列出本地组。常见的内置组包括：

| 组 | 主要用途 |
| --- | --- |
| Administrators | 系统管理 |
| Users | 普通用户 |
| Guests | 有限的来宾访问 |
| Remote Desktop Users | 允许满足其他登录条件的成员使用远程桌面 |
| Backup Operators | 执行备份和还原相关操作 |
| Event Log Readers | 读取相应的事件日志 |

组成员关系会影响用户的权限，但最终能否访问资源还取决于访问令牌、对象权限及安全策略。

**练习：** 在“本地用户和组”中选择“组（Groups）”，找到 Administrators 和 Users，并把组列表写入提交文件 T4 行。

## Task 5：查看组成员

执行：

```cmd
net localgroup Administrators
net localgroup "Remote Desktop Users"
```

指定组名称时，`net localgroup` 显示该组的成员。组名称包含空格时，使用引号将其作为一个参数传递。不同语言版本的 Windows 内置组名称可能不同，应以实际枚举结果为准。

在图形化界面双击 Administrators，比较成员列表与命令输出。

**练习：** 把 Administrators 组的全部成员写入提交文件 T5 行。不要仅凭帐户名称判断它是否拥有管理员权限。

## Task 6：创建本地用户

现在需要为研究部门的新员工 Alice 创建一个本地帐户。创建/修改帐户需要提升权限：普通窗口的过滤令牌做不了，先以管理员身份运行 PowerShell/CMD 并同意 UAC（图形界面修改时也会弹 UAC）；后续创建组、禁用/启用同样在提升窗口进行。

打开“本地用户和组 → 用户”，右键选择“新用户（New User）”，填写：

| 属性 | 值 |
| --- | --- |
| 用户名 | alice |
| 全名 | Alice |
| 描述 | Research employee |
| 实验密码 | WinLab2026! |
| 帐户已禁用 | 不勾选 |
| 用户下次登录时须更改密码 | 不勾选（仅为简化本实验） |

创建完成后，执行：

```cmd
net user alice
```

也可以使用命令行完成相同的操作（已经通过图形界面创建时，无须重复执行）：

```cmd
net user alice * /add /fullname:"Alice" /comment:"Research employee"
```

- `alice`：用户名。
- `*`：交互式输入密码，避免将密码直接写入命令行。
- `/add`：创建帐户。

**练习：** 创建 alice，并通过命令行确认帐户存在且已启用。

## Task 7：创建组并管理成员

为了统一管理研究部门的成员，创建一个名为 Research 的本地组：

```cmd
net localgroup Research /add
net localgroup Research alice /add
net localgroup Research
```

第一条命令创建组，第二条命令将 alice 添加到组，第三条命令查看组成员。注意两条带 `/add` 的命令的区别：是否指定成员名称决定了操作对象。

返回“本地用户和组 → 组”，双击 Research，确认 alice 出现在成员列表中。

再执行：

```cmd
net user alice
```

观察 `Local Group Memberships` 字段。我们现在可以从用户和组两个方向查询同一份成员关系。

创建 Research 组本身并不会自动赋予其成员访问研究资料的权限。资源权限将在后续 NTFS 权限实验中介绍。

**练习：** 创建 Research 组，将 alice 加入该组，并通过两种查询方式验证成员关系。

## Task 8：禁用帐户

假设 Alice 暂时离职，需要停止她使用该帐户登录，但保留帐户及其成员关系。

执行：

```cmd
net user alice /active:no
net user alice
```

`/active:no` 禁用帐户。观察 `Account active` 字段，再查询 Research 组，确认 alice 的成员关系是否仍然存在。

禁用帐户与删除帐户是不同的操作，也不应假定禁用帐户会立即终止所有已存在的登录会话。

**练习：** 禁用 alice，观察帐户状态和组成员关系。

## Task 9：重新启用帐户

Alice 返回后，需要恢复她使用该帐户登录的能力。

执行：

```cmd
net user alice /active:yes
net user alice
```

`/active:yes` 启用帐户。观察 `Account active` 字段，再查询 Research 组，确认 alice 的成员关系在禁用期间一直保留。

**练习：** 重新启用 alice，并确认帐户状态和组成员关系。

## Task 10：认识当前登录身份的组

前面查询的是帐户数据库中的组成员关系。现在执行：

```cmd
whoami /groups
```

`/groups` 显示当前安全上下文访问令牌中的组信息，而不是简单地重新查询本地帐户数据库。

重点观察组名称、SID 和 Attributes（属性）。如果 Administrators 显示 `Group used for deny only`，该组 SID 只能用于匹配拒绝访问的 ACE，不能用于匹配允许访问的 ACE。这与 UAC 的令牌过滤有关，后续课程将详细介绍。

注意，修改帐户的组成员关系后，已经存在的访问令牌通常不会自动重新生成。因此，查询帐户所属组与查询当前令牌中的组是两件不同的事情。

**练习：** 在普通（未提升）窗口观察当前令牌中的组，把 Administrators 的 SID 与属性（deny only）写入提交文件 T10 行。

## 综合练习

不看前面的操作步骤，完成以下任务：

1. 查看当前主机名与用户身份。
2. 创建一个名为 bob 的本地用户，并确认其已启用。
3. 将 bob 加入 Research 组。
4. 查询 Research 的全部成员。
5. 禁用 bob，并确认其仍然属于 Research 组。
6. 重新启用 bob。

---

## 教学实施附录（供 WinLab 开发者使用，不属于学员正文）

本教案以真实 Windows 行为为教学目标，采用单机独立服务器作为开局环境。当前尚未进行 WinLab 浏览器端到端验证，不应将示例输出视为实测结果。

| Task | 所需模拟能力 | 建议验收 |
| --- | --- | --- |
| 1 | hostname、whoami | 根据当前机器状态核对学员答案 |
| 2 | SAM 用户枚举、lusrmgr.msc | 观察题与帐户列表一致性 |
| 3 | 用户详情、启用状态 | 根据实际帐户状态核对答案 |
| 4–5 | 本地组枚举与成员查询 | 根据实际组数据核对答案 |
| 6 | GUI/CMD 创建帐户 | alice 存在且启用 |
| 7 | 创建组、添加成员 | Research 存在且包含 alice 的 SID |
| 8 | 禁用帐户 | alice 已禁用且成员关系保留 |
| 9 | 重新启用帐户 | alice 已启用且成员关系保留，且有禁用记录（SAM 审计） |
| 10 | 当前令牌组及属性 | 根据实际令牌核对答案 |
| 综合练习 | 上述能力组合 | bob 存在、启用且属于 Research |

观察类任务应采用答案检查或学员自检；状态修改类任务应读取模拟器的真实状态。Task 8 与 Task 9 分别检查禁用与启用状态，不能仅凭最终启用状态判断是否完成过禁用操作。GUI 中文名称后保留英文名称，以兼容当前英文模拟界面。默认内置帐户与组以实验实际预置为准。SID/RID 的详细教学留给 Lab 02。
