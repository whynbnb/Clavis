# Clavis 使用指南

[English](GUIDE.md) · **简体中文**

适用于 Clavis 1.2。项目概览见 [README](../README.zh-CN.md)。

## 第一次使用

1. 启动 Clavis。
2. 打开「密钥」，点击 `+`，创建 ECDSA P-384 密钥或导入 OpenSSH 私钥。
   Secure Enclave 需要 provisioning profile，默认 ad-hoc 构建中不可用。
3. 把公钥复制到服务器：

   ```bash
   # 从 Clavis 复制 authorized_keys 行，或：
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
   ```

4. 在「概览」中复制 socket 路径，加入 shell 配置：

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

5. 新开终端验证：

   ```bash
   ssh-add -l
   # 256 SHA256:... comment (ED25519)
   ```

Socket 位于 App Sandbox 容器内，权限为 `0600`。同一用户的其他进程仍然可以连接并
**发起**请求，所以真正的安全边界是每次签名确认 + LocalAuthentication，而不是 socket 本身。

## 密钥与导入

| 类型 | 私钥位置 | 可导出 | 说明 |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | 否 | 不可导出；需要 provisioning profile。换 Mac 后需重新生成并更新 `authorized_keys`。 |
| 软件 Ed25519 | Keychain | 是 | 兼容；已有密钥继续可用，但新密钥应迁移。 |
| 软件 P-256 | Keychain | 是 | 兼容旧服务器和旧客户端。 |
| 软件 P-384 / P-521 | Keychain | 是 | 新密钥推荐。 |
| 软件 RSA 2048–4096 | Keychain | 是 | 使用 `rsa-sha2-256` / `rsa-sha2-512` 签名。 |
| YubiKey PIV P-256 | 硬件 | 公钥元数据 | 私钥不出卡；同一张卡可在新 Mac 上继续使用。 |

新密钥优先选择 **ECDSA P-384/P-521**。
[NSA 2026-12-01 建议](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
已将 Ed25519 与 256 位椭圆曲线列入需替换清单，OpenSSH 上游也已把默认 `ssh-keygen`
密钥改为 P-384。Ed25519、P-256 和 RSA（建议 3072 位以上）仍完整支持，用于兼容和
过渡，但不再是新部署的默认选择。

OpenSSH 10.6 已提供混合密钥 `ssh-mldsa44-ed25519`。Clavis 暂不支持导入或使用该格式，
因此在 ML-DSA 混合支持落地前，P-384/P-521 是推荐的过渡选择。

导入接受**未加密**的 OpenSSH `openssh-key-v1` Ed25519、ECDSA P-256/P-384/P-521 和
RSA 2048–4096 私钥。带口令的私钥请先临时移除口令再导入：

```bash
ssh-keygen -p -f ~/.ssh/id_ed25519 -N ""
# 导入后删除临时文件，并重新设置口令（如果需要）
```

每个密钥在创建时选择访问策略和确认方式。默认创建后只读，两者都不能再修改；创建时
关闭「创建后只读」后，才能在密钥详情中修改，改动会写入活动日志。

## 设置

设置窗口包含 **通用 / Agent / 确认 / 安全 / 备份** 标签页。可以通过 `Cmd+,`、应用菜单
或工具栏 **更多（⋯）→ 设置** 打开。应用菜单中的 **关于 Clavis** 会打开独立窗口，显示
版本、仓库地址和 MIT 许可证。

「通用」标签页包含：

| 设置 | 选项 | 说明 |
| --- | --- | --- |
| 语言 | 跟随系统 / 简体中文 / English | 立即切换，无需重启；界面、日期格式、通知按钮和确认面板同步更新 |
| 主题 | 跟随系统 / 浅色 / 深色 | 立即应用到主窗口、设置、菜单栏面板和签名确认窗口 |
| 菜单栏 | 常驻菜单栏 / 隐藏，使用时才显示 / 用完自动退出 | 控制图标是否常驻、只在有活动时出现，以及是否在结束后关闭界面进程 |
| 显示时长 | 5–120 秒（默认 15） | 非「常驻」模式下图标保持可见的时长 |

- 语言和主题默认都是「跟随系统」。
- 语言只影响 Clavis 自己的界面，不修改系统语言。
- 英文翻译使用中文原文作为 key，资源位于
  `Clavis/Resources/en.lproj/Localizable.strings`；维护时编辑
  `scripts/generate-strings.py` 并重新生成。
- 旧版设置没有这些字段时按「跟随系统」处理。
- 「用完自动退出」只在 **软件外运行** 时出现；**软件内运行** 退出 Clavis 会停止 Agent。

**Agent** 标签页控制监听和运行方式，**确认** 控制超时、会话复用和通知行为，
**安全** 控制认证与锁定，**备份** 负责加密导出和导入。

## 菜单栏与后台 Agent

Clavis 的 SSH 监听有两种明确的运行方式，在 **设置 → Agent → 后台进程** 中选择：

- **软件内运行**：Agent 与 Clavis 界面同生共死。退出 Clavis 会立即停止签名，
  也不提供「关闭软件后继续运行」或「用完自动退出」。
- **软件外运行**：Agent 由系统登录项注册的独立进程运行（同一个可执行文件的
  `--agent-daemon`）。登录时自动启动；打开 Clavis 时如果它没有运行，会立即主动
  启动。关闭窗口或退出界面不会中断签名。

切换运行方式会立即生效：切到软件外会登记并启动后台进程；切到软件内会停止并移除
Clavis 自己的后台登录项。它使用相同的沙盒容器和 Keychain 条目，但不创建
SwiftUI / AppKit 窗口，保持 agent socket 开启、响应 `ssh-add -l`，并在确认后完成签名。

- **左键**点击图标打开面板：右上角是 **打开 Clavis**，下方是 锁定/解锁、停用/启用
  两个开关，以及待确认请求。
- **右键**打开菜单：**解锁**、**启用**、**开机自启**（勾选表示当前状态），然后是
  **设置**、**关于 1.2 (3)**、**重启**、**退出应用**、**完全退出**。
- **重启**：重启界面；软件外运行时同时重启后台 Agent。没有外部后台 Agent 时只重启界面。
- **退出应用**：只退出界面和菜单栏图标，后台 Agent 继续运行；没有外部后台 Agent 时
  等同于完全退出。
- **完全退出**：界面和后台 Agent 一起退出。
- 左上角红色关闭按钮：菜单栏设为常驻时只关闭窗口，界面继续驻留；未常驻时结束
  界面进程，但不会停止外部后台 Agent。Dock 右键的「退出」与「退出应用」相同。
- **常驻菜单栏**：界面进程和菜单栏图标一直保留。
- **隐藏，使用时才显示**：显示时长结束后隐藏图标，界面进程仍然可用。
- **用完自动退出**（仅软件外运行）：后台 Agent 已连接时，显示时长结束后隐藏图标并关闭界面进程；未连接时会保留界面进程继续监听，避免签名中断。
- **软件外运行**会自动登记 Clavis 自己的 LaunchAgent；系统可能要求在「登录项」中允许。
  打开 Clavis 时如果后台 Agent 未运行，会立即重新启动它。右键菜单中的 **开机自启**
  控制的是 Clavis 主应用登录启动。
- 需要界面确认时，后台 Agent 会以 background 模式唤醒 Clavis，主窗口保持隐藏，只显示
  菜单栏图标和提示通知。
- 无法启动界面时，签名请求 **fail closed**，直接拒绝。
- `Cmd+Q` 只结束界面；需要同时停止后台 Agent 时使用 **完全退出**。
- 前台界面只允许一个实例。再次启动会激活已有窗口，不会产生第二个菜单栏图标或
  第二个 Agent；后台 Agent 由所有界面共享。
- 设置修改会立即同步到后台 Agent；密钥变更会在两个进程间重新加载。
- 当调试器附加时（例如在 Xcode 中直接 Run），Agent 运行在当前进程内。调试中的沙盒
  应用派生子进程时，子进程可能在 `main` 之前的 `libsecinit` 阶段因
  `SYSCALL_SET_USERLAND_PROFILE` 退出。需要验证独立后台进程时，请从 Finder 或
  Release 构建启动。

菜单栏面板最多显示 4 个待确认请求，提供 **允许一次**、**允许并复用**、**拒绝**；
YubiKey PIN 可以直接在菜单栏卡片中输入。

## 确认与通知

每个密钥在创建时选择确认方式：**窗口 + 通知**、**仅窗口**、**仅通知** 或 **菜单栏**；
只读密钥之后不能修改。

系统通知可以带操作按钮。Clavis 注册了 `UNNotificationCategory`：

- `允许一次`
- `允许并复用`（具体是会话复用还是本次运行允许，由密钥策略决定）
- `拒绝`
- 关闭 / 划掉通知 → 拒绝（`.customDismissAction`）

但通知不能作为唯一的安全授权入口：通知可能被专注模式、摘要、横幅设置隐藏或延迟；
操作按钮通常需要展开通知才能看到；通知也无法安全地收集 YubiKey PIN。因此：

- 确认面板、通知和菜单栏都是确认入口；「仅菜单栏」密钥可以直接在菜单栏卡片中批准。
- 点击通知或菜单栏的「允许」后仍会执行 Touch ID / 登录密码认证（由后台 Agent 完成）；
  认证失败不会签名。
- 通知被关闭、超时、未知 action、session 失效都会 **fail closed**。
- App 在前台且「前台也发送通知」关闭时，Clavis 会强制显示确认面板，避免请求静默超时。
- 「允许一次」**没有**绑定 Return 默认键，避免用户在别处按回车时误批准；必须显式点击。
- YubiKey 请求的「允许」会打开面板输入 PIN；PIN 仅用于当前 APDU，不保存。

全局设置可调整确认超时（15–180 秒）、会话复用（0–300 秒，同一客户端 + 同一密钥）、
通知声音、前台通知和密码回退。

## 访问策略

每个密钥在**创建时**选择访问策略和确认方式。默认创建后只读，两者都不能再修改。

| 策略 | 行为 |
| --- | --- |
| 每次询问 | 每次签名都显示确认面板。 |
| 会话复用 | 首次询问；之后同一客户端在「会话复用」设定时长内自动允许。 |
| 首次询问，本次运行允许 | 每个客户端首次询问一次；之后一直允许，直到后台 Agent 停止或锁定。 |
| 不询问 | 不显示确认面板。若密钥要求认证，仍会触发 Touch ID / 登录密码；否则任何能连接 socket 的本地进程都可以直接签名。 |
| 拒绝 | 不在 agent 中列出，并拒绝所有签名请求。 |

说明：

- 「不询问」风险最高；创建时需要在界面中显式确认。若同时选择「不要求认证」，签名将
  完全不经过任何确认。
- YubiKey PIV 每次签名都需要 PIN，因此固定为「每次询问」；其他策略不会跳过 PIN。
- 会话复用和本次运行允许都绑定**同一客户端 + 同一密钥**；不同的 SSH 程序
  （Terminal、VS Code、Fork 等）分别计算。
- Agent 锁定、锁屏、睡眠、退出 Clavis 会清除所有复用授权。
- 策略默认只读；创建时打开「允许之后修改策略」后，才能在密钥详情中调整。
- 旧记录和旧备份没有可修改字段时按只读处理；旧密钥的确认方式默认为「窗口 + 通知」。

## 备份与迁移

导出：

1. 打开「设置」→「备份」。
2. 输入至少 10 个字符的备份口令（建议 16+ 随机字符）。
3. 选择保存位置。

备份文件是 JSON envelope：

```json
{
  "format": "clavis-backup",
  "version": 2,
  "kdf": { "name": "PBKDF2-HMAC-SHA256", "iterations": 600000, "salt": "..." },
  "cipher": "AES-256-GCM",
  "payload": "..."
}
```

- 密钥派生：PBKDF2-HMAC-SHA256，600,000 次，16 字节随机 salt。
- 加密：AES-256-GCM（CryptoKit）。
- 备份包含每个密钥的访问策略、确认方式和只读标记。
- 软件密钥会导出 32 字节 seed；导出时逐个触发本机认证。
- Secure Enclave 私钥**不会**导出，只备份公钥和元数据；导入后标记为“需要重新登记”。
- YubiKey 只备份公钥、slot 和注释；同一张卡插到新 Mac 即可继续用。
- 导入时按公钥去重；损坏、版本过新、KDF 参数过弱都会拒绝。
- 备份不会上传到任何服务器。
- 含新增访问策略的备份使用 envelope/payload version 2；旧版 Clavis 会提示升级，而不是
  错误解析。
- 升级不会自动重写已有密钥的策略：旧记录中的 `allowSession` 会按新语义显示为
  「会话复用」，其他值保持不变；旧记录默认只读。

迁移检查清单：

1. 导出备份，文件和口令分开保存。
2. 新 Mac 安装 Clavis，导入备份，核对指纹。
3. Secure Enclave 密钥在新 Mac 重新生成，更新服务器 `authorized_keys`。
4. YubiKey 用户插入原卡即可。
5. 旧 Mac 删除密钥、备份文件，并清理 shell / launchctl 中的 `SSH_AUTH_SOCK`。

## 第三方集成

主窗口工具栏最右侧的 **更多（⋯）** 菜单会打开独立的 **第三方集成** 窗口，包含可直接
复制的配置：

- **终端（zsh / bash）** — `export SSH_AUTH_SOCK`，写入 shell 配置后新开终端。
- **GUI 应用** — `launchctl setenv SSH_AUTH_SOCK ...`，然后完全重启目标应用。
- **SSH 配置** — 用于 `~/.ssh/config` 的 `Host *` / `IdentityAgent` 片段。
- **常见应用** — VS Code、JetBrains IDEs、Fork / Tower / SourceTree、
  1Password / Secretive 的注意事项。
- **验证** — `ssh-add -l` 和 `ssh -T git@github.com`。

GUI 应用不会读取 shell 配置：

```bash
launchctl setenv SSH_AUTH_SOCK "$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
```

然后完全退出并重新打开目标应用。`launchctl setenv` 对之后启动的进程生效，重启后需要
重新设置；也可以写一个 LaunchAgent 持久化。

`IdentityAgent` 的优先级高于 `SSH_AUTH_SOCK`。如果 `~/.ssh/config` 已经指向 Secretive、
1Password 等 agent，需要替换那条 `IdentityAgent`，或按 `Host` 分别配置。socket 路径位于
App Sandbox 容器内且包含空格，引号不能省略。
