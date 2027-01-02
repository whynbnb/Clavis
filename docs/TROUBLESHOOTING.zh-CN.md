# 常见问题

[English](TROUBLESHOOTING.md) · **简体中文**

## `ssh-add -l` 报 `error fetching identities: invalid format`

通常是客户端连到了旧版本或错误的 socket。确认 `SSH_AUTH_SOCK` 与「概览」中显示的路径
完全一致，然后重启 Agent。

## `ssh-add -l` 显示 `The agent has no identities`

- 密钥被关闭了「在 agent 中列出」。
- 密钥处于 `needsReenrollment` 状态。
- 密钥策略是「拒绝」。
- Agent 已锁定。

## 签名时一直等待

检查是否关闭了通知且 App 在后台；Clavis 会强制显示面板。若面板被关闭，请求会按拒绝处理。

## Touch ID 不弹

- 密钥策略是「不询问」且没有认证要求。
- 使用了「仅 Touch ID」但当前 Mac 没有可用指纹。
- 「会话复用」或「首次询问，本次运行允许」的授权仍在有效期内。

## YubiKey 找不到

- 确认已安装 YubiKey Manager 并在 9A / 9C / 9D / 9E 中生成 P-256、P-384 或 P-521 密钥。
- 首次访问可能需要允许 smartcard 权限。
- PIN / PUK 由 YubiKey 管理，不保存在 Clavis。

## 导入 OpenSSH 私钥失败

- **口令不正确** —— 重新输入即可；口令不会保存，输错只影响本次导入。
- **加密方式不支持** —— `ssh -Q cipher` 列出的 OpenSSH 私钥加密算法均已支持；只有未来新增或
  非 OpenSSH 自定义的算法会报此错误。
- 支持 `openssh-key-v1`、传统 PEM（PKCS#1 RSA / SEC1 EC）与 PKCS#8 私钥（明文或带口令）。
  其他格式（例如 PuTTY `.ppk`、OpenPGP）不能直接导入。

## 启动时要求重新授权 Keychain / 需要多次输入密码

新版本启动时不会自动弹出登录钥匙串密码框，也不会在登录完成前弹窗。启动只做无 UI 的只读
检查；如果登录钥匙串被锁定，或旧构建创建的密钥 ACL 尚未信任当前构建，菜单栏会显示
**未认证**。点击面板或右键菜单中的 **认证** 后才会出现系统授权，并一次写入修复该密钥的
当前签名与 partition；之后不再重复提示。修复前用该密钥签名会 fail closed 并写入活动日志。

如果之前有多个旧密钥，第一次点击「认证」时系统可能为每个旧密钥各要求一次登录钥匙串密码；
这只会发生一次。ad-hoc 签名的 designated requirement 是二进制 cdhash，每次重建都会变化；
长期使用建议保留稳定的开发者证书（Team 与 Bundle ID 不变时 Keychain 授权可继续使用）。
密钥和备份不受影响。

## 登录时启动失败

- **等待允许** — macOS 已接受登记，但需要你在 **系统设置 → 通用 → 登录项** 中允许。
  在允许之前，开关会自动回到关闭状态。
- **`Operation not permitted`** — macOS 按 bundle identifier 保留一条后台任务记录，并记住
  应用所在位置。如果 Clavis 之前从其他目录运行过（例如 Xcode 构建目录），旧记录会阻止
  新副本登记。请在「登录项」中移除旧的 Clavis 条目后重试，或只保留
  `/Applications` 中的一份副本。
- 如果列表里没有旧条目，可以重置登录项数据库并重启 Mac：`sudo sfltool resetbtm`。
  这会重置所有应用的登录项，之后需要重新开启其他应用。
- ad-hoc 构建的 designated requirement 在每次重建后都会变化；长期使用登录项时建议使用
  稳定的签名身份。后台 Agent 是独立的 `SMAppService.agent(plistName:)` 注册，也需要在
  系统设置中允许。

## 菜单栏图标不见了

- 「隐藏，使用时才显示」和「用完自动退出」会在显示时长结束后隐藏图标；新的签名请求
  或打开 Clavis 会重新显示。
- 「用完自动退出」只在后台 Agent 已连接时关闭界面进程；未连接时会保留界面继续监听，避免签名中断。
- 如果 Agent 完全不可用，菜单栏图标会强制显示红色不可用提示，并提供重试与退出操作。
- 确认 Clavis 正在运行，且没有第二个副本占用单实例锁。

## 后台 Agent 没有独立运行

当调试器附加时（例如在 Xcode 中 Run），Clavis 会让 Agent 运行在当前进程内。调试中的
沙盒应用派生子进程时，子进程可能在 `main` 之前的 `libsecinit` 阶段退出。需要验证独立
后台进程时，请从 Finder 或 Release 构建启动。

升级版本后如果旧的后台 Agent 仍在运行，打开新版 Clavis 会自动识别旧构建并通过重新登记
Clavis 自己的登录项替换它；如果自动替换失败，即使软件内备用 Agent 仍能签名，菜单栏也会
强制显示「后台 Agent 替换失败」和原因（错误优先，正常隐藏模式下无错误仍不显示），可在面板中
点「重试」或「完全退出」。

## 仍然无法解决？

在 [whynbnb/Clavis](https://github.com/whynbnb/Clavis/issues) 提交 issue。安全问题请使用
[GitHub Security Advisories](https://github.com/whynbnb/Clavis/security/advisories/new)
私下报告。
