# Clavis

[English](README.md) · **简体中文**

Clavis 是一个本地优先的 macOS SSH Agent，用 Swift 6 + SwiftUI 编写。它把 SSH 私钥放在 Secure Enclave、Keychain 或 YubiKey PIV 中，并在每次签名前要求本机确认。没有网络请求、没有遥测，也不依赖云端同步。

- Bundle ID：`me.whynbnb.Clavis`
- 版本：1.0 (1)
- 许可证：MIT
- 仓库：[whynbnb/Clavis](https://github.com/whynbnb/Clavis)
- 最低系统：macOS 15
- 语言：Swift 6（strict concurrency）
- UI：简体中文 / English，默认跟随系统；保留 SSH、Touch ID、Secure Enclave 等英文术语

## 功能

| 能力 | 实现 |
| --- | --- |
| 多密钥、按密钥隔离 | 每个密钥独立的 Keychain item / Secure Enclave tag / PIV slot |
| 本机认证 | LocalAuthentication：Touch ID 或登录密码，可按键配置 |
| SSH Agent | 单进程内 Unix domain socket，支持 `identities` / `sign` / `lock` |
| 确认方式 | 应用内确认面板 + 系统通知按钮（允许一次 / 允许并复用 / 拒绝） |
| 硬件密钥 | YubiKey PIV（P-256，9A / 9C / 9D / 9E），PIN 不落盘 |
| 备份与迁移 | PBKDF2-HMAC-SHA256（600,000 次）+ AES-256-GCM 加密文件 |
| 审计 | 本地 JSONL，记录签名、拒绝、超时、锁定、备份事件 |
| 自动锁定 | 屏幕锁定 / 系统睡眠 / 应用内手动锁定 |
| 登录启动 | `SMAppService.mainApp` |

### 支持的密钥类型

| 类型 | 私钥位置 | 可备份 | 说明 |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | 否 | 不可导出；需要 provisioning profile；换 Mac 后需重新生成并更新 `authorized_keys` |
| 软件 Ed25519 | Keychain | 是 | 推荐用于需要迁移的密钥 |
| 软件 P-256 | Keychain | 是 | 与 Ed25519 相同的保护方式 |
| YubiKey PIV P-256 | 硬件 | 公钥元数据 | 私钥不出卡；同一张卡可在新 Mac 上继续使用 |

RSA 暂不支持。导入仅接受**未加密**的 OpenSSH `openssh-key-v1` Ed25519 / ECDSA P-256 私钥。带口令的私钥请先临时移除口令再导入：

```bash
ssh-keygen -p -f ~/.ssh/id_ed25519 -N ""
# 导入后删除临时文件，并重新设置口令（如果需要）
```

## 设置

设置窗口改为 **通用 / Agent / 确认 / 安全 / 备份** 多标签页。可以通过 `Cmd+,`、应用菜单或工具栏 **更多（⋯）→ 设置** 打开。备份与迁移已整合到「备份」标签页，主界面不再单独显示设置和备份入口，也不再提供「关于」标签页。应用菜单中的 **关于 Clavis** 会打开独立窗口，显示版本、仓库地址和 MIT 许可证。

「通用」标签页包含：

| 设置 | 选项 | 说明 |
| --- | --- | --- |
| 语言 | 跟随系统 / 简体中文 / English | 立即切换，无需重启；界面、日期格式、通知按钮和确认面板同步更新 |
| 主题 | 跟随系统 / 浅色 / 深色 | 立即应用到主窗口、设置、菜单栏面板和签名确认窗口 |
| 菜单栏 | 常驻菜单栏 / 隐藏，使用时才显示 / 用完自动退出 | 控制图标是否常驻、只在有活动时出现，以及是否在结束后关闭界面进程 |
| 显示时长 | 5–120 秒（默认 15） | 非「常驻」模式下图标保持可见的时长 |
| 登录时启动后台 Agent | 关闭 / 开启 | 注册 LaunchAgent，登录后无需打开 Clavis 窗口也保持监听 |

- 语言和主题默认都是「跟随系统」。
- 语言只影响 Clavis 自己的界面，不修改系统语言。
- 英文翻译使用中文原文作为 key，资源位于 `Clavis/Resources/en.lproj/Localizable.strings`；维护时编辑 `scripts/generate-strings.py` 并重新生成。
- 旧版设置没有这两个字段时按「跟随系统」处理。

## 后台 Agent 与菜单栏

Clavis 的 SSH 监听运行在**独立的后台进程**中，由同一个已签名应用包启动。它使用相同的沙盒容器和 Keychain 条目，但不会创建 SwiftUI / AppKit 窗口。后台进程保持 agent socket、响应 `ssh-add -l`，并在确认后完成签名。

- **常驻菜单栏**：界面进程和菜单栏图标一直保留。
- **隐藏，使用时才显示**：显示时长结束后隐藏图标，界面进程仍然可用。
- **用完自动退出**：显示时长结束后隐藏图标并关闭界面进程；后台 Agent 继续运行。
- **登录时启动后台 Agent**：注册当前用户的 LaunchAgent；之后即使没有打开过 Clavis，登录后也会保持监听。系统可能要求在「登录项」中允许。
- 需要界面确认时，后台 Agent 会以 background 模式唤醒 Clavis，主窗口保持隐藏，只显示菜单栏图标和提示通知。
- 无法启动界面时，签名请求 **fail closed**，直接拒绝。
- `Cmd+Q` 只结束界面；菜单栏图标右键菜单提供 **设置**、**关于 Clavis**（带版本号）、**重启 Clavis**、**退出应用** 和 **完全退出**（同时停止后台 Agent）。
- 左键点击菜单栏图标打开状态面板，右键打开简短菜单。
- 前台界面只允许一个实例。再次启动会激活已有窗口，不会产生第二个菜单栏图标或第二个 Agent；后台 Agent 由所有界面共享。
- 设置修改会立即同步到后台 Agent；密钥变更会在两个进程间重新加载。
- 当调试器附加时（例如在 Xcode 中直接 Run），Clavis 会让 Agent 运行在当前进程内。调试中的沙盒应用派生子进程时，子进程可能在 `main` 之前的 `libsecinit` 阶段因 `SYSCALL_SET_USERLAND_PROFILE` 退出。需要验证独立后台进程时，请从 Finder 或 Release 构建启动。

菜单栏面板最多显示 4 个待确认请求，提供 **允许一次**、**允许并复用**、**拒绝**；YubiKey PIN 可以直接在菜单栏卡片中输入。

## 构建

依赖：

- Xcode 16 或更高（本项目在 Xcode 27.2 / Swift 6.4.2 上验证）
- [XcodeGen](https://github.com/yonaskolb/XcodeGen)（仅在修改 `project.yml` 后重新生成工程时需要）

仓库已包含生成好的 `Clavis.xcodeproj`，可以直接打开：

```bash
cd /Users/tom/Downloads/Clavis
open Clavis.xcodeproj
```

修改 `project.yml` 后重新生成：

```bash
xcodegen generate
```

命令行构建与测试：

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' build

xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

### 签名与加固

仓库默认使用 **ad-hoc 签名**，不包含任何开发者证书、Team ID 或个人信息：

```yaml
CODE_SIGN_STYLE: Manual
CODE_SIGN_IDENTITY: "-"
DEVELOPMENT_TEAM: ""
```

ad-hoc 构建足以在本机运行，App Sandbox、smartcard、用户选择文件权限仍然生效。Release 构建通常已经带 Hardened Runtime；但启用了 debug dylib 的 Debug 构建会被 Xcode 关闭 runtime（提示 “Disabling hardened runtime with ad-hoc codesigning”）。脚本统一完成加固、显式 entitlements、校验和去隔离：

```bash
./scripts/self-sign.sh                        # Release 构建 + 自签 + Hardened Runtime
./scripts/self-sign.sh --debug                # Debug 构建（关闭 debug dylib）+ Hardened Runtime
./scripts/self-sign.sh /path/to/Clavis.app    # 给已有 app 重新签名
```

脚本会：

- 用 `codesign --sign - --options runtime --timestamp=none` 重新签名；
- 显式应用 `Clavis/Resources/Clavis.entitlements`；
- 确保签名中没有 `get-task-allow`；
- 校验签名和 `runtime` 标志；
- 清除 `com.apple.quarantine`，方便拷贝到另一台 Mac。

产物默认在 `build/Build/Products/Release/Clavis.app`。

注意：

- Hardened Runtime 下不能使用 Xcode 的 debug dylib（ad-hoc 没有 Team ID，库验证会拒绝它）。脚本对 `--debug` 会自动传 `ENABLE_DEBUG_DYLIB=NO`；直接给已有 Debug app 签名时会报错并提示重新构建。
- ad-hoc 的 designated requirement 是二进制 cdhash；每次重建后第一次读取密钥可能要求输入登录钥匙串密码。密钥不会丢，点「始终允许」即可。
- 仍然无法使用 Secure Enclave：需要带 `com.apple.application-identifier` 的 provisioning profile。
- 想改用开发者签名：在 `project.yml` 或命令行覆盖 `CODE_SIGN_IDENTITY` / `DEVELOPMENT_TEAM`，不要把证书信息提交回仓库。

Keychain 行为：

- 有 provisioning profile（`com.apple.application-identifier`）时：使用 Data Protection Keychain，`kSecAttrAccessControl` / Touch ID ACL 生效，**Secure Enclave 密钥可用**。
- ad-hoc 或没有 profile 的签名：Clavis 自动回退到文件型 Keychain。文件型 Keychain 拒绝 `kSecAttrAccessControl`（`errSecMissingEntitlement -34018`），因此软件密钥改用 `WhenUnlockedThisDeviceOnly` 存储，并在每次使用前由应用内 LocalAuthentication 认证。**Secure Enclave 密钥无法持久化，添加界面会直接禁用并说明原因。**
- 正式分发：建议使用 Developer ID + notarization，并配置 provisioning profile，让 Data Protection Keychain 与 Secure Enclave 生效。

当前 entitlements：

```
com.apple.security.app-sandbox
com.apple.security.files.user-selected.read-write
com.apple.security.smartcard
```

没有 `com.apple.security.network.client`，因此应用无法发起网络请求。

## 第一次使用

1. 启动 Clavis。
2. 在「密钥」中点击 `+`，添加 Ed25519 或导入 OpenSSH 私钥。Secure Enclave 需要 provisioning profile；默认 ad-hoc 构建会禁用该选项。
3. 把公钥复制到服务器：

   ```bash
   # 从 Clavis 复制 authorized_keys 行，或：
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
   ```

4. 在「概览」中复制 `export SSH_AUTH_SOCK=...`，加入 `~/.zshrc`：

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

5. 新开终端验证：

   ```bash
   ssh-add -l
   # 256 SHA256:... comment (ED25519)
   ```

6. GUI 应用（VS Code、Tower、Fork 等）不会读取 shell 配置，可以：

   ```bash
   launchctl setenv SSH_AUTH_SOCK "$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

   然后完全退出并重新打开目标应用。`launchctl setenv` 对之后启动的进程生效，重启后需要重新设置；也可以写一个 LaunchAgent 持久化。

> Socket 位于 App Sandbox 容器内，权限是 `0600`。同一用户的其他进程仍然可以连接并**发起**请求，所以真正的安全边界是每次签名确认 + LocalAuthentication，而不是 socket 本身。

## 第三方集成

主窗口工具栏最右侧的 **更多（⋯）** 菜单会打开独立的 **第三方集成** 窗口，包含可直接复制的配置：

- **终端（zsh / bash）** — `export SSH_AUTH_SOCK`，写入 shell 配置后新开终端。
- **GUI 应用** — `launchctl setenv SSH_AUTH_SOCK ...`，然后完全重启目标应用。
- **SSH 配置** — 用于 `~/.ssh/config` 的 `Host *` / `IdentityAgent` 片段。
- **常见应用** — VS Code、JetBrains IDEs、Fork / Tower / SourceTree、1Password / Secretive 的注意事项。
- **验证** — `ssh-add -l` 和 `ssh -T git@github.com`。

同一个「更多」菜单里还有 **SSH 配置** 入口，会直接把窗口定位到该段落。

`IdentityAgent` 的优先级高于 `SSH_AUTH_SOCK`。如果 `~/.ssh/config` 已经指向 Secretive、1Password 等 agent，需要替换那条 `IdentityAgent`，或按 `Host` 分别配置。socket 路径位于 App Sandbox 容器内且包含空格，引号不能省略。

## 确认与通知

系统通知**可以**带操作按钮。Clavis 注册了 `UNNotificationCategory`：

- `允许一次`
- `允许并复用`（具体是会话复用还是本次运行允许，由密钥策略决定）
- `拒绝`
- 关闭 / 划掉通知 → 拒绝（`.customDismissAction`）

但通知不能作为唯一的安全授权入口：

- 通知可能被专注模式、摘要、横幅设置隐藏或延迟。
- 操作按钮通常需要展开通知才能看到。
- 通知无法安全地收集 YubiKey PIN。
- 通知 action 是异步的，必须绑定活着的 `requestID`，且在允许前重新做一次本机认证。

因此：

- 确认面板、通知和菜单栏都是确认入口；「仅菜单栏」密钥可以直接在菜单栏卡片中批准。
- 点击通知或菜单栏的「允许」后仍会执行 Touch ID / 登录密码认证（由后台 Agent 完成）；认证失败不会签名。
- 通知被关闭、超时、未知 action、session 失效都会 **fail closed**。
- App 在前台且「前台也发送通知」关闭时，如果通知不会实际出现，Clavis 会强制显示确认面板，避免请求静默超时。
- 「允许一次」**没有**绑定 Return 默认键，避免用户在别处按回车时误批准；必须显式点击。
- YubiKey 请求的「允许」会打开面板输入 PIN；PIN 仅用于当前 APDU，不保存。

每个密钥在创建时选择确认方式：**窗口 + 通知**、**仅窗口**、**仅通知** 或 **菜单栏**；只读密钥之后不能修改。全局设置可调整：

- 确认超时（15–180 秒）
- 会话复用（0–300 秒，同一客户端 + 同一密钥）
- 通知声音、前台通知、密码回退

## Agent 访问策略

每个密钥在**创建时**选择访问策略和确认方式。默认创建后只读，两者都不能再修改；创建时关闭「创建后只读」，密钥详情才会出现「修改」入口。改动会写入活动日志，高风险策略仍会显示额外确认。可选：

| 策略 | 行为 |
| --- | --- |
| 每次询问 | 每次签名都显示确认面板。 |
| 会话复用 | 首次询问；之后同一客户端在「会话复用」设定时长内自动允许。 |
| 首次询问，本次运行允许 | 每个客户端首次询问一次；之后一直允许，直到后台 Agent 停止或锁定。 |
| 不询问 | 不显示确认面板。若密钥要求认证，仍会触发 Touch ID / 登录密码；否则任何能连接 socket 的本地进程都可以直接签名。 |
| 拒绝 | 不在 agent 中列出，并拒绝所有签名请求。 |

说明：

- 「不询问」风险最高；创建时需要在界面中显式确认。若同时选择「不要求认证」，签名将完全不经过任何确认。
- YubiKey PIV 每次签名都需要 PIN，因此固定为「每次询问」；其他策略不会跳过 PIN。
- 会话复用和本次运行允许都绑定**同一客户端 + 同一密钥**；不同的 SSH 程序（Terminal、VS Code、Fork 等）分别计算。
- Agent 锁定、锁屏、睡眠、退出 Clavis 会清除所有复用授权。
- 策略默认只读；创建时打开「允许之后修改策略」后，才能在密钥详情中调整。
- 旧记录和旧备份没有可修改字段时按只读处理；旧密钥的确认方式默认为「窗口 + 通知」。

## 安全模型

### 已保护

- **静态密钥**：Secure Enclave 私钥不可导出；Keychain 私钥带访问控制（Data Protection Keychain 或文件型回退）；PIV 私钥留在卡内。
- **内存**：软件密钥只在签名瞬间读取，缓冲区用 `memset_s` 清零；备份明文导出后立即擦除。
- **隔离**：App Sandbox、无网络 entitlement、socket `0600`、每个密钥独立策略。
- **认证**：`LAContext` 按密钥的认证方式执行；`.biometryCurrentSet` 只接受当前录入的指纹。即使文件型 Keychain 回退不接受 access control，应用内的 LocalAuthentication 仍会执行。
- **客户端识别**：通过 `LOCAL_PEERPID` 获取 PID，再用 `SecCodeCopyGuestWithAttributes` / 代码签名信息展示客户端名称、签名标识和 PID，并写入审计日志。
- **审计**：签名、拒绝、超时、锁定、密钥增删、备份导入导出。
- **锁定**：手动 / 锁屏 / 睡眠立即取消所有待确认请求、清除会话授权和 LAContext 复用。

### 不保护

- 已经控制你用户会话的恶意软件（它可以伪造 UI、读取剪贴板、记录键盘）。
- 用户主动批准的恶意客户端。
- 屏幕录制、辅助功能权限滥用。
- 被攻破的 Secure Enclave / YubiKey 固件（超出应用范围）。
- 通知被关闭后仍期待“远程批准”的场景：Clavis 没有远程通道。

### 关于 passkey / WebAuthn

Clavis 的硬件支持走 **YubiKey PIV**（CryptoTokenKit + PIV APDU），不是 WebAuthn/passkey。原因：SSH agent 需要 P-256 ECDSA 原始签名，而 PIV 正好提供；WebAuthn 的断言格式与 SSH 不兼容。私钥始终留在 YubiKey 内。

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
- 含新增访问策略的备份使用 envelope/payload version 2；旧版 Clavis 会提示升级，而不是错误解析。
- 升级不会自动重写已有密钥的策略：旧记录中的 `allowSession` 会按新语义显示为「会话复用」，其他值保持不变；旧记录默认只读。

迁移检查清单：

1. 导出备份，文件和口令分开保存。
2. 新 Mac 安装 Clavis，导入备份，核对指纹。
3. Secure Enclave 密钥在新 Mac 重新生成，更新服务器 `authorized_keys`。
4. YubiKey 用户插入原卡即可。
5. 旧 Mac 删除密钥、备份文件，并清理 shell / launchctl 中的 `SSH_AUTH_SOCK`。

## 工程结构

```
Clavis/
  App/          应用入口、AppModel、AppDelegate、设置
  Agent/        Unix socket server、agent 协议、客户端识别、签名编排
  Auth/         LocalAuthentication、确认面板、通知、审批中心
  Backup/       加密备份与恢复
  Keys/         Keychain / Secure Enclave / PIV / OpenSSH 解析
  Support/      SSH 线格式、SecureBytes、路径、审计、本地化与主题
  UI/           SwiftUI 视图
  Resources/    Info.plist、entitlements、Assets
ClavisTests/    单元测试
scripts/        自签名 + Hardened Runtime、翻译资源生成脚本
Tools/          应用图标生成脚本与预览图
project.yml     XcodeGen 配置
```

SSH Agent 运行在独立的后台进程中（同一个可执行文件的 `--agent-daemon` 模式）。界面和 Agent 共享 `keys.json` 与 Keychain 容器，通过 0600 control socket 通信；界面退出后 Agent 继续监听。`ssh-add -l` 和真实签名都通过 agent socket。

## 开发与测试

单元测试覆盖：

- SSH wire 编码 / mpint
- Ed25519 / P-256 密钥 blob、指纹、signature blob
- ECDSA DER → SSH `r || s` 转换（含验签）
- Agent 协议解析与响应封装（防止重复 length prefix）
- OpenSSH 私钥解析（Ed25519、P-256、加密密钥拒绝）
- 文件型 Keychain 回退下带保护的软件密钥写入 / 读回（回归 `-34018`）
- PBKDF2 已知向量、AES-GCM 备份 round-trip
- 菜单栏模式、菜单栏确认标记、control channel 消息格式
- 本地化资源、格式占位符、主题外观
- 50 个测试通过

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

### 应用图标与钥匙图形

`Tools/GenerateAppIcon.swift` 用代码绘制图标：浅薄荷渐变底色上，一把横向的青绿色钥匙，左侧是带缺口的尖头钥匙齿，圆形钥匙头中开有确认勾形状的孔，对应 Clavis 的 SSH 签名与本地确认。修改设计后重新运行即可，脚本会生成 1024 pt 母版和全部 macOS 尺寸，写入 `Clavis/Resources/Assets.xcassets/AppIcon.appiconset` 并更新 `Contents.json`；大图预览保存在 `Tools/AppIcon-preview.png`。

同一个脚本还会导出独立的 `KeyMark` PNG 图像集（160/320/480 px），保存在 `Clavis/Resources/Assets.xcassets/KeyMark.imageset`，供概览页主卡片使用；预览见 `Tools/KeyMark-preview.png`。

```bash
swift Tools/GenerateAppIcon.swift
```

### DEBUG 专用开关

仅在 `#if DEBUG` 编译，发布构建不存在：

| 环境变量 | 作用 |
| --- | --- |
| `CLAVIS_DEV_RESET=1` | 启动时删除已登记密钥的 Keychain item，并清空容器内 Clavis 数据（审计、socket） |
| `CLAVIS_DEV_SEED=1` | 如果没有密钥，创建一个无认证的 Ed25519 测试密钥 |
| `CLAVIS_DEV_SEED_PROTECTED=1` | 与 `CLAVIS_DEV_SEED` 配合，把测试密钥改为 Touch ID / 登录密码保护 |
| `CLAVIS_DEV_SEED_POLICY` | 与 `CLAVIS_DEV_SEED` 配合，测试密钥策略：`ask` / `session` / `run` / `silent` / `deny` |
| `CLAVIS_DEV_SEED_APPROVAL` | 与 `CLAVIS_DEV_SEED` 配合，测试密钥确认方式：`panel` / `notification` / `menuBar` |
| `CLAVIS_DEV_SEED_EDITABLE=1` | 与 `CLAVIS_DEV_SEED` 配合，允许修改测试密钥的策略和确认方式 |
| `CLAVIS_DEV_MENUBAR_MODE` | 本次运行强制菜单栏模式：`always` / `onDemand` / `quitAfterUse` |
| `CLAVIS_DEV_MENUBAR_DURATION` | 本次运行强制菜单栏显示时长（秒） |
| `CLAVIS_DEV_APPROVAL_TIMEOUT` | 本次运行强制确认超时（秒，便于测试 `menuBar`） |
| `CLAVIS_DEV_AUTOAPPROVE=1` | 跳过确认面板，直接批准签名；受保护密钥仍会触发本机认证（**仅用于自动化验证**） |
| `CLAVIS_DEV_LANGUAGE` | 强制界面语言：`system` / `chinese` / `english`，不写入设置 |
| `CLAVIS_DEV_THEME` | 强制外观：`system` / `light` / `dark`，不写入设置 |
| `CLAVIS_DEV_OPEN_SETTINGS=1` | 启动后自动打开设置窗口 |
| `CLAVIS_DEV_SHOW_ABOUT=1` | 启动后自动打开「关于」窗口 |
| `CLAVIS_DEV_OPEN_INTEGRATIONS` | 启动时打开第三方集成窗口：`terminal` / `guiApps` / `sshConfig` / `apps` / `verify` |
| `CLAVIS_DEV_PAGE` | 启动时打开指定页面：`overview` / `keys` / `activity` |
| `CLAVIS_DEV_SETTINGS_TAB` | 启动时打开设置的指定标签页：`general` / `agent` / `approval` / `security` / `backup` |
| `CLAVIS_DEV_RESET_PREFS=1` | 启动时把语言和主题恢复为「跟随系统」，不影响密钥 |
| `CLAVIS_DEV_REGISTER_AGENT=1` | 注册后台 Agent 登录项（调试） |
| `CLAVIS_DEV_UNREGISTER_AGENT=1` | 注销后台 Agent 登录项（调试） |

示例：

```bash
"/path/to/Clavis.app/Contents/MacOS/Clavis" \
  CLAVIS_DEV_RESET=1 CLAVIS_DEV_SEED=1
```

> 不要在生产构建或真实密钥环境中使用这些开关。

## 常见问题

**`ssh-add -l` 报 `error fetching identities: invalid format`**

通常是客户端连到了旧版本或错误的 socket。确认 `SSH_AUTH_SOCK` 与「概览」中显示的路径完全一致，然后重启 Agent。

**`ssh-add -l` 显示 `The agent has no identities`**

- 密钥被关闭了「在 agent 中列出」。
- 密钥处于 `needsReenrollment` 状态。
- 密钥策略是「拒绝」。
- Agent 已锁定。

**签名时一直等待**

检查是否关闭了通知且 App 在后台；Clavis 会强制显示面板。若面板被关闭，请求会按拒绝处理。

**Touch ID 不弹**

- 密钥策略是「不要求认证」。
- 使用了「仅 Touch ID」但当前 Mac 没有可用指纹。
- 「会话复用」或「首次询问，本次运行允许」的授权仍在有效期内。

**YubiKey 找不到**

- 确认已安装 YubiKey Manager 并在 9A / 9C / 9D / 9E 中生成 P-256 密钥。
- 首次访问可能需要允许 smartcard 权限。
- PIN / PUK 由 YubiKey 管理，不保存在 Clavis。

**重新构建后要求重新授权 Keychain**

ad-hoc 签名的 designated requirement 是二进制 cdhash，每次重建都会变化。首次读取密钥时输入登录钥匙串密码并点「始终允许」即可；密钥和备份不受影响。需要减少提示时，使用稳定的开发者证书或 provisioning profile。

**登录时启动失败**

`SMAppService.mainApp` 需要稳定的签名身份；ad-hoc 或未签名的构建可能注册失败。

## 已知限制

- RSA 密钥、加密的 OpenSSH 私钥暂不支持。
- Secure Enclave 私钥无法备份，这是硬件设计而不是缺陷。
- 没有远程批准；Clavis 无网络权限。
- `ssh-add -x` 可以锁定 agent；解锁必须在 Clavis 内完成认证，`ssh-add -X` 会被拒绝。
- 通知 action 无法输入 PIN，PIV 请求会回到面板。
- 无 provisioning profile 的构建无法创建 Secure Enclave 密钥（Data Protection Keychain 不可用）；软件 Ed25519 / P-256 仍可正常使用。
- 无 profile 时软件密钥没有 Keychain ACL，认证由应用内 LocalAuthentication 完成；这是开发回退模式，正式分发应使用 profile。
- 默认是 ad-hoc 签名且不包含开发者信息；需要 Secure Enclave / Data Protection Keychain 时，自行配置 provisioning profile。
- 未做 notarization；正式发布前需要 Developer ID 流程。

## 许可证

Clavis 以 MIT 许可证发布，完整文本见 [LICENSE](LICENSE)。
