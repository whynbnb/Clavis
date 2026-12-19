# 开发文档

[English](DEVELOPMENT.md) · **简体中文**

Clavis 的构建、签名、工程结构、测试和调试辅助。

## 构建

依赖：

- Xcode 16 或更高（本项目在 Xcode 27.2 / Swift 6.4.2 上验证）
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) —— 仅在修改 `project.yml` 后重新生成
  工程时需要

仓库已包含生成好的 `Clavis.xcodeproj`：

```bash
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

## 签名与加固

仓库默认使用 **ad-hoc 签名**，不包含任何开发者证书、Team ID 或个人信息：

```yaml
CODE_SIGN_STYLE: Manual
CODE_SIGN_IDENTITY: "-"
DEVELOPMENT_TEAM: ""
```

ad-hoc 构建足以在本机运行，App Sandbox、smartcard、用户选择文件权限仍然生效。
Release 构建通常已经带 Hardened Runtime；但启用了 debug dylib 的 Debug 构建会被 Xcode
关闭 runtime（提示 “Disabling hardened runtime with ad-hoc codesigning”）。脚本统一完成
加固、显式 entitlements、校验和去隔离：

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

- Hardened Runtime 下不能使用 Xcode 的 debug dylib（ad-hoc 没有 Team ID，库验证会拒绝）。
  脚本对 `--debug` 会自动传 `ENABLE_DEBUG_DYLIB=NO`；直接给已有 Debug app 签名时会报错
  并提示重新构建。
- ad-hoc 的 designated requirement 是二进制 cdhash；每次重建后第一次读取密钥可能要求
  输入登录钥匙串密码。密钥不会丢，点「始终允许」即可。
- Secure Enclave 仍然需要带 `com.apple.application-identifier` 的 provisioning profile。
- 想改用开发者签名：在 `project.yml` 或命令行覆盖 `CODE_SIGN_IDENTITY` /
  `DEVELOPMENT_TEAM`，不要把证书信息提交回仓库。

Keychain 行为见 [安全模型](SECURITY.zh-CN.md#签名与-provisioning)。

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
  Resources/    Info.plist、entitlements、Assets、本地化字符串
ClavisTests/    单元测试
scripts/        自签名 + Hardened Runtime、翻译资源生成脚本
Tools/          应用图标生成脚本与预览图
project.yml     XcodeGen 配置
```

SSH Agent 运行在独立的后台进程中（同一个可执行文件的 `--agent-daemon` 模式）。界面和
Agent 共享 `keys.json` 与 Keychain 容器，通过 `0600` control socket 通信；界面退出后
Agent 继续监听。`ssh-add -l` 和真实签名都通过 agent socket。

## 测试

单元测试覆盖：

- SSH wire 编码 / mpint
- Ed25519 / ECDSA P-256/P-384/P-521 / RSA 密钥 blob、指纹、signature blob
- ECDSA DER → SSH `r || s` 转换（含验签）
- Agent 协议解析与响应封装（防止重复 length prefix）
- OpenSSH 私钥解析（Ed25519、ECDSA P-256/P-384/P-521、RSA、ML-DSA-44 + Ed25519）
- PEM/PKCS#1/SEC1/PKCS#8 导入（明文、OpenSSL 旧式 PEM 加密、PBES2/HMAC-SHA1/256/AES-CBC/GCM）
- 带口令的 `openssh-key-v1` 导入（bcrypt_pbkdf + 全部 `ssh -Q cipher`：AES-CBC/CTR/GCM、ChaCha20-Poly1305、3DES-CBC）
- OpenSSH 私钥导出 round-trip，并用系统 `ssh-keygen` 校验
- ML-DSA-44 + Ed25519 生成、签名验签、导入导出、备份恢复，以及与系统 `ssh-keygen` 双向互操作
- SSH 证书解析、公钥匹配校验、Agent 双身份与证书签名、备份保留，以及全部密钥类型的证书格式测试
- vendored libcrux（MIT）用于 ML-DSA-44，位于 `Clavis/Crypto/`
- 单密钥导出权限的默认值与不可变性
- 文件型 Keychain 回退下带保护的软件密钥写入 / 读回（回归 `-34018`）
- 文件型 Keychain 无 UI 可读性探测、Access ACL 同时修复当前签名与 partition
- PBKDF2 已知向量、AES-GCM 备份 round-trip
- PIV 未压缩点解析（P-256/P-384/P-521）、多曲线添加与签名校验
- ECDSA 短 mpint 标量补齐、RSA 2048–4096 导入/恢复/生成边界
- Secure Enclave 公钥 blob 匹配、x963 包装与保护方式标准化
- 审批取消/锁定/策略撤销竞态、客户端 cdhash 身份与本地 PIN 生命周期
- 备份/导入补回缺失私钥、保存失败回滚与敏感缓冲区清理
- 加密备份端到端导出 → 删除源密钥 → 恢复 → 实际签名/导出
- 访问策略授权、只读策略、备份策略恢复
- 连接成功通知默认值、持久化与旧设置快照兼容
- 菜单栏模式、菜单栏确认标记、control channel 消息格式
- 本地化资源、格式占位符、主题外观

当前 134 个测试通过。

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

## 应用图标与钥匙图形

`Tools/GenerateAppIcon.swift` 用代码绘制图标：浅薄荷渐变底色上，一把横向的青绿色钥匙，
左侧是带缺口的尖头钥匙齿，圆形钥匙头中开有确认勾形状的孔。修改设计后重新运行即可，
脚本会生成 1024 pt 母版和全部 macOS 尺寸，写入
`Clavis/Resources/Assets.xcassets/AppIcon.appiconset` 并更新 `Contents.json`；大图预览
保存在 `Tools/AppIcon-preview.png`。

同一个脚本还会导出独立的 `KeyMark` PNG 图像集（160/320/480 px），保存在
`Clavis/Resources/Assets.xcassets/KeyMark.imageset`，供概览页主卡片使用；预览见
`Tools/KeyMark-preview.png`。

```bash
swift Tools/GenerateAppIcon.swift
```

## DEBUG 专用开关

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
| `CLAVIS_DEV_CLEAR_AUDIT=1` | 启动时清空活动日志，不影响密钥 |
| `CLAVIS_DEV_REGISTER_AGENT=1` | 注册后台 Agent 登录项（调试） |
| `CLAVIS_DEV_UNREGISTER_AGENT=1` | 注销后台 Agent 登录项（调试） |
| `CLAVIS_DEV_SHOW_MENUBAR_PANEL=1` | 启动后自动打开菜单栏面板 |
| `CLAVIS_DEV_SHOW_MENUBAR_MENU=1` | 启动后自动打开菜单栏右键菜单 |

示例：

```bash
"/path/to/Clavis.app/Contents/MacOS/Clavis" \
  CLAVIS_DEV_RESET=1 CLAVIS_DEV_SEED=1
```

> 不要在生产构建或真实密钥环境中使用这些开关。
