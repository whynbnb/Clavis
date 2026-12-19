<p align="center">
  <img src="docs/assets/icon.png" width="112" alt="Clavis 应用图标">
</p>

<h1 align="center">Clavis</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Swift-6-orange.svg" alt="Swift 6">
  <img src="https://img.shields.io/badge/macOS-15%2B-blue.svg" alt="macOS 15+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License"></a>
</p>

<p align="center"><a href="README.md">English</a> · <b>简体中文</b></p>

Clavis 是一个本地优先的 macOS SSH Agent。私钥保存在 Secure Enclave、Keychain 或 YubiKey PIV 中，每次签名都必须在本机确认。没有网络请求、没有遥测，也不依赖云端同步。

> Vibe Coding而成（DeepSeek V4.1 Flash 1214 / OpenCode / HITL）

## 界面截图

| 概览 | 菜单栏 |
| --- | --- |
| ![Clavis 概览](docs/assets/screenshot-overview-zh.png) | ![Clavis 菜单栏面板](docs/assets/screenshot-menubar-zh.png) |

## 特点

- **密钥留在该在的地方** —— Secure Enclave、Keychain（Ed25519 / ECDSA / RSA）或 YubiKey PIV，每个密钥独立隔离。
- **每次签名都确认** —— 窗口、通知按钮或菜单栏；按密钥要求 Touch ID / 登录密码。
- **按密钥控制** —— 创建时选择访问策略和确认方式，默认创建后只读。
- **常驻但不打扰** —— 独立后台 Agent 保持监听；界面可以隐藏或用完自动退出。
- **导出需要显式开启** —— 新软件密钥默认不能导出私钥；创建时可选择允许迁移导出。该选择创建后固定，同时作用于单密钥导出和加密备份。
- **迁移助手** —— 自动标记 Ed25519、P-256 和短 RSA 密钥；一键生成 P-384 替代密钥，并按清单完成切换。
- **数据只留在本机** —— 加密备份、本地 JSONL 审计日志，无网络权限。
- **简洁的菜单栏** —— 左键查看状态和开关，右键进入设置、状态项、重启和退出。

## 支持的密钥

| 类型 | 私钥位置 | 可备份 | 说明 |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | 否 | 需要 provisioning profile；换 Mac 后需重新登记 |
| 软件 Ed25519 | Keychain | 是 | 兼容；已有密钥继续可用，但新密钥应迁移 |
| 软件 P-256 | Keychain | 是 | 兼容旧服务器和旧客户端 |
| 软件 P-384 / P-521 | Keychain | 是 | 新密钥推荐 |
| 软件 RSA 2048–4096 | Keychain | 是 | 使用 `rsa-sha2-256` / `rsa-sha2-512` 签名 |
| YubiKey PIV P-256/P-384/P-521 | 硬件 | 公钥元数据 | 私钥不出卡 |

新密钥优先选择 **ECDSA P-384/P-521**。根据
[NSA 2026-12-01 建议](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)，
Ed25519 与 256 位椭圆曲线已被列入需替换清单；OpenSSH 上游也已把默认密钥改为 P-384。
Ed25519、P-256 与 RSA 仍完整支持，用于兼容和过渡，但不再是新部署的默认选择。
OpenSSH 10.6 的混合密钥 `ssh-mldsa44-ed25519` 暂不支持；过渡期推荐 P-384/P-521。
支持带口令的 OpenSSH 私钥（AES-CTR / AES-CBC）；AES-GCM 或 ChaCha20-Poly1305
加密的私钥需先用 `ssh-keygen -p -Z aes256-ctr` 重新加密。导入细节见
[使用指南](docs/GUIDE.zh-CN.md#密钥与导入)。

## 快速开始

1. 启动 Clavis，在「密钥」中添加一个 ECDSA P-384 密钥。
2. 把公钥加入目标服务器的 `~/.ssh/authorized_keys`，或使用 `ssh-copy-id`。
3. 让终端连到 Agent socket：

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

4. 新开终端验证：

   ```bash
   ssh-add -l
   ```

GUI 应用需要 `launchctl setenv` 或 `IdentityAgent`。详见 [使用指南 → 第三方集成](docs/GUIDE.zh-CN.md#第三方集成)。

## 菜单栏

- **左键**打开面板：打开 Clavis、解锁/锁定、停用/启用 Agent，以及处理待确认请求。
- **右键**打开菜单：解锁、启用、开机自启、设置、关于、重启、退出应用、完全退出。
- **菜单栏模式**：常驻、隐藏（使用时才显示）、用完自动退出；显示时长 5–120 秒，默认 15 秒。
- 后台 Agent 是独立进程，界面退出后继续监听。

## 安全

Clavis 使用 App Sandbox，没有网络权限。软件密钥只在签名瞬间读取并立即清零；PIV 私钥始终留在卡内。手动锁定、锁屏和系统睡眠都会取消待确认请求和复用授权。真正的安全边界是每次签名确认 + LocalAuthentication，而不是 `0600` 的 socket。

完整威胁模型见 [安全模型](docs/SECURITY.zh-CN.md)。

## 构建

依赖 Xcode 16+（本项目在 Xcode 27.2 / Swift 6.4.2 上验证）。XcodeGen 仅在修改 `project.yml` 后需要。

```bash
open Clavis.xcodeproj

xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' build
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

默认使用 ad-hoc 签名。需要 Hardened Runtime 和去隔离时运行 `./scripts/self-sign.sh`。Secure Enclave 和 Data Protection Keychain 需要 provisioning profile。详见 [开发文档](docs/DEVELOPMENT.zh-CN.md#签名与加固)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [使用指南](docs/GUIDE.zh-CN.md) | 第一次使用、设置、菜单栏、确认方式、访问策略、备份、第三方集成 |
| [安全模型](docs/SECURITY.zh-CN.md) | 密钥存储、认证、沙盒、威胁模型、已知限制 |
| [开发文档](docs/DEVELOPMENT.zh-CN.md) | 构建、签名、工程结构、测试、图标生成、调试开关 |
| [常见问题](docs/TROUBLESHOOTING.zh-CN.md) | 常见错误与解决方法 |

## 许可证

MIT，完整文本见 [LICENSE](LICENSE)。

Copyright © 2026 whynbnb.
