# 安全模型

[English](SECURITY.md) · **简体中文**

Clavis 只遵循一条原则：**只有经过本机确认才会签名**。SSH socket 只是传输通道，
不是安全边界。

## 已保护

- **静态密钥** —— Secure Enclave 私钥不可导出；Keychain 私钥带访问控制（Data Protection
  Keychain 或文件型回退）；PIV 私钥留在卡内。
- **内存** —— 软件密钥只在签名与无 UI 的访问检查时短暂读取，缓冲区用 `memset_s` 清零；备份明文导出后立即擦除。
- **隔离** —— App Sandbox、无网络 entitlement、socket `0600`、每个密钥独立策略。
- **认证** —— `LAContext` 按密钥的认证方式执行；`.biometryCurrentSet` 只接受当前录入的
  指纹。即使文件型 Keychain 回退不接受 access control，应用内的 LocalAuthentication
  仍会执行。
- **客户端识别** —— 通过 `LOCAL_PEERPID` 获取 PID，再用
  `SecCodeCopyGuestWithAttributes` / 代码签名信息展示客户端名称、签名标识和 PID，
  并写入审计日志。
- **客户端授权标识** —— 仅带真实 Team ID 的进程使用签名标识；ad-hoc 或无 Team 进程按
  代码目录哈希区分，避免冒用标识复用授权。
- **审计** —— 签名、拒绝、超时、锁定、密钥增删、备份导入导出都写入本地 JSONL。
- **锁定** —— 手动锁定、锁屏、睡眠会立即取消所有待确认请求，并清除会话授权和
  `LAContext` 复用；审批通过后、签名前还会再次检查锁定、任务取消和当前密钥策略。
- **钥匙串授权** —— 启动和后台探测不会显示 Keychain 密码框；需要授权时只在菜单栏显示
  未认证状态，由用户点击「认证」触发系统授权并修复旧 ACL，避免启动弹窗和每次签名多次输入密码。

## 不保护

- 已经控制你用户会话的恶意软件（它可以伪造 UI、读取剪贴板、记录键盘）。
- 用户主动批准的恶意客户端。
- 屏幕录制、辅助功能权限滥用。
- 被攻破的 Secure Enclave / YubiKey 固件（超出应用范围）。
- 通知被关闭后仍期待“远程批准”的场景：Clavis 没有远程通道。

## 密钥存储与认证

- **Secure Enclave P-256** —— 私钥不离开 Secure Enclave。需要带
  `com.apple.application-identifier` 的 provisioning profile；没有 profile 时添加界面会
  禁用该选项。私钥不可导出，迁移意味着重新生成密钥。
- **软件 Ed25519 / ECDSA / RSA / ML-DSA-44 + Ed25519** —— 存储在 Keychain 中。有 provisioning profile 时使用
  Data Protection Keychain，`kSecAttrAccessControl` / Touch ID ACL 生效；ad-hoc 签名时
  回退到文件型 Keychain，使用 `WhenUnlockedThisDeviceOnly`，并在每次使用前执行应用内
  LocalAuthentication。RSA 私钥以 PKCS#1 DER 保存，并根据 agent 请求标志使用
  `rsa-sha2-256` / `rsa-sha2-512` 签名；导入、恢复和生成限制为 2048–4096 位。
  ML-DSA-44 + Ed25519 使用 vendored libcrux（MIT）实现复合签名，遵循 OpenSSH
  `ssh-mldsa44-ed25519` / draft-ietf-lamps-pq-composite-sigs 格式。
- **YubiKey PIV P-256/P-384/P-521** —— CryptoTokenKit + PIV APDU；PIN 仅用于当前 APDU，不保存。
  每次签名都需要 PIN，因此 PIV 密钥固定为「每次询问」。签名前会核对卡片公钥与记录一致并校验返回签名。

Agent 会同时限制全局和单个客户端的待确认请求数量，一个进程无法占满所有确认面板或
全部并发额度。

SSH 证书只作为公钥元数据附加到密钥记录：必须与记录公钥匹配；Agent 可同时提供证书
身份，但签名仍使用原私钥并经过相同的确认、本机认证与策略校验。证书 CA 信任链由服务器校验。

私钥导出按密钥在创建时显式开启，之后不可更改。新软件密钥默认不可导出；开启后才允许
单密钥 OpenSSH 导出，并进入加密备份。单密钥导出会在本机认证后写出明文
`openssh-key-v1` 文件，权限为 `0600`。未开启导出的密钥，备份只包含公钥和元数据。

新密钥优先选择 **ECDSA P-384/P-521**。NSA 2026-12-01 建议已将 Ed25519 与 256 位
椭圆曲线列入需替换清单，OpenSSH 上游也已把默认密钥生成改为 P-384。Ed25519、P-256
和 RSA（建议 3072 位以上）仍支持，用于兼容和过渡，但不再是默认选择。

Clavis 会把 Ed25519、P-256 和低于 3072 位的 RSA 标记为建议迁移，并可生成沿用相同
策略的 P-384/P-521 替代密钥。轮换不会自动删除旧密钥；用户需要先确认新密钥可用，
再移除旧的 `authorized_keys` 行。

## 沙盒与权限

```
com.apple.security.app-sandbox
com.apple.security.files.user-selected.read-write
com.apple.security.smartcard
```

没有 `com.apple.security.network.client`，因此应用无法发起网络请求。SSH socket 位于
App Sandbox 容器内，权限为 `0600`。同一用户的其他进程仍然可以连接并发送请求，
所以每次签名都必须经过确认流程。

## 签名与 provisioning

仓库默认使用 ad-hoc 签名，不包含任何开发者证书、Team ID 或个人信息。

- **有 provisioning profile**（`com.apple.application-identifier`）时：使用 Data
  Protection Keychain，`kSecAttrAccessControl` / Touch ID ACL 生效，**Secure Enclave
  密钥可用**。
- **ad-hoc 或没有 profile** 时：回退到文件型 Keychain。它拒绝 `kSecAttrAccessControl`
  （`errSecMissingEntitlement -34018`），所以软件密钥改用 `WhenUnlockedThisDeviceOnly`
  存储，并由应用内 LocalAuthentication 认证。**Secure Enclave 密钥无法持久化，添加界面
  会禁用并说明原因。**
- 正式分发建议使用 Developer ID + notarization，并配置 provisioning profile，让
  Data Protection Keychain 与 Secure Enclave 生效。

构建与签名命令见 [开发文档](DEVELOPMENT.zh-CN.md#签名与加固)。

## 关于 passkey / WebAuthn

Clavis 的硬件支持走 **YubiKey PIV**（CryptoTokenKit + PIV APDU），不是 WebAuthn/passkey。
SSH agent 需要 P-256 ECDSA 原始签名，而 PIV 正好提供；WebAuthn 的断言格式与 SSH
不兼容。私钥始终留在 YubiKey 内。

## 已知限制

- 暂不支持 FIDO2 `sk-*` 硬件密钥；YubiKey 通过 PIV 提供硬件签名。
- Secure Enclave 私钥无法备份，这是硬件设计而不是缺陷。
- 没有远程批准；Clavis 无网络权限。
- `ssh-add -x` 可以锁定 agent；解锁必须在 Clavis 内完成认证，`ssh-add -X` 会被拒绝。
- 通知 action 无法输入 PIN，PIV 请求会回到面板。
- 无 provisioning profile 的构建无法创建 Secure Enclave 密钥；软件 Ed25519 / P-256
  仍可正常使用。
- 无 profile 时软件密钥没有 Keychain ACL，认证由应用内 LocalAuthentication 完成；
  这是开发回退模式，正式分发应使用 profile。
- 默认是 ad-hoc 签名且不包含开发者信息；需要 Secure Enclave / Data Protection Keychain
  时，自行配置 provisioning profile。
- 未做 notarization；正式发布前需要 Developer ID 流程。

## 报告问题

安全相关问题请通过
[GitHub Security Advisories](https://github.com/whynbnb/Clavis/security/advisories/new)
私下报告，不要提交公开 issue。
