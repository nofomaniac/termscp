# SSH 主机密钥验证

termscp 连接 SFTP 或 SCP 服务器时，会在发送任何凭据（密码、密钥或 SSH agent 身份）之前检查服务器提供的主机密钥。目标主机以及 SSH 配置中的每个 `ProxyJump` 主机都会被检查。

## known_hosts 文件

termscp 在以下文件中查找主机密钥：

1. 用户的 known hosts 文件：SSH 配置中的 `UserKnownHostsFile` 选项，默认为 `~/.ssh/known_hosts` 和 `~/.ssh/known_hosts2`；
2. 全局 known hosts 文件：`GlobalKnownHostsFile` 选项，在 Unix 上默认为 `/etc/ssh/ssh_known_hosts` 和 `/etc/ssh/ssh_known_hosts2`，在 Windows 上为 `%ProgramData%\ssh\ssh_known_hosts`；
3. termscp 自己的 `known_hosts` 文件，位于 termscp 配置目录中（Linux 和 macOS 上为 `~/.config/termscp/known_hosts`，Windows 上为 `%USERPROFILE%\.termscp\known_hosts`）。

如果某主机的 `UserKnownHostsFile` 为 `none` 或 `/dev/null`，表示你不希望记住主机密钥：此时 termscp 不会读取或写入自己的文件，未知主机只能在 `StrictHostKeyChecking no` 时被接受。

termscp 只读取 OpenSSH 的文件，从不修改它们。你在 termscp 中信任的密钥会写入 termscp 自己的文件，该文件仅当前用户可读。

支持 OpenSSH 文件格式：散列主机名（`|1|...`）、非标准端口（`[host]:2222`）、通配符（`*`、`?`）、否定模式（`!host`）、`@revoked` 密钥以及用于主机证书的 `@cert-authority` 行。

## 未知主机

如果某主机没有已知密钥，连接会在认证之前停止，termscp 会显示密钥类型及其 SHA256 指纹。请将指纹与服务器管理员提供的指纹进行比较。选择 **Trust and connect**（信任并连接）后，密钥会被加入 termscp 的 `known_hosts` 文件并重新连接；选择 **Disconnect**（断开）则中止连接。

## 主机密钥已更改

如果服务器提供的密钥与该主机记录的密钥不同，无论 `StrictHostKeyChecking` 如何设置，连接总是会被拒绝。错误信息会显示已记录的和新的 SHA256 指纹，以及记录该密钥的文件和行号。这可能意味着有人正在拦截连接（中间人攻击），或者服务器的主机密钥已被更换。如果你确定更改是合法的，请从所示文件中删除旧行，然后重新连接。

当该主机只记录了其他类型的密钥时（例如记录的是 `ssh-rsa`，服务器提供的是 `ssh-ed25519`），处理方式相同。termscp 不会像 OpenSSH 那样把协商的主机密钥算法限制为已记录的类型，因此合法服务器也可能出现这种情况。此时，在与服务器管理员核对指纹后，将该类型的服务器密钥加入你的 `known_hosts`，例如：

```sh
ssh-keyscan -p 22 example.com >> ~/.ssh/known_hosts
```

（`ssh-keyscan` 不会验证密钥：连接前请先比较指纹，例如使用 `ssh-keygen -lf ~/.ssh/known_hosts`。）

## StrictHostKeyChecking

termscp 会按主机遵循 SSH 配置中的 `StrictHostKeyChecking` 选项：

| 值               | 未知主机                                    | 密钥已更改或类型不同 |
| ---------------- | ------------------------------------------- | ---------- |
| `ask`（默认）    | 询问用户                                    | 拒绝       |
| `yes`            | 拒绝                                        | 拒绝       |
| `accept-new`     | 接受并保存到 termscp 的 `known_hosts`       | 拒绝       |
| `no` / `off`     | 接受（在日志中写入警告）                    | 拒绝       |

## 主机证书

由 `@cert-authority` 行列出的证书颁发机构签发的主机证书，如果是主机证书、在 principals 中包含该主机名且处于有效期内，则会被接受。由未知颁发机构签发的证书会按普通密钥（证书中的公钥）进行检查。

## SSH agent

如果为该主机配置了密钥（在 [SSH 密钥存储](ssh-keys.md) 中，或通过 SSH 配置中的 `IdentityFile`），termscp 只会从 SSH agent 提供该密钥。仅当该主机没有配置任何密钥时，才会尝试 agent 中的所有身份。
