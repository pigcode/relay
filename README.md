# Pigcode Relay

[Pigcode](https://github.com/pigcode/pigcode) 的独立纯 Rust 盲转中继服务（MIT 开源，Rust Edition 2024，`#![forbid(unsafe_code)]`）。

## 定位与安全边界

- **端到端盲转**：仅在主机（Host）、桌面端（Desktop）与手机端（Mobile app）之间透传 Noise IK 端到端加密密文帧（`1..=65535 B`），不解密任何会话、文件或凭据明文。
- **常量时间令牌鉴权**：共享令牌通过 `SHA-256` 摘要与 `subtle::ConstantTimeEq` 进行常量时间校验；未设置或为空时默认 fail-closed 拒绝所有连接，且不输出令牌明文日志。
- **零敏感数据持久化**：仅在内存维护在线路由表，并可选通过 `--status-file` 原子落盘主机在线/显式退场状态（`sleeping` / `exited` / `restarting`）与最后在线时间戳，不存储任何会话内容。
- **慢消费者隔离**：每条 WebSocket 连接使用独立读写协程与有界发送队列（默认 64 帧）；向对端转发密文采用非阻塞 `try_send`，队列满时立即断开慢对端并向主机发送 `relay.close`，确保单个弱网设备不会阻塞主机或其他设备。
- **可插拔 APNs 推送扩展位**：协议保留 `capabilities`、`relay.result.extensions.apns` 与 `relay.push` / `relay.pushResult` / `relay.pushInvalid` 扩展位。当前 v1（M1）默认启用 `DisabledApnsProvider`，仅通告 `capabilities: ["status"]`，收到 `relay.push` 时返回结构化 `status: "disabled"` 响应，未来接入 APNs 无需升级协议主版本。
- **完全独立自托管**：零私有仓库依赖，单独克隆本仓即可编译、测试与部署。

## 快速开始

### 构建与运行

```bash
cargo build --release
PIGCODE_RELAY_TOKEN="replace-with-strong-random-token" \
  ./target/release/pigcode-relay \
  --listen 127.0.0.1:18765 \
  --status-file /tmp/pigcode-relay-status.json
```

### 配置项（CLI 与环境变量）

| CLI 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--listen` | `PIGCODE_RELAY_LISTEN` | `127.0.0.1:18765` | 监听地址与端口 |
| `--token` | `PIGCODE_RELAY_TOKEN` | 无（fail-closed） | 共享鉴权令牌（经 SHA-256 常量时间校验） |
| `--tls-cert` | `PIGCODE_RELAY_TLS_CERT` | 无 | 直连 WSS 的 PEM 证书链路径（须与 `--tls-key` 成对提供） |
| `--tls-key` | `PIGCODE_RELAY_TLS_KEY` | 无 | 直连 WSS 的 PEM 私钥路径（采用 `rustls` + `ring`） |
| `--status-file` | `PIGCODE_RELAY_STATUS_FILE` | 无 | 主机状态原子落盘 JSON 路径（临时文件 + `sync_all` + `rename`） |
| `--heartbeat-seconds` | `PIGCODE_RELAY_HEARTBEAT_SECONDS` | `25` | WS Ping 心跳周期（超时阈值为 2 倍周期，默认 `50s`） |
| `--control-timeout-seconds` | `PIGCODE_RELAY_CONTROL_TIMEOUT_SECONDS` | `5` | 建连后首帧控制消息超时秒数 |
| `--max-peers-per-host` | `PIGCODE_RELAY_MAX_PEERS_PER_HOST` | `32` | 单主机最大并发对端连接数 |
| `--max-watchers-per-host` | `PIGCODE_RELAY_MAX_WATCHERS_PER_HOST` | `32` | 单主机最大并发状态监听者数 |
| `--outbound-queue-capacity` | `PIGCODE_RELAY_OUTBOUND_QUEUE_CAPACITY` | `64` | 单连接有界发送队列容量 |

## 线协议 v1 概览

协议互操作黄金夹具位于 [testdata/relay-v1.json](./testdata/relay-v1.json)。

- **健康探活**：`GET /healthz` → `200 OK` `{"status":"ok","version":1}`（免令牌）。
- **WebSocket 入口**：`GET /ws/v1/connect`，首帧文本控制帧上限 `8192 B`、`hostId` 为 64 位小写 hex：
  1. `relay.probe` → 回复 `relay.probeResult`（`ok` / `token-rejected` / `incompatible`）后关闭连接；
  2. `relay.host` → 回复 `relay.result`（`heartbeatSeconds`、`capabilities`、`extensions`），同 `hostId` 重连会原子顶替旧主机并关闭其全部已连对端；
  3. `relay.peer` → 主机不在线或处于显式退场态时返回 `offline`，达到单主机并发上限返回 `busy`；准入时分配非零 `u32` `session`，先向主机发 `relay.open`，再向对端发 `relay.result`；
  4. `relay.watch` → 达到监听上限返回 `relay.result`（`busy`），准入后直接推送首帧与变更 `relay.status`（`online` / `offline` / `sleeping` / `exited` / `restarting`，`lastOnlineAt` 恒序列化为毫秒时间戳或 `null`）。
- **二进制密文盲转**：
  - 对端 ↔ 中继：`Binary(ciphertext)`，严格限制 `1..=65535 B`；
  - 中继 ↔ 主机：`Binary(u32_be(session) || ciphertext)`，严格限制 `5..=65539 B` 且 `session != 0`。
- **心跳与重启状态恢复**：
  - WS 协议层每 `25s` 发送 Ping（`50s` 超时断连），同时支持主机应用层 `relay.ping` / `relay.pong` 与退场通知 `relay.hostState`（`sleeping` / `exited` / `restarting`，立刻断开该主机全部对端并持久化）。
  - 中继重启加载 `--status-file` 时，仅保留显式退场态（`sleeping` / `exited` / `restarting`），其余状态（含崩溃前的 `online`）统一复位为 `offline` 并保留 `lastOnlineAt`。

## 部署

### Docker

```bash
docker build -t pigcode-relay .
docker run -d --name pigcode-relay \
  -p 127.0.0.1:18765:18765 \
  -e PIGCODE_RELAY_TOKEN="replace-with-strong-random-token" \
  -v pigcode-relay-data:/var/lib/pigcode-relay \
  pigcode-relay
```

生产环境建议在前端配置 TLS 终结（如 Nginx / Caddy 转发 `wss://` 到 `127.0.0.1:18765`），或直接传入 `--tls-cert` 与 `--tls-key` 启用内置 `rustls` WSS。

### systemd

参考 [deploy/pigcode-relay.service](./deploy/pigcode-relay.service)：

1. 将编译产物安装到 `/usr/local/bin/pigcode-relay`；
2. 创建系统用户 `pigcode-relay` 与权限为 `0600` 的 `/etc/pigcode-relay/relay.env`（写入 `PIGCODE_RELAY_TOKEN=...`）；
3. 复制单元文件至 `/etc/systemd/system/pigcode-relay.service` 并执行 `systemctl enable --now pigcode-relay`。

## 开发与验证

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT — see [LICENSE](./LICENSE).
