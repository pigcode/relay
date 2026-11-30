# Pigcode Relay

[Pigcode](https://github.com/pigcode/pigcode) 的独立盲转中继与 APNs 推送服务（MIT 开源）。

## 定位与安全边界

- **端到端盲转**：仅在主机（Host）、桌面端（Desktop）与手机端（Mobile）之间透传 Noise IK 端到端加密帧，不解密会话、文件或凭据明文。
- **零敏感数据持久化**：仅在内存中维护在线路由表与最后在线状态，不存储会话历史。
- **推送唤醒**：在移动设备离线或后台挂起时，通过 APNs 发送无明文内容的唤醒通知。
- **支持自托管**：独立部署、零私有仓库依赖，方便用户自建私有中继节点。

## 当前状态

当前为初始仓库占位（M0 阶段），待端侧 `pigcode-protocol` 与 `pigcode-host` 协议定型后落地具体服务实现与 Docker/systemd 部署模板。

## License

MIT — see [LICENSE](./LICENSE).
