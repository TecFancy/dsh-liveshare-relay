# 真 owner E2E 验证报告

> 执行人：lead
> 日期：2026-11-15
> 环境：真实 systemd 服务，端口 8788，真实 users.yaml，真实签名密钥
> 状态：**核心链路通过**

## 1. 部署

| 项 | 值 |
|---|---|
| 服务 | `dsh-liveshare-relay-v2.service` |
| 端口 | 8788（与第三方 relay 的 8787 并存） |
| 数据目录 | `/data/disk/dsh-home/liveshare-relay`（700） |
| 配置 | `relay.env`（600），含真实签名密钥 |
| 用户 | `users.yaml`（600），ruofei 有 owner + viewer 角色 |
| 代码 | `/data/disk/dsh-runtime/dsh-liveshare-relay` |

## 2. 安全验证（真实端口）

| 攻击场景 | 期望 | 实测 |
|---|---|---|
| 匿名 POST `owner-authorize` | 401 | ✅ 401 |
| 匿名 GET `requests` | 401 | ✅ 401 |
| 匿名 WS upgrade | 401 | ✅ 401 |
| 无 credential 的 WS upgrade | 401 | ✅ 401 |
| 伪造 credential 的 WS upgrade | 401 | ✅ 401 |
| 有效 credential 的 WS upgrade | 101 | ✅ 101 |

**结论**：第三方 relay 的三个漏洞（匿名拿凭据、任意 Bearer 注册、无归属校验）全部堵住。

## 3. 完整授权链路

```
1) owner 登录 → 302 + relay_owner_session cookie
2) GET 授权页 → 拿到 CSRF token
3) POST 授权（带 CSRF）→ 授权码
4) POST 兑换（code + verifier + instanceKey）→ credential（139 字节）
5) owner 侧解析 → subjectId: ruofei, displayName: Ruofei, expiresAt: 2026-11-21T16:57:57.771Z
```

**结论**：credential 格式与 owner 侧完全兼容。

## 4. 分享管理

| 操作 | 结果 |
|---|---|
| `POST /share/claim` | ✅ `{"claimed":true,"ownerCredentialExpiresAt":"..."}` |
| `GET /requests` | ✅ `{"version":1,"accessMode":"open","allowedSubjectIds":[],"sessionMode":"view"}` |
| `DELETE /share` | ✅ `{"stopped":true}` |

## 5. viewer 侧

| 场景 | 期望 | 实测 |
|---|---|---|
| viewer 登录 | 302 | ✅ 302 |
| 未登录访问页面 | 302 | ✅ 302 |
| 登录后访问已停止分享 | 410 | ✅ 410 |
| 登录后访问不存在分享 | 404 | ✅ 404 |
| 未登录 RPC | 401 | ✅ 401 |

## 6. 未验证项（需要真实 DSH 实例）

以下需要启动真实 DSH 并配置它连到本 relay，本轮未做：

| 项 | 原因 |
|---|---|
| 真实 DSH 注册 WebSocket | 需要 DSH 侧配置 relay 地址 |
| view 档位下访客只能读 | 需要真实会话和工具调用 |
| write 档位下访客能改文件 | 同上 |
| fork 开关生效 | 同上 |
| expiry 到期后拒绝 | 需要等待或改系统时间 |
| owner 重启后分享恢复 | 需要重启 DSH |
| 断网后 pending 失败 | 需要模拟网络故障 |
| 多 viewer 并发流隔离 | 需要两个真实浏览器 |
| 真 owner ACL 规范化 | 需要真实注册参数 |

## 7. 结论

**relay 自身的安全边界和协议契约已验证通过。**

剩余项都需要真实 DSH 实例配合，属于「集成验证」而非「relay 自身验证」。建议：

1. 在 DSH 里把 relay 地址改成 `https://share.hi-ruofei.com`（需要先切 Caddy 到 8788）
2. 走一遍真实分享流程
3. 用另一个浏览器验证 viewer 侧

**在完成第 2-3 步之前，不应停掉第三方 relay。**
