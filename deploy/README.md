# Deployment

## 并行部署（推荐）

先在新端口跑起来，验证通过后再切换。

### 1. 准备目录

```sh
sudo mkdir -p /data/disk/dsh-home/liveshare-relay
sudo chown ubuntu:ubuntu /data/disk/dsh-home/liveshare-relay
sudo chmod 700 /data/disk/dsh-home/liveshare-relay
```

### 2. 生成配置

```sh
cp deploy/relay.env.example /data/disk/dsh-home/liveshare-relay/relay.env
chmod 600 /data/disk/dsh-home/liveshare-relay/relay.env
# 编辑 relay.env，填入 RELAY_SIGNING_SECRET
```

### 3. 建用户

```sh
cd /data/disk/dsh-runtime/dsh-liveshare-relay
node -e "import('./lib/auth/users.js').then(m => m.hashPassword(process.argv[1]).then(console.log))" 'your-password'
```

把输出填进 `users.yaml`：

```yaml
users:
  alice:
    subjectId: alice
    displayName: Alice
    password: scrypt$<salt>$<hash>
    roles:
      - owner
      - viewer
```

### 4. 部署代码

```sh
sudo mkdir -p /data/disk/dsh-runtime/dsh-liveshare-relay
sudo rsync -a --delete \
  --exclude node_modules --exclude .git \
  ./ /data/disk/dsh-runtime/dsh-liveshare-relay/
cd /data/disk/dsh-runtime/dsh-liveshare-relay
npm ci --omit=dev
npm run build
```

### 5. 装 systemd unit

```sh
sudo cp deploy/dsh-liveshare-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dsh-liveshare-relay
sudo systemctl status dsh-liveshare-relay
```

### 6. Caddy 反代

在 `/etc/caddy/Caddyfile` 加：

```
share.hi-ruofei.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8788 {
        header_up Host {host}
        header_up X-Forwarded-For {http.request.remote.host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

```sh
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

**注意**：本 relay 自己做认证，**不需要** Caddy 的 Basic Auth。这与第三方 relay 不同——那个的 `owner-authorize` 无鉴权，必须靠反代兜底。

### 7. 验证

```sh
# 健康检查
curl -s https://share.hi-ruofei.com/__liveshare/health

# 匿名攻击必须失败
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  https://share.hi-ruofei.com/__liveshare/owner-authorize \
  -d "state=s&code_challenge=c&instance=i&origin=http://a.com"
# 期望 401
```

## 切换

1. 在 DSH 里点「分享」，把 relay 地址改成新地址
2. 走一遍 owner 登录 → 授权 → 分享
3. 用另一个浏览器登录 viewer，确认能看
4. 确认无误后停掉旧 relay：

```sh
sudo systemctl stop dsh-liveshare-relay   # 旧的第三方
sudo systemctl disable dsh-liveshare-relay
```

## 回滚

旧 relay 的代码和数据都还在，随时可以切回：

```sh
sudo systemctl start dsh-liveshare-relay
```

**注意**：分享不会迁移。切换后需要在 DSH 里重新分享。

## 与第三方 relay 的差异

| 项 | 第三方 `dsh-crossdesk-relay` | 本 relay |
|---|---|---|
| owner 认证 | **无**（任何人可拿凭据） | 真实登录 + PKCE |
| 访客认证 | 自动 guest | 真实登录 |
| 分享归属 | 无 | 数据库绑定 |
| 限速 | 无 | 有 |
| 缓存上限 | 无（实测 3.3GB） | 64MB |
| 流并发上限 | 无 | 8/viewer, 64/share |
| 源码可核对 | GitHub 404 | 本仓库 |
