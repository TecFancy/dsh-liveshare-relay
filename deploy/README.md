# Deployment

The relay is a single Node process (Node >= 24) that only needs a writable data directory.
Put a TLS reverse proxy in front of it; the relay does its own authentication.

## 1. Install

```sh
sudo useradd --system --home /var/lib/dsh-liveshare-relay --shell /usr/sbin/nologin relay
sudo mkdir -p /etc/dsh-liveshare-relay /var/lib/dsh-liveshare-relay
sudo chown relay:relay /var/lib/dsh-liveshare-relay
sudo chmod 700 /var/lib/dsh-liveshare-relay

# either from npm (recommended) — /opt/dsh-liveshare-relay must NOT exist yet,
# otherwise `ln -s` creates the link *inside* it and systemd cannot find lib/main.js
sudo npm install -g dsh-liveshare-relay
sudo ln -s "$(sudo npm root -g)/dsh-liveshare-relay" /opt/dsh-liveshare-relay
test -f /opt/dsh-liveshare-relay/lib/main.js && echo "entrypoint ok"

# or from a checkout — `npm run build` needs typescript, so install dev deps first
sudo rsync -a --exclude node_modules --exclude .git ./ /opt/dsh-liveshare-relay/
cd /opt/dsh-liveshare-relay && sudo npm ci && sudo npm run build && sudo npm prune --omit=dev
```

## 2. Configure

`deploy/` ships with the package, so the commands below work either from a checkout or
from the installed copy at `/opt/dsh-liveshare-relay/deploy`.

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/relay.env.example /etc/dsh-liveshare-relay/relay.env
sudo chmod 600 /etc/dsh-liveshare-relay/relay.env
# edit RELAY_SIGNING_SECRET and RELAY_PUBLIC_URL
```

Generate a password hash for `users.yaml`:

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/users.yaml.example /etc/dsh-liveshare-relay/users.yaml
dsh-liveshare-relay hash-password 'your-password'   # paste the output into users.yaml
# systemd reads relay.env as root, but the relay process reads users.yaml as User=relay:
sudo chown root:relay /etc/dsh-liveshare-relay/users.yaml
sudo chmod 640 /etc/dsh-liveshare-relay/users.yaml
test -r /etc/dsh-liveshare-relay/users.yaml && echo "readable by you; systemd user needs 'relay' group"
```

## 3. Run under systemd

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/dsh-liveshare-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dsh-liveshare-relay
curl -s http://127.0.0.1:8787/__liveshare/health
```

The unit uses `WorkingDirectory=/opt/dsh-liveshare-relay` and the relative entry point
`lib/main.js`, which works for both the symlink and the copy layout above. Adjust `User=`,
`WorkingDirectory=`, `EnvironmentFile=` and `ReadWritePaths=` if you use different paths.

## 4. TLS reverse proxy (Caddy example)

```
relay.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8787 {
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

Do **not** add HTTP Basic Auth in front of this relay: it authenticates owners itself
(login + PKCE + signed credentials). A proxy-level password would only break the DSH
share popup and does not add a second security boundary.

The admin API is token-only: `RELAY_ADMIN_TOKEN` is the sole credential and no role in
the user store authenticates it. Keep `RELAY_ADMIN_LOCALHOST_ONLY=true` (the default)
on a proxied deployment: the relay then accepts admin requests only when both the TCP
peer and, with `RELAY_TRUST_PROXY=true`, the `X-Forwarded-For` client are loopback, so
`https://relay.example.com/__liveshare/admin/*` from the internet is refused with `403`
before the token is even looked at. Operate the admin API locally instead — on the relay
host, over an SSH tunnel (`ssh -L 8787:127.0.0.1:8787 relay-host`), or from a shell that
runs the CLI. Set `RELAY_ADMIN_LOCALHOST_ONLY=false` only if the admin API really has to
be reachable through the proxy; the token is then the only boundary.

## 5. Point DSH at the relay

In the DSH share dialog, enter the relay base URL (`https://relay.example.com`) once; the
owner state file keeps it for later shares. The share link that DSH produces looks like
`https://relay.example.com/?shareId=...`.

## 6. Verify

```sh
# health
curl -s https://relay.example.com/__liveshare/health

# anonymous authorization must be refused
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  https://relay.example.com/__liveshare/owner-authorize \
  -d "state=s&code_challenge=c&instance=i&origin=http://a.com"
# expect 401
```

Then create a share in DSH, open the link in another browser, sign in as a viewer, and
confirm the shared Session renders.

## Upgrade and rollback

```sh
sudo npm install -g dsh-liveshare-relay@latest
sudo systemctl restart dsh-liveshare-relay
```

Shares live in the relay's SQLite database and are re-registered by the owning DSH host on
reconnect, so a relay restart does not invalidate links. Keep the data directory when
rolling back: a newer schema is migrated forward in place (migrations are additive).

## Differences from `dsh-crossdesk-relay`

| Topic | `dsh-crossdesk-relay` | this relay |
|---|---|---|
| Owner authentication | none (anyone can obtain a 30-day credential) | real login + PKCE |
| Viewer authentication | automatic guest | real login |
| Share ownership | unbound | bound to the owner row |
| Login rate limiting | none | yes |
| Asset cache bound | none (observed 3.3 GB RSS) | 64 MB default |
| Stream limits | none | bounded per viewer and per share |
| Source available | library only | this repository |
