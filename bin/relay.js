#!/usr/bin/env node
/**
 * CLI entry for `dsh-liveshare-relay`.
 *
 * Configuration is entirely environment variables (see README). This wrapper only adds the
 * two conveniences a published package needs: `--help` / `--version`, and a password-hash
 * helper for users.yaml, before handing control to the compiled server.
 */
import { readFileSync } from 'node:fs'

const USAGE = `dsh-liveshare-relay — self-hosted relay for DeepSeek Harness LiveShare sessions

Usage:
  dsh-liveshare-relay                 start the relay (all configuration via environment)
  dsh-liveshare-relay --help          show this help
  dsh-liveshare-relay --version       print the package version
  dsh-liveshare-relay hash-password <password>
                                      print a users.yaml password hash (scrypt)

Required environment:
  RELAY_SIGNING_SECRET    base64url secret, >= 32 bytes, signs owner credentials

Common environment:
  RELAY_USERS_FILE        path to users.yaml (default ./data/users.yaml); needs at least
                          one user, and an "owner" role to authorize a DSH host
  RELAY_HOST              listen address (default 127.0.0.1)
  RELAY_PORT              listen port (default 8787)
  RELAY_DATABASE_PATH     SQLite file (default ./data/relay.db)
  RELAY_PUBLIC_URL        public base URL, decides the Secure cookie flag
  RELAY_TRUST_PROXY       trust X-Forwarded-For / X-Forwarded-Proto (default false)

Full configuration and deployment notes: https://github.com/TecFancy/dsh-liveshare-relay
`

const argv = process.argv.slice(2)

if (argv.includes('--help') || argv.includes('-h')) {
  process.stdout.write(USAGE)
  process.exit(0)
}

if (argv.includes('--version') || argv.includes('-v')) {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  process.stdout.write(`${String(pkg.version)}\n`)
  process.exit(0)
}

if (argv[0] === 'hash-password') {
  const password = argv[1]
  if (password === undefined || password === '') {
    process.stderr.write('usage: dsh-liveshare-relay hash-password <password>\n')
    process.exit(2)
  }
  const { hashPassword } = await import('../lib/auth/users.js')
  process.stdout.write(`${await hashPassword(password)}\n`)
  process.exit(0)
}

const { main } = await import('../lib/main.js')
await main()
