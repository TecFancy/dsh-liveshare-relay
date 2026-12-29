#!/usr/bin/env node
/**
 * CLI entry for `dsh-liveshare-relay`.
 *
 * Configuration is entirely environment variables (see README). This wrapper only adds the
 * conveniences a published package needs before handing control to the compiled server:
 * `--help` / `--version`, a password-hash helper for users.yaml, and the local CLI groups
 * (`user`, `share`) that work on the SQLite store without starting the server.
 */
import { readFileSync } from "node:fs";

const USAGE = `dsh-liveshare-relay — self-hosted relay for DeepSeek Harness LiveShare sessions

Usage:
  dsh-liveshare-relay                 start the relay (all configuration via environment)
  dsh-liveshare-relay --help          show this help
  dsh-liveshare-relay --version       print the package version
  dsh-liveshare-relay hash-password <password>
                                      print a users.yaml password hash (scrypt)
  dsh-liveshare-relay user <command>  manage users in the SQLite store
  dsh-liveshare-relay share <command> manage share policy in the SQLite store

User commands:
  user add <id> [--password <p>] [--no-password] [--display-name <n>] [--role <role>...]
  user remove <id>                    soft delete (kept for restore)
  user restore <id>                   restore a soft-deleted user
  user purge <id> --force             permanently delete a user
  user list [--deleted]               active users / soft-deleted users
  user reset-password <id> [--password <p>]
  user set-role <id> --role <role> [--remove]
  user disable <id>
  user enable <id>
  user invite [--ttl 30m|12h|7d]      issue an invite link (needs RELAY_PUBLIC_URL)
  user invites                        list invites with status and usedBy
  user invite-revoke <inviteId>       revoke a pending invite
  user import <path>
  user export <path>

Share commands:
  share set-policy <shareId> watch-only|interactive
  share show-policy <shareId>

Required environment:
  RELAY_SIGNING_SECRET    base64url secret, >= 32 bytes, signs owner credentials

Common environment:
  RELAY_USERS_FILE        path to users.yaml; merged into SQLite on every start
                          (new users are added, existing rows are never overwritten;
                          needs an "owner" role to authorize a DSH host)
  RELAY_HOST              listen address (default 127.0.0.1)
  RELAY_PORT              listen port (default 8787)
  RELAY_DATABASE_PATH     SQLite file (default ./data/relay.db)
  RELAY_PUBLIC_URL        public base URL, decides the Secure cookie flag
  RELAY_TRUST_PROXY       trust X-Forwarded-For / X-Forwarded-Proto (default false)
  RELAY_ADMIN_TOKEN       enables the admin API (empty = disabled)
  RELAY_ADMIN_LOCALHOST_ONLY  restrict admin API to loopback (default true)
  RELAY_LOG_ENABLED       enable logging (default false)
  RELAY_LOG_LEVEL         error|warn|info|debug|trace (default info)
  RELAY_LOG_FORMAT        json|text (default json)
  RELAY_LOG_DEST          stdout|stderr|<file> (default stderr)
  RELAY_AUTH_PROVIDERS    comma-separated provider ids (default local-password)

Full configuration and deployment notes: https://github.com/TecFancy/dsh-liveshare-relay
`;

const argv = process.argv.slice(2);

// Один if/else-конвейер вместо последовательных process.exit(): `exit()` обрывает
// процесс до слива stdout, и `dsh-liveshare-relay --version | head` терял вывод.
if (argv.includes("--help") || argv.includes("-h")) {
  process.stdout.write(USAGE);
} else if (argv.includes("--version") || argv.includes("-v")) {
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  process.stdout.write(`${String(pkg.version)}\n`);
} else if (argv[0] === "hash-password") {
  const password = argv[1];
  if (password === undefined || password === "") {
    process.stderr.write(
      "usage: dsh-liveshare-relay hash-password <password>\n",
    );
    process.exitCode = 2;
  } else {
    const { hashPassword } = await import("../lib/auth/users.js");
    process.stdout.write(`${await hashPassword(password)}\n`);
  }
} else if (argv.length > 0 && !argv[0].startsWith("-")) {
  // Любая позиционная команда (`user`, `share`, …) уходит в локальный CLI.
  // Неизвестная команда получает usage и код 2 от runCli, а не стартует сервер.
  const { runCli } = await import("../lib/cli/index.js");
  process.exitCode = await runCli(argv);
} else {
  const { main } = await import("../lib/main.js");
  await main();
}
