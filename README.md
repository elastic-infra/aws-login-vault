# aws-login-vault

A Go reimplementation of AWS CLI v2's `aws login` (Management Console authentication). It persists the temporary credentials in the **OS secure store** (macOS Keychain / Linux SecretService / Pass / KeyCtl) so that the AWS CLI / SDKs can consume them transparently via `credential_process`. The basic flow is PKCE + DPoP + a local callback server; for use over SSH it also supports the CROSS_DEVICE flow (`--remote`).

## Features

- **SAME_DEVICE flow**: PKCE + DPoP + a local callback server + automatic browser launch
- **OS secure store integration**: macOS uses a dedicated Keychain; Linux picks automatically from SecretService (GNOME Keyring / KWallet) / Pass (gpg-agent) / KeyCtl (kernel keyring)
- **Automatic refresh**: `export` refreshes the token automatically when fewer than 60 seconds remain (the same DPoP key is reused)
- **AssumeRole**: `export --role <arn>` caches the STS AssumeRole result. `source_identity` is opt-in
- **auto-login (opt-in)**: `--auto-login` opens the browser automatically when the profile is unauthenticated (rejected over SSH)
- **credential_process compatible**: emits AWS credential_process v1 protocol JSON on stdout
- **Concurrency safe**: a per-profile file lock prevents token races when `aws` is invoked in parallel

## Supported platforms

- **macOS** (Keychain backend; cgo required)
- **Linux** (one of SecretService / Pass / KeyCtl; see prerequisites below)
- Go 1.26+ (build time)

## Install

### From source

```bash
go install github.com/elastic-infra/aws-login-vault/cmd/aws-login-vault@latest
```

### Binary (tagged release)

Download the tar.gz that matches your OS / architecture from GitHub Releases:

```
aws-login-vault_<version>_darwin_amd64.tar.gz
aws-login-vault_<version>_darwin_arm64.tar.gz
aws-login-vault_<version>_linux_amd64.tar.gz
aws-login-vault_<version>_linux_arm64.tar.gz
```

Extract the archive and place `aws-login-vault` somewhere on your `$PATH`.

## Usage

### First login

```bash
aws-login-vault login --profile dev --region us-east-1
```

A browser opens and shows the AWS Sign-In page. After authentication, the temporary credentials are stored in the OS secure store.

- **macOS**: the first run prompts for the keychain password and an Always Allow dialog
- **Linux SecretService**: stored in the existing login keyring (GNOME / KDE)
- **Linux Pass**: creates `~/.password-store/aws-login-vault/profile/<name>.gpg`

### Logging in from a remote machine (over SSH)

In environments where the local browser cannot reach the callback server, use `--remote` (the CROSS_DEVICE flow):

```bash
# Inside the SSH session on the remote host
aws-login-vault login --remote --profile dev --region us-east-1
```

1. The CLI prints the authorize URL on stderr
2. Open that URL in a browser on your **local machine** and authenticate
3. Copy the verification code (a base64 string) shown in the browser after auth
4. Paste it into the terminal on the remote host and press Enter
5. Login succeeds and is persisted to the store

`--remote` requires interactive paste, so it cannot be used through `credential_process` (e.g. `export --auto-login`); only SAME_DEVICE works there. Automatic refresh on the remote host still works through the `export` path once the initial login is in place.

### `~/.aws/config`

```ini
[profile dev]
credential_process = aws-login-vault export --profile dev --format json
region = us-east-1

# Native AWS AssumeRole (lightest path when you do not need source_identity)
[profile dev-admin]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = dev

# AssumeRole through aws-login-vault (use this when you need source_identity, etc.)
[profile dev-ops]
credential_process = aws-login-vault export --profile dev --role arn:aws:iam::123456789012:role/Ops --source-identity auto --format json
region = us-east-1
```

### Command reference

```
aws-login-vault [--backend B] login   [--profile NAME] [--region R] [--force] [--remote]
aws-login-vault [--backend B] logout  [--profile NAME]
aws-login-vault [--backend B] list
aws-login-vault [--backend B] export  [--profile NAME] [--format json|env]
                                      [--role ARN] [--role-session-name NAME]
                                      [--source-identity auto|<val>] [--role-duration DUR]
                                      [--policy-arn ARN]... [--auto-login]
aws-login-vault [--backend B] server  [--profile NAME] [--role ARN] [--role-session-name NAME]
                                      [--source-identity auto|<val>] [--role-duration DUR]
                                      [--policy-arn ARN]... [--auto-login] [-- command [args...]]
aws-login-vault [--backend B] show    PROFILE [--reveal]
```

| Command | Role |
|---|---|
| `login` | Run the SAME_DEVICE flow and persist to the store. Overwrites unconditionally when `sub` matches an existing session; `--force` is required on mismatch |
| `logout` | Remove the profile's login_session and every cached assumed-role entry tied to it from the store |
| `list` | List stored profiles |
| `export` | Print credential_process JSON / shell env on stdout. Refreshes before expiry; `--role` triggers AssumeRole |
| `server` | Run a local ECS container credential server (`AWS_CONTAINER_CREDENTIALS_FULL_URI`). With a trailing command it sets the env and execs it; without one it prints the env and blocks until interrupted. Refreshes per request; `--role` triggers AssumeRole |
| `show` | Inspect stored entries (secrets are masked; `--reveal` prints them in plain text) |

### `export` options

| Flag | Meaning | Default |
|---|---|---|
| `--profile` | Profile key in the store | `default` |
| `--format` | `json` (credential_process v1) or `env` (`export AWS_…=`) | `json` |
| `--role` | Target role ARN for STS AssumeRole | (unset; specifying it switches to AssumeRole mode) |
| `--role-session-name` | Override RoleSessionName | derived from `sub` |
| `--source-identity` | `auto` (derived from `sub`) or any literal value | unset (SetSourceIdentity is not sent) |
| `--role-duration` | DurationSeconds for AssumeRole | 1h |
| `--policy-arn` | Managed policy ARN passed as an AssumeRole session policy. Repeatable, up to 10. Requires `--role`; inline policies are not supported | unset |
| `--auto-login` | Run login automatically when unauthenticated (rejected over SSH) | enable globally with `AWS_LOGIN_VAULT_AUTO_LOGIN=1` |

### Store backend

`--backend` (root persistent flag) forces a specific secure store. Without it, the historical auto-detect order is used.

| Flag / env | Allowed values | Behavior |
|---|---|---|
| `--backend` | `keychain`, `secret-service`, `pass`, `keyctl` | Forces the named backend. If it is unavailable on the host, the command fails immediately (no silent fallback) |
| `AWS_LOGIN_VAULT_BACKEND` | same as above | Default for `--backend`. Useful for shells that always want the same backend |

Common use case: on a Linux GUI session where `gnome-keyring` is running, the default order picks SecretService. Pass `--backend pass` (or set `AWS_LOGIN_VAULT_BACKEND=pass`) to use the on-disk gpg-encrypted store instead.

### auto-login

When `--auto-login` (or the environment variable `AWS_LOGIN_VAULT_AUTO_LOGIN=1`) is set, `export` attempts auto-login as follows:

```
$SSH_CONNECTION / $SSH_TTY is set → error (browser cannot reach a remote box)
otherwise                         → launch browser → wait for auth → emit creds
                                    if the browser fails to open, print the URL on stderr and exit 1
                                    if a session was already saved for the profile and the resulting sub differs, error out
```

To honor the `credential_process` contract, **stdin is never read** (no interactive prompt).

Like `login`, auto-login refuses to overwrite an existing session when the new `sub` differs (prevents silent account takeover when the browser is signed in to a different AWS account). The very first save for a profile is not guarded — it has no prior sub to compare against. Recover with `aws-login-vault login --profile NAME --force`, or `logout` first.

### AssumeRole cache

`export --role` results are cached in the store under the key `assumed/<profile>/<sha256(role-arn[, policy-arns...])>[/<source-identity>]`. AssumeRole is rerun once fewer than 5 minutes remain (the aws-vault style strategy). `logout` also drops every assumed entry tied to the profile.

### `server` (ECS credential server)

`server` runs a local ECS container credential server bound to `127.0.0.1` on a random port, an alternative to `credential_process` for long-running tooling. Each request re-fetches and refreshes credentials, so the consumer never has to deal with expiry. It accepts the same `--role` / `--source-identity` / `--role-duration` / `--policy-arn` / `--auto-login` flags as `export`.

Two modes, selected by whether a command is given (a leading `--` is optional; use it when the command has its own flags):

```sh
# exec mode: set the container env and run the command (its exit code is propagated)
aws-login-vault server --profile dev -- aws s3 ls
aws-login-vault server --profile dev --role arn:aws:iam::123456789012:role/Ops -- terraform plan

# block mode: print the env to set elsewhere, then wait until interrupted
aws-login-vault server --profile dev
#   export AWS_CONTAINER_CREDENTIALS_FULL_URI=http://127.0.0.1:51234
#   export AWS_CONTAINER_AUTHORIZATION_TOKEN=<token>
```

In exec mode the child inherits the two `AWS_CONTAINER_*` variables (plus `AWS_REGION` / `AWS_DEFAULT_REGION`), and static credential / profile variables (`AWS_ACCESS_KEY_ID`, `AWS_PROFILE`, …) are stripped so the container provider wins. Signals are forwarded to the child, and its exit code becomes the process exit code.

| Flag | Meaning | Default |
|---|---|---|
| `--profile` | Profile key in the store | `default` |
| `--role` | Target role ARN for STS AssumeRole | (unset; specifying it switches to AssumeRole mode) |
| `--role-session-name` | Override RoleSessionName | derived from `sub` |
| `--source-identity` | `auto` (derived from `sub`) or any literal value | unset (SetSourceIdentity is not sent) |
| `--role-duration` | DurationSeconds for AssumeRole | 1h |
| `--policy-arn` | Managed policy ARN passed as an AssumeRole session policy. Repeatable, up to 10. Requires `--role`; inline policies are not supported | unset |
| `--auto-login` | Run login automatically when unauthenticated (rejected over SSH) | enable globally with `AWS_LOGIN_VAULT_AUTO_LOGIN=1` |

## Inspecting the store

### macOS (Keychain)

```bash
# File: ~/Library/Keychains/aws-login-vault.keychain-db
security dump-keychain ~/Library/Keychains/aws-login-vault.keychain-db | grep aws-login-vault
security find-generic-password -s aws-login-vault -a profile/default ~/Library/Keychains/aws-login-vault.keychain-db
security delete-keychain ~/Library/Keychains/aws-login-vault.keychain-db   # wipe everything
```

### Linux SecretService (GNOME Keyring / KWallet)

```bash
secret-tool lookup service aws-login-vault account profile/default
# GUI: inspect the "aws-login-vault" collection in Seahorse (GNOME) / KWalletManager (KDE)
```

### Linux Pass

```bash
pass list aws-login-vault
pass show aws-login-vault/profile/default
```

### Linux KeyCtl (session-scoped)

```bash
keyctl list @s   # list entries; reference individual ones by their numeric ID
```

## Linux prerequisites

### SecretService (recommended, desktop environments)

No extra setup is needed inside a GNOME / KDE session. It is used automatically when `gnome-keyring-daemon` or `kwalletd` is running.

### Pass (headless / over SSH)

Setup:

```bash
sudo apt install pass     # debian/ubuntu (or the equivalent for your distro)
gpg --gen-key             # generate a GPG key (if you do not have one)
pass init <gpg-key-id>    # initialize ~/.password-store
```

If gpg-agent prompts to unlock while `aws` invokes `credential_process`, the call hangs. Run `pass show <anything>` once beforehand to start the agent and warm its cache. Extending `default-cache-ttl` in `gpg-agent.conf` makes day-to-day operation easier:

```
# ~/.gnupg/gpg-agent.conf
default-cache-ttl 28800   # 8h
max-cache-ttl 28800
```

### KeyCtl

Session-scoped. Because entries vanish on reboot / logout, KeyCtl is treated as a fallback for `credential_process` after SecretService / Pass.

### Backend selection order

Auto-detect priority is: **SecretService → Pass → KeyCtl**, and the first available one is picked. To override, pass `--backend pass` (or set `AWS_LOGIN_VAULT_BACKEND=pass`); see [Store backend](#store-backend) above. Selection is strict — if the named backend is unavailable on the host, the command exits with an error rather than falling back silently.

## Limitations / known issues

- **No Windows support**: a future WinCred backend is under consideration
- **Lifetime of temporary credentials**: the AWS Sign-In API's `ExpiresIn` is at most 900 seconds (15 minutes). The refresh path extends the effective lifetime
- **Login session limit**: the login session ends when the selected console session does (its sign-in time + the principal's session duration, at most 12 hours), and refreshing does not extend it. At login (or on the first refresh while it is still unknown), aws-login-vault looks up that end time with `IntrospectOAuth2TokenWithIAM` (shown as `sessionExpiry` by `show`), caps credential expiration to it, and asks for a new `login` (or runs `--auto-login`) once it is reached. A login before then would reuse the still-active console session and get the same end time back, so the cached credentials are served until the end instead. This needs the IAM action `signin:IntrospectOAuth2Token`. Without it, login prints a warning, the end time stays unknown, and credentials near the limit can fail with `ExpiredToken` for up to ~15 minutes until the next `login`
- **DPoP private key**: the same key is reused throughout the entire refresh lifetime (`cnf.jkt` binding). Discard it with `logout` if it is exposed

## License

MIT License. See [LICENSE](LICENSE).
