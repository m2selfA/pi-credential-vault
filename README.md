# pi-credential-vault

A [Pi](https://pi.dev) extension for using credentials without pasting them into chat. Enter a value in a masked terminal dialog. The agent receives a reference such as `tmp:registry`, an environment name and an expiry, not the value. Review each proposed use of a temporary credential before the extension passes it to a child process.

## Install

Use Node.js 22.19 or later and the interactive Pi terminal. This is an independent MIT-licensed derivative, distributed here as a Git package. See [Provenance](#provenance) and [Security](SECURITY.md).

```sh
pi install git:github.com/m2selfA/pi-credential-vault
```

Run `/reload` in an existing Pi session. If you already load a local checkout, use that **instead** of installing a second copy. To pin a reviewed revision, append `@` and its full commit ID to the Git source.

## Try it without a real password

1. Ask Pi: “Use `vault_ask` for a temporary credential named `demo`. Do not run a command or save it.”
2. Enter a **dummy value** in the masked dialog, not in chat. Press Enter to submit or Esc to cancel.
3. If you submitted a value, run `/vault forget tmp:demo`. Temporary credentials expire after 15 minutes by default. This exercise does not require importing your existing logins.

## Features

- **Pluggable storage backends**:
  - `age` (default): an encrypted JSON vault (`~/.pi/agent/vault.age.json`) powered by `age-encryption`. Protect both the file and the separate identity. Do not commit keys, authentication files or session artifacts.
  - `keychain`: OS native credential store via `cross-keychain` (macOS Keychain, Linux Secret Service, Windows Credential Manager).
  - `passthrough`: compatible with Pi's native `~/.pi/agent/auth.json` plus a `vault-metadata.json` sidecar for descriptions and non-provider secrets.
- **Credential descriptions & selection guidance**:
  - Every stored entry (`api_key`, `oauth`, or generic `secret`) supports `description`, `usageHint` (when to use it), `tags`, and `envVar` (for `secret` entries).
  - Automatically injects a **non-secret** `vault_credentials` section during `before_agent_start` so Pi knows which credentials exist and when to choose each one without ever putting raw secrets into the prompt.
  - Preserves descriptions, tags, and hints automatically across OAuth token refreshes, re-logins, `/vault import`, and `/vault export`.
- **Native Pi provider integration**:
  - Wraps managed built-in providers and custom `models.json` providers via `pi.registerProvider(provider)`, preserving chat/image/classifier models, `models.json` overrides, headers, and OAuth refresh.
  - Resolves credentials from the vault even when `auth.json` has been pruned.
- **Agent tools**:
  - `vault_list` — filter `source` by `all` (default), `vault`, `ephemeral` or `external`. `available` describes the persistent backend only: `true` or `false` for `all`/`vault`, `null` (not checked) for `ephemeral`/`external`. Those two scoped queries skip persistent storage entirely. Session startup and optional prompt metadata injection perform their own checks.
  - `vault_ask` / `vault_forget` — collect secrets in a masked Pi terminal component; return or revoke temporary `tmp:` IDs.
  - `vault_save` — offer to copy one active temporary secret into `age` or `keychain` with explicit user approval. Never accepts the value itself.
  - `vault_grant` / `vault_revoke` — grant or revoke short-lived access to configured `ext:` locators. A grant is not approval to run a command.
  - `vault_describe` — set or update a credential's `description`, `usageHint`, `tags`, or `envVar` without changing its secret payload.
  - `vault_exec` — bind selected IDs to child environment variables or a single stdin stream. Output passes through redaction. The tool is not a shell sandbox or an interactive terminal.
  - `vault_use_provider` — switch Pi's active provider/model based on the credential best suited to the task.
- **`/vault` slash commands** for interactive and scripted management.

## Persistent credentials

For a **new** `age` vault, run `/vault setup` inside Pi, then `/vault verify`. Keep a protected backup of the identity separate from the encrypted vault. If a vault exists but cannot be opened, restore its original identity and verify the configured paths. Creating a new key will not recover it.

To add a new credential, enter the following command in Pi, then supply the value only in the masked prompt:

```text
/vault add github-work --type secret --env GITHUB_TOKEN --desc "Work GitHub access" --when "Only for work repositories" --tags work,github
```

Alternatively, ask Pi to save an active `tmp:` ID using `vault_save`. Review the destination and choose **Save credential**. Saving is not permission to run future commands.

Importing `auth.json` is optional. Back up the original first. `/vault import` leaves the source in place; `--prune` removes imported entries. Verify the target and your providers before considering removal. Do not prune native credentials required by excluded or exclusively managed providers.

## Asking without pasting into chat

1. Use the interactive Pi TUI. Tell the agent the purpose and service, **not** the password. It should check `vault_list`, use an existing ID if possible, or ask via `vault_ask`.
2. Check the request before entering a value in the **Pi Vault** dialog. Tab/Shift+Tab change fields; blank skips a field; Esc cancels all. By default Enter submits a single item, but opens **review** for multiple items. Review starts on `返回编辑` (edit); select `确认提交` with Tab, then press Enter to submit. Bracketed paste strips one final line ending. Embedded control characters or oversize input cancel capture. Avoid plaintext `--value`/`--key` flags: legacy scripted calls still accept them, but command history may retain them.
3. The agent receives a `tmp:` ID, inferred environment name and expiry, not the supplied text. Inspect the directory, full command, destinations and binding names before allowing a use. If a client reads a password from stdin, choose `stdinCredential`; otherwise use a documented environment variable. Only approve a program you trust.
4. `/vault forget tmp:registry` revokes that temporary key. Alternatively `vault_save` can propose a *new* permanent ID with `execPolicy: "ask"`. Denials leave the temporary ID alone. A verified save retires it. After an ambiguous write error, inspect the backend before retrying.

Example **tool inputs** (not shell commands). Use the ID actually returned by `vault_ask`; the client below is illustrative.

```json
{
  "vault_ask": {"items": [{"id": "registry", "envVar": "REGISTRY_TOKEN"}], "reason": "Authenticate the registry client"},
  "vault_exec": {"command": "example-client login --password-stdin", "stdinCredential": "tmp:registry"},
  "vault_save": {"id": "tmp:registry", "as": "registry-work", "description": "Work registry"}
}
```

`stdinCredential` sends the exact UTF-8 bytes then EOF, **no extra newline**. It does not also bind that value to the environment unless explicitly requested. This does not answer `/dev/tty`, interactive SSH, MFA or arbitrary mid-command prompts. A trusted CLI may persist its own credentials. A child and its descendants can access injected data. No credential is exported to Pi's parent environment by these flows.

## Framed input

Run `/vault` in the Pi terminal. Use the arrow keys and Enter to cycle the four **Input** settings; Esc exits settings and saves the selection. `/vault show` reports the active choices. The new defaults do not require an edit to existing settings. The choices belong to the user, not to `vault_ask` arguments.

- **Single** (default **B**) and **multiple** (default **E**) select a layout independently. A = compact, B = stacked card, C = centered overlay, D = one-at-a-time wizard, E = checklist, F = read the request before entering anything, G = always review, H = two columns. On narrow screens C keeps its input ownership but uses the card layout; H stacks. All views use a closed border when space permits.
- **Mask**: **M1** caps feedback at eight dots. M2 adds an exact grapheme count; M3 only distinguishes empty from filled. M3 still displays metadata and does not prevent observation of typing. The short-input note refers to literal-only filtering, not password strength.
- **Submit**: S1 submits immediately, **S2** reviews multiple items, S3 reviews every submission. G overrides S1/S2 and always reviews. In D with S2/S3, Enter advances until the last field. F starts on a read-only page; press Enter before typing. Bracketed paste on a read-only page cancels the request. Review lists proposed references, not credentials already created. When the list spans pages, step through it with PgDn; confirmation is available only on the last page. Resizing the dialog or losing Pi focus resets the review. A second Enter alone goes back to editing.
- **Controls**: Ctrl+U clears the current field. Esc/Ctrl+C cancels the whole input. Use PgUp/PgDn for long context. If the window is too small, enlarge it before typing. `/vault add` uses the same single-item display preferences but clearly labels permanent storage. Collecting a temporary reference never grants permission to run a command or save it permanently.

## Configuration

Settings live under the `pi-credential-vault` key in `~/.pi/agent/settings.json`:

```json
{
  "pi-credential-vault": {
    "backend": "age",
    "managedProviders": "all",
    "secretDialog": { "single": "B", "multiple": "E", "mask": "M1", "submit": "S2" },
    "excludeProviders": ["openai-codex"],
    "injectPromptContext": true,
    "age": {
      "vaultPath": "~/.pi/agent/vault.age.json",
      "identityPath": "~/.config/pi-vault/age.txt"
    },
    "keychain": {
      "service": "pi-credential-vault"
    }
  }
}
```

| Setting | Type | Default | Notes |
|---|---|---|---|
| `backend` | `"age" \| "keychain" \| "passthrough"` | `"age"` | Active storage backend |
| `managedProviders` | `"all" \| string[]` | `"all"` | Which LLM provider IDs are vault-managed |
| `excludeProviders` | `string[]` | `[]` | Providers left to native Pi or other extensions (e.g. `pi-multicodex`) |
| `injectPromptContext` | `boolean` | `true` | Inject non-secret credential summaries into `before_agent_start` |
| `execApproval` | `"ask"` / `"always"` / `"auto"` | `"ask"` | Stored environment bindings only. `ask` skips session/trusted/entry-auto; `always` always asks; `auto` skips unless entry policy is `ask`. |
| `ephemeralLifetimeMinutes` | integer 1–1440 | `15` | Lifetime for new temporary keys and external grants. Expired keys are unusable. |
| `enablePlaceholderSubstitution` | boolean | `true` | A named tool must **also** be explicitly permitted, and each use confirmed. |
| `referenceTools` | string array | `[]` | Exact names of reviewed non-shell tools. No wildcard; none enabled by default. |
| `externalSources` | object | absent | Explicit locator catalog only; see below. |
| `trustedExecCredentials` | `string[]` | `[]` | Stored environment bindings only; does not override `always` or entry `ask` |
| `age.vaultPath` | `string` | `~/.pi/agent/vault.age.json` | Encrypted vault path |
| `age.identityPath` | `string` | `~/.config/pi-vault/age.txt` | Age identity file (or `PI_VAULT_AGE_KEY` env var) |
| `age.recipients` | `string[]` | `[]` | Additional age recipients |
| `keychain.service` | `string` | `"pi-credential-vault"` | OS keychain service name |

## Approval and recovery boundaries

- If approval is required, only `ctx.mode === "tui"` **and** `ctx.hasUI` can authorize it. RPC, print, JSON and background contexts cannot substitute for a person. This check is mandatory; there is no `failClosedWithoutUI: false` opt-out. Do not turn on global `auto` to handle a missing dialog. Temporary, external and stdin bindings always require individual confirmation. `vault_describe` cannot relax a policy. Permanent trust is for a credential ID across future commands, not just the command shown.
- `/vault untrust --all` clears session and settings trust and removes explicit `auto` entries in the active backend. If the backend cannot be checked, mandatory approval remains in force. Session approvals and external grants clear on branch changes, reload and shutdown. If Vault settings change on disk, reload before granting or using credentials. No additional daemon is required.
- A `pi-vault-ephemeral-v1` custom entry stores AES-256-GCM ciphertext. Each record uses a distinct key under `<agentDir>/pi-vault/ephemeral-keys/` (owner-only POSIX permissions, Windows CurrentUser DPAPI). Only valid records on the active session branch are restored. A fork sharing an inherited entry shares its key and revocation. The TTL is checked on use. Inactive hosts have no sweeper until the next startup; expiry is not a promise of physical erasure. Keep backups and account access protected.
- `vault_save` refuses `passthrough` (which uses plaintext sidecars), existing IDs and unreadable storage. Age checks the encrypted file on read-back; keychain checks the item and index. Cooperating writers use `<vaultPath>.lock` or a per-service lock under `<agentDir>/pi-vault/`. A stale lock stops writes. Verify ownership, other writers and the stored result before recovery. These locks do not protect against unrelated programs, legacy writers, or keychain users configured with another agent directory.

## References and external sources

Reserve `tmp:` and `ext:` for temporary and external IDs; use unprefixed IDs for persistent entries. A reference in an allowed tool's string argument looks like `{{vault:tmp:registry}}`. Use `\{{vault:ID}}` for literal text (double the backslash in JSON). Substitution is single-pass and requires a fresh decision even for a trusted credential. Missing, invalid, revoked or expired IDs block the call. Do **not** put references into CLI text, file editing tools or general-purpose routers. The selected tool, later hooks and downstream systems can see the expanded argument. A tool name is not an endpoint restriction.

Example opt-in configuration under the `pi-credential-vault` settings key. Replace the illustrative account, tool and executable path; omit sources you do not use. Only add a reviewed, narrowly scoped tool after verifying how it handles arguments, logs, errors and redirects.

```json
{
  "referenceTools": ["reviewed_internal_header_tool"],
  "externalSources": {
    "dotenv": [{"id": "local", "file": ".env.local", "key": "DEMO_TOKEN"}],
    "onePassword": {
      "executable": "C:/Program Files/1Password CLI/op.exe",
      "account": "example.1password.com",
      "vaults": ["Team"],
      "items": [{"id": "registry", "reference": "op://Team/Registry/password", "envVar": "REGISTRY_TOKEN"}]
    }
  }
}
```

- `vault_list({source:"external"})` shows locator metadata, not values. `vault_grant({id:"ext:local"})` binds access to the active session and resolved directory. Use the returned ID in `vault_exec` or an approved reference. Every use reads the current value. Missing data is an error, never a fallback to a previous value. `/vault revoke ext:local` revokes only the grant. Remove the source at its origin to revoke other clients.
- `.env` files are not auto-discovered. Configured paths are relative to Pi's current directory, restricted to `.env` or `.env.*` names, and read without shell evaluation. Symlinks, hard links, invalid UTF-8 and files above 1 MiB are rejected. An uncertain Git-ignore status is displayed as a warning, not proof the file is safe.
- 1Password uses an explicit absolute CLI path, account and vault allowlist. It uses [`op read --no-newline`](https://developer.1password.com/docs/cli/reference/commands/read/) with CLI caching disabled; [OTP references](https://developer.1password.com/docs/cli/secret-reference-syntax/) can end in `?attribute=otp`. Use a trusted CLI installed outside the project and sign in outside Pi. The helper inherits platform paths, signed-in session settings, proxy and TLS settings, not the full parent environment. Connect and service-account modes are unsupported: `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN` or `OP_SERVICE_ACCOUNT_TOKEN` block reads rather than falling back to another account. Invalid fields, duplicate aliases or invalid restrictions disable the catalog. Use locators only, never values or tokens in settings.

## What filtering protects

`vault_exec` redacts its returned stdout/stderr. Except for explicit MCP output grants, for **known** values `tool_result` also cleans content, details and structured results. It can scrub a single validated SDK shell log (`pi-bash-…log` or `pi-powershell-…log`, up to 16 MiB) after completion. Unverifiable output is withheld, not evidence the original file was erased. The context hook skips system messages and preserves previously sent prefixes by redaction generation. Keep IDs, descriptions, locators, tags, commands and paths non-secret. They may be shown to the model.

When filtering is active, a recognized nested Fabric Bash or PowerShell background handoff returns `taskId`, `running`, and a `FABRIC_TASK_METADATA_ONLY` notice. Vault omits the snapshot and log path rather than opening a log that Fabric may still be writing. This does not sanitize Fabric's own files or notifications. Submission is not command success: check the task's terminal status and exit code separately. Malformed or conflicting paths are still rejected.

Patterns cover literal values and, from eight code points, common JSON, percent, hex, base64 and base64url forms. Short values receive literal matching only. Redaction patterns can retain sensitive strings in this process even after revocation. Filtering does **not** cover every transform, split stream, partial update, clipboard, original user input, already recorded session, arbitrary file, other extension or network transfer. It is not a sandbox. If a secret has been pasted in chat, rotate it rather than relying on this filter.

## MCP output policy

With active redaction rules, Pi 1.12's native MCP text results over 20 KiB can have a `pi-mcp-*.txt` attachment. Default `redact` reconstructs a bounded UTF-8 preview **from the cleaned complete in-memory text**, drops the file link and reports `MCP_PREVIEW_ONLY`. The cleaned structured result remains available to scripts. This is not permission to open or rewrite MCP files. Mixed/unsupported attachments, invalid data and ambiguous redacted keys fail closed. `strict` keeps the old file rejection. With no known secrets the redaction hook normally does not process output. `deny` still blocks calls.

- `/vault mcp list` and `/vault mcp explain <server>` show policies and tool exceptions.
- `/vault mcp deny <server>` blocks Pi tool calls before reference expansion. `/vault mcp strict <server>` selects strict processing. Both change the user policy after confirmation.
- `/vault mcp allow <server>` requires a local TUI selection (session or persistent) and confirmation. A conflicting deny/strict entry must be reset first. **Raw output may disclose credentials to tools, the model and history.** There are no default exemptions.
- `/vault mcp reset <server>` removes the server grant or restriction (including a session grant); explicit tool overrides remain. It does not retract past data. Session grants expire on session start/reload.

Example inside `pi-credential-vault` in user `settings.json`:

```json
"mcpPolicy": {
  "default": "redact",
  "denylist": ["blocked-demo"],
  "strictList": ["sensitive-demo"],
  "toolOverrides": {"demo": {"publish": "deny", "read_private": "strict"}}
}
```

Use the command to generate `allowlist` and `bindings`; a name alone never grants passthrough. Rule precedence: deny → strict → explicit redact (never relaxes a strict default) → verified grant → default (`redact` or `strict`). Tool names are Pi's registered suffixes after namespace normalization, not display labels. Reload after manual edits. Invalid policy syntax blocks MCP calls and Vault settings writes until repaired.

Grants require `builtin:mcp` namespace metadata, user `mcp.json` and a stable endpoint (literal HTTP(S) URL without credentials/query/fragment or absolute stdio path plus args and working directory). Same-name project entries, even exposure overrides, disqualify grants. Missing provenance falls back to strict filtering, not name-based trust. The plugin checks configuration fingerprints, not executable bytes or live server ownership. Global resource tools never inherit output exemptions. A nested result can be exempt, but the parent tool is filtered separately. Only exact unmodified direct content in this session can retain the exemption in model context.

Offline verification with Pi 1.12: `node scripts/check-mcp-runtime.mjs <absolute-pi-package-root> [absolute-node-pty-package-root]`. It uses a synthetic stdio server, synthetic credential and isolated settings. The optional terminal run drives the Pi editor through ConPTY. No model calls or GitHub account are needed.

## Provider ownership

Native providers may publish the shared `pi.provider-contracts.v1` contract. A provider with `transport: "exclusive"` owns its stream and lifecycle state. The vault skips startup wrappers and registry reconciliation for that provider ID, which keeps third-party transports intact. `excludeProviders` remains available for providers that do not publish the contract.

The contract has two parts. A publisher announces the provider ID before registration and marks the provider object. `transport: "exclusive"` means that the owner controls stream and lifecycle state. The publisher retracts the contract on reload or shutdown. A provider with the same ID and a different owner is a conflict. The vault skips exclusive providers in startup, custom-provider, and registry-reconcile paths. On shutdown it unregisters only provider objects marked as vault wrappers.

The vault currently supplies credentials through its own provider wrapper. A transport owner that wants vault-backed credentials must expose an auth composition hook before the vault can attach a resolver. `openai-codex` currently keeps native Pi OAuth, so add `openai-codex` to `excludeProviders` when its credential must remain in Pi's native auth store.

## Commands

Type `/vault ` to see the native Pi menu. Use ↑/↓, Tab to fill an item, and Esc to dismiss it. For example: `/vault mc` → Tab → `al` → Tab → a server prefix → Tab. Tab does not grant access. Suggestions use command names, flags, IDs and policy summaries only. Persistent ID enumeration uses the backend list operation, which may open the encrypted store; command completion does not request individual secret values. Keep IDs non-sensitive.

| Command | Behavior |
|---|---|
| `/vault` | Open interactive settings panel |
| `/vault show` | Show backend status, stored credentials with descriptions, and managed providers |
| `/vault verify` | Check backend health and report any credentials missing descriptions |
| `/vault providers` | Show managed vs excluded provider IDs |
| `/vault setup` | Create the initial age identity. Never replaces an existing identity. |
| `/vault import [--prune]` | Import credentials from `auth.json` (optionally pruning source entries) |
| `/vault export [target]` | Export credentials (including descriptions) to another backend or rewrite current |
| `/vault describe [id] [flags]` | View or set `description`, `usageHint` (`--when`), `--tags`, `--env` |
| `/vault inspect <id>` | Show full non-secret metadata for a credential |
| `/vault add <id> [flags]` | Save an `api_key` or `secret` through masked TUI entry. Set metadata with `--desc`, `--when`, `--tags`, `--env`. |
| `/vault forget <id or all>` | Revoke temporary credentials on the active branch, not persistent records. |
| `/vault revoke <ext:id or all>` | Drop grants, not the original external credentials. |
| `/vault remove <id>` | Remove a stored credential from the vault |
| `/vault trust [id\|--all\|--mode ...]` | Trust credential(s) permanently or set global `execApproval` mode |
| `/vault untrust [id\|--all]` | Restore `vault_exec` confirmation prompts |
| `/vault path` | Show active backend paths / service name |
| `/vault help` | Show command summary |

## Credential Entry Schema

Each entry stored in the vault supports:

- `type`: `"api_key" | "oauth" | "secret"`
- `description`: human- and model-readable explanation of what the credential is
- `usageHint`: rule telling Pi when to select this credential over alternatives
- `tags`: searchable string tags (e.g. `["work", "prod", "github"]`)
- `envVar`: (for `type: "secret"`) default environment variable name used by `vault_exec`
- `execPolicy`: optional per-credential `vault_exec` override (`"ask" | "auto"`)
- `createdAt` / `updatedAt`: ISO timestamps

## Provenance

- Based on the published npm package [`@victor-software-house/pi-credential-vault` v1.0.0](https://www.npmjs.com/package/@victor-software-house/pi-credential-vault/v/1.0.0), inspected via `npm pack` on 2026-11-21. This repository is maintained independently and does not represent the upstream author. The original copyright notice and MIT terms are preserved in [LICENSE](LICENSE).
- This repository keeps the upstream backends (`age` / `keychain` / `passthrough`), `/vault` command surface, and provider-override intent, and extends them with:
  - `secret` entries and per-credential metadata (`description`, `usageHint`, `tags`, `envVar`, `execPolicy`);
  - Pi 1.6 native `Provider` wrappers (`pi.registerProvider`) replacing the removed `getModels()` / `getOAuthProvider()` hooks;
  - prompt-context injection plus `vault_list` / `vault_describe` / `vault_exec` / `vault_use_provider` tools;
  - layered `vault_exec` approval (`execApproval`, `trustedExecCredentials`, per-entry `execPolicy`).
- Design reference: [`@ian-pascoe/pi-secret` at `710df9bd`](https://github.com/ian-pascoe/pi-extensions/tree/710df9bd6618ad9517691122e1b07de892bbf1e9/packages/pi-secret). This implementation keeps per-command isolation and opt-in destinations; it does not load that extension or its utility package.

## Development

```bash
npm ci
npm run check
npm run check:runtime
npm pack --dry-run
```

From the development checkout, `check:runtime` uses a disposable agent directory and synthetic data: Pi's loader, reload, a scripted offline model through the real Agent loop, JSONL read-back, a real native shell log, withheld output, stdin, `.env` rotation, revocation, denied and approved saves, and a second reload to check encrypted persistence. Windows explicitly enables PowerShell for the disposable session. A local Node process stands in for `op` to verify argument boundaries, environment isolation, changing values and CLI errors. This is not a test of the 1Password application or an account. Add `--sdk <absolute Pi package root>` to `node scripts/check-pi-runtime.mjs` to exercise a specific installed SDK. For an optional terminal check, use `node scripts/check-pi-runtime.mjs --pty <absolute node-pty module path> [--sdk <Pi root>]`. This drives the actual masked component in a terminal, not desktop UI automation. The approval choices are synthetic. Native keychain, real 1Password and remote model services require their own authorized tests.
