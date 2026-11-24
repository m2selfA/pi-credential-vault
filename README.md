# pi-credential-vault

Managed credential vault extension for [Pi](https://pi.dev) with built-in `age`, `keychain`, and `passthrough` backends, **per-credential descriptions and usage hints** so Pi knows when to pick each credential, and safe secret-redacting agent tools.

## Features

- **Pluggable storage backends**:
  - `age` (default): encrypted JSON file (`~/.pi/agent/vault.age.json`) powered by `age-encryption`, safe to commit or sync.
  - `keychain`: OS native credential store via `cross-keychain` (macOS Keychain, Linux Secret Service, Windows Credential Manager).
  - `passthrough`: compatible with Pi's native `~/.pi/agent/auth.json` plus a `vault-metadata.json` sidecar for descriptions and non-provider secrets.
- **Credential descriptions & selection guidance**:
  - Every stored entry (`api_key`, `oauth`, or generic `secret`) supports `description`, `usageHint` (when to use it), `tags`, and `envVar` (for `secret` entries).
  - Automatically injects a **non-secret** `vault_credentials` section during `before_agent_start` so Pi knows which credentials exist and when to choose each one without ever putting raw secrets into the prompt.
  - Preserves descriptions, tags, and hints automatically across OAuth token refreshes, re-logins, `/vault import`, and `/vault export`.
- **Native Pi 1.6 provider integration**:
  - Wraps managed built-in providers and custom `models.json` providers via `pi.registerProvider(provider)`, preserving chat/image/classifier models, `models.json` overrides, headers, and OAuth refresh.
  - Resolves credentials from the vault even when `auth.json` has been pruned.
- **Agent tools**:
  - `vault_list` — search/list stored credentials with descriptions, usage hints, tags, target env vars, and available LLM models (no secret values returned).
  - `vault_describe` — set or update a credential's `description`, `usageHint`, `tags`, or `envVar` without changing its secret payload.
  - `vault_exec` — run a shell command with selected vault credential(s) injected into child environment variables, with automatic secret redaction in stdout/stderr and configurable approval (`Allow once` / `Allow for this session` / `Always allow` / `/vault trust`).
  - `vault_use_provider` — switch Pi's active provider/model based on the credential best suited to the task.
- **`/vault` slash commands** for interactive and scripted management.

## Quick start

```bash
# 1. Generate a local age identity (for default age backend)
/vault setup

# 2. Import existing credentials from auth.json (add --prune to remove imported plaintext entries)
/vault import
/vault import --prune

# 3. Add a provider key or generic CLI/service secret with description & usage hint
/vault add github-work --type secret --env GITHUB_TOKEN --desc "Work GitHub PAT for acme-corp" --when "Use inside acme-corp repos" --tags work,github

# 4. Annotate an existing credential so Pi knows when to use it
/vault describe anthropic --desc "Production Anthropic key" --when "Use for architecture and security reviews" --tags prod,claude

# 5. Inspect status and description coverage
/vault show
/vault verify
```

## Configuration

Settings live under the `pi-credential-vault` key in `~/.pi/agent/settings.json`:

```json
{
  "pi-credential-vault": {
    "backend": "age",
    "managedProviders": "all",
    "excludeProviders": ["openai-codex"],
    "injectPromptContext": true,
    "age": {
      "vaultPath": "~/.pi/agent/vault.age.json",
      "identityPath": "~/.config/pi-vault/age.txt",
      "recipients": ["age1..."]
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
| `execApproval` | `"ask" \| "always" \| "auto"` | `"ask"` | `vault_exec` prompt mode (`ask` skips trusted/session creds, `always` always prompts, `auto` skips unless entry sets `ask`) |
| `trustedExecCredentials` | `string[]` | `[]` | Credential IDs permanently trusted for `vault_exec` without prompting |
| `age.vaultPath` | `string` | `~/.pi/agent/vault.age.json` | Encrypted vault path |
| `age.identityPath` | `string` | `~/.config/pi-vault/age.txt` | Age identity file (or `PI_VAULT_AGE_KEY` env var) |
| `age.recipients` | `string[]` | `[]` | Additional age recipients |
| `keychain.service` | `string` | `"pi-credential-vault"` | OS keychain service name |

## Provider ownership

Native providers may publish the shared `pi.provider-contracts.v1` contract. A provider with `transport: "exclusive"` owns its stream and lifecycle state. The vault skips startup wrappers and registry reconciliation for that provider ID, which keeps third-party transports intact. `excludeProviders` remains available for providers that do not publish the contract.

The contract has two parts. A publisher announces the provider ID before registration and marks the provider object. `transport: "exclusive"` means that the owner controls stream and lifecycle state. The publisher retracts the contract on reload or shutdown. A provider with the same ID and a different owner is a conflict. The vault skips exclusive providers in startup, custom-provider, and registry-reconcile paths. On shutdown it unregisters only provider objects marked as vault wrappers.

The vault currently supplies credentials through its own provider wrapper. A transport owner that wants vault-backed credentials must expose an auth composition hook before the vault can attach a resolver. `openai-codex` currently keeps native Pi OAuth, so add `openai-codex` to `excludeProviders` when its credential must remain in Pi's native auth store.

## Commands

| Command | Behavior |
|---|---|
| `/vault` | Open interactive settings panel |
| `/vault show` | Show backend status, stored credentials with descriptions, and managed providers |
| `/vault verify` | Check backend health and report any credentials missing descriptions |
| `/vault providers` | Show managed vs excluded provider IDs |
| `/vault setup` | Generate an age identity for the `age` backend |
| `/vault import [--prune]` | Import credentials from `auth.json` (optionally pruning source entries) |
| `/vault export [target]` | Export credentials (including descriptions) to another backend or rewrite current |
| `/vault describe [id] [flags]` | View or set `description`, `usageHint` (`--when`), `--tags`, `--env` |
| `/vault inspect <id>` | Show full non-secret metadata for a credential |
| `/vault add <id> [flags]` | Store an `api_key` or `secret` with `--value`, `--desc`, `--when`, `--tags`, `--env` |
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

- Upstream package: `@victor-software-house/pi-credential-vault` v1.0.0 (MIT, "Copyright (c) 2026 Victor"), inspected via `npm pack` on 2026-11-21.
- This repository keeps the upstream backends (`age` / `keychain` / `passthrough`), `/vault` command surface, and provider-override intent, and extends them with:
  - `secret` entries and per-credential metadata (`description`, `usageHint`, `tags`, `envVar`, `execPolicy`);
  - Pi 1.6 native `Provider` wrappers (`pi.registerProvider`) replacing the removed `getModels()` / `getOAuthProvider()` hooks;
  - prompt-context injection plus `vault_list` / `vault_describe` / `vault_exec` / `vault_use_provider` tools;
  - layered `vault_exec` approval (`execApproval`, `trustedExecCredentials`, per-entry `execPolicy`).
- Pi baseline verified locally: Pi `1.6.0` packages (`@earendil-works/pi-ai`, `pi-coding-agent`, `pi-tui`). Nothing here was validated against other Pi majors.

## Development

```bash
npm install
npm run typecheck
npm test
npm run check
npm pack --dry-run
```
