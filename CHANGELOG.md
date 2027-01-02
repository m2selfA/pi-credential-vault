# Changelog

## Unreleased

- Preserve safe Fabric shell task receipts instead of failing parallel submissions on live log paths (AgentFeedback #396). Completed SDK log checks are unchanged.

- Add framed masked input with eight layouts, three feedback modes and three submit policies. Configure single and multiple requests independently in `/vault` or `secretDialog` in settings. Defaults: B, E, M1, S2.
- Enter now reviews multi-item requests by default. Page through long lists and select confirmation with Tab before submitting. Focus loss or resize resets the choice. Use S1 for the prior immediate-submit behavior (except G).
- Keep the active ID, mask, cursor and keyboard actions separate from long descriptions. Use the same code-point threshold as the redaction registry for the short-value notice.

## [1.2.0]

- Protect existing age identities during `/vault setup`. Failed decryption is not a reason to replace an identity. See [Security](SECURITY.md) for recovery guidance.
- Document Git installation, a dummy-value walkthrough and optional migration. Use portable npm registry URLs without changing the locked packages.

- `vault_list` no longer checks or decrypts persistent storage when listing only `ephemeral` or `external` entries. For these queries `available` is now `null` (unchecked). Default, `all` and `vault` retain their boolean status.
- Require a Pi terminal for pending approvals. Invalidate stale branch decisions, recheck commands and settings, and defer trust writes until credentials have been revalidated. `untrust --all` also clears entry-level `auto`.
- Add masked `vault_ask`, `vault_forget`, `/vault forget`, protected per-branch recovery and optional `vault_exec.stdinCredential` (UTF-8 + EOF). `/vault add` uses masked interactive entry.
- Add `vault_save` with explicit persistent-store approval, cooperative write locks, no-overwrite checks and read-back. Preserve native registry method binding when reloading.
- Add explicit non-shell tool references, `vault_grant`, `vault_revoke`, `/vault revoke`, `vault_list.source` and opt-in `.env` / 1Password locators. Restrict internal helper environments and warn if Git ignore status is uncertain.
- Reject changed input and save requests. Reject undeclared execution bindings; only `stdinCredential` selects stdin.
- Filter known secrets from completed tool results, supported shell logs and new model context. Document residual exposure and offline runtime validation in the README.

## [1.1.0]

- Add multi-tier `vault_exec` approval persistence: interactive `Allow once` / `Allow for this session` / `Always allow (remember permanently)` / `Deny` selector, global `execApproval` (`"ask" | "always" | "auto"`) and `trustedExecCredentials` settings, per-credential `execPolicy` (`"ask" | "auto"`), and `/vault trust` / `/vault untrust` commands.

## [1.0.0]

- Implement `pi-credential-vault` for Pi (`@earendil-works/pi-coding-agent` 1.6+) with `age`, `keychain`, and `passthrough` backends.
- Add descriptive credential metadata (`description`, `usageHint`, `tags`, `envVar`, `createdAt`, `updatedAt`) across all backends (`passthrough` uses a `vault-metadata.json` sidecar so `auth.json` remains strictly Pi-compatible).
- Support both LLM provider credentials (`api_key`, `oauth`) and generic non-provider service/CLI secrets (`secret`).
- Inject non-secret credential summaries and usage guidance into `before_agent_start` (`systemPromptOptions.sections.vault_credentials`) so Pi knows when to use each credential without exposing secrets.
- Add LLM tools `vault_list`, `vault_describe`, `vault_exec` (with automatic output secret redaction), and `vault_use_provider`.
- Add `/vault describe`, `/vault inspect`, `/vault add`, `/vault remove`, and `/vault import --prune` alongside `/vault`, `/vault show`, `/vault verify`, `/vault providers`, `/vault setup`, `/vault export`, `/vault path`, and `/vault help`.
- Override managed Pi providers via native `Provider` wrappers (`pi.registerProvider(provider)`), preserving `models.json` overrides, chat/image/classifier models, OAuth login/refresh, and metadata across token refreshes.
