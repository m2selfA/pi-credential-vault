# Changelog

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
