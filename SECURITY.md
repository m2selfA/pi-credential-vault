# Security

## Reporting an issue

Do not put credentials, access tokens, private keys, unredacted logs, session files or vault files in issues or pull requests. If GitHub offers **Report a vulnerability** under the Security tab, use that private channel. Otherwise, open a minimal issue asking the maintainer for a private contact, without disclosing sensitive details. Use synthetic examples and include the Pi version, extension revision, OS and backend type.

If you exposed a real secret, revoke or rotate it with the issuer first. Deleting a message, clearing a session or forgetting a temporary reference cannot undo disclosure.

## What the extension protects

- `vault_ask` captures values in the local Pi terminal. The tool result contains references and metadata. Keep names, descriptions, paths, usage hints and command text free of secrets.
- A command, its descendants, or an approved destination tool can see the credentials it receives. Inspect the command, directory and destination before approving. Output filtering is best effort, not a sandbox or a guarantee against data transfer.
- Only install extensions and packages you trust. Extensions, local account access, terminal capture, clipboard tools and other programs on the host are outside this protection boundary.
- A successful save does not authorize automatic execution. Broad or permanent trust applies to future commands; prefer one-time approval.

## MCP grants and local artifacts

`passthrough` opts out of Vault result inspection for the authorized MCP server. It is not a bypass of Pi permissions or credential input approval. Do not grant it to a service that may echo secrets. Endpoint binding is a configuration check, not attestation: mutable binaries, scripts, environment, headers, redirects and server-side changes remain trust boundaries. Deny applies to calls through Pi's registered tool pipeline, not MCP startup, independent clients or network access.

Pi 1.12 writes the original large response **before** the `tool_result` event. The plugin does not read, erase or sanitize that MCP attachment. Both a safe preview and withheld output can coexist with raw data on disk. A host pre-save filtering API would be required to prevent this. The plugin does not patch the installed SDK. Restrict access to temporary storage accordingly.

## Storage and recovery

Keep identity files, encrypted vaults, temporary keys, configuration and session backups out of source control. Protect the agent directory with OS permissions. `passthrough` uses plaintext files; it is not encrypted storage.

Back up the age identity and the vault separately before migration. If an existing vault cannot be decrypted, stop writes. Verify paths, configured identity overrides and permissions. Restore the matching identity from a protected backup and run `/vault verify`. Do not create a replacement key to recover existing ciphertext. If the identity was lost, another configured recipient or a backup may be required.

Use `vault_forget` or `/vault forget` for temporary references and `/vault revoke` for external grants. These revoke access through this extension, not the original credential at its issuer. See [approval and recovery boundaries](README.md#approval-and-recovery-boundaries).
