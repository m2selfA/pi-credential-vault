# Security

## Reporting an issue

Do not put credentials, access tokens, private keys, unredacted logs, session files or vault files in issues or pull requests. If GitHub offers **Report a vulnerability** under the Security tab, use that private channel. Otherwise, open a minimal issue asking the maintainer for a private contact, without disclosing sensitive details. Use synthetic examples and include the Pi version, extension revision, OS and backend type.

If you exposed a real secret, revoke or rotate it with the issuer first. Deleting a message, clearing a session or forgetting a temporary reference cannot undo disclosure.

## What the extension protects

- `vault_ask` captures values in the local Pi terminal. The tool result contains references and metadata. Keep names, descriptions, paths, usage hints and command text free of secrets.
- A command, its descendants, or an approved destination tool can see the credentials it receives. Inspect the command, directory and destination before approving. Output filtering is best effort, not a sandbox or a guarantee against data transfer.
- Only install extensions and packages you trust. Extensions, local account access, terminal capture, clipboard tools and other programs on the host are outside this protection boundary.
- A successful save does not authorize automatic execution. Broad or permanent trust applies to future commands; prefer one-time approval.

## Storage and recovery

Keep identity files, encrypted vaults, temporary keys, configuration and session backups out of source control. Protect the agent directory with OS permissions. `passthrough` uses plaintext files; it is not encrypted storage.

Back up the age identity and the vault separately before migration. If an existing vault cannot be decrypted, stop writes. Verify paths, configured identity overrides and permissions. Restore the matching identity from a protected backup and run `/vault verify`. Do not create a replacement key to recover existing ciphertext. If the identity was lost, another configured recipient or a backup may be required.

Use `vault_forget` or `/vault forget` for temporary references and `/vault revoke` for external grants. These revoke access through this extension, not the original credential at its issuer. See [approval and recovery boundaries](README.md#approval-and-recovery-boundaries).
