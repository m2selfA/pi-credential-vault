/**
 * pi-credential-vault -- Pluggable credential vault for Pi with credential
 * descriptions and agent selection tools.
 *
 * Extension entrypoint. Re-exports public API types for inter-extension use.
 */
export { default } from "./src/extension.js";

export type {
	AgeBackendConfig,
	ApiKeyEntry,
	BackendStatus,
	BackendType,
	CredentialBackend,
	CredentialEntry,
	CredentialExecPolicy,
	CredentialMetadata,
	CredentialSummary,
	ExecApprovalMode,
	ExternalSourcesConfig,
	KeychainBackendConfig,
	OAuthEntry,
	SecretEntry,
	VaultConfig,
	VaultExtensionApi,
} from "./src/types.js";
