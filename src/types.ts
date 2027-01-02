/**
 * Core type definitions for pi-credential-vault.
 *
 * The CredentialBackend interface is the primary extension point.
 * All credential storage implementations must conform to it.
 */

// ---------------------------------------------------------------------------
// Credential entries
// ---------------------------------------------------------------------------

/**
 * Common descriptive metadata attached to any stored credential entry so both
 * humans and Pi's model can understand what a credential is for and when to use it.
 */
export type CredentialExecPolicy = "ask" | "auto";
export type ExecApprovalMode = "ask" | "always" | "auto";

export interface CredentialMetadata {
	/** Human- and LLM-readable explanation of what this credential is for and when to use it. */
	readonly description?: string;

	/** Optional short search/categorization tags (e.g. ["prod", "github", "read-only"]). */
	readonly tags?: readonly string[];

	/** Optional hints about intended usage scope, target service/host, or env var mappings. */
	readonly usageHint?: string;

	/** Per-credential vault_exec approval override: "ask" always prompts, "auto" skips prompting. */
	readonly execPolicy?: CredentialExecPolicy;

	/** ISO timestamp when this entry was first created. */
	readonly createdAt?: string;

	/** ISO timestamp when this entry or its metadata was last updated. */
	readonly updatedAt?: string;
}

export interface ApiKeyEntry extends CredentialMetadata {
	readonly type: "api_key";
	readonly key: string;
	/** Optional provider-scoped environment values (e.g. Cloudflare account/gateway IDs). */
	readonly env?: Readonly<Record<string, string>>;
}

export interface OAuthEntry extends CredentialMetadata {
	readonly type: "oauth";
	readonly access: string;
	readonly refresh: string;
	readonly expires: number;
	readonly accountId?: string;
	/** Preserve provider-specific extra fields (e.g. projectId, email, availableModelIds). */
	readonly extra?: Readonly<Record<string, unknown>>;
}

/**
 * Generic secret entry for non-LLM services, tools, CLI tokens, SSH/API keys,
 * webhooks, databases, etc., stored alongside provider credentials and chosen by Pi
 * via its description and metadata.
 */
export interface SecretEntry extends CredentialMetadata {
	readonly type: "secret";
	readonly value: string;
	/** Suggested environment variable name when injecting into a command or runtime. */
	readonly envVar?: string;
}

export type CredentialEntry = ApiKeyEntry | OAuthEntry | SecretEntry;

/** Non-secret summary of a stored credential (safe to expose to prompts, UI, and tools). */
export interface CredentialSummary {
	readonly id: string;
	readonly type: CredentialEntry["type"];
	readonly kind: "provider" | "secret" | "unknown";
	readonly description?: string;
	readonly usageHint?: string;
	readonly envVar?: string;
	readonly tags?: readonly string[];
	readonly execPolicy?: CredentialExecPolicy;
	readonly hasEnv?: boolean;
	readonly expires?: number;
	readonly updatedAt?: string;
}

// ---------------------------------------------------------------------------
// Backend interface
// ---------------------------------------------------------------------------

export interface BackendStatus {
	readonly available: boolean;
	readonly error?: string;
	readonly detail?: string;
}

/**
 * Pluggable credential storage backend.
 *
 * Implementations handle the physical storage of credentials.
 * The extension core handles provider override wiring, OAuth flow
 * interception, and LLM guidance -- backends only need to implement CRUD.
 */
export interface CredentialBackend {
	/** Human-readable backend name for display. */
	readonly name: string;

	/** Retrieve a credential entry by ID / provider ID. */
	get(id: string): Promise<CredentialEntry | undefined>;

	/** Store a credential entry by ID / provider ID. */
	set(id: string, entry: CredentialEntry): Promise<void>;

	/** Create without replacing an existing entry and verify persistence. */
	createIfAbsent?(id: string, entry: CredentialEntry): Promise<boolean>;

	/** Remove a credential entry by ID / provider ID. */
	remove(id: string): Promise<void>;

	/** List all stored credential IDs (providers and named secrets). */
	list(): Promise<string[]>;

	/** Check whether the backend is available and healthy. */
	check(): Promise<BackendStatus>;
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export type BackendType = "age" | "keychain" | "passthrough";

export interface AgeBackendConfig {
	/** Path to the encrypted vault file. Default: ~/.pi/agent/vault.age.json */
	readonly vaultPath?: string;

	/** Path to the age identity (secret key) file. Default: ~/.config/pi-vault/age.txt */
	readonly identityPath?: string;

	/**
	 * Additional age recipients (public keys) for multi-machine setups.
	 * The local identity's public key is always included.
	 */
	readonly recipients?: readonly string[];
}

export interface KeychainBackendConfig {
	/** Service name for keychain entries. Default: pi-credential-vault */
	readonly service?: string;
}

export interface ExternalSourcesConfig {
	readonly dotenv?: readonly {id:string; file:string; key:string; description?:string; envVar?:string}[];
	readonly onePassword?: {
		readonly account:string;
		readonly vaults:readonly string[];
		readonly executable:string;
		readonly items:readonly {id:string; reference:string; description?:string; envVar?:string}[];
	};
}

export interface VaultConfig {
	readonly mcpPolicy?: import("./security/mcp-policy.js").McpPolicy;
	/** Local masked entry choices; absent in settings predating the framed dialog. */
	readonly secretDialog?: Partial<import("./config/dialog.js").DialogPreferences>;
	readonly externalSources?: ExternalSourcesConfig;
	/** Active backend type. Default: age */
	readonly backend: BackendType;
	/** Temporary credential lifetime, minutes (1..1440). */
	readonly ephemeralLifetimeMinutes?: number;
	readonly enablePlaceholderSubstitution?: boolean;
	/** Exact non-shell tool names, empty by default. */
	readonly referenceTools?: readonly string[];

	/**
	 * Which providers to manage.
	 * "all" manages every provider that has credentials.
	 * An array manages only the listed provider IDs.
	 * Default: "all"
	 */
	readonly managedProviders: "all" | readonly string[];

	/**
	 * Provider IDs to exclude from management.
	 * Useful with managedProviders: "all" to skip providers handled
	 * by other extensions (e.g., multicodex handling openai-codex).
	 */
	readonly excludeProviders?: readonly string[];

	/**
	 * Whether to inject non-secret credential summaries (ID + description + usageHint)
	 * into Pi's system prompt before agent runs so Pi knows which credential to use.
	 * Default: true
	 */
	readonly injectPromptContext?: boolean;

	/**
	 * Confirmation policy when Pi calls vault_exec:
	 * - "ask" (default): ask once per credential unless remembered ("Always allow" / "Allow for session")
	 * - "always": always prompt on every vault_exec call
	 * - "auto": never prompt for vault_exec (unless an entry overrides execPolicy: "ask")
	 */
	readonly execApproval?: ExecApprovalMode;

	/**
	 * Credential IDs explicitly trusted to run via vault_exec without per-call confirmation.
	 */
	readonly trustedExecCredentials?: readonly string[];

	/** Age backend configuration. */
	readonly age?: AgeBackendConfig;

	/** Keychain backend configuration. */
	readonly keychain?: KeychainBackendConfig;
}

// ---------------------------------------------------------------------------
// Extension API (for inter-extension communication)
// ---------------------------------------------------------------------------

/**
 * Public API surface exposed via pi.events EventBus.
 * Other extensions (e.g., multicodex) can retrieve the API with:
 *
 * ```typescript
 * pi.events.emit("credential-vault:get-api", (api: VaultExtensionApi) => {
 *   const backend = api.getBackend();
 * });
 * ```
 *
 * Backend plugins register via:
 * ```typescript
 * pi.events.emit("credential-vault:register-backend", {
 *   type: "bitwarden",
 *   backend: new BitwardenBackend(),
 * });
 * ```
 */
export interface VaultExtensionApi {
	/** Get the active credential backend instance. */
	getBackend(): CredentialBackend;

	/** Get the current resolved config. */
	getConfig(): VaultConfig;

	/** List non-secret summaries (including descriptions) of stored credentials. */
	listCredentialSummaries(): Promise<CredentialSummary[]>;
}
