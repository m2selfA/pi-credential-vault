/**
 * Default configuration values.
 */
import type { VaultConfig } from "../types.js";

export const SETTINGS_KEY = "pi-credential-vault";

export const DEFAULT_CONFIG: VaultConfig = {
	backend: "age",
	ephemeralLifetimeMinutes: 15,
	enablePlaceholderSubstitution: true,
	referenceTools: [],
	managedProviders: "all",
	excludeProviders: [],
	injectPromptContext: true,
	execApproval: "ask",
	trustedExecCredentials: [],
	age: {},
	keychain: {},
};
