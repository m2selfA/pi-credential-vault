/**
 * Provider override layer for Pi 1.6+.
 *
 * Registers native `Provider` wrappers via `pi.registerProvider(provider)` so
 * Pi's ModelRuntime composes `models.json` overrides, model types (chat/image/
 * classifier), streaming APIs, headers, and compat flags intact, while resolving
 * credentials from the active vault backend first (with native fallback when
 * the vault has no entry for that provider).
 */
import type {
	ApiKeyAuth,
	AuthCheck,
	AuthResult,
	ModelAuth,
	OAuthAuth,
	OAuthCredential,
	Provider,
	ProviderAuth,
} from "@earendil-works/pi-ai";
import { getApiProvider } from "@earendil-works/pi-ai/compat";
import type { ExtensionAPI, ModelRegistry } from "@earendil-works/pi-coding-agent";
import type { VaultController } from "../config/controller.js";
import { mergeCredentialMetadata } from "../entries.js";
import type {
	ApiKeyEntry,
	CredentialBackend,
	OAuthEntry,
} from "../types.js";
import {
	getBuiltinProvidersList,
	readModelsJsonProviderIds,
} from "./mirror.js";
import { isExclusiveProvider } from "./provider-contract.js";
import {
	oauthCredentialToEntry,
	oauthEntryToCredential,
	wrapNativeOAuth,
} from "./oauth-wrapper.js";

const DEFAULT_OAUTH_REFRESH_WINDOW_MS = 5 * 60 * 1000;
const VAULT_WRAPPED_MARKER = Symbol.for("pi-credential-vault.wrapped");

type MarkedProvider = Provider & {
	[VAULT_WRAPPED_MARKER]?: true;
};

const inFlightRefreshes = new Map<string, Promise<OAuthEntry>>();

function isWrappedProvider(provider: Provider): boolean {
	return Boolean((provider as MarkedProvider)[VAULT_WRAPPED_MARKER]);
}

function markWrappedProvider<T extends Provider>(provider: T): T {
	(provider as MarkedProvider)[VAULT_WRAPPED_MARKER] = true;
	return provider;
}

async function resolveVaultOAuthEntry(
	providerId: string,
	entry: OAuthEntry,
	backend: CredentialBackend,
	originalOAuth: OAuthAuth | undefined,
	signal: AbortSignal,
): Promise<OAuthCredential> {
	if (
		Date.now() + DEFAULT_OAUTH_REFRESH_WINDOW_MS < entry.expires ||
		!originalOAuth
	) {
		return oauthEntryToCredential(entry);
	}

	const existingRefresh = inFlightRefreshes.get(providerId);
	if (existingRefresh) {
		const refreshedEntry = await existingRefresh;
		return oauthEntryToCredential(refreshedEntry);
	}

	const refreshPromise = (async (): Promise<OAuthEntry> => {
		const latest = await backend.get(providerId);
		const current = latest?.type === "oauth" ? latest : entry;
		if (Date.now() + DEFAULT_OAUTH_REFRESH_WINDOW_MS < current.expires) {
			return current;
		}
		const refreshed = await originalOAuth.refresh(
			oauthEntryToCredential(current),
			signal,
		);
		const updatedEntry = oauthCredentialToEntry(refreshed, current);
		await backend.set(providerId, updatedEntry);
		return updatedEntry;
	})();

	inFlightRefreshes.set(providerId, refreshPromise);
	try {
		const updated = await refreshPromise;
		return oauthEntryToCredential(updated);
	} finally {
		if (inFlightRefreshes.get(providerId) === refreshPromise) {
			inFlightRefreshes.delete(providerId);
		}
	}
}

function createVaultApiKeyAuth(
	providerId: string,
	originalApiKey: ApiKeyAuth | undefined,
	originalOAuth: OAuthAuth | undefined,
	controller: VaultController,
): ApiKeyAuth {
	return {
		name: originalApiKey?.name ?? "API key",

		...(originalApiKey?.login
			? {
					login: async (interaction) => {
						const credential = await originalApiKey.login!(interaction);
						const backend = controller.getBackend();
						const existing = await backend.get(providerId);
						const existingApiKey =
							existing?.type === "api_key" ? existing : undefined;
						if (credential.key !== undefined) {
							const entry: ApiKeyEntry = mergeCredentialMetadata(
								{
									type: "api_key",
									key: credential.key,
									...(credential.env ? { env: credential.env } : {}),
								},
								existingApiKey,
							) as ApiKeyEntry;
							await backend.set(providerId, entry);
						}
						return credential;
					},
				}
			: {}),

		async check(input): Promise<AuthCheck | undefined> {
			input.signal.throwIfAborted();
			const backend = controller.getBackend();
			try {
				const entry = await backend.get(providerId);
				if (entry && entry.type !== "secret") {
					return {
						type: entry.type,
						source: `vault (${backend.name})`,
					};
				}
			} catch {
				// Fall through to native auth check if vault backend read fails
			}

			if (originalApiKey?.check) {
				return originalApiKey.check(input);
			}
			if (originalApiKey?.resolve) {
				const resolved = await originalApiKey.resolve(input);
				return resolved
					? { type: "api_key", source: resolved.source }
					: undefined;
			}
			if (input.credential?.key) {
				return { type: "api_key", source: "stored credential" };
			}
			return undefined;
		},

		async resolve(input): Promise<AuthResult | undefined> {
			input.signal.throwIfAborted();
			const backend = controller.getBackend();
			let entry;
			try {
				entry = await backend.get(providerId);
			} catch {
				entry = undefined;
			}

			if (entry && entry.type === "api_key") {
				return {
					auth: { apiKey: entry.key },
					...(entry.env ? { env: { ...entry.env } } : {}),
					source: `vault (${backend.name})`,
				};
			}

			if (entry && entry.type === "oauth") {
				const oauthCred = await resolveVaultOAuthEntry(
					providerId,
					entry,
					backend,
					originalOAuth,
					input.signal,
				);
				const auth: ModelAuth = originalOAuth
					? await originalOAuth.toAuth(oauthCred)
					: { apiKey: oauthCred.access };
				return {
					auth,
					source: `vault (${backend.name})`,
				};
			}

			if (originalApiKey) {
				return originalApiKey.resolve(input);
			}

			if (input.credential?.key) {
				return {
					auth: { apiKey: input.credential.key },
					...(input.credential.env ? { env: input.credential.env } : {}),
					source: "stored credential",
				};
			}

			return undefined;
		},
	};
}

/**
 * Wrap a native Provider so its auth resolves through the vault backend first.
 */
export function pruneOverriddenProvidersOwnedByOtherProviders(
	modelRegistry: Partial<Pick<ModelRegistry, "getRegisteredNativeProvider">>,
	overridden: Set<string>,
): void {
	if (!modelRegistry.getRegisteredNativeProvider) return;

	for (const providerId of overridden) {
		const current = modelRegistry.getRegisteredNativeProvider(providerId);
		if (current && isExclusiveProvider(providerId, current)) {
			overridden.delete(providerId);
		}
	}
}

export function releaseVaultOwnedProviders(
	pi: Pick<ExtensionAPI, "unregisterProvider">,
	modelRegistry: Partial<Pick<ModelRegistry, "getRegisteredNativeProvider">>,
	overridden: Set<string>,
): boolean {
	const getRegisteredNativeProvider = modelRegistry.getRegisteredNativeProvider;
	if (!getRegisteredNativeProvider) return false;

	let changed = false;
	for (const providerId of overridden) {
		const current = getRegisteredNativeProvider(providerId);
		if (current && isWrappedProvider(current)) {
			pi.unregisterProvider(providerId);
			changed = true;
		}
		overridden.delete(providerId);
	}
	return changed;
}

export function wrapProviderWithVault(
	base: Provider,
	controller: VaultController,
): Provider {
	if (isExclusiveProvider(base.id, base)) {
		return base;
	}
	if (isWrappedProvider(base)) {
		return base;
	}

	const wrappedOAuth = base.auth.oauth
		? wrapNativeOAuth(base.id, base.auth.oauth, () => controller.getBackend())
		: undefined;

	const wrappedApiKey = createVaultApiKeyAuth(
		base.id,
		base.auth.apiKey,
		base.auth.oauth,
		controller,
	);

	const auth: ProviderAuth = {
		apiKey: wrappedApiKey,
		...(wrappedOAuth ? { oauth: wrappedOAuth } : {}),
	};

	return markWrappedProvider({
		...base,
		auth,
	});
}

/**
 * Create a minimal native Provider shell for a custom models.json provider
 * (which has no built-in Provider definition) so ModelRuntime.composeProvider
 * overlays models.json models/baseUrl/headers/compat onto vault-backed auth.
 */
export function createCustomProviderShell(
	providerId: string,
	controller: VaultController,
): Provider {
	const auth: ProviderAuth = {
		apiKey: createVaultApiKeyAuth(
			providerId,
			{
				name: `${providerId} API key`,
				resolve: async ({ credential }) => {
					if (credential?.key) {
						return {
							auth: { apiKey: credential.key },
							...(credential.env ? { env: credential.env } : {}),
							source: "configured API key",
						};
					}
					return undefined;
				},
			},
			undefined,
			controller,
		),
	};

	return markWrappedProvider({
		id: providerId,
		name: providerId,
		auth,
		getModels: () => [],
		stream: (model, context, options) => {
			const api = getApiProvider(model.api);
			if (!api) {
				throw new Error(`No API provider registered for api: ${model.api}`);
			}
			return api.stream(model, context, options);
		},
		streamSimple: (model, context, options) => {
			const api = getApiProvider(model.api);
			if (!api) {
				throw new Error(`No API provider registered for api: ${model.api}`);
			}
			return api.streamSimple(model, context, options);
		},
	});
}

/**
 * Override managed built-in providers (and custom models.json providers that
 * already have vault credentials) at extension load time before initial model
 * selection runs.
 */
export async function overrideManagedProvidersAtStartup(
	pi: ExtensionAPI,
	controller: VaultController,
): Promise<string[]> {
	const config = controller.getConfig();
	if (config.backend === "passthrough") {
		return [];
	}

	const overridden: string[] = [];
	const overriddenSet = new Set<string>();

	const builtins = getBuiltinProvidersList();
	for (const provider of builtins) {
		if (!controller.isProviderManaged(provider.id)) {
			continue;
		}
		if (isExclusiveProvider(provider.id)) {
			continue;
		}
		pi.registerProvider(wrapProviderWithVault(provider, controller));
		overridden.push(provider.id);
		overriddenSet.add(provider.id);
	}

	// Also register vault-stored custom providers defined in models.json so
	// defaultProvider / initial model selection finds them immediately at startup.
	let storedIds: string[] = [];
	try {
		storedIds = await controller.getBackend().list();
	} catch {
		storedIds = [];
	}
	const modelsJsonIds = new Set(readModelsJsonProviderIds());

	for (const id of storedIds) {
		if (overriddenSet.has(id) || !controller.isProviderManaged(id)) {
			continue;
		}
		if (isExclusiveProvider(id)) {
			continue;
		}
		if (!modelsJsonIds.has(id)) {
			continue;
		}
		const entry = await controller.getBackend().get(id).catch(() => undefined);
		if (!entry || entry.type === "secret") {
			continue;
		}
		pi.registerProvider(createCustomProviderShell(id, controller));
		overridden.push(id);
		overriddenSet.add(id);
	}

	return overridden;
}

/**
 * Reconcile any remaining managed providers (for example custom providers
 * registered by other extensions or added in models.json after load) once
 * ctx.modelRegistry is bound on session_start.
 */
export async function reconcileProvidersFromRegistry(
	pi: ExtensionAPI,
	controller: VaultController,
	modelRegistry: ModelRegistry,
	alreadyOverridden: Set<string>,
): Promise<string[]> {
	const config = controller.getConfig();
	if (config.backend === "passthrough") {
		return [];
	}

	const newlyOverridden: string[] = [];
	let storedIds: string[] = [];
	try {
		storedIds = await controller.getBackend().list();
	} catch {
		storedIds = [];
	}

	const candidateIds = new Set<string>([
		...readModelsJsonProviderIds(),
		...modelRegistry.getRegisteredProviderIds(),
		...storedIds,
	]);

	for (const id of candidateIds) {
		if (alreadyOverridden.has(id) || !controller.isProviderManaged(id)) {
			continue;
		}

		// Only wrap non-builtin providers during reconciliation if they actually
		// have a provider entry in the registry AND either a vault credential or
		// explicit management list. Avoids breaking extension providers that don't
		// use the vault unless the user stored credentials for them.
		const entry = await controller.getBackend().get(id).catch(() => undefined);
		if (!entry || entry.type === "secret") {
			continue;
		}

		const existing = modelRegistry.getProvider(id);
		if (!existing || isExclusiveProvider(id, existing)) {
			continue;
		}

		pi.registerProvider(wrapProviderWithVault(existing, controller));
		alreadyOverridden.add(id);
		newlyOverridden.push(id);
	}

	return newlyOverridden;
}
