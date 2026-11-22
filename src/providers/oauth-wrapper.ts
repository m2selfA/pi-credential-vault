/**
 * OAuth flow interception & token persistence helpers.
 *
 * Wraps a provider's native OAuthAuth (login, refresh, toAuth) so refreshed
 * and newly logged-in tokens are stored in the credential vault backend while
 * preserving any user-assigned credential descriptions/tags/usageHints.
 */
import type {
	ModelAuth,
	OAuthAuth,
	OAuthCredential,
	OAuthCredentials,
} from "@earendil-works/pi-ai";
import { mergeCredentialMetadata } from "../entries.js";
import type { CredentialBackend, OAuthEntry } from "../types.js";

const RESERVED_OAUTH_KEYS = new Set([
	"type",
	"access",
	"refresh",
	"expires",
	"accountId",
	"description",
	"tags",
	"usageHint",
	"createdAt",
	"updatedAt",
	"extra",
]);

export function oauthEntryToCredential(entry: OAuthEntry): OAuthCredential {
	return {
		...(entry.extra ?? {}),
		type: "oauth",
		access: entry.access,
		refresh: entry.refresh,
		expires: entry.expires,
		...(entry.accountId !== undefined ? { accountId: entry.accountId } : {}),
	};
}

export function oauthCredentialToEntry(
	creds: OAuthCredentials | OAuthCredential,
	existing?: OAuthEntry,
): OAuthEntry {
	const extra: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(creds)) {
		if (!RESERVED_OAUTH_KEYS.has(key) && value !== undefined) {
			extra[key] = value;
		}
	}

	const next: OAuthEntry = {
		type: "oauth",
		access: creds.access,
		refresh: creds.refresh,
		expires: creds.expires,
		...(typeof creds.accountId === "string"
			? { accountId: creds.accountId }
			: {}),
		...(Object.keys(extra).length > 0 ? { extra } : {}),
	};

	return mergeCredentialMetadata(next, existing) as OAuthEntry;
}

/**
 * Wrap a native OAuthAuth implementation so login/refresh store tokens in
 * the active vault backend while preserving existing descriptive metadata.
 */
export function wrapNativeOAuth(
	providerId: string,
	originalOAuth: OAuthAuth,
	getBackend: () => CredentialBackend,
): OAuthAuth {
	return {
		name: originalOAuth.name,
		isSubscription: originalOAuth.isSubscription,
		loginLabel: originalOAuth.loginLabel,

		async login(interaction, options): Promise<OAuthCredential> {
			const credential = await originalOAuth.login(interaction, options);
			const backend = getBackend();
			const existing = await backend.get(providerId);
			const existingOAuth =
				existing?.type === "oauth" ? existing : undefined;
			await backend.set(
				providerId,
				oauthCredentialToEntry(credential, existingOAuth),
			);
			return credential;
		},

		async refresh(
			credential: OAuthCredential,
			signal: AbortSignal,
		): Promise<OAuthCredential> {
			const refreshed = await originalOAuth.refresh(credential, signal);
			const backend = getBackend();
			const existing = await backend.get(providerId);
			const existingOAuth =
				existing?.type === "oauth" ? existing : undefined;
			await backend.set(
				providerId,
				oauthCredentialToEntry(refreshed, existingOAuth),
			);
			return refreshed;
		},

		async toAuth(credential: OAuthCredential): Promise<ModelAuth> {
			try {
				const backend = getBackend();
				const stored = await backend.get(providerId);
				if (stored?.type === "oauth" && stored.expires > credential.expires) {
					return originalOAuth.toAuth(oauthEntryToCredential(stored));
				}
			} catch {
				// Fall back to passed credential if vault lookup fails
			}
			return originalOAuth.toAuth(credential);
		},
	};
}

/**
 * Load stored OAuth credentials from the vault backend.
 */
export async function loadOAuthFromVault(
	providerId: string,
	backend: CredentialBackend,
): Promise<OAuthCredential | undefined> {
	const entry = await backend.get(providerId);
	if (!entry || entry.type !== "oauth") {
		return undefined;
	}
	return oauthEntryToCredential(entry);
}
