/**
 * High-level vault service helpers shared by prompt injection, LLM tools,
 * and /vault slash commands.
 */
import type { ModelRegistry } from "@earendil-works/pi-coding-agent";
import { summarizeCredential } from "../entries.js";
import {
	getBuiltinProvidersList,
	readModelsJsonProviderIds,
} from "../providers/mirror.js";
import type {
	CredentialBackend,
	CredentialEntry,
	CredentialSummary,
} from "../types.js";

export interface EnrichedCredentialSummary extends CredentialSummary {
	/** Available model IDs when this entry belongs to a registered LLM provider. */
	readonly models?: readonly string[];
	/** Whether this provider is currently active/excluded per vault config. */
	readonly providerManaged?: boolean;
	/** Whether this credential is trusted for vault_exec without per-call prompts. */
	readonly execTrusted?: boolean;
}

export function collectKnownProviderIds(
	modelRegistry?: ModelRegistry,
): Set<string> {
	const known = new Set<string>();
	for (const p of getBuiltinProvidersList()) {
		known.add(p.id);
	}
	for (const id of readModelsJsonProviderIds()) {
		known.add(id);
	}
	if (modelRegistry) {
		for (const p of modelRegistry.getAll()) {
			known.add(p.provider);
		}
		for (const id of modelRegistry.getRegisteredProviderIds()) {
			known.add(id);
		}
	}
	return known;
}

export async function listCredentialSummaries(
	backend: CredentialBackend,
	options?: {
		modelRegistry?: ModelRegistry;
		isProviderManaged?: (id: string) => boolean;
		isExecTrusted?: (id: string) => boolean;
		query?: string;
		kind?: "all" | "provider" | "secret";
		tag?: string;
	},
): Promise<EnrichedCredentialSummary[]> {
	const ids = await backend.list();
	const known = collectKnownProviderIds(options?.modelRegistry);

	const modelsByProvider = new Map<string, string[]>();
	if (options?.modelRegistry) {
		for (const m of options.modelRegistry.getAll()) {
			const list = modelsByProvider.get(m.provider) ?? [];
			list.push(m.id);
			modelsByProvider.set(m.provider, list);
		}
	}

	const summaries: EnrichedCredentialSummary[] = [];
	for (const id of ids) {
		const entry = await backend.get(id);
		if (!entry) continue;

		const base = summarizeCredential(id, entry, known);
		const models =
			base.kind === "provider" ? modelsByProvider.get(id) : undefined;
		const providerManaged =
			base.kind === "provider" && options?.isProviderManaged
				? options.isProviderManaged(id)
				: undefined;
		const execTrusted = options?.isExecTrusted
			? options.isExecTrusted(id)
			: undefined;

		summaries.push({
			...base,
			...(models && models.length > 0 ? { models } : {}),
			...(providerManaged !== undefined ? { providerManaged } : {}),
			...(execTrusted !== undefined ? { execTrusted } : {}),
		});
	}

	const query = options?.query?.trim().toLowerCase();
	const tag = options?.tag?.trim().toLowerCase();
	const kind = options?.kind ?? "all";

	return summaries.filter((item) => {
		if (kind === "provider" && item.kind !== "provider") return false;
		if (kind === "secret" && item.kind !== "secret") return false;
		if (tag) {
			const hasTag = item.tags?.some((t) => t.toLowerCase() === tag) ?? false;
			if (!hasTag) return false;
		}
		if (query) {
			const haystack = [
				item.id,
				item.description ?? "",
				item.usageHint ?? "",
				item.envVar ?? "",
				...(item.tags ?? []),
				...(item.models ?? []),
			]
				.join(" ")
				.toLowerCase();
			if (!haystack.includes(query)) return false;
		}
		return true;
	});
}

/**
 * Extract all raw secret strings from a CredentialEntry for output redaction.
 */
export function extractSecretValues(entry: CredentialEntry): string[] {
	const secrets: string[] = [];
	if (entry.type === "api_key") {
		if (entry.key) secrets.push(entry.key);
		if (entry.env) {
			for (const val of Object.values(entry.env)) {
				if (val) secrets.push(val);
			}
		}
	} else if (entry.type === "oauth") {
		if (entry.access) secrets.push(entry.access);
		if (entry.refresh) secrets.push(entry.refresh);
	} else if (entry.type === "secret") {
		if (entry.value) secrets.push(entry.value);
	}
	// Ignore tiny strings (<4 chars) to avoid corrupting normal output text
	return secrets.filter((s) => s.length >= 4);
}

/**
 * Resolve the primary secret value for injecting into a child process env.
 */
export function getPrimarySecretValue(entry: CredentialEntry): string {
	if (entry.type === "api_key") return entry.key;
	if (entry.type === "oauth") return entry.access;
	return entry.value;
}

/**
 * Suggest a default environment variable name for a credential ID when none
 * was explicitly provided.
 */
export function defaultEnvVarForCredential(
	id: string,
	entry: CredentialEntry,
): string {
	if (entry.type === "secret" && entry.envVar) {
		return entry.envVar;
	}
	const normalized = id
		.replace(/[^A-Za-z0-9]+/g, "_")
		.replace(/^_+|_+$/g, "")
		.toUpperCase();
	return normalized ? `PI_VAULT_${normalized}` : "PI_VAULT_SECRET";
}

/**
 * Redact known secret values from command output text.
 */
export function redactSecrets(
	text: string,
	secrets: ReadonlyArray<{ id: string; value: string }>,
): string {
	let output = text;
	// Replace longest secrets first to avoid partial match artifacts
	const sorted = [...secrets].sort((a, b) => b.value.length - a.value.length);
	for (const { id, value } of sorted) {
		if (value.length >= 4 && output.includes(value)) {
			output = output.split(value).join(`[REDACTED:${id}]`);
		}
	}
	return output;
}
