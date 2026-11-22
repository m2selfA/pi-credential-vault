/**
 * Helpers for normalizing, summarizing, describing, and matching credential entries.
 */
import type {
	ApiKeyEntry,
	CredentialEntry,
	CredentialExecPolicy,
	CredentialMetadata,
	CredentialSummary,
	OAuthEntry,
	SecretEntry,
} from "./types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
	return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function normalizeOptionalString(value: unknown): string | undefined {
	if (typeof value !== "string") return undefined;
	const trimmed = value.trim();
	return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeTags(value: unknown): readonly string[] | undefined {
	if (!Array.isArray(value)) return undefined;
	const seen = new Set<string>();
	const tags: string[] = [];
	for (const item of value) {
		if (typeof item !== "string") continue;
		const trimmed = item.trim();
		if (trimmed && !seen.has(trimmed)) {
			seen.add(trimmed);
			tags.push(trimmed);
		}
	}
	return tags.length > 0 ? tags : undefined;
}

function normalizeEnvRecord(
	value: unknown,
): Readonly<Record<string, string>> | undefined {
	if (!isRecord(value)) return undefined;
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(value)) {
		if (typeof v === "string") {
			out[k] = v;
		}
	}
	return Object.keys(out).length > 0 ? out : undefined;
}

function normalizeExecPolicy(
	value: unknown,
): CredentialExecPolicy | undefined {
	return value === "ask" || value === "auto" ? value : undefined;
}

function extractMetadata(raw: Record<string, unknown>): CredentialMetadata {
	const description = normalizeOptionalString(raw.description);
	const usageHint = normalizeOptionalString(raw.usageHint);
	const tags = normalizeTags(raw.tags);
	const execPolicy = normalizeExecPolicy(raw.execPolicy);
	const createdAt = normalizeOptionalString(raw.createdAt);
	const updatedAt = normalizeOptionalString(raw.updatedAt);

	return {
		...(description !== undefined ? { description } : {}),
		...(tags !== undefined ? { tags } : {}),
		...(usageHint !== undefined ? { usageHint } : {}),
		...(execPolicy !== undefined ? { execPolicy } : {}),
		...(createdAt !== undefined ? { createdAt } : {}),
		...(updatedAt !== undefined ? { updatedAt } : {}),
	};
}

/**
 * Parse and validate an arbitrary stored JSON value into a normalized CredentialEntry.
 */
export function normalizeCredentialEntry(
	raw: unknown,
): CredentialEntry | undefined {
	if (!isRecord(raw)) return undefined;
	const meta = extractMetadata(raw);

	if (raw.type === "api_key" && typeof raw.key === "string") {
		const env = normalizeEnvRecord(raw.env);
		const entry: ApiKeyEntry = {
			type: "api_key",
			key: raw.key,
			...(env ? { env } : {}),
			...meta,
		};
		return entry;
	}

	if (
		raw.type === "oauth" &&
		typeof raw.access === "string" &&
		typeof raw.refresh === "string" &&
		typeof raw.expires === "number" &&
		Number.isFinite(raw.expires)
	) {
		const accountId = normalizeOptionalString(raw.accountId);
		const extra = isRecord(raw.extra) ? { ...raw.extra } : undefined;
		const entry: OAuthEntry = {
			type: "oauth",
			access: raw.access,
			refresh: raw.refresh,
			expires: raw.expires,
			...(accountId !== undefined ? { accountId } : {}),
			...(extra && Object.keys(extra).length > 0 ? { extra } : {}),
			...meta,
		};
		return entry;
	}

	if (raw.type === "secret" && typeof raw.value === "string") {
		const envVar = normalizeOptionalString(raw.envVar);
		const entry: SecretEntry = {
			type: "secret",
			value: raw.value,
			...(envVar !== undefined ? { envVar } : {}),
			...meta,
		};
		return entry;
	}

	return undefined;
}

/**
 * Preserve existing descriptive metadata when updating a credential's secret payload
 * (e.g. during OAuth token refresh or re-login) unless explicitly overwritten.
 */
export function mergeCredentialMetadata(
	next: CredentialEntry,
	existing?: CredentialEntry,
): CredentialEntry {
	if (!existing) return next;

	const description = next.description ?? existing.description;
	const tags = next.tags ?? existing.tags;
	const usageHint = next.usageHint ?? existing.usageHint;
	const execPolicy = next.execPolicy ?? existing.execPolicy;
	const createdAt = next.createdAt ?? existing.createdAt;
	const updatedAt = next.updatedAt ?? existing.updatedAt;

	return {
		...next,
		...(description !== undefined ? { description } : {}),
		...(tags !== undefined ? { tags } : {}),
		...(usageHint !== undefined ? { usageHint } : {}),
		...(execPolicy !== undefined ? { execPolicy } : {}),
		...(createdAt !== undefined ? { createdAt } : {}),
		...(updatedAt !== undefined ? { updatedAt } : {}),
	};
}

/**
 * Apply timestamps and clean metadata fields before persisting an entry.
 */
export function stampCredentialEntry(
	entry: CredentialEntry,
	existing?: CredentialEntry,
	now: string = new Date().toISOString(),
): CredentialEntry {
	const merged = mergeCredentialMetadata(entry, existing);
	const createdAt = merged.createdAt ?? now;
	return {
		...merged,
		createdAt,
		updatedAt: now,
	};
}

/**
 * Update only the descriptive metadata of an entry without altering its secret payload.
 */
export function withUpdatedMetadata(
	entry: CredentialEntry,
	patch: {
		description?: string | null;
		usageHint?: string | null;
		tags?: readonly string[] | null;
		envVar?: string | null;
		execPolicy?: CredentialExecPolicy | null;
	},
	now: string = new Date().toISOString(),
): CredentialEntry {
	const nextDescription =
		patch.description === null
			? undefined
			: patch.description !== undefined
				? normalizeOptionalString(patch.description)
				: entry.description;

	const nextUsageHint =
		patch.usageHint === null
			? undefined
			: patch.usageHint !== undefined
				? normalizeOptionalString(patch.usageHint)
				: entry.usageHint;

	const nextTags =
		patch.tags === null
			? undefined
			: patch.tags !== undefined
				? normalizeTags([...patch.tags])
				: entry.tags;

	const nextExecPolicy =
		patch.execPolicy === null
			? undefined
			: patch.execPolicy !== undefined
				? normalizeExecPolicy(patch.execPolicy)
				: entry.execPolicy;

	const base: Record<string, unknown> = { ...entry };
	delete base.description;
	delete base.usageHint;
	delete base.tags;
	delete base.execPolicy;

	if (nextDescription !== undefined) base.description = nextDescription;
	if (nextUsageHint !== undefined) base.usageHint = nextUsageHint;
	if (nextTags !== undefined) base.tags = nextTags;
	if (nextExecPolicy !== undefined) base.execPolicy = nextExecPolicy;

	if (entry.type === "secret") {
		const nextEnvVar =
			patch.envVar === null
				? undefined
				: patch.envVar !== undefined
					? normalizeOptionalString(patch.envVar)
					: entry.envVar;
		delete base.envVar;
		if (nextEnvVar !== undefined) base.envVar = nextEnvVar;
	}

	base.createdAt = entry.createdAt ?? now;
	base.updatedAt = now;
	return base as unknown as CredentialEntry;
}

/**
 * Build a non-secret summary suitable for LLM prompt context, UI display, and tool output.
 */
export function summarizeCredential(
	id: string,
	entry: CredentialEntry,
	knownProviderIds?: ReadonlySet<string>,
): CredentialSummary {
	let kind: CredentialSummary["kind"];
	if (entry.type === "secret") {
		kind = "secret";
	} else if (knownProviderIds) {
		kind = knownProviderIds.has(id) ? "provider" : "unknown";
	} else {
		kind = "provider";
	}

	return {
		id,
		type: entry.type,
		kind,
		...(entry.description !== undefined
			? { description: entry.description }
			: {}),
		...(entry.usageHint !== undefined ? { usageHint: entry.usageHint } : {}),
		...(entry.type === "secret" && entry.envVar !== undefined
			? { envVar: entry.envVar }
			: {}),
		...(entry.tags && entry.tags.length > 0 ? { tags: entry.tags } : {}),
		...(entry.execPolicy !== undefined ? { execPolicy: entry.execPolicy } : {}),
		...(entry.type === "api_key" && entry.env && Object.keys(entry.env).length > 0
			? { hasEnv: true }
			: {}),
		...(entry.type === "oauth" ? { expires: entry.expires } : {}),
		...(entry.updatedAt !== undefined ? { updatedAt: entry.updatedAt } : {}),
	};
}

/**
 * Format non-secret credential summaries as a compact prompt guidance block
 * so Pi knows which credentials exist and when to use each one.
 */
export function formatCredentialPromptSection(
	summaries: readonly CredentialSummary[],
): string {
	if (summaries.length === 0) {
		return "";
	}

	const lines = [
		"Stored credentials in Pi Credential Vault (secret values are withheld; use vault tools or provider selection by matching the descriptions below):",
	];

	for (const item of summaries) {
		const metaParts: string[] = [item.type];
		if (item.kind === "secret") {
			metaParts.push("non-provider secret");
		} else {
			metaParts.push("LLM provider");
		}
		if (item.envVar) {
			metaParts.push(`env:${item.envVar}`);
		}
		if (item.tags && item.tags.length > 0) {
			metaParts.push(`tags:${item.tags.join(",")}`);
		}
		if (item.execPolicy) {
			metaParts.push(`exec:${item.execPolicy}`);
		}

		const desc = item.description
			? item.description
			: "No description set — ask the user or inspect with vault_describe if unclear.";
		const hint = item.usageHint ? ` | Use when: ${item.usageHint}` : "";

		lines.push(`- ${item.id} [${metaParts.join(", ")}]: ${desc}${hint}`);
	}

	return lines.join("\n");
}
