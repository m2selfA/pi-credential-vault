/**
 * Passthrough backend -- delegates provider credentials to Pi's native auth.json
 * and stores sidecar metadata (and non-provider secrets) in vault-metadata.json
 * so credential descriptions work across all backends, including passthrough.
 *
 * Notice that Pi's ReadOnlyAuthStorage / AuthStorage strictly validates auth.json
 * entries for `type === "api_key" | "oauth"`, rejecting unknown types like "secret".
 * Therefore non-provider `secret` entries and descriptive metadata live in
 * `vault-metadata.json` alongside `auth.json` when using passthrough, while
 * `auth.json` itself stays 100% compatible with Pi's native schema.
 */
import {
	chmodSync,
	existsSync,
	mkdirSync,
	readFileSync,
	renameSync,
	writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { normalizeCredentialEntry, stampCredentialEntry } from "../entries.js";
import type {
	BackendStatus,
	CredentialBackend,
	CredentialEntry,
	CredentialMetadata,
	SecretEntry,
} from "../types.js";

interface MetadataSidecar {
	metadata: Record<string, CredentialMetadata>;
	secrets: Record<string, SecretEntry>;
}

function getAuthPath(): string {
	return join(getAgentDir(), "auth.json");
}

function getSidecarPath(): string {
	return join(getAgentDir(), "vault-metadata.json");
}

function readJsonObject(filePath: string): Record<string, unknown> {
	if (!existsSync(filePath)) {
		return {};
	}
	try {
		const raw = readFileSync(filePath, "utf-8");
		const parsed: unknown = JSON.parse(raw);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			return {};
		}
		return parsed as Record<string, unknown>;
	} catch {
		return {};
	}
}

function writeJsonAtomic(filePath: string, data: unknown): void {
	const dir = dirname(filePath);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
	}
	const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
	writeFileSync(tmpPath, JSON.stringify(data, null, 2), {
		encoding: "utf-8",
		mode: 0o600,
	});
	renameSync(tmpPath, filePath);
	try {
		chmodSync(filePath, 0o600);
	} catch {
		// Best-effort on Windows
	}
}

function readSidecar(): MetadataSidecar {
	const raw = readJsonObject(getSidecarPath());
	const metadata =
		raw.metadata && typeof raw.metadata === "object" && !Array.isArray(raw.metadata)
			? (raw.metadata as Record<string, CredentialMetadata>)
			: {};
	const secretsRaw =
		raw.secrets && typeof raw.secrets === "object" && !Array.isArray(raw.secrets)
			? (raw.secrets as Record<string, unknown>)
			: {};
	const secrets: Record<string, SecretEntry> = {};
	for (const [id, item] of Object.entries(secretsRaw)) {
		const normalized = normalizeCredentialEntry(item);
		if (normalized && normalized.type === "secret") {
			secrets[id] = normalized;
		}
	}
	return { metadata, secrets };
}

function writeSidecar(sidecar: MetadataSidecar): void {
	writeJsonAtomic(getSidecarPath(), sidecar);
}

function extractAuthPayload(entry: CredentialEntry): Record<string, unknown> {
	if (entry.type === "api_key") {
		return {
			type: "api_key",
			key: entry.key,
			...(entry.env ? { env: entry.env } : {}),
		};
	}
	if (entry.type === "oauth") {
		return {
			...(entry.extra ?? {}),
			type: "oauth",
			access: entry.access,
			refresh: entry.refresh,
			expires: entry.expires,
			...(entry.accountId !== undefined ? { accountId: entry.accountId } : {}),
		};
	}
	return {};
}

function extractMetadataOnly(entry: CredentialEntry): CredentialMetadata {
	return {
		...(entry.description !== undefined ? { description: entry.description } : {}),
		...(entry.tags !== undefined ? { tags: entry.tags } : {}),
		...(entry.usageHint !== undefined ? { usageHint: entry.usageHint } : {}),
		...(entry.execPolicy !== undefined ? { execPolicy: entry.execPolicy } : {}),
		...(entry.createdAt !== undefined ? { createdAt: entry.createdAt } : {}),
		...(entry.updatedAt !== undefined ? { updatedAt: entry.updatedAt } : {}),
	};
}

function hasMetadata(meta: CredentialMetadata): boolean {
	return (
		meta.description !== undefined ||
		(meta.tags !== undefined && meta.tags.length > 0) ||
		meta.usageHint !== undefined ||
		meta.execPolicy !== undefined ||
		meta.createdAt !== undefined ||
		meta.updatedAt !== undefined
	);
}

function toAuthCredentialEntry(
	raw: unknown,
	sidecarMeta?: CredentialMetadata,
): CredentialEntry | undefined {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
		return undefined;
	}
	const obj = raw as Record<string, unknown>;
	const combined: Record<string, unknown> = {
		...(sidecarMeta ?? {}),
		...obj,
	};

	// Preserve provider-specific OAuth fields (e.g. projectId, email, availableModelIds)
	if (obj.type === "oauth") {
		const knownKeys = new Set([
			"type",
			"access",
			"refresh",
			"expires",
			"accountId",
			"description",
			"tags",
			"usageHint",
			"execPolicy",
			"createdAt",
			"updatedAt",
			"extra",
		]);
		const extra: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(obj)) {
			if (!knownKeys.has(k)) {
				extra[k] = v;
			}
		}
		if (Object.keys(extra).length > 0) {
			combined.extra = extra;
		}
	}

	const normalized = normalizeCredentialEntry(combined);
	if (!normalized || normalized.type === "secret") {
		return undefined;
	}
	return normalized;
}

export class PassthroughBackend implements CredentialBackend {
	readonly name = "passthrough";
	private writeChain: Promise<void> = Promise.resolve();

	private enqueue<T>(fn: () => Promise<T>): Promise<T> {
		const next = this.writeChain.then(fn, fn);
		this.writeChain = next.then(
			() => undefined,
			() => undefined,
		);
		return next;
	}

	async get(id: string): Promise<CredentialEntry | undefined> {
		const authData = readJsonObject(getAuthPath());
		const sidecar = readSidecar();
		if (Object.hasOwn(authData, id)) {
			const entry = toAuthCredentialEntry(authData[id], sidecar.metadata[id]);
			if (entry) return entry;
		}
		return sidecar.secrets[id];
	}

	async set(id: string, entry: CredentialEntry): Promise<void> {
		return this.enqueue(async () => {
			const existing = await this.get(id);
			const stamped = stampCredentialEntry(entry, existing);
			const sidecar = readSidecar();

			if (stamped.type === "secret") {
				sidecar.secrets[id] = stamped;
				delete sidecar.metadata[id];
				writeSidecar(sidecar);
				return;
			}

			// Remove any stale secret with same id
			delete sidecar.secrets[id];
			const authData = readJsonObject(getAuthPath());
			authData[id] = extractAuthPayload(stamped);
			writeJsonAtomic(getAuthPath(), authData);

			const meta = extractMetadataOnly(stamped);
			if (hasMetadata(meta)) {
				sidecar.metadata[id] = meta;
			} else {
				delete sidecar.metadata[id];
			}
			writeSidecar(sidecar);
		});
	}

	async remove(id: string): Promise<void> {
		return this.enqueue(async () => {
			const authData = readJsonObject(getAuthPath());
			if (Object.hasOwn(authData, id)) {
				delete authData[id];
				writeJsonAtomic(getAuthPath(), authData);
			}
			const sidecar = readSidecar();
			let changed = false;
			if (Object.hasOwn(sidecar.metadata, id)) {
				delete sidecar.metadata[id];
				changed = true;
			}
			if (Object.hasOwn(sidecar.secrets, id)) {
				delete sidecar.secrets[id];
				changed = true;
			}
			if (changed) {
				writeSidecar(sidecar);
			}
		});
	}

	async list(): Promise<string[]> {
		const authData = readJsonObject(getAuthPath());
		const sidecar = readSidecar();
		const ids = new Set<string>(Object.keys(authData));
		for (const id of Object.keys(sidecar.secrets)) {
			ids.add(id);
		}
		return [...ids];
	}

	async check(): Promise<BackendStatus> {
		const authPath = getAuthPath();
		if (existsSync(authPath)) {
			return { available: true, detail: `auth.json at ${authPath}` };
		}
		return {
			available: true,
			detail: "auth.json does not exist yet; will be created on first write",
		};
	}
}
