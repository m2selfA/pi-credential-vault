/**
 * Age encryption backend -- credentials stored in an encrypted JSON file.
 *
 * Uses the `age-encryption` npm package (typage) for pure JS encryption.
 * No external CLI tools required.
 *
 * Vault file format: age-encrypted JSON with the structure:
 * { "anthropic": { "type": "oauth", "access": "...", "description": "..." }, ... }
 *
 * Keep both the encrypted vault and its separate identity out of source control.
 */
import {
	chmodSync,
	existsSync,
	lstatSync,
	mkdirSync,
	readFileSync,
	renameSync,
	writeFileSync,
} from "node:fs";
import { withStorageLock } from "./write-lock.js";
import { homedir } from "node:os";
import { isDeepStrictEqual } from "node:util";
import { dirname, join, relative } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { normalizeCredentialEntry, stampCredentialEntry } from "../entries.js";
import type {
	AgeBackendConfig,
	BackendStatus,
	CredentialBackend,
	CredentialEntry,
} from "../types.js";

function expandHome(filePath: string): string {
	if (filePath === "~") return homedir();
	if (filePath.startsWith("~/") || filePath.startsWith("~\\")) {
		return join(homedir(), filePath.slice(2));
	}
	return filePath;
}

export function getDefaultVaultPath(): string {
	return join(getAgentDir(), "vault.age.json");
}

export function getDefaultIdentityPath(): string {
	return join(homedir(), ".config", "pi-vault", "age.txt");
}

function storagePaths(config?: AgeBackendConfig) {
	return {
		vaultPath: config?.vaultPath ? expandHome(config.vaultPath) : getDefaultVaultPath(),
		identityPath: config?.identityPath ? expandHome(config.identityPath) : getDefaultIdentityPath(),
	};
}

/** Setup is for a new vault only. Recovery must not mint a replacement identity. */
export function assertNewAgeSetup(config?: AgeBackendConfig): void {
	const { vaultPath, identityPath } = storagePaths(config);
	if (!relative(vaultPath, identityPath)) {
		throw new Error("Vault and identity paths must be different.");
	}
	if (process.env.PI_VAULT_AGE_KEY?.trim() || lstatSync(identityPath, { throwIfNoEntry: false }) ||
		lstatSync(vaultPath, { throwIfNoEntry: false })) {
		throw new Error("Existing identity or vault detected. Check paths and restore access instead of running setup.");
	}
}

interface VaultData {
	[id: string]: CredentialEntry;
}

export class AgeBackend implements CredentialBackend {
	readonly name = "age";
	private readonly vaultPath: string;
	private readonly identityPath: string;
	private readonly extraRecipients: readonly string[];

	/** Only reuse decrypted data while the exact ciphertext remains in place. */
	private cache?: { bytes:Buffer; data:VaultData };

	constructor(config?: AgeBackendConfig) {
		const paths = storagePaths(config);
		this.vaultPath = paths.vaultPath;
		this.identityPath = paths.identityPath;
		this.extraRecipients = config?.recipients ?? [];
	}

	// -----------------------------------------------------------------------
	// Identity management
	// -----------------------------------------------------------------------

	private getIdentityKey(): string | undefined {
		// Environment variable takes precedence
		const envKey = process.env.PI_VAULT_AGE_KEY?.trim();
		if (envKey) {
			return envKey;
		}

		if (!existsSync(this.identityPath)) {
			return undefined;
		}
		const content = readFileSync(this.identityPath, "utf-8");
		// Extract the secret key line (skip comments)
		for (const line of content.split(/\r?\n/)) {
			const trimmed = line.trim();
			if (trimmed.startsWith("AGE-SECRET-KEY-")) {
				return trimmed;
			}
		}
		return undefined;
	}

	private async getRecipientFromIdentity(): Promise<string | undefined> {
		const envKey = process.env.PI_VAULT_AGE_KEY?.trim();
		if (envKey) {
			try {
				const { identityToRecipient } = await import("age-encryption");
				return await identityToRecipient(envKey);
			} catch {
				// Fall through to identity file comment if env key derivation fails
			}
		}

		if (!existsSync(this.identityPath)) {
			return undefined;
		}
		const content = readFileSync(this.identityPath, "utf-8");
		// The public key is in a comment line: # public key: age1...
		for (const line of content.split(/\r?\n/)) {
			const match = line.match(/^#\s*public key:\s*(age1\S+)/);
			if (match?.[1]) {
				return match[1];
			}
		}
		// Fallback: derive from the AGE-SECRET-KEY line if comment was stripped
		for (const line of content.split(/\r?\n/)) {
			const trimmed = line.trim();
			if (trimmed.startsWith("AGE-SECRET-KEY-")) {
				try {
					const { identityToRecipient } = await import("age-encryption");
					return await identityToRecipient(trimmed);
				} catch {
					return undefined;
				}
			}
		}
		return undefined;
	}

	private async getAllRecipients(): Promise<string[]> {
		const recipients: string[] = [];
		const local = await this.getRecipientFromIdentity();
		if (local) {
			recipients.push(local);
		}
		for (const r of this.extraRecipients) {
			if (r && !recipients.includes(r)) {
				recipients.push(r);
			}
		}
		return recipients;
	}

	// -----------------------------------------------------------------------
	// Encryption / decryption
	// -----------------------------------------------------------------------

	private async decrypt(ciphertext: Uint8Array): Promise<string> {
		const { Decrypter } = await import("age-encryption");
		const d = new Decrypter();

		const identityKey = this.getIdentityKey();
		if (!identityKey) {
			throw new Error(
				`Age identity not found. Expected at ${this.identityPath} or PI_VAULT_AGE_KEY env var.`,
			);
		}
		d.addIdentity(identityKey);
		return d.decrypt(ciphertext, "text");
	}

	private async encrypt(plaintext: string): Promise<Uint8Array> {
		const { Encrypter } = await import("age-encryption");
		const e = new Encrypter();

		const recipients = await this.getAllRecipients();
		if (recipients.length === 0) {
			throw new Error(
				"No age recipients configured. Generate an identity with /vault setup.",
			);
		}
		for (const recipient of recipients) {
			e.addRecipient(recipient);
		}
		return e.encrypt(plaintext);
	}

	// -----------------------------------------------------------------------
	// Vault file I/O
	// -----------------------------------------------------------------------

	private async readVault(): Promise<VaultData> {
		let ciphertext: Buffer;
		try { ciphertext = readFileSync(this.vaultPath); }
		catch (err) {
			this.cache = undefined;
			if ((err as NodeJS.ErrnoException).code === "ENOENT") return Object.create(null);
			throw err;
		}
		if (this.cache?.bytes.equals(ciphertext)) return this.cache.data;
		this.cache = undefined;
		const plaintext = await this.decrypt(new Uint8Array(ciphertext));
		const parsed: unknown = JSON.parse(plaintext);

		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			throw new Error("Invalid age vault data; refusing to treat it as empty.");
		}

		const data: VaultData = Object.create(null);
		for (const [id, rawEntry] of Object.entries(parsed)) {
			const normalized = normalizeCredentialEntry(rawEntry);
			if (!normalized) throw new Error("Invalid age vault entry; refusing data loss.");
			data[id] = normalized;
		}

		this.cache = { bytes:ciphertext, data };
		return data;
	}

	private async writeVault(data: VaultData): Promise<void> {
		const plaintext = JSON.stringify(data, null, 2);
		const ciphertext = await this.encrypt(plaintext);

		const dir = dirname(this.vaultPath);
		if (!existsSync(dir)) {
			mkdirSync(dir, { recursive: true, mode: 0o700 });
		}
		const tmpPath = `${this.vaultPath}.tmp.${process.pid}.${Date.now()}`;
		writeFileSync(tmpPath, ciphertext, { mode: 0o600, flag:"wx", flush:true });
		renameSync(tmpPath, this.vaultPath);
		try {
			chmodSync(this.vaultPath, 0o600);
		} catch {
			// Best-effort on filesystems without POSIX chmod semantics
		}

		this.cache = undefined;
	}

	private enqueue<T>(fn: () => Promise<T>): Promise<T> {
		return withStorageLock(`${this.vaultPath}.lock`,fn);
	}

	// -----------------------------------------------------------------------
	// CredentialBackend implementation
	// -----------------------------------------------------------------------

	async get(id: string): Promise<CredentialEntry | undefined> {
		const vault = await this.readVault();
		return vault[id];
	}

	async set(id: string, entry: CredentialEntry): Promise<void> {
		return this.enqueue(async () => {
			// Always re-read fresh before writing to avoid stale writes
			this.cache = undefined;
			const vault = await this.readVault();
			vault[id] = stampCredentialEntry(entry, vault[id]);
			await this.writeVault(vault);
		});
	}

	async createIfAbsent(id: string, entry: CredentialEntry): Promise<boolean> {
		return this.enqueue(async () => {
			this.cache = undefined;
			const vault = await this.readVault();
			if (Object.hasOwn(vault,id)) return false;
			const stamped = stampCredentialEntry(entry);
			await this.writeVault({...vault,[id]:stamped});
			// Read the encrypted file again; the in-memory copy is not proof of a write.
			this.cache = undefined;
			const actual = (await this.readVault())[id];
			if (!actual || !isDeepStrictEqual(actual, normalizeCredentialEntry(stamped))) {
				throw new Error("Age read-back failed. Inspect the vault before retrying.");
			}
			return true;
		});
	}

	async remove(id: string): Promise<void> {
		return this.enqueue(async () => {
			this.cache = undefined;
			const vault = await this.readVault();
			delete vault[id];
			await this.writeVault(vault);
		});
	}

	async list(): Promise<string[]> {
		const vault = await this.readVault();
		return Object.keys(vault);
	}

	async check(): Promise<BackendStatus> {
		const identityKey = this.getIdentityKey();
		if (!identityKey) {
			return {
				available: false,
				error: "No age identity found",
				detail: `Expected at ${this.identityPath} or PI_VAULT_AGE_KEY env var. Run /vault setup to generate one.`,
			};
		}

		const recipients = await this.getAllRecipients();
		if (recipients.length === 0) {
			return {
				available: false,
				error: "No age recipients configured",
				detail: "The identity file may be malformed (missing public key comment).",
			};
		}

		// If vault file exists, verify we can decrypt it
		if (existsSync(this.vaultPath)) {
			try {
				this.cache = undefined;
				await this.readVault();
			} catch (err) {
				const message =
					err instanceof Error ? err.message : String(err);
				return {
					available: false,
					error: "Cannot decrypt vault file",
					detail: message,
				};
			}
		}

		return {
			available: true,
			detail: `${recipients.length} recipient(s), vault at ${this.vaultPath}`,
		};
	}
}

// ---------------------------------------------------------------------------
// Identity generation utility
// ---------------------------------------------------------------------------

/**
 * Generate a new age identity and write it to the configured path.
 * Returns the public key (recipient) string.
 */
export async function generateAgeIdentity(
	identityPath: string = getDefaultIdentityPath(),
): Promise<string> {
	const resolvedPath = expandHome(identityPath);
	const { generateIdentity, identityToRecipient } = await import(
		"age-encryption"
	);
	const identity = await generateIdentity();
	const recipient = await identityToRecipient(identity);

	const dir = dirname(resolvedPath);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
	}

	const content = [
		`# created: ${new Date().toISOString()}`,
		`# public key: ${recipient}`,
		identity,
		"",
	].join("\n");

	// A failed health check does not imply that the identity is missing. Never
	// truncate an existing key, including one created during the confirmation.
	try {
		writeFileSync(resolvedPath, content, { encoding: "utf-8", mode: 0o600, flag: "wx", flush: true });
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "EEXIST") {
			throw new Error("Identity already exists. Check the configured paths and restore access; setup will not replace a key.");
		}
		throw error;
	}

	return recipient;
}
