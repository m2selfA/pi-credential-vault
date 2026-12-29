/**
 * OS keychain backend -- credentials stored in the native secret store.
 *
 * Uses `cross-keychain` for cross-platform support:
 * - macOS: Keychain (Security.framework)
 * - Linux: Secret Service (GNOME Keyring / KWallet)
 * - Windows: Credential Manager
 *
 * Each credential is stored as a JSON-serialized CredentialEntry
 * under a service/account pair.
 */
import { normalizeCredentialEntry, stampCredentialEntry } from "../entries.js";
import type {
	BackendStatus,
	CredentialBackend,
	CredentialEntry,
	KeychainBackendConfig,
} from "../types.js";

const DEFAULT_SERVICE = "pi-credential-vault";

/**
 * Prefix for the index entry that tracks which credential IDs are stored.
 * The keychain has no "list all accounts for a service" API on all platforms,
 * so we maintain a small index entry.
 */
const INDEX_ACCOUNT = "__provider_index__";

export class KeychainBackend implements CredentialBackend {
	readonly name = "keychain";
	private readonly service: string;
	private writeChain: Promise<void> = Promise.resolve();

	constructor(config?: KeychainBackendConfig) {
		this.service = config?.service ?? DEFAULT_SERVICE;
	}

	private async loadKeychain(): Promise<typeof import("cross-keychain")> {
		return import("cross-keychain");
	}

	private enqueue<T>(fn: () => Promise<T>): Promise<T> {
		const next = this.writeChain.then(fn, fn);
		this.writeChain = next.then(
			() => undefined,
			() => undefined,
		);
		return next;
	}

	// -----------------------------------------------------------------------
	// Index management
	// -----------------------------------------------------------------------

	private async getIndex(): Promise<string[]> {
		const kc = await this.loadKeychain();
		const raw = await kc.getPassword(this.service, INDEX_ACCOUNT);
		if (!raw) {
			return [];
		}
		const parsed: unknown = JSON.parse(raw);
		if (!Array.isArray(parsed)) {
			return [];
		}
		return parsed.filter(
			(item: unknown): item is string => typeof item === "string",
		);
	}

	private async setIndex(ids: string[]): Promise<void> {
		const kc = await this.loadKeychain();
		await kc.setPassword(this.service, INDEX_ACCOUNT, JSON.stringify(ids));
	}

	private async addToIndex(id: string): Promise<void> {
		const index = await this.getIndex();
		if (!index.includes(id)) {
			index.push(id);
			await this.setIndex(index);
		}
	}

	private async removeFromIndex(id: string): Promise<void> {
		const index = await this.getIndex();
		const filtered = index.filter((p) => p !== id);
		if (filtered.length !== index.length) {
			await this.setIndex(filtered);
		}
	}

	// -----------------------------------------------------------------------
	// CredentialBackend implementation
	// -----------------------------------------------------------------------

	async get(id: string): Promise<CredentialEntry | undefined> {
		const kc = await this.loadKeychain();
		const raw = await kc.getPassword(this.service, id);
		if (!raw) {
			return undefined;
		}
		const parsed: unknown = JSON.parse(raw);
		return normalizeCredentialEntry(parsed);
	}

	async set(id: string, entry: CredentialEntry): Promise<void> {
		return this.enqueue(async () => {
			const kc = await this.loadKeychain();
			const existing = await this.get(id);
			const stamped = stampCredentialEntry(entry, existing);
			await kc.setPassword(this.service, id, JSON.stringify(stamped));
			await this.addToIndex(id);
		});
	}

	async createIfAbsent(id: string, entry: CredentialEntry): Promise<boolean> {
		return this.enqueue(async () => {
			const kc = await this.loadKeychain();
			if (id === INDEX_ACCOUNT || await kc.getPassword(this.service,id) != null) return false;
			const next = JSON.stringify(stampCredentialEntry(entry));
			await kc.setPassword(this.service,id,next);
			await this.addToIndex(id);
			if (await kc.getPassword(this.service,id) !== next || !(await this.getIndex()).includes(id)) {
				throw new Error("Keychain read-back failed. Inspect the vault before retrying.");
			}
			return true;
		});
	}

	async remove(id: string): Promise<void> {
		return this.enqueue(async () => {
			const kc = await this.loadKeychain();
			try {
				await kc.deletePassword(this.service, id);
			} catch {
				// Ignore missing entry errors while cleaning index
			}
			await this.removeFromIndex(id);
		});
	}

	async list(): Promise<string[]> {
		return this.getIndex();
	}

	async check(): Promise<BackendStatus> {
		try {
			const kc = await this.loadKeychain();
			// Probe: attempt a read to verify keychain access
			await kc.getPassword(this.service, "__health_check__");
			return { available: true, detail: `service: ${this.service}` };
		} catch (err) {
			const message = err instanceof Error ? err.message : String(err);
			return {
				available: false,
				error: "Keychain not accessible",
				detail: message,
			};
		}
	}
}
