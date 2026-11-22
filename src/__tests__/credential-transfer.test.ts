import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AgeBackend, generateAgeIdentity } from "../backends/age-backend.js";
import { transferCredentials } from "../services/credential-transfer.js";
import type { CredentialBackend, CredentialEntry } from "../types.js";

class InMemoryBackend implements CredentialBackend {
	readonly name = "in-memory";
	private store = new Map<string, CredentialEntry>();

	async get(id: string) {
		return this.store.get(id);
	}

	async set(id: string, entry: CredentialEntry) {
		this.store.set(id, entry);
	}

	async remove(id: string) {
		this.store.delete(id);
	}

	async list() {
		return [...this.store.keys()];
	}

	async check() {
		return { available: true };
	}
}

class FailingSetBackend implements CredentialBackend {
	readonly name = "failing";

	async get(_id: string) {
		return undefined;
	}

	async set(_id: string, _entry: CredentialEntry): Promise<void> {
		throw new Error("write permission denied");
	}

	async remove(_id: string) {
		/* noop */
	}

	async list() {
		return [];
	}

	async check() {
		return { available: true };
	}
}

describe("transferCredentials", () => {
	it("copies all credentials and descriptions from source to target", async () => {
		const source = new InMemoryBackend();
		const target = new InMemoryBackend();

		await source.set("anthropic", {
			type: "api_key",
			key: "key-a",
			description: "Work Anthropic key",
			usageHint: "Use for client work",
			tags: ["work"],
		});
		await source.set("github-work", {
			type: "secret",
			value: "ghp_xyz",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub PAT",
		});

		const result = await transferCredentials(source, target);

		expect(result.copied).toBe(2);
		expect(result.skipped).toBe(0);
		expect(result.failed).toBe(0);

		expect(await target.get("anthropic")).toEqual({
			type: "api_key",
			key: "key-a",
			description: "Work Anthropic key",
			usageHint: "Use for client work",
			tags: ["work"],
		});
		expect(await target.get("github-work")).toEqual({
			type: "secret",
			value: "ghp_xyz",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub PAT",
		});
	});

	it("handles empty source", async () => {
		const source = new InMemoryBackend();
		const target = new InMemoryBackend();

		const result = await transferCredentials(source, target);

		expect(result.copied).toBe(0);
		expect(result.skipped).toBe(0);
		expect(result.failed).toBe(0);
	});

	it("copies oauth entries correctly", async () => {
		const source = new InMemoryBackend();
		const target = new InMemoryBackend();

		const oauth: CredentialEntry = {
			type: "oauth",
			access: "acc-token",
			refresh: "ref-token",
			expires: 1700000000000,
			accountId: "acct-1",
			description: "Personal Codex OAuth",
		};
		await source.set("oauth-provider", oauth);

		const result = await transferCredentials(source, target);

		expect(result.copied).toBe(1);
		expect(await target.get("oauth-provider")).toEqual(oauth);
	});

	it("reports failures when target set throws", async () => {
		const source = new InMemoryBackend();
		await source.set("a", { type: "api_key", key: "key-a" });
		await source.set("b", { type: "api_key", key: "key-b" });

		const target = new FailingSetBackend();

		const result = await transferCredentials(source, target);

		expect(result.copied).toBe(0);
		expect(result.failed).toBe(2);
		expect(result.failures).toHaveLength(2);
		expect(result.failures[0]?.error).toContain("write permission denied");
	});

	it("same-backend transfer rewrites entries (age re-encryption)", async () => {
		const tmp = mkdtempSync(join(tmpdir(), "vault-transfer-test-"));
		const identityPath = join(tmp, "age.txt");
		const vaultPath = join(tmp, "vault.age.json");

		try {
			await generateAgeIdentity(identityPath);
			const backend = new AgeBackend({ identityPath, vaultPath });

			await backend.set("provider-1", {
				type: "api_key",
				key: "secret-1",
				description: "Provider 1 description",
			});
			await backend.set("provider-2", {
				type: "api_key",
				key: "secret-2",
			});

			const result = await transferCredentials(backend, backend);

			expect(result.copied).toBe(2);
			expect(result.failed).toBe(0);

			expect(await backend.get("provider-1")).toMatchObject({
				type: "api_key",
				key: "secret-1",
				description: "Provider 1 description",
			});
			expect(await backend.get("provider-2")).toMatchObject({
				type: "api_key",
				key: "secret-2",
			});
		} finally {
			rmSync(tmp, { recursive: true, force: true });
		}
	});
});
