import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let testRoot:string;
vi.mock("@earendil-works/pi-coding-agent",()=>({getAgentDir:()=>testRoot}));
afterEach(()=>rmSync(testRoot,{recursive:true,force:true}));

const keychainStore = new Map<string, string>();

vi.mock("cross-keychain", () => ({
	getPassword: vi.fn(
		async (_service: string, account: string): Promise<string | null> => {
			return keychainStore.get(account) ?? null;
		},
	),
	setPassword: vi.fn(
		async (
			_service: string,
			account: string,
			password: string,
		): Promise<void> => {
			keychainStore.set(account, password);
		},
	),
	deletePassword: vi.fn(
		async (_service: string, account: string): Promise<void> => {
			keychainStore.delete(account);
		},
	),
}));

const { KeychainBackend } = await import("../backends/keychain-backend.js");

describe("KeychainBackend", () => {
	it("serializes concurrent create without overwriting an existing keychain record",async () => {
		const backend = new KeychainBackend();
		const requests = ["first","second"].map(value => backend.createIfAbsent("unique",{type:"secret",value}));
		expect(await Promise.all(requests)).toEqual([true,false]);
		expect(await backend.get("unique")).toMatchObject({value:"first"});
	});
	let backend: InstanceType<typeof KeychainBackend>;

	beforeEach(() => {
		testRoot = mkdtempSync(join(tmpdir(),"pi-vault-kc-"));
		keychainStore.clear();
		backend = new KeychainBackend({ service: "test-vault" });
	});

	describe("check", () => {
		it("reports available when keychain is accessible", async () => {
			const status = await backend.check();
			expect(status.available).toBe(true);
		});
	});

	describe("CRUD operations", () => {
		it("returns undefined for missing entry", async () => {
			expect(await backend.get("nonexistent")).toBeUndefined();
		});

		it("stores and retrieves an api_key entry with metadata", async () => {
			await backend.set("test", {
				type: "api_key",
				key: "sk-secret",
				description: "Test API key",
				usageHint: "Use for tests",
			});
			const entry = await backend.get("test");
			expect(entry).toMatchObject({
				type: "api_key",
				key: "sk-secret",
				description: "Test API key",
				usageHint: "Use for tests",
			});
		});

		it("stores and retrieves a secret entry", async () => {
			await backend.set("npm-token", {
				type: "secret",
				value: "npm_1234",
				envVar: "NPM_TOKEN",
				description: "npm publish token",
			});
			const entry = await backend.get("npm-token");
			expect(entry).toMatchObject({
				type: "secret",
				value: "npm_1234",
				envVar: "NPM_TOKEN",
				description: "npm publish token",
			});
		});

		it("preserves metadata when overwriting key", async () => {
			await backend.set("test", {
				type: "api_key",
				key: "old",
				description: "Primary account",
			});
			await backend.set("test", { type: "api_key", key: "new" });
			const entry = await backend.get("test");
			expect(entry).toMatchObject({
				type: "api_key",
				key: "new",
				description: "Primary account",
			});
		});

		it("removes entries", async () => {
			await backend.set("test", { type: "api_key", key: "val" });
			await backend.remove("test");
			expect(await backend.get("test")).toBeUndefined();
		});
	});

	it("serializes independent instances of one keychain service",async () => {
		const other = new KeychainBackend({service:"test-vault"});
		const results = await Promise.all([backend.createIfAbsent("same",{type:"secret",value:"first"}),other.createIfAbsent("same",{type:"secret",value:"second"})]);
		expect(results).toEqual([true,false]);
		expect(await other.get("same")).toMatchObject({value:"first"});
	});
	it("does not replace a malformed index or write a partial credential",async () => {
		keychainStore.set("__provider_index__","{}");
		await expect(backend.createIfAbsent("new",{type:"secret",value:"only-synthetic"})).rejects.toThrow(/index/i);
		expect(keychainStore.get("__provider_index__")).toBe("{}");
		expect(keychainStore.has("new")).toBe(false);
	});
	describe("index management", () => {
		it("lists stored IDs without duplicates", async () => {
			await backend.set("a", { type: "api_key", key: "1" });
			await backend.set("b", { type: "api_key", key: "2" });
			await backend.set("a", { type: "api_key", key: "3" });

			const list = await backend.list();
			expect(list).toEqual(["a", "b"]);
		});

		it("removes ID from index on remove", async () => {
			await backend.set("a", { type: "api_key", key: "1" });
			await backend.set("b", { type: "api_key", key: "2" });

			await backend.remove("a");
			expect(await backend.list()).toEqual(["b"]);
		});
	});
});
