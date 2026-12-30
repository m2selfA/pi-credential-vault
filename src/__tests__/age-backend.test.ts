import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AgeBackend, generateAgeIdentity } from "../backends/age-backend.js";
import type { CredentialEntry } from "../types.js";

describe("AgeBackend", () => {
	let tmp: string;
	let identityPath: string;
	let vaultPath: string;

	beforeEach(() => {
		tmp = mkdtempSync(join(tmpdir(), "vault-age-test-"));
		identityPath = join(tmp, "age.txt");
		vaultPath = join(tmp, "vault.age.json");
	});

	afterEach(() => {
		rmSync(tmp, { recursive: true, force: true });
	});

	describe("generateAgeIdentity", () => {
		it("permits exactly one concurrent identity creation and keeps the winning key", async () => {
			const attempts = await Promise.allSettled([generateAgeIdentity(identityPath), generateAgeIdentity(identityPath)]);
			const winners = attempts.filter(r => r.status === "fulfilled");
			expect(winners).toHaveLength(1);
			expect(readFileSync(identityPath, "utf8").includes(`public key: ${winners[0]!.value}`)).toBe(true);
			const before = readFileSync(identityPath);
			await expect(generateAgeIdentity(identityPath)).rejects.toThrow(/already exists/);
			expect(readFileSync(identityPath).equals(before)).toBe(true);
		});

		it("creates an identity file and returns a recipient", async () => {
			const recipient = await generateAgeIdentity(identityPath);

			expect(recipient).toMatch(/^age1/);
			expect(existsSync(identityPath)).toBe(true);

			const content = readFileSync(identityPath, "utf-8");
			expect(content).toContain("AGE-SECRET-KEY-");
			expect(content).toContain(`public key: ${recipient}`);
		});
	});

	describe("check", () => {
		it("reports unavailable when no identity exists", async () => {
			const backend = new AgeBackend({ identityPath, vaultPath });
			const status = await backend.check();

			expect(status.available).toBe(false);
			expect(status.error).toContain("No age identity");
		});

		it("reports available after identity generation", async () => {
			await generateAgeIdentity(identityPath);
			const backend = new AgeBackend({ identityPath, vaultPath });
			const status = await backend.check();

			expect(status.available).toBe(true);
		});
	});

	describe("CRUD and metadata preservation", () => {
		let backend: AgeBackend;

		beforeEach(async () => {
			await generateAgeIdentity(identityPath);
			backend = new AgeBackend({ identityPath, vaultPath });
		});

		it("serializes creation from independent instances and verifies the single winner on disk", async () => {
			const other = new AgeBackend({identityPath,vaultPath});
			const results = await Promise.all([backend.createIfAbsent("shared",{type:"secret",value:"first"}),other.createIfAbsent("shared",{type:"secret",value:"second"})]);
			expect(results).toEqual([true,false]);
			expect(await new AgeBackend({identityPath,vaultPath}).get("shared")).toMatchObject({value:"first"});
		});
		it("observes a second instance updating and removing a cached entry",async () => {
			await backend.set("rotated",{type:"secret",value:"initial"});
			expect(await backend.get("rotated")).toMatchObject({value:"initial"});
			const other = new AgeBackend({identityPath,vaultPath});
			await other.set("rotated",{type:"secret",value:"updated"});
			expect(await backend.get("rotated")).toMatchObject({value:"updated"});
			await other.remove("rotated");
			expect(await backend.get("rotated")).toBeUndefined();
		});
		it("refuses a preexisting storage lock and leaves both lock and data intact", async () => {
			await backend.set("before",{type:"secret",value:"unchanged"});
			const initial = readFileSync(vaultPath);
			mkdirSync(vaultPath+".lock");
			await expect(backend.createIfAbsent("later",{type:"secret",value:"another"})).rejects.toThrow(/lock/i);
			expect(readFileSync(vaultPath).equals(initial)).toBe(true);
			expect(existsSync(vaultPath+".lock")).toBe(true);
		});
		it("returns undefined for missing entry", async () => {
			expect(await backend.get("nonexistent")).toBeUndefined();
		});

		it("stores and retrieves an api_key entry with description and usageHint", async () => {
			await backend.set("anthropic", {
				type: "api_key",
				key: "sk-secret",
				description: "Company production Anthropic key",
				usageHint: "Use for production code review",
				tags: ["work", "prod"],
			});
			const entry = await backend.get("anthropic");

			expect(entry).toMatchObject({
				type: "api_key",
				key: "sk-secret",
				description: "Company production Anthropic key",
				usageHint: "Use for production code review",
				tags: ["work", "prod"],
			});
			expect(entry?.createdAt).toBeDefined();
			expect(entry?.updatedAt).toBeDefined();
		});

		it("stores and retrieves a generic secret entry", async () => {
			const secret: CredentialEntry = {
				type: "secret",
				value: "ghp_secret123",
				envVar: "GITHUB_TOKEN",
				description: "Work GitHub PAT for acme-corp",
				usageHint: "Use inside acme-corp repos",
				tags: ["github", "work"],
			};
			await backend.set("github-work", secret);
			const entry = await backend.get("github-work");

			expect(entry).toMatchObject(secret);
		});

		it("preserves existing description when updating secret/oauth token", async () => {
			await backend.set("openai-codex", {
				type: "oauth",
				access: "acc-1",
				refresh: "ref-1",
				expires: 1000,
				accountId: "acct-1",
				description: "Work ChatGPT Pro subscription",
				usageHint: "Use for coding tasks",
				tags: ["work"],
			});

			// Simulate OAuth refresh writing without metadata fields
			await backend.set("openai-codex", {
				type: "oauth",
				access: "acc-2",
				refresh: "ref-2",
				expires: 9999999999999,
				accountId: "acct-1",
			});

			const entry = await backend.get("openai-codex");
			expect(entry).toMatchObject({
				type: "oauth",
				access: "acc-2",
				refresh: "ref-2",
				description: "Work ChatGPT Pro subscription",
				usageHint: "Use for coding tasks",
				tags: ["work"],
			});
		});

		it("removes entries", async () => {
			await backend.set("test", { type: "api_key", key: "val" });
			await backend.remove("test");

			expect(await backend.get("test")).toBeUndefined();
		});

		it("lists stored IDs", async () => {
			await backend.set("a", { type: "api_key", key: "1" });
			await backend.set("b", { type: "secret", value: "2", envVar: "B_TOKEN" });

			const list = await backend.list();
			expect(list).toContain("a");
			expect(list).toContain("b");
			expect(list).toHaveLength(2);
		});

		it("vault file is not plaintext", async () => {
			await backend.set("secret", {
				type: "api_key",
				key: "do-not-leak",
				description: "hidden-desc",
			});

			const raw = readFileSync(vaultPath, "utf-8");
			expect(raw).not.toContain("do-not-leak");
			expect(raw).not.toContain("hidden-desc");
		});
	});

	describe("PI_VAULT_AGE_KEY env var", () => {
		it("resolves identity and derives recipient from env var", async () => {
			await generateAgeIdentity(identityPath);
			const content = readFileSync(identityPath, "utf-8");
			const secretKey = content
				.split(/\r?\n/)
				.find((l) => l.startsWith("AGE-SECRET-KEY-"));

			const noFilePath = join(tmp, "no-such-file.txt");
			const originalEnv = process.env.PI_VAULT_AGE_KEY;
			try {
				process.env.PI_VAULT_AGE_KEY = secretKey;
				const backend = new AgeBackend({
					identityPath: noFilePath,
					vaultPath,
				});

				await backend.set("env-test", {
					type: "api_key",
					key: "from-env",
					description: "Env key test",
				});
				const entry = await backend.get("env-test");
				expect(entry).toMatchObject({
					type: "api_key",
					key: "from-env",
					description: "Env key test",
				});
			} finally {
				if (originalEnv === undefined) {
					delete process.env.PI_VAULT_AGE_KEY;
				} else {
					process.env.PI_VAULT_AGE_KEY = originalEnv;
				}
			}
		});
	});
});
