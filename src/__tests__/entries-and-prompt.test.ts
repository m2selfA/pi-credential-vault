import { describe, expect, it } from "vitest";
import {
	formatCredentialPromptSection,
	mergeCredentialMetadata,
	normalizeCredentialEntry,
	summarizeCredential,
	withUpdatedMetadata,
} from "../entries.js";
import {
	listCredentialSummaries,
	redactSecrets,
} from "../services/vault-service.js";
import type { CredentialBackend, CredentialEntry } from "../types.js";

class MemBackend implements CredentialBackend {
	readonly name = "mem";
	private map = new Map<string, CredentialEntry>();
	async get(id: string) {
		return this.map.get(id);
	}
	async set(id: string, entry: CredentialEntry) {
		this.map.set(id, entry);
	}
	async remove(id: string) {
		this.map.delete(id);
	}
	async list() {
		return [...this.map.keys()];
	}
	async check() {
		return { available: true };
	}
}

describe("entries & credential descriptions", () => {
	it("normalizes entries and strips empty metadata strings", () => {
		const entry = normalizeCredentialEntry({
			type: "secret",
			value: "tok-1234",
			envVar: "  GITHUB_TOKEN ",
			description: "  Work GitHub PAT  ",
			usageHint: "   ",
			tags: ["work", " ", "work", "github"],
		});

		expect(entry).toEqual({
			type: "secret",
			value: "tok-1234",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub PAT",
			tags: ["work", "github"],
		});
	});

	it("preserves metadata when merging updated secret payloads", () => {
		const merged = mergeCredentialMetadata(
			{
				type: "oauth",
				access: "new-access",
				refresh: "new-refresh",
				expires: 2000,
			},
			{
				type: "oauth",
				access: "old-access",
				refresh: "old-refresh",
				expires: 1000,
				description: "Work Codex subscription",
				usageHint: "Use for large refactors",
				tags: ["work", "codex"],
				createdAt: "2026-01-01T00:00:00.000Z",
			},
		);

		expect(merged).toMatchObject({
			type: "oauth",
			access: "new-access",
			description: "Work Codex subscription",
			usageHint: "Use for large refactors",
			tags: ["work", "codex"],
			createdAt: "2026-01-01T00:00:00.000Z",
		});
	});

	it("updates only metadata fields via withUpdatedMetadata", () => {
		const original: CredentialEntry = {
			type: "secret",
			value: "super-secret-value",
			envVar: "OLD_VAR",
			description: "Old desc",
		};
		const updated = withUpdatedMetadata(
			original,
			{
				description: "New desc",
				usageHint: "Use for staging DB",
				tags: ["staging", "db"],
				envVar: "DATABASE_URL",
			},
			"2026-03-01T00:00:00.000Z",
		);

		expect(updated).toEqual({
			type: "secret",
			value: "super-secret-value",
			envVar: "DATABASE_URL",
			description: "New desc",
			usageHint: "Use for staging DB",
			tags: ["staging", "db"],
			createdAt: "2026-03-01T00:00:00.000Z",
			updatedAt: "2026-03-01T00:00:00.000Z",
		});
	});

	it("formats prompt context with descriptions and hints while never leaking secret values", () => {
		const summaries = [
			summarizeCredential(
				"anthropic",
				{
					type: "api_key",
					key: "sk-ant-DO-NOT-LEAK",
					description: "Production Claude API key",
					usageHint: "Use for architecture and security reviews",
					tags: ["prod", "claude"],
				},
				new Set(["anthropic"]),
			),
			summarizeCredential(
				"github-work",
				{
					type: "secret",
					value: "ghp_DO_NOT_LEAK",
					envVar: "GITHUB_TOKEN",
					description: "Work GitHub PAT for acme-corp",
					usageHint: "Use inside acme-corp repos",
					tags: ["work"],
				},
				new Set(["anthropic"]),
			),
		];

		const prompt = formatCredentialPromptSection(summaries);
		expect(prompt).toContain("anthropic");
		expect(prompt).toContain("Production Claude API key");
		expect(prompt).toContain("Use for architecture and security reviews");
		expect(prompt).toContain("github-work");
		expect(prompt).toContain("env:GITHUB_TOKEN");
		expect(prompt).toContain("Use inside acme-corp repos");
		expect(prompt).not.toContain("sk-ant-DO-NOT-LEAK");
		expect(prompt).not.toContain("ghp_DO_NOT_LEAK");
	});

	it("filters credential summaries by query, kind, and tag", async () => {
		const backend = new MemBackend();
		await backend.set("anthropic", {
			type: "api_key",
			key: "sk-1",
			description: "Company Anthropic key",
			tags: ["work", "llm"],
		});
		await backend.set("github-work", {
			type: "secret",
			value: "ghp-1",
			envVar: "GITHUB_TOKEN",
			description: "Acme Corp GitHub token",
			usageHint: "Use for acme-corp repos",
			tags: ["work", "git"],
		});
		await backend.set("github-personal", {
			type: "secret",
			value: "ghp-2",
			envVar: "GITHUB_TOKEN",
			description: "Personal GitHub token",
			tags: ["personal", "git"],
		});

		const secrets = await listCredentialSummaries(backend, { kind: "secret" });
		expect(secrets.map((s) => s.id)).toEqual([
			"github-work",
			"github-personal",
		]);

		const acme = await listCredentialSummaries(backend, { query: "acme" });
		expect(acme.map((s) => s.id)).toEqual(["github-work"]);

		const personal = await listCredentialSummaries(backend, {
			tag: "PERSONAL",
		});
		expect(personal.map((s) => s.id)).toEqual(["github-personal"]);
	});

	it("redacts stored secret values longest-first", () => {
		const redacted = redactSecrets(
			"token is ghp_abcdef123456 and prefix ghp_abcdef",
			[
				{ id: "short", value: "ghp_abcdef" },
				{ id: "full", value: "ghp_abcdef123456" },
			],
		);
		expect(redacted).toBe("token is [REDACTED:full] and prefix [REDACTED:short]");
	});
});
