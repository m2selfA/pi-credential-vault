import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const tmp = mkdtempSync(join(tmpdir(), "vault-pt-test-"));
const fakeAgentDir = join(tmp, ".pi", "agent");
const fakeAuthPath = join(fakeAgentDir, "auth.json");
const fakeSidecarPath = join(fakeAgentDir, "vault-metadata.json");

vi.mock("@earendil-works/pi-coding-agent", async (importOriginal) => {
	const original =
		await importOriginal<typeof import("@earendil-works/pi-coding-agent")>();
	return { ...original, getAgentDir: () => fakeAgentDir };
});

const { PassthroughBackend } = await import(
	"../backends/passthrough-backend.js"
);

afterEach(() => {
	rmSync(tmp, { recursive: true, force: true });
});

describe("PassthroughBackend", () => {
	let backend: InstanceType<typeof PassthroughBackend>;

	beforeEach(() => {
		mkdirSync(fakeAgentDir, { recursive: true });
		backend = new PassthroughBackend();
	});

	it("returns empty list when auth.json does not exist", async () => {
		const list = await backend.list();
		expect(list).toEqual([]);
	});

	it("reads existing auth.json entries and preserves extra OAuth fields", async () => {
		writeFileSync(
			fakeAuthPath,
			JSON.stringify({
				anthropic: { type: "api_key", key: "sk-test" },
				antigravity: {
					type: "oauth",
					access: "acc",
					refresh: "ref",
					expires: 999,
					projectId: "proj-1",
					email: "user@example.com",
				},
			}),
		);

		const apiEntry = await backend.get("anthropic");
		expect(apiEntry).toEqual({ type: "api_key", key: "sk-test" });

		const oauthEntry = await backend.get("antigravity");
		expect(oauthEntry).toEqual({
			type: "oauth",
			access: "acc",
			refresh: "ref",
			expires: 999,
			extra: {
				projectId: "proj-1",
				email: "user@example.com",
			},
		});
	});

	it("stores metadata in sidecar while keeping auth.json strictly Pi-compatible", async () => {
		writeFileSync(fakeAuthPath, "{}");

		await backend.set("anthropic", {
			type: "api_key",
			key: "sk-1234",
			description: "Production Claude key",
			usageHint: "Use for complex code architecture",
			tags: ["prod"],
		});

		const authRaw = JSON.parse(readFileSync(fakeAuthPath, "utf-8"));
		expect(authRaw.anthropic).toEqual({ type: "api_key", key: "sk-1234" });
		expect(authRaw.anthropic.description).toBeUndefined();

		const sidecarRaw = JSON.parse(readFileSync(fakeSidecarPath, "utf-8"));
		expect(sidecarRaw.metadata.anthropic).toMatchObject({
			description: "Production Claude key",
			usageHint: "Use for complex code architecture",
			tags: ["prod"],
		});

		const retrieved = await backend.get("anthropic");
		expect(retrieved).toMatchObject({
			type: "api_key",
			key: "sk-1234",
			description: "Production Claude key",
			usageHint: "Use for complex code architecture",
			tags: ["prod"],
		});
	});

	it("stores non-provider secret entries in sidecar without polluting auth.json", async () => {
		writeFileSync(fakeAuthPath, "{}");

		await backend.set("github-work", {
			type: "secret",
			value: "ghp_work",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub token",
		});

		const authRaw = JSON.parse(readFileSync(fakeAuthPath, "utf-8"));
		expect(authRaw["github-work"]).toBeUndefined();

		const list = await backend.list();
		expect(list).toEqual(["github-work"]);

		const secret = await backend.get("github-work");
		expect(secret).toMatchObject({
			type: "secret",
			value: "ghp_work",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub token",
		});
	});

	it("removes both auth.json and sidecar entries", async () => {
		await backend.set("a", {
			type: "api_key",
			key: "1",
			description: "desc",
		});
		await backend.set("b", {
			type: "secret",
			value: "2",
			envVar: "B",
		});

		await backend.remove("a");
		await backend.remove("b");

		expect(await backend.get("a")).toBeUndefined();
		expect(await backend.get("b")).toBeUndefined();
		expect(await backend.list()).toEqual([]);
	});

	it("returns undefined for malformed auth.json entries", async () => {
		writeFileSync(
			fakeAuthPath,
			JSON.stringify({ bad: { type: "unknown", foo: "bar" } }),
		);

		expect(await backend.get("bad")).toBeUndefined();
	});

	it("check reports available", async () => {
		writeFileSync(fakeAuthPath, "{}");
		const status = await backend.check();
		expect(status.available).toBe(true);
	});
});
