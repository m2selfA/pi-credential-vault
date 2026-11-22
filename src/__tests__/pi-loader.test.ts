import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
	createAgentSessionFromServices,
	createAgentSessionServices,
	SessionManager,
} from "@earendil-works/pi-coding-agent";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AgeBackend, generateAgeIdentity } from "../backends/age-backend.js";

describe("Pi 1.6.0 live extension loader integration", () => {
	let tmp: string;
	let agentDir: string;
	let cwd: string;
	let identityPath: string;
	let vaultPath: string;

	let prevAgentDirEnv: string | undefined;

	beforeEach(async () => {
		tmp = mkdtempSync(join(tmpdir(), "vault-pi-e2e-"));
		agentDir = join(tmp, "agent");
		prevAgentDirEnv = process.env.PI_CODING_AGENT_DIR;
		process.env.PI_CODING_AGENT_DIR = agentDir;
		cwd = join(tmp, "work");
		mkdirSync(agentDir, { recursive: true });
		mkdirSync(cwd, { recursive: true });

		identityPath = join(tmp, "age.txt");
		vaultPath = join(agentDir, "vault.age.json");
		await generateAgeIdentity(identityPath);

		const backend = new AgeBackend({ identityPath, vaultPath });
		await backend.set("anthropic", {
			type: "api_key",
			key: "sk-ant-live-e2e-secret",
			description: "Primary production Anthropic key",
			usageHint: "Use for complex engineering analysis",
			tags: ["prod"],
		});
		await backend.set("github-work", {
			type: "secret",
			value: "ghp_e2e_secret_value",
			envVar: "GITHUB_TOKEN",
			description: "Work GitHub PAT for acme-corp",
			usageHint: "Use inside acme-corp repositories",
			tags: ["work", "github"],
		});

		writeFileSync(
			join(agentDir, "settings.json"),
			JSON.stringify(
				{
					defaultProvider: "anthropic",
					defaultModel: "claude-sonnet-4-5",
					"pi-credential-vault": {
						backend: "age",
						managedProviders: "all",
						excludeProviders: [],
						injectPromptContext: true,
						age: {
							identityPath,
							vaultPath,
						},
					},
				},
				null,
				2,
			),
		);
	});

	afterEach(() => {
		if (prevAgentDirEnv === undefined) {
			delete process.env.PI_CODING_AGENT_DIR;
		} else {
			process.env.PI_CODING_AGENT_DIR = prevAgentDirEnv;
		}
		rmSync(tmp, { recursive: true, force: true });
	});

	it("loads extension via Pi DefaultResourceLoader, registers tools/commands, and resolves vault auth", async () => {
		const extEntry = resolve(process.cwd(), "index.ts");
		const services = await createAgentSessionServices({
			cwd,
			agentDir,
			resourceLoaderOptions: {
				noExtensions: true,
				additionalExtensionPaths: [extEntry],
				noSkills: true,
				noPromptTemplates: true,
				noThemes: true,
			},
		});

		const extResult = services.resourceLoader.getExtensions();
		expect(extResult.errors).toEqual([]);
		expect(services.diagnostics).toEqual([]);

		// Startup await should already expose anthropic as configured via vault without auth.json
		expect(services.modelRuntime.hasConfiguredAuth("anthropic")).toBe(true);
		const auth = await services.modelRuntime.getAuth("anthropic");
		expect(auth?.auth.apiKey).toBe("sk-ant-live-e2e-secret");
		expect(auth?.source).toBe("vault (age)");

		const { session } = await createAgentSessionFromServices({
			services,
			sessionManager: SessionManager.inMemory(cwd),
		});

		const toolNames = session.getAllTools().map((t) => t.name);
		expect(toolNames).toContain("vault_list");
		expect(toolNames).toContain("vault_describe");
		expect(toolNames).toContain("vault_exec");
		expect(toolNames).toContain("vault_use_provider");

		await session.bindExtensions({ mode: "print" });

		const promptEval = await (
			session as unknown as {
				_extensionRunner: {
					emitBeforeAgentStart: (
						trigger: { messageType: "user"; prompt: string },
						opts: unknown,
					) => Promise<{
						systemPromptOptions: { sections: Record<string, string> };
					}>;
				};
				_baseSystemPromptOptions: unknown;
			}
		)._extensionRunner.emitBeforeAgentStart(
			{ messageType: "user", prompt: "which github token should I use?" },
			(
				session as unknown as { _baseSystemPromptOptions: unknown }
			)._baseSystemPromptOptions,
		);

		const vaultSection =
			promptEval.systemPromptOptions.sections.vault_credentials;
		expect(vaultSection).toContain("anthropic");
		expect(vaultSection).toContain("Primary production Anthropic key");
		expect(vaultSection).toContain("github-work");
		expect(vaultSection).toContain("Work GitHub PAT for acme-corp");
		expect(vaultSection).not.toContain("sk-ant-live-e2e-secret");
		expect(vaultSection).not.toContain("ghp_e2e_secret_value");

		session.dispose();
	});
});
