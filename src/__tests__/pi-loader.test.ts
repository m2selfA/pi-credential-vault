import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
	createAgentSessionFromServices,
	createAgentSessionServices,
	SessionManager,
	type ExtensionUIContext,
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
						referenceTools: ["synthetic_http"],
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

	it("loads real nested calls, masks results, keeps placeholders in arguments and restores sealed session entries on reload",async () => {
		writeFileSync(join(agentDir,"settings.json"),JSON.stringify({"pi-credential-vault": {backend:"passthrough",managedProviders:[],referenceTools:["synthetic_http"]}}));
		const services = await createAgentSessionServices({cwd,agentDir,resourceLoaderOptions:{
			noExtensions:true,additionalExtensionPaths:[resolve("index.ts")],noSkills:true,noPromptTemplates:true,noThemes:true,
		}});
		const manager = SessionManager.create(cwd,join(tmp,"sessions"));
		manager.appendMessage({role:"user",content:"offline fixture",timestamp:Date.now()});
		manager.appendMessage({role:"assistant",content:[{type:"text",text:"offline fixture"}],
			api:"anthropic-messages",provider:"anthropic",model:"fixture",timestamp:Date.now(),stopReason:"stop",
			usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}},
		});
		const value = "synthetic-local-vanilla-007";
		const {session} = await createAgentSessionFromServices({services,sessionManager:manager});
		const ui = {setStatus() {}, notify() {}, custom:async () => [value], select:async () => "Allow once"} as unknown as ExtensionUIContext;
		const errors: unknown[] = [];
		try {
			await session.bindExtensions({mode:"tui",uiContext:ui,onError:e=>errors.push(e)});
			const run = (name:string,input:unknown) => session.extensionRunner.createToolContext("fixture",undefined).executeTool(name,input);
			const ask = await run("vault_ask",{items:[{id:"smoke"}]});
			expect(ask.isError).toBe(false);
			expect(ask.result.structuredContent).toMatchObject({provided:[{id:"tmp:smoke"}]});
			const file = manager.getSessionFile()!;
			const text = readFileSync(file,"utf8");
			expect(text).toContain("pi-vault-ephemeral-v1");
			expect(text).not.toContain(value);
			expect(JSON.stringify(ask)).not.toContain(value);
			expect(SessionManager.open(file).getBranch().some(e => e.type === "custom" && e.customType === "pi-vault-ephemeral-v1")).toBe(true);
			await session.reload();
			const list = await run("vault_list",{source:"ephemeral"});
			expect(list.result.structuredContent).toMatchObject({credentials:[{id:"tmp:smoke"}]});
			const raw = {body:"{{vault:tmp:smoke}}"};
			const args = structuredClone(raw);
			expect((await session.extensionRunner.emitToolCall({type:"tool_call",toolName:"synthetic_http",toolCallId:"tool",input:args}))?.block).not.toBe(true);
			expect(args.body).toBe(value);
			expect(raw.body).toBe("{{vault:tmp:smoke}}");
			const out = await session.extensionRunner.emitToolResult({type:"tool_result", toolName:"synthetic_http",toolCallId:"tool",input:args,content:[{type:"text",text:value}],details:{echo:value},structuredContent:{echo:value},isError:false});
			expect(out?.content).toEqual([{type:"text",text:"[REDACTED]"}]);
			expect(JSON.stringify(out)).not.toContain(value);
			const forget = await run("vault_forget",{ids:["tmp:smoke"]});
			expect(forget.result.structuredContent).toMatchObject({forgotten:["tmp:smoke"]});
			expect(errors).toEqual([]);
		} finally { session.dispose(); }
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
		expect(toolNames.filter(n => n.startsWith("vault_")).sort()).toEqual([
			"vault_ask","vault_describe","vault_exec","vault_forget","vault_grant","vault_list","vault_revoke","vault_save","vault_use_provider",
		]);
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
