import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type {
	ExtensionAPI,
	ExtensionCommandContext,
	ExtensionToolContext,
	RegisteredCommand,
	ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { Value } from "typebox/value";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AgeBackend, generateAgeIdentity } from "../backends/age-backend.js";
import type { CredentialEntry } from "../types.js";

const tmp = mkdtempSync(join(tmpdir(), "vault-ext-test-"));
const agentDir = join(tmp, ".pi", "agent");
const identityPath = join(tmp, "age.txt");
const vaultPath = join(agentDir, "vault.age.json");
const settingsPath = join(agentDir, "settings.json");

vi.mock("@earendil-works/pi-coding-agent", async (importOriginal) => {
	const original =
		await importOriginal<typeof import("@earendil-works/pi-coding-agent")>();
	return {
		...original,
		getAgentDir: () => agentDir,
	};
});

const { default: vaultExtension } = await import("../extension.js");

function createFakePiHarness() {
	const handlers = new Map<string, Array<(event: any, ctx: any) => any>>();
	const tools = new Map<string, ToolDefinition<any, any, any>>();
	const commands = new Map<string, RegisteredCommand>();
	const eventHandlers = new Map<string, Array<(data: any) => void>>();
	const registeredProviders: unknown[] = [];
	const unregisteredProviders: string[] = [];
	let currentModel: any = {
		provider: "anthropic",
		id: "claude-sonnet-4-5",
		api: "anthropic-messages",
	};

	const setModelMock = vi.fn(async (model: any) => {
		currentModel = model;
		return true;
	});

	const branch: Array<{ type: string; customType: string; data: unknown }> = [];
	const pi = {
		appendEntry(customType: string, data: unknown) { branch.push({type:"custom",customType,data}); },
		on(event: string, handler: (event: any, ctx: any) => any) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
		registerTool(def: ToolDefinition<any, any, any>) {
			tools.set(def.name, def);
		},
		registerCommand(name: string, options: Omit<RegisteredCommand, "name" | "sourceInfo">) {
			commands.set(name, {
				name,
				sourceInfo: {} as any,
				...options,
			});
		},
		registerProvider(providerOrName: unknown) {
			registeredProviders.push(providerOrName);
		},
		unregisterProvider(name: string) {
			unregisteredProviders.push(name);
		},
		setModel: setModelMock,
		events: {
			emit(channel: string, data: unknown) {
				for (const fn of eventHandlers.get(channel) ?? []) {
					fn(data);
				}
			},
			on(channel: string, handler: (data: any) => void) {
				const list = eventHandlers.get(channel) ?? [];
				list.push(handler);
				eventHandlers.set(channel, list);
				return () => {};
			},
		},
	} as unknown as ExtensionAPI;

	const notifications: Array<{ message: string; type?: string }> = [];
	const statuses = new Map<string, string | undefined>();
	let nextConfirm = true;
	const selectMock = vi.fn(async (_title: string, _options: string[]) => "Allow once");
	const modelRegistry = {
		getAll: () => [
			{
				provider: "anthropic",
				id: "claude-sonnet-4-5",
				name: "Claude Sonnet",
				api: "anthropic-messages",
			},
			{
				provider: "openrouter",
				id: "deepseek/deepseek-v4",
				name: "DeepSeek V4",
				api: "openai-completions",
			},
		],
		getAvailable: () => [
			{
				provider: "anthropic",
				id: "claude-sonnet-4-5",
				name: "Claude Sonnet",
				api: "anthropic-messages",
			},
			{
				provider: "openrouter",
				id: "deepseek/deepseek-v4",
				name: "DeepSeek V4",
				api: "openai-completions",
			},
		],
		getRegisteredProviderIds: () => [],
		getProvider: () => undefined,
		refresh: vi.fn(async () => ({ aborted: false, errors: new Map() })),
	};

	const ctx = {
		cwd: tmp,
		sessionManager: {getBranch: () => branch},
		mode: "print",
		hasUI: false,
		model: currentModel,
		modelRegistry,
		ui: {
			notify(message: string, type?: string) {
				notifications.push({ message, type });
			},
			setStatus(key: string, text: string | undefined) {
				statuses.set(key, text);
			},
			async confirm() {
				return nextConfirm;
			},
			async input() {
				return undefined;
			},
			select: selectMock,
		},
	} as unknown as ExtensionCommandContext & ExtensionToolContext;

	return {
		pi,
		branch,
		ctx,
		handlers,
		tools,
		commands,
		notifications,
		statuses,
		registeredProviders,
		unregisteredProviders,
		setModelMock,
		selectMock,
		setNextConfirm(val: boolean) {
			nextConfirm = val;
		},
	};
}

beforeEach(async () => {
	rmSync(tmp, { recursive: true, force: true });
	mkdirSync(agentDir, { recursive: true });
	await generateAgeIdentity(identityPath);
	writeFileSync(
		settingsPath,
		JSON.stringify(
			{
				"pi-credential-vault": {
					backend: "age",
					managedProviders: "all",
					excludeProviders: ["openai-codex"],
					injectPromptContext: true,
					referenceTools: ["test_http", "bash"],
					externalSources: { dotenv:[{id:"team", file:".env.demo", key:"TEAM_TOKEN"}] },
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
	rmSync(tmp, { recursive: true, force: true });
});

describe("vaultExtension tools, prompt injection, and commands", () => {
	it("setup never replaces an existing identity when the vault cannot be decrypted", async () => {
		const h = createFakePiHarness();
		writeFileSync(vaultPath, "unreadable synthetic vault");
		const original = readFileSync(identityPath);
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("setup", h.ctx);
		expect(readFileSync(identityPath).equals(original)).toBe(true);
		expect(readFileSync(vaultPath, "utf8")).toBe("unreadable synthetic vault");
		expect(h.notifications.at(-1)?.type).toBe("warning");
	});

	it("setup does not generate an unrelated identity for an existing vault", async () => {
		await new AgeBackend({ vaultPath, identityPath }).set("fixture", { type: "secret", value: "synthetic-setup-test" });
		const original = readFileSync(vaultPath);
		const missing = join(tmp, "new-id.txt");
		const settings = JSON.parse(readFileSync(settingsPath, "utf8"));
		settings["pi-credential-vault"].age.identityPath = missing;
		writeFileSync(settingsPath, JSON.stringify(settings));
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const confirm = vi.spyOn(h.ctx.ui, "confirm");
		await h.commands.get("vault")!.handler("setup", h.ctx);
		expect(existsSync(missing)).toBe(false);
		expect(confirm).not.toHaveBeenCalled();
		expect(readFileSync(vaultPath).equals(original)).toBe(true);
		expect(h.notifications.at(-1)?.type).toBe("warning");
	});

	it("setup creates a fresh identity only after confirmation and preserves it on repeat", async () => {
		const fresh = join(tmp, "fresh.txt");
		const settings = JSON.parse(readFileSync(settingsPath, "utf8"));
		settings["pi-credential-vault"].age.identityPath = fresh;
		writeFileSync(settingsPath, JSON.stringify(settings));
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const setup = () => h.commands.get("vault")!.handler("setup", h.ctx);
		h.setNextConfirm(false);
		await setup();
		expect(existsSync(fresh)).toBe(false);
		h.setNextConfirm(true);
		await setup();
		expect((await new AgeBackend({ identityPath: fresh, vaultPath }).check()).available).toBe(true);
		const original = readFileSync(fresh);
		await setup();
		expect(readFileSync(fresh).equals(original)).toBe(true);
	});

	it("setup stops if an existing vault appears during confirmation", async () => {
		const dest = join(tmp, "new-identity.txt");
		const settings = JSON.parse(readFileSync(settingsPath, "utf8"));
		settings["pi-credential-vault"].age.identityPath = dest;
		writeFileSync(settingsPath, JSON.stringify(settings));
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const confirm = vi.spyOn(h.ctx.ui, "confirm").mockImplementation(async () => {
			writeFileSync(vaultPath, "synthetic concurrent vault");
			return true;
		});
		await h.commands.get("vault")!.handler("setup", h.ctx);
		expect(confirm).toHaveBeenCalledTimes(1);
		expect(existsSync(dest)).toBe(false);
		expect(readFileSync(vaultPath, "utf8")).toBe("synthetic concurrent vault");
	});

	it.each(["same-path", "settings-change"])("setup rejects %s without writing an identity", async (scenario) => {
		const dest = join(tmp, "absent.txt");
		const settings = JSON.parse(readFileSync(settingsPath, "utf8"));
		const age = settings["pi-credential-vault"].age;
		age.identityPath = dest;
		if (scenario === "same-path") age.vaultPath = dest;
		writeFileSync(settingsPath, JSON.stringify(settings));
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const confirm = vi.spyOn(h.ctx.ui, "confirm").mockImplementation(async () => {
			age.identityPath = join(tmp, "changed.txt");
			writeFileSync(settingsPath, JSON.stringify(settings));
			return true;
		});
		await h.commands.get("vault")!.handler("setup", h.ctx);
		expect(confirm).toHaveBeenCalledTimes(scenario === "same-path" ? 0 : 1);
		expect(existsSync(dest)).toBe(false);
		expect(existsSync(age.identityPath)).toBe(false);
		expect(h.notifications.at(-1)?.type).toBe("warning");
	});

	it("injects credential descriptions into before_agent_start without leaking secrets", async () => {
		const harness = createFakePiHarness();
		await vaultExtension(harness.pi);

		let api: any;
		harness.pi.events.emit("credential-vault:get-api", (v: any) => {
			api = v;
		});
		expect(api).toBeDefined();

		await api.getBackend().set("anthropic", {
			type: "api_key",
			key: "sk-ant-super-secret",
			description: "Work Anthropic production key",
			usageHint: "Use for complex code architecture and reviews",
			tags: ["work", "prod"],
		} satisfies CredentialEntry);

		await api.getBackend().set("github-work", {
			type: "secret",
			value: "ghp_work_secret_token_987654",
			envVar: "GITHUB_TOKEN",
			description: "Acme Corp GitHub PAT",
			usageHint: "Use when running gh or git against acme-corp repos",
			tags: ["work", "github"],
		} satisfies CredentialEntry);

		for (const h of harness.handlers.get("session_start") ?? []) {
			await h({ type: "session_start", reason: "startup" }, harness.ctx);
		}
		expect(harness.statuses.get("vault")).toContain("2 creds/2 desc");

		const systemPromptOptions = {
			cwd: tmp,
			selectedTools: ["read", "vault_list"],
			hiddenTools: [],
			toolSnippets: {},
			toolGuidelines: {},
			promptGuidelines: [],
			appendSystemPrompt: "",
			sections: {} as Record<string, string>,
			contextFiles: [],
			skills: [],
		};

		for (const h of harness.handlers.get("before_agent_start") ?? []) {
			await h(
				{
					type: "before_agent_start",
					messageType: "user",
					prompt: "hello",
					systemPrompt: "",
					systemPromptOptions,
				},
				harness.ctx,
			);
		}

		const section = systemPromptOptions.sections.vault_credentials;
		expect(section).toBeDefined();
		expect(section).toContain("anthropic");
		expect(section).toContain("Work Anthropic production key");
		expect(section).toContain("Use for complex code architecture and reviews");
		expect(section).toContain("github-work");
		expect(section).toContain("Acme Corp GitHub PAT");
		expect(section).not.toContain("sk-ant-super-secret");
		expect(section).not.toContain("ghp_work_secret_token_987654");
	});

	it.each(["ephemeral", "external"])("vault_list scoped to %s does not check or decrypt the stored vault", async (source) => {
		const h = createFakePiHarness();
		await new AgeBackend({ vaultPath, identityPath }).set("persisted", { type: "secret", value: "synthetic-persisted-value" });
		await vaultExtension(h.pi);
		const list = (params: { source?: string }) => h.tools.get("vault_list")!.execute("scope", params, undefined, undefined, h.ctx);
		const { Decrypter } = await import("age-encryption");
		const decrypt = vi.spyOn(Decrypter.prototype, "decrypt");
		const check = vi.spyOn(AgeBackend.prototype, "check");
		try {
			// The same fixture and spy must observe a genuine persistent read.
			const control = await list({ source: "vault" });
			expect(control.structuredContent).toMatchObject({ available: true, credentials: [{ id: "persisted", source: "vault" }] });
			expect(check).toHaveBeenCalled();
			expect(decrypt).toHaveBeenCalled();
			check.mockClear();
			decrypt.mockClear();

			const scoped = await list({ source });
			expect({ checks: check.mock.calls.length, decrypts: decrypt.mock.calls.length }).toEqual({ checks: 0, decrypts: 0 });
			expect(scoped.structuredContent).toMatchObject({
				backend: "age", available: null,
				credentials: source === "external" ? [{ id: "ext:team", source: "external" }] : [],
			});
		} finally {
			check.mockRestore();
			decrypt.mockRestore();
		}
	});

	it("vault_list distinguishes unchecked, healthy and unreadable storage in the public schema", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const tool = h.tools.get("vault_list")!;
		const list = async (params: { source?: string }, available: boolean | null) => {
			const result = await tool.execute("status", params, undefined, undefined, h.ctx);
			expect(Value.Check(tool.outputSchema!, result.structuredContent)).toBe(true);
			expect(result.structuredContent).toMatchObject({ backend: "age", available });
			return result.structuredContent;
		};
		await list({}, true);
		writeFileSync(vaultPath, "invalid synthetic vault");
		const external = { credentials: [{ id: "ext:team", source: "external" }] };
		expect(await list({ source: "ephemeral" }, null)).toMatchObject({ credentials: [] });
		expect(await list({ source: "external" }, null)).toMatchObject(external);
		expect(await list({ source: "vault" }, false)).toMatchObject({ credentials: [] });
		expect(await list({ source: "all" }, false)).toMatchObject(external);
		expect(await list({}, false)).toMatchObject(external);
		expect(readFileSync(vaultPath, "utf8")).toBe("invalid synthetic vault");
	});

	it("supports vault_list, vault_describe, vault_exec (with env + redaction), and vault_use_provider", async () => {
		const harness = createFakePiHarness();
		await vaultExtension(harness.pi);

		let api: any;
		harness.pi.events.emit("credential-vault:get-api", (v: any) => {
			api = v;
		});

		await api.getBackend().set("openrouter", {
			type: "api_key",
			key: "or-key-secret-value",
			description: "OpenRouter budget key",
		});

		await api.getBackend().set("deploy-secret", {
			type: "secret",
			value: "my-super-secret-token-xyz",
			envVar: "DEPLOY_TOKEN",
		});

		const describeTool = harness.tools.get("vault_describe")!;
		const descRes = await describeTool.execute(
			"call-1",
			{
				id: "deploy-secret",
				description: "Staging deployment bearer token",
				usageHint: "Use only for staging deploy verification",
				tags: ["staging", "deploy"],
			},
			undefined,
			undefined,
			harness.ctx as any,
		);
		expect(descRes.structuredContent).toMatchObject({
			updated: true,
			credential: {
				id: "deploy-secret",
				description: "Staging deployment bearer token",
				usageHint: "Use only for staging deploy verification",
				envVar: "DEPLOY_TOKEN",
				tags: ["staging", "deploy"],
			},
		});

		const listTool = harness.tools.get("vault_list")!;
		const listRes = await listTool.execute(
			"call-2",
			{ query: "staging" },
			undefined,
			undefined,
			harness.ctx as any,
		);
		expect((listRes.structuredContent as any).credentials).toHaveLength(1);
		expect(JSON.stringify(listRes)).not.toContain("my-super-secret-token-xyz");

		const execTool = harness.tools.get("vault_exec")!;
		const printCmd =
			process.platform === "win32"
				? 'Write-Output "TOKEN=$env:DEPLOY_TOKEN"'
				: 'printf "TOKEN=%s\\n" "$DEPLOY_TOKEN"';
		Object.assign(harness.ctx, { hasUI: true, mode: "tui" });
		const execRes = await execTool.execute(
			"call-3",
			{
				command: printCmd,
				credentials: [{ id: "deploy-secret" }],
			},
			undefined,
			undefined,
			harness.ctx as any,
		);
		expect((execRes.structuredContent as any).exitCode).toBe(0);
		expect((execRes.structuredContent as any).stdout).toContain(
			"TOKEN=[REDACTED:deploy-secret]",
		);
		expect((execRes.structuredContent as any).stdout).not.toContain(
			"my-super-secret-token-xyz",
		);

		const useProviderTool = harness.tools.get("vault_use_provider")!;
		const useRes = await useProviderTool.execute(
			"call-4",
			{ provider: "openrouter" },
			undefined,
			undefined,
			harness.ctx as any,
		);
		expect(useRes.structuredContent).toEqual({
			switched: true,
			provider: "openrouter",
			modelId: "deepseek/deepseek-v4",
		});
		expect(harness.setModelMock).toHaveBeenCalledTimes(1);
	});

	it("handles /vault add, describe, inspect, show, verify, import --prune, and remove commands", async () => {
		const harness = createFakePiHarness();
		await vaultExtension(harness.pi);
		const vaultCmd = harness.commands.get("vault")!;
		expect(vaultCmd).toBeDefined();

		await vaultCmd.handler(
			'add github-work --type secret --env GITHUB_TOKEN --value ghp_cmd_secret --desc "Work GitHub PAT" --when "Use for acme-corp" --tags work,git',
			harness.ctx,
		);
		expect(harness.notifications.at(-1)?.message).toContain('Stored "github-work"');

		await vaultCmd.handler("inspect github-work", harness.ctx);
		const inspectMsg = harness.notifications.at(-1)?.message ?? "";
		expect(inspectMsg).toContain("Work GitHub PAT");
		expect(inspectMsg).toContain("Use for acme-corp");
		expect(inspectMsg).toContain("Default envVar: GITHUB_TOKEN");
		expect(inspectMsg).not.toContain("ghp_cmd_secret");

		await vaultCmd.handler(
			'describe github-work --desc "Updated Work GitHub PAT"',
			harness.ctx,
		);
		expect(harness.notifications.at(-1)?.message).toContain(
			"Updated Work GitHub PAT",
		);

		await vaultCmd.handler("show", harness.ctx);
		const showMsg = harness.notifications.at(-1)?.message ?? "";
		expect(showMsg).toContain("github-work");
		expect(showMsg).toContain("Updated Work GitHub PAT");

		await vaultCmd.handler("verify", harness.ctx);
		expect(harness.notifications.at(-1)?.message).toContain(
			"1 (1 with descriptions)",
		);

		// Test import --prune from auth.json
		writeFileSync(
			join(agentDir, "auth.json"),
			JSON.stringify({
				openai: { type: "api_key", key: "sk-imported-from-auth" },
			}),
		);
		await vaultCmd.handler("import --prune", harness.ctx);
		expect(harness.notifications.at(-1)?.message).toContain(
			"Imported 1 credential(s).",
		);

		await vaultCmd.handler("remove github-work", harness.ctx);
		expect(harness.notifications.at(-1)?.message).toContain(
			'Removed "github-work"',
		);
	});

	it.each([
		["print", false, "ask"], ["json", false, "always"], ["rpc", true, "ask"], ["tui", false, "always"],
	] as const)("does not start a command without terminal approval (%s, ui=%s, %s)", async (mode, hasUI, policy) => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const cmd = h.commands.get("vault")!;
		await cmd.handler("add probe --type secret --value dummy-for-denial", h.ctx);
		await cmd.handler(`trust --mode ${policy}`, h.ctx);
		Object.assign(h.ctx, { mode, hasUI });
		const out = join(tmp, "unexpected-child");
		const run = h.tools.get("vault_exec")!.execute("denied", {
			command: 'node -e "require(\'fs\').writeFileSync(\'unexpected-child\',\'x\')"', credentials: [{id: "probe"}],
		}, undefined, undefined, h.ctx);
		await expect(run).rejects.toThrow(/terminal approval/i);
		expect(existsSync(out)).toBe(false);
		expect(h.selectMock).not.toHaveBeenCalled();
	});

	it("cannot promote a credential to auto by describing it", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add probe --type secret --value dummy-for-denial", h.ctx);
		await expect(h.tools.get("vault_describe")!.execute("raise", { id: "probe", execPolicy: "auto" }, undefined, undefined, h.ctx)).rejects.toThrow(/trust|policy/i);
	});

	it("persists choices from the real settings list and reopens a configured overlay", async () => {
		const { initTheme } = await import("@earendil-works/pi-coding-agent");
		initTheme("dark", false);
		const h = createFakePiHarness();
		Object.assign(h.ctx, {mode:"tui",hasUI:true});
		await vaultExtension(h.pi);
		const previous = JSON.parse(readFileSync(settingsPath,"utf8"));
		const passthrough = (_: string, s: string) => s;
		Object.assign(h.ctx.ui,{custom:async (factory: Function) => {
			const done = vi.fn();
			const panel = factory({}, {fg:passthrough, bold:(s:string)=>s}, {}, done);
			const down = () => panel.handleInput("\x1b[B");
			for (let i=0;i<3;i++) down();
			for (let i=0;i<4;i++) {
				panel.handleInput("\r");
				if (i<3) down();
			}
			panel.handleInput("\x1b");
			expect(done).toHaveBeenCalledTimes(1);
		}});
		await h.commands.get("vault")!.handler("",h.ctx);
		const disk = JSON.parse(readFileSync(settingsPath,"utf8"));
		expect(disk).toMatchObject(previous);
		expect(disk["pi-credential-vault"].secretDialog).toEqual({single:"C",multiple:"F",mask:"M2",submit:"S3"});
		const reopened = createFakePiHarness();
		Object.assign(reopened.ctx,{mode:"tui",hasUI:true});
		await vaultExtension(reopened.pi);
		Object.assign(reopened.ctx.ui,{custom:async (factory:Function, options:unknown) => {
			expect(options).toMatchObject({overlay:true,overlayOptions:{anchor:"center",width:60}});
			const done = vi.fn();
			const ui = factory({requestRender(){},terminal:{rows:25}}, {}, {}, done);
			ui.focused = true;
			ui.render(60);
			ui.handleInput("synthetic");
			expect(ui.render(60).join("\n")).toContain("9字素");
			ui.handleInput("\r");
			expect(done).not.toHaveBeenCalled();
			expect(ui.render(60).join("\n")).toContain("确认提交");
			ui.handleInput("\x1b");
			expect(done).toHaveBeenCalledWith(undefined);
		}});
		const r = await reopened.tools.get("vault_ask")!.execute("configured",{items:[{id:"test"}]},undefined,undefined,reopened.ctx);
		expect(r.structuredContent).toMatchObject({cancelled:true,provided:[]});
	});

	it("requires explicit confirmation from the actual default multi-item component before sealing", async () => {
		const h = createFakePiHarness();
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		await vaultExtension(h.pi);
		const original = h.branch.length;
		Object.assign(h.ctx.ui,{custom: async (factory: Function) => {
			const done = vi.fn();
			const ui = factory({requestRender() {}, terminal:{rows:32}}, {}, {}, done);
			ui.focused = true;
			ui.render(48);
			ui.handleInput("synthetic-reviewed");
			ui.handleInput("\r");
			expect(done).not.toHaveBeenCalled();
			expect(h.branch).toHaveLength(original);
			const review = ui.render(48).join("\n");
			expect(review).toContain("tmp:trial");
			expect(review).toContain("跳过");
			expect(review).not.toContain("synthetic-reviewed");
			ui.handleInput("\t");
			ui.render(48);
			ui.handleInput("\r");
			expect(done).toHaveBeenCalledTimes(1);
			return done.mock.calls[0]![0];
		}});
		const result = await h.tools.get("vault_ask")!.execute("review", {items:[{id:"trial"},{id:"empty"}]}, undefined, undefined, h.ctx);
		expect(result.structuredContent).toMatchObject({provided:[{id:"tmp:trial"}],skipped:["empty"],cancelled:false});
		expect(JSON.stringify([h.branch,result])).not.toContain("synthetic-reviewed");
	});

	it("asks via a masked dialog, accepts stdin only, redacts echoed output, and revokes", async () => {
		const h = createFakePiHarness();
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		await vaultExtension(h.pi);
		const secret = "synthetic-input-73";
		Object.assign(h.ctx.ui, {custom: vi.fn(async () => [secret,""])});
		const run = (name:string,args:unknown) => h.tools.get(name)!.execute("demo",args,undefined,undefined,h.ctx);
		const result = await run("vault_ask",{items:[{id:"trial",envVar:"PROBE_VAR"},{id:"skipped"}]});
		expect(result.structuredContent).toMatchObject({provided:[{id:"tmp:trial",envVar:"PROBE_VAR"}],skipped:["skipped"],cancelled:false});
		expect(JSON.stringify([h.branch,result])).not.toContain(secret);
		const list = await run("vault_list",{source:"ephemeral"});
		expect(list.structuredContent).toMatchObject({credentials:[{id:"tmp:trial",source:"ephemeral"}]});
		expect(JSON.stringify(list)).not.toContain(secret);
		writeFileSync(join(tmp,"input.cjs"), `const b = require('node:fs').readFileSync(0); if(b.length!==18 || process.env.PROBE_VAR) process.exit(3); process.stdout.write(b);`);
		const params = {command:"node input.cjs",stdinCredential:"tmp:trial"};
		const response = await run("vault_exec",params);
		expect(response.structuredContent).toMatchObject({exitCode:0,injectedVars:[],stdout:"[REDACTED:tmp:trial]"});
		expect(h.selectMock.mock.calls[0]?.[0]).toContain("stdin");
		expect(h.selectMock.mock.calls[0]?.[1]).not.toContain("Allow for this session");
		expect(JSON.stringify(response)).not.toContain(secret);
		expect(process.env.PROBE_VAR).not.toBe(secret);
		await run("vault_forget", {ids:["tmp:trial"]});
		await expect(run("vault_exec",params)).rejects.toThrow(/expired|unavailable/);
	});

	it("rejects masked capture from RPC and persists nothing on cancel", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const call = () => h.tools.get("vault_ask")!.execute("input",{items:[{id:"trial"}]},undefined,undefined,h.ctx);
		Object.assign(h.ctx,{mode:"rpc",hasUI:true});
		await expect(call()).rejects.toThrow(/terminal/);
		Object.assign(h.ctx,{mode:"tui"});
		Object.assign(h.ctx.ui,{custom:async () => undefined});
		expect((await call()).structuredContent).toMatchObject({cancelled:true,provided:[]});
		expect(h.branch).toHaveLength(0);
	});

	it("/vault add uses masked capture rather than the normal editor for a secret", async () => {
		const h = createFakePiHarness();
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		await vaultExtension(h.pi);
		const custom = vi.fn(async () => ["synthetic-masked"]);
		const input = vi.fn(async () => "");
		Object.assign(h.ctx.ui,{input,custom});
		await h.commands.get("vault")!.handler('add demo --type secret --env TEST_VAR --desc sample --when test',h.ctx);
		expect(custom).toHaveBeenCalledTimes(1);
		expect(input).not.toHaveBeenCalled();
		expect(JSON.stringify(h.notifications)).not.toContain("synthetic-masked");
	});

	it("approved references expand once, keep escapes literal, and redact a nested tool result", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add ref --type secret --value synthetic-ref-772",h.ctx);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const input = {headers:[{token:"Bearer {{vault:ref}}"}],literal:"\\{{vault:ref}}"};
		const call = h.handlers.get("tool_call")![0]!;
		expect(await call({toolName:"test_http",input},h.ctx)).toBeUndefined();
		expect(input).toEqual({headers:[{token:"Bearer synthetic-ref-772"}],literal:"{{vault:ref}}"});
		expect(h.selectMock).toHaveBeenCalledOnce();
		expect(h.selectMock.mock.calls[0]?.[0]).toContain("test_http");
		expect(h.selectMock.mock.calls[0]?.[0]).not.toContain("synthetic-ref-772");
		const result = await h.handlers.get("tool_result")![0]!({toolName:"test_http",content:[{type:"text",text:"synthetic-ref-772"}],details:input,structuredContent:input},h.ctx);
		expect(JSON.stringify(result)).not.toContain("synthetic-ref-772");
	});

	it("reference substitution blocks shell, non-allowlisted, denied, invalid, expired and non-TUI calls before mutation",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add ref --type secret --value synthetic-ref-772",h.ctx);
		const call = h.handlers.get("tool_call")![0]!;
		const ref = "{{vault:ref}}";
		for (const [name,field,mode] of [["bash",ref,"tui"],["unknown",ref,"tui"],["test_http",ref,"rpc"],["test_http","{{vault:tmp:gone}}","tui"],["test_http","{{vault:a b}}","tui"],["test_http","{{vault:unfinished","tui"],["test_http",ref,"tui"]]) {
			Object.assign(h.ctx,{mode,hasUI:true});
			const input = {first:ref,second:field};
			h.selectMock.mockResolvedValue("Deny");
			expect(await call({toolName:name,input},h.ctx)).toMatchObject({block:true});
			expect(input).toEqual({first:ref,second:field});
		}
		expect(h.selectMock).toHaveBeenCalledOnce();
		const input = {example:"\\{{vault:ref}}"};
		expect(await call({toolName:"write",input},h.ctx)).toBeUndefined();
		expect(input.example).toBe(ref);
	});

	it("rejects undeclared stdin on environment bindings before prompting or starting a process",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add name --type secret --value synthetic-input",h.ctx);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const request = {credentials:[{id:"name",stdin:true}],command:`node -e "require('fs').writeFileSync('unexpected-stdin','bad')"`};
		await expect(h.tools.get("vault_exec")!.execute("extra",request,undefined,undefined,h.ctx)).rejects.toThrow(/binding/i);
		expect(h.selectMock).not.toHaveBeenCalled();
		expect(existsSync(join(tmp,"unexpected-stdin"))).toBe(false);
	});
	it("rejects capture request drift before binding the submitted fields", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const params = {items:[{id:"shown",envVar:"SHOWN"}]};
		const values = ["synthetic-capture-value"];
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		Object.assign(h.ctx.ui,{custom:async () => {
			params.items[0] = {id:"changed",envVar:"OTHER"};
			return values;
		}});
		await expect(h.tools.get("vault_ask")!.execute("drift",params,undefined,undefined,h.ctx)).rejects.toThrow(/changed/i);
		expect(h.branch).toHaveLength(0);
		expect(values).toEqual([""]);
	});
	it("rejects save request drift without storing changed tags or retiring the key",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		Object.assign(h.ctx.ui,{custom:async () => ["synthetic-unchanged-input"]});
		const call = (name:string,data:unknown) => h.tools.get(name)!.execute("drift",data,undefined,undefined,h.ctx);
		await call("vault_ask",{items:[{id:"proposal"}]});
		const params = {id:"tmp:proposal",as:"saved",tags:["shown"]};
		h.selectMock.mockImplementationOnce(async () => { params.tags.push("changed"); return "Save credential"; });
		await expect(call("vault_save",params)).rejects.toThrow(/changed/i);
		expect(await new AgeBackend({vaultPath,identityPath}).get("saved")).toBeUndefined();
		expect((await call("vault_list",{source:"ephemeral"})).structuredContent).toMatchObject({credentials:[{id:"tmp:proposal"}]});
	});
	it("vault_save requires approval, refuses overwrite and drops the temporary key only after confirmed persistence",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const value = "synthetic-save-token";
		Object.assign(h.ctx.ui,{custom:async () => [value]});
		const call = (tool:string,data:unknown) => h.tools.get(tool)!.execute("save",data,undefined,undefined,h.ctx);
		await h.commands.get("vault")!.handler("add existing --type secret --value synthetic-other-token",h.ctx);
		await call("vault_ask",{items:[{id:"temp"}]});
		const params = {id:"tmp:temp",as:"kept",description:"demo only"};
		await expect(call("vault_save",{...params,as:"existing"})).rejects.toThrow(/exist|overwrite/);
		h.selectMock.mockResolvedValueOnce("Deny");
		await expect(call("vault_save",params)).rejects.toThrow(/denied|cancel/i);
		h.selectMock.mockResolvedValueOnce("Save credential");
		const result = await call("vault_save",params);
		expect(result.structuredContent).toMatchObject({saved:true,id:"kept"});
		expect(JSON.stringify([result,h.branch,h.selectMock.mock.calls])).not.toContain(value);
		const independentlyReopened = new AgeBackend({vaultPath,identityPath});
		expect(await independentlyReopened.get("kept")).toMatchObject({type:"secret",value,execPolicy:"ask"});
		expect(await independentlyReopened.get("existing")).toMatchObject({value:"synthetic-other-token"});
		expect((await call("vault_list",{source:"ephemeral"})).structuredContent).toMatchObject({credentials:[]});
		await expect(call("vault_save",params)).rejects.toThrow(/expired|unavailable/);
	});

	it("external grants are scoped, command approval is still required, and revoke blocks the next use", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const run = (tool:string,params:unknown) => h.tools.get(tool)!.execute("ext",params,undefined,undefined,h.ctx);
		const param = {command:"node env-check.cjs",credentials:[{id:"ext:team"}]};
		const list = await run("vault_list",{source:"external"});
		expect(list.structuredContent).toMatchObject({credentials:[{id:"ext:team",source:"external",granted:false}]});
		await expect(run("vault_grant",{id:"ext:team"})).rejects.toThrow(/terminal/);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		await expect(run("vault_exec",param)).rejects.toThrow(/grant/);
		writeFileSync(join(tmp,".env.demo"),"TEAM_TOKEN=external-demo-test\n");
		writeFileSync(join(tmp,"env-check.cjs"),"process.stdout.write(process.env.TEAM_TOKEN || 'missing')");
		h.selectMock.mockResolvedValueOnce("Grant access");
		const grant = await run("vault_grant",{id:"ext:team"});
		expect(JSON.stringify(grant)).not.toContain("external-demo-test");
		expect(h.selectMock.mock.calls[0]?.[0]).toMatch(/not.*ignored/i);
		expect(h.notifications).toContainEqual({type:"warning",message:expect.stringMatching(/\.env\.demo.*not.*ignored/i)});
		const res = await run("vault_exec",param);
		expect(res.structuredContent).toMatchObject({exitCode:0,stdout:"[REDACTED:ext:team]"});
		expect(h.selectMock).toHaveBeenCalledTimes(2);
		expect(h.branch).toEqual([]);
		await run("vault_revoke",{id:"ext:team"});
		await expect(run("vault_exec",param)).rejects.toThrow(/grant/);
	});

	it("grant expiry, revocation during approval, and branch changes block late use", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const run = (tool:string,params:unknown) => h.tools.get(tool)!.execute("ext",params,undefined,undefined,h.ctx);
		const arg = {id:"ext:team"};
		const exec = () => run("vault_exec",{command:"echo no",credentials:[arg]});
		writeFileSync(join(tmp,".env.demo"),"TEAM_TOKEN=external-demo-test\n");
		const grant = () => { h.selectMock.mockResolvedValueOnce("Grant access"); return run("vault_grant",arg); };
		await grant();
		h.selectMock.mockImplementationOnce(async () => { await run("vault_revoke",arg); return "Allow once"; });
		await expect(exec()).rejects.toThrow(/revoked/);
		const res = await grant();
		const now = vi.spyOn(Date,"now").mockReturnValue((res.structuredContent as {expiresAt:number}).expiresAt);
		try { await expect(exec()).rejects.toThrow(/grant/); } finally { now.mockRestore(); }
		await grant();
		for (const handler of h.handlers.get("session_tree")!) await handler({},h.ctx);
		await expect(exec()).rejects.toThrow(/grant/);
	});

	it("does not transfer an external grant to another execution directory", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const run = (name:string,input:unknown) => h.tools.get(name)!.execute("ext",input,undefined,undefined,h.ctx);
		const arg = {id:"ext:team"};
		writeFileSync(join(tmp,".env.demo"),"TEAM_TOKEN=external-demo-test\n");
		h.selectMock.mockResolvedValueOnce("Grant access");
		await run("vault_grant",arg);
		await expect(run("vault_exec",{command:"echo no",cwd:agentDir,credentials:[arg]})).rejects.toThrow(/directory/);
	});

	it("untrust --all also revokes explicit auto overrides regardless of where they were granted", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const cmd = h.commands.get("vault")!;
		await cmd.handler("add legacy --type secret --value fake-legacy --exec auto",h.ctx);
		await cmd.handler("untrust --all",h.ctx);
		await expect(h.tools.get("vault_exec")!.execute("t",{command:"echo unexpected",credentials:[{id:"legacy"}]},undefined,undefined,h.ctx)).rejects.toThrow(/terminal/);
	});
	it("rejects a pending capture across a session-tree switch",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		Object.assign(h.ctx.ui,{custom:async () => {
			for (const fn of h.handlers.get("session_tree")!) await fn({},h.ctx);
			return ["ignore-stale-capture"];
		}});
		const out = await h.tools.get("vault_ask")!.execute("branch",{items:[{id:"temp"}]},undefined,undefined,h.ctx);
		expect(out.structuredContent).toMatchObject({cancelled:true,provided:[]});
		expect(h.branch).toHaveLength(0);
	});
	it("rejects late approval from a different branch before spawning or recording trust", async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add late --type secret --value synthetic-late",h.ctx);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		h.selectMock.mockImplementationOnce(async () => {
			for (const fn of h.handlers.get("session_tree")!) await fn({},h.ctx);
			return "Allow for this session";
		});
		const run = () => h.tools.get("vault_exec")!.execute("late",{
			command:`node -e "require('fs').writeFileSync('late-child','bad')"`,credentials:[{id:"late"}]
		},undefined,undefined,h.ctx);
		await expect(run()).rejects.toThrow(/abort|cancel|changed/i);
		expect(existsSync(join(tmp,"late-child"))).toBe(false);
		Object.assign(h.ctx,{hasUI:false});
		await expect(run()).rejects.toThrow(/terminal/);
	});
	it("does not execute a superseded command after the approval dialog opens",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		await h.commands.get("vault")!.handler("add late --type secret --value synthetic-late",h.ctx);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		const params = {command:"echo approved",credentials:[{id:"late"}]};
		h.selectMock.mockImplementationOnce(async () => {
			params.command=`node -e "require('fs').writeFileSync('changed-child','bad')"`;
			return "Allow once";
		});
		await expect(h.tools.get("vault_exec")!.execute("late",params,undefined,undefined,h.ctx)).rejects.toThrow(/changed/i);
		expect(existsSync(join(tmp,"changed-child"))).toBe(false);
	});
	it("leaves no persistent approval for a credential that failed revalidation",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const cmd = h.commands.get("vault")!;
		await cmd.handler("add late --type secret --value synthetic-late",h.ctx);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		h.selectMock.mockImplementationOnce(async () => {
			await new AgeBackend({identityPath,vaultPath}).set("late",{type:"secret",value:"changed-after-prompt"});
			return "Always allow (remember permanently)";
		});
		const run = () => h.tools.get("vault_exec")!.execute("late",{command:"echo unused",credentials:[{id:"late"}]},undefined,undefined,h.ctx);
		await expect(run()).rejects.toThrow(/changed/i);
		Object.assign(h.ctx,{hasUI:false});
		await expect(run()).rejects.toThrow(/terminal/);
	});
	it("checks external Vault settings drift without overwriting a different host's change",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		const cmd = h.commands.get("vault")!;
		await cmd.handler("add site --type secret --value test-credential --exec auto",h.ctx);
		const config = JSON.parse(readFileSync(settingsPath,"utf8"));
		config["pi-credential-vault"].execApproval="always";
		const external = JSON.stringify(config);
		writeFileSync(settingsPath,external);
		await expect(h.tools.get("vault_exec")!.execute("drift",{command:"echo unexpected",credentials:[{id:"site"}]},undefined,undefined,h.ctx)).rejects.toThrow(/settings|reload/i);
		await expect(cmd.handler("trust --all",h.ctx)).rejects.toThrow(/settings|reload/i);
		expect(readFileSync(settingsPath,"utf8")).toBe(external);
	});
	it("refuses to replace invalid settings while persisting trust",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		writeFileSync(settingsPath,"{broken-json");
		await expect(h.commands.get("vault")!.handler("trust --all",h.ctx)).rejects.toThrow(/settings/i);
		expect(readFileSync(settingsPath,"utf8")).toBe("{broken-json");
	});
	it("rejects a second vault dialog during masked capture",async () => {
		const h = createFakePiHarness();
		await vaultExtension(h.pi);
		Object.assign(h.ctx,{mode:"tui",hasUI:true});
		Object.assign(h.ctx.ui,{custom:async () => {
			await expect(h.tools.get("vault_grant")!.execute("grant",{id:"ext:team"},undefined,undefined,h.ctx)).rejects.toThrow(/dialog/);
			return undefined;
		}});
		await h.tools.get("vault_ask")!.execute("a",{items:[{id:"a"}]},undefined,undefined,h.ctx);
		expect(h.selectMock).not.toHaveBeenCalled();
	});

	// Keep real child processes. The two kinds of trust have independent
	// fixtures so neither test relies on the other's state.
	async function approvalSession(addCredential = true) {
		const h = createFakePiHarness();
		Object.assign(h.ctx, { hasUI: true, mode: "tui" });
		await vaultExtension(h.pi);
		const vault = h.commands.get("vault")!;
		if (addCredential) {
			await vault.handler(
				'add api-token --type secret --env API_TOKEN --value tok-session-test --desc "Session test token"',
				h.ctx,
			);
		}
		const command = process.platform === "win32"
			? 'if ($env:API_TOKEN) { Write-Output "OK" } else { exit 9 }'
			: 'test -n "$API_TOKEN" && printf "OK\\n"';
		const run = (callId: string) => h.tools.get("vault_exec")!.execute(
			callId, { command, credentials: [{ id: "api-token" }] }, undefined, undefined, h.ctx,
		);
		const expectSuccess = async (callId: string) => {
			const response = await run(callId);
			expect(response.structuredContent).toMatchObject({
				exitCode: 0, killed: false, injectedVars: ["API_TOKEN"], stdout: expect.stringMatching(/^OK\s*$/),
			});
		};
		return { ...h, vault, run, expectSuccess };
	}

	it("prompts once for session approval and prompts again after /vault untrust", async () => {
		const h = await approvalSession();
		h.selectMock.mockResolvedValueOnce("Allow for this session");
		await h.expectSuccess("exec-1");
		await h.expectSuccess("exec-2");
		expect(h.selectMock).toHaveBeenCalledTimes(1);

		await h.vault.handler("untrust api-token", h.ctx);
		h.selectMock.mockResolvedValueOnce("Allow once");
		await h.expectSuccess("exec-3");
		expect(h.selectMock).toHaveBeenCalledTimes(2);
	});

	it("reloads permanent approval but honors entry ask over global auto", async () => {
		const h = await approvalSession();
		h.selectMock.mockResolvedValueOnce("Always allow (remember permanently)");
		await h.expectSuccess("exec-4");
		expect(h.selectMock).toHaveBeenCalledTimes(1);

		const next = await approvalSession(false);
		await next.expectSuccess("exec-5");
		expect(next.selectMock).not.toHaveBeenCalled();
		await next.vault.handler("trust --mode auto", next.ctx);
		await next.tools.get("vault_describe")!.execute(
			"desc-ask", { id: "api-token", execPolicy: "ask" }, undefined, undefined, next.ctx,
		);
		next.selectMock.mockResolvedValueOnce("Deny");
		await expect(next.run("exec-6")).rejects.toThrow("Command cancelled by user.");
		expect(next.selectMock).toHaveBeenCalledTimes(1);
	});
});
