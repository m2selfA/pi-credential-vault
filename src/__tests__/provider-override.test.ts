import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { OAuthAuth, Provider } from "@earendil-works/pi-ai";
import { ModelRuntime, type ExtensionAPI, type ModelRegistry } from "@earendil-works/pi-coding-agent";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AgeBackend, generateAgeIdentity } from "../backends/age-backend.js";
import type { VaultController } from "../config/controller.js";
import {
	createCustomProviderShell,
	overrideManagedProvidersAtStartup,
	pruneOverriddenProvidersOwnedByOtherProviders,
	reconcileProvidersFromRegistry,
	releaseVaultOwnedProviders,
	wrapProviderWithVault,
} from "../providers/override.js";
import {
	announceProviderContract,
	isExclusiveProvider,
	markProviderWithContract,
} from "../providers/provider-contract.js";

describe("Pi 1.6 native Provider vault integration", () => {
	let tmp: string;
	let identityPath: string;
	let vaultPath: string;
	let authPath: string;
	let modelsPath: string;
	let backend: AgeBackend;
	let controller: VaultController;

	beforeEach(async () => {
		tmp = mkdtempSync(join(tmpdir(), "vault-override-test-"));
		identityPath = join(tmp, "age.txt");
		vaultPath = join(tmp, "vault.age.json");
		authPath = join(tmp, "auth.json");
		modelsPath = join(tmp, "models.json");
		writeFileSync(authPath, "{}");

		await generateAgeIdentity(identityPath);
		backend = new AgeBackend({ identityPath, vaultPath });
		controller = {
			getConfig: () => ({
				backend: "age",
				managedProviders: "all",
				excludeProviders: [],
				injectPromptContext: true,
			}),
			setConfig: () => {},
			getBackend: () => backend,
			getBackendStatus: async () => backend.check(),
			isProviderManaged: () => true,
			isExecCredentialTrusted: () => false,
			trustExecCredentials: () => {},
			untrustExecCredentials: () => {},
			assertSettingsCurrent: () => {},
			reload: () => {},
		};
	});

	afterEach(() => {
		rmSync(tmp, { recursive: true, force: true });
	});

	it("resolves vault API keys in ModelRuntime even when auth.json is empty", async () => {
		await backend.set("anthropic", {
			type: "api_key",
			key: "sk-ant-vault-only",
			description: "Vault-stored Anthropic key",
		});

		const runtime = await ModelRuntime.create({
			authPath,
			modelsPath,
			refreshOnCreate: false,
		});

		const builtin = runtime.getProvider("anthropic")!;
		expect(builtin).toBeDefined();

		runtime.registerNativeProvider(wrapProviderWithVault(builtin, controller));
		await runtime.refresh({ allowNetwork: false, providers: ["anthropic"] });

		expect(runtime.hasConfiguredAuth("anthropic")).toBe(true);
		const auth = await runtime.getAuth("anthropic");
		expect(auth?.auth.apiKey).toBe("sk-ant-vault-only");
		expect(auth?.source).toBe("vault (age)");
	});

	it("refreshes expired OAuth tokens inside vault while preserving credential description", async () => {
		await backend.set("mock-oauth", {
			type: "oauth",
			access: "expired-access",
			refresh: "refresh-token-1",
			expires: Date.now() - 60_000,
			accountId: "acct-42",
			description: "Work Codex subscription",
			usageHint: "Use for large repository refactors",
			tags: ["work"],
		});

		const refreshSpy = vi.fn(async (cred) => ({
			...cred,
			type: "oauth" as const,
			access: "fresh-access-token",
			refresh: "refresh-token-2",
			expires: Date.now() + 3_600_000,
		}));

		const baseOAuth: OAuthAuth = {
			name: "Mock OAuth",
			isSubscription: true,
			login: async () => ({
				type: "oauth",
				access: "login-access",
				refresh: "login-refresh",
				expires: Date.now() + 3_600_000,
			}),
			refresh: refreshSpy,
			toAuth: async (cred) => ({ apiKey: cred.access }),
		};

		const baseProvider: Provider = {
			id: "mock-oauth",
			name: "Mock OAuth",
			baseUrl: "https://example.invalid/v1",
			auth: { oauth: baseOAuth },
			getModels: () => [
				{
					id: "mock-model",
					name: "Mock Model",
					api: "openai-responses",
					provider: "mock-oauth",
					baseUrl: "https://example.invalid/v1",
					reasoning: true,
					input: ["text"],
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
					contextWindow: 128000,
					maxTokens: 8192,
				},
			],
			stream: () => {
				throw new Error("not called");
			},
			streamSimple: () => {
				throw new Error("not called");
			},
		};

		const runtime = await ModelRuntime.create({
			authPath,
			modelsPath,
			refreshOnCreate: false,
		});

		runtime.registerNativeProvider(wrapProviderWithVault(baseProvider, controller));
		await runtime.refresh({ allowNetwork: false, providers: ["mock-oauth"] });

		expect(runtime.hasConfiguredAuth("mock-oauth")).toBe(true);
		const resolved = await runtime.getAuth("mock-oauth");
		expect(resolved?.auth.apiKey).toBe("fresh-access-token");
		expect(refreshSpy).toHaveBeenCalledTimes(1);

		const updatedInVault = await backend.get("mock-oauth");
		expect(updatedInVault).toMatchObject({
			type: "oauth",
			access: "fresh-access-token",
			refresh: "refresh-token-2",
			description: "Work Codex subscription",
			usageHint: "Use for large repository refactors",
			tags: ["work"],
		});
	});

	it("does not register a provider with an exclusive transport contract", async () => {
		const managedController = {
			...controller,
			isProviderManaged: (providerId: string) => providerId === "openai-codex",
		};
		announceProviderContract({
			version: 1,
			providerId: "openai-codex",
			owner: "pi-codex",
			transport: "exclusive",
			credentialResolution: "native",
		});

		const registerProvider = vi.fn();
		const pi = { registerProvider } as unknown as ExtensionAPI;
		const overridden = await overrideManagedProvidersAtStartup(
			pi,
			managedController,
		);

		expect(overridden).toEqual([]);
		expect(registerProvider).not.toHaveBeenCalled();
	});

	it("recognizes exclusive ownership for any provider ID", () => {
		announceProviderContract({
			version: 1,
			providerId: "fixture-exclusive",
			owner: "fixture-owner",
			transport: "exclusive",
			credentialResolution: "native",
		});

		expect(isExclusiveProvider("fixture-exclusive")).toBe(true);
		expect(isExclusiveProvider("another-provider")).toBe(false);
	});

	it("keeps an exclusive provider during registry reconciliation", async () => {
		await backend.set("openai-codex", {
			type: "api_key",
			key: "fixture-token",
		});
		const provider = markProviderWithContract(
			{
				id: "openai-codex",
				name: "Fixture Codex",
				auth: {},
				getModels: () => [],
				stream: () => {
					throw new Error("not called");
				},
				streamSimple: () => {
					throw new Error("not called");
				},
			},
			{
				version: 1,
				providerId: "openai-codex",
				owner: "pi-codex",
				transport: "exclusive",
				credentialResolution: "native",
			},
		);
		const modelRegistry = {
			getRegisteredProviderIds: () => ["openai-codex"],
			getProvider: (providerId: string) =>
				providerId === "openai-codex" ? provider : undefined,
		} as unknown as ModelRegistry;
		const registerProvider = vi.fn();
		const pi = { registerProvider } as unknown as ExtensionAPI;

		const reconciled = await reconcileProvidersFromRegistry(
			pi,
			controller,
			modelRegistry,
			new Set(),
		);

		expect(reconciled).toEqual([]);
		expect(registerProvider).not.toHaveBeenCalled();
	});

	it("drops stale vault ownership after an exclusive provider takes over", () => {
		const provider = markProviderWithContract(
			{
				id: "openai-codex",
				name: "Fixture Codex",
				auth: {},
				getModels: () => [],
				stream: () => {
					throw new Error("not called");
				},
				streamSimple: () => {
					throw new Error("not called");
				},
			},
			{
				version: 1,
				providerId: "openai-codex",
				owner: "pi-codex",
				transport: "exclusive",
				credentialResolution: "native",
			},
		);
		const overridden = new Set(["openai-codex"]);

		pruneOverriddenProvidersOwnedByOtherProviders(
			{
				getRegisteredNativeProvider: () => provider,
			},
			overridden,
		);

		expect(overridden).toEqual(new Set());
	});

	it("unregisters only a vault-owned wrapper during backend shutdown", () => {
		const baseProvider: Provider = {
			id: "fixture-provider",
			name: "Fixture Provider",
			auth: {},
			getModels: () => [],
			stream: () => {
				throw new Error("not called");
			},
			streamSimple: () => {
				throw new Error("not called");
			},
		};
		const wrapper = wrapProviderWithVault(baseProvider, controller);
		const overridden = new Set(["fixture-provider"]);
		const unregisterProvider = vi.fn();

		releaseVaultOwnedProviders(
			{ unregisterProvider },
			{ getRegisteredNativeProvider() { expect(this).toBeDefined(); return wrapper; } },
			overridden,
		);

		expect(unregisterProvider).toHaveBeenCalledWith("fixture-provider");
		expect(overridden).toEqual(new Set());
	});

	it("does not unregister a provider after another owner replaces the vault wrapper", () => {
		const currentProvider = markProviderWithContract(
			{
				id: "openai-codex",
				name: "Fixture Codex",
				auth: {},
				getModels: () => [],
				stream: () => {
					throw new Error("not called");
				},
				streamSimple: () => {
					throw new Error("not called");
				},
			},
			{
				version: 1,
				providerId: "openai-codex",
				owner: "pi-codex",
				transport: "exclusive",
				credentialResolution: "native",
			},
		);
		const overridden = new Set(["openai-codex"]);
		const unregisterProvider = vi.fn();

		releaseVaultOwnedProviders(
			{ unregisterProvider },
			{ getRegisteredNativeProvider: () => currentProvider },
			overridden,
		);

		expect(unregisterProvider).not.toHaveBeenCalled();
		expect(overridden).toEqual(new Set());
	});

	it("supports custom models.json providers with vault override and models.json fallback", async () => {
		mkdirSync(join(tmp, "nested"), { recursive: true });
		writeFileSync(
			modelsPath,
			JSON.stringify({
				providers: {
					"custom-proxy": {
						baseUrl: "https://proxy.example.invalid/v1",
						api: "openai-completions",
						apiKey: "sk-from-models-json",
						models: [
							{
								id: "custom-chat",
								name: "Custom Chat",
							},
						],
					},
				},
			}),
		);

		const runtime = await ModelRuntime.create({
			authPath,
			modelsPath,
			refreshOnCreate: false,
		});

		runtime.registerNativeProvider(
			createCustomProviderShell("custom-proxy", controller),
		);
		await runtime.refresh({
			allowNetwork: false,
			providers: ["custom-proxy"],
		});

		// Fallback to models.json apiKey when vault does not yet have an entry
		const fallbackAuth = await runtime.getAuth("custom-proxy");
		expect(fallbackAuth?.auth.apiKey).toBe("sk-from-models-json");

		// Vault entry takes precedence once stored
		await backend.set("custom-proxy", {
			type: "api_key",
			key: "sk-from-vault",
			description: "Custom proxy encrypted key",
		});

		const vaultAuth = await runtime.getAuth("custom-proxy");
		expect(vaultAuth?.auth.apiKey).toBe("sk-from-vault");
		expect(vaultAuth?.source).toBe("vault (age)");
	});
});
