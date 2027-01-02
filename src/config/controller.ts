/**
 * Config controller -- load, normalize, save, verify.
 *
 * Settings are stored in ~/.pi/agent/settings.json under the
 * "pi-credential-vault" key, preserving unrelated keys in settings.json.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { dirname, join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import {
	clearBackendCache,
	createBackend,
	getPassthroughBackend,
} from "../backends/registry.js";
import type {
	BackendStatus,
	BackendType,
	CredentialBackend,
	ExecApprovalMode,
	VaultConfig,
} from "../types.js";
import { normalizeExternalSources } from "../services/external-sources.js";
import { DEFAULT_CONFIG, SETTINGS_KEY } from "./defaults.js";
import { dialogPreferences } from "./dialog.js";
import { parsePolicy } from "../security/mcp-policy.js";

function getSettingsFile(): string {
	return join(getAgentDir(), "settings.json");
}

const VALID_BACKENDS: ReadonlySet<string> = new Set([
	"age",
	"keychain",
	"passthrough",
]);

const VALID_EXEC_APPROVALS: ReadonlySet<string> = new Set([
	"ask",
	"always",
	"auto",
]);

function readSettingsFile(): Record<string,unknown> {
	let raw:string;
	try { raw = readFileSync(getSettingsFile(),"utf-8"); }
	catch (e) {
		if ((e as NodeJS.ErrnoException).code === "ENOENT") return {};
		throw new Error("Cannot read Pi settings. Refusing to assume an empty configuration.");
	}
	try {
		const parsed:unknown = JSON.parse(raw);
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string,unknown>;
	} catch { /* Do not echo fragments of settings.json in JSON parse errors. */ }
	throw new Error("Invalid Pi settings. Refusing to replace settings.json.");
}

function writeSettingsFile(settings: Record<string, unknown>): void {
	const settingsFile = getSettingsFile();
	const dir = dirname(settingsFile);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true });
	}
	const tmpPath = `${settingsFile}.tmp.${process.pid}.${Date.now()}`;
	writeFileSync(tmpPath, JSON.stringify(settings, null, 2), {encoding:"utf-8",mode:0o600,flag:"wx",flush:true});
	renameSync(tmpPath, settingsFile);
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

function normalizeBackendType(raw: unknown): BackendType {
	if (typeof raw === "string" && VALID_BACKENDS.has(raw)) {
		return raw as BackendType;
	}
	return DEFAULT_CONFIG.backend;
}

function normalizeExecApproval(raw: unknown): ExecApprovalMode {
	if (typeof raw === "string" && VALID_EXEC_APPROVALS.has(raw)) {
		return raw as ExecApprovalMode;
	}
	return DEFAULT_CONFIG.execApproval ?? "ask";
}

function normalizeManagedProviders(
	raw: unknown,
): "all" | readonly string[] {
	if (raw === "all") {
		return "all";
	}
	if (Array.isArray(raw)) {
		return raw.filter(
			(item: unknown): item is string => typeof item === "string",
		);
	}
	return DEFAULT_CONFIG.managedProviders;
}

function normalizeStringArray(raw: unknown): readonly string[] {
	if (Array.isArray(raw)) {
		return raw.filter(
			(item: unknown): item is string => typeof item === "string",
		);
	}
	return [];
}

export function normalizeConfig(raw: unknown): VaultConfig {
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
		return { ...DEFAULT_CONFIG };
	}
	const obj = raw as Record<string, unknown>;

	return {
		backend: normalizeBackendType(obj.backend),
		...(obj.mcpPolicy === undefined ? {} : {mcpPolicy:parsePolicy(obj.mcpPolicy)}),
		secretDialog: dialogPreferences(obj.secretDialog),
		ephemeralLifetimeMinutes: typeof obj.ephemeralLifetimeMinutes === "number" && Number.isInteger(obj.ephemeralLifetimeMinutes)
			&& obj.ephemeralLifetimeMinutes >= 1 && obj.ephemeralLifetimeMinutes <= 1440
			? obj.ephemeralLifetimeMinutes : DEFAULT_CONFIG.ephemeralLifetimeMinutes,
		managedProviders: normalizeManagedProviders(obj.managedProviders),
		excludeProviders: normalizeStringArray(obj.excludeProviders),
		injectPromptContext:
			typeof obj.injectPromptContext === "boolean"
				? obj.injectPromptContext
				: DEFAULT_CONFIG.injectPromptContext,
		execApproval: normalizeExecApproval(obj.execApproval),
		trustedExecCredentials: normalizeStringArray(obj.trustedExecCredentials),
		enablePlaceholderSubstitution: obj.enablePlaceholderSubstitution === undefined || obj.enablePlaceholderSubstitution === true,
		referenceTools: normalizeStringArray(obj.referenceTools),
		externalSources: normalizeExternalSources(obj.externalSources),
		age:
			obj.age && typeof obj.age === "object" && !Array.isArray(obj.age)
				? (obj.age as VaultConfig["age"])
				: DEFAULT_CONFIG.age,
		keychain:
			obj.keychain &&
			typeof obj.keychain === "object" &&
			!Array.isArray(obj.keychain)
				? (obj.keychain as VaultConfig["keychain"])
				: DEFAULT_CONFIG.keychain,
	};
}

// ---------------------------------------------------------------------------
// Controller
// ---------------------------------------------------------------------------

export interface VaultController {
	hasInvalidMcpPolicy?(): boolean;
	assertSettingsCurrent(): void;
	getConfig(): VaultConfig;
	setConfig(next: VaultConfig): void;
	getBackend(): CredentialBackend;
	getBackendStatus(): Promise<BackendStatus>;
	isProviderManaged(providerId: string): boolean;
	isExecCredentialTrusted(credentialId: string): boolean;
	trustExecCredentials(credentialIds: readonly string[]): void;
	untrustExecCredentials(credentialIds: readonly string[]): void;
	reload(): void;
}

export function createVaultController(): VaultController {
	let config: VaultConfig = DEFAULT_CONFIG;
	let loadedSettings: unknown;
	let invalidPolicy=false;
	function assertSettingsCurrent(settings = readSettingsFile()): void {
		if (!isDeepStrictEqual(settings[SETTINGS_KEY],loadedSettings)) {
			throw new Error("Vault settings changed on disk. Reload Pi before continuing.");
		}
	}
	let backend: CredentialBackend = getPassthroughBackend();

	function loadConfig(): void {
		const settings = readSettingsFile();
		const raw = settings[SETTINGS_KEY];
		loadedSettings = raw;
		invalidPolicy=false;
		try { config=normalizeConfig(raw); }
		catch (error) {
			// A malformed policy must not unload all Vault hooks or be overwritten.
			if (!raw || typeof raw!=="object" || !Object.hasOwn(raw,"mcpPolicy")) throw error;
			config=normalizeConfig({...raw,mcpPolicy:undefined});
			invalidPolicy=true;
		}
		clearBackendCache();
		try {
			backend = createBackend(config.backend, config);
		} catch {
			backend = getPassthroughBackend();
		}
	}

	function saveConfig(next: VaultConfig): void {
		if (invalidPolicy) throw new Error("Repair invalid mcpPolicy and reload before saving Vault settings.");
		const normalized = normalizeConfig(next);
		const settings = readSettingsFile();
		assertSettingsCurrent(settings);
		settings[SETTINGS_KEY] = normalized;
		writeSettingsFile(settings);
		loadedSettings = JSON.parse(JSON.stringify(normalized));
		assertSettingsCurrent();
		config = normalized;
		clearBackendCache();
		try {
			backend = createBackend(normalized.backend, normalized);
		} catch {
			backend = getPassthroughBackend();
		}
	}

	// Initial load
	loadConfig();

	return {
		hasInvalidMcpPolicy:()=>invalidPolicy,
		assertSettingsCurrent,
		getConfig() {
			return config;
		},

		setConfig(next: VaultConfig) {
			saveConfig(next);
		},

		getBackend() {
			return backend;
		},

		async getBackendStatus(): Promise<BackendStatus> {
			return backend.check();
		},

		isProviderManaged(providerId: string): boolean {
			const excluded = config.excludeProviders ?? [];
			if (excluded.includes(providerId)) {
				return false;
			}
			if (config.managedProviders === "all") {
				return true;
			}
			return config.managedProviders.includes(providerId);
		},

		isExecCredentialTrusted(credentialId: string): boolean {
			return (config.trustedExecCredentials ?? []).includes(credentialId);
		},

		trustExecCredentials(credentialIds: readonly string[]): void {
			const merged = new Set(config.trustedExecCredentials ?? []);
			for (const id of credentialIds) {
				if (id) merged.add(id);
			}
			saveConfig({
				...config,
				trustedExecCredentials: [...merged],
			});
		},

		untrustExecCredentials(credentialIds: readonly string[]): void {
			const removeSet = new Set(credentialIds);
			const next = (config.trustedExecCredentials ?? []).filter(
				(id) => !removeSet.has(id),
			);
			saveConfig({
				...config,
				trustedExecCredentials: next,
			});
		},

		reload() {
			loadConfig();
		},
	};
}
