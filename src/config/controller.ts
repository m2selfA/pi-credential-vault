/**
 * Config controller -- load, normalize, save, verify.
 *
 * Settings are stored in ~/.pi/agent/settings.json under the
 * "pi-credential-vault" key, preserving unrelated keys in settings.json.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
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

function readSettingsFile(): Record<string, unknown> {
	const settingsFile = getSettingsFile();
	try {
		if (!existsSync(settingsFile)) {
			return {};
		}
		const raw = readFileSync(settingsFile, "utf-8");
		const parsed: unknown = JSON.parse(raw);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			return {};
		}
		return parsed as Record<string, unknown>;
	} catch {
		return {};
	}
}

function writeSettingsFile(settings: Record<string, unknown>): void {
	const settingsFile = getSettingsFile();
	const dir = dirname(settingsFile);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true });
	}
	const tmpPath = `${settingsFile}.tmp.${process.pid}.${Date.now()}`;
	writeFileSync(tmpPath, JSON.stringify(settings, null, 2), "utf-8");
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
	let backend: CredentialBackend = getPassthroughBackend();

	function loadConfig(): void {
		const settings = readSettingsFile();
		const raw = settings[SETTINGS_KEY];
		config = normalizeConfig(raw);
		clearBackendCache();
		try {
			backend = createBackend(config.backend, config);
		} catch {
			backend = getPassthroughBackend();
		}
	}

	function saveConfig(next: VaultConfig): void {
		const normalized = normalizeConfig(next);
		const settings = readSettingsFile();
		settings[SETTINGS_KEY] = normalized;
		writeSettingsFile(settings);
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
