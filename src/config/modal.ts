/**
 * Settings panel for /vault (no-arg path).
 *
 * Opens an interactive SettingsList overlay where the user can
 * change the active backend, prompt guidance toggle, and provider scope.
 */
import type { ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { getSettingsListTheme } from "@earendil-works/pi-coding-agent";
import {
	Container,
	SettingsList,
	type SettingItem,
	Text,
} from "@earendil-works/pi-tui";
import type { BackendType, ExecApprovalMode, VaultConfig } from "../types.js";
import type { VaultController } from "./controller.js";
import { LAYOUTS, MASKS, SUBMITS, dialogPreferences } from "./dialog.js";

const layoutHelp = "A compact · B card · C centered · D wizard · E checklist · F preflight · G always review · H split";

const BACKEND_VALUES: BackendType[] = ["age", "keychain", "passthrough"];
const EXEC_APPROVAL_VALUES: ExecApprovalMode[] = ["ask", "always", "auto"];

function createSettingsItems(config: VaultConfig): SettingItem[] {
	const managed =
		config.managedProviders === "all"
			? "all"
			: config.managedProviders.join(", ");

	const excluded = (config.excludeProviders ?? []).join(", ") || "none";
	const promptContext =
		config.injectPromptContext !== false ? "enabled" : "disabled";
	const execApproval = config.execApproval ?? "ask";
	const trustedCount = (config.trustedExecCredentials ?? []).length;
	const dialog = dialogPreferences(config.secretDialog);

	return [
		{
			id: "backend",
			label: "Backend",
			description: "Credential storage backend",
			currentValue: config.backend,
			values: BACKEND_VALUES,
		},
		{
			id: "execApproval",
			label: "vault_exec approval",
			description:
				"Stored env bindings: ask unless trusted, always ask, or auto unless an entry requires approval. Temporary, external and stdin always prompt.",
			currentValue: execApproval,
			values: EXEC_APPROVAL_VALUES,
		},
		{
			id: "ephemeralLifetimeMinutes",
			label: "Temporary / grant TTL",
			description: "Minutes until a new temporary credential or external grant expires",
			currentValue: String(config.ephemeralLifetimeMinutes ?? 15),
			values: ["1","5","15","30","60","240","1440"],
		},
		{ id: "dialog.single", label: "Input · single", description: layoutHelp, currentValue: dialog.single, values: [...LAYOUTS] },
		{ id: "dialog.multiple", label: "Input · multiple", description: layoutHelp, currentValue: dialog.multiple, values: [...LAYOUTS] },
		{ id: "dialog.mask", label: "Input · mask", description: "M1 up to eight dots · M2 exact grapheme count · M3 hide length", currentValue: dialog.mask, values: [...MASKS] },
		{ id: "dialog.submit", label: "Input · submit", description: "S1 immediate · S2 review multiple · S3 always review. G always reviews.", currentValue: dialog.submit, values: [...SUBMITS] },
		{
			id: "enablePlaceholderSubstitution",
			label: "Tool references",
			description: `Allowed named tools: ${config.referenceTools?.join(", ") || "none"}. A terminal decision is always required.`,
			currentValue: config.enablePlaceholderSubstitution ? "enabled" : "disabled",
			values: ["disabled","enabled"],
		},
		{
			id: "injectPromptContext",
			label: "Prompt descriptions",
			description:
				"Include credential IDs and descriptions in Pi's prompt so the model knows which credential to use",
			currentValue: promptContext,
			values: ["enabled", "disabled"],
		},
		{
			id: "trustedExecCredentials",
			label: "Trusted exec creds",
			description:
				"Credentials approved for vault_exec without prompting (manage via /vault trust or untrust)",
			currentValue: trustedCount > 0 ? `${trustedCount} trusted` : "none",
			values: [trustedCount > 0 ? `${trustedCount} trusted` : "none"],
		},
		{
			id: "managedProviders",
			label: "Managed providers",
			description:
				"Which providers the vault manages (all or list configured in settings.json)",
			currentValue: managed,
			values: ["all"],
		},
		{
			id: "excludeProviders",
			label: "Excluded providers",
			description: "Providers excluded from vault management (edit in settings.json)",
			currentValue: excluded,
			values: [excluded],
		},
	];
}

function applyChange(
	config: VaultConfig,
	id: string,
	newValue: string,
): VaultConfig {
	if (id.startsWith("dialog.")) {
		const field = id.slice(7);
		if (!["single", "multiple", "mask", "submit"].includes(field)) return config;
		return { ...config, secretDialog: dialogPreferences({ ...config.secretDialog, [field]: newValue }) };
	}
	if (id === "backend" && BACKEND_VALUES.includes(newValue as BackendType)) {
		return { ...config, backend: newValue as BackendType };
	}
	if (
		id === "execApproval" &&
		EXEC_APPROVAL_VALUES.includes(newValue as ExecApprovalMode)
	) {
		return { ...config, execApproval: newValue as ExecApprovalMode };
	}
	if (id === "ephemeralLifetimeMinutes" && [1,5,15,30,60,240,1440].includes(Number(newValue))) {
		return { ...config, ephemeralLifetimeMinutes: Number(newValue) };
	}
	if (id === "enablePlaceholderSubstitution") return { ...config,enablePlaceholderSubstitution:newValue === "enabled" };
	if (id === "injectPromptContext") {
		return { ...config, injectPromptContext: newValue === "enabled" };
	}
	if (id === "managedProviders" && newValue === "all") {
		return { ...config, managedProviders: "all" };
	}
	return config;
}

export async function openVaultSettingsPanel(
	controller: VaultController,
	ctx: ExtensionCommandContext,
): Promise<void> {
	if (ctx.mode !== "tui") {
		ctx.ui.notify(
			"Interactive settings panel requires TUI mode. Run /vault show or /vault help.",
			"info",
		);
		return;
	}

	let draft = controller.getConfig();

	await ctx.ui.custom((_tui, theme, _kb, done) => {
		const container = new Container();
		container.addChild(
			new Text(theme.fg("accent", theme.bold("Credential Vault")), 1, 0),
		);
		container.addChild(
			new Text(
				theme.fg(
					"dim",
					"Configure credential storage, masked input, approvals and provider scope.",
				),
				1,
				0,
			),
		);

		const settingsList = new SettingsList(
			createSettingsItems(draft),
			8,
			getSettingsListTheme(),
			(id: string, newValue: string) => {
				draft = applyChange(draft, id, newValue);
				settingsList.updateValue(id, newValue);
				container.invalidate();
			},
			() => done(undefined),
			{ enableSearch: false },
		);
		container.addChild(settingsList);

		return {
			capturesViewportInput: settingsList.capturesViewportInput,
			render: (width: number) => container.render(width),
			invalidate: () => container.invalidate(),
			handleInput: (data: string) => settingsList.handleInput(data),
		};
	});

	controller.setConfig(draft);
}
