/**
 * /vault command family.
 *
 * Subcommands:
 *   (no args)              -- open settings panel
 *   show                   -- backend status, credentials with descriptions, and managed providers
 *   verify                 -- check backend health and description coverage
 *   providers              -- list managed vs unmanaged
 *   setup                  -- guided first-time setup
 *   import [--prune]       -- import credentials from auth.json
 *   export [target]        -- export credentials to another backend or rewrite current
 *   describe [id] [text]   -- set description / usageHint / tags / envVar for a credential
 *   inspect <id>           -- inspect non-secret metadata for a credential
 *   add <id> [flags]       -- store an api_key or generic secret with description
 *   remove <id>            -- remove a stored credential
 *   trust [id|--all|--mode] -- trust credential(s) for vault_exec without prompting
 *   untrust [id|--all]     -- restore confirmation prompts for vault_exec
 *   path                   -- show config and vault file locations
 *   help                   -- usage summary
 */
import type {
	ExtensionAPI,
	ExtensionCommandContext,
} from "@earendil-works/pi-coding-agent";
import {
	assertNewAgeSetup,
	generateAgeIdentity,
	getDefaultIdentityPath,
	getDefaultVaultPath,
} from "../backends/age-backend.js";
import { PassthroughBackend } from "../backends/passthrough-backend.js";
import type { VaultController } from "../config/controller.js";
import { openVaultSettingsPanel } from "../config/modal.js";
import { withUpdatedMetadata } from "../entries.js";
import {
	createTargetBackend,
	isValidExportTarget,
	transferCredentials,
	VALID_EXPORT_TARGETS,
} from "../services/credential-transfer.js";
import { listCredentialSummaries } from "../services/vault-service.js";
import type {
	BackendType,
	CredentialEntry,
	CredentialExecPolicy,
	ExecApprovalMode,
} from "../types.js";
import {
	getSubcommandDescription,
	getSubcommands,
	parseFlagArgs,
	parseVaultArgs,
} from "./parse-args.js";

import type { ExternalGrants } from "../tools/external-tools.js";
import { vaultSignal } from "../ui/approval-dialog.js";
import { askMasked } from "../ui/secret-dialog.js";
import { dialogPreferences } from "../config/dialog.js";
import type { EphemeralStore } from "../security/ephemeral-store.js";
import { redactions } from "../security/redaction-registry.js";

export type ProviderStateGetter = () => readonly string[];

export function registerVaultCommand(
	pi: ExtensionAPI,
	controller: VaultController,
	getOverriddenProviders: ProviderStateGetter,
	onChanged?: (ctx: ExtensionCommandContext) => Promise<void>,
	sessionApprovedExecIds?: Set<string>,
	temporary?: EphemeralStore,
	grants?: ExternalGrants,
): void {
	const subcommands = getSubcommands();

	pi.registerCommand("vault", {
		description: "Credential vault management",

		getArgumentCompletions(prefix: string) {
			const tokens = prefix.trim().split(/\s+/);
			const first = tokens[0] ?? "";

			if (tokens.length >= 2 && first === "export") {
				const targetPrefix = tokens[1] ?? "";
				return VALID_EXPORT_TARGETS.filter((t) =>
					t.startsWith(targetPrefix),
				).map((t) => ({
					value: `export ${t}`,
					label: t,
					description: `Export to ${t} backend`,
				}));
			}

			if (tokens.length >= 2 && first === "import") {
				const flagPrefix = tokens[1] ?? "";
				if ("--prune".startsWith(flagPrefix)) {
					return [
						{
							value: "import --prune",
							label: "--prune",
							description: "Remove imported entries from auth.json after copying",
						},
					];
				}
			}

			if (tokens.length >= 2 && first === "trust") {
				const argPrefix = tokens[1] ?? "";
				const options = [
					{
						value: "trust --all",
						label: "--all",
						description: "Allow stored environment bindings unless an entry requires approval",
					},
					{
						value: "trust --mode auto",
						label: "--mode auto",
						description: "Allow vault_exec without prompting by default",
					},
					{
						value: "trust --mode ask",
						label: "--mode ask",
						description: "Prompt once unless credential is trusted",
					},
					{
						value: "trust --mode always",
						label: "--mode always",
						description: "Always prompt on every vault_exec call",
					},
				];
				return options.filter(
					(o) =>
						o.label.startsWith(argPrefix) ||
						o.value.startsWith(`trust ${argPrefix}`),
				);
			}

			if (tokens.length >= 2 && first === "untrust") {
				const argPrefix = tokens[1] ?? "";
				if ("--all".startsWith(argPrefix)) {
					return [
						{
							value: "untrust --all",
							label: "--all",
							description: "Reset global mode to ask and clear trusted credentials",
						},
					];
				}
			}

			if (!first) {
				return subcommands.map((cmd) => ({
					value: cmd,
					label: cmd,
					description: getSubcommandDescription(cmd),
				}));
			}
			return subcommands
				.filter((cmd) => cmd.startsWith(first))
				.map((cmd) => ({
					value: cmd,
					label: cmd,
					description: getSubcommandDescription(cmd),
				}));
		},

		async handler(args: string, ctx: ExtensionCommandContext) {
			const parsed = parseVaultArgs(args);

			if (!parsed) {
				const raw = args.trim();
				if (raw.length === 0) {
					await openVaultSettingsPanel(controller, ctx);
					await onChanged?.(ctx);
					return;
				}
				ctx.ui.notify(
					`Unknown subcommand: ${raw}. Use /vault help.`,
					"warning",
				);
				return;
			}

			switch (parsed.subcommand) {
				case "show":
					return handleShow(controller, getOverriddenProviders, ctx);
				case "verify":
					return handleVerify(controller, ctx);
				case "providers":
					return handleProviders(
						controller,
						getOverriddenProviders,
						ctx,
					);
				case "setup":
					await handleSetup(controller, ctx);
					await onChanged?.(ctx);
					return;
				case "import":
					await handleImport(controller, parsed.args, ctx);
					await onChanged?.(ctx);
					return;
				case "export":
					return handleExport(controller, parsed.args, ctx);
				case "describe":
					await handleDescribe(controller, parsed.args, ctx);
					await onChanged?.(ctx);
					return;
				case "inspect":
					return handleInspect(controller, parsed.args, ctx);
				case "revoke": {
					const target = parsed.args[0];
					if (!grants || !target) return ctx.ui.notify("Usage: /vault revoke <ext:id|all>","warning");
					if (target === "all") grants.clear();
					else grants.revoke(target);
					return ctx.ui.notify("External grant inactive.","info");
				}
				case "forget": {
					const target = parsed.args[0];
					if (!temporary || !target) return ctx.ui.notify("Usage: /vault forget <id|all>","warning");
					const ids = target === "all" ? temporary.list().map(e => e.id) : [target.replace(/^tmp:/, "")];
					const count = ids.filter(id => temporary.forget(id)).length;
					return ctx.ui.notify(`Revoked ${count} temporary credential(s).`,"info");
				}
				case "add":
					await handleAdd(controller, parsed.args, ctx);
					await onChanged?.(ctx);
					return;
				case "remove":
					await handleRemove(controller, parsed.args, ctx);
					await onChanged?.(ctx);
					return;
				case "trust":
					await handleTrust(controller, parsed.args, ctx);
					await onChanged?.(ctx);
					return;
				case "untrust":
					await handleUntrust(controller, parsed.args, ctx, sessionApprovedExecIds);
					await onChanged?.(ctx);
					return;
				case "path":
					return handlePath(controller, ctx);
				case "help":
					return handleHelp(ctx);
			}
		},
	});
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function parseTagList(raw: string): string[] {
	return raw
		.split(",")
		.map((s) => s.trim())
		.filter((s) => s.length > 0);
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async function handleShow(
	controller: VaultController,
	getOverriddenProviders: ProviderStateGetter,
	ctx: ExtensionCommandContext,
): Promise<void> {
	const config = controller.getConfig();
	const status = await controller.getBackendStatus();
	const overriddenProviders = getOverriddenProviders();

	const statusLabel = status.available ? "available" : "UNAVAILABLE";
	const trustedList = config.trustedExecCredentials ?? [];
	const dialog = dialogPreferences(config.secretDialog);
	const lines = [
		`Backend: ${config.backend} [${statusLabel}]`,
		`Prompt context injection: ${config.injectPromptContext !== false ? "enabled" : "disabled"}`,
		`New temporary credentials / grants: ${config.ephemeralLifetimeMinutes ?? 15} minutes`,
		`Masked input: single ${dialog.single} · multiple ${dialog.multiple} · ${dialog.mask} · ${dialog.submit} (G always reviews)`,
		`Reference tools: ${config.enablePlaceholderSubstitution ? config.referenceTools?.join(", ") || "none" : "disabled"}`,
		"Temporary, external and stdin bindings require approval on each use.",
		`vault_exec approval: ${config.execApproval ?? "ask"}${trustedList.length > 0 ? ` (trusted: ${trustedList.join(", ")})` : ""}`,
	];

	if (status.available) {
		const summaries = await listCredentialSummaries(controller.getBackend(), {
			modelRegistry: ctx.modelRegistry,
			isProviderManaged: (id) => controller.isProviderManaged(id),
			isExecTrusted: (id) => controller.isExecCredentialTrusted(id),
		});
		lines.push(`Stored credentials: ${summaries.length}`);
		for (const item of summaries) {
			const meta: string[] = [item.type, item.kind];
			if (item.envVar) meta.push(`env:${item.envVar}`);
			if (item.tags?.length) meta.push(`tags:${item.tags.join(",")}`);
			if (item.execPolicy) meta.push(`exec:${item.execPolicy}`);
			else if (item.execTrusted) meta.push("exec:trusted");
			const desc = item.description ?? "(no description)";
			const hint = item.usageHint ? ` | Use when: ${item.usageHint}` : "";
			lines.push(`  • ${item.id} [${meta.join(", ")}]: ${desc}${hint}`);
		}
	}

	if (status.detail) {
		lines.push(`  ${status.detail}`);
	}
	if (status.error) {
		lines.push(`  Error: ${status.error}`);
	}

	lines.push("");
	lines.push(`Managed providers: ${overriddenProviders.length}`);
	if (overriddenProviders.length > 0) {
		const preview = overriddenProviders.slice(0, 20).join(", ");
		const extra =
			overriddenProviders.length > 20
				? ` (+${overriddenProviders.length - 20} more)`
				: "";
		lines.push(`  + ${preview}${extra}`);
	}

	const excluded = config.excludeProviders ?? [];
	if (excluded.length > 0) {
		lines.push(`Excluded: ${excluded.length}`);
		for (const id of excluded) {
			lines.push(`  - ${id}`);
		}
	}

	ctx.ui.notify(lines.join("\n"), status.available ? "info" : "warning");
}

async function handleVerify(
	controller: VaultController,
	ctx: ExtensionCommandContext,
): Promise<void> {
	const config = controller.getConfig();
	const status = await controller.getBackendStatus();

	if (status.available) {
		const backend = controller.getBackend();
		const summaries = await listCredentialSummaries(backend, {
			modelRegistry: ctx.modelRegistry,
		});
		const missingDesc = summaries.filter((s) => !s.description);

		const lines = [
			`Backend: ${config.backend} [healthy]`,
			`Credentials stored: ${summaries.length} (${summaries.length - missingDesc.length} with descriptions)`,
		];
		if (summaries.length > 0) {
			lines.push(`IDs: ${summaries.map((s) => s.id).join(", ")}`);
		}
		if (missingDesc.length > 0) {
			lines.push(
				`Missing description: ${missingDesc.map((s) => s.id).join(", ")} (run /vault describe <id>)`,
			);
		}
		if (status.detail) {
			lines.push(status.detail);
		}
		ctx.ui.notify(lines.join("\n"), "info");
	} else {
		const lines = [
			`Backend: ${config.backend} [UNAVAILABLE]`,
			`Error: ${status.error ?? "unknown error"}`,
		];
		if (status.detail) {
			lines.push(status.detail);
		}
		lines.push("");
		lines.push("Providers are using native auth.json fallback.");
		lines.push("Run /vault setup to configure the backend.");
		ctx.ui.notify(lines.join("\n"), "warning");
	}
}

function handleProviders(
	controller: VaultController,
	getOverriddenProviders: ProviderStateGetter,
	ctx: ExtensionCommandContext,
): void {
	const config = controller.getConfig();
	const overriddenProviders = getOverriddenProviders();
	const excluded = config.excludeProviders ?? [];

	const lines: string[] = [];

	if (overriddenProviders.length > 0) {
		lines.push("Vault-managed providers:");
		for (const id of overriddenProviders) {
			lines.push(`  + ${id}`);
		}
	} else {
		lines.push("No providers are currently vault-managed.");
	}

	if (excluded.length > 0) {
		lines.push("Excluded (managed by other extensions or native Pi):");
		for (const id of excluded) {
			lines.push(`  - ${id}`);
		}
	}

	const scope =
		config.managedProviders === "all"
			? "all (minus excluded)"
			: config.managedProviders.join(", ");
	lines.push(`Provider scope: ${scope}`);

	ctx.ui.notify(lines.join("\n"), "info");
}

async function handleSetup(
	controller: VaultController,
	ctx: ExtensionCommandContext,
): Promise<void> {
	const config = controller.getConfig();

	if (config.backend !== "age") {
		ctx.ui.notify(
			`Setup is currently only supported for the age backend. Current: ${config.backend}`,
			"info",
		);
		return;
	}

	const status = await controller.getBackendStatus();
	if (status.available) {
		ctx.ui.notify("Age backend is already set up and working.", "info");
		return;
	}

	try {
		controller.assertSettingsCurrent();
		assertNewAgeSetup(config.age);
		const proceed = await ctx.ui.confirm(
			"Generate age identity",
			"Generate a new age encryption identity for credential storage?",
		);
		if (!proceed) return;

		controller.assertSettingsCurrent();
		if (controller.getConfig() !== config) throw new Error("Vault settings changed during setup.");
		assertNewAgeSetup(config.age);
		const recipient = await generateAgeIdentity(config.age?.identityPath || undefined);
		controller.reload();
		ctx.ui.notify(
			`Age identity generated.\nPublic key: ${recipient}\nShare this key to add recipients on other machines.`,
			"info",
		);
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		ctx.ui.notify(`Failed to generate identity: ${message}`, "warning");
	}
}

async function handleImport(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is not available. Run /vault setup first.`,
			"warning",
		);
		return;
	}

	const { flags, positionals } = parseFlagArgs(rawArgs);
	const pruneSource = flags.prune === true;
	const filterIds =
		positionals.length > 0 ? new Set(positionals) : undefined;

	const passthrough = new PassthroughBackend();
	const allAuthIds = await passthrough.list();
	const candidates = filterIds
		? allAuthIds.filter((id) => filterIds.has(id))
		: allAuthIds;

	if (candidates.length === 0) {
		ctx.ui.notify("No matching credentials found in auth.json to import.", "info");
		return;
	}

	const backend = controller.getBackend();
	const alreadyStored = await backend.list();
	const toImport = candidates.filter((p) => !alreadyStored.includes(p));

	if (toImport.length === 0) {
		ctx.ui.notify(
			`All ${candidates.length} credential(s) from auth.json are already in the vault.`,
			"info",
		);
		return;
	}

	const pruneHint = pruneSource
		? "\n\n--prune is set: imported entries will be removed from auth.json after copying."
		: "";
	const proceed = await ctx.ui.confirm(
		"Import credentials",
		`Import ${toImport.length} credential(s) from auth.json into ${controller.getConfig().backend} backend?\n\nProviders: ${toImport.join(", ")}${pruneHint}`,
	);

	if (!proceed) {
		return;
	}

	let imported = 0;
	let failed = 0;
	for (const id of toImport) {
		try {
			const entry = await passthrough.get(id);
			if (entry) {
				await backend.set(id, entry);
				if (pruneSource && controller.getConfig().backend !== "passthrough") {
					await passthrough.remove(id);
				}
				imported++;
			}
		} catch {
			failed++;
		}
	}

	const parts = [`Imported ${imported} credential(s).`];
	if (pruneSource && imported > 0 && controller.getConfig().backend !== "passthrough") {
		parts.push("Pruned imported entries from auth.json.");
	}
	if (failed > 0) {
		parts.push(`${failed} failed.`);
	}
	parts.push("Tip: run /vault describe <id> to annotate when Pi should use each credential.");
	ctx.ui.notify(parts.join(" "), failed > 0 ? "warning" : "info");
}

async function handleExport(
	controller: VaultController,
	args: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const config = controller.getConfig();
	const status = await controller.getBackendStatus();

	if (!status.available) {
		ctx.ui.notify(
			`Active backend "${config.backend}" is not available. Run /vault verify for details.`,
			"warning",
		);
		return;
	}

	let targetType: BackendType;

	if (args.length > 0 && args[0]) {
		const candidate = args[0].toLowerCase();
		if (!isValidExportTarget(candidate)) {
			ctx.ui.notify(
				`Invalid export target: "${args[0]}". Valid targets: ${VALID_EXPORT_TARGETS.join(", ")}`,
				"warning",
			);
			return;
		}
		targetType = candidate;
	} else {
		const candidates = VALID_EXPORT_TARGETS.filter(
			(t) => t !== config.backend,
		);
		const choices = [config.backend, ...candidates];

		const message = [
			`Export from ${config.backend} to which backend?`,
			"",
			`Available: ${choices.join(", ")}`,
			`Same-backend export (${config.backend}) re-encrypts/rewrites all credentials.`,
		].join("\n");

		const proceed = await ctx.ui.confirm("Export credentials", message);
		if (!proceed) {
			return;
		}
		targetType = candidates[0] ?? config.backend;
	}

	const isSameBackend = targetType === config.backend;
	const sourceBackend = controller.getBackend();

	const targetBackend = isSameBackend
		? sourceBackend
		: createTargetBackend(targetType, config);

	if (!targetBackend) {
		ctx.ui.notify(
			`Failed to create target backend "${targetType}". Check configuration.`,
			"warning",
		);
		return;
	}

	if (!isSameBackend) {
		const targetStatus = await targetBackend.check();
		if (!targetStatus.available) {
			ctx.ui.notify(
				`Target backend "${targetType}" is not available: ${targetStatus.error ?? "unknown error"}`,
				"warning",
			);
			return;
		}
	}

	const ids = await sourceBackend.list();
	if (ids.length === 0) {
		ctx.ui.notify("No credentials to export.", "info");
		return;
	}

	const confirmMessage = isSameBackend
		? `Rewrite ${ids.length} credential(s) in ${config.backend}?\n\nThis re-encrypts all entries with current recipients.`
		: `Export ${ids.length} credential(s) from ${config.backend} to ${targetType}?\n\nSource data is not deleted.`;

	const proceed = await ctx.ui.confirm(
		isSameBackend ? "Rewrite credentials" : "Export credentials",
		confirmMessage,
	);

	if (!proceed) {
		return;
	}

	const result = await transferCredentials(sourceBackend, targetBackend);

	const lines = [
		`${isSameBackend ? "Rewrite" : "Export"} complete.`,
		`Copied: ${result.copied}`,
	];

	if (result.skipped > 0) {
		lines.push(`Skipped: ${result.skipped}`);
	}
	if (result.failed > 0) {
		lines.push(`Failed: ${result.failed}`);
		for (const f of result.failures) {
			lines.push(`  ${f.provider}: ${f.error}`);
		}
	}

	const level = result.failed > 0 ? "warning" : "info";
	ctx.ui.notify(lines.join("\n"), level as "info" | "warning");
}

async function handleDescribe(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is unavailable. Run /vault setup first.`,
			"warning",
		);
		return;
	}

	const backend = controller.getBackend();
	const { positionals, flags } = parseFlagArgs(rawArgs);
	let targetId = positionals[0];

	if (!targetId) {
		const ids = await backend.list();
		if (ids.length === 0) {
			ctx.ui.notify(
				"No credentials stored yet. Use /vault add or /vault import first.",
				"info",
			);
			return;
		}
		if (!ctx.hasUI) {
			ctx.ui.notify("Usage: /vault describe <id> <description>", "warning");
			return;
		}
		const summaries = await listCredentialSummaries(backend, {
			modelRegistry: ctx.modelRegistry,
		});
		const labels = summaries.map(
			(s) =>
				`${s.id} [${s.type}] — ${s.description ?? "(no description)"}`,
		);
		const picked = await ctx.ui.select(
			"Select credential to describe",
			labels,
		);
		if (!picked) return;
		targetId = picked.split(" [", 1)[0];
		if (!targetId) return;
	}

	const existing = await backend.get(targetId);
	if (!existing) {
		ctx.ui.notify(`Credential "${targetId}" not found in vault.`, "warning");
		return;
	}

	const inlineDesc =
		typeof flags.desc === "string"
			? flags.desc
			: typeof flags.description === "string"
				? flags.description
				: positionals.length > 1
					? positionals.slice(1).join(" ")
					: undefined;
	const inlineWhen =
		typeof flags.when === "string"
			? flags.when
			: typeof flags.usage === "string"
				? flags.usage
				: undefined;
	const inlineTags =
		typeof flags.tags === "string" ? parseTagList(flags.tags) : undefined;
	const inlineEnvVar =
		typeof flags.env === "string" ? flags.env : undefined;
	const inlineExecPolicy: CredentialExecPolicy | undefined =
		flags.exec === "ask" || flags.exec === "auto" ? flags.exec : undefined;

	const hasInlineUpdate =
		inlineDesc !== undefined ||
		inlineWhen !== undefined ||
		inlineTags !== undefined ||
		inlineEnvVar !== undefined ||
		inlineExecPolicy !== undefined;

	let nextDesc: string | undefined = inlineDesc;
	let nextWhen: string | undefined = inlineWhen;
	let nextTags: readonly string[] | undefined = inlineTags;
	let nextEnvVar: string | undefined = inlineEnvVar;

	if (!hasInlineUpdate) {
		if (!ctx.hasUI) {
			ctx.ui.notify(
				`Current metadata for "${targetId}":\n  description: ${existing.description ?? "(none)"}\n  usageHint: ${existing.usageHint ?? "(none)"}\n  tags: ${existing.tags?.join(", ") ?? "(none)"}`,
				"info",
			);
			return;
		}

		const descInput = await ctx.ui.input(
			`Description for "${targetId}"`,
			existing.description ?? "What is this credential for? (e.g. Work GitHub PAT for acme-corp)",
		);
		if (descInput === undefined) return;
		nextDesc = descInput.trim() || existing.description;

		const whenInput = await ctx.ui.input(
			`When should Pi use "${targetId}"? (optional)`,
			existing.usageHint ?? "e.g. Use for acme-corp git/gh commands or when primary quota runs out",
		);
		if (whenInput === undefined) return;
		nextWhen = whenInput.trim() || existing.usageHint;

		const tagsInput = await ctx.ui.input(
			`Tags for "${targetId}" (comma-separated, optional)`,
			existing.tags?.join(", ") ?? "e.g. work, prod, github",
		);
		if (tagsInput === undefined) return;
		nextTags = tagsInput.trim()
			? parseTagList(tagsInput)
			: existing.tags;

		if (existing.type === "secret") {
			const envInput = await ctx.ui.input(
				`Default env var name for "${targetId}"`,
				existing.envVar ?? "e.g. GITHUB_TOKEN",
			);
			if (envInput === undefined) return;
			nextEnvVar = envInput.trim() || existing.envVar;
		}
	}

	const updated = withUpdatedMetadata(existing, {
		description: nextDesc,
		usageHint: nextWhen,
		tags: nextTags,
		envVar: nextEnvVar,
		execPolicy: inlineExecPolicy,
	});
	await backend.set(targetId, updated);

	ctx.ui.notify(
		`Updated "${targetId}": ${updated.description ?? "(no description)"}${updated.usageHint ? `\nUse when: ${updated.usageHint}` : ""}`,
		"info",
	);
}

async function handleInspect(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is unavailable.`,
			"warning",
		);
		return;
	}

	const targetId = rawArgs[0]?.trim();
	if (!targetId) {
		ctx.ui.notify("Usage: /vault inspect <id>", "warning");
		return;
	}

	const summaries = await listCredentialSummaries(controller.getBackend(), {
		modelRegistry: ctx.modelRegistry,
		isProviderManaged: (id) => controller.isProviderManaged(id),
		isExecTrusted: (id) => controller.isExecCredentialTrusted(id),
	});
	const item = summaries.find((s) => s.id === targetId);
	if (!item) {
		ctx.ui.notify(`Credential "${targetId}" not found in vault.`, "warning");
		return;
	}

	const execTrustLabel = item.execPolicy
		? `${item.execPolicy} (entry override)`
		: item.execTrusted
			? "trusted (no prompt)"
			: `inherit (${controller.getConfig().execApproval ?? "ask"})`;

	const lines = [
		`ID: ${item.id}`,
		`Type: ${item.type} (${item.kind})`,
		`Description: ${item.description ?? "(none)"}`,
		`Use when: ${item.usageHint ?? "(none)"}`,
		`Tags: ${item.tags?.join(", ") ?? "(none)"}`,
		`vault_exec policy: ${execTrustLabel}`,
	];
	if (item.envVar) {
		lines.push(`Default envVar: ${item.envVar}`);
	}
	if (item.models?.length) {
		lines.push(
			`Models (${item.models.length}): ${item.models.slice(0, 10).join(", ")}${item.models.length > 10 ? "…" : ""}`,
		);
	}
	if (item.expires !== undefined) {
		lines.push(`OAuth expires: ${new Date(item.expires).toISOString()}`);
	}
	if (item.updatedAt) {
		lines.push(`Updated: ${item.updatedAt}`);
	}

	ctx.ui.notify(lines.join("\n"), "info");
}

async function handleAdd(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const signal = vaultSignal(controller,ctx);
	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is unavailable. Run /vault setup first.`,
			"warning",
		);
		return;
	}

	const { positionals, flags } = parseFlagArgs(rawArgs);
	let id = positionals[0];

	if (!id) {
		if (!ctx.hasUI) {
			ctx.ui.notify(
				"Usage: /vault add <id> [--type api_key|secret] [--env ENV_VAR] [--desc \"...\"] [--when \"...\"] [--tags a,b] [--value \"...\"]",
				"warning",
			);
			return;
		}
		id = await ctx.ui.input(
			"Credential ID",
			"Provider ID (e.g. anthropic) or secret name (e.g. github-work)",
		);
		if (!id?.trim()) return;
		id = id.trim();
	}

	let entryType: "api_key" | "secret" =
		flags.type === "secret"
			? "secret"
			: flags.type === "api_key"
				? "api_key"
				: typeof flags.env === "string"
					? "secret"
					: "api_key";

	if (!flags.type && typeof flags.env !== "string" && ctx.hasUI) {
		const choice = await ctx.ui.select(
			`Credential type for "${id}"`,
			[
				"api_key — LLM provider API key",
				"secret — CLI/service token (GitHub, npm, DB, webhook, etc.)",
			],
		);
		if (!choice) return;
		entryType = choice.startsWith("secret") ? "secret" : "api_key";
	}

	const inlineSecretValue =
		typeof flags.value === "string"
			? flags.value
			: typeof flags.key === "string"
				? flags.key
				: undefined;
	const interactiveWizard = !inlineSecretValue;
	let secretValue = inlineSecretValue;

	if (!secretValue) {
		if (!ctx.hasUI) {
			ctx.ui.notify("Masked credential entry requires a TUI. Do not paste secrets into chat.", "warning");
			return;
		}
		secretValue = (await askMasked(controller,ctx,{kind:"persistent",items:[{id}]},signal))?.[0];
		if (!secretValue) return;
	}

	redactions.register(secretValue);
	let description =
		typeof flags.desc === "string"
			? flags.desc
			: typeof flags.description === "string"
				? flags.description
				: undefined;
	if (interactiveWizard && !description && ctx.hasUI) {
		const d = await ctx.ui.input(
			`Description for "${id}" (helps Pi decide when to use it)`,
			"e.g. Personal Anthropic key or Work GitHub token for acme-corp",
		);
		if (d === undefined) return;
		description = d.trim() || undefined;
	}

	let usageHint =
		typeof flags.when === "string"
			? flags.when
			: typeof flags.usage === "string"
				? flags.usage
				: undefined;
	if (interactiveWizard && !usageHint && ctx.hasUI) {
		const u = await ctx.ui.input(
			`When should Pi use "${id}"? (optional)`,
			"e.g. Use for acme-corp repos / Use when primary provider hits rate limit",
		);
		if (u === undefined) return;
		usageHint = u.trim() || undefined;
	}

	let envVar = typeof flags.env === "string" ? flags.env : undefined;
	if (interactiveWizard && entryType === "secret" && !envVar && ctx.hasUI) {
		const ev = await ctx.ui.input(
			`Default env var for "${id}" (optional)`,
			"e.g. GITHUB_TOKEN",
		);
		if (ev === undefined) return;
		envVar = ev.trim() || undefined;
	}

	const tags =
		typeof flags.tags === "string" ? parseTagList(flags.tags) : undefined;
	const execPolicy: CredentialExecPolicy | undefined =
		flags.exec === "ask" || flags.exec === "auto" ? flags.exec : undefined;

	const entry: CredentialEntry =
		entryType === "secret"
			? {
					type: "secret",
					value: secretValue,
					...(envVar ? { envVar } : {}),
					...(description ? { description } : {}),
					...(usageHint ? { usageHint } : {}),
					...(tags && tags.length > 0 ? { tags } : {}),
					...(execPolicy ? { execPolicy } : {}),
				}
			: {
					type: "api_key",
					key: secretValue,
					...(description ? { description } : {}),
					...(usageHint ? { usageHint } : {}),
					...(tags && tags.length > 0 ? { tags } : {}),
					...(execPolicy ? { execPolicy } : {}),
				};

	signal.throwIfAborted();
	await controller.getBackend().set(id, entry);
	ctx.ui.notify(
		`Stored "${id}" (${entry.type})${description ? `: ${description}` : "."}`,
		"info",
	);
}

async function handleRemove(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is unavailable.`,
			"warning",
		);
		return;
	}

	const backend = controller.getBackend();
	let targetId = rawArgs[0]?.trim();

	if (!targetId) {
		const ids = await backend.list();
		if (ids.length === 0) {
			ctx.ui.notify("Vault is empty.", "info");
			return;
		}
		if (!ctx.hasUI) {
			ctx.ui.notify("Usage: /vault remove <id>", "warning");
			return;
		}
		targetId = await ctx.ui.select("Select credential to remove", ids);
		if (!targetId) return;
	}

	const existing = await backend.get(targetId);
	if (!existing) {
		ctx.ui.notify(`Credential "${targetId}" not found in vault.`, "warning");
		return;
	}

	const proceed = await ctx.ui.confirm(
		"Remove credential",
		`Remove "${targetId}" (${existing.type}) from ${controller.getConfig().backend} vault?`,
	);
	if (!proceed) return;

	await backend.remove(targetId);
	if (controller.isExecCredentialTrusted(targetId)) {
		controller.untrustExecCredentials([targetId]);
	}
	ctx.ui.notify(`Removed "${targetId}" from vault.`, "info");
}

async function handleTrust(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
): Promise<void> {
	const { positionals, flags } = parseFlagArgs(rawArgs);
	const modeFlag = typeof flags.mode === "string" ? flags.mode : undefined;

	if (modeFlag) {
		if (modeFlag !== "ask" && modeFlag !== "always" && modeFlag !== "auto") {
			ctx.ui.notify(
				`Invalid --mode "${modeFlag}". Use ask, always, or auto.`,
				"warning",
			);
			return;
		}
		controller.setConfig({
			...controller.getConfig(),
			execApproval: modeFlag as ExecApprovalMode,
		});
		ctx.ui.notify(`Set global vault_exec approval mode to "${modeFlag}".`, "info");
		return;
	}

	if (flags.all === true) {
		controller.setConfig({
			...controller.getConfig(),
			execApproval: "auto",
		});
		ctx.ui.notify(
			'Set global vault_exec approval mode to "auto" (stored environment bindings only; entry-level ask still wins).',
			"info",
		);
		return;
	}

	const status = await controller.getBackendStatus();
	if (!status.available) {
		ctx.ui.notify(
			`Backend "${controller.getConfig().backend}" is unavailable.`,
			"warning",
		);
		return;
	}

	const backend = controller.getBackend();
	let ids = positionals;

	if (ids.length === 0) {
		const allIds = await backend.list();
		if (allIds.length === 0) {
			ctx.ui.notify("Vault is empty.", "info");
			return;
		}
		if (!ctx.hasUI) {
			ctx.ui.notify(
				"Usage: /vault trust <id...> | /vault trust --all | /vault trust --mode auto|ask|always",
				"warning",
			);
			return;
		}
		const picked = await ctx.ui.select(
			"Select credential to permanently allow in vault_exec",
			allIds.map((id) =>
				controller.isExecCredentialTrusted(id) ? `${id} [already trusted]` : id,
			),
		);
		if (!picked) return;
		const cleanId = picked.replace(/ \[already trusted\]$/, "");
		ids = [cleanId];
	}

	const trusted: string[] = [];
	const missing: string[] = [];
	for (const id of ids) {
		const entry = await backend.get(id);
		if (!entry) {
			missing.push(id);
			continue;
		}
		if (entry.execPolicy === "ask") {
			await backend.set(id, withUpdatedMetadata(entry, { execPolicy: null }));
		}
		trusted.push(id);
	}

	if (trusted.length > 0) {
		controller.trustExecCredentials(trusted);
	}

	const parts: string[] = [];
	if (trusted.length > 0) {
		parts.push(`Trusted for vault_exec without prompting: ${trusted.join(", ")}`);
	}
	if (missing.length > 0) {
		parts.push(`Not found: ${missing.join(", ")}`);
	}
	ctx.ui.notify(parts.join("\n"), missing.length > 0 ? "warning" : "info");
}

async function handleUntrust(
	controller: VaultController,
	rawArgs: readonly string[],
	ctx: ExtensionCommandContext,
	sessionApprovedExecIds?: Set<string>,
): Promise<void> {
	const { positionals, flags } = parseFlagArgs(rawArgs);

	if (flags.all === true) {
		sessionApprovedExecIds?.clear();
		// A legacy entry may itself carry "auto". Keep all prompts mandatory
		// until the backend has confirmed removal of every such override.
		controller.setConfig({ ...controller.getConfig(), execApproval: "always", trustedExecCredentials: [] });
		const guarded = controller.getConfig();
		const backend = controller.getBackend();
		try {
			if (!(await backend.check()).available || backend.name !== guarded.backend) throw new Error();
			for (const id of await backend.list()) {
				const entry = await backend.get(id);
				if (!entry) throw new Error();
				if (entry.execPolicy !== "auto") continue;
				await backend.set(id, withUpdatedMetadata(entry, { execPolicy: null }));
				const actual = await backend.get(id);
				if (!actual || actual.execPolicy === "auto") throw new Error();
			}
		} catch {
			ctx.ui.notify("Could not verify every revocation. Strict approval remains required; check the backend before retrying.","error");
			return;
		}
		if (controller.getConfig() !== guarded) throw new Error("Policy changed during revocation. Check /vault show.");
		controller.setConfig({ ...guarded, execApproval: "ask" });
		ctx.ui.notify("Reset vault_exec approval to ask; cleared stored, session and entry-level trust.","info");
		return;
	}

	let ids = positionals;
	if (ids.length === 0) {
		const trustedList = controller.getConfig().trustedExecCredentials ?? [];
		if (trustedList.length === 0) {
			ctx.ui.notify("No credentials are currently in trustedExecCredentials.", "info");
			return;
		}
		if (!ctx.hasUI) {
			ctx.ui.notify("Usage: /vault untrust <id...> | /vault untrust --all", "warning");
			return;
		}
		const picked = await ctx.ui.select(
			"Select credential to require confirmation again",
			[...trustedList],
		);
		if (!picked) return;
		ids = [picked];
	}

	for (const id of ids) {
		sessionApprovedExecIds?.delete(id);
	}
	controller.untrustExecCredentials(ids);
	const isGlobalAuto = controller.getConfig().execApproval === "auto";
	const backend = controller.getBackend();
	for (const id of ids) {
		const entry = await backend.get(id);
		if (!entry) continue;
		if (isGlobalAuto) {
			await backend.set(id, withUpdatedMetadata(entry, { execPolicy: "ask" }));
		} else if (entry.execPolicy === "auto") {
			await backend.set(id, withUpdatedMetadata(entry, { execPolicy: null }));
		}
	}

	ctx.ui.notify(
		`Restored vault_exec confirmation prompt for: ${ids.join(", ")}`,
		"info",
	);
}

function handlePath(
	controller: VaultController,
	ctx: ExtensionCommandContext,
): void {
	const config = controller.getConfig();
	const lines = [`Backend: ${config.backend}`];

	if (config.backend === "age") {
		const vaultPath = config.age?.vaultPath ?? getDefaultVaultPath();
		const identityPath = config.age?.identityPath ?? getDefaultIdentityPath();
		lines.push(`Vault file: ${vaultPath}`);
		lines.push(`Identity: ${identityPath}`);
		const recipients = config.age?.recipients ?? [];
		if (recipients.length > 0) {
			lines.push(`Extra recipients: ${recipients.length}`);
		}
	} else if (config.backend === "keychain") {
		const service = config.keychain?.service ?? "pi-credential-vault";
		lines.push(`Keychain service: ${service}`);
	} else {
		lines.push("Path: ~/.pi/agent/auth.json");
		lines.push("Metadata sidecar: ~/.pi/agent/vault-metadata.json");
	}

	ctx.ui.notify(lines.join("\n"), "info");
}

function handleHelp(ctx: ExtensionCommandContext): void {
	const help = [
		"/vault                     Open settings panel",
		"/vault show                Backend status, credentials + descriptions, and providers",
		"/vault verify              Check backend health and description coverage",
		"/vault providers           List managed vs excluded providers",
		"/vault setup               Guided first-time setup (age identity)",
		"/vault import [--prune]    Import auth.json credentials into vault",
		"/vault export [target]     Export credentials to target backend or rewrite current",
		"/vault describe [id] [...] Set description, usageHint, tags, and envVar",
		"/vault inspect <id>        Show non-secret metadata for a credential",
		"/vault revoke <ext:id|all> Disable external source grants",
		"/vault forget <id|all>     Revoke temporary credentials",
		"/vault add <id> [flags]    Save a credential via a masked TUI prompt",
		"/vault remove <id>         Remove a credential from vault",
		"/vault trust [id|--all]    Trust persistent environment bindings",
		"/vault untrust [id|--all]  Require vault_exec prompts again",
		"/vault path                Show config and vault file locations",
		"/vault help                This message",
	].join("\n");

	ctx.ui.notify(help, "info");
}
