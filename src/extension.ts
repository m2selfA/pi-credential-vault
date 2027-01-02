/**
 * Main extension wiring for pi-credential-vault.
 *
 * Lifecycle:
 * 1. Create vault controller (loads config, instantiates backend)
 * 2. Check backend availability and wrap managed providers synchronously before
 *    initial model selection (async factory is awaited by Pi's loader)
 * 3. Reconcile extension/models.json providers on session_start and update status
 * 4. Inject non-secret credential summaries + descriptions on before_agent_start
 *    so Pi knows what credentials exist and when to use each one
 * 5. Register /vault command family and vault_* agent tools
 * 6. Expose VaultExtensionApi via EventBus
 */
import { join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { EphemeralStore, ENTRY_TYPE } from "./security/ephemeral-store.js";
import { installReferenceHook } from "./security/reference-parser.js";
import { registerSaveTool } from "./tools/save-tool.js";
import { ExternalGrants, registerExternalTools } from "./tools/external-tools.js";
import { registerTemporaryTools } from "./tools/temporary-tools.js";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { registerVaultCommand } from "./commands/vault-command.js";
import { resetVaultScope } from "./ui/approval-dialog.js";
import { createVaultController } from "./config/controller.js";
import { formatCredentialPromptSection } from "./entries.js";
import {
	overrideManagedProvidersAtStartup,
	pruneOverriddenProvidersOwnedByOtherProviders,
	reconcileProvidersFromRegistry,
	releaseVaultOwnedProviders,
} from "./providers/override.js";
import { McpAccess } from "./security/mcp-policy.js";
import { installRedactionHooks } from "./security/redaction-hooks.js";
import { redactions } from "./security/redaction-registry.js";
import { extractSecretValues, listCredentialSummaries } from "./services/vault-service.js";
import { registerVaultTools } from "./tools/vault-tools.js";
import type { VaultExtensionApi } from "./types.js";

export default async function vaultExtension(pi: ExtensionAPI): Promise<void> {
	const controller = createVaultController();
	const access = new McpAccess(pi,controller,getAgentDir());
	const beforeCall = installRedactionHooks(pi,access);
	const temporary = new EphemeralStore(join(getAgentDir(),"pi-vault","ephemeral-keys"),
		record => pi.appendEntry(ENTRY_TYPE,record));
	function restoreBranch(ctx: ExtensionContext): void {
		resetVaultScope(controller);
		const records = ctx.sessionManager.getBranch().flatMap(e =>
			e.type === "custom" && e.customType === ENTRY_TYPE ? [e.data] : []);
		try { temporary.restore(records); }
		catch { temporary.close(); ctx.ui.notify("Vault temporary key storage unavailable.","warning"); }
	}
	const overriddenSet = new Set<string>();
	const sessionApprovedExecIds = new Set<string>();
	let lastContext: ExtensionContext | undefined;

	function getOverriddenProviders(): readonly string[] {
		return [...overriddenSet];
	}

	async function refreshStatusAndProviders(
		ctx: ExtensionContext,
		syncRegistry: boolean = false,
	): Promise<void> {
		const config = controller.getConfig();
		const status = await controller.getBackendStatus();
		pruneOverriddenProvidersOwnedByOtherProviders(
			ctx.modelRegistry,
			overriddenSet,
		);
		let registryChanged = false;

		if (config.backend === "passthrough" || !status.available) {
			if (overriddenSet.size > 0) {
				registryChanged = releaseVaultOwnedProviders(
					pi,
					ctx.modelRegistry,
					overriddenSet,
				);
			}
		}

		if (status.available) {
			if (config.backend !== "passthrough") {
				if (overriddenSet.size === 0) {
					const initial = await overrideManagedProvidersAtStartup(pi, controller);
					for (const id of initial) {
						overriddenSet.add(id);
						registryChanged = true;
					}
				}

				const reconciled = await reconcileProvidersFromRegistry(
					pi,
					controller,
					ctx.modelRegistry,
					overriddenSet,
				);
				for (const id of reconciled) {
					overriddenSet.add(id);
					registryChanged = true;
				}
			}

			if (syncRegistry || registryChanged) {
				await ctx.modelRegistry.refresh({ allowNetwork: false });
			}

			const backend = controller.getBackend();
			const stored = await backend.list();
			const entries = await Promise.all(stored.map((id) => backend.get(id)));
			for (const entry of entries) {
				if (entry) for (const value of extractSecretValues(entry)) redactions.register(value);
			}
			const describedCount = entries.filter((entry) =>
				Boolean(entry?.description),
			).length;

			ctx.ui.setStatus(
				"vault",
				`vault: ${config.backend} (${stored.length} creds/${describedCount} desc, ${overriddenSet.size} providers)`,
			);
		} else {
			if (syncRegistry || registryChanged) {
				await ctx.modelRegistry.refresh({ allowNetwork: false });
			}
			ctx.ui.setStatus(
				"vault",
				`vault: ${config.backend} [unavailable]`,
			);
		}
	}

	// -----------------------------------------------------------------------
	// Startup provider overrides (awaited by Pi before initial model selection)
	// -----------------------------------------------------------------------

	const startupStatus = await controller.getBackendStatus();
	if (startupStatus.available) {
		const startupOverridden = await overrideManagedProvidersAtStartup(
			pi,
			controller,
		);
		for (const id of startupOverridden) {
			overriddenSet.add(id);
		}
	}

	// -----------------------------------------------------------------------
	// Commands & Agent Tools
	// -----------------------------------------------------------------------

	const grants = new ExternalGrants(controller);
	registerExternalTools(pi,grants);
	registerVaultCommand(
		pi,
		controller,
		getOverriddenProviders,
		async (ctx) => {
			await refreshStatusAndProviders(ctx, true);
		},
		sessionApprovedExecIds,
		temporary, grants, access,
	);

	installReferenceHook(pi,controller,temporary,grants,beforeCall);
	registerSaveTool(pi,controller,temporary,ctx => refreshStatusAndProviders(ctx));
	registerTemporaryTools(pi, controller, temporary);
	registerVaultTools(pi, controller, {
		temporary, grants,
		sessionApprovedExecIds,
		onCredentialMutated: async () => {
			if (lastContext) {
				await refreshStatusAndProviders(lastContext, true);
			}
		},
	});

	// -----------------------------------------------------------------------
	// Prompt injection (tell Pi which credentials exist & when to use them)
	// -----------------------------------------------------------------------

	pi.on("before_agent_start", async (event, ctx) => {
		const config = controller.getConfig();
		if (config.injectPromptContext === false) {
			delete event.systemPromptOptions.sections.vault_credentials;
			return;
		}

		const status = await controller.getBackendStatus();
		if (!status.available) {
			delete event.systemPromptOptions.sections.vault_credentials;
			return;
		}

		const summaries = await listCredentialSummaries(controller.getBackend(), {
			modelRegistry: ctx.modelRegistry,
			isProviderManaged: (id) => controller.isProviderManaged(id),
		});

		const sectionText = formatCredentialPromptSection(summaries);
		if (sectionText) {
			event.systemPromptOptions.sections.vault_credentials = sectionText;
		} else {
			delete event.systemPromptOptions.sections.vault_credentials;
		}
	});

	// -----------------------------------------------------------------------
	// Session lifecycle
	// -----------------------------------------------------------------------

	pi.on("session_start", async (event, ctx) => {
		sessionApprovedExecIds.clear();
		restoreBranch(ctx);
		lastContext = ctx;
		const status = await controller.getBackendStatus();
		await refreshStatusAndProviders(ctx);

		if (!status.available) {
			ctx.ui.notify(
				`Credential vault backend "${controller.getConfig().backend}" is not available. Using native auth.json fallback. Run /vault verify for details.`,
				"warning",
			);
		}
	});

	// Note: Pi 1.6 fires session_start for startup, reload, new, resume, and fork.

	pi.on("session_tree", (_event,ctx) => { sessionApprovedExecIds.clear(); restoreBranch(ctx); });

	pi.on("session_shutdown", (event) => {
		resetVaultScope(controller);
		temporary.close();
		sessionApprovedExecIds.clear();
		// On /reload, ModelRuntime stays alive while extensions reload. Unregister
		// vault-wrapped providers so the reloaded extension starts cleanly without
		// stale wrappers.
		if (event.reason === "reload") {
			if (lastContext) {
				releaseVaultOwnedProviders(
					pi,
					lastContext.modelRegistry,
					overriddenSet,
				);
			} else {
				overriddenSet.clear();
			}
		}
		lastContext = undefined;
	});

	// -----------------------------------------------------------------------
	// Inter-extension API
	// -----------------------------------------------------------------------

	const api: VaultExtensionApi = {
		getBackend() {
			return controller.getBackend();
		},
		getConfig() {
			return controller.getConfig();
		},
		async listCredentialSummaries() {
			return listCredentialSummaries(controller.getBackend(), {
				modelRegistry: lastContext?.modelRegistry,
				isProviderManaged: (id) => controller.isProviderManaged(id),
			});
		},
	};

	pi.events.on("credential-vault:get-api", (callback: unknown) => {
		if (typeof callback === "function") {
			(callback as (api: VaultExtensionApi) => void)(api);
		}
	});

	pi.events.on("credential-vault:register-backend", (_data: unknown) => {
		if (lastContext) {
			lastContext.ui.notify(
				"Backend plugin registration is not yet supported.",
				"info",
			);
		}
	});
}
