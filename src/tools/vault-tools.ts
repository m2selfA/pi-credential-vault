/**
 * LLM-callable tools registered by pi-credential-vault.
 *
 * - vault_list: Discover stored credentials, descriptions, usage hints, and associated models (no secrets returned).
 * - vault_describe: Attach or update human/LLM-readable descriptions, usage hints, tags, or envVar names for credentials.
 * - vault_exec: Execute a command with selected vault credential(s) injected into process env and redacted from output.
 * - vault_use_provider: Switch Pi's active model/provider based on vault-backed credentials.
 */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { VaultController } from "../config/controller.js";
import { withUpdatedMetadata } from "../entries.js";
import {
	defaultEnvVarForCredential,
	extractSecretValues,
	getPrimarySecretValue,
	listCredentialSummaries,
	redactSecrets,
} from "../services/vault-service.js";
import { execCommandWithEnv, getShellInvocation } from "../utils/shell.js";

const VaultListParams = Type.Object({
	query: Type.Optional(
		Type.String({
			description:
				"Optional keyword to search credential IDs, descriptions, usage hints, tags, env vars, or model IDs.",
		}),
	),
	kind: Type.Optional(
		Type.Unsafe<"all" | "provider" | "secret">({
			type: "string",
			enum: ["all", "provider", "secret"],
			description:
				'Filter by credential kind: "provider" (LLM APIs), "secret" (CLI/service tokens), or "all".',
		}),
	),
	tag: Type.Optional(
		Type.String({
			description: "Optional exact tag filter (case-insensitive).",
		}),
	),
});

const VaultDescribeParams = Type.Object({
	id: Type.String({
		minLength: 1,
		description: "Stored credential ID (e.g. 'anthropic', 'github-work').",
	}),
	description: Type.Optional(
		Type.String({
			description:
				"Clear description of what this credential is (account, scope, environment, quota/tier).",
		}),
	),
	usageHint: Type.Optional(
		Type.String({
			description:
				"Specific rule telling Pi when to choose this credential vs others (e.g. 'Use for acme-corp git repos').",
		}),
	),
	tags: Type.Optional(
		Type.Array(Type.String(), {
			description: "Categorization tags such as ['work', 'github', 'prod'].",
		}),
	),
	envVar: Type.Optional(
		Type.String({
			description:
				"For type='secret' entries, the default environment variable name (e.g. 'GITHUB_TOKEN').",
		}),
	),
	execPolicy: Type.Optional(
		Type.Unsafe<"ask" | "auto">({
			type: "string",
			enum: ["ask", "auto"],
			description:
				'Per-credential vault_exec approval policy ("ask" to always prompt, "auto" to allow without prompting).',
		}),
	),
});

const VaultExecBindingSchema = Type.Object({
	id: Type.String({
		minLength: 1,
		description: "Credential ID in the vault.",
	}),
	envVar: Type.Optional(
		Type.String({
			description:
				"Environment variable name to bind (defaults to entry.envVar or PI_VAULT_<ID>).",
		}),
	),
});

const VaultExecParams = Type.Object({
	command: Type.String({
		minLength: 1,
		description: "Shell command to execute with credential(s) injected as env vars.",
	}),
	credentials: Type.Array(VaultExecBindingSchema, {
		minItems: 1,
		description:
			"Credential IDs (and optional target envVar overrides) to inject into the command environment.",
	}),
	cwd: Type.Optional(
		Type.String({
			description: "Optional working directory (defaults to current session cwd).",
		}),
	),
	timeoutMs: Type.Optional(
		Type.Number({
			minimum: 1000,
			maximum: 300000,
			description: "Execution timeout in milliseconds (default 30000).",
		}),
	),
});

const VaultUseProviderParams = Type.Object({
	provider: Type.String({
		minLength: 1,
		description: "Provider ID whose credential should back subsequent model turns.",
	}),
	modelId: Type.Optional(
		Type.String({
			description:
				"Optional model ID on that provider (defaults to the first available model on that provider).",
		}),
	),
});

const CredentialSummaryOutputSchema = Type.Object({
	id: Type.String(),
	type: Type.String(),
	kind: Type.String(),
	description: Type.Optional(Type.String()),
	usageHint: Type.Optional(Type.String()),
	envVar: Type.Optional(Type.String()),
	tags: Type.Optional(Type.Array(Type.String())),
	execPolicy: Type.Optional(Type.String()),
	execTrusted: Type.Optional(Type.Boolean()),
	models: Type.Optional(Type.Array(Type.String())),
	updatedAt: Type.Optional(Type.String()),
});

const VaultListOutputSchema = Type.Object({
	backend: Type.String(),
	available: Type.Boolean(),
	credentials: Type.Array(CredentialSummaryOutputSchema),
});

const VaultDescribeOutputSchema = Type.Object({
	updated: Type.Boolean(),
	credential: CredentialSummaryOutputSchema,
});

const VaultExecOutputSchema = Type.Object({
	exitCode: Type.Union([Type.Number(), Type.Null()]),
	injectedVars: Type.Array(Type.String()),
	stdout: Type.String(),
	stderr: Type.String(),
	killed: Type.Boolean(),
});

const VaultUseProviderOutputSchema = Type.Object({
	switched: Type.Boolean(),
	provider: Type.String(),
	modelId: Type.String(),
});

async function ensureBackendReady(controller: VaultController): Promise<void> {
	const status = await controller.getBackendStatus();
	if (!status.available) {
		throw new Error(
			`Credential vault backend "${controller.getConfig().backend}" is unavailable: ${status.error ?? "unknown error"}. Run /vault verify or /vault setup.`,
		);
	}
}

export interface VaultToolsOptions {
	onCredentialMutated?: () => Promise<void>;
	/** Session-level allowlist for vault_exec (cleared on session reset/reload). */
	sessionApprovedExecIds?: Set<string>;
}

const CHOICE_ALLOW_ONCE = "Allow once";
const CHOICE_ALLOW_SESSION = "Allow for this session";
const CHOICE_ALLOW_ALWAYS = "Always allow (remember permanently)";
const CHOICE_DENY = "Deny";

export function registerVaultTools(
	pi: ExtensionAPI,
	controller: VaultController,
	optionsOrCallback?: VaultToolsOptions | (() => Promise<void>),
): void {
	const options: VaultToolsOptions =
		typeof optionsOrCallback === "function"
			? { onCredentialMutated: optionsOrCallback }
			: (optionsOrCallback ?? {});
	const sessionApprovedExecIds =
		options.sessionApprovedExecIds ?? new Set<string>();
	pi.registerTool({
		name: "vault_list",
		label: "Vault List",
		description:
			"List stored credentials in Pi Credential Vault along with their non-secret descriptions, usage hints, tags, target env vars, and available LLM models. Never returns secret values.",
		promptSnippet:
			"List vault credentials and their descriptions/usage hints to decide which credential or provider fits the task",
		promptGuidelines: [
			"When multiple credentials or LLM providers could apply, check their descriptions and usage hints (via the vault prompt section or vault_list) before choosing one or executing commands.",
			"Never ask the user to paste secrets into chat if a suitable credential already exists in the vault; inspect vault_list first.",
		],
		parameters: VaultListParams,
		outputSchema: VaultListOutputSchema,
		annotations: {
			readOnlyHint: true,
			openWorldHint: false,
		},
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const status = await controller.getBackendStatus();
			if (!status.available) {
				const payload = {
					backend: controller.getConfig().backend,
					available: false,
					credentials: [],
				};
				return {
					content: [
						{
							type: "text",
							text: `Vault backend "${payload.backend}" is unavailable: ${status.error ?? "unknown error"}.`,
						},
					],
					structuredContent: payload,
					details: payload,
					isError: true,
				};
			}

			const summaries = await listCredentialSummaries(controller.getBackend(), {
				modelRegistry: ctx.modelRegistry,
				isProviderManaged: (id) => controller.isProviderManaged(id),
				isExecTrusted: (id) => controller.isExecCredentialTrusted(id),
				query: params.query,
				kind: params.kind,
				tag: params.tag,
			});

			const payload = {
				backend: controller.getConfig().backend,
				available: true,
				credentials: summaries.map((s) => ({
					id: s.id,
					type: s.type,
					kind: s.kind,
					...(s.description !== undefined ? { description: s.description } : {}),
					...(s.usageHint !== undefined ? { usageHint: s.usageHint } : {}),
					...(s.envVar !== undefined ? { envVar: s.envVar } : {}),
					...(s.tags !== undefined ? { tags: [...s.tags] } : {}),
					...(s.execPolicy !== undefined ? { execPolicy: s.execPolicy } : {}),
					...(s.execTrusted !== undefined ? { execTrusted: s.execTrusted } : {}),
					...(s.models !== undefined ? { models: [...s.models] } : {}),
					...(s.updatedAt !== undefined ? { updatedAt: s.updatedAt } : {}),
				})),
			};

			if (summaries.length === 0) {
				return {
					content: [
						{
							type: "text",
							text: `No matching credentials found in vault (${payload.backend}).`,
						},
					],
					structuredContent: payload,
					details: payload,
				};
			}

			const lines = summaries.map((s) => {
				const meta: string[] = [s.type, s.kind];
				if (s.envVar) meta.push(`env:${s.envVar}`);
				if (s.tags?.length) meta.push(`tags:${s.tags.join(",")}`);
				if (s.models?.length) {
					const preview = s.models.slice(0, 5).join(", ");
					const more = s.models.length > 5 ? ` (+${s.models.length - 5} more)` : "";
					meta.push(`models:${preview}${more}`);
				}
				const desc = s.description ?? "(no description)";
				const hint = s.usageHint ? ` | Use when: ${s.usageHint}` : "";
				return `- ${s.id} [${meta.join(", ")}]: ${desc}${hint}`;
			});

			return {
				content: [{ type: "text", text: lines.join("\n") }],
				structuredContent: payload,
				details: payload,
			};
		},
	});

	pi.registerTool({
		name: "vault_describe",
		label: "Vault Describe",
		description:
			"Set or update the human- and LLM-readable description, usageHint (when to use it), tags, or default envVar for an existing credential in Pi Credential Vault without exposing or changing the secret value.",
		promptSnippet:
			"Attach or update a credential's description, usageHint, tags, or envVar in the vault",
		parameters: VaultDescribeParams,
		outputSchema: VaultDescribeOutputSchema,
		annotations: {
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			await ensureBackendReady(controller);
			const backend = controller.getBackend();
			const existing = await backend.get(params.id);
			if (!existing) {
				throw new Error(
					`Credential "${params.id}" not found in vault. Add it first with /vault add ${params.id} or /login.`,
				);
			}

			const updated = withUpdatedMetadata(existing, {
				description: params.description,
				usageHint: params.usageHint,
				tags: params.tags,
				envVar: params.envVar,
				execPolicy: params.execPolicy,
			});

			await backend.set(params.id, updated);
			await options.onCredentialMutated?.();

			const summaryList = await listCredentialSummaries(backend, {
				modelRegistry: ctx.modelRegistry,
			});
			const summary = summaryList.find((item) => item.id === params.id) ?? {
				id: params.id,
				type: updated.type,
				kind: updated.type === "secret" ? "secret" : "provider",
				description: updated.description,
				usageHint: updated.usageHint,
				tags: updated.tags,
				updatedAt: updated.updatedAt,
			};

			const payload = {
				updated: true,
				credential: {
					id: summary.id,
					type: summary.type,
					kind: summary.kind,
					...(summary.description !== undefined
						? { description: summary.description }
						: {}),
					...(summary.usageHint !== undefined
						? { usageHint: summary.usageHint }
						: {}),
					...(summary.envVar !== undefined ? { envVar: summary.envVar } : {}),
					...(summary.tags !== undefined ? { tags: [...summary.tags] } : {}),
					...(summary.execPolicy !== undefined
						? { execPolicy: summary.execPolicy }
						: {}),
					...(summary.updatedAt !== undefined
						? { updatedAt: summary.updatedAt }
						: {}),
				},
			};

			return {
				content: [
					{
						type: "text",
						text: `Updated metadata for "${params.id}": ${summary.description ?? "(no description)"}${summary.usageHint ? ` | Use when: ${summary.usageHint}` : ""}`,
					},
				],
				structuredContent: payload,
				details: payload,
			};
		},
	});

	pi.registerTool({
		name: "vault_exec",
		label: "Vault Exec",
		description:
			"Run a shell command with selected credential(s) from Pi Credential Vault injected as environment variables. Secret values stay out of the conversation and are automatically redacted from stdout/stderr.",
		promptSnippet:
			"Execute a shell command with specific vault credentials injected into environment variables",
		promptGuidelines: [
			"Use vault_exec instead of plain bash/powershell whenever a command needs a secret stored in the vault, matching the credential's description/usageHint to pick the right entry.",
		],
		parameters: VaultExecParams,
		outputSchema: VaultExecOutputSchema,
		annotations: {
			readOnlyHint: false,
			destructiveHint: true,
			openWorldHint: true,
		},
		async execute(_toolCallId, params, signal, _onUpdate, ctx: ExtensionContext) {
			await ensureBackendReady(controller);
			const backend = controller.getBackend();

			const config = controller.getConfig();
			const execApproval = config.execApproval ?? "ask";
			const injectedEnv: Record<string, string> = {};
			const injectedVars: string[] = [];
			const secretsToRedact: Array<{ id: string; value: string }> = [];
			const summaryLines: string[] = [];
			const credIdsNeedingPrompt: string[] = [];
			const requestedIds: string[] = [];

			for (const binding of params.credentials) {
				const entry = await backend.get(binding.id);
				if (!entry) {
					throw new Error(
						`Credential "${binding.id}" not found in vault.`,
					);
				}

				const targetVar =
					binding.envVar?.trim() || defaultEnvVarForCredential(binding.id, entry);
				if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(targetVar)) {
					throw new Error(`Invalid environment variable name: "${targetVar}"`);
				}

				const primary = getPrimarySecretValue(entry);
				injectedEnv[targetVar] = primary;
				if (entry.type === "api_key" && entry.env) {
					for (const [k, v] of Object.entries(entry.env)) {
						injectedEnv[k] = v;
					}
				}
				injectedVars.push(targetVar);
				requestedIds.push(binding.id);

				for (const secretVal of extractSecretValues(entry)) {
					secretsToRedact.push({ id: binding.id, value: secretVal });
				}

				summaryLines.push(
					`  ${binding.id} -> ${targetVar}${entry.description ? ` (${entry.description})` : ""}`,
				);

				const needsPrompt = (() => {
					if (execApproval === "always") return true;
					if (sessionApprovedExecIds.has(binding.id)) return false;
					if (entry.execPolicy === "ask") return true;
					if (entry.execPolicy === "auto") return false;
					if (execApproval === "auto") return false;
					if (controller.isExecCredentialTrusted(binding.id)) return false;
					return true;
				})();

				if (needsPrompt) {
					credIdsNeedingPrompt.push(binding.id);
				}
			}

			if (ctx.hasUI && credIdsNeedingPrompt.length > 0) {
				const uniqueIds = [...new Set(credIdsNeedingPrompt)];
				const header = [
					"Vault Exec — allow credential injection?",
					...summaryLines,
					`Command: ${params.command}`,
				].join(" | ");

				const choices =
					execApproval === "always"
						? [CHOICE_ALLOW_ONCE, CHOICE_DENY]
						: [
								CHOICE_ALLOW_ONCE,
								CHOICE_ALLOW_SESSION,
								CHOICE_ALLOW_ALWAYS,
								CHOICE_DENY,
							];
				const choice = await ctx.ui.select(header, choices);

				if (choice === CHOICE_ALLOW_SESSION) {
					for (const id of uniqueIds) {
						sessionApprovedExecIds.add(id);
					}
				} else if (choice === CHOICE_ALLOW_ALWAYS) {
					// If an entry explicitly had execPolicy: "ask", lift it to "auto" too,
					// and add all prompted credentials to trustedExecCredentials.
					for (const id of uniqueIds) {
						const entry = await backend.get(id);
						if (entry?.execPolicy === "ask") {
							await backend.set(
								id,
								withUpdatedMetadata(entry, { execPolicy: "auto" }),
							);
						}
					}
					controller.trustExecCredentials(uniqueIds);
					await options.onCredentialMutated?.();
				} else if (choice !== CHOICE_ALLOW_ONCE) {
					throw new Error("Command cancelled by user.");
				}
			}

			const { shell, args } = getShellInvocation(params.command);
			const result = await execCommandWithEnv(shell, args, {
				cwd: params.cwd ?? ctx.cwd,
				env: injectedEnv,
				signal,
				timeoutMs: params.timeoutMs ?? 30_000,
			});

			const redactedStdout = redactSecrets(result.stdout, secretsToRedact);
			const redactedStderr = redactSecrets(result.stderr, secretsToRedact);

			const payload = {
				exitCode: result.code,
				injectedVars,
				stdout: redactedStdout,
				stderr: redactedStderr,
				killed: result.killed,
			};

			const textParts: string[] = [];
			if (redactedStdout) textParts.push(redactedStdout);
			if (redactedStderr) textParts.push(`[stderr]\n${redactedStderr}`);
			if (textParts.length === 0) {
				textParts.push(`Exited with code ${result.code ?? "null"}`);
			}

			const isError = result.killed || (result.code !== null && result.code !== 0);
			return {
				content: [{ type: "text", text: textParts.join("\n") }],
				structuredContent: payload,
				details: payload,
				...(isError ? { isError: true } : {}),
			};
		},
	});

	pi.registerTool({
		name: "vault_use_provider",
		label: "Vault Use Provider",
		description:
			"Switch Pi's active LLM model to one backed by a stored provider credential in the vault (chosen according to the credential's description and usageHint).",
		promptSnippet:
			"Switch Pi's active provider/model to match the most appropriate credential in the vault",
		parameters: VaultUseProviderParams,
		outputSchema: VaultUseProviderOutputSchema,
		annotations: {
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		},
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const available = ctx.modelRegistry
				.getAvailable()
				.filter((m) => m.provider === params.provider);

			const fallbackAll = ctx.modelRegistry
				.getAll()
				.filter((m) => m.provider === params.provider);

			const pool = available.length > 0 ? available : fallbackAll;
			if (pool.length === 0) {
				throw new Error(
					`No models registered for provider "${params.provider}". Check vault_list or /model.`,
				);
			}

			const target = params.modelId
				? pool.find((m) => m.id === params.modelId)
				: pool[0];

			if (!target) {
				throw new Error(
					`Model "${params.modelId}" not found for provider "${params.provider}". Available: ${pool.map((m) => m.id).slice(0, 10).join(", ")}`,
				);
			}

			const ok = await pi.setModel(target);
			if (!ok) {
				throw new Error(
					`Failed to switch to ${target.provider}/${target.id}: provider does not have configured authentication.`,
				);
			}

			const payload = {
				switched: true,
				provider: target.provider,
				modelId: target.id,
			};

			return {
				content: [
					{
						type: "text",
						text: `Switched active model to ${target.provider}/${target.id}.`,
					},
				],
				structuredContent: payload,
				details: payload,
			};
		},
	});
}
