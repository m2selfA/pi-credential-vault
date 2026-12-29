/**
 * LLM-callable tools registered by pi-credential-vault.
 *
 * - vault_list: Discover stored credentials, descriptions, usage hints, and associated models (no secrets returned).
 * - vault_describe: Attach or update human/LLM-readable descriptions, usage hints, tags, or envVar names for credentials.
 * - vault_exec: Execute a command with selected vault credential(s) injected into process env and redacted from output.
 * - vault_use_provider: Switch Pi's active model/provider based on vault-backed credentials.
 */
import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { ExternalGrants } from "./external-tools.js";
import type { EphemeralStore } from "../security/ephemeral-store.js";
import { resolveCredential } from "../services/credential-resolver.js";
import { redactions } from "../security/redaction-registry.js";
import { approveExecution, needsApproval, vaultSignal } from "../ui/approval-dialog.js";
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
	source: Type.Optional(Type.Union([Type.Literal("all"),Type.Literal("vault"),Type.Literal("ephemeral"),Type.Literal("external")])),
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
				'Per-credential vault_exec approval policy ("ask" to require confirmation; only users may enable automatic execution via /vault).',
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
},{additionalProperties:false});

const VaultExecParams = Type.Object({
	command: Type.String({
		minLength: 1,
		description: "Shell command to execute with credential(s) injected as env vars.",
	}),
	credentials: Type.Optional(Type.Array(VaultExecBindingSchema, {maxItems:32})),
	stdinCredential: Type.Optional(Type.String({minLength:1,description:"Credential ID for stdin only, exact UTF-8 then EOF. Never a password literal."})),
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
},{additionalProperties:false});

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
	source: Type.Optional(Type.String()),
	locator: Type.Optional(Type.String()),
	granted: Type.Optional(Type.Boolean()),
	expiresAt: Type.Optional(Type.Number()),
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
	available: Type.Union([Type.Boolean(), Type.Null()], {
		description: "Persistent backend availability, or null if this source does not check it.",
	}),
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
	temporary: EphemeralStore;
	grants: ExternalGrants;
	onCredentialMutated?: () => Promise<void>;
	/** Session-level allowlist for vault_exec (cleared on session reset/reload). */
	sessionApprovedExecIds?: Set<string>;
}

export function registerVaultTools(
	pi: ExtensionAPI,
	controller: VaultController,
	options: VaultToolsOptions,
): void {
	const sessionApprovedExecIds =
		options.sessionApprovedExecIds ?? new Set<string>();
	pi.registerTool({
		name: "vault_list",
		label: "Vault List",
		description:
			"List metadata from the vault, current tmp: entries and configured ext: locators. Use source=all, vault, ephemeral or external. Only all and vault check the persistent backend. Never returns secret values.",
		promptSnippet:
			"List vault credentials and their descriptions/usage hints to decide which credential or provider fits the task",
		promptGuidelines: [
			"When multiple credentials or LLM providers could apply, check their descriptions and usage hints (via the vault prompt section or vault_list) before choosing one or executing commands.",
			"Never request secrets in chat. Inspect vault_list first, use vault_grant for an ext: locator, or request a missing value with vault_ask in the TUI. Respect a refusal.",
		],
		parameters: VaultListParams,
		outputSchema: VaultListOutputSchema,
		annotations: {
			readOnlyHint: true,
			openWorldHint: false,
		},
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			const source = params.source ?? "all";
			// A backend health check can decrypt the age vault or prompt the OS keychain.
			const status = source === "vault" || source === "all" ? await controller.getBackendStatus() : null;
			const stored = !status?.available ? [] : await listCredentialSummaries(controller.getBackend(), {
				modelRegistry: ctx.modelRegistry,
				isProviderManaged: (id) => controller.isProviderManaged(id),
				isExecTrusted: (id) => controller.isExecCredentialTrusted(id),
				query: params.query, kind: params.kind, tag: params.tag,
			});
			const temp = (source !== "ephemeral" && source !== "all") || params.kind === "provider" || params.tag ? [] : options.temporary.list()
				.map(item => ({...item,id:`tmp:${item.id}`,models:undefined,execTrusted:false}))
				.filter(item => [item.id,item.description,item.envVar].join(" ").toLowerCase().includes(params.query?.toLowerCase() ?? ""));
			const external = (source !== "external" && source !== "all") || params.kind === "provider" || params.tag ? [] :
				options.grants.list(ctx.cwd,params.query).map(item => ({...item,models:undefined,usageHint:undefined,tags:undefined,updatedAt:undefined}));
			const summaries = [...stored.map(s => ({...s,source:"vault" as const})),...temp,...external];

			const payload = {
				backend: controller.getConfig().backend,
				available: status?.available ?? null,
				credentials: summaries.map((s) => ({
					source: s.source,
					...("locator" in s ? {locator:s.locator,granted:s.granted} : {}),
					...("expiresAt" in s ? { expiresAt: s.expiresAt } : {}),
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
				const meta: string[] = [s.type, s.kind, s.source];
				if ("locator" in s) meta.push(s.locator,s.granted ? "granted" : "use vault_grant");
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

			if (params.execPolicy !== undefined) {
				if (params.execPolicy !== "ask") {
					throw new Error("Only the user may relax execution policy with /vault trust.");
				}
				sessionApprovedExecIds.delete(params.id);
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
			"Run a command with stored, tmp: or granted ext: IDs via child environment or one UTF-8 stdin value followed by EOF. Not an interactive PTY. Known values are masked in returned output.",
		promptSnippet:
			"Execute with selected credential IDs via child env or exact stdin + EOF",
		promptGuidelines: [
			"Use vault_exec instead of plain bash/powershell for credentials. Match the description and usageHint. Bind an env variable or use stdinCredential for a CLI that reads to EOF; never put values or Vault placeholders in command text.",
		],
		parameters: VaultExecParams,
		outputSchema: VaultExecOutputSchema,
		annotations: {
			readOnlyHint: false,
			destructiveHint: true,
			openWorldHint: true,
		},
		async execute(_toolCallId, params, signal, _onUpdate, ctx: ExtensionContext) {
			signal = vaultSignal(controller,ctx,signal);
			signal.throwIfAborted();
			const policy = controller.getConfig();
			const request = JSON.stringify(params);
			const {command,timeoutMs} = params;
			const checkRequest = () => {
				signal?.throwIfAborted();
				controller.assertSettingsCurrent();
				if (policy !== controller.getConfig() || request !== JSON.stringify(params)) throw new Error("Command or policy changed during approval.");
			};
			checkRequest();
			// The only way to bind stdin is the top-level stdinCredential. Do not
			// accept or spread internal flags from direct extension calls either.
			const bindings: Array<{id:string;envVar?:string;stdin?:boolean}> = (params.credentials ?? []).map(binding => {
				if (Object.keys(binding).some(key => key !== "id" && key !== "envVar")) throw new Error("Unexpected credential binding field.");
				return {id:binding.id,envVar:binding.envVar};
			});
			if (params.stdinCredential) bindings.push({id:params.stdinCredential,stdin:true});
			if (!bindings.length) throw new Error("Provide credentials or stdinCredential.");
			const execApproval = policy.execApproval ?? "ask";
			const injectedEnv: Record<string,string> = Object.create(null);
			const injectedVars: string[] = [];
			const secretsToRedact: Array<{id:string;value:string}> = [];
			const summaryLines: string[] = [];
			const prompts = new Set<string>();
			const cwd = realpathSync(resolve(ctx.cwd, params.cwd ?? "."));
			const external = bindings.some(b => b.id.startsWith("ext:"));
			const checkDirectory = () => {
				if (external && (cwd !== realpathSync(ctx.cwd) || realpathSync(cwd) !== cwd)) {
					throw new Error("External grant does not cover this execution directory.");
				}
			};
			checkDirectory();
			const plans = [];
			const names = new Set<string>();
			let onceOnly = execApproval === "always";
			let stdin: string | undefined;
			for (const binding of bindings) {
				const {id} = binding;
				const plan = await resolveCredential(controller,options.temporary,id,options.grants,ctx,signal);
				const target = binding.stdin ? undefined : binding.envVar?.trim() || plan.envVar;
				const vars = target ? [target,...plan.extraNames] : [];
				for (const name of vars) {
					if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || /^(?:__proto__|constructor|prototype)$/i.test(name)
						|| names.has(name.toUpperCase())) throw new Error("Invalid or duplicate environment binding.");
					names.add(name.toUpperCase());
				}
				plans.push({id,target,plan});
				summaryLines.push(`${id} -> ${target ? vars.join(", ") : "stdin (EOF)"}${plan.description ? ` (${plan.description})` : ""}`);
				if (plan.onceOnly || plan.policy === "ask" || binding.stdin) onceOnly = true;
				if (plan.onceOnly || binding.stdin || needsApproval(execApproval,plan.policy,
					sessionApprovedExecIds.has(id),controller.isExecCredentialTrusted(id))) prompts.add(id);
			}
			checkRequest();
			const approval = prompts.size ? await approveExecution(ctx, {
				controller,onceOnly,signal,
				lines: [...summaryLines,`Directory: ${cwd}`,`Command: ${command}`],
			}) : undefined;
			checkRequest();
			const current = new Map<string,Awaited<ReturnType<typeof plans[number]["plan"]["read"]>>>();
			for (const {id,target,plan} of plans) {
				signal?.throwIfAborted();
				const entry = current.get(id) ?? await plan.read();
				current.set(id,entry);
				const primary = getPrimarySecretValue(entry);
				if (!primary || primary.includes("\0")) throw new Error("Empty or unsupported credential.");
				if (target) {
					injectedEnv[target] = primary;
					injectedVars.push(target);
					if (entry.type === "api_key" && entry.env) Object.assign(injectedEnv,entry.env);
				} else stdin = primary;
				for (const value of extractSecretValues(entry)) {
					redactions.register(value);
					secretsToRedact.push({id,value});
				}
			}
			for (const {plan} of plans) plan.check();
			signal?.throwIfAborted();
			checkDirectory();
			const {shell,args} = getShellInvocation(command);
			checkRequest();
			if (approval === "session") for (const id of prompts) sessionApprovedExecIds.add(id);
			if (approval === "permanent") controller.trustExecCredentials([...prompts]);
			const result = await execCommandWithEnv(shell,args,{
				cwd,env:injectedEnv,stdin,signal,timeoutMs:timeoutMs ?? 30_000,
			});

			if (approval === "permanent") {
				try { await options.onCredentialMutated?.(); }
				catch { ctx.ui.notify("Trust saved; Vault status refresh failed.","warning"); }
			}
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
