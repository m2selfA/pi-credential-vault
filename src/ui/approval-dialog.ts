import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { VaultController } from "../config/controller.js";
import { withUpdatedMetadata } from "../entries.js";
import type { CredentialExecPolicy, ExecApprovalMode } from "../types.js";

export function needsApproval(mode: ExecApprovalMode, policy: CredentialExecPolicy | undefined,
	session: boolean, trusted: boolean): boolean {
	if (mode === "always" || policy === "ask") return true;
	return !(session || trusted || policy === "auto" || mode === "auto");
}

export function requireTerminal(ctx: ExtensionContext): void {
	if (!ctx.hasUI || ctx.mode !== "tui") {
		throw new Error("Vault requires interactive terminal approval. No operation performed.");
	}
}

// No terminal escape sequences or bidirectional controls in user decisions.
export function displayText(value: string): string {
	return value.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, c => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

const ONCE = "Allow once";
const SESSION = "Allow for this session";
const ALWAYS = "Always allow (remember permanently)";

export async function approveExecution(ctx: ExtensionContext, request: {
	controller: VaultController;
	ids: string[];
	sessionApprovedExecIds: Set<string>;
	lines: string[];
	onceOnly: boolean;
	signal?: AbortSignal;
	onMutation?: () => Promise<void> | void;
}): Promise<void> {
	const { controller, ids, lines, onceOnly, signal } = request;
	requireTerminal(ctx);
	signal?.throwIfAborted();
	const choices = onceOnly ? ["Deny", ONCE] : ["Deny", ONCE, SESSION, ALWAYS];
	const title = ["Vault Exec — allow credential injection?", ...lines.map(displayText)].join("\n");
	const choice = await ctx.ui.select(title, choices, { signal });
	signal?.throwIfAborted();
	if (choice === ONCE) return;
	if (!onceOnly && choice === SESSION) {
		for (const id of ids) request.sessionApprovedExecIds.add(id);
		return;
	}
	if (!onceOnly && choice === ALWAYS) {
		// Keep a single source of persistent trust; /vault untrust must undo it.
		const backend = controller.getBackend();
		for (const id of ids) {
			const entry = await backend.get(id);
			if (entry?.execPolicy === "ask") {
				await backend.set(id, withUpdatedMetadata(entry, { execPolicy: null }));
			}
		}
		controller.trustExecCredentials(ids);
		await request.onMutation?.();
		return;
	}
	throw new Error("Command cancelled by user.");
}
