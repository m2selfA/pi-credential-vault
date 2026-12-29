import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { VaultController } from "../config/controller.js";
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

// Pi may wrap ctx.ui separately per tool call. Key exclusivity to the vault
// instance, not the identity of one context or its UI wrapper.
const pending = new WeakSet<VaultController>();
const branches = new WeakMap<VaultController, AbortController>();
export function resetVaultScope(controller: VaultController): void {
	const previous = branches.get(controller);
	branches.set(controller,new AbortController());
	previous?.abort();
}
export function vaultSignal(controller: VaultController, ctx: ExtensionContext, caller?: AbortSignal): AbortSignal {
	if (!branches.has(controller)) resetVaultScope(controller);
	const signals = [branches.get(controller)!.signal,ctx.signal,caller].filter((s): s is AbortSignal => !!s);
	return AbortSignal.any(signals);
}
export async function exclusiveDialog<T>(controller: VaultController, run: () => Promise<T>): Promise<T> {
	if (pending.has(controller)) throw new Error("A vault dialog is already active.");
	pending.add(controller);
	try { return await run(); } finally { pending.delete(controller); }
}
export async function selectVault(controller: VaultController, ctx: ExtensionContext, title: string,
	choices: string[], signal?: AbortSignal): Promise<string | undefined> {
	requireTerminal(ctx);
	signal?.throwIfAborted();
	controller.assertSettingsCurrent();
	const config = controller.getConfig();
	const choice = await exclusiveDialog(controller, () => ctx.ui.select(title,choices,{signal}));
	signal?.throwIfAborted();
	controller.assertSettingsCurrent();
	if (controller.getConfig() !== config) throw new Error("Policy changed during approval.");
	return choice;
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
	lines: string[];
	onceOnly: boolean;
	signal?: AbortSignal;
}): Promise<"once" | "session" | "permanent"> {
	const {controller,lines,onceOnly,signal} = request;
	const choices = onceOnly ? ["Deny",ONCE] : ["Deny",ONCE,SESSION,ALWAYS];
	const title = ["Vault Exec — allow credential injection?",...lines.map(displayText)].join("\n");
	const choice = await selectVault(controller,ctx,title,choices,signal);
	// A choice is not a grant until the caller has revalidated all bindings.
	if (choice === ONCE) return "once";
	if (!onceOnly && choice === SESSION) return "session";
	if (!onceOnly && choice === ALWAYS) return "permanent";
	throw new Error("Command cancelled by user.");
}
