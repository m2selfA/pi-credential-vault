import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { ExternalGrants } from "../tools/external-tools.js";
import type { VaultController } from "../config/controller.js";
import { resolveCredential, type Resolution } from "../services/credential-resolver.js";
import { getPrimarySecretValue } from "../services/vault-service.js";
import { displayText, requireTerminal, selectVault, vaultSignal } from "../ui/approval-dialog.js";
import type { EphemeralStore } from "./ephemeral-store.js";
import { redactions } from "./redaction-registry.js";

// No shell interpolation, code execution, file editing, or forwarding to a
// general-purpose router. Allowlisting a tool trusts its code and downstream.
const FORBIDDEN = /^(?:vault_|ssh_|mcp$)|(?:^|[_.-])(?:bash|powershell|pwsh|cmd|shell|exec|codemode|eval|write|edit|subagent|run)(?:$|[_.-])/i;
const MARKER = "{{vault:";
function template(text: string, resolve: (id:string) => string): string {
	let offset = 0, result = "";
	for (;;) {
		const start = text.indexOf(MARKER,offset);
		if (start === -1) return result + text.slice(offset);
		const escaped = start > offset && text[start - 1] === "\\";
		const end = text.indexOf("}}",start+MARKER.length);
		if (end < 0) throw new Error("Unclosed reference");
		const id = text.slice(start+MARKER.length,end);
		if (!/^[A-Za-z0-9_][A-Za-z0-9_@.:-]{0,150}$/.test(id)) throw new Error("Invalid reference");
		result += text.slice(offset,escaped ? start-1 : start);
		result += escaped ? text.slice(start,end+2) : resolve(id);
		offset = end+2;
	}
}

// Work on a copy. A rejected or partially resolved request must not modify
// even one argument. Values inserted in the final pass are never parsed again.
function transform(data: unknown, lookup: (id:string) => string, depth = 0): unknown {
	if (depth > 48) throw new Error("Input too deep");
	if (typeof data === "string") return template(data,lookup);
	if (Array.isArray(data)) return data.map(v => transform(v,lookup,depth+1));
	if (!data || typeof data !== "object") return data;
	return Object.fromEntries(Object.entries(data).map(([key,val]) => {
		if (key.includes(MARKER) || key === "__proto__") throw new Error("Unsupported reference position");
		return [key,transform(val,lookup,depth+1)];
	}));
}

export function installReferenceHook(pi: ExtensionAPI,controller: VaultController,temporary: EphemeralStore,grants: ExternalGrants,
	beforeCall?: (event:import("@earendil-works/pi-coding-agent").ToolCallEvent)=>{block:boolean;reason:string}|undefined): void {
	pi.on("tool_call",async (event,ctx) => {
		const blocked = beforeCall?.(event);
		if (blocked) return blocked;
		try {
			const input = event.input, original = JSON.stringify(input);
			if (!original.includes(MARKER)) return;
			const ids = new Set<string>();
			const unescaped = transform(input,id => { ids.add(id); return `{{vault:${id}}}`; });
			if (!ids.size) { Object.assign(input,unescaped); return; }
			const cfg = controller.getConfig();
			if (!cfg.enablePlaceholderSubstitution || !cfg.referenceTools?.includes(event.toolName) || FORBIDDEN.test(event.toolName)) {
				return {block:true,reason:"Vault references require an explicitly permitted non-shell tool. Use vault_exec for commands."};
			}
			if (ids.size > 16 || original.length > 4096) throw new Error("Approval too large");
			requireTerminal(ctx);
			const signal = vaultSignal(controller,ctx);
			signal.throwIfAborted();
			const plans = new Map<string,Resolution>();
			for (const id of ids) plans.set(id,await resolveCredential(controller,temporary,id,grants,ctx,signal));
			const title = [`Send secrets to ${event.toolName} once?`, `IDs: ${[...ids].join(", ")}`,
				...Array.from(plans,([id,plan]) => `${id} ${plan.description ?? ""}`),
				"This tool and later extensions can read these values.",redactions.text(original)].map(displayText).join("\n");
			if (await selectVault(controller,ctx,title,["Deny","Allow once"],signal) !== "Allow once") {
				return {block:true,reason:"Vault reference request denied."};
			}
			const values = new Map<string,string>();
			for (const [id,plan] of plans) {
				signal.throwIfAborted();
				const secret = getPrimarySecretValue(await plan.read());
				if (!secret) throw new Error("Empty credential");
				redactions.register(secret);
				values.set(id,secret);
			}
			for (const plan of plans.values()) plan.check();
			signal.throwIfAborted();
			controller.assertSettingsCurrent();
			if (JSON.stringify(input) !== original || cfg !== controller.getConfig()) throw new Error("Input or policy changed");
			Object.assign(input,transform(input,id => values.get(id)!));
		} catch {
			return {block:true,reason:"Invalid, expired or unavailable vault reference, or terminal approval unavailable. Use \\{{vault:ID}} for literal text."};
		}
	});
}
