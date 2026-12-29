import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { VaultController } from "../config/controller.js";
import { VALID_ID, type EphemeralStore } from "../security/ephemeral-store.js";
import { defaultEnvVarForCredential } from "../services/vault-service.js";
import { askMasked } from "../ui/secret-dialog.js";
import { requireTerminal, vaultSignal } from "../ui/approval-dialog.js";

const Id = Type.String({pattern:VALID_ID.source});
const Env = Type.String({pattern:"^[A-Za-z_][A-Za-z0-9_]*$",maxLength:128});
export function registerTemporaryTools(pi: ExtensionAPI, controller: VaultController, store: EphemeralStore): void {
	pi.registerTool({
		name:"vault_ask",label:"Vault: masked credential request",
		description:"Request temporary named secrets via a local, masked terminal dialog. No secret value may be supplied as an argument.",
		promptGuidelines:["If vault_list does not contain a suitable credential, call vault_ask. Never request secrets in chat. Use the returned tmp: ID with vault_exec. Respect cancellation."],
		parameters:Type.Object({items:Type.Array(Type.Object({id:Id,envVar:Type.Optional(Env),description:Type.Optional(Type.String({maxLength:160}))},{additionalProperties:false}),{minItems:1,maxItems:8}),reason:Type.Optional(Type.String({maxLength:240}))},{additionalProperties:false}),
		outputSchema:Type.Object({provided:Type.Array(Type.Object({id:Type.String(),envVar:Type.String(),expiresAt:Type.Number()})),skipped:Type.Array(Type.String()),cancelled:Type.Boolean()}),
		async execute(_id,params,signal,_update,ctx) {
			requireTerminal(ctx);
			signal = vaultSignal(controller,ctx,signal);
			const request = JSON.stringify(params);
			const config = controller.getConfig();
			const items = params.items.map(item => ({...item}));
			if (new Set(items.map(i => i.id)).size !== items.length || items.some(i => !VALID_ID.test(i.id) || store.get(i.id))) {
				throw new Error("Invalid or already active temporary credential. Use a distinct ID.");
			}
			const minutes = config.ephemeralLifetimeMinutes ?? 15;
			const values = await askMasked(controller,ctx,items.map(i => `${i.id}${i.description ? ` (${i.description})` : ""}`),
				`Temporary • ${minutes} min • encrypted session • ${params.reason ?? "Agent request"}`,signal);
			const provided: Array<{id:string;envVar:string;expiresAt:number}> = [];
			const skipped: string[] = [];
			const cancelled = !values || !!signal?.aborted;
			if (cancelled) values?.fill("");
			if (values && !cancelled) {
				const expiresAt = Date.now()+minutes*60000;
				try {
					if (request !== JSON.stringify(params) || config !== controller.getConfig()) throw new Error("Credential request changed during input.");
					controller.assertSettingsCurrent();
					for (const [n,item] of items.entries()) {
						signal?.throwIfAborted();
						const value = values[n];
						if (!value) { skipped.push(item.id); continue; }
						const entry = {type:"secret" as const,value,envVar:item.envVar,description:item.description,execPolicy:"ask" as const};
						store.put(item.id,entry,expiresAt);
						provided.push({id:`tmp:${item.id}`,envVar:defaultEnvVarForCredential(item.id,entry),expiresAt});
					}
				} catch (error) {
					for (const item of provided) store.forget(item.id.slice(4));
					throw error;
				} finally { values.fill(""); }
			}
			const result = {provided,skipped,cancelled};
			return {content:[{type:"text",text:JSON.stringify(result)}],details:result,structuredContent:result};
		},
	});
	pi.registerTool({
		name:"vault_forget",label:"Vault: forget temporary credentials",
		description:"Revoke only temporary tmp: references, including their recovery keys. Never removes stored credentials.",
		parameters:Type.Object({ids:Type.Array(Type.String({minLength:1}),{minItems:1,maxItems:64})}),
		outputSchema:Type.Object({forgotten:Type.Array(Type.String())}),
		async execute(_id,{ids}) {
			const forgotten = ids.filter(id => store.forget(id.replace(/^tmp:/,"")));
			return {content:[{type:"text",text:`Revoked ${forgotten.length} temporary credential(s).`}],details:{forgotten},structuredContent:{forgotten}};
		},
	});
}
