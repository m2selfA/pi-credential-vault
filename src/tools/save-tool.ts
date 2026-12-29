import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { VaultController } from "../config/controller.js";
import { VALID_ID, type EphemeralStore } from "../security/ephemeral-store.js";
import { displayText, requireTerminal, selectVault, vaultSignal } from "../ui/approval-dialog.js";

export function registerSaveTool(pi: ExtensionAPI, controller: VaultController, store: EphemeralStore,
	onSaved: (ctx:ExtensionContext) => Promise<void>): void {
	pi.registerTool({
		name:"vault_save", label:"Vault: persist a temporary credential",
		description:"Propose saving a tmp: ID in age/keychain. Requires explicit terminal approval, never overwrites. Do not supply values.",
		parameters:Type.Object({
			id:Type.String({pattern:"^tmp:[a-zA-Z0-9_][a-zA-Z0-9_@.-]{0,95}$"}),
			as:Type.Optional(Type.String({pattern:VALID_ID.source})),
			description:Type.Optional(Type.String({maxLength:200})),usageHint:Type.Optional(Type.String({maxLength:300})),
			tags:Type.Optional(Type.Array(Type.String({maxLength:48}),{maxItems:16})),
			envVar:Type.Optional(Type.String({pattern:"^[A-Za-z_][A-Za-z0-9_]*$",maxLength:128})),
		},{additionalProperties:false}),
		outputSchema:Type.Object({saved:Type.Boolean(),id:Type.String(),backend:Type.String()}),
		async execute(_call,params,signal,_update,ctx) {
			requireTerminal(ctx);
			signal = vaultSignal(controller,ctx,signal);
			signal?.throwIfAborted();
			const request = JSON.stringify(params);
			const proposal = structuredClone(params);
			const source = proposal.id.slice(4), id = proposal.as ?? source;
			const held = store.get(source);
			if (!params.id.startsWith("tmp:") || !held) throw new Error("Temporary credential expired or unavailable.");
			if (!VALID_ID.test(id) || id.startsWith("__") || id in Object.prototype) throw new Error("Invalid or reserved destination.");
			const backend = controller.getBackend();
			if (!["age","keychain"].includes(backend.name) || !backend.createIfAbsent || !(await backend.check()).available) {
				throw new Error("An available age or keychain backend is required.");
			}
			if (await backend.get(id)) throw new Error("Credential exists; refusing overwrite.");
			const metadata = {description:proposal.description ?? held.entry.description,usageHint:proposal.usageHint,
				envVar:proposal.envVar ?? held.entry.envVar,tags:proposal.tags,execPolicy:"ask" as const};
			const title = `Save ${proposal.id} permanently to ${backend.name} as ${id}?\nMetadata is visible to the model.\n${displayText(JSON.stringify(metadata))}`;
			if (await selectVault(controller,ctx,title,["Deny","Save credential"],signal) !== "Save credential") throw new Error("Save denied.");
			signal?.throwIfAborted();
			if (request !== JSON.stringify(params) || store.get(source)?.keyId !== held.keyId || backend !== controller.getBackend()) {
				throw new Error("Save request, credential or backend changed.");
			}
			let created: boolean;
			try { created = await backend.createIfAbsent(id,{...held.entry,...metadata}); }
			catch { throw new Error("Save could not be verified. Inspect the vault before retrying. Temporary key retained."); }
			if (!created) throw new Error("Credential exists; refusing overwrite.");
			try { if (store.get(source)?.keyId === held.keyId) store.forget(source); }
			catch { throw new Error("Persistent save verified, but temporary revocation failed. Use /vault forget."); }
			try { await onSaved(ctx); } catch { ctx.ui.notify("Saved; vault status refresh failed.","warning"); }
			const result = {saved:true,id,backend:backend.name};
			return {content:[{type:"text",text:`Saved ${id} to ${backend.name}.`}],details:result,structuredContent:result};
		},
	});
}
