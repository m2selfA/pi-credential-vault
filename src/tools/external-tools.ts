import { realpathSync } from "node:fs";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { VaultController } from "../config/controller.js";
import type { Resolution } from "../services/credential-resolver.js";
import { ExternalSources } from "../services/external-sources.js";
import { displayText, requireTerminal, selectVault, vaultSignal } from "../ui/approval-dialog.js";

interface Grant { root:string; expiresAt:number; epoch:number }
export class ExternalGrants {
	private readonly grants = new Map<string,Grant>();
	private epoch = 0;
	private config;
	private provider;
	constructor(private readonly controller:VaultController) {
		this.config = controller.getConfig();
		this.provider = new ExternalSources(this.config.externalSources);
	}
	private refresh(): void {
		const next = this.controller.getConfig();
		if (this.config !== next) {
			this.clear();
			this.config = next;
			this.provider = new ExternalSources(next.externalSources);
		}
	}
	clear(): void { this.grants.clear(); this.epoch++; }
	revoke(id:string): boolean { this.epoch++; return this.grants.delete(id); }
	private active(id:string,root:string): Grant | undefined {
		this.refresh();
		const grant = this.grants.get(id);
		return grant && grant.expiresAt > Date.now() && grant.root === root ? grant : undefined;
	}
	activeIds(cwd:string) {
		this.refresh();
		const root=realpathSync(cwd);
		return [...this.grants.keys()].filter(id=>this.active(id,root));
	}
	list(cwd:string,query?:string) {
		this.refresh();
		const root = realpathSync(cwd);
		return this.provider.search(query).map(item => {
			const grant = this.active(item.id,root);
			return {...item,granted:!!grant,expiresAt:grant?.expiresAt,execTrusted:false,execPolicy:"ask" as const};
		});
	}
	async grant(id:string, ctx:ExtensionContext,signal?:AbortSignal): Promise<number> {
		requireTerminal(ctx);
		signal = vaultSignal(this.controller,ctx,signal);
		this.refresh();
		const epoch = this.epoch, root = realpathSync(ctx.cwd);
		const info = await this.provider.describe(id,root);
		const minutes = this.config.ephemeralLifetimeMinutes ?? 15;
		signal.throwIfAborted();
		if (info.warning) ctx.ui.notify(displayText(`${info.locator}: ${info.warning}`),"warning");
		const title = [`Grant ${id} for ${minutes} minutes?`,info.locator,root,
			...(info.locator.startsWith("op://") ? [`Account: ${this.config.externalSources?.onePassword?.account}`,`CLI: ${this.config.externalSources?.onePassword?.executable}`] : []),
			info.warning ?? "", "Each use still needs approval. No value is stored in the session."].filter(Boolean).map(displayText).join("\n");
		if (await selectVault(this.controller,ctx,title,["Deny","Grant access"],signal) !== "Grant access") throw new Error("External grant denied.");
		signal?.throwIfAborted();
		this.refresh();
		if (epoch !== this.epoch || root !== realpathSync(ctx.cwd)) throw new Error("Grant context changed.");
		const expiresAt = Date.now() + minutes*60000;
		this.grants.set(id,{root,expiresAt,epoch});
		return expiresAt;
	}
	async resolve(id:string,ctx:ExtensionContext,signal?:AbortSignal):Promise<Resolution> {
		const root = realpathSync(ctx.cwd);
		const grant = this.active(id,root);
		if (!grant) throw new Error("Missing or expired external grant; use vault_grant.");
		const info = await this.provider.describe(id,root);
		const check = () => {
			signal?.throwIfAborted();
			if (this.active(id,root) !== grant || realpathSync(ctx.cwd) !== root) throw new Error("External grant expired or revoked.");
		};
		check();
		return {envVar:info.envVar,description:[info.locator,info.warning].filter(Boolean).join(" · "),extraNames:[],onceOnly:true,check,
			read:async () => {
				check();
				const value = await this.provider.read(id,root,signal);
				check();
				return {type:"secret",value};
			},
		};
	}
}

export function registerExternalTools(pi:ExtensionAPI,grants:ExternalGrants): void {
	const parameters = Type.Object({id:Type.String({pattern:"^ext:[A-Za-z0-9_][A-Za-z0-9_@.-]{0,95}$"})},{additionalProperties:false});
	pi.registerTool({name:"vault_grant",label:"Vault: external source grant",
		description:"Ask the user to authorize a configured ext: locator for this session and directory. No secret is returned.",parameters,
		outputSchema:Type.Object({id:Type.String(),expiresAt:Type.Number()}),
		async execute(_call,{id},signal,_update,ctx) {
			const result = {id,expiresAt:await grants.grant(id,ctx,signal)};
			return {content:[{type:"text",text:JSON.stringify(result)}],details:result,structuredContent:result};
		},
	});
	pi.registerTool({name:"vault_revoke",label:"Vault: revoke grant",description:"Revoke an external locator grant without altering the external source.",parameters,
		outputSchema:Type.Object({revoked:Type.Boolean()}),
		async execute(_call,{id}) {
			const result = {revoked:grants.revoke(id)};
			return {content:[{type:"text",text:JSON.stringify(result)}],details:result,structuredContent:result};
		},
	});
	pi.on("session_start",() => grants.clear());
	pi.on("session_tree",() => grants.clear());
	pi.on("session_shutdown",() => grants.clear());
}
