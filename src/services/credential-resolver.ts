import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { ExternalGrants } from "../tools/external-tools.js";
import type { VaultController } from "../config/controller.js";
import type { EphemeralStore } from "../security/ephemeral-store.js";
import type { CredentialEntry, CredentialExecPolicy } from "../types.js";
import { defaultEnvVarForCredential } from "./vault-service.js";

export interface Resolution {
	envVar: string;
	description?: string;
	policy?: CredentialExecPolicy;
	onceOnly: boolean;
	extraNames: string[];
	read(): Promise<CredentialEntry>;
	check(): void;
}

export async function resolveCredential(controller: VaultController, temporary: EphemeralStore,
	id: string, grants: ExternalGrants, ctx: ExtensionContext, signal?: AbortSignal): Promise<Resolution> {
	if (id.startsWith("ext:")) return grants.resolve(id,ctx,signal);
	if (id.startsWith("tmp:")) {
		const name = id.slice(4);
		const held = temporary.get(name);
		if (!held) throw new Error("Temporary credential expired or unavailable. Request it via vault_ask.");
		const current = () => {
			const active = temporary.get(name);
			if (active?.keyId !== held.keyId) throw new Error("Temporary credential expired or revoked.");
			return active.entry;
		};
		return {envVar:defaultEnvVarForCredential(name,held.entry),description:held.entry.description,
			onceOnly:true,extraNames:[],read:async () => current(),check:current};
	}
	const backend = controller.getBackend();
	if (!(await controller.getBackendStatus()).available) throw new Error("Vault backend unavailable.");
	const entry = await backend.get(id);
	if (!entry) throw new Error(`Credential "${id}" not found in vault.`);
	return {
		envVar:defaultEnvVarForCredential(id,entry),description:entry.description,policy:entry.execPolicy,
		onceOnly:false,extraNames:entry.type === "api_key" ? Object.keys(entry.env ?? {}) : [],
		async read() {
			const now = await controller.getBackend().get(id);
			if (!now || JSON.stringify(now) !== JSON.stringify(entry)) throw new Error("Credential changed during approval.");
			return now;
		},
		check() {},
	};
}
