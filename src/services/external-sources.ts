import { execFile } from "node:child_process";
import { helperEnvironment } from "../utils/helper-env.js";
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { parseEnv, promisify } from "node:util";
import type { ExternalSourcesConfig } from "../types.js";
import { VALID_ID } from "../security/ephemeral-store.js";

const exec = promisify(execFile);
const ENV = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const LOCATOR = /^op:\/\/([A-Za-z0-9_. -]+)\/[A-Za-z0-9_. -]+\/(?:[A-Za-z0-9_. -]+\/)?[A-Za-z0-9_. -]+(?:\?attribute=otp)?$/;
const isObject = (v: unknown): v is Record<string,unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** An invalid account, restriction or item disables the entire external catalog. */
export function normalizeExternalSources(raw: unknown): ExternalSourcesConfig | undefined {
	if (!isObject(raw) || Object.keys(raw).some(k => k !== "dotenv" && k !== "onePassword")) return undefined;
	const seen = new Set<string>();
	function valid(item: unknown, fields: string[]): item is Record<string,unknown> {
		if (!isObject(item) || typeof item.id !== "string" || !VALID_ID.test(item.id) || seen.has(item.id)) return false;
		const allowed = new Set(["id","envVar","description",...fields]);
		if (Object.keys(item).some(k => !allowed.has(k))) return false;
		seen.add(item.id);
		return (item.envVar === undefined || (typeof item.envVar === "string" && ENV.test(item.envVar)))
			&& (item.description === undefined || (typeof item.description === "string" && item.description.length <= 240));
	}
	const entries = raw.dotenv;
	if (entries !== undefined) {
		if (!Array.isArray(entries) || entries.length > 256) return undefined;
		for (const item of entries) {
			if (!valid(item,["file","key"]) || typeof item.key !== "string" || !ENV.test(item.key) || typeof item.file !== "string"
				|| !/^(?:[A-Za-z0-9_-]+\/)*\.env(?:\.[A-Za-z0-9_-]+)*$/.test(item.file)) return undefined;
		}
	}
	const op = raw.onePassword;
	if (op !== undefined) {
		if (!isObject(op) || Object.keys(op).some(k => !["executable","account","vaults","items"].includes(k))
			|| typeof op.account !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._@-]+$/.test(op.account)
			|| typeof op.executable !== "string" || !isAbsolute(op.executable) || /[\x00\r\n]/.test(op.executable)
			|| !Array.isArray(op.vaults) || !op.vaults.length || !op.vaults.every(v => typeof v === "string" && v.trim() && v.trim() === v)
			|| !Array.isArray(op.items) || op.items.length > 256) return undefined;
		for (const item of op.items) {
			if (!valid(item,["reference"]) || typeof item.reference !== "string") return undefined;
			const vault = LOCATOR.exec(item.reference)?.[1];
			if (!vault || !op.vaults.includes(vault)) return undefined;
		}
	}
	return structuredClone(raw) as ExternalSourcesConfig;
}

type Item = {id:string; source:"external"; kind:"secret"; type:"secret"; envVar:string; locator:string; description?:string};
export interface ExternalSecretProvider {
	search(query?:string): Item[];
	describe(id:string,cwd:string): Promise<Item & {warning?:string}>;
	read(id:string,cwd:string,signal?:AbortSignal): Promise<string>;
}

type OpReader = (exe:string,args:string[],signal?:AbortSignal) => Promise<string>;
const readOp: OpReader = async (exe,args,signal) => {
	const {stdout} = await exec(exe,args,{
		env:helperEnvironment("op"), timeout:30000, windowsHide:true,
		maxBuffer:64*1024, signal, encoding:"utf8", shell:false,
	});
	return stdout;
};

async function readEnv(cwd:string, relative:string, key:string): Promise<string | undefined> {
	const root = await realpath(cwd);
	const path = join(root,relative);
	let component = root;
	for (const part of relative.split("/")) {
		component = join(component,part);
		if ((await lstat(component)).isSymbolicLink()) throw new Error();
	}
	const st = await lstat(path,{bigint:true});
	if (!st.isFile() || st.nlink !== 1n || st.size > 1024n*1024n || await realpath(path) !== path) throw new Error();
	const file = await open(path,constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		const verify = async () => {
			for (const s of [await file.stat({bigint:true}),await lstat(path,{bigint:true})]) {
				if (!s.isFile() || s.nlink !== 1n || st.ino !== s.ino || st.dev !== s.dev || s.size !== st.size || s.mtimeNs !== st.mtimeNs) throw new Error();
			}
			if (await realpath(path) !== path) throw new Error();
		};
		await verify();
		const bytes = Buffer.alloc(Number(st.size));
		if ((await file.read(bytes,0,bytes.length,0)).bytesRead !== bytes.length) throw new Error();
		await verify();
		const vars = parseEnv(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
		return Object.hasOwn(vars,key) ? vars[key] : undefined;
	} finally { await file.close(); }
}

export class ExternalSources implements ExternalSecretProvider {
	private readonly catalog = new Map<string,Item>();
	private readonly config?: ExternalSourcesConfig;
	constructor(raw: ExternalSourcesConfig | undefined, private readonly run: OpReader = readOp) {
		this.config = normalizeExternalSources(raw);
		for (const entry of this.config?.dotenv ?? []) {
			const id = `ext:${entry.id}`;
			this.catalog.set(id,{id,source:"external",kind:"secret",type:"secret",envVar:entry.envVar ?? entry.key,
				description:entry.description,locator:`${entry.file}#${entry.key}`});
		}
		for (const entry of this.config?.onePassword?.items ?? []) {
			const id = `ext:${entry.id}`;
			this.catalog.set(id,{id,source:"external",kind:"secret",type:"secret",envVar:entry.envVar ?? `PI_VAULT_${entry.id.replace(/\W/g,"_").toUpperCase()}`,
				description:entry.description,locator:entry.reference});
		}
	}
	search(query = ""): Item[] {
		return [...this.catalog.values()].filter(i => [i.id,i.locator,i.description,i.envVar].join(" ").toLowerCase().includes(query.trim().toLowerCase())).map(i => ({...i}));
	}
	async describe(id:string,cwd:string) {
		const item = this.catalog.get(id);
		if (!item) throw new Error("External source unavailable or configuration invalid.");
		let warning: string | undefined;
		const env = this.config?.dotenv?.find(e => `ext:${e.id}` === id);
		if (env) {
			try {
				await exec("git",["-c","core.fsmonitor=false","check-ignore","--quiet","--",env.file],{cwd,env:helperEnvironment("local"),timeout:3000,windowsHide:true});
			} catch { warning = "Warning: file not confirmed ignored by Git (tracked, not ignored or Git unavailable)."; }
		}
		return {...item,warning};
	}
	async read(id:string,cwd:string,signal?:AbortSignal): Promise<string> {
		try {
			signal?.throwIfAborted();
			const env = this.config?.dotenv?.find(e => `ext:${e.id}` === id);
			const op = this.config?.onePassword;
			const ref = op?.items.find(e => `ext:${e.id}` === id);
			const value = env ? await readEnv(cwd,env.file,env.key) : op && ref ? await this.run(op.executable,
				["read","--account",op.account,"--no-newline",ref.reference],signal) : undefined;
			signal?.throwIfAborted();
			if (!value || value.includes("\0")) throw new Error();
			return value;
		} catch { throw new Error("External secret unavailable; no cached value was used."); }
	}
}
