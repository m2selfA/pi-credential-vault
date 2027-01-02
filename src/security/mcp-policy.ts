import {createHash} from "node:crypto";
import {lstatSync, readFileSync} from "node:fs";
import {isAbsolute, join} from "node:path";
import type {ExtensionAPI, ExtensionCommandContext} from "@earendil-works/pi-coding-agent";
import type {VaultController} from "../config/controller.js";

export type Mode = "redact" | "strict" | "deny" | "passthrough";
export interface McpPolicy {
	default?: "redact" | "strict";
	allowlist?: string[];
	denylist?: string[];
	strictList?: string[];
	bindings?: Record<string,string>;
	toolOverrides?: Record<string,Record<string,Exclude<Mode,"passthrough">>>;
}
const valid = (s:unknown):s is string => typeof s === "string" && /^[\w-]+$/.test(s);
const canonical = (name:string) => name.replaceAll("-","_");
const object = (x:unknown):x is Record<string,unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const own = <T>(o:Record<string,T>|undefined,key:string) => o && Object.hasOwn(o,key) ? o[key] : undefined;
const invalid = () => { throw new Error("Invalid Vault mcpPolicy; check lists, bindings and tool overrides."); };
export function parsePolicy(raw:unknown):McpPolicy {
	if (!object(raw) || Object.keys(raw).some(k=>!["default","denylist","allowlist","strictList","bindings","toolOverrides"].includes(k))) return invalid();
	if (raw.default !== undefined && raw.default !== "redact" && raw.default !== "strict") return invalid();
	for (const field of [raw.allowlist,raw.denylist,raw.strictList]) {
		if (field !== undefined && (!Array.isArray(field) || !field.every(valid))) return invalid();
	}
	for (const [key,value] of Object.entries(raw)) {
		if (key !== "bindings" && key !== "toolOverrides") continue;
		if (!object(value)) return invalid();
		const seen = new Set<string>();
		for (const [name,entry] of Object.entries(value)) {
			if (!valid(name) || seen.has(canonical(name))) return invalid();
			seen.add(canonical(name));
			if (key === "bindings") {
				if (typeof entry !== "string" || !/^[a-f0-9]{64}$/.test(entry)) return invalid();
			} else if (!object(entry) || Object.entries(entry).some(([tool,v])=> !valid(tool) || typeof v!=="string" || !["deny","strict","redact"].includes(v))) return invalid();
		}
	}
	return structuredClone(raw) as McpPolicy;
}

const matches = (list:string[]|undefined,name:string) => list?.some(n=>canonical(n)===canonical(name));
export function decide(p:McpPolicy, name:string, tool:string, authorized:boolean):Mode {
	const rules = Object.entries(p.toolOverrides??{}).find(([k])=>canonical(k)===canonical(name))?.[1];
	const override = own(rules,tool);
	if (matches(p.denylist,name) || override === "deny") return "deny";
	if (matches(p.strictList,name) || override === "strict") return "strict";
	if (override === "redact") return p.default ?? "redact";
	return authorized ? "passthrough" : p.default ?? "redact";
}

// Never consult project settings for grants. Reject project overrides, ambiguous
// namespaces and unavailable config rather than inferring identity from output.
function servers(file:string):Record<string,unknown> {
	try {
		const stat=lstatSync(file);
		if (!stat.isFile() || stat.size>2*1024*1024) return invalid();
		const doc:unknown=JSON.parse(readFileSync(file,"utf8"));
		if (!object(doc) || !object(doc.mcpServers)) return invalid();
		return doc.mcpServers;
	} catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return {}; throw e; }
}
export function bindings(agentDir:string,cwd:string):Map<string,string> {
	const out=new Map<string,string>();
	try {
		const source=join(agentDir,"mcp.json");
		const user=servers(source);
		const project=Object.keys(servers(join(cwd,".pi","mcp.json"))).map(canonical);
		for (const [name,cfg] of Object.entries(user)) {
			if (!valid(name) || !object(cfg) || project.includes(canonical(name)) || cfg.enabled===false) continue;
			if (Object.keys(user).filter(n=>canonical(n)===canonical(name)).length!==1) continue;
			let target:unknown;
			if (typeof cfg.url==="string" && !cfg.command) {
				const u=new URL(cfg.url);
				if (u.username || u.password || u.search || u.hash || cfg.url.includes("$") || !["http:","https:"].includes(u.protocol)) continue;
				target=["url",u.href];
			} else if (typeof cfg.command==="string" && isAbsolute(cfg.command) && !cfg.url) {
				target=["stdio",cfg.command,cfg.args??[],cfg.cwd??cwd];
			} else continue;
			out.set(name,createHash("sha256").update(JSON.stringify([source,name,target])).digest("hex"));
		}
	} catch { return new Map(); }
	return out;
}

type Registered = {name:string;namespace?:{name:string;aliases?:readonly string[]};sourceInfo?:{path?:string}};
function serverOf(info:Registered):string|undefined {
	const alias=info.namespace?.aliases?.[0];
	if (!valid(alias) || info.sourceInfo?.path!=="builtin:mcp") return;
	const ns=`mcp__${canonical(alias)}`;
	if (info.namespace?.name===ns && info.name.startsWith(ns+"__")) return alias;
}
export const actions = {list:"列出策略",explain:"查看生效原因",allow:"放行输出（需要确认）",deny:"禁止调用",strict:"严格过滤",reset:"恢复默认策略"};
export class McpAccess {
	private session=new Map<string,string>();
	private initial=new Map<string,string>();
	private directory="";
	private epoch=0;
	constructor(private pi:ExtensionAPI, private store:VaultController,private agentDir:string) {}
	start(cwd:string) {
		this.epoch++; this.session.clear(); this.directory=cwd; this.initial=bindings(this.agentDir,cwd);
	}
	get cwd() { return this.directory; }
	get generation() { return this.epoch; }
	get invalid() { return !!this.store.hasInvalidMcpPolicy?.(); }
	private policy():McpPolicy { return this.store.getConfig().mcpPolicy??{}; }
	private tools():Registered[] { return this.pi.getAllTools() as Registered[]; }
	private fingerprint(name:string) {
		const hash=this.initial.get(name);
		if (!hash || bindings(this.agentDir,this.directory).get(name)!==hash) {
			this.initial.delete(name); this.session.delete(name); return;
		}
		return hash;
	}
	private authorized(name:string) {
		const p=this.policy();
		const pin=this.session.get(name) ?? (p.allowlist?.includes(name) ? own(p.bindings,name) : undefined);
		if (!pin || this.fingerprint(name)!==pin) return false;
		try { this.store.assertSettingsCurrent(); return true; } catch { return false; }
	}
	list() {
		const p=this.policy();
		const known=this.tools().map(serverOf).filter(valid);
		const all=new Set([...known,...p.denylist??[],...p.allowlist??[],...p.strictList??[],...Object.keys(p.toolOverrides??{}),...this.session.keys()]);
		return [...all].sort().map(name=>{
			const live=known.includes(name);
			const mode=decide(p,name,"",live && this.authorized(name));
			const scope=this.session.has(name)?"session":p.allowlist?.includes(name)?"pinned":"";
			return {name,mode,description:[mode,!live?"offline":"",scope && mode!=="passthrough"?"grant inactive":scope,
				matches(p.denylist,name)?"denylist":matches(p.strictList,name)?"strictList":"",
				own(p.toolOverrides,name)?"tool overrides":""].filter(Boolean).join(" / ")};
		});
	}
	resolve(toolName:string,input?:unknown):Mode {
		const p=this.policy();
		if (this.invalid && (toolName.startsWith("mcp__") || toolName.includes("_mcp_resource"))) return "deny";
		if (["list_mcp_resources","list_mcp_resource_templates","read_mcp_resource"].includes(toolName)) {
			const server=object(input)?input.server:undefined;
			return (valid(server)?matches(p.denylist,server):p.denylist?.length)?"deny":"strict";
		}
		if (!toolName.startsWith("mcp__")) return "strict";
		const found=this.tools().filter(t=>t.name===toolName);
		const server=found.length===1 ? serverOf(found[0]!) : undefined;
		if (!server) {
			// Older hosts may omit provenance. Never grant on prefix alone.
			for (const n of [...p.denylist??[],...Object.keys(p.toolOverrides??{})]) {
				const prefix=`mcp__${canonical(n)}__`;
				if (toolName.startsWith(prefix) && decide(p,n,toolName.slice(prefix.length),false)==="deny") return "deny";
			}
			return "strict";
		}
		return decide(p,server,toolName.slice(`mcp__${canonical(server)}__`.length),this.authorized(server));
	}
	async command(args:readonly string[],ctx:ExtensionCommandContext) {
		if (this.invalid) return ctx.ui.notify("Invalid mcpPolicy; MCP calls blocked. Repair user settings and reload.","error");
		const epoch=this.epoch;
		const [action="list",name]=args;
		const rows=this.list();
		if (action==="list" && args.length<=1) return ctx.ui.notify(rows.map(r=>`${r.name}: ${r.description}`).join("\n")||"No MCP services.","info");
		if (args.length!==2 || !valid(name) || !Object.hasOwn(actions,action) || action==="list") return ctx.ui.notify("/vault mcp list | allow|deny|strict|reset|explain <server>","warning");
		const row=rows.find(r=>r.name===name);
		if (action==="explain") return ctx.ui.notify(`${name}: ${row?.description??"unknown"}; overrides: ${JSON.stringify(own(this.policy().toolOverrides,name)??{})}`,"info");
		if (!ctx.hasUI || ctx.mode!=="tui") return ctx.ui.notify("Interactive confirmation required.","warning");
		const before=this.store.getConfig();
		const p=before.mcpPolicy??{};
		let hash:string|undefined;
		let permanent=true;
		if (action==="allow") {
			hash=this.fingerprint(name);
			if (!hash || !this.tools().some(t=>serverOf(t)===name) || decide(p,name,"",true)!=="passthrough") return ctx.ui.notify("No verified user MCP binding, or restrictive rule active. Check /vault mcp list.","warning");
			const scope=await ctx.ui.select(`Allow ${name}: output can expose secrets to programs, history and models`,["Cancel","Session","Persistent"]);
			if (scope!=="Session" && scope!=="Persistent") return;
			permanent=scope==="Persistent";
		}
		if (!await ctx.ui.confirm(`MCP ${action}: ${name}`,action==="allow"?`Disable Vault output filtering (${permanent?"persistent":"session"})? Raw secrets may be disclosed.`:"Update user MCP policy?")) return;
		this.store.assertSettingsCurrent();
		if (epoch!==this.epoch || before!==this.store.getConfig() || (hash && (this.fingerprint(name)!==hash || !this.tools().some(t=>serverOf(t)===name)))) return ctx.ui.notify("Identity or settings changed; reload.","warning");
		if (!permanent && hash) this.session.set(name,hash);
		else {
			const next={...p,bindings:{...p.bindings},allowlist:[] as string[],denylist:[] as string[],strictList:[] as string[]};
			for (const list of ["allowlist","denylist","strictList"] as const) next[list]=(p[list]??[]).filter(n=>canonical(n)!==canonical(name));
			for (const n of Object.keys(next.bindings)) if (canonical(n)===canonical(name)) delete next.bindings[n];
			if (hash) { next.allowlist.push(name); Object.defineProperty(next.bindings,name,{value:hash,enumerable:true}); }
			if (action==="deny") next.denylist.push(name);
			if (action==="strict") next.strictList.push(name);
			this.store.setConfig({...before,mcpPolicy:next});
			for (const n of this.session.keys()) if (canonical(n)===canonical(name)) this.session.delete(n);
		}
		this.epoch++;
		ctx.ui.notify(`MCP ${name}: ${action}`,"info");
	}
}
