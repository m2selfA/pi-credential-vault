import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import type { ExtensionAPI, ToolResultEventResult } from "@earendil-works/pi-coding-agent";
import { redactions, type RedactionRegistry } from "./redaction-registry.js";

// The SDK passes JSON-like results. Do not call getters or a third-party
// toJSON, silently skip an uninspectable object, or mutate the caller's object.
type Shape = "data" | "message" | "blocks" | "block";
function clean<T>(input: T, registry: RedactionRegistry, generation = registry.generation, shape: Shape = "data"): T {
	let budget = 200_000;
	function field(item:object, key:string): unknown {
		const prop = Object.getOwnPropertyDescriptor(item,key);
		if (!prop || !("value" in prop)) throw new OutputFault("UNSAFE_ACCESSOR");
		return prop.value;
	}
	function visit(item: unknown, depth: number, shape: Shape): unknown {
		if (--budget < 0 || depth > 64) throw new OutputFault("RESULT_TOO_COMPLEX");
		if (typeof item === "string") return registry.text(item, generation);
		if (item == null || typeof item === "number" || typeof item === "boolean") return item;
		if (Array.isArray(item)) {
			if (item.length > budget) throw new OutputFault("RESULT_TOO_COMPLEX");
			return Array.from({length:item.length},(_,n) => visit(field(item,String(n)),depth+1,shape === "blocks" ? "block" : "data"));
		}
		if (typeof item !== "object" || ![null, Object.prototype].includes(Object.getPrototypeOf(item))) {
			throw new OutputFault("NON_JSON_RESULT");
		}
		const names = new Set<string>();
		return Object.fromEntries(Object.keys(item).map(key => {
			const data = field(item,key);
			// Keep the envelope intact even with one-character passwords. Arbitrary
			// data, including tool arguments, is not part of the wire envelope.
			const wire = shape === "message" || shape === "block";
			const name = wire ? key : registry.text(key,generation);
			if (names.has(name)) throw new OutputFault("REDACTED_KEY_COLLISION");
			names.add(name);
			if (typeof data === "string" && ((shape === "message" && key === "role") ||
				(shape === "block" && key === "type" && /^(text|image|toolCall|thinking)$/.test(data)))) return [name,data];
			return [name,visit(data,depth+1,shape === "message" && key === "content" ? "blocks" : "data")];
		}));
	}
	return visit(input, 0, shape) as T;
}

// Do not give arbitrary tool output a file-write primitive. Match the exact
// SDK log shape and bind reads, truncation, writes and verification to one fd.
async function scrubFile(path: string, tool: string, registry: RedactionRegistry): Promise<void> {
	const name = basename(path);
	if (!isAbsolute(path) || !/^(bash|powershell)$/.test(tool) || !name.startsWith(`pi-${tool}-`)
		|| !/^pi-(bash|powershell)-[a-f0-9]{16}\.log$/.test(name) || dirname(path) !== resolve(tmpdir())) {
		throw new OutputFault("OUTPUT_PATH_UNTRUSTED");
	}
	const root = await realpath(tmpdir());
	if (await realpath(path) !== resolve(root, name)) throw new OutputFault("OUTPUT_PATH_UNTRUSTED");
	const initial = await lstat(path, { bigint: true });
	if (!initial.isFile() || initial.nlink !== 1n || initial.size > 16n * 1024n * 1024n
		|| (process.getuid && initial.uid !== BigInt(process.getuid()))) throw new OutputFault("OUTPUT_PATH_UNTRUSTED");
	const file = await open(path, constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		async function verify() {
			for (const stat of [await file.stat({bigint:true}), await lstat(path,{bigint:true})]) {
				if (!stat.isFile() || stat.dev !== initial.dev || stat.ino !== initial.ino || stat.nlink !== 1n) {
					throw new OutputFault("OUTPUT_FILE_CHANGED");
				}
			}
		}
		await verify();
		const bytes = await file.readFile();
		if (BigInt(bytes.length) !== initial.size) throw new OutputFault("OUTPUT_FILE_CHANGED");
		const source = new TextDecoder("utf-8", {fatal:true,ignoreBOM:true}).decode(bytes);
		const safe = registry.text(source);
		await verify();
		if (safe !== source) {
			const output = Buffer.from(safe);
			await file.truncate(0);
			let offset = 0;
			while (offset < output.length) {
				const {bytesWritten} = await file.write(output, offset, output.length - offset, offset);
				if (!bytesWritten) throw new Error("Short write");
				offset += bytesWritten;
			}
			await file.sync();
			const check = Buffer.alloc(output.length);
			if ((await file.read(check,0,check.length,0)).bytesRead !== output.length || !output.equals(check)
				|| (await file.stat()).size !== output.length) throw new Error("Output mismatch");
			await verify();
		}
	} finally { await file.close(); }
}

type Reason = "UNSAFE_ACCESSOR" | "RESULT_TOO_COMPLEX" | "NON_JSON_RESULT" | "REDACTED_KEY_COLLISION"
	| "OUTPUT_PATH_UNTRUSTED" | "OUTPUT_FILE_CHANGED" | "OUTPUT_ARTIFACT_UNSUPPORTED" | "REDACTION_FAILED";
class OutputFault extends Error {
	constructor(readonly code: Reason) { super(code); }
}

export function withheld(reason: Reason = "REDACTION_FAILED"): ToolResultEventResult {
	return {isError:true, content:[{type:"text",text:`Vault withheld unsafe tool output. Reason: ${reason}`}],
		details:{withheld:true,reason}};
}

function plain(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Only consume the sanitized in-memory CallToolResult. A filename never grants file authority.
function mcpPreview(event: Result, path: string, registry: RedactionRegistry): ToolResultEventResult {
	const unsupported = () => new OutputFault("OUTPUT_ARTIFACT_UNSUPPORTED");
	if (!event.toolName.startsWith("mcp__") || dirname(path) !== resolve(tmpdir()) ||
		!/^pi-mcp-[a-f0-9]{16}\.txt$/.test(basename(path))) throw unsupported();
	const details = clean(event.details,registry);
	const full = clean(event.structuredContent,registry);
	if (!plain(details) || typeof details.server !== "string" || typeof details.tool !== "string" ||
		!Object.hasOwn(details,"fullOutputPath") || Object.hasOwn(details,"full_output_path") ||
		!plain(full) || Object.hasOwn(full,"fullOutputPath") || Object.hasOwn(full,"full_output_path") ||
		!Array.isArray(full.content) || !full.content.length) throw unsupported();
	const parts = full.content.map((block: unknown) => {
		if (!plain(block) || block.type !== "text" || typeof block.text !== "string") throw unsupported();
		return block.text;
	});
	const text = parts.join("\n");
	if ((parts.length > 1 && registry.text(text) !== text) || JSON.stringify(full).includes(JSON.stringify(path).slice(1,-1))) throw unsupported();
	const bytes = Buffer.from(text);
	let end = Math.min(bytes.length, 20 * 1024 - 128);
	while (end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end--;
	const marker = end < bytes.length ? "\n[truncated]" : "";
	return {
		content:[{type:"text",text:`[Vault: sanitized preview; file unavailable]\n${bytes.toString("utf8",0,end)}${marker}`}],
		details:{server:details.server,tool:details.tool,reason:"MCP_PREVIEW_ONLY",degraded:true},
		structuredContent:full,
		...(event.isError || full.isError === true ? {isError:true} : {}),
	};
}

type Result = ToolResultEventResult & { toolName: string; toolCallId?: string; parentToolCallId?: string };

// Fabric reports an active writer, not a completed SDK log. Never open it or
// relay its path, snapshot or other caller-controlled fields. A failed result
// here can abort sibling submissions before they detach from the parent.
function fabricReceipt(event: Result, path: string, registry: RedactionRegistry): ToolResultEventResult | undefined {
	if ((event.toolName !== "bash" && event.toolName !== "powershell") || event.isError ||
		!event.parentToolCallId || !event.toolCallId?.startsWith("fabric_") || event.structuredContent !== undefined ||
		!/^pi-fabric-shell-[a-zA-Z0-9]{6}$/.test(basename(dirname(path))) ||
		path !== resolve(tmpdir(), basename(dirname(path)), "output.log")) return;

	const details = event.details;
	if (!plain(details) || Object.hasOwn(details, "full_output_path")) return;
	const field = (key: string) => Object.getOwnPropertyDescriptor(details, key)?.value as unknown;
	const taskId = field("taskId"), running = field("running"), elapsed = field("elapsedMs");
	if (field("fullOutputPath") !== path || field("logPath") !== path || typeof running !== "boolean" ||
		typeof elapsed !== "number" || !Number.isSafeInteger(elapsed) || elapsed < 0 ||
		typeof taskId !== "string" || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(taskId) ||
		registry.text(taskId) !== taskId) return;

	return {
		content: [{type: "text", text: `Task ${taskId}: ${running ? "running" : "ended"}. Vault omitted live output. Check the task result for exit status.`}],
		details: {taskId, running, degraded: true, reason: "FABRIC_TASK_METADATA_ONLY"},
	};
}

export async function cleanToolResult(event: Result, registry: RedactionRegistry, preview = false): Promise<ToolResultEventResult> {
	try {
		const paths = new Set<string>();
		for (const item of [event.details, event.structuredContent]) {
			if (item == null || typeof item !== "object") continue;
			for (const name of ["fullOutputPath", "full_output_path"]) {
				const field = Object.getOwnPropertyDescriptor(item, name);
				if (field && !("value" in field)) throw new OutputFault("UNSAFE_ACCESSOR");
				if (field?.value == null) continue;
				if (typeof field.value !== "string") throw new OutputFault("OUTPUT_PATH_UNTRUSTED");
				paths.add(field.value);
			}
		}
		if (paths.size > 1) throw new OutputFault("OUTPUT_PATH_UNTRUSTED");
		for (const path of paths) {
			if (preview && event.toolName.startsWith("mcp__")) return mcpPreview(event,path,registry);
			const receipt = fabricReceipt(event, path, registry);
			if (receipt) return receipt;
			await scrubFile(path, event.toolName, registry);
		}
		return {
			content: clean(event.content, registry, registry.generation,"blocks"), details: clean(event.details, registry),
			structuredContent: clean(event.structuredContent, registry),
		};
	} catch (error) {
		// Throwing from a Pi handler preserves the original result. Explicitly replace it.
		return withheld(error instanceof OutputFault ? error.code : "REDACTION_FAILED");
	}
}

export class TranscriptFilter {
	private previous: Array<{hash:string; generation:number}> = [];
	constructor(private readonly registry: RedactionRegistry) {}
	clear(): void { this.previous = []; }
	filter<T extends {role:string}>(messages: T[]): T[] {
		const next: typeof this.previous = [];
		let prefix = true;
		const result = messages.map((message, index) => {
			const hash = createHash("sha256").update(JSON.stringify(message)).digest("hex");
			prefix &&= this.previous[index]?.hash === hash;
			const generation = prefix ? this.previous[index]!.generation : this.registry.generation;
			next.push({hash,generation});
			return message.role === "system" || !generation ? message : clean(message, this.registry, generation,"message");
		});
		this.previous = next;
		return result;
	}
}

export function installRedactionHooks(pi: ExtensionAPI, access?:import("./mcp-policy.js").McpAccess) {
	const transcript = new TranscriptFilter(redactions);
	const pending=new Map<string,{name:string;generation:number}>();
	const direct=new Map<string,string>();
	const digest=(name:string,content:unknown)=>createHash("sha256").update(JSON.stringify([name,content])).digest("hex");
	function clear() { pending.clear(); direct.clear(); transcript.clear(); }
	function beforeCall(event:import("@earendil-works/pi-coding-agent").ToolCallEvent) {
		if (!access || !event.toolName.includes("mcp")) return;
		try {
			pending.delete(event.toolCallId);
			const mode=access.resolve(event.toolName,event.input);
			if (mode==="deny") return {block:true,reason:"Vault: MCP policy denied this call."};
			if (mode==="passthrough") {
				if (pending.size>=1024) pending.clear();
				pending.set(event.toolCallId,{name:event.toolName,generation:access.generation});
			}
		} catch { return {block:true,reason:"Vault: MCP policy unavailable."}; }
	}
	pi.on("tool_result",event=>{
		try {
			const ticket=pending.get(event.toolCallId);
			const approved=ticket?.name===event.toolName && ticket?.generation===access?.generation;
			pending.delete(event.toolCallId);
			const mode=access?.resolve(event.toolName,event.input)??"strict";
			if (mode==="deny") return withheld();
			if (mode==="passthrough" && approved) {
				if (!event.parentToolCallId) {
					if (direct.size>=1024) direct.clear();
					direct.set(event.toolCallId,digest(event.toolName,event.content));
				}
				return;
			}
			return redactions.generation ? cleanToolResult(event,redactions,mode==="redact") : undefined;
		} catch { return withheld(); }
	});
	pi.on("context_with_system", event => {
		try {
			const messages=transcript.filter(event.messages);
			for (const [index,message] of event.messages.entries()) {
				if (message.role!=="toolResult" || !direct.has(message.toolCallId)) continue;
				if (direct.get(message.toolCallId)===digest(message.toolName,message.content) && access?.resolve(message.toolName)==="passthrough") {
					messages[index]={...messages[index]!,content:message.content} as typeof message;
				}
			}
			return {messages};
		} catch { return {messages:event.messages.filter(m => m.role === "system")}; }
	});
	pi.on("session_tree", clear);
	pi.on("session_start", (_event,ctx) => {
		clear(); access?.start(ctx.cwd);
		if (access?.invalid) ctx.ui.notify("Invalid Vault mcpPolicy. MCP calls blocked until repaired and reloaded.","error");
	});
	return beforeCall;
}
