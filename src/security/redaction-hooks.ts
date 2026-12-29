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
		if (!prop || !("value" in prop)) throw new Error("Unexpected accessor or missing field");
		return prop.value;
	}
	function visit(item: unknown, depth: number, shape: Shape): unknown {
		if (--budget < 0 || depth > 64) throw new Error("Result too complex");
		if (typeof item === "string") return registry.text(item, generation);
		if (item == null || typeof item === "number" || typeof item === "boolean") return item;
		if (Array.isArray(item)) {
			if (item.length > budget) throw new Error("Result too complex");
			return Array.from({length:item.length},(_,n) => visit(field(item,String(n)),depth+1,shape === "blocks" ? "block" : "data"));
		}
		if (typeof item !== "object" || ![null, Object.prototype].includes(Object.getPrototypeOf(item))) {
			throw new Error("Non-JSON result");
		}
		const names = new Set<string>();
		return Object.fromEntries(Object.keys(item).map(key => {
			const data = field(item,key);
			// Keep the envelope intact even with one-character passwords. Arbitrary
			// data, including tool arguments, is not part of the wire envelope.
			const wire = shape === "message" || shape === "block";
			const name = wire ? key : registry.text(key,generation);
			if (names.has(name)) throw new Error("Ambiguous redacted result");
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
		throw new Error("Untrusted output path");
	}
	const root = await realpath(tmpdir());
	if (await realpath(path) !== resolve(root, name)) throw new Error("Redirected file");
	const initial = await lstat(path, { bigint: true });
	if (!initial.isFile() || initial.nlink !== 1n || initial.size > 16n * 1024n * 1024n
		|| (process.getuid && initial.uid !== BigInt(process.getuid()))) throw new Error("Unsafe file");
	const file = await open(path, constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
	try {
		async function verify() {
			for (const stat of [await file.stat({bigint:true}), await lstat(path,{bigint:true})]) {
				if (!stat.isFile() || stat.dev !== initial.dev || stat.ino !== initial.ino || stat.nlink !== 1n) {
					throw new Error("Output file changed");
				}
			}
		}
		await verify();
		const bytes = await file.readFile();
		if (BigInt(bytes.length) !== initial.size) throw new Error("Output size changed");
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

type Result = ToolResultEventResult & { toolName: string };
export async function cleanToolResult(event: Result, registry: RedactionRegistry): Promise<ToolResultEventResult> {
	try {
		const paths = new Set<string>();
		for (const item of [event.details, event.structuredContent]) {
			if (item == null || typeof item !== "object") continue;
			for (const name of ["fullOutputPath", "full_output_path"]) {
				const field = Object.getOwnPropertyDescriptor(item, name);
				if (field && !("value" in field)) throw new Error("Unexpected accessor");
				if (field?.value == null) continue;
				if (typeof field.value !== "string") throw new Error("Unexpected file reference");
				paths.add(field.value);
			}
		}
		if (paths.size > 1) throw new Error("Conflicting files");
		for (const path of paths) await scrubFile(path, event.toolName, registry);
		return {
			content: clean(event.content, registry, registry.generation,"blocks"), details: clean(event.details, registry),
			structuredContent: clean(event.structuredContent, registry),
		};
	} catch {
		// In Pi 1.6 throwing would leave the original event in place. Overwrite
		// details explicitly; replacing content also drops structuredContent.
		return {isError:true, content:[{type:"text",text:"Vault withheld unsafe tool output."}], details:{withheld:true}};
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

export function installRedactionHooks(pi: ExtensionAPI): void {
	const transcript = new TranscriptFilter(redactions);
	pi.on("tool_result", event => redactions.generation ? cleanToolResult(event, redactions) : undefined);
	pi.on("context_with_system", event => {
		try { return {messages:transcript.filter(event.messages)}; }
		catch { return {messages:event.messages.filter(m => m.role === "system")}; }
	});
	pi.on("session_tree", () => transcript.clear());
	pi.on("session_start", () => transcript.clear());
}
