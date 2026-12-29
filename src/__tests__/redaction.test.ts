import { randomBytes } from "node:crypto";
import { linkSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { redactSecrets } from "../services/vault-service.js";

const value = 'X?+雪\\";?867ZZ';
const redact = (s: string) => redactSecrets(s, [{ id: "demo", value }]);

import { RedactionRegistry } from "../security/redaction-registry.js";
import { cleanToolResult, TranscriptFilter } from "../security/redaction-hooks.js";

function event(path?: string) {
	return {
		toolName:"bash", content:[{type:"text" as const, text:value}],
		details:{nested:[value], fullOutputPath:path},
		structuredContent:{alias:Buffer.from(value).toString("base64"), ...(path ? {full_output_path:path} : {})},
	};
}
const file = () => join(tmpdir(), `pi-bash-${randomBytes(8).toString("hex")}.log`);

describe("tool result and transcript protection", () => {
	const registry = new RedactionRegistry();
	registry.register(value);
	it("scrubs all return channels and the linked SDK output file", async () => {
		const path = file();
		writeFileSync(path, `before ${value} after`, {flag:"wx"});
		try {
			const result = await cleanToolResult(event(path), registry);
			expect(result.content).toEqual([{type:"text",text:"[REDACTED]"}]);
			expect(result.details).toMatchObject({nested:["[REDACTED]"]});
			expect(result.structuredContent).toMatchObject({alias:"[REDACTED]"});
			expect(readFileSync(path,"utf8")).toBe("before [REDACTED] after");
		} finally { unlinkSync(path); }
	});
	it("withholds unsafe paths, missing files, and cycles without returning their values", async () => {
		const cyclic: Record<string, unknown> = {value};
		cyclic.more = cyclic;
		for (const e of [event(file()), event(join(tmpdir(), "unrelated.txt")), {...event(),details:cyclic}]) {
			const result = await cleanToolResult(e, registry);
			expect(result).toMatchObject({isError: true, details:{withheld:true}});
			expect(result.structuredContent).toBeUndefined();
			expect(JSON.stringify(result)).not.toContain(Buffer.from(value).toString("base64"));
		}
	});
	it("preserves SDK protocol keys and role/type metadata with single-letter secrets", async () => {
		const tiny = new RedactionRegistry();
		tiny.register("e");
		const message = {role:"user",content:[{type:"text",text:"here"}]};
		const filter = new TranscriptFilter(tiny);
		expect(filter.filter([message])).toEqual([{role:"user",content:[{type:"text",text:"h[REDACTED]r[REDACTED]"}]}]);
		expect((await cleanToolResult({toolName:"read", content:[{type:"text", text:"ee"}]}, tiny)).content)
			.toEqual([{type:"text",text:"[REDACTED][REDACTED]"}]);
	});
	it("cleans credentials in data keys while retaining protocol fields", async () => {
		const local = new RedactionRegistry();
		local.register("SensitiveIdentifier999");
		const out = await cleanToolResult({toolName:"example",details:{SensitiveIdentifier999:true},structuredContent:{debug_SensitiveIdentifier999:1}},local);
		expect(out.details).toEqual({"[REDACTED]":true});
		expect(out.structuredContent).toEqual({"debug_[REDACTED]":1});
	});
	it("withholds a key collision instead of discarding one of the fields",async () => {
		const local = new RedactionRegistry();
		local.register("identifier-one");
		local.register("identifier-two");
		const result = await cleanToolResult({toolName:"http",details:{"identifier-one":1,"identifier-two":2}},local);
		expect(result).toMatchObject({isError:true,details:{withheld:true}});
	});
	it("never runs an array accessor when handling an arbitrary tool result",async () => {
		let called = false;
		const meta:unknown[] = [];
		Object.defineProperty(meta,0,{enumerable:true,get(){ called = true; return value; }});
		expect(await cleanToolResult({toolName:"read",details:meta},registry)).toMatchObject({isError:true,details:{withheld:true}});
		expect(called).toBe(false);
	});
	it("never rewrites multiply linked files", async () => {
		const a = file(), b = file();
		writeFileSync(a, value, {flag:"wx"});
		try {
			linkSync(a,b);
			try {
				expect((await cleanToolResult(event(b),registry)).isError).toBe(true);
				expect(readFileSync(a,"utf8")).toBe(value);
			} finally { unlinkSync(b); }
		} finally { unlinkSync(a); }
	});
	it("retains a stable previous prefix but redacts a second identical message", () => {
		const local = new RedactionRegistry();
		const filter = new TranscriptFilter(local);
		const a = {role:"user",content:"a unique synthetic token"};
		const sys = {role:"system",content:a.content};
		expect(filter.filter([sys,a])).toEqual([sys,a]);
		local.register(a.content);
		expect(filter.filter([sys,a,{...a}])).toEqual([sys,a,{role:"user",content:"[REDACTED]"}]);
		filter.clear();
		expect(filter.filter([a])[0]?.content).toBe("[REDACTED]");
	});
});
describe("registered secrets", () => {
	it("handles JSON, URI, hex, and Basic with all three byte offsets", () => {
		const buf = Buffer.from(value);
		for (const token of [value, JSON.stringify(value).slice(1,-1), encodeURIComponent(value),
			buf.toString("hex"), buf.toString("hex").toUpperCase(), buf.toString("base64"), buf.toString("base64url")]) {
			expect(redact(token)).toBe("[REDACTED:demo]");
		}
		for (const prefix of ["a:", "ab:", "abc:"]) {
			for (const encoding of ["base64", "base64url"] as const) {
				const s = Buffer.from(prefix + value + "!").toString(encoding);
				expect(redact(s)).toContain("[REDACTED:demo]");
			}
		}
	});
	it("replaces even tiny literals but not their encodings, without reprocessing markers", () => {
		expect(redactSecrets("42 ND I= NDI= 3432", [{id:"pin",value:"42"}])).toBe("[REDACTED:pin] ND I= NDI= 3432");
		expect(redactSecrets("abcdef", [{id:"abcdef",value:"abcdef"}])).toBe("[REDACTED:abcdef]");
	});
});
