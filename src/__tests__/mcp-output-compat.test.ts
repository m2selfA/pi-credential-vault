import {describe, expect, it} from "vitest";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {cleanToolResult} from "../security/redaction-hooks.js";
import {RedactionRegistry} from "../security/redaction-registry.js";

const registry = new RedactionRegistry();
const key = "fixture-key-90837";
registry.register(key);
const path = join(tmpdir(),"pi-mcp-0123456789abcdef.txt");
const event = (text:string) => {
	const spill = Buffer.byteLength(text)>20480;
	return {toolName:"mcp__github__read",details:{server:"github",tool:"read",...(spill?{fullOutputPath:path}:{})},
		content:[{type:"text" as const,text:spill?`unsafe fragment [Full output: ${path}]`:text}],
		structuredContent:{content:[{type:"text",text}],structuredContent:{nested:key}}};
};

describe("Pi MCP text contract",()=>{
	it.each([20479,20480,20481,65536,1048576])("preserves sanitized text and script channels at %i bytes",async n=>{
		const out=await cleanToolResult(event("x".repeat(n)),registry,true);
		expect(out.details).toMatchObject(n>20480?{reason:"MCP_PREVIEW_ONLY"}:{server:"github"});
		expect(out.structuredContent).toMatchObject({structuredContent:{nested:"[REDACTED]"}});
		expect(JSON.stringify(out)).not.toContain("pi-mcp-");
	});
	it("redacts before slicing UTF-8, even across the original cut; preserves upstream errors",async()=>{
		const text=key+"x".repeat(10236-key.length)+key+"雪".repeat(8000)+key;
		const out=await cleanToolResult({...event(text),isError:true},registry,true);
		expect(out.isError).toBe(true);
		const body=out.content?.[0];
		expect(body?.type).toBe("text");
		if(body?.type==="text") expect(Buffer.byteLength(body.text)).toBeLessThanOrEqual(20480);
		expect(JSON.stringify(out)).not.toMatch(/fixture-key|unsafe fragment|�/);
	});
	it("strict, unsupported and accessor cases fail closed",async()=>{
		const e=event("x".repeat(25000));
		expect((await cleanToolResult(e,registry)).details).toMatchObject({withheld:true,reason:"OUTPUT_PATH_UNTRUSTED"});
		e.structuredContent.content[0]!.type="image";
		expect((await cleanToolResult(e,registry,true)).details).toMatchObject({withheld:true});
		let ran=false;
		Object.defineProperty(e.structuredContent,"extra",{enumerable:true,get(){ran=true;}});
		expect((await cleanToolResult(e,registry,true)).details).toMatchObject({reason:"UNSAFE_ACCESSOR"});
		expect(ran).toBe(false);
	});
});
