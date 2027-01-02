import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { cleanToolResult } from "../security/redaction-hooks.js";
import { RedactionRegistry } from "../security/redaction-registry.js";

const registry = new RedactionRegistry();
const secret = "synthetic-receipt-396";
registry.register(secret);
const logPath = join(tmpdir(), "pi-fabric-shell-a23BcD", "output.log");
function receipt(toolName = "powershell") {
	return {
		toolName, toolCallId: "fabric_1", parentToolCallId: "outer", isError: false,
		content: [{type: "text" as const, text: `${secret} ${logPath}`}],
		details: {running: true, taskId: randomUUID(), elapsedMs: 123, pid: 1234, logPath, fullOutputPath: logPath},
	};
}

describe("Fabric shell submission receipts (#396)", () => {
	it("returns independent handles without forwarding snapshots, PIDs or live logs", async () => {
		const batch = [receipt(), receipt("bash")];
		batch[1]!.details.running = false; // exited during handoff; not proof of success
		const results = await Promise.all(batch.map(e => cleanToolResult(e, registry)));
		for (const [index, result] of results.entries()) {
			const {taskId, running} = batch[index]!.details;
			expect(result.isError).not.toBe(true);
			expect(result.details).toEqual({taskId, running, degraded: true, reason: "FABRIC_TASK_METADATA_ONLY"});
			expect(result.structuredContent).toBeUndefined();
			expect(JSON.stringify(result.content)).toContain(taskId);
			expect(JSON.stringify(result)).not.toContain(secret);
			expect(JSON.stringify(result)).not.toContain("output.log");
		}
	});
	it("rejects mismatched paths, forged fields and non-Fabric calls", async () => {
		const e = receipt();
		const d = e.details;
		for (const input of [
			{...e, toolName: "other"}, {...e, toolCallId: "other"}, {...e, parentToolCallId: undefined},
			{...e, structuredContent: {fullOutputPath: logPath}},
			...[{taskId: secret}, {running: "false"}, {elapsedMs: NaN}, {logPath: secret},
				{full_output_path: logPath}, {logPath: secret, fullOutputPath: secret},
				{logPath: logPath + ".bak", fullOutputPath: logPath + ".bak"},
			].map(fields => ({...e, details: {...d, ...fields}})),
		]) {
			const result = await cleanToolResult(input, registry);
			expect(result).toMatchObject({isError: true, details: {withheld: true}});
			expect(JSON.stringify(result)).not.toContain(secret);
		}
	});
	it("does not call getters, expose a known task ID or convert failures into success", async () => {
		const e = receipt();
		let accessed = false;
		const bad = {...e, details: {...e.details, get taskId() { accessed = true; return randomUUID(); }}};
		expect((await cleanToolResult(bad, registry)).isError).toBe(true);
		expect(accessed).toBe(false);
		expect((await cleanToolResult({...e, isError: true}, registry)).isError).toBe(true);
		const sensitive = new RedactionRegistry();
		sensitive.register(e.details.taskId);
		const result = await cleanToolResult(e, sensitive);
		expect(JSON.stringify(result)).not.toContain(e.details.taskId);
	});
});
