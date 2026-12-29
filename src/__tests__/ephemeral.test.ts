import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EphemeralStore, type Envelope } from "../security/ephemeral-store.js";

const value = "temporary-synthetic-密码";
const entry = {type:"secret" as const, value, envVar:"DEMO", description:"for a temporary check"};
let dir: string;
let vault: EphemeralStore;
let history: Envelope[];
const start = () => new EphemeralStore(dir, record => history.push(record));
beforeEach(() => {
	dir = mkdtempSync(join(tmpdir(),"pi-ephemeral-check-"));
	history = [];
	vault = start();
});
afterEach(() => {
	vault.close();
	vi.useRealTimers();
	rmSync(dir,{force:true,recursive:true});
});

describe("temporary session credentials", () => {
	it("round trips via sealed session state and a separate key, never the process environment", () => {
		vault.put("db",entry,Date.now()+60000);
		expect(JSON.stringify(history)).not.toContain(value);
		expect(history).toHaveLength(1);
		expect(Object.values(process.env)).not.toContain(value);
		const [key] = readdirSync(dir);
		expect(readFileSync(join(dir,key!)).includes(Buffer.from(value))).toBe(false);
		vault.close();
		vault = start();
		vault.restore([]);
		expect(vault.get("db")).toBeUndefined();
		vault.restore(JSON.parse(JSON.stringify(history)));
		expect(vault.get("db")?.entry).toMatchObject(entry);
		expect(JSON.stringify(vault.list())).not.toContain(value);
		expect(vault.forget("db")).toBe(true);
		expect(readdirSync(dir)).toEqual([]);
		vault.restore(history);
		expect(vault.get("db")).toBeUndefined();
	});
	it("removes expired keys and rejects replay after reloading the original branch", () => {
		vi.useFakeTimers();
		vault.put("db",entry,Date.now()+3000);
		vi.advanceTimersByTime(3000);
		expect(vault.get("db")).toBeUndefined();
		expect(readdirSync(dir)).toEqual([]);
		vault.restore(history);
		expect(vault.get("db")).toBeUndefined();
	});
	it("rejects altered envelopes without revoking another branch's key", () => {
		vault.put("db",entry,Date.now()+60000);
		const orig = history[0]!;
		for (const patch of [{id:"changed"},{expiresAt:orig.expiresAt+1},{keyId:"../other"},{ciphertext:"AAAA"},{tag:""}]) {
			vault.restore([{...orig,...patch}]);
			expect(vault.list()).toEqual([]);
		}
		vault.restore(history);
		expect(vault.get("db")?.entry.value).toBe(value);
	});
	it("a second reader observes revocation immediately and append failure leaves no key", () => {
		const other = start();
		vault.put("new",entry,Date.now()+60000);
		other.restore(history);
		vault.forget("new");
		expect(other.get("new")).toBeUndefined();
		other.close();
		const broken = new EphemeralStore(dir, () => { throw new Error("session unavailable"); });
		expect(() => broken.put("bad",entry,Date.now()+60000)).toThrow();
		expect(readdirSync(dir)).toEqual([]);
		broken.close();
	});
});
