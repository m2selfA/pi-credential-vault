import { execFileSync } from "node:child_process";
import { linkSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { normalizeExternalSources, ExternalSources } from "../services/external-sources.js";
import { helperEnvironment } from "../utils/helper-env.js";

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(),"pi-ext-provider-")); });
afterEach(() => { rmSync(dir,{recursive:true,force:true}); vi.useRealTimers(); });
const item = {id:"demo",file:".env.demo",key:"FAKE_TOKEN"};
const op = {executable:process.execPath,account:"example.1password.com",vaults:["Team"],
	items:[{id:"otp",reference:"op://Team/Example/one-time password?attribute=otp"}]};

describe("helper environments", () => {
	it("limits local helpers and keeps the proxy and signed-in session for op only", () => {
		const env = {Path:"bin",HOME:"fixture",PI_VAULT_AGE_KEY:"private",OTHER_TOKEN:"other",OP_SESSION_DEMO:"session",
			https_proxy:"http://invalid.example",NO_PROXY:"localhost",OP_CACHE:"true",NODE_OPTIONS:"unrelated"};
		expect(helperEnvironment("local",env)).toEqual({Path:"bin",HOME:"fixture"});
		expect(helperEnvironment("op",env)).toEqual({Path:"bin",HOME:"fixture",OP_SESSION_DEMO:"session",
			https_proxy:"http://invalid.example",NO_PROXY:"localhost",OP_CACHE:"false"});
		expect(env.OP_CACHE).toBe("true");
	});
	it.each(["OP_CONNECT_HOST","OP_CONNECT_TOKEN","OP_SERVICE_ACCOUNT_TOKEN"])("never falls back to another account when %s is present", name => {
		expect(() => helperEnvironment("op",{[name]:"synthetic"})).toThrow(/account/);
	});
});

describe("external sources", () => {
	it("lists explicit metadata only, warns for nonignored files, and sees rotation/revocation on every read", async () => {
		const source = new ExternalSources({dotenv:[item]});
		expect(source.search("demo")).toMatchObject([{id:"ext:demo",source:"external"}]);
		const path = join(dir,item.file);
		writeFileSync(path,"FAKE_TOKEN='fakesecret-token'\n");
		const meta = await source.describe("ext:demo",dir);
		expect(meta.warning).toMatch(/not.*ignored/i);
		expect(JSON.stringify([meta,source.search()])).not.toContain("fakesecret-token");
		expect(await source.read("ext:demo",dir)).toBe("fakesecret-token");
		writeFileSync(path,"FAKE_TOKEN=rotated-value\n");
		expect(await source.read("ext:demo",dir)).toBe("rotated-value");
		writeFileSync(path,"OTHER=none\n");
		await expect(source.read("ext:demo",dir)).rejects.toThrow(/unavailable/);
	});
	it("checks git ignore status and blocks hardlinks", async () => {
		execFileSync("git",["init","-q"],{cwd:dir});
		writeFileSync(join(dir,".gitignore"),".env*\n");
		const path = join(dir,item.file);
		writeFileSync(path,"FAKE_TOKEN=test-value");
		const source = new ExternalSources({dotenv:[item]});
		expect((await source.describe("ext:demo",dir)).warning).toBeUndefined();
		linkSync(path,join(dir,"other"));
		await expect(source.read("ext:demo",dir)).rejects.toThrow(/unavailable/);
	});
	it.each(["../.env", "a/../.env", "C:/temp/.env", "notes", "nested\\.env", ".env:stream", "/.env"])("rejects out of scope path %s", file => {
		expect(normalizeExternalSources({dotenv:[{...item,file}]})).toBeUndefined();
	});
	it("calls op with an account and allowlisted TOTP locator, never reuses an error or old value", async () => {
		const execute = vi.fn().mockResolvedValueOnce("174510").mockResolvedValueOnce("921773").mockRejectedValue(new Error("synthetic private stderr"));
		const provider = new ExternalSources({onePassword:op},execute);
		expect(provider.search()).toHaveLength(1);
		expect(execute).not.toHaveBeenCalled();
		expect(await provider.read("ext:otp",dir)).toBe("174510");
		expect(await provider.read("ext:otp",dir)).toBe("921773");
		expect(execute.mock.calls[0]?.[1]).toEqual(["read","--account",op.account,"--no-newline",op.items[0]!.reference]);
		await expect(provider.read("ext:otp",dir)).rejects.toThrow(/^External secret unavailable/);
		expect(execute).toHaveBeenCalledTimes(3);
	});
	it("rejects extra source fields instead of storing inline secret material",() => {
		expect(normalizeExternalSources({dotenv:[{...item,value:"not-allowed"}]})).toBeUndefined();
		expect(normalizeExternalSources({onePassword:{...op,token:"not-allowed"}})).toBeUndefined();
	});
	it("rejects malformed restrictions, implicit accounts, duplicate aliases and disallowed vaults", () => {
		for (const onePassword of [{...op,vaults:[]},{...op,vaults:["Other"]},{...op,account:""},{...op,items:[...op.items,...op.items]},
			{...op,executable:"./op"},{...op,vaults:[null]},{...op,items:[{id:"abc",reference:"op://Team/x/y?attribute=other"}]}]) {
			expect(normalizeExternalSources({onePassword})).toBeUndefined();
		}
	});
});
