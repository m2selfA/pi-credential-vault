import { execFileSync } from "node:child_process";
import { helperEnvironment } from "../utils/helper-env.js";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { normalizeCredentialEntry, summarizeCredential } from "../entries.js";
import type { SecretEntry } from "../types.js";
import { redactions } from "./redaction-registry.js";

export const ENTRY_TYPE = "pi-vault-ephemeral-v1";
export const VALID_ID = /^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,95}$/;
export interface Envelope {
	id: string;
	expiresAt: number;
	keyId: string;
	nonce: string;
	ciphertext: string;
	tag: string;
}
interface Held {
	record: Envelope;
	entry: SecretEntry;
	keyHash: string;
}
const KEY_NAME = /^(\d{13})-[a-f0-9]{32}\.key$/;
const aad = (r: Envelope) => Buffer.from(JSON.stringify([ENTRY_TYPE, r.id, r.keyId, r.expiresAt]));
// Cheap negative check before starting DPAPI on untrusted session data.
// This is NOT authentication: GCM verification must still succeed.
const envelopeHash = (r: Envelope) => createHash("sha256").update(aad(r))
	.update(JSON.stringify([r.nonce,r.tag,r.ciphertext])).digest();
const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");

// On Windows mode 0600 is not an ACL. Wrap just the per-record key using
// CurrentUser DPAPI. The fixed script receives the key via stdin, not argv.
function osKey(key: Buffer, operation: "Protect" | "Unprotect"): Buffer {
	if (process.platform !== "win32") return Buffer.from(key);
	const script = `$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; ` +
		`$b=[Convert]::FromBase64String([Console]::In.ReadToEnd()); ` +
		`[Console]::Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::${operation}($b,$null,'CurrentUser')))`;
	try {
		// A fixed installation path only, never a cwd-relative executable or PATH lookup.
		const modern = join(process.env.ProgramFiles ?? "C:\\Program Files", "PowerShell", "7", "pwsh.exe");
		const exe = existsSync(modern) ? modern : join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
		const data = execFileSync(exe, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
			env:helperEnvironment("local"), input:key.toString("base64"), windowsHide:true, timeout:10000, maxBuffer:16384,
			stdio:["pipe","pipe","ignore"], encoding:"utf8",
		});
		if (!/^[A-Za-z0-9+/]+={0,2}$/.test(data)) throw new Error();
		return Buffer.from(data,"base64");
	} catch { throw new Error("Vault key protection failed; refusing a plaintext fallback."); }
}

function isEnvelope(input: unknown): input is Envelope {
	if (!input || typeof input !== "object") return false;
	const r = input as Envelope;
	return typeof r.id === "string" && VALID_ID.test(r.id) && typeof r.keyId === "string" && /^[a-f0-9]{32}$/.test(r.keyId)
		&& Number.isSafeInteger(r.expiresAt) && /^\d{13}$/.test(String(r.expiresAt)) && typeof r.nonce === "string"
		&& typeof r.tag === "string" && typeof r.ciphertext === "string" && r.ciphertext.length <= 128 * 1024
		&& Buffer.from(r.nonce,"base64").length === 12 && Buffer.from(r.tag,"base64").length === 16;
}

// One key file per random id, not a read/modify/write shared JSON file.
// Only branch-local session entries can populate the active set.
export class EphemeralStore {
	private readonly active = new Map<string, Held>();
	private readonly timers = new Map<string, NodeJS.Timeout>();
	constructor(private readonly dir: string, private readonly append: (record: Envelope) => void) {}
	private name(r: Envelope): string { return `${r.expiresAt}-${r.keyId}.key`; }
	private ensureDir(): void {
		mkdirSync(this.dir,{recursive:true,mode:0o700});
		const st = lstatSync(this.dir);
		if (!st.isDirectory() || (process.getuid && (st.uid !== process.getuid() || (st.mode & 0o077)))) {
			throw new Error("Unsafe temporary vault directory.");
		}
	}
	private readKey(record: Envelope): Buffer {
		if (!isEnvelope(record) || record.expiresAt <= Date.now()) throw new Error("Invalid or expired credential.");
		const path = join(this.dir,this.name(record));
		const st = lstatSync(path);
		if (!st.isFile() || st.nlink !== 1 || st.size > 8192 || (process.getuid && (st.uid !== process.getuid() || (st.mode & 0o077)))) {
			throw new Error("Unsafe key file.");
		}
		const file = readFileSync(path);
		if (!file.subarray(0, 32).equals(envelopeHash(record))) throw new Error("Unmatched session entry.");
		return file.subarray(32);
	}
	private removeKey(name: string): void {
		if (!KEY_NAME.test(name)) throw new Error("Unexpected key name");
		try { unlinkSync(join(this.dir,name)); }
		catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw new Error("Could not remove temporary vault key."); }
		clearTimeout(this.timers.get(name));
		this.timers.delete(name);
	}
	private schedule(name: string, expiresAt: number): void {
		if (this.timers.has(name)) return;
		const timer = setTimeout(() => {
			this.timers.delete(name);
			if (Date.now() < expiresAt) return this.schedule(name, expiresAt);
			for (const [id, item] of this.active) if (this.name(item.record) === name) this.active.delete(id);
			try { this.removeKey(name); } catch { /* access denied by deadline; sweep retries on startup */ }
		}, Math.max(1, Math.min(expiresAt-Date.now(), 86400000)));
		this.timers.set(name, timer.unref());
	}
	put(id: string, entry: SecretEntry, expiresAt: number): void {
		if (!VALID_ID.test(id) || !entry.value || this.get(id) || !Number.isSafeInteger(expiresAt)
			|| expiresAt <= Date.now() || expiresAt > Date.now()+86400000) throw new Error("Invalid or duplicate temporary credential.");
		this.ensureDir();
		const key = randomBytes(32), nonce = randomBytes(12);
		const record: Envelope = {id,expiresAt,keyId:randomBytes(16).toString("hex"),nonce:nonce.toString("base64"),tag:"",ciphertext:""};
		try {
			const cipher = createCipheriv("aes-256-gcm",key,nonce);
			cipher.setAAD(aad(record));
			record.ciphertext = Buffer.concat([cipher.update(JSON.stringify(entry),"utf8"),cipher.final()]).toString("base64");
			record.tag = cipher.getAuthTag().toString("base64");
			const stored = osKey(key,"Protect");
			const name = this.name(record);
			writeFileSync(join(this.dir,name),Buffer.concat([envelopeHash(record),stored]),{flag:"wx",mode:0o600,flush:true});
			try {
				const keyHash = digest(stored);
				if (digest(this.readKey(record)) !== keyHash) throw new Error();
				this.append({...record});
				this.active.set(id,{record,entry:{...entry},keyHash});
				this.schedule(name,expiresAt);
				redactions.register(entry.value);
			} catch { this.removeKey(name); throw new Error("Temporary credential was not recorded."); }
			finally { stored.fill(0); }
		} finally { key.fill(0); }
	}
	get(id: string): {entry:SecretEntry; expiresAt:number; keyId:string} | undefined {
		const held = this.active.get(id);
		if (!held) return undefined;
		try {
			if (digest(this.readKey(held.record)) !== held.keyHash) throw new Error();
			return {entry:{...held.entry}, expiresAt:held.record.expiresAt, keyId:held.record.keyId};
		} catch { this.active.delete(id); return undefined; }
	}
	activeIds() {
		return [...this.active].filter(([,h])=>h.record.expiresAt>Date.now()).map(([id])=>id);
	}
	list() {
		return [...this.active.keys()].flatMap(id => {
			const item = this.get(id);
			return item ? [{...summarizeCredential(id,item.entry),source:"ephemeral" as const,expiresAt:item.expiresAt}] : [];
		});
	}
	forget(id: string): boolean {
		const item = this.active.get(id);
		if (!item) return false;
		this.removeKey(this.name(item.record));
		this.active.delete(id);
		return true;
	}
	restore(branch: readonly unknown[]): void {
		this.active.clear();
		if (!existsSync(this.dir)) return;
		this.ensureDir();
		// Only scan this private directory; never derive deletion paths from session input.
		for (const name of readdirSync(this.dir)) {
			const match = KEY_NAME.exec(name);
			if (!match) continue;
			const expires = Number(match[1]);
			if (expires <= Date.now()) this.removeKey(name);
			else this.schedule(name,expires);
		}
		for (const record of branch) {
			if (!isEnvelope(record)) continue;
			this.active.delete(record.id);
			try {
				const stored = this.readKey(record);
				const key = osKey(stored,"Unprotect");
				try {
					const decipher = createDecipheriv("aes-256-gcm",key,Buffer.from(record.nonce,"base64"));
					decipher.setAAD(aad(record));
					decipher.setAuthTag(Buffer.from(record.tag,"base64"));
					const data = Buffer.concat([decipher.update(Buffer.from(record.ciphertext,"base64")), decipher.final()]);
					const entry = normalizeCredentialEntry(JSON.parse(data.toString("utf8")));
					if (entry?.type !== "secret" || !entry.value || record.expiresAt <= Date.now()) continue;
					this.active.set(record.id,{entry,record:{...record},keyHash:digest(stored)});
					redactions.register(entry.value);
				} finally { key.fill(0); stored.fill(0); }
			} catch { /* Missing, expired, revoked or corrupt: never fall back to older data. */ }
		}
	}
	close(): void {
		for (const timer of this.timers.values()) clearTimeout(timer);
		this.timers.clear();
		this.active.clear();
	}
}
