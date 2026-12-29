import { lstatSync, mkdirSync, rmdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

// Instance-local queues do not serialize two Pi sessions. Queue within this
// module, then claim a directory exclusively against other cooperating writers.
// A crash leaves a visible lock: never take it over based on elapsed time.
const writes = new Map<string,Promise<void>>();
export async function withStorageLock<T>(name:string, write:()=>Promise<T>):Promise<T> {
	const path = resolve(name);
	const key = process.platform === "win32" ? path.toLowerCase() : path;
	const previous = writes.get(key) ?? Promise.resolve();
	const result = previous.then(async () => {
		mkdirSync(dirname(path),{recursive:true,mode:0o700});
		try { mkdirSync(path,{mode:0o700}); }
		catch { throw new Error("Vault write lock unavailable. Check for another writer before retrying."); }
		const initial = lstatSync(path,{bigint:true});
		if (!initial.isDirectory()) throw new Error("Unsafe vault write lock.");
		try { return await write(); }
		finally {
			const current = lstatSync(path,{bigint:true});
			if (!current.isDirectory() || current.ino !== initial.ino || current.dev !== initial.dev) {
				throw new Error("Vault write lock changed. Inspect storage before retrying.");
			}
			rmdirSync(path);
		}
	});
	const tail = result.then(()=>undefined,()=>undefined);
	writes.set(key,tail);
	try { return await result; }
	finally { if (writes.get(key) === tail) writes.delete(key); }
}
