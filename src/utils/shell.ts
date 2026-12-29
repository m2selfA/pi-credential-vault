/**
 * Cross-platform shell invocation and env-injecting command execution helpers.
 *
 * Uses `node:child_process.spawn` directly with `{ ...process.env, ...env }`
 * because Pi's built-in `pi.exec` does not forward `options.env`.
 */
import { spawn } from "node:child_process";
import { constants as osConstants } from "node:os";
import { StringDecoder } from "node:string_decoder";
import { getPowerShellConfig, getShellConfig } from "@earendil-works/pi-coding-agent";

export interface ShellInvocation {
	readonly shell: string;
	readonly args: string[];
}

export function getShellInvocation(command: string): ShellInvocation {
	if (process.platform === "win32") {
		try {
			const ps = getPowerShellConfig();
			return { shell: ps.shell, args: [...ps.args, command] };
		} catch {
			// Fallback to bash or cmd.exe if PowerShell cannot be resolved
			try {
				const sh = getShellConfig();
				return { shell: sh.shell, args: [...sh.args, command] };
			} catch {
				const comspec = process.env.ComSpec || "cmd.exe";
				return { shell: comspec, args: ["/d", "/s", "/c", command] };
			}
		}
	}

	const sh = getShellConfig();
	return { shell: sh.shell, args: [...sh.args, command] };
}

export interface ExecWithEnvResult {
	readonly stdout: string;
	readonly stderr: string;
	readonly code: number | null;
	readonly killed: boolean;
}

export async function execCommandWithEnv(
	command: string,
	args: readonly string[],
	options: {
		cwd: string;
		env?: Readonly<Record<string, string>>;
		signal?: AbortSignal;
		timeoutMs?: number;
		maxBufferBytes?: number;
		stdin?: string;
	},
): Promise<ExecWithEnvResult> {
	const maxBuffer = options.maxBufferBytes ?? 4 * 1024 * 1024;
	options.signal?.throwIfAborted();
	const mergedEnv: NodeJS.ProcessEnv = { ...process.env };
	// Do not leak vault identities or CLI session tokens along with a binding.
	for (const name of Object.keys(mergedEnv)) {
		if (/^(PI_VAULT_AGE_KEY|OP_SERVICE_ACCOUNT_TOKEN|OP_CONNECT_TOKEN|OP_SESSION(?:_.*)?)$/i.test(name)) delete mergedEnv[name];
		if (process.platform === "win32" && Object.keys(options.env ?? {}).some(k => name.toUpperCase() === k.toUpperCase())) delete mergedEnv[name];
	}
	Object.assign(mergedEnv,options.env);

	return new Promise<ExecWithEnvResult>((resolve) => {
		const proc = spawn(command, [...args], {
			cwd: options.cwd,
			env: mergedEnv,
			shell: false,
			windowsHide: true,
			stdio: [options.stdin === undefined ? "ignore" : "pipe", "pipe", "pipe"],
		});

		const stdoutDecoder = new StringDecoder("utf8");
		const stderrDecoder = new StringDecoder("utf8");
		let stdout = "";
		let stderr = "";
		let totalBytes = 0;
		let truncated = false;
		let killed = false;
		let settled = false;
		let timeoutId: ReturnType<typeof setTimeout> | undefined;
		let forceKillId: ReturnType<typeof setTimeout> | undefined;

		const killProcess = () => {
			if (killed) return;
			killed = true;
			try {
				proc.kill("SIGTERM");
			} catch {
				// Ignore kill failures on exited processes
			}
			forceKillId = setTimeout(() => {
				if (proc.exitCode === null && proc.signalCode === null) {
					try {
						proc.kill("SIGKILL");
					} catch {
						// Ignore
					}
				}
			}, 3000);
		};

		const cleanup = () => {
			if (timeoutId) clearTimeout(timeoutId);
			if (forceKillId) clearTimeout(forceKillId);
			options.signal?.removeEventListener("abort", killProcess);
		};

		const take = (chunk: Buffer): Buffer | undefined => {
			if (truncated) return undefined;
			const remaining = maxBuffer - totalBytes;
			if (chunk.length <= remaining) {
				totalBytes += chunk.length;
				return chunk;
			}
			truncated = true;
			proc.stdout?.destroy();
			proc.stderr?.destroy();
			killProcess();
			return remaining > 0 ? chunk.subarray(0, remaining) : undefined;
		};

		proc.stdout?.on("data", (data: Buffer) => {
			const part = take(data);
			if (part) stdout += stdoutDecoder.write(part);
		});

		proc.stderr?.on("data", (data: Buffer) => {
			const part = take(data);
			if (part) stderr += stderrDecoder.write(part);
		});

		if (options.signal) {
			if (options.signal.aborted) {
				killProcess();
			} else {
				options.signal.addEventListener("abort", killProcess, { once: true });
			}
		}

		if (options.timeoutMs && options.timeoutMs > 0) {
			timeoutId = setTimeout(killProcess, options.timeoutMs);
		}

		if (options.stdin !== undefined && proc.stdin) {
			proc.stdin.on("error", killProcess);
			proc.stdin.end(options.stdin, "utf8");
		}

		proc.on("error", (err: Error) => {
			if (settled) return;
			settled = true;
			cleanup();
			resolve({
				stdout,
				stderr: stderr || err.message,
				code: 1,
				killed,
			});
		});

		proc.on("close", (code, signalCode) => {
			if (settled) return;
			settled = true;
			cleanup();
			if (!truncated) {
				stdout += stdoutDecoder.end();
				stderr += stderrDecoder.end();
			}
			const exitCode =
				code ??
				(signalCode ? 128 + (osConstants.signals[signalCode] ?? 0) : 1);
			resolve({
				stdout: killed ? "" : stdout,
				stderr: killed ? "Vault withheld incomplete process output." : stderr,
				code: truncated && exitCode === 0 ? 1 : exitCode,
				killed,
			});
		});
	});
}
