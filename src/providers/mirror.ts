/**
 * Provider discovery and metadata helpers for Pi 1.6+.
 *
 * Reads built-in providers from `@earendil-works/pi-ai/providers/all` and
 * discovers custom providers configured in `~/.pi/agent/models.json`.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Provider } from "@earendil-works/pi-ai";
import { builtinProviders } from "@earendil-works/pi-ai/providers/all";
import { getAgentDir } from "@earendil-works/pi-coding-agent";

/**
 * Return fresh instances of all built-in Pi providers.
 */
export function getBuiltinProvidersList(): Provider[] {
	return builtinProviders();
}

/**
 * Read custom provider IDs declared in ~/.pi/agent/models.json.
 * Returns an empty array if the file does not exist or cannot be parsed.
 */
export function readModelsJsonProviderIds(
	modelsPath: string = join(getAgentDir(), "models.json"),
): string[] {
	if (!existsSync(modelsPath)) {
		return [];
	}
	try {
		const raw = readFileSync(modelsPath, "utf-8").replace(/^\uFEFF/, "");
		// Strip single-line // and block /* */ comments safely outside strings
		const stripped = stripJsonComments(raw);
		const parsed: unknown = JSON.parse(stripped);
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
			return [];
		}
		const providers = (parsed as Record<string, unknown>).providers;
		if (!providers || typeof providers !== "object" || Array.isArray(providers)) {
			return [];
		}
		return Object.keys(providers);
	} catch {
		return [];
	}
}

function stripJsonComments(input: string): string {
	let result = "";
	let inString = false;
	let escaped = false;
	let inLineComment = false;
	let inBlockComment = false;

	for (let i = 0; i < input.length; i++) {
		const ch = input[i]!;
		const next = input[i + 1];

		if (inLineComment) {
			if (ch === "\n" || ch === "\r") {
				inLineComment = false;
				result += ch;
			}
			continue;
		}

		if (inBlockComment) {
			if (ch === "*" && next === "/") {
				inBlockComment = false;
				i++;
			}
			continue;
		}

		if (inString) {
			result += ch;
			if (escaped) {
				escaped = false;
			} else if (ch === "\\") {
				escaped = true;
			} else if (ch === '"') {
				inString = false;
			}
			continue;
		}

		if (ch === '"') {
			inString = true;
			result += ch;
			continue;
		}

		if (ch === "/" && next === "/") {
			inLineComment = true;
			i++;
			continue;
		}

		if (ch === "/" && next === "*") {
			inBlockComment = true;
			i++;
			continue;
		}

		result += ch;
	}

	return result;
}
