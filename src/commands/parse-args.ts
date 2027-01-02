/**
 * Argument parser for /vault commands.
 *
 * Splits raw input into a typed subcommand plus remaining args[], supporting
 * quoted strings and --key value / --flag options.
 */

const SUBCOMMANDS = [
	"show",
	"verify",
	"providers",
	"mcp",
	"setup",
	"import",
	"export",
	"describe",
	"inspect",
	"add",
	"forget",
	"revoke",
	"remove",
	"trust",
	"untrust",
	"path",
	"help",
] as const;

export type Subcommand = (typeof SUBCOMMANDS)[number];

const SUBCOMMAND_ALIASES: Readonly<Record<string, Subcommand>> = {
	set: "add",
	rm: "remove",
	delete: "remove",
	del: "remove",
	desc: "describe",
	info: "inspect",
};

export interface ParsedCommand {
	readonly subcommand: Subcommand;
	readonly args: readonly string[];
}

export function isSubcommand(value: string): value is Subcommand {
	return (SUBCOMMANDS as readonly string[]).includes(value);
}

/**
 * Tokenize raw shell-style arguments, preserving quoted substrings.
 */
export function tokenizeVaultArgs(raw: string): string[] {
	const tokens: string[] = [];
	let current = "";
	let quote: '"' | "'" | null = null;
	let escaped = false;
	let hasToken = false;

	for (let i = 0; i < raw.length; i++) {
		const ch = raw[i]!;

		if (escaped) {
			current += ch;
			escaped = false;
			hasToken = true;
			continue;
		}

		if (ch === "\\" && quote !== "'") {
			escaped = true;
			hasToken = true;
			continue;
		}

		if (quote) {
			if (ch === quote) {
				quote = null;
			} else {
				current += ch;
				hasToken = true;
			}
			continue;
		}

		if (ch === '"' || ch === "'") {
			quote = ch;
			hasToken = true;
			continue;
		}

		if (/\s/.test(ch)) {
			if (hasToken) {
				tokens.push(current);
				current = "";
				hasToken = false;
			}
			continue;
		}

		current += ch;
		hasToken = true;
	}

	if (hasToken) {
		tokens.push(current);
	}

	return tokens;
}

/**
 * Parse option flags (`--flag value`, `--flag=value`, or boolean `--flag`)
 * alongside positional arguments.
 */
export function parseFlagArgs(args: readonly string[]): {
	readonly positionals: string[];
	readonly flags: Record<string, string | boolean>;
} {
	const positionals: string[] = [];
	const flags: Record<string, string | boolean> = {};

	for (let i = 0; i < args.length; i++) {
		const token = args[i]!;
		if (token.startsWith("--") && token.length > 2) {
			const eqIdx = token.indexOf("=");
			if (eqIdx > 2) {
				const key = token.slice(2, eqIdx);
				const val = token.slice(eqIdx + 1);
				flags[key] = val;
			} else {
				const key = token.slice(2);
				const next = args[i + 1];
				if (next !== undefined && !next.startsWith("--")) {
					flags[key] = next;
					i++;
				} else {
					flags[key] = true;
				}
			}
		} else {
			positionals.push(token);
		}
	}

	return { positionals, flags };
}

/**
 * Parse raw command input into subcommand + args.
 * Returns undefined when input is empty or unrecognized.
 */
export function parseVaultArgs(raw: string): ParsedCommand | undefined {
	const tokens = tokenizeVaultArgs(raw.trim());
	if (tokens.length === 0) {
		return undefined;
	}

	const first = tokens[0];
	if (!first) {
		return undefined;
	}

	const lower = first.toLowerCase();
	const resolved = isSubcommand(lower)
		? lower
		: SUBCOMMAND_ALIASES[lower];

	if (!resolved) {
		return undefined;
	}

	return {
		subcommand: resolved,
		args: tokens.slice(1),
	};
}

export function getSubcommands(): readonly Subcommand[] {
	return SUBCOMMANDS;
}

export function getSubcommandDescription(cmd: Subcommand): string {
	switch (cmd) {
		case "mcp":
			return "Manage MCP server output and call policies";
		case "show":
			return "Backend status, stored credentials with descriptions, and managed providers";
		case "verify":
			return "Check backend health and description coverage";
		case "providers":
			return "List managed vs excluded providers";
		case "setup":
			return "Guided first-time setup";
		case "import":
			return "Import existing auth.json credentials into vault";
		case "export":
			return "Export credentials to another backend or rewrite current";
		case "describe":
			return "View or set description, usageHint, tags, and envVar for a credential";
		case "inspect":
			return "Show non-secret metadata details for a stored credential";
		case "revoke":
			return "Revoke external grants";
		case "forget":
			return "Revoke temporary credentials and their recovery keys";
		case "add":
			return "Add or update an API key or generic secret with description";
		case "remove":
			return "Remove a credential from the vault";
		case "trust":
			return "Allow vault_exec to use credential(s) or global --mode auto without prompting";
		case "untrust":
			return "Restore vault_exec confirmation prompt for credential(s) or global mode";
		case "path":
			return "Config and vault file locations";
		case "help":
			return "Usage summary";
	}
}
