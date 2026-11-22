import { describe, expect, it } from "vitest";
import {
	getSubcommandDescription,
	getSubcommands,
	isSubcommand,
	parseFlagArgs,
	parseVaultArgs,
	tokenizeVaultArgs,
} from "../commands/parse-args.js";

describe("tokenizeVaultArgs & parseFlagArgs", () => {
	it("splits quoted strings and escapes cleanly", () => {
		const tokens = tokenizeVaultArgs(
			'add github-work --desc "Work GitHub PAT" --when \'Use for acme-corp\'',
		);
		expect(tokens).toEqual([
			"add",
			"github-work",
			"--desc",
			"Work GitHub PAT",
			"--when",
			"Use for acme-corp",
		]);
	});

	it("parses positional args, value flags, = flags, and boolean flags", () => {
		const parsed = parseFlagArgs([
			"github-work",
			"--type=secret",
			"--env",
			"GITHUB_TOKEN",
			"--prune",
		]);
		expect(parsed.positionals).toEqual(["github-work"]);
		expect(parsed.flags).toEqual({
			type: "secret",
			env: "GITHUB_TOKEN",
			prune: true,
		});
	});
});

describe("parseVaultArgs", () => {
	it("returns undefined for empty or whitespace-only string", () => {
		expect(parseVaultArgs("")).toBeUndefined();
		expect(parseVaultArgs("   ")).toBeUndefined();
	});

	it("returns undefined for unrecognized subcommand", () => {
		expect(parseVaultArgs("bogus")).toBeUndefined();
	});

	it("parses simple subcommands and normalizes case", () => {
		expect(parseVaultArgs("show")).toEqual({ subcommand: "show", args: [] });
		expect(parseVaultArgs("SHOW")).toEqual({ subcommand: "show", args: [] });
		expect(parseVaultArgs("  verify  ")).toEqual({
			subcommand: "verify",
			args: [],
		});
	});

	it("resolves subcommand aliases", () => {
		expect(parseVaultArgs("set mykey --value abc")?.subcommand).toBe("add");
		expect(parseVaultArgs("rm mykey")?.subcommand).toBe("remove");
		expect(parseVaultArgs("desc mykey hello")?.subcommand).toBe("describe");
		expect(parseVaultArgs("info mykey")?.subcommand).toBe("inspect");
	});

	it("parses subcommands with quoted args", () => {
		const result = parseVaultArgs(
			'describe anthropic --desc "Primary prod key"',
		);
		expect(result).toEqual({
			subcommand: "describe",
			args: ["anthropic", "--desc", "Primary prod key"],
		});
	});

	it("recognizes all valid subcommands", () => {
		for (const sub of getSubcommands()) {
			const result = parseVaultArgs(sub);
			expect(result?.subcommand).toBe(sub);
		}
	});
});

describe("isSubcommand & descriptions", () => {
	it("checks subcommands strictly", () => {
		expect(isSubcommand("show")).toBe(true);
		expect(isSubcommand("describe")).toBe(true);
		expect(isSubcommand("add")).toBe(true);
		expect(isSubcommand("trust")).toBe(true);
		expect(isSubcommand("untrust")).toBe(true);
		expect(isSubcommand("bogus")).toBe(false);
		expect(isSubcommand("SHOW")).toBe(false);
	});

	it("returns non-empty description for every subcommand", () => {
		for (const sub of getSubcommands()) {
			expect(getSubcommandDescription(sub).length).toBeGreaterThan(0);
		}
	});
});
