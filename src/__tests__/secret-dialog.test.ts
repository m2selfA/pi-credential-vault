import { describe, expect, it, vi } from "vitest";
import { visibleWidth } from "@earendil-works/pi-tui";
import { SecretDialog } from "../ui/secret-dialog.js";

function open(signal?: AbortSignal) {
	const done = vi.fn();
	// Preserve the original immediate-submit keyboard contract under the explicit S1 policy.
	const ui = new SecretDialog({kind:"temporary", minutes:15, items:[{id:"account"},{id:"token"}]},
		{single:"B",multiple:"E",mask:"M1",submit:"S1"}, done, () => {}, signal);
	ui.focused = true;
	return {ui,done};
}

describe("masked capture", () => {
	it("never paints pasted or typed values, even after resize, and preserves spaces", () => {
		const {ui,done} = open();
		ui.handleInput("\x1b[200~  db-fake-token  \r\n\x1b[201~");
		ui.handleInput("\t");
		ui.handleInput("秘");
		ui.handleInput("👩‍🔬");
		ui.handleInput("\x7f");
		for (const width of [4,18,120]) {
			const rows = ui.render(width);
			expect(rows.join("")).not.toMatch(/db-fake|秘|👩/);
			expect(rows.every(r => visibleWidth(r) <= width)).toBe(true);
		}
		expect(ui.render(120).join("")).toContain("short");
		ui.handleInput("\r");
		expect(done).toHaveBeenCalledWith(["  db-fake-token  ","秘"]);
	});
	it("supports reverse navigation, split pastes, Kitty printable keys and skipped items", () => {
		const {ui,done} = open();
		ui.handleInput("\x1b[Z");
		ui.handleInput("\x1b[200~plain");
		ui.handleInput("-text\x1b[201~");
		ui.handleInput("\x1b[97u");
		ui.handleInput("\r");
		expect(done).toHaveBeenCalledWith(["","plain-texta"]);
	});
	it("cancels once on Escape or abort, never delivers a partial value", () => {
		for (const method of ["escape","abort"]) {
			const abort = new AbortController();
			const {ui,done} = open(abort.signal);
			ui.handleInput("temporary-test");
			if (method === "escape") ui.handleInput("\x1b");
			abort.abort();
			ui.handleInput("\r");
			expect(done).toHaveBeenCalledTimes(1);
			expect(done).toHaveBeenCalledWith(undefined);
		}
	});
	it("rejects a multiline paste rather than submitting a prefix", () => {
		const {ui,done} = open();
		ui.handleInput("\x1b[200~dummy\nunsafe\x1b[201~");
		ui.handleInput("\r");
		expect(done).not.toHaveBeenCalledWith(expect.arrayContaining(["dummy"]));
		expect(ui.render(120).join("")).not.toContain("unsafe");
	});
});
