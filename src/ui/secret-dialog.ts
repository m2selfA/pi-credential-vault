import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { CURSOR_MARKER, decodeKittyPrintable, isKeyRelease, matchesKey, truncateToWidth,
	type Component, type Focusable } from "@earendil-works/pi-tui";
import type { VaultController } from "../config/controller.js";
import { displayText, requireTerminal, exclusiveDialog, vaultSignal } from "./approval-dialog.js";

const graphemes = new Intl.Segmenter(undefined, {granularity: "grapheme"});
const BEGIN = "\x1b[200~", END = "\x1b[201~";
const MAX = 8192;

// A separate inline component: never put a password in Pi's input editor,
// completions, command history, window title or status text.
export class SecretDialog implements Component, Focusable {
	focused = false;
	private index = 0;
	private closed = false;
	private pendingPaste?: string;
	private readonly values: string[];
	private readonly cancel = () => this.finish(undefined);
	constructor(private readonly labels: string[], private readonly title: string,
		private readonly done: (values?: string[]) => void, private readonly refresh: () => void,
		private readonly signal?: AbortSignal) {
		this.values = labels.map(() => "");
		if (signal?.aborted) queueMicrotask(this.cancel);
		else signal?.addEventListener("abort", this.cancel, {once:true});
	}
	dispose(): void {
		this.closed = true;
		this.signal?.removeEventListener("abort", this.cancel);
		this.values.fill("");
		this.pendingPaste = undefined;
	}
	private finish(result?: string[]): void {
		if (this.closed) return;
		this.dispose();
		this.done(result);
	}
	invalidate(): void {}
	render(width: number): string[] {
		const clip = (s: string) => truncateToWidth(displayText(s), width, "…");
		return [clip("Pi Vault · " + this.title), ...this.labels.map((label, n) => {
			const count = Array.from(graphemes.segment(this.values[n]!)).length;
			const active = this.index === n;
			return clip(`${active ? ">" : " "} ${label}: ${"•".repeat(Math.min(count,width))}${count > 0 && count < 8 ? " (short)" : ""}`)
				+ (active && this.focused ? CURSOR_MARKER : "");
		}), clip("Tab / Shift+Tab: move · Enter: submit · Blank: skip · Esc: cancel all")];
	}
	handleInput(data: string): void {
		if (this.closed || isKeyRelease(data)) return;
		if (matchesKey(data,"escape") || matchesKey(data,"ctrl+c") || this.signal?.aborted) return this.cancel();
		if (this.pendingPaste !== undefined || data.startsWith(BEGIN)) {
			this.pendingPaste = this.pendingPaste === undefined ? data.slice(BEGIN.length) : this.pendingPaste + data;
			if (this.pendingPaste.length > MAX + END.length + 2) return this.cancel();
			if (!this.pendingPaste.endsWith(END)) return;
			data = this.pendingPaste.slice(0,-END.length).replace(/(?:\r\n|\r|\n)$/, "");
			this.pendingPaste = undefined;
			if (/[\p{Cc}]/u.test(data)) return this.cancel();
			this.values[this.index] += data;
		} else if (matchesKey(data,"enter")) {
			return this.finish([...this.values]);
		} else if (matchesKey(data,"tab") || matchesKey(data,"shift+tab")) {
			const n = this.labels.length;
			this.index = (this.index + n + (matchesKey(data,"tab") ? 1 : -1)) % n;
		} else if (matchesKey(data,"backspace")) {
			const value = this.values[this.index]!;
			this.values[this.index] = value.slice(0, Array.from(graphemes.segment(value)).at(-1)?.index ?? 0);
		} else if (matchesKey(data,"ctrl+u")) {
			this.values[this.index] = "";
		} else {
			const text = decodeKittyPrintable(data) ?? data;
			if (!/[\p{Cc}]/u.test(text)) this.values[this.index] += text;
		}
		if (this.values[this.index]!.length > MAX) return this.cancel();
		this.refresh();
	}
}

export async function askMasked(controller: VaultController, ctx: ExtensionContext, labels: string[], title: string,
	caller?: AbortSignal): Promise<string[] | undefined> {
	requireTerminal(ctx);
	controller.assertSettingsCurrent();
	const policy = controller.getConfig();
	const signal = vaultSignal(controller,ctx,caller);
	if (signal.aborted) return undefined;
	return exclusiveDialog(controller, async () => {
		const values = await ctx.ui.custom<string[] | undefined>((tui, _theme, _kb, done) =>
			new SecretDialog(labels, title, done, () => tui.requestRender(), signal),
			{blocked:{kind:"question",message:"Vault credential input"}});
		if (signal.aborted) { values?.fill(""); return undefined; }
		try {
			controller.assertSettingsCurrent();
			if (policy !== controller.getConfig()) throw new Error("Policy changed during input.");
			return values;
		} catch (error) {
			values?.fill("");
			throw error;
		}
	});
}
