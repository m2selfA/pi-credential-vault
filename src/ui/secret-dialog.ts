import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { decodeKittyPrintable, isKeyRelease, matchesKey, type Component, type Focusable } from "@earendil-works/pi-tui";
import type { VaultController } from "../config/controller.js";
import { dialogPreferences, type DialogPreferences, type Layout } from "../config/dialog.js";
import { literalOnly } from "../security/redaction-registry.js";
import { requireTerminal, exclusiveDialog, vaultSignal } from "./approval-dialog.js";
import { renderSecret, type DialogRequest, type Colors, type EnterAction, type Phase } from "./secret-view.js";

const graphemes = new Intl.Segmenter(undefined, {granularity: "grapheme"});
const BEGIN = "\x1b[200~", END = "\x1b[201~";
const MAX = 8192;

function selectedLayout(request: DialogRequest, preferences: DialogPreferences): Layout {
	return request.items.length === 1 ? preferences.single : preferences.multiple;
}

// A single input owner for every step. No intermediate editor, command history or model-visible values.
export class SecretDialog implements Component, Focusable {
	private hasFocus = false;
	get focused(): boolean { return this.hasFocus; }
	set focused(value: boolean) {
		if (!value && this.phase === "review") this.resetReview();
		this.hasFocus = value;
	}
	private readonly layout: Layout;
	private phase: Phase;
	private index = 0;
	private page = 0;
	private pages = 1;
	private confirm = false;
	private paintedChoice = false;
	private paintedPage = -1;
	private reviewSize?: string;
	private paused = false;
	private closed = false;
	private pendingPaste?: string;
	private readonly values: string[];
	private readonly cancel = () => this.finish(undefined);

	constructor(private readonly request: DialogRequest, private readonly prefs: DialogPreferences,
		private readonly done: (values?: string[]) => void, private readonly refresh: () => void,
		private readonly signal?: AbortSignal, private readonly host?: { height: () => number; theme?: Colors }) {
		this.layout = selectedLayout(request, prefs);
		this.phase = this.layout === "F" ? "request" : "edit";
		this.values = request.items.map(() => "");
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
	private get enter(): EnterAction {
		if (this.layout === "G") return "review";
		if (this.prefs.submit === "S1") return "submit";
		if (this.layout === "D" && this.index < this.values.length-1) return "next";
		return this.values.length > 1 || this.prefs.submit === "S3" ? "review" : "submit";
	}
	private displayedValue(): { feedback: string; hint: string } {
		const value = this.values[this.index]!;
		if (this.prefs.mask === "M3") {
			return { feedback: value ? "已输入" : "", hint: "短值仅做字面脱敏" };
		}
		if (!value) return {feedback:"",hint:""};
		const n = Array.from(graphemes.segment(value)).length;
		const feedback = "•".repeat(Math.min(8,n)) + (this.prefs.mask === "M2" ? ` ${n}字素` : "");
		return { feedback, hint: literalOnly(value) ? "short · 仅字面脱敏" : "" };
	}
	private resetReview(): void {
		this.page = 0;
		this.paintedPage = -1;
		this.confirm = this.paintedChoice = false;
	}
	private get canConfirm(): boolean {
		return this.phase === "review" && this.paintedPage === this.page && this.page === this.pages - 1;
	}
	invalidate(): void {}
	render(width: number): string[] {
		if (this.closed) return [];
		const height = this.host?.height() ?? 32;
		if (this.phase === "review") {
			const size = `${width}:${height}`;
			if (size !== this.reviewSize) this.resetReview();
			this.reviewSize = size;
		}
		const frame = renderSecret({
			request:this.request, layout:this.layout, phase:this.phase, index:this.index,
			filled:this.values.map(Boolean), ...this.displayedValue(), enter:this.enter,
			confirm:this.confirm, focused:this.focused, page:this.page,
		}, width, height, this.host?.theme);
		this.page = frame.page;
		this.pages = frame.pages;
		this.paused = frame.paused;
		this.paintedPage = !this.paused && this.focused && this.phase === "review" ? frame.page : -1;
		this.paintedChoice = this.canConfirm && this.confirm;
		return frame.rows;
	}
	private move(delta: number): void {
		const n = this.values.length;
		this.index = (this.index + n + delta) % n;
		this.page = 0;
	}
	private handleEnter(): void {
		if (this.phase === "request") this.phase = "edit";
		else if (this.phase === "review") {
			if (this.canConfirm && this.confirm && this.paintedChoice) return this.finish([...this.values]);
			this.phase = "edit";
		} else if (this.enter === "next") this.move(1);
		else if (this.enter === "review") this.phase = "review";
		else return this.finish([...this.values]);
		this.resetReview();
	}
	handleInput(data: string): void {
		if (this.closed || isKeyRelease(data)) return;
		if (matchesKey(data,"escape") || matchesKey(data,"ctrl+c") || this.signal?.aborted) return this.cancel();
		if (!this.focused || this.paused) {
			if (this.pendingPaste !== undefined || data.startsWith(BEGIN)) return this.cancel();
			return;
		}
		if (this.pendingPaste !== undefined || data.startsWith(BEGIN)) {
			// Never treat pasted text as navigation or as an approval on read-only screens.
			if (this.phase !== "edit") return this.cancel();
			this.pendingPaste = this.pendingPaste === undefined ? data.slice(BEGIN.length) : this.pendingPaste + data;
			if (this.pendingPaste.length > MAX + END.length + 2) return this.cancel();
			if (!this.pendingPaste.endsWith(END)) return;
			data = this.pendingPaste.slice(0,-END.length).replace(/(?:\r\n|\r|\n)$/, "");
			this.pendingPaste = undefined;
			if (/[\p{Cc}]/u.test(data)) return this.cancel();
			this.values[this.index] += data;
		} else if (matchesKey(data,"pageUp") || matchesKey(data,"pageDown")) {
			const delta = matchesKey(data,"pageUp") ? -1 : 1;
			// Never skip a review page on key repeat or let a queued Tab arm a hidden choice.
			if (this.phase !== "review" || this.paintedPage === this.page) {
				this.page = Math.max(0, Math.min(this.pages-1,this.page+delta));
			}
			this.paintedPage = -1;
			this.confirm = this.paintedChoice = false;
		} else if (matchesKey(data,"enter")) {
			this.handleEnter();
		} else if (matchesKey(data,"tab") || matchesKey(data,"shift+tab")) {
			if (this.phase === "review") {
				this.confirm = this.canConfirm && !this.confirm;
				this.paintedChoice = false;
			} else if (this.phase === "edit") this.move(matchesKey(data,"tab") ? 1 : -1);
		} else if (this.phase !== "edit") {
			this.confirm = this.paintedChoice = false;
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
		if (!this.closed) this.refresh();
	}
}

export async function askMasked(controller: VaultController, ctx: ExtensionContext, request: DialogRequest,
	caller?: AbortSignal): Promise<string[] | undefined> {
	requireTerminal(ctx);
	controller.assertSettingsCurrent();
	const policy = controller.getConfig();
	const prefs = dialogPreferences(policy.secretDialog);
	const overlay = selectedLayout(request,prefs) === "C";
	const signal = vaultSignal(controller,ctx,caller);
	if (signal.aborted) return undefined;
	return exclusiveDialog(controller, async () => {
		const values = await ctx.ui.custom<string[] | undefined>((tui, theme, _kb, done) =>
			new SecretDialog(request, prefs, done, () => tui.requestRender(), signal, {
				height: () => Math.max(0,tui.terminal.rows - (overlay ? 0 : 3)), theme,
			}), {
				blocked:{kind:"question",message:"Vault credential input"},
				...(overlay ? {overlay:true,overlayOptions:{anchor:"center" as const,width:60}} : {}),
			});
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
