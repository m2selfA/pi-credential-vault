import type { Theme } from "@earendil-works/pi-coding-agent";
import { CURSOR_MARKER, renderFakeCursor, truncateToWidth, visibleWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";
import type { Layout } from "../config/dialog.js";
import { displayText } from "./approval-dialog.js";

interface Field { readonly id: string; readonly description?: string }
export type DialogRequest = { readonly items: readonly Field[] } & (
	| { readonly kind: "temporary"; readonly minutes: number; readonly reason?: string }
	| { readonly kind: "persistent" }
);
export type Phase = "request" | "edit" | "review";
export type EnterAction = "next" | "review" | "submit";
export type Colors = Pick<Theme, "fg">;

// There is deliberately no credential buffer or callback in the rendering API.
export interface SecretView {
	request: DialogRequest;
	layout: Layout;
	phase: Phase;
	index: number;
	filled: readonly boolean[];
	feedback: string;
	hint: string;
	enter: EnterAction;
	confirm: boolean;
	focused: boolean;
	page: number;
}
interface Frame { rows: string[]; page: number; pages: number; paused: boolean }
type Tone = "accent" | "border" | "muted" | "warning" | "text";
const pad = (s: string, w: number) => s + " ".repeat(Math.max(0, w - visibleWidth(s)));
const fit = (s: string, w: number) => visibleWidth(s) <= w ? s : truncateToWidth(s, w, "…");
const names: Record<Layout, string> = {
	A: "快速输入", B: "凭据输入", C: "专注输入", D: "逐项输入", E: "批量输入",
	F: "查看请求", G: "凭据输入", H: "分栏输入",
};

/** Budget the controls, active ID and feedback first. Only non-input context may scroll. */
export function renderSecret(view: SecretView, columns: number, height: number, theme?: Colors): Frame {
	const { request, phase, index, filled, enter } = view;
	const { items } = request;
	const multiple = items.length > 1;
	const active = items[index]!;
	const paint = (tone: Tone, s: string) => theme?.fg?.(tone, s) ?? s;
	const max = Math.max(0, Math.floor(columns));
	const layout = (view.layout === "H" && max < 80) || (view.layout === "C" && max < 60) ? "B" : view.layout;
	const width = Math.min(max, layout === "H" ? 106 : layout === "D" ? 56 : layout === "C" ? 60 : 78);
	const w = width - 4;
	const box = (title: string, lines: string[]): string[] => {
		const caption = fit(` Pi Vault · ${title} `, width - 3);
		const border = (text: string) => paint("border", text);
		const side = border("│");
		return [
			border("╭─") + paint("accent", caption) + border("─".repeat(width - 3 - visibleWidth(caption)) + "╮"),
			...lines.map(s => s === "\n" ? border("├" + "─".repeat(width - 2) + "┤")
				: `${side} ${pad(fit(s, w), w)} ${side}`),
			border("╰" + "─".repeat(width - 2) + "╯"),
		];
	};
	const paused = (): Frame => ({
		rows: width >= 14 && height >= 3 ? box("暂停", [fit("Esc 取消 · 请扩大窗口", w)])
			: height > 0 && width > 0 ? [fit("Esc 取消",width)] : [],
		page: 0, pages: 1, paused: true,
	});
	if (width < 24 || height < 6) return paused();
	const wrap = (s: string, tone: Tone = "text", limit = w) =>
		wrapTextWithAnsi(s, limit).map(line => paint(tone, line));
	const scope = request.kind === "temporary" ? `临时 ${request.minutes} 分钟` : "永久保存";
	const progress = `${index + 1}/${items.length}`;
	const count = filled.filter(Boolean).length;
	const meta = request.kind === "temporary" ? "仅返回引用和元数据，不授权执行" : "写入持久凭据库，不是临时引用";
	const purpose = request.kind === "temporary" ? `模型用途：${displayText(request.reason || "未说明")}` : "";
	const description = active.description ? `模型说明：${displayText(active.description)}` : "";
	const who = displayText(active.id);
	const middle: string[] = [], footer: string[] = [];
	let title = names[layout];
	const status = phase !== "edit" ? scope : layout === "E" ? `${scope} · 已填 ${count}/${items.length}`
		: layout === "D" ? `${scope} · 第 ${index + 1} 项 / ${items.length}` : `${scope} · ${progress}`;
	const head = wrap(status, "accent");
	const details = (limit: number) => [
		...(purpose ? wrap(purpose, "text", limit) : []),
		...(description ? wrap(description, "muted", limit) : []),
	];
	if (phase === "review" || phase === "request") {
		const review = phase === "review";
		title = review ? "核对" : "查看请求";
		const verb = request.kind === "persistent" ? "保存" : "提供";
		const totals = `${verb} ${count} 项${w < 21 ? "  " : " · "}跳过 ${items.length-count} 项`;
		head.push(...wrap(review ? totals : "此页不接收密码", "warning"));
		if (!review) {
			if (purpose) middle.push(...wrap(purpose));
			middle.push(...wrap(meta, "muted"));
		}
		for (const [i, item] of items.entries()) {
			const prefix = review ? (filled[i] ? verb : "跳过") : `${i+1}.`;
			const ref = review && filled[i] && request.kind === "temporary" ? "tmp:" : "";
			middle.push(...wrap(`${prefix}  ${ref}${displayText(item.id)}`, review && !filled[i] ? "muted" : "accent"));
			if (!review && item.description) middle.push(...wrap(`模型说明：${displayText(item.description)}`, "muted"));
		}
		if (review) {
			const submit = request.kind === "temporary" ? "确认提交" : "确认保存";
			const choices = w < 23
				? (view.confirm ? ` 返回编辑 > ${submit}` : `> 返回编辑  ${submit}`)
				: (view.confirm ? `  返回编辑   > ${submit}` : `> 返回编辑     ${submit}`);
			footer.push(paint("accent", choices));
			const keys = "Tab 切换  Enter 选择  Esc 取消";
			if (visibleWidth(keys) <= w) footer.push(paint("warning",keys));
			else footer.push(paint("warning", "Tab 切换  Enter 选择"), paint("warning", "Esc 取消"));
		} else footer.push(...wrap("Enter 开始输入  Esc 取消", "warning"));
	} else {
		const cursor = view.focused ? CURSOR_MARKER + renderFakeCursor(" ") : " ";
		const track = view.feedback ? `> ${view.feedback}${cursor}` : `> ${cursor} 等待输入`;
		const input = (limit: number) => [
			...wrap(`${layout === "A" ? "" : "凭据："}${who}`, "accent", limit),
			paint("accent", track),
			...(view.hint ? wrap(view.hint, "muted", limit) : []),
		];
		if (layout === "H") {
			const leftWidth = Math.floor((w-3)/2), rightWidth = w-3-leftWidth;
			const left = [...details(leftWidth), ...wrap(meta, "muted", leftWidth)];
			const right = input(rightWidth);
			// The complete active track must remain visible even if the left column needs paging.
			if (Math.max(left.length, right.length) + head.length + 7 <= height) {
				for (let i = 0; i < Math.max(left.length, right.length); i++) {
					footer.push(pad(left[i] ?? "",leftWidth) + paint("border", " │ ") + (right[i] ?? ""));
				}
			} else {
				middle.push(...details(w));
				footer.push(...input(w));
			}
		} else {
			if (layout === "B" || layout === "C" || layout === "G" || layout === "F") {
				middle.push(...wrap(meta, "muted"));
			}
			if (layout === "F") title = "凭据输入";
			if (purpose) middle.push(...wrap(purpose));
			if (layout === "E") {
				const idWidth = Math.min(w - 8, Math.max(...items.map(i => visibleWidth(displayText(i.id)))));
				for (const [i, item] of items.entries()) {
					const id = pad(fit(displayText(item.id), idWidth), idWidth);
					middle.push(paint(i === index ? "accent" : "muted", `${i === index ? ">" : " "} ${id}  ${filled[i] ? "已填" : "空白"}`));
				}
			}
			if (description) middle.push(...wrap(description,"muted"));
			footer.push(...input(w));
		}
		const action = enter === "next" ? "下一项" : enter === "review" ? "核对" : request.kind === "persistent" ? "保存" : multiple ? "提交整批" : "提交";
		const hint = multiple ? "Tab 切项 · 空白跳过" : request.kind === "persistent" ? "Ctrl+U 清空" : "Ctrl+U 清空 · 空白跳过";
		footer.push(...wrap(`Enter ${action}  Esc 取消`, "warning"));
		if (layout !== "A" || multiple) footer.push(...wrap(hint, "muted"));
	}
	const space = height - 2 - head.length - footer.length;
	if (space < 0 || (middle.length > space && space < 2)) return paused();
	// The review list owns the available pages. Untrusted prose must never displace an ID.
	if (phase === "review" && middle.length < space) {
		if (purpose) middle.push(paint("muted", fit(purpose, w)));
		const info = wrap(meta, "muted");
		if (middle.length + info.length <= space) middle.push(...info);
	}
	const paged = middle.length > space;
	const budget = Math.max(1, space - (paged ? 1 : 0));
	const pages = Math.max(1, Math.ceil(middle.length / budget));
	const page = Math.min(Math.max(view.page,0), pages-1);
	// Keep the same page budget for every step, even if the blocked controls need fewer rows.
	if (phase === "review" && page < pages - 1) {
		footer.length = 0;
		footer.push(...wrap("PgDn 继续核对", "accent"));
		footer.push(paint("warning", w < 24 ? "Enter 编辑  Esc 取消" : "Enter 返回编辑  Esc 取消"));
	}
	const visible = middle.slice(page * budget, (page + 1) * budget);
	if (paged) visible.push(paint("muted", `PgUp/PgDn  ${page+1}/${pages}`));
	if (layout !== "A" && visible.length && visible.length < space) visible.push("\n");
	return { rows: box(title, [...head, ...visible, ...footer]), page, pages, paused: false };
}
