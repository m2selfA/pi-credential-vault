import { describe, it, expect, vi } from "vitest";
import { CURSOR_MARKER, visibleWidth } from "@earendil-works/pi-tui";
import { DEFAULT_DIALOG, LAYOUTS, MASKS, SUBMITS, type DialogPreferences, type Layout } from "../config/dialog.js";
import { SecretDialog } from "../ui/secret-dialog.js";
import type { DialogRequest } from "../ui/secret-view.js";

function request(n: number): DialogRequest {
	return {kind:"temporary",minutes:15,reason:"下载私有数据",items: Array.from({length:n},(_,i) =>
		i ? {id:`field-${i}`} : {id:"repo-access",description:"用于读取内部项目的只读访问凭据，任务结束后撤销"})};
}
function open(req: DialogRequest, prefs: Partial<DialogPreferences> = {}, height = 32) {
	const done = vi.fn();
	const ac = new AbortController();
	const ui = new SecretDialog(req, {...DEFAULT_DIALOG,...prefs},done,()=>{},ac.signal,{height:()=>height});
	ui.focused = true;
	const send = (...keys: string[]) => { for (const key of keys) ui.handleInput(key); };
	return {ui,done,send,ac,frame:(w=48) => ui.render(w).join("\n")};
}
const layout = (kind: Layout) => ({single:kind,multiple:kind});
function framed(rows:string[],width:number) {
	expect(rows[0]).toMatch(/^╭─ Pi Vault .*╮$/u);
	expect(rows.at(-1)).toMatch(/^╰─+╯$/u);
	const cols = visibleWidth(rows[0]!);
	expect(cols).toBeLessThanOrEqual(width);
	expect(rows.every(s=>visibleWidth(s)===cols)).toBe(true);
	expect(rows.slice(1,-1).every(s=>/^│.*│$|^├─+┤$/u.test(s))).toBe(true);
}

describe("framed masked input",()=>{
	it.each(LAYOUTS)("keeps borders, feedback, action and focus visible for layout %s", kind=>{
		for (const n of [1,3,8]) for (const mask of MASKS) {
			const {ui,send,done} = open(request(n),{...layout(kind),mask});
			if(kind==="F") {
				framed(ui.render(48),48);
				send("\r");
			}
			send("synthetic-opaque");
			for (const w of [24,32,48,60,80,120]) {
				const rows=ui.render(w), screen=rows.join("\n");
				framed(rows,w);
				expect(screen).not.toContain("synthetic-opaque");
				expect(screen).toContain(mask==="M3"?"已输入":"••••••••");
				expect(screen).toContain("repo-access");
				expect(screen).toContain("Esc");
				expect(screen.split(CURSOR_MARKER)).toHaveLength(2);
			}
			send("\x1b");
			expect(done).toHaveBeenCalledWith(undefined);
		}
	});
	it.each(LAYOUTS)("submits at the intended step and never on a repeated review Enter (%s)",kind=>{
		for (const n of [1,3]) for (const submit of SUBMITS) {
			const {ui,done,send,frame} = open(request(n),{...layout(kind),submit});
			frame();
			if (kind==="F") send("ignored-on-first-page","\r");
			send("synthetic-fixture");
			if (kind==="D" && submit!=="S1") for (let i=1;i<n;i++) {
				send("\r");
				expect(frame()).toContain(`field-${i}`);
			}
			send("\r");
			if (kind==="G" || submit==="S3" || (n>1 && submit==="S2")) {
				expect(done).not.toHaveBeenCalled();
				for (const w of [24,48,80]) framed(ui.render(w),w);
				expect(frame()).toContain("> 返回编辑");
				expect(frame()).not.toMatch(/synthetic-fixture|•|字素/);
				send("\r");
				expect(done).not.toHaveBeenCalled();
				expect(frame()).toContain("Enter 核对");
				send("\r");
				expect(frame()).toContain("> 返回编辑");
				send("\t");
				expect(frame()).toContain("> 确认提交");
				send("\r");
			}
			expect(done).toHaveBeenCalledTimes(1);
			expect(done).toHaveBeenCalledWith(["synthetic-fixture",...Array(n-1).fill("")]);
			expect(ui.render(60)).toEqual([]);
		}
	});
	it("preserves the marker for M2 at the maximum accepted length at 24 columns",()=>{
		const {frame,send} = open(request(1),{mask:"M2"});
		send("a".repeat(8192));
		expect(frame(24)).toContain("8192字素");
		expect(frame(24)).toContain(CURSOR_MARKER);
	});
	it("uses graphemes for M1 and M2 but code points for the literal-only notice",()=>{
		const {frame,send} = open(request(1),{mask:"M2"});
		send("e\u0301".repeat(4));
		expect(frame()).toContain("•••• 4字素");
		expect(frame()).not.toContain("short");
		send("\x7f");
		expect(frame()).toContain("short");
	});
	it("displays the same M3 frame for different nonempty lengths and never counts on review",()=>{
		const {frame,send}=open(request(3),{mask:"M3"});
		const empty=frame();
		send("a");
		const short=frame();
		expect(short).not.toBe(empty);
		send("b".repeat(100));
		expect(frame()).toBe(short);
		send("\r");
		expect(frame()).not.toMatch(/已输入|•|short|字素/);
	});
	it("escapes terminal controls and keeps the cursor visible after a 48-column long description",()=>{
		const {frame,send}=open({kind:"temporary",minutes:17,items:[{id:"x",description:"说明".repeat(75)+"\x1b[2J"}],reason:"\n\u202e"});
		const blank=frame();
		send("z".repeat(12));
		expect(frame()).not.toBe(blank);
		expect(frame()).toContain("临时 17 分钟");
		expect(frame()).not.toMatch(/\x1b\[2J|\u202e|z{2}/);
		expect(frame()).toContain("••••••••");
	});
	it("never enables a hidden or unpainted confirmation, abort cancels once",()=>{
		const {frame,send,done,ac}=open(request(2));
		send("typed","\r","\t","\r");
		expect(done).not.toHaveBeenCalled();
		send("\r");
		expect(frame()).toContain("> 返回编辑");
		send("\t");
		expect(frame()).toContain("> 确认提交");
		ac.abort(); send("\r");
		expect(done).toHaveBeenCalledExactlyOnceWith(undefined);
	});
	it.each(["resize", "focus", "before first render", "page navigation"])("disarms stale review choices: %s", change => {
		const {ui,frame,send,done} = open(request(2));
		frame();
		send("synthetic-test", "\r");
		if (change !== "before first render") {
			expect(frame()).toContain("> 返回编辑");
			send("\t");
			expect(frame()).toContain("> 确认提交");
		}
		if (change === "focus") {
			ui.focused = false;
			ui.focused = true;
		} else if (change === "resize") {
			expect(frame(16)).toContain("Esc");
		} else if (change === "page navigation") send("\x1b[5~");
		else send("\t");
		expect(frame()).toContain("> 返回编辑");
		send("\r");
		expect(done).not.toHaveBeenCalled();
		expect(frame()).toContain("Enter 核对");
	});
	it("prioritizes the ID list over long model text and requires painting each review page",()=>{
		const req:DialogRequest = {kind:"temporary",minutes:15,reason:"用途".repeat(120),
			items:Array.from({length:8},(_,i)=>({id:`field-${i}`}))};
		const {frame,send,done}=open(req,{},10);
		frame();
		send("fixture-value","\r");
		const initial=frame();
		expect(initial).toContain("tmp:field-0");
		expect(initial).toContain("PgDn");
		expect(initial).not.toContain("确认提交");
		send("\t");
		expect(frame()).not.toContain("确认提交");
		// A burst of keys between paints must not skip a list page or arm the confirmation.
		send("\x1b[6~","\x1b[6~","\x1b[6~","\t");
		let page=frame();
		expect(page).toContain("PgUp/PgDn  2/3");
		let seen=initial+page;
		for(let i=0;i<8 && !page.includes("确认提交");i++) {
			send("\x1b[6~");
			page=frame();
			seen+=page;
		}
		for(let i=0;i<8;i++) expect(seen).toContain(`field-${i}`);
		expect(page).toContain("> 返回编辑");
		send("\t");
		expect(frame()).toContain("> 确认提交");
		expect(done).not.toHaveBeenCalled();
		send("\r");
		expect(done).toHaveBeenCalledExactlyOnceWith(["fixture-value",...Array(7).fill("")]);
	});
	it.each([9,10,11,12,13,14,15,16])("permits first-page confirmation only when every ID is visible (%i rows)",height=>{
		const req:DialogRequest = {kind:"temporary",minutes:15,reason:"用途".repeat(120),
			items:Array.from({length:8},(_,i)=>({id:`field-${i}`}))};
		const {frame,send,done}=open(req,{},height);
		frame();
		send("fixture-value","\r");
		const initial=frame();
		const listed=Array.from(initial.matchAll(/field-([0-7])/g),m=>m[1]).join("");
		expect(listed).toBe(["01","012","0123","01234","012345","01234567","01234567","01234567"][height-9]);
		send("\t");
		const selected=frame();
		expect(selected.includes("> 确认提交")).toBe(listed==="01234567");
		send("\r");
		expect(done).toHaveBeenCalledTimes(listed==="01234567"?1:0);
	});
	it.each([24,25,26,27,28])("keeps both confirmation actions intact at %i columns",width=>{
		const {frame,send,done}=open(request(2));
		frame(width);
		send("test-value","\r");
		const review=frame(width);
		expect(review).toContain("> 返回编辑");
		expect(review).toContain("确认提交");
		expect(review).toContain("Esc 取消");
		send("\t");
		expect(frame(width)).toContain("> 确认提交");
		send("\r");
		expect(done).toHaveBeenCalledExactlyOnceWith(["test-value",""]);
	});
	it("pages untrusted details without hiding the current field and resumes safely after resize",()=>{
		const {frame,send,done}=open(request(8),{},11);
		const first=frame(48);
		expect(first).toContain("PgUp/PgDn");
		send("\x1b[6~");
		expect(frame()).not.toBe(first);
		expect(frame()).toContain("repo-access");
		expect(frame(18)).toContain("Esc");
		send("not-collected","\r");
		expect(done).not.toHaveBeenCalled();
		expect(frame(48)).toContain("等待输入");
	});
	it("requires a real edit phase even for bracketed paste; Esc or a multiline paste cancels the entire batch",()=>{
		for (const phase of ["request","review","multiline"]) {
			const {send,done}=open(request(2),layout(phase==="request"?"F":"E"));
			if(phase==="review")send("sample","\r");
			send("\x1b[200~one\nsecond\x1b[201~","\r");
			expect(done).toHaveBeenCalledExactlyOnceWith(undefined);
		}
	});
	it("uses a separate permanent-save label rather than temporary or tmp: text",()=>{
		const {frame,send}=open({kind:"persistent",items:[{id:"repo"}]},layout("G"));
		expect(frame()).toContain("永久保存");
		send("value","\r");
		expect(frame()).toContain("确认保存");
		expect(frame()).not.toMatch(/临时 15|tmp:/);
	});
});
