// Real Pi SDK and optional Windows ConPTY integration. Synthetic identities only.
// Pass --pty <absolute path to node-pty> to drive a real terminal with no GUI.
import {createRequire, findPackageJSON} from "node:module";
import {fileURLToPath, pathToFileURL} from "node:url";
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, resolve, dirname} from "node:path";
import {generateIdentity} from "age-encryption";
import {Type} from "typebox";

const script = fileURLToPath(import.meta.url);
const sample = "synthetic-conpty-92c015", toSave = "synthetic-storage-58af43";
const hasSensitiveText = text => ["conpty-92c015","storage-58af43","fake-source-","fixture-otp-","private-cli-error"].some(s => text.includes(s));
const must = (condition,label) => {if (!condition) throw new Error(label)};
const mode = process.argv[2];
// The longest success record is 111 cells with PROBE_DIAG. ConPTY may repaint
// column 110 after wrapping. Keep the payload intact and shorten its wire label.
const shortPrefix = "PV:";
function readPtyDiagnostics(transcript) {
	const plain = transcript.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, "").replaceAll(sample,"[synthetic]");
	const diagnostics = [];
	let valid = true;
	for (const line of plain.split(/[\r\n]/)) {
		if (line.includes("CHECK_FAILED")) {
			diagnostics.push(line.slice(0,320));
			valid = false;
		}
		const tag = [shortPrefix, "PROBE_DIAG"].find(s => line.includes(s + " "));
		if (!tag) continue;
		const json = line.slice(line.indexOf(tag + " ") + tag.length + 1);
		try {
			JSON.parse(json);
			diagnostics.push("PROBE_DIAG " + json);
		} catch {
			valid = false;
			diagnostics.push("INVALID_PROBE_DIAG");
		}
	}
	return {diagnostics, diagnosticsComplete:valid && diagnostics.length === 5};
}
const overlayProbe = process.argv.includes("--overlay");
const sdkIndex = process.argv.indexOf("--sdk");
const sdkRoot = sdkIndex < 0 ? undefined : resolve(process.argv[sdkIndex+1]);
// Only the harness process is modified. Never send ambient credentials into
// either test session, the PTY child or an external identity provider.
for (const k of Object.keys(process.env)) {
	if (!/^(SystemRoot|ProgramFiles|ComSpec|Path|PATHEXT|TEMP|TMP|USERPROFILE|LOCALAPPDATA|APPDATA|HOME|LANG|windir|SystemDrive)$/i.test(k)) delete process.env[k];
}
if (mode === "--pty") {
	const pty = createRequire(import.meta.url)(process.argv[3] || "node-pty");
	const env = process.env;
	const child = pty.spawn(process.execPath,[script,"--child",...(sdkRoot?["--sdk",sdkRoot]:[]),...(overlayProbe?["--overlay"]:[])],{name:"xterm-256color",cwd:process.cwd(),env,cols:110,rows:29,useConpty:true});
	let transcript = "", sent = false, masked = false, reviewed = false, confirmed = false, timedOut = false;
	const watchdog = setTimeout(() => { timedOut = true; child.kill(); },45000);
	child.onData(chunk => {
		transcript += chunk;
		const plain = transcript.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g,"");
		if (!sent && plain.includes("Pi Vault") && plain.includes("Enter 核对")) {
			sent = true;
			child.write(`\x1b[200~${sample}\r\n\x1b[201~\t\x1b[200~${toSave}\x1b[201~`);
		} else if (sent && !masked && plain.includes("••••••••") && plain.includes(overlayProbe ? "凭据：persist" : "已填 2/2")) {
			masked = true;
			child.write("\r");
		} else if (masked && !reviewed && plain.includes("tmp:probe") && plain.includes("> 返回编辑")) {
			reviewed = true;
			child.write("\t");
		} else if (reviewed && !confirmed && plain.includes("> 确认提交")) {
			confirmed = true;
			child.write("\r");
		}
	});
	child.onExit(({exitCode}) => {
		clearTimeout(watchdog);
		const {diagnostics, diagnosticsComplete} = readPtyDiagnostics(transcript);
		const result = {exitCode,sent,masked,reviewed,confirmed,overlay:overlayProbe,focusRestored:transcript.includes("OVERLAY_FOCUS_OK"),timedOut,sdk:transcript.match(/SDK_VERSION ([0-9.]+)/)?.[1],bytes:Buffer.byteLength(transcript),
			leaked:hasSensitiveText(transcript) || hasSensitiveText(transcript.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g,"")),
			completed:transcript.includes("VAULT_RUNTIME_OK"),
			milestones:transcript.match(/STEP_[A-Z_]+/g) ?? [], diagnostics, diagnosticsComplete};
		console.log(JSON.stringify(result));
		process.exit(exitCode === 0 && diagnosticsComplete && sent && masked && reviewed && confirmed && !result.leaked && !timedOut && result.completed && (!overlayProbe || result.focusRestored) ? 0 : 1);
	});
} else {
	const root = mkdtempSync(join(tmpdir(),"vault-runtime-"));
	const agentDir = join(root,"agent"),cwd = join(root,"work");
	const t0 = Date.now();
	function step(s) {console.log(`STEP_${s} ${Date.now()-t0}ms`);}
	let session, terminal, status = 1;
	try {
		process.env.TMPDIR = process.env.TMP = process.env.TEMP = root;
		must(tmpdir() === root,"TEMP_ISOLATION");
		process.env.PI_CODING_AGENT_DIR = agentDir;
		delete process.env.PI_VAULT_AGE_KEY;
		mkdirSync(agentDir); mkdirSync(cwd);
		const identityPath = join(root,"identity"),vaultPath = join(agentDir,"synthetic.age");
		writeFileSync(identityPath, await generateIdentity(), {mode:0o600});
		writeFileSync(join(agentDir,"settings.json"),JSON.stringify({defaultTools:process.platform === "win32" ? ["+powershell"] : undefined,"pi-credential-vault":{backend:"age",managedProviders:"all",secretDialog:overlayProbe ? {multiple:"C"} : undefined,age:{identityPath,vaultPath},referenceTools:["synthetic_http"],externalSources:{
			dotenv:[{id:"service",file:".env.runtime",key:"EXAMPLE_TOKEN"}],
			onePassword:{executable:process.execPath,account:"fixture.example",vaults:["Demo"],
				items:[{id:"otp",envVar:"EXAMPLE_OTP",reference:"op://Demo/Local/one-time password?attribute=otp"}]}
		}}}));
		const sdkEntry = sdkRoot ? join(sdkRoot,"dist","index.js") : fileURLToPath(import.meta.resolve("@earendil-works/pi-coding-agent"));
		const manifest = JSON.parse(readFileSync(join(dirname(sdkEntry),"..","package.json"),"utf8"));
		must(manifest.name === "@earendil-works/pi-coding-agent","INVALID_SDK");
		console.log("SDK_VERSION",manifest.version);
		const {createAgentSessionFromServices,createAgentSessionServices,SessionManager} = await import(pathToFileURL(sdkEntry).href);
		const {ProcessTerminal,TuiMainScreen} = await import(pathToFileURL(createRequire(sdkEntry).resolve("@earendil-works/pi-tui")).href);
		const services = await createAgentSessionServices({cwd,agentDir,resourceLoaderOptions:{noExtensions:true,additionalExtensionPaths:[resolve("index.ts")],noSkills:true,noPromptTemplates:true,noThemes:true}});
		const sessionManager = SessionManager.create(cwd,join(root,"sessions"));
		sessionManager.appendMessage({role:"user",content:"synthetic offline test",timestamp:Date.now()});
		sessionManager.appendMessage({role:"assistant",content:[{type:"text",text:"test"}],provider:"test",api:"anthropic-messages",model:"fixture",timestamp:Date.now(),stopReason:"stop",usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}}});
		let received = false;
		const echo = {name:"synthetic_http", label:"Local echo",description:"Local mock, never connects",parameters:Type.Object({header:Type.String()}),async execute(_id,{header}) {
			received = header === `Bearer ${sample}`;
			if (header === `Error ${sample}`) throw new Error(header);
			return {content:[{type:"text",text:header}],details:{header},structuredContent:{header}};
		}};
		({session} = await createAgentSessionFromServices({services,sessionManager,customTools:[echo]}));
		const errors = [];
		let allowSave = false, savePrompts = 0;
		async function choose(title,choices) {
			if (choices[0] !== "Deny" || hasSensitiveText(title)) throw new Error("UNSAFE_TITLE");
			if (choices.includes("Grant access")) return "Grant access";
			if (choices.includes("Save credential")) {
				savePrompts++;
				return allowSave ? "Save credential" : "Deny";
			}
			return choices.includes("Allow once") ? "Allow once" : "Deny";
		}
		await session.bindExtensions({mode:"tui",onError:e=>errors.push([e.event,String(e.error).replaceAll(sample,"[synthetic]").slice(0,130),e.stack?.split("\n").slice(1,6)]),uiContext:{setStatus(){},notify(){},select:choose,
			async custom(factory,options) {
				must(Boolean(options?.overlay) === overlayProbe,"DIALOG_MODE");
				if (mode !== "--child") {
					let captured;
					const ui = factory({terminal:{rows:26},requestRender(){}},{},{},v => {captured = v});
					ui.focused = true;
					const screen = () => ui.render(48).join("\n");
					must(screen().includes("Enter 核对"),"DIALOG_DEFAULT");
					ui.handleInput(sample); ui.handleInput("\t"); ui.handleInput(toSave);
					must(!hasSensitiveText(screen()) && screen().includes("••••••••"),"DIALOG_MASK");
					ui.handleInput("\r");
					must(!captured && screen().includes("> 返回编辑") && screen().includes("tmp:probe"),"DIALOG_REVIEW");
					ui.handleInput("\t");
					must(!captured && screen().includes("> 确认提交"),"DIALOG_CONFIRM");
					ui.handleInput("\r");
					must(captured?.[0] === sample && captured?.[1] === toSave,"DIALOG_CAPTURE");
					return captured;
				}
				return new Promise(resolve => {
					const tui = terminal = new TuiMainScreen(new ProcessTerminal());
					let handle, leakedKeys = 0;
					const underlay = {focused:false,render:()=>["Underlying editor"],invalidate(){},handleInput(){leakedKeys++}};
					const dialog = factory(tui,{}, {},values => {
						// This test host owns the handle, not the extension being tested.
						const held = handle?.isFocused();
						handle?.hide();
						tui.stop(); terminal=undefined;
						if (held && underlay.focused && !leakedKeys) console.log("OVERLAY_FOCUS_OK");
						resolve(values);
					});
					if (overlayProbe) {
						tui.addChild(underlay); tui.setFocus(underlay);
						handle = tui.showOverlay(dialog, options.overlayOptions);
					} else {
						tui.addChild(dialog); tui.setFocus(dialog);
					}
					tui.start();
				});
			}
		}});
		step("READY");
		const call = (name,args) => session.extensionRunner.createToolContext("fixture",undefined).executeTool(name,args);
		const ask = await call("vault_ask",{items:[{id:"probe"},{id:"persist"}]});
		if (ask.isError) console.log("PROBE_DIAG",JSON.stringify(ask.result.content).replaceAll(sample,"[synthetic]").slice(0,200));
		must(!ask.isError && ask.result.structuredContent?.provided.map(p=>p.id).join(",") === "tmp:probe,tmp:persist" && !hasSensitiveText(JSON.stringify(ask)),"CAPTURE");
		step("CAPTURED");
		const path = sessionManager.getSessionFile();
		const sealed = readFileSync(path,"utf8");
		must(!hasSensitiveText(sealed) && sealed.includes("pi-vault-ephemeral-v1"),"SESSION");
		must(SessionManager.open(path).getBranch().some(e=>e.customType === "pi-vault-ephemeral-v1"),"REOPEN");
		await session.reload({beforeSessionStart:async()=>step("STARTING")});
		step("RELOADED");
		const request = {header:"Bearer {{vault:tmp:probe}}"};
		const output = await call("synthetic_http",request);
		must(!output.isError && received,"RECEIVER");
		must(request.header === "Bearer {{vault:tmp:probe}}" && !JSON.stringify(output).includes(sample),"NESTED_RESULT");
		must(output.result.content[0].text.includes("[REDACTED]"),"REDACTION");
		const fault = await call("synthetic_http",{header:"Error {{vault:tmp:probe}}"});
		must(fault.isError && !hasSensitiveText(JSON.stringify(fault)) && JSON.stringify(fault).includes("[REDACTED]"),"THROWN_ERROR");
		step("REDACTED");
		// Drive the actual AgentLoop with a scripted offline model. This is not
		// a nested executeTool call: check both provider inputs and persisted
		// assistant/toolResult messages, not just a detached copy of the args.
		const aiManifest = findPackageJSON("@earendil-works/pi-ai",pathToFileURL(sdkEntry));
		const ai = JSON.parse(readFileSync(aiManifest,"utf8"));
		must(ai.name === "@earendil-works/pi-ai" && ai.version === manifest.version,"MODEL_STREAM_VERSION");
		const {createAssistantMessageEventStream} = await import(pathToFileURL(join(dirname(aiManifest),ai.exports["."].import)).href);
		const agent = session.agent;
		const prompts = [], events = [];
		const unsubscribe = agent.subscribe(event => {if (event.type.startsWith("tool_execution_")) events.push(JSON.stringify(event));});
		let turns = 0;
		agent.getApiKey = async () => undefined;
		agent.streamFunction = (model,context) => {
			prompts.push(JSON.stringify(context.messages));
			const stream = createAssistantMessageEventStream();
			const first = turns++ === 0;
			const message = {role:"assistant",content:first ? [{type:"toolCall",id:"offline-probe",name:"synthetic_http",arguments:{...request}}] : [{type:"text",text:"offline done"}],
				provider:model.provider,model:model.id,api:model.api,timestamp:Date.now(),stopReason:first ? "toolUse" : "stop",
				usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}}};
			stream.push({type:"start",partial:{...message,content:[]}});
			stream.push({type:"done",reason:message.stopReason,message});
			stream.end();
			return stream;
		};
		received = false;
		await agent.prompt("Use the synthetic fixture");
		await session.waitForIdle();
		unsubscribe();
		const disk = readFileSync(path,"utf8");
		const messages = SessionManager.open(path).getBranch().filter(e=>e.type === "message").map(e=>e.message);
		const result = messages.find(m=>m.role === "toolResult" && m.toolCallId === "offline-probe");
		const persistedRequest = messages.find(m=>m.role === "assistant" && m.content?.[0]?.id === "offline-probe");
		const unsafe = [disk,...prompts,...events,JSON.stringify(agent.state.messages)].some(s=>s.includes(sample));
		console.log(mode === "--child" ? shortPrefix : "PROBE_DIAG",JSON.stringify({turns,received,events:events.length,persistedRequest:!!persistedRequest,persistedResult:!!result,unsafe}));
		must(turns === 2 && received && !unsafe && events.length >= 2,"AGENT_LOOP");
		must(!result?.isError && result?.content?.[0]?.text === "Bearer [REDACTED]" && persistedRequest?.content[0].arguments.header === request.header,"MODEL_HISTORY");
		must(prompts[1].includes("Bearer [REDACTED]") && prompts[1].includes(request.header),"MODEL_CONTEXT");
		step("AGENT");
		// Confirm both the SDK output-file contract and read-back after filtering.
		const {OutputAccumulator} = await import(pathToFileURL(join(dirname(sdkEntry),"core/tools/output-accumulator.js")).href);
		const shell = process.platform === "win32" ? "powershell" : "bash";
		const log = new OutputAccumulator({tempFilePrefix:`pi-${shell}`});
		const bulk = "line\n".repeat(19000) + sample;
		log.append(Buffer.from(bulk)); log.finish();
		log.snapshot({persistIfTruncated:true});
		await log.closeTempFile();
		const snapshot = log.snapshot();
		// 1.6 exposes a path; 1.12 uses a tagged outcome. A failed outcome must
		// never fall through to a different (possibly stale) path.
		const outputPath = snapshot.fullOutputFile === undefined ? snapshot.fullOutputPath : snapshot.fullOutputFile.kind === "saved" ? snapshot.fullOutputFile.path : undefined;
		must(outputPath && dirname(outputPath) === root && readFileSync(outputPath,"utf8") === bulk,"SDK_LOG_PRE");
		const filtered = await session.extensionRunner.emitToolResult({type:"tool_result",toolName:shell,toolCallId:"log",input:{},
			content:[{type:"text",text:sample}],details:{fullOutputPath:outputPath},structuredContent:{full_output_path:outputPath,output:sample},isError:false});
		must(filtered && !filtered.isError && !JSON.stringify(filtered).includes(sample) && readFileSync(outputPath,"utf8") === bulk.replace(sample,"[REDACTED]"),"SDK_LOG_POST");
		const withheld = await session.extensionRunner.emitToolResult({type:"tool_result",toolName:shell,toolCallId:"bad-path",input:{},
			content:[{type:"text",text:sample}],details:{fullOutputPath:join(cwd,"untrusted.log"),echo:sample},structuredContent:{echo:sample},isError:false});
		must(withheld?.isError && withheld.details?.withheld && withheld.structuredContent === undefined && !hasSensitiveText(JSON.stringify(withheld)),"SDK_WITHHOLD");
		step("LOG");
		// A real built-in tool call in addition to the SDK accumulator above.
		// The command itself contains no credential or reference.
		writeFileSync(join(cwd,"large.cjs"),`process.stdout.write('fixture-line\\n'.repeat(12000)+${JSON.stringify(sample)}+'\\n');`);
		const native = await call(shell,{command:"node large.cjs"});
		if (native.isError) {
			const reason = String(native.result?.content?.[0]?.text ?? "").replaceAll(sample,"[synthetic]").replaceAll(toSave,"[synthetic]");
			console.log("PROBE_DIAG",JSON.stringify({active:session.getActiveToolNames?.().includes(shell),reason:reason.slice(0,220)}));
		}
		const full = native.result?.details?.fullOutputPath ?? native.result?.structuredContent?.full_output_path;
		console.log("PROBE_DIAG",JSON.stringify({shell,failed:native.isError,full:!!full,withheld:!!native.result?.details?.withheld}));
		must(!native.isError && full && full!==outputPath && dirname(full)===root && !hasSensitiveText(JSON.stringify(native)),"NATIVE_SHELL");
		const complete = readFileSync(full,"utf8").replaceAll("\r\n","\n");
		must(complete==="fixture-line\n".repeat(12000)+"[REDACTED]\n","NATIVE_LOG");
		step("NATIVE");
		// Test stdin bytes, EOF, and isolation of the parent and child environments.
		writeFileSync(join(cwd,"input.cjs"),`const x=require('node:fs').readFileSync(0,'utf8');if (x!==${JSON.stringify(sample)} || Object.values(process.env).includes(x)) process.exit(13); process.stdout.write(x);`);
		const stdin = await call("vault_exec",{command:"node input.cjs",stdinCredential:"tmp:probe"});
		must(!stdin.isError && stdin.result.structuredContent?.exitCode === 0 && stdin.result.structuredContent.stdout.includes("[REDACTED") && !JSON.stringify(stdin).includes(sample) && !Object.values(process.env).includes(sample),"STDIN_EOF");
		step("STDIN");
		const locator = {id:"ext:service"}, dotenv = join(cwd,".env.runtime"), seen = join(cwd,"observed");
		writeFileSync(join(cwd,"env.cjs"),`const v=process.env.EXAMPLE_TOKEN; if(!/^fake-source-[AB]$/.test(v)) process.exit(12);require('node:fs').appendFileSync('observed',v.at(-1)); process.stdout.write(v);`);
		writeFileSync(dotenv,"EXAMPLE_TOKEN=fake-source-A\n");
		const action = () => call("vault_exec",{command:"node env.cjs",credentials:[locator]});
		must((await action()).isError,"PRE_GRANT");
		must(!(await call("vault_grant",locator)).isError,"GRANT");
		for (const id of ["A","B"]) {
			writeFileSync(dotenv,`EXAMPLE_TOKEN=fake-source-${id}\n`);
			const job = await action();
			must(!job.isError && job.result.structuredContent?.exitCode === 0 && !JSON.stringify(job).includes("fake-source-"),"FRESH_READ");
		}
		writeFileSync(dotenv,"OTHER=unrelated\n");
		must((await action()).isError,"NO_FALLBACK");
		must((await call("vault_revoke",locator)).result.structuredContent?.revoked,"EXTERNAL_REVOKE");
		writeFileSync(dotenv,"EXAMPLE_TOKEN=fake-source-A\n");
		must((await action()).isError && readFileSync(seen,"utf8") === "AB" && !readFileSync(path,"utf8").includes("fake-source-"),"POST_REVOKE");
		step("ROTATED");

		// Exercise the real execFile adapter, never the signed-in CLI. Node treats
		// 'read' as its entry script in the private fixture directory. Assert
		// argv boundaries, cache flag, rotation, stderr containment and no use
		// of an earlier value on nonzero exit. No network or account required.
		const previous = process.cwd();
		try {
			process.chdir(cwd);
			writeFileSync("read", `const fs=require('node:fs');
				const expected=['--account','fixture.example','--no-newline','op://Demo/Local/one-time password?attribute=otp'];
				if(process.env.OP_CACHE!=='false'||JSON.stringify(process.argv.slice(2))!==JSON.stringify(expected)) process.exit(14);
				const inherited = {identity:!!process.env.PI_VAULT_AGE_KEY,other:!!process.env.SYNTHETIC_UNRELATED_TOKEN};
				fs.writeFileSync('env-result.json',JSON.stringify(inherited));
				if(inherited.identity || inherited.other) process.exit(17);
				fs.appendFileSync('cli-calls','R');
				const n=fs.statSync('cli-calls').size;
				if(n>2){process.stderr.write('private-cli-error');process.exit(19);}
				process.stdout.write('fixture-otp-'+n);`);
			writeFileSync("otp.cjs",`const v=process.env.EXAMPLE_OTP; if(!/^fixture-otp-[12]$/.test(v)) process.exit(15);require('node:fs').appendFileSync('deliveries',v.at(-1));process.stdout.write(v);`);
			const otp = {id:"ext:otp"};
			const use = () => call("vault_exec",{command:"node otp.cjs",credentials:[otp]});
			const catalog = await call("vault_list",{source:"external"});
			must(!catalog.isError && catalog.result.structuredContent.credentials.some(i=>i.id===otp.id),"CLI_CATALOG");
			must((await use()).isError && !(await call("vault_grant",otp)).isError && !readdirSync(cwd).includes("cli-calls"),"CLI_GRANT");
			for (let n=1;n<=2;n++) {
				let reply;
				process.env.PI_VAULT_AGE_KEY = "fixture-not-a-real-identity";
				process.env.SYNTHETIC_UNRELATED_TOKEN = "not-for-op";
				try { reply = await use(); }
				finally { delete process.env.PI_VAULT_AGE_KEY; delete process.env.SYNTHETIC_UNRELATED_TOKEN; }
				const flags = JSON.parse(readFileSync('env-result.json','utf8'));
				console.log("PROBE_DIAG",JSON.stringify({cliInherited:flags}));
				must(flags.identity===false && flags.other===false,"CLI_ENV");
				must(!reply.isError && reply.result.structuredContent?.exitCode===0 && !hasSensitiveText(JSON.stringify(reply)),"CLI_ROTATE");
			}
			const failure = await use();
			must(failure.isError && !hasSensitiveText(JSON.stringify(failure)),"CLI_ERROR");
			must((await call("vault_revoke",otp)).result.structuredContent?.revoked && (await use()).isError,"CLI_REVOKED");
			must(readFileSync("cli-calls","utf8")==="RRR" && readFileSync("deliveries","utf8")==="12","CLI_COUNTS");
		} finally { process.chdir(previous); }
		step("CLI_SUBSTITUTE");

		const keyDir = join(agentDir,"pi-vault","ephemeral-keys");
		const keys = () => readdirSync(keyDir).filter(k=>k.endsWith(".key")).sort();
		const originalKeys = keys();
		const proposal = {id:"tmp:persist",as:"stored",description:"Synthetic offline save"};
		const denied = await call("vault_save",proposal);
		must(denied.isError && savePrompts===1 && originalKeys.length===2 && keys().join()===originalKeys.join(),"SAVE_DENIED");
		const before = await call("vault_list",{source:"vault"});
		must(!before.isError && before.result.structuredContent.credentials.length===0,"NO_PREMATURE_WRITE");
		allowSave = true;
		const saved = await call("vault_save",proposal);
		must(!saved.isError && saved.result.structuredContent?.saved && saved.result.structuredContent.id === "stored" && savePrompts===2,"SAVE_APPROVED");
		must(!hasSensitiveText(JSON.stringify(saved)) && !readFileSync(vaultPath).includes(toSave) && keys().length===1 && originalKeys.includes(keys()[0]),"SAVE_SEALED");
		must((await call("vault_save",{...proposal,id:"tmp:probe"})).isError && savePrompts===2 && keys().length===1,"NO_OVERWRITE");
		step("SAVED");
		// All three sources now have known entries. An empty catalog is not a pass.
		const checkList = async (params, available, expected) => {
			const response = await call("vault_list", params);
			const data = response.result?.structuredContent;
			must(!response.isError && data?.available === available && !hasSensitiveText(JSON.stringify(response)) &&
				data.credentials.map(row => row.id).sort().join(",") === expected, "SCOPED_LIST");
		};
		await checkList({source:"ephemeral"}, null, "tmp:probe");
		await checkList({source:"external"}, null, "ext:otp,ext:service");
		await checkList({source:"vault"}, true, "stored");
		await checkList({}, true, "ext:otp,ext:service,stored,tmp:probe");
		step("SCOPED_LIST");
		const revoke = await call("vault_forget",{ids:["tmp:probe"]});
		must(!revoke.isError && !readdirSync(join(agentDir,"pi-vault","ephemeral-keys")).length,"KEY_DELETE");
		received = false;
		const refused = await call("synthetic_http",request);
		console.log("PROBE_DIAG",JSON.stringify({blocked:refused.isError,received,errors,raw:readFileSync(path,"utf8").includes(sample)}));
		must(refused.isError && !received && !readFileSync(path,"utf8").includes(sample),"REVOKE");
		must(!errors.length,"EXTENSION_EVENTS");
		step("REVOKED");
		await session.reload({beforeSessionStart:async()=>step("REOPENING")});
		const list = await call("vault_list",{source:"all"});
		const records = list.result.structuredContent?.credentials ?? [];
		must(!list.isError && list.result.structuredContent.available === true && !hasSensitiveText(JSON.stringify(list)) && records.some(r=>r.id==="stored" && r.source==="vault" && r.execPolicy==="ask") && !records.some(r=>r.source==="ephemeral"),"PERSISTENT_LIST");
		writeFileSync(join(cwd,"stored.cjs"),`const v=require('node:fs').readFileSync(0,'utf8');if(v!==${JSON.stringify(toSave)}) process.exit(16);process.stdout.write(v);`);
		const load = id => call("vault_exec",{command:"node stored.cjs",stdinCredential:id});
		must((await load("tmp:persist")).isError && (await load("tmp:probe")).isError,"RELOAD_REVOKED");
		const reuse = await load("stored");
		must(!reuse.isError && reuse.result.structuredContent?.exitCode===0 && reuse.result.structuredContent.stdout.includes("[REDACTED") && !hasSensitiveText(JSON.stringify(reuse)),"PERSISTENT_READBACK");
		must(!errors.length && !hasSensitiveText(readFileSync(path,"utf8")) && !keys().length && !Object.values(process.env).some(hasSensitiveText),"RELOAD_CLEAN");
		step("PERSISTED"); status=0;
	} catch (err) {
		console.log("CHECK_FAILED", String(err.name),String(err.code ?? ""),/^[A-Z_]+$/.test(err.message)?err.message:"see code phase",String(err.stack).split("\n").find(s=>s.includes("check-pi-runtime.mjs:"))?.trim());
	} finally {
		terminal?.stop();session?.dispose();rmSync(root,{recursive:true,force:true});
	}
	if (!status) console.log("VAULT_RUNTIME_OK");
	process.exitCode=status;
}
