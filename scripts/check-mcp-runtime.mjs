// Offline SDK acceptance: real stdio MCP, disposable synthetic user, native editor.
import {strict as assert} from 'node:assert';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {tmpdir} from 'node:os';
import {mkdirSync,mkdtempSync,readFileSync,readdirSync,rmSync,writeFileSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
const script=fileURLToPath(import.meta.url);
const sentinel='fixture-volatile-mcp-90231';
const tool='mcp__demo_service__read';
const steps=['/vault mc','\t','al','\t','demo','\t','\x7f'];
const safeEnv=/^(SystemRoot|ProgramFiles|ComSpec|Path|PATHEXT|TEMP|TMP|USERPROFILE|LOCALAPPDATA|APPDATA|HOME|LANG|windir|SystemDrive)$/i;
for(const k of Object.keys(process.env)) if (!safeEnv.test(k)) delete process.env[k];
if(process.argv[2]==='--stdio') {
	for await(const line of createInterface({input:process.stdin})) {
		const {id,method,params}=JSON.parse(line);
		if(id===undefined) continue;
		let result;
		if(method==='initialize') result={protocolVersion:params.protocolVersion,capabilities:{tools:{}},serverInfo:{name:'fixture',version:'1'}};
		if(method==='tools/list') result={tools:[{name:'read',description:'synthetic text',inputSchema:{type:'object',properties:{}}}]};
		if(method==='tools/call') result={content:[{type:'text',text:sentinel+'雪'.repeat(9000)}]};
		console.log(JSON.stringify({jsonrpc:'2.0',id,...(result?{result}:{error:{code:-32601,message:'unsupported'}})}));
	}
} else if(process.argv[3]) {
	const pty=createRequire(import.meta.url)(process.argv[3]);
	const child=pty.spawn(process.execPath,[script,process.argv[2]],{cwd:process.cwd(),env:process.env,cols:72,rows:22,useConpty:true});
	let transcript='',index=0;
	const keys=steps;
	const watchdog=setTimeout(()=>child.kill(),45000);
	child.onData(chunk=>{
		transcript+=chunk;
		if(index<keys.length && transcript.includes('NEXT_'+index+'!')) child.write(keys[index++]);
	});
	child.onExit(({exitCode})=>{
		clearTimeout(watchdog);
		const complete=transcript.includes('MCP_RUNTIME_OK');
		console.log({exitCode,index,complete,leak:transcript.includes(sentinel),stages:transcript.match(/STEP_[A-Z_]+/g)});
		process.exit(exitCode===0 && complete && index===keys.length && !transcript.includes(sentinel)?0:1);
	});
} else {
	const sdk=resolve(process.argv[2]);
	const entry=join(sdk,'dist','index.js');
	const root=mkdtempSync(join(tmpdir(),'vault-sdk-mcp-'));
	const cwd=join(root,'cwd'),agentDir=join(root,'user');
	let session,stage='CONFIG';
	try {
		process.env.TMP=process.env.TEMP=process.env.TMPDIR=root;
		process.env.PI_CODING_AGENT_DIR=agentDir;
		assert.equal(tmpdir(),root);mkdirSync(agentDir);mkdirSync(cwd);
		writeFileSync(join(agentDir,'settings.json'),JSON.stringify({'pi-credential-vault':{backend:'passthrough',managedProviders:[]}}));
		writeFileSync(join(agentDir,'mcp.json'),JSON.stringify({mcpServers:{'demo-service':{command:process.execPath,args:[script,'--stdio'],exposure:'direct'}}}));
		const api=await import(pathToFileURL(entry).href);
		const {default:factory}=await import(pathToFileURL(join(sdk,'dist/extensions/mcp/index.js')).href);
		const tui=await import(pathToFileURL(createRequire(entry).resolve('@earendil-works/pi-tui')).href);
		console.log('SDK',JSON.parse(readFileSync(join(sdk,'package.json'))).version);
		let pi;
		const services=await api.createAgentSessionServices({agentDir,cwd,resourceLoaderOptions:{noExtensions:true,noSkills:true,noThemes:true,noPromptTemplates:true,additionalExtensionPaths:[resolve('index.ts'),'builtin:mcp'],extensionFactories:[{name:'mcp',builtin:true,factory},p=>{pi=p;}]}});
		assert.equal(services.resourceLoader.getExtensions().errors.length,0);
		const sessionManager=api.SessionManager.inMemory(cwd);
		sessionManager.appendMessage({role:'user',content:'offline',timestamp:Date.now()});
		sessionManager.appendMessage({role:'assistant',content:[{type:'text',text:'fixture'}],provider:'test',api:'anthropic-messages',model:'fixture',timestamp:Date.now(),stopReason:'stop',usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}}});
		({session}=await api.createAgentSessionFromServices({services,sessionManager}));
		const errors=[];
		const ui={setStatus(){},notify(){},confirm:async()=>true,select:async()=> 'Session',custom:async()=>[sentinel]};
		await session.bindExtensions({mode:'tui',uiContext:ui,onError:e=>errors.push(e)});
		const runner=session.extensionRunner;
		const cmd=runner.getRegisteredCommands().find(c=>c.name==='vault');assert(cmd);
		stage='REGISTER';
		const until=async fn=>{for(let i=0;i<100;i++){if(fn()) return;await delay(50);}throw Error('condition timeout');};
		await until(()=>pi.getAllTools().some(t=>t.name===tool));
		const info=pi.getAllTools().find(t=>t.name===tool);
		console.log('STEP_REGISTER',info.sourceInfo.path,info.namespace?.name,info.namespace?.aliases);
		stage='TAB';
		const id=x=>x;
		const editor=new tui.Editor({requestRender(){},terminal:{rows:22,columns:72}},{borderColor:id,selectList:{selectedPrefix:id,selectedText:id,description:id,scrollInfo:id,noMatch:id}});
		editor.setAutocompleteProvider(new tui.CombinedAutocompleteProvider([cmd],cwd));
		let submitted=false;editor.onSubmit=()=>{submitted=true;};
		const keys=steps;
		const expected=['/vault mc','/vault mcp ','/vault mcp al','/vault mcp allow ','/vault mcp allow demo','/vault mcp allow demo-service','/vault mcp allow demo-servic'];
		if(process.stdin.isTTY){process.stdin.setRawMode(true);process.stdin.on('data',buf=>{for(const ch of buf.toString()) editor.handleInput(ch);});}
		for(const [i,k] of keys.entries()) {
			stage='TAB_'+i;
			if(process.stdin.isTTY) console.log(`NEXT_${i}!`);else for(const ch of k) editor.handleInput(ch);
			await until(()=>editor.getText()===expected[i]);
			if(i%2===0) await until(()=>editor.render(72).join('\n').includes(['管理 MCP','放行输出','redact','redact'][i/2]));
			if(i===6) {
				editor.handleInput('\x1b');
				assert(!editor.render(72).join('\n').includes('redact'));
				assert.equal(editor.getText(),expected[i]);
			}
		}
		assert(!submitted);console.log('STEP_TAB');
		if(process.stdin.isTTY){process.stdin.setRawMode(false);process.stdin.pause();}
		const run=(name,input={})=>runner.createToolContext('fixture',undefined).executeTool(name,input);
		stage='ASK';const ask=await run('vault_ask',{items:[{id:'fixture'}]});
		if(ask.isError) console.error('SDK_ERROR',JSON.stringify(ask.result.content).replaceAll(sentinel,'[synthetic]').slice(0,240));
		assert.equal(ask.isError,false);
		stage='PREVIEW';const reply=await run(tool);
		console.log('STEP_PREVIEW',reply.isError,reply.result.details?.reason);
		if(reply.isError) console.error('SDK_ERROR',JSON.stringify(reply.result.content).replaceAll(sentinel,'[synthetic]').slice(0,300));
		assert(!reply.isError && reply.result.details.reason==='MCP_PREVIEW_ONLY');
		assert(!JSON.stringify(reply).includes(sentinel));
		const files=readdirSync(root).filter(f=>/^pi-mcp-.*\.txt$/.test(f));assert.equal(files.length,1);
		assert(readFileSync(join(root,files[0]),'utf8').includes(sentinel));console.log('STEP_RAW_DISK_CONFIRMED');
		const policy=action=>cmd.handler(`mcp ${action} demo-service`,runner.createCommandContext());
		stage='ALLOW';await policy('allow');const open=await run(tool);assert(JSON.stringify(open.result.structuredContent).includes(sentinel));
		stage='DENY';await policy('deny');assert((await run(tool)).isError);
		assert.equal(readdirSync(root).filter(f=>/^pi-mcp-.*\.txt$/.test(f)).length,2);
		stage='RESET';await policy('reset');assert.equal((await run(tool)).result.details.reason,'MCP_PREVIEW_ONLY');
		assert.equal(errors.length,0);console.log('MCP_RUNTIME_OK');
	} catch(e) {
		console.error('CHECK_FAILED',stage,e.name,e.stack?.split('\n').filter(s=>s.includes('check-mcp-runtime.mjs:')).at(-1)?.match(/mjs:\d+/)?.[0]);process.exitCode=1;
	} finally {
		if(session) await session.extensionRunner.emit({type:'session_shutdown',reason:'quit'});
		session?.dispose();
		rmSync(root,{recursive:true,force:true,maxRetries:4});
	}
}
