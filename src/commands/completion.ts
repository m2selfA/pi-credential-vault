import {actions} from "../security/mcp-policy.js";
import {VALID_EXPORT_TARGETS} from "../services/credential-transfer.js";
import {getSubcommands,type Subcommand} from "./parse-args.js";

const labels:Record<Subcommand,string>={
	show:"查看凭据列表",verify:"检查后端",providers:"列出模型供应商",setup:"配置向导",import:"导入凭据",export:"导出凭据",
	describe:"编辑凭据说明",inspect:"查看元数据",add:"添加或更新凭据",remove:"删除凭据",forget:"撤销临时凭据",revoke:"撤销外部授权",
	trust:"设置信任策略",untrust:"恢复授权确认",mcp:"管理 MCP 服务策略",path:"查看配置位置",help:"命令帮助",
};
interface Candidates {
	services():{name:string;description:string}[];
	ids():Promise<string[]>;
	trusted():string[];
	temporary():string[];
	grants():string[];
}
// Pi replaces the entire argument prefix, not just the last word. Preserve the
// trailing separator to distinguish a completed word from a partial match.
export async function completeVault(prefix:string,data:Candidates) {
	const tokens=prefix.trimStart().split(/\s+/);
	const part=tokens.pop()??"";
	const [cmd,arg]=tokens;
	const base=prefix.slice(0,prefix.length-part.length);
	const items:{label:string;value:string;description?:string}[]=[];
	function offer(label:string,description?:string,more=false) {
		if (label.startsWith(part) && /^[\w.:@/-]+$/.test(label) && !items.some(i=>i.label===label)) {
			items.push({label,description,value:base+label+(more?" ":"")});
		}
	}
	try {
		if (!cmd) {
			for (const name of getSubcommands()) offer(name,labels[name],!["show","verify","providers","setup","path","help"].includes(name));
		} else if (cmd==="mcp") {
			if (!arg) for (const [name,desc] of Object.entries(actions)) offer(name,desc,name!=="list");
			else if (tokens.length===2 && Object.hasOwn(actions,arg) && arg!=="list") {
				for (const s of data.services()) offer(s.name,s.description);
			}
		} else if (cmd==="trust" && arg==="--mode" && tokens.length===2) {
			offer("ask","首次询问"); offer("always","每次确认"); offer("auto","默认无需确认");
		} else if (tokens.length===1) {
			if (cmd==="export") for (const backend of VALID_EXPORT_TARGETS) offer(backend,"目标后端");
			if (cmd==="import") offer("--prune","导入后移除原条目");
			if (cmd==="trust" || cmd==="untrust") offer("--all","所有凭据");
			if (cmd==="trust") offer("--mode","选择确认模式",true);
			if (cmd==="untrust") for (const id of data.trusted()) offer(id,"已信任");
			if (cmd==="forget" || cmd==="revoke") {
				for (const id of cmd==="forget"?data.temporary():data.grants()) offer(id,cmd==="forget"?"临时凭据":"有效授权");
				if (part) offer("all","全部撤销");
			}
			if (["inspect","describe","trust","remove","info","desc","rm","del","delete"].includes(cmd) && !part.startsWith("-")) {
				for (const id of await data.ids()) if (!id.startsWith("-")) offer(id,"凭据 ID");
			}
		} else if (["add","describe"].includes(cmd) && tokens.length===2) {
			for (const flag of ["--desc","--when","--env","--tags","--exec",...(cmd==="add"?["--type"]:[])]) offer(flag,"参数",true);
		} else if (tokens.length===3 && (cmd==="add" || cmd==="describe")) {
			if (tokens[2]==="--exec") {offer("ask");offer("auto");}
			if (tokens[2]==="--type" && cmd==="add") {offer("api_key");offer("secret");}
		}
	} catch { /* A locked backend must not break the editor or expose errors. */ }
	return items.length?items:null;
}
