#!/usr/bin/env node
// AssetX stdio adapter. Tool declarations come from the live HTTP MCP service,
// so mobile types, filters and new read tools stay synchronized with deployment.
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const BASE=(process.env.ASSETX_URL||'http://127.0.0.1:3000').replace(/\/+$/,'');
const TOKEN=process.env.ASSETX_AI_TOKEN||'';
const TIMEOUT=Math.max(1000,Number(process.env.ASSETX_TIMEOUT_MS||30000));
const aliases={search_paths:'assetx_list_paths',search_javascript:'assetx_list_javascript',list_changes:'assetx_list_changes'};
const reverse=Object.fromEntries(Object.entries(aliases).map(([a,b])=>[b,a]));
const paginated=new Set(['search_assets','list_vendors','list_scopes','list_tasks','search_paths','search_javascript','list_changes','search_mobile_assets','search_library','search_rule_matches','search_facts']);
const briefKeys=['id','type','host','domain','url','title','ip','port','status_code','risk','vendor_id','vendor_name','scope_domain','source','path','method','category','fact_key','fact_value','rule_name','group_name','matched_value','protected','ownership_status','org','is_key','key_score','endpoint_count','field_name','old_value','new_value','detected_at','status','progress','found','name','assets','scopes','domain','path_count','external_count','javascript_count','rule_match_count','last_seen'];
let sequence=0;

async function rpc(method,params={}) {
  if(!TOKEN)throw new Error('未配置 ASSETX_AI_TOKEN（xai_ Token）');
  const response=await fetch(BASE+'/api/mcp',{
    method:'POST',headers:{Authorization:'Bearer '+TOKEN,'Content-Type':'application/json',Accept:'application/json','X-AssetX-Client':'mcp'},
    body:JSON.stringify({jsonrpc:'2.0',id:++sequence,method,params}),signal:AbortSignal.timeout(TIMEOUT),
  });
  if(!response.ok)throw new Error('X MCP HTTP '+response.status+'；请检查 Token 权限或服务器状态');
  const message=await response.json();
  if(message.error)throw new Error(message.error.message||'MCP 请求失败');
  return message.result;
}

const server=new Server({name:'assetx',version:'1.1.0'},{capabilities:{tools:{listChanged:false}}});
server.setRequestHandler(ListToolsRequestSchema,async()=>{
  const result=await rpc('tools/list');
  return {tools:result.tools.map(tool=>{
    const properties={...(tool.inputSchema.properties||{})};
    if(paginated.has(tool.name))properties.full={type:'boolean',default:false,description:'true 返回全部查询字段；默认只返回关键列以节省上下文。include_raw=true 时也保留扩展数据。'};
    return {...tool,name:aliases[tool.name]||'assetx_'+tool.name,inputSchema:{...tool.inputSchema,properties}};
  })};
});
server.setRequestHandler(CallToolRequestSchema,async request=>{
  try {
    const name=reverse[request.params.name]||request.params.name.replace(/^assetx_/,'');
    const {full=false,...args}=request.params.arguments||{};
    if(paginated.has(name) && args.size===undefined)args.size=20;
    const result=await rpc('tools/call',{name,arguments:args});
    if(result.isError||full||args.include_raw||!paginated.has(name))return result;
    return {...result,content:result.content.map(block=>{
      if(block.type!=='text')return block;
      try {
        const data=JSON.parse(block.text);
        if(!Array.isArray(data.items))return block;
        data.items=data.items.map(row=>Object.fromEntries(Object.entries(row).filter(([key,v])=>briefKeys.includes(key)&&v!==null&&v!=='')));
        return {...block,text:JSON.stringify(data)};
      }catch{return block;}
    })};
  }catch(error) {
    return {content:[{type:'text',text:'错误：'+(error.name==='TimeoutError'?'查询超时，请限定项目/主机或关闭精确总数':error.message)}],isError:true};
  }
});
await server.connect(new StdioServerTransport());
