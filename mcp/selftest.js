import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
const transport = new StdioClientTransport({command:process.execPath,args:[fileURLToPath(new URL('./index.js',import.meta.url))],env:{...process.env},stderr:'inherit'});
const client = new Client({name:'assetx-selftest',version:'1.1.0'});
try {
  await client.connect(transport);
  console.log('stdio 握手通过');
  if (!process.env.ASSETX_AI_TOKEN) console.log('未配置 ASSETX_AI_TOKEN；线上工具列表和真实查询需要 Token。');
  else {
    const {tools}=await client.listTools();assert(tools.some(t=>t.name==='assetx_whoami'));
    console.log(`线上可用工具：${tools.length} 个（按 Token 权限过滤）`);
    const result=await client.callTool({name:'assetx_whoami',arguments:{}});
    assert(!result.isError,'Token 身份查询失败');console.log('Token 身份查询通过');
  }
}finally{await client.close();}
