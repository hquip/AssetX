import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { requireAiToken, type AiScope } from '../auth';
import { forwardMcpRequest } from '../lib/aiCallUsage';
import {AI_RATE_LIMIT as MCP_RATE_LIMIT} from '../lib/aiRateLimit';

// 无状态 Streamable HTTP 上的最小 MCP server（JSON-RPC 2.0）。
// 端点 POST /api/mcp，鉴权直接复用 AI 只读接口的 xai_ Token（requireAiToken），
// 每个工具通过 app.inject 进程内转发到既有 /api/ai/v1/* 路由，
// 查询、参数校验、scope 与分页逻辑全部复用，MCP 层只做协议转换。
const PROTOCOL_VERSION = '2025-06-18';
const SERVER_INFO = { name: 'assetx-mcp', version: '1.1.0' };

type ToolDef = {
  name: string;
  description: string;
  scopes: AiScope[]; // 该工具需要的全部 scope；tools/list 据此过滤，tools/call 据此预检
  inputSchema: Record<string, unknown>;
  build: (args: Record<string, any>) => { path: string; query: Record<string, unknown> };
};

const PAGE_PROPS = {
  page: { type: 'integer', minimum: 1, description: '页码，默认 1' },
  size: { type: 'integer', minimum: 1, maximum: 200, description: '每页条数，默认 50，上限 200' },
};

// 仅取白名单内的非空字段，避免把多余键传给 .strict() 的 REST zod 而触发 400
function pick(args: Record<string, any>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of keys) {
    const v = args?.[k];
    if (v !== undefined && v !== null && v !== '') out[k] = v;
  }
  return out;
}

const TOOLS: ToolDef[] = [
  {
    name: 'whoami',
    description:
      '返回当前 AI Token 绑定的用户、授予的权限范围（scopes）和可用端点。排障时先调它确认 token 生效与权限。',
    scopes: [],
    inputSchema: { type: 'object', properties: {} },
    build: () => ({ path: '/api/ai/v1/me', query: {} }),
  },
  {
    name: 'overview',
    description:
      '资产测绘总览：资产/厂商/根域/任务总数、风险分布、按类型统计、来源 Top、最近任务。了解库存全貌的第一站。',
    scopes: ['metadata:read'],
    inputSchema: { type: 'object', properties: {} },
    build: () => ({ path: '/api/ai/v1/overview', query: {} }),
  },
  {
    name: 'search_assets',
    description:
      '分页检索标准化资产，包括 APP（type=app）、微信小程序（type=miniapp）和公众号（type=wechat）。支持关键词 q 和过滤 source/type/risk/risks/vendor_id/scope_id/task_id/status/updated_after，可用 sort+dir 排序。先用它拿到资产 id 再 get_asset；AppID、包名和公司核对依据等扩展字段使用 include_raw=true（需 assets:raw 权限）。',
    scopes: ['assets:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        q: { type: 'string', description: '关键词（host/域名/URL/标题等，支持平台高级搜索语法）' },
        source: { type: 'string', description: '采集来源过滤' },
        type: {
          type: 'string',
          enum: [
            'web',
            'domain',
            'subdomain',
            'ip',
            'port',
            'service',
            'cert',
            'company',
            'email',
            'leak',
            'other',
            'app',
            'miniapp',
            'wechat',
          ],
          description: '资产类型；app=APP，miniapp=微信小程序，wechat=微信公众号',
        },
        risk: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'low', 'info'],
          description: '风险等级',
        },
        risks: { type: 'string', description: '多个风险等级，逗号分隔' },
        vendor_id: { type: 'integer', description: '厂商 id' },
        scope_id: { type: 'integer', description: '根域 id' },
        task_id: { type: 'integer', description: '采集任务 id' },
        status: { type: 'integer', description: 'HTTP 状态码（100-599）' },
        sort: {
          type: 'string',
          enum: ['last_seen', 'first_seen', 'status_code', 'port', 'host', 'risk','id'],
          description: '排序字段，默认 last_seen',
        },
        dir: { type: 'string', enum: ['asc', 'desc'], description: '排序方向，默认 desc' },
        updated_after: { type: 'string', description: 'ISO 时间，只返回该时间后有更新的资产' },
        include_raw: { type: 'boolean', description: '是否返回 raw/extra（需 assets:raw 权限）' },
        cursor:{type:'string',description:'上一页返回的 next_cursor；连续读取时使用，保持筛选、排序和 size 不变，不再传 page。全量读取建议 sort=id、dir=asc'},
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/assets',
      query: pick(a, [
        'page',
        'size',
        'q',
        'source',
        'type',
        'risk',
        'risks',
        'vendor_id',
        'scope_id',
        'task_id',
        'status',
        'sort',
        'dir',
        'updated_after',
        'include_raw',
        'cursor',
      ]),
    }),
  },
  {
    name: 'get_asset',
    description:
      '按 id 取单个资产的完整档案：资产字段、各来源观测（sources）、同主机关联资产（related）；若 token 具备 intelligence:read，附带 URL 路径、关键 JS、事实与变化记录。',
    scopes: ['assets:read'],
    inputSchema: {
      type: 'object',
      required: ['id'],
      properties: {
        id: { type: 'integer', description: '资产 id（来自 search_assets 结果）' },
        include_raw: {
          type: 'boolean',
          description: '是否返回 raw/extra/metadata（需 assets:raw）',
        },
      },
    },
    build: (a) => ({
      path: `/api/ai/v1/assets/${encodeURIComponent(String(a.id ?? ''))}`,
      query: pick(a, ['include_raw']),
    }),
  },
  {
    name: 'list_vendors',
    description: '分页列出厂商及其资产/根域数量。可用 q 按名称过滤。',
    scopes: ['metadata:read'],
    inputSchema: {
      type: 'object',
      properties: { ...PAGE_PROPS, q: { type: 'string', description: '厂商名关键词' } },
    },
    build: (a) => ({ path: '/api/ai/v1/vendors', query: pick(a, ['page', 'size', 'q']) }),
  },
  {
    name: 'list_scopes',
    description: '分页列出根域（scope）及资产数量，可按 q 或 vendor_id 过滤。',
    scopes: ['metadata:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        q: { type: 'string', description: '根域关键词' },
        vendor_id: { type: 'integer', description: '厂商 id' },
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/scopes',
      query: pick(a, ['page', 'size', 'q', 'vendor_id']),
    }),
  },
  {
    name: 'list_tasks',
    description:
      '分页列出采集任务（状态/进度/发现数）。可按 q、status（queued/running/done/failed）、source 过滤。',
    scopes: ['metadata:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        q: { type: 'string', description: '任务名/目标关键词' },
        status: {
          type: 'string',
          enum: ['queued', 'running', 'done', 'failed'],
          description: '任务状态',
        },
        source: { type: 'string', description: '来源' },
        include_raw: { type: 'boolean', description: '是否返回 raw（需 assets:raw）' },
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/tasks',
      query: pick(a, ['page', 'size', 'q', 'status', 'source', 'include_raw']),
    }),
  },
  {
    name: 'search_paths',
    description:
      '跨资产检索 URL 路径与参数（采集器抓取所得）。可按 q、host、source、asset_id、updated_after 过滤。需 intelligence:read。',
    scopes: ['intelligence:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        q: { type: 'string', description: 'path/url 关键词' },
        host: { type: 'string', description: '按主机名过滤' },
        source: { type: 'string', description: '来源' },
        asset_id: { type: 'integer', description: '限定某资产' },
        updated_after: { type: 'string', description: 'ISO 时间' },
        include_raw: { type: 'boolean', description: '是否返回 metadata（需 assets:raw）' },
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/paths',
      query: pick(a, [
        'page',
        'size',
        'q',
        'host',
        'source',
        'asset_id',
        'updated_after',
        'include_raw',
      ]),
    }),
  },
  {
    name: 'search_javascript',
    description:
      '跨资产检索关键 JavaScript（URL/大小/hash/SourceMap/接口数等）。默认隐藏无效、通用库和重复内容；key_only=false 查看有效 JS，另加 include_noise=true 查看已降噪记录。需 intelligence:read。',
    scopes: ['intelligence:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        q: { type: 'string', description: 'url/文件名关键词' },
        host: { type: 'string', description: '按主机名过滤' },
        source: { type: 'string', description: '来源' },
        asset_id: { type: 'integer', description: '限定某资产' },
        updated_after: { type: 'string', description: 'ISO 时间' },
        key_only: { type: 'boolean', description: '仅关键 JS，默认 true' },
        include_noise: {type:'boolean',description:'包含已降噪记录；查看时还需 key_only=false，默认 false'},
        include_raw: { type: 'boolean', description: '是否返回 metadata（需 assets:raw）' },
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/javascript',
      query: pick(a, [
        'page',
        'size',
        'q',
        'host',
        'source',
        'asset_id',
        'updated_after',
        'key_only',
        'include_noise',
        'include_raw',
      ]),
    }),
  },
  {
    name: 'list_changes',
    description:
      '列出相邻观测之间的字段变化（标题/状态码/IP/端口/Server/指纹/证书等）。可按 asset_id、field、updated_after 过滤。需 intelligence:read。',
    scopes: ['intelligence:read'],
    inputSchema: {
      type: 'object',
      properties: {
        ...PAGE_PROPS,
        asset_id: { type: 'integer', description: '限定某资产' },
        field: { type: 'string', description: '限定变化字段名' },
        updated_after: { type: 'string', description: 'ISO 时间' },
      },
    },
    build: (a) => ({
      path: '/api/ai/v1/changes',
      query: pick(a, ['page', 'size', 'asset_id', 'field', 'updated_after']),
    }),
  },
];


const stringField = (description: string) => ({type:'string',description});
const integerField = (description: string) => ({type:'integer',minimum:1,description});
const rawField = {type:'boolean',description:'返回原始扩展字段，需 assets:raw 权限'};
const mobileProperties = {
  ...PAGE_PROPS,q:stringField('名称、公司、厂商、AppID、微信号或包名关键词'),
  type:{type:'string',enum:['all','app','miniapp','wechat'],default:'all'},
  ownership:{type:'string',enum:['all','verified','matched','pending','confirmed','rejected'],default:'verified',description:'默认主体匹配或人工核实；pending=待核实'},
  new_since:{type:'string',enum:['all','today','week','watch'],default:'all',description:'今日、近7天、监控启用后首次发现；今日按北京时间'},
  vendor_id:integerField('SRC 厂商 id'),include_raw:rawField,
};
const libraryProperties = {
  ...PAGE_PROPS,q:stringField('平台高级搜索语法'),vendor_id:integerField('厂商 id'),scope_id:integerField('根域 id'),
  type:stringField('资产类型'),risk:{type:'string',enum:['critical','high','medium','low','info']},source:stringField('来源'),
  sort:{type:'string',enum:['risk','last_seen','host','path_count'],default:'risk'},dir:{type:'string',enum:['asc','desc'],default:'desc'},
  stats:{type:'string',enum:['full','defer'],default:'full',description:'full 返回统计；defer 延后统计，再调用 get_library_stats'},
};
function readTool(name:string,description:string,path:string,scopes:AiScope[],properties:Record<string,unknown>,required:string[]=[]):ToolDef {
  return {name,description,scopes,inputSchema:{type:'object',properties,...(required.length?{required}:{})},
    build:a=>({path,query:pick(a,Object.keys(properties))})};
}
TOOLS.push(
  readTool('search_mobile_assets','查询 APP、小程序、公众号，按主体归属和新增时间筛选；与移动资产页面一致。包名和 AppID 检索也用此工具。','/api/ai/v1/mobile-assets',['assets:read'],mobileProperties),
  readTool('search_library','按子域聚合查询资产库，含路径数、外链数、关键 JS 数和规则命中数；与网页资产库统计口径一致。','/api/ai/v1/library',['assets:read'],libraryProperties),
  {name:'get_host',description:'按主机名读取聚合档案：网站、路径、JS、指纹、证书、规则命中、来源和变更；批量明细继续使用分页工具查询。',scopes:['assets:read','intelligence:read'],
    inputSchema:{type:'object',required:['host'],properties:{host:stringField('完整主机名'),include_raw:rawField}},
    build:a=>({path:'/api/ai/v1/library/'+encodeURIComponent(String(a.host||'')),query:pick(a,['include_raw'])})},
  readTool('get_library_stats','读取指定主机的路径、外链、关键 JS、规则命中数量；可沿用 search_library 的过滤条件。','/api/ai/v1/library/stats',['assets:read'],
    {...Object.fromEntries(Object.entries(libraryProperties).filter(([k])=>!['page','size','sort','dir','stats'].includes(k))),hosts:{type:'array',items:{type:'string'},minItems:1,maxItems:200,description:'完整主机名列表，最多200个'}},['hosts']),
  readTool('search_rule_matches','分页检索规则命中，支持规则、主机、资产、来源、时间过滤。受保护命中沿用用户角色脱敏规则，不能越过 SRC 范围。','/api/ai/v1/rule-matches',['intelligence:read'],
    {...PAGE_PROPS,q:stringField('关键词'),source:stringField('来源'),rule_key:stringField('规则键'),group:stringField('规则分组'),name:stringField('规则名'),host:stringField('主机名'),url:stringField('完整URL'),ip:stringField('IP'),asset_id:integerField('资产 id'),task_id:integerField('任务 id'),sensitive:{type:'boolean'},protected:{type:'boolean'},from:stringField('起始时间'),to:stringField('结束时间'),include_raw:rawField}),
  readTool('get_relations','查询域名、IP、CNAME、服务、外链和关键 JS 的关联图；只包含该用户可见资产。','/api/ai/v1/relations',['intelligence:read'],
    {host:stringField('主机名、根域或IP'),limit:{type:'integer',minimum:20,maximum:1000,default:300,description:'关系图展示预算；完整资产请用分页查询'}},['host']),
  readTool('search_facts','分页查询资产结构化事实，包括技术指纹、DNS、服务、证书等，避免资产详情的内嵌条数限制。','/api/ai/v1/facts',['intelligence:read'],
    {...PAGE_PROPS,asset_id:integerField('资产 id'),host:stringField('主机名'),source:stringField('来源'),category:stringField('事实类别'),fact_key:stringField('事实键'),q:stringField('事实关键词'),updated_after:stringField('更新时间，ISO8601'),include_raw:rawField}),
);
const countOptional = new Set(['search_assets','list_tasks','search_paths','search_javascript','list_changes','search_rule_matches','search_facts']);
for(const tool of TOOLS) {
  const properties=tool.inputSchema.properties as Record<string,unknown>;
  tool.inputSchema.additionalProperties=false;
  if(tool.name==='search_assets') {
    properties.ownership={...mobileProperties.ownership,default:'all',description:'仅移动类型支持，默认全部归属状态'};
    properties.new_since=mobileProperties.new_since;
    const build=tool.build;
    tool.build=a=>{const out=build(a);Object.assign(out.query,pick(a,['ownership','new_since']));return out;};
  }
  if(countOptional.has(tool.name)) {
    properties.include_total={type:'boolean',default:false,description:'true 计算精确总数；默认false快速取页，total=null，按 has_more 继续翻页'};
    const build=tool.build;
    tool.build=a=>{const out=build(a);out.query.include_total=a.include_total??false;return out;};
  }
}

const TOOL_MAP = new Map<string, ToolDef>(TOOLS.map((t) => [t.name, t]));

type JsonRpcId = string | number | null;
type JsonRpcResponse = {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

function rpcOk(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, result };
}
function rpcFail(id: JsonRpcId, code: number, message: string): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function grantedScopes(req: FastifyRequest): Set<AiScope> {
  return new Set<AiScope>(((req as any).aiPrincipal?.scopes || []) as AiScope[]);
}
function toolAllowed(tool: ToolDef, granted: Set<AiScope>): boolean {
  return tool.scopes.every((s) => granted.has(s));
}

async function callTool(
  app: FastifyInstance,
  req: FastifyRequest,
  tool: ToolDef,
  args: Record<string, any>,
): Promise<{ text: string; isError?: boolean }> {
  const { path, query } = tool.build(args || {});
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) qs.append(k, String(v));
  const url = qs.toString() ? `${path}?${qs.toString()}` : path;
  // 转发必须把真实客户端 IP 一起带进去。inject 默认的 remoteAddress 是 127.0.0.1，
  // 而 @fastify/rate-limit 按 req.ip 分桶 —— 不带的话所有人的工具调用都挤进同一个
  // 127.0.0.1 桶，一个用户刷满会使全部 MCP 用户一起收到 429。
  // trustProxy 开着时 Fastify 优先认 x-forwarded-for，两个都设是为了 trustProxy
  // 万一被关掉时 remoteAddress 仍然正确。
  // 内层会再跑一遍 requireAiToken（多一次 token SELECT）。这是复用 REST 鉴权与 SRC
  // 过滤的代价，换来的是 MCP 层不碰任何查询逻辑；last_used_at 的写入有节流，外层刚写完
  // 内层就会跳过，不会翻倍写。
  const res = await forwardMcpRequest(marker => app.inject({
    method: 'GET',
    url,
    remoteAddress: req.ip,
    headers: {
      authorization: (req.headers.authorization || '') as string,
      'x-forwarded-for': req.ip,
      'x-assetx-mcp-internal': marker,
    },
  }));
  if (res.statusCode >= 200 && res.statusCode < 300) {
    return { text: res.body };
  }
  return { text: `请求 ${url} 失败（HTTP ${res.statusCode}）：${res.body}`, isError: true };
}

async function handleMessage(
  app: FastifyInstance,
  req: FastifyRequest,
  raw: unknown,
): Promise<JsonRpcResponse | null> {
  const msg = (raw && typeof raw === 'object' ? raw : {}) as {
    jsonrpc?: unknown;
    id?: unknown;
    method?: unknown;
    params?: unknown;
  };
  const hasId = typeof msg.id === 'string' ? msg.id !== '' : typeof msg.id === 'number';
  const id: JsonRpcId = hasId ? (msg.id as string | number) : null;

  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return hasId ? rpcFail(id, -32600, 'Invalid Request') : null;
  }
  const method = msg.method;
  const params = (msg.params && typeof msg.params === 'object' ? msg.params : {}) as Record<
    string,
    unknown
  >;

  // 通知（notifications/initialized 等）无需响应
  if (method.startsWith('notifications/')) return null;

  const granted = grantedScopes(req);

  switch (method) {
    case 'initialize': {
      const requested = params.protocolVersion;
      const available = TOOLS.filter((t) => toolAllowed(t, granted)).map((t) => t.name);
      const scopeText = [...granted].join(', ') || '(无)';
      return hasId
        ? rpcOk(id, {
            protocolVersion: typeof requested === 'string' ? requested : PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: SERVER_INFO,
            instructions:
              `X · 通用资产测绘平台 MCP（只读）。当前 token 权限：${scopeText}。` +
              `可用工具：${available.join(' / ') || '(无，请检查 token 的 scope)'}。` +
              `分页接口统一返回 {items,total,page,size,has_more}，单页最多 200 条。`,
          })
        : null;
    }
    case 'ping':
      return hasId ? rpcOk(id, {}) : null;
    case 'tools/list': {
      const tools = TOOLS.filter((t) => toolAllowed(t, granted)).map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
      }));
      return hasId ? rpcOk(id, { tools }) : null;
    }
    case 'tools/call': {
      const name = params.name;
      const args = (
        params.arguments && typeof params.arguments === 'object' ? params.arguments : {}
      ) as Record<string, any>;
      const tool = typeof name === 'string' ? TOOL_MAP.get(name) : undefined;
      if (!tool) return hasId ? rpcFail(id, -32602, `未知工具：${String(name)}`) : null;
      if (!toolAllowed(tool, granted)) {
        return hasId
          ? rpcOk(id, {
              content: [
                { type: 'text', text: `当前 token 缺少该工具所需权限：${tool.scopes.join(', ')}` },
              ],
              isError: true,
            })
          : null;
      }
      const fields=new Set(Object.keys((tool.inputSchema.properties as object)||{}));
      const unknown=Object.keys(args).filter(key=>!fields.has(key));
      const missing=((tool.inputSchema.required as string[])||[]).filter(key=>args[key]===undefined);
      if(unknown.length || missing.length)return hasId?rpcOk(id,{content:[{type:'text',text:'参数错误：'+(unknown.length?'不支持 '+unknown.join(', '):'缺少 '+missing.join(', '))}],isError:true}):null;
      try {
        const { text, isError } = await callTool(app, req, tool, args);
        return hasId
          ? rpcOk(id, { content: [{ type: 'text', text }], isError: isError || undefined })
          : null;
      } catch (e) {
        const message = e instanceof Error ? e.message : '工具执行失败';
        return hasId
          ? rpcOk(id, { content: [{ type: 'text', text: message }], isError: true })
          : null;
      }
    }
    default:
      return hasId ? rpcFail(id, -32601, `Method not found: ${method}`) : null;
  }
}

export default async function mcpRoutes(app: FastifyInstance) {
  app.post(
    '/api/mcp',
    { preHandler: requireAiToken, config: { rateLimit: MCP_RATE_LIMIT } },
    async (req: FastifyRequest, reply: FastifyReply) => {
      // JSON-RPC 批量请求在 MCP 2025-06-18 中已被移除，这里按规范拒掉。
      // 顺带堵死一个放大器：批量是在一条 HTTP 请求里串行跑 N 个工具，限流只算一次，
      // 而每个工具都要占用那条唯一的 sqlite 连接 —— 一发几百条就能把整站焊死。
      if (Array.isArray(req.body)) {
        return reply
          .code(400)
          .send(rpcFail(null, -32600, 'JSON-RPC 批量请求已在 MCP 2025-06-18 中移除，请逐条发送'));
      }
      const res = await handleMessage(app, req, req.body);
      if (!res) return reply.code(202).send(); // 纯通知，无响应体
      reply.header('Cache-Control', 'private, no-store');
      return reply.send(res);
    },
  );

  const rejectNonPost = async (_req: FastifyRequest, reply: FastifyReply) =>
    reply.code(405).send({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32000, message: '本 MCP 端点仅支持 POST（无状态 Streamable HTTP）' },
    });
  app.get('/api/mcp', rejectNonPost);
  app.delete('/api/mcp', rejectNonPost);
}
