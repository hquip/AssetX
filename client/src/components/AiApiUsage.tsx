import { useState, type ReactNode } from 'react';
import { Check, ChevronDown, ChevronRight, Copy } from 'lucide-react';

// 说明区里展示的端点清单（与 server/src/routes/ai.ts 对齐）。path 里的花括号是
// 字符串字面量，通过变量插值渲染，不会被 JSX 当表达式。
const ENDPOINTS: Array<{ path: string; scope: string }> = [
  { path: '/me', scope: '任意 Token' },
  { path: '/overview', scope: '元数据' },
  { path: '/assets', scope: '资产' },
  { path: '/assets/{id}', scope: '资产' },
  { path: '/vendors', scope: '元数据' },
  { path: '/scopes', scope: '元数据' },
  { path: '/tasks', scope: '元数据' },
  { path: '/paths', scope: '情报' },
  { path: '/javascript', scope: '情报' },
  { path: '/changes', scope: '情报' },
  { path: '/mobile-assets', scope: '资产' },
  { path: '/library', scope: '资产' },
  { path: '/library/stats', scope: '资产' },
  { path: '/library/{host}', scope: '资产 + 情报' },
  { path: '/rule-matches', scope: '情报' },
  { path: '/relations', scope: '情报' },
  { path: '/facts', scope: '情报' },
];

// 托管 MCP 暴露的工具（与 server/src/routes/mcp.ts 的 TOOLS 对齐）。
// tools/list 会按 Token 实际持有的 scope 过滤，这里列的是全集。
const MCP_TOOLS: Array<{ name: string; scope: string }> = [
  { name: 'whoami', scope: '任意 Token' },
  { name: 'overview', scope: '元数据' },
  { name: 'search_assets', scope: '资产' },
  { name: 'get_asset', scope: '资产' },
  { name: 'list_vendors', scope: '元数据' },
  { name: 'list_scopes', scope: '元数据' },
  { name: 'list_tasks', scope: '元数据' },
  { name: 'search_paths', scope: '情报' },
  { name: 'search_javascript', scope: '情报' },
  { name: 'list_changes', scope: '情报' },
  { name: 'search_mobile_assets', scope: '资产' },
  { name: 'search_library', scope: '资产' },
  { name: 'get_library_stats', scope: '资产' },
  { name: 'get_host', scope: '资产 + 情报' },
  { name: 'search_rule_matches', scope: '情报' },
  { name: 'get_relations', scope: '情报' },
  { name: 'search_facts', scope: '情报' },
];

// 下面所有示例都用「单引号字符串数组 + join」拼接，示例内部的反引号 / ${} / 花括号
// 都是普通字符，不与 TS 模板字符串冲突；base 用字符串拼接注入当前站点真实地址。
function curlSample(base: string): string {
  return [
    '# 1) 探测 Token 权限与可用端点',
    'curl -H "Authorization: Bearer $XAI_TOKEN" \\',
    '  ' + base + '/me',
    '',
    '# 2) 搜索资产：Web 类型 + 高危 + 关键字，分页',
    'curl -H "Authorization: Bearer $XAI_TOKEN" \\',
    '  "' + base + '/assets?type=web&risk=high&q=login&page=1&size=50"',
    '',
    '# 3) 资产详情（含路径 / JS / 变更情报）',
    'curl -H "Authorization: Bearer $XAI_TOKEN" \\',
    '  ' + base + '/assets/12345',
    '',
    '# 4) 敏感路径情报',
    'curl -H "Authorization: Bearer $XAI_TOKEN" \\',
    '  "' + base + '/paths?q=admin&size=100"',
  ].join('\n');
}

function pythonApiSample(base: string): string {
  return [
    'import os, time, requests',
    'from requests.adapters import HTTPAdapter',
    'from urllib3.util.retry import Retry',
    '',
    'BASE  = "' + base + '"',
    'TOKEN = os.environ["XAI_TOKEN"]   # 生成的 xai_ 开头 Token',
    '',
    's = requests.Session()',
    's.headers["Authorization"] = f"Bearer {TOKEN}"',
    'retry = Retry(total=4, backoff_factor=1, status_forcelist=[429, 502, 503, 504],',
    '              allowed_methods=["GET"], respect_retry_after_header=True)',
    'for scheme in ["https://", "http://"]:',
    '    s.mount(scheme, HTTPAdapter(max_retries=retry))',
    '',
    'def search_assets(**params):',
    '    """按稳定 ID 游标读取；遇到限流/繁忙时有限重试并遵守 Retry-After。"""',
    '    options = {"sort": "id", "dir": "asc", **params, "size": 200, "include_total": "false"}',
    '    options.pop("page", None)',
    '    while True:',
    '        r = s.get(f"{BASE}/assets", params=options, timeout=45)',
    '        r.raise_for_status()',
    '        data = r.json()',
    '        yield from data["items"]',
    '        if not data["has_more"] or not data.get("next_cursor"):',
    '            break',
    '        options["cursor"] = data["next_cursor"]',
    '        time.sleep(0.25)',
    '',
    'for a in search_assets(type="web", risk="high", q="login"):',
    '    print(a["id"], a["url"], a.get("title"))',
  ].join('\n');
}

function jsApiSample(base: string): string {
  return [
    'const BASE  = "' + base + '";',
    'const TOKEN = process.env.XAI_TOKEN;   // 生成的 xai_ 开头 Token',
    '',
    'async function api(path, params = {}) {',
    '  const url = new URL(BASE + path);',
    '  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);',
    '  const res = await fetch(url, { headers: { Authorization: `Bearer ${TOKEN}` } });',
    '  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);',
    '  return res.json();',
    '}',
    '',
    '// 拉第一页 Web 高危资产',
    'const data = await api("/assets", { type: "web", risk: "high", q: "login", size: 50 });',
    'for (const a of data.items) console.log(a.id, a.url, a.title);',
  ].join('\n');
}

export function mcpPythonSample(base: string): string {
  return [
    '# x_assetx_mcp.py  —  X 测绘平台 MCP Server（Python 3.10+）',
    '# 依赖: pip install "mcp[cli]" httpx     （mcp 2.x；1.x 请把 MCPServer 换回 FastMCP）',
    '# 运行: XAI_TOKEN=xai_xxx python x_assetx_mcp.py',
    'import asyncio',
    'import os',
    'import httpx',
    'from mcp.server import MCPServer',
    'from mcp.server.mcpserver.exceptions import ToolError',
    '',
    'BASE  = os.environ.get("XAI_BASE", "' + base + '")',
    'TOKEN = os.environ["XAI_TOKEN"]',
    '',
    'mcp = MCPServer("assetx")',
    '# 每个值都必须大于 0：连接、单连接读写/连接池，以及整次请求阶段分别设上限。',
    'TIMEOUTS = {"connect": 10.0, "read": 30.0, "write": 30.0, "pool": 10.0}',
    'HTTP_TIMEOUT = httpx.Timeout(**TIMEOUTS)',
    'STAGE_TIMEOUT = 60.0',
    'if STAGE_TIMEOUT <= 0 or any(value <= 0 for value in TIMEOUTS.values()):',
    '    raise RuntimeError("httpx 超时必须大于 0，不能使用 0（无限等待）")',
    'http = httpx.AsyncClient(base_url=BASE, timeout=HTTP_TIMEOUT,',
    '                         headers={"Authorization": f"Bearer {TOKEN}", "X-AssetX-Client": "mcp"})',
    '',
    'async def _get(path: str, **params):',
    '    async def request():',
    '        query = {k: v for k, v in params.items() if v is not None}',
    '        try:',
    '            r = await http.get(path, params=query)',
    '        except httpx.TimeoutException as exc:',
    '            raise ToolError(f"httpx 连接/读写超时：{exc}") from exc',
    '        if r.status_code != 200:        # 把真实错误交给模型，便于排查 token / 权限',
    '            raise ToolError(f"{r.status_code}: {r.text[:500]}")',
    '        return r.json()',
    '    try:',
    '        return await asyncio.wait_for(request(), timeout=STAGE_TIMEOUT)',
    '    except asyncio.TimeoutError as exc:',
    '        raise ToolError(f"httpx 整个请求阶段超过 {STAGE_TIMEOUT:.0f} 秒") from exc',
    '',
    '@mcp.tool()',
    'async def search_assets(q: str | None = None, type: str | None = None,',
    '                  risk: str | None = None, host: str | None = None,',
    '                  page: int = 1, size: int = 50) -> dict:',
    '    """搜索资产：按关键字 q / 类型 type(web,domain,subdomain,ip,port,service...)',
    '    / 风险 risk(critical,high,medium,low,info) / 域名 host 分页检索。"""',
    '    return await _get("/assets", q=q, type=type, risk=risk, host=host, page=page, size=size)',
    '',
    '@mcp.tool()',
    'async def get_asset(asset_id: int) -> dict:',
    '    """取单个资产详情：来源、关联资产、路径 / JS / 变更情报。"""',
    '    return await _get(f"/assets/{asset_id}")',
    '',
    '@mcp.tool()',
    'async def list_paths(q: str | None = None, host: str | None = None, size: int = 50) -> dict:',
    '    """检索 URL 路径情报（后台、接口、敏感路径等）。"""',
    '    return await _get("/paths", q=q, host=host, size=size)',
    '',
    '@mcp.tool()',
    'async def list_javascript(q: str | None = None, host: str | None = None, size: int = 50) -> dict:',
    '    """检索 JS 情报（含疑似泄露密钥线索）。"""',
    '    return await _get("/javascript", q=q, host=host, size=size)',
    '',
    '@mcp.tool()',
    'async def overview() -> dict:',
    '    """平台总览：资产 / 厂商 / 风险分布统计。"""',
    '    return await _get("/overview")',
    '',
    'if __name__ == "__main__":',
    '    mcp.run()   # stdio；日志只写 stderr，切勿 print 到 stdout',
  ].join('\n');
}

function mcpNodeSample(base: string): string {
  return [
    "// Node.js 22+；npm i @modelcontextprotocol/sdk",
    "// XAI_TOKEN 与 XAI_BASE 通过客户端 env 配置。",
    "import { Server } from '@modelcontextprotocol/sdk/server/index.js';",
    "import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';",
    "import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';",
    "const BASE = process.env.XAI_BASE || " + JSON.stringify(base) + ";",
    "const ENDPOINT = BASE.replace(/\\/api\\/ai\\/v1\\/?$/, '') + '/api/mcp';",
    "const TOKEN = process.env.XAI_TOKEN;",
    "let id = 0;",
    "async function rpc(method, params = {}) {",
    "  if (!TOKEN) throw new Error('请配置 XAI_TOKEN');",
    "  const response = await fetch(ENDPOINT, {",
    "    method: 'POST',",
    "    headers: { Authorization: 'Bearer ' + TOKEN, 'Content-Type': 'application/json', 'X-AssetX-Client': 'mcp' },",
    "    body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),",
    "    signal: AbortSignal.timeout(30000),",
    "  });",
    "  if (!response.ok) throw new Error('HTTP ' + response.status);",
    "  const message = await response.json();",
    "  if (message.error) throw new Error(message.error.message);",
    "  return message.result;",
    "}",
    "const server = new Server({ name: 'assetx', version: '1.1.0' }, { capabilities: { tools: {} } });",
    "// 自动同步线上全部可用工具及参数，按 Token 权限过滤。",
    "server.setRequestHandler(ListToolsRequestSchema, () => rpc('tools/list'));",
    "server.setRequestHandler(CallToolRequestSchema, async request => {",
    "  try { return await rpc('tools/call', request.params); }",
    "  catch (error) { return { isError: true, content: [{ type: 'text', text: error.message }] }; }",
    "});",
    "await server.connect(new StdioServerTransport());",
  ].join('\n');
}

function mcpGoSample(base: string): string {
  return [
    '// main.go  —  X 测绘平台 MCP Server（Go 1.21+）',
    '// 依赖: go mod init x-assetx-mcp && go get github.com/modelcontextprotocol/go-sdk/mcp',
    '// 编译: go build -o x-assetx-mcp .',
    'package main',
    '',
    'import (',
    '\t"context"',
    '\t"fmt"',
    '\t"io"',
    '\t"log"',
    '\t"net/http"',
    '\t"net/url"',
    '\t"os"',
    '\t"strconv"',
    '\t"time"',
    '',
    '\t"github.com/modelcontextprotocol/go-sdk/mcp"',
    ')',
    '',
    'var (',
    '\tbase  = envOr("XAI_BASE", "' + base + '")',
    '\ttoken = os.Getenv("XAI_TOKEN")',
    '\thc    = &http.Client{Timeout: 30 * time.Second}',
    ')',
    '',
    'func envOr(key, fallback string) string {',
    '\tif v := os.Getenv(key); v != "" {',
    '\t\treturn v',
    '\t}',
    '\treturn fallback',
    '}',
    '',
    '// apiGet 调用 X 只读接口，空参数自动跳过。',
    'func apiGet(ctx context.Context, path string, params map[string]string) (*mcp.CallToolResult, any, error) {',
    '\tu, err := url.Parse(base + path)',
    '\tif err != nil {',
    '\t\treturn nil, nil, err',
    '\t}',
    '\tq := u.Query()',
    '\tfor k, v := range params {',
    '\t\tif v != "" {',
    '\t\t\tq.Set(k, v)',
    '\t\t}',
    '\t}',
    '\tu.RawQuery = q.Encode()',
    '\treq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)',
    '\tif err != nil {',
    '\t\treturn nil, nil, err',
    '\t}',
    '\treq.Header.Set("Authorization", "Bearer "+token)',
    '\treq.Header.Set("X-AssetX-Client", "mcp")',
    '\tresp, err := hc.Do(req)',
    '\tif err != nil {',
    '\t\treturn nil, nil, err',
    '\t}',
    '\tdefer resp.Body.Close()',
    '\tbody, err := io.ReadAll(resp.Body)',
    '\tif err != nil {',
    '\t\treturn nil, nil, err',
    '\t}',
    '\tif resp.StatusCode != http.StatusOK {',
    '\t\treturn nil, nil, fmt.Errorf("%d: %s", resp.StatusCode, body)',
    '\t}',
    '\treturn &mcp.CallToolResult{',
    '\t\tContent: []mcp.Content{&mcp.TextContent{Text: string(body)}},',
    '\t}, nil, nil',
    '}',
    '',
    '// 入参结构体上的 jsonschema tag 会自动生成工具的参数 schema。',
    'type SearchArgs struct {',
    '\tQ    string `json:"q,omitempty" jsonschema:"关键字，匹配 host/url/title"`',
    '\tType string `json:"type,omitempty" jsonschema:"类型：web/domain/subdomain/ip/port/service/cert"`',
    '\tRisk string `json:"risk,omitempty" jsonschema:"风险：critical/high/medium/low/info"`',
    '\tPage int    `json:"page,omitempty" jsonschema:"页码，默认 1"`',
    '\tSize int    `json:"size,omitempty" jsonschema:"每页条数，最大 200"`',
    '}',
    '',
    'type IDArgs struct {',
    '\tAssetID int `json:"asset_id" jsonschema:"资产 ID"`',
    '}',
    '',
    'type QueryArgs struct {',
    '\tQ    string `json:"q,omitempty" jsonschema:"关键字"`',
    '\tHost string `json:"host,omitempty" jsonschema:"限定域名"`',
    '\tSize int    `json:"size,omitempty" jsonschema:"每页条数，最大 200"`',
    '}',
    '',
    'type EmptyArgs struct{}',
    '',
    'func page(p, s int) map[string]string {',
    '\tm := map[string]string{}',
    '\tif p > 0 {',
    '\t\tm["page"] = strconv.Itoa(p)',
    '\t}',
    '\tif s > 0 {',
    '\t\tm["size"] = strconv.Itoa(s)',
    '\t}',
    '\treturn m',
    '}',
    '',
    'func searchAssets(ctx context.Context, _ *mcp.CallToolRequest, a SearchArgs) (*mcp.CallToolResult, any, error) {',
    '\tp := page(a.Page, a.Size)',
    '\tp["q"], p["type"], p["risk"] = a.Q, a.Type, a.Risk',
    '\treturn apiGet(ctx, "/assets", p)',
    '}',
    '',
    'func getAsset(ctx context.Context, _ *mcp.CallToolRequest, a IDArgs) (*mcp.CallToolResult, any, error) {',
    '\treturn apiGet(ctx, "/assets/"+strconv.Itoa(a.AssetID), nil)',
    '}',
    '',
    'func listPaths(ctx context.Context, _ *mcp.CallToolRequest, a QueryArgs) (*mcp.CallToolResult, any, error) {',
    '\tp := page(0, a.Size)',
    '\tp["q"], p["host"] = a.Q, a.Host',
    '\treturn apiGet(ctx, "/paths", p)',
    '}',
    '',
    'func listJavaScript(ctx context.Context, _ *mcp.CallToolRequest, a QueryArgs) (*mcp.CallToolResult, any, error) {',
    '\tp := page(0, a.Size)',
    '\tp["q"], p["host"] = a.Q, a.Host',
    '\treturn apiGet(ctx, "/javascript", p)',
    '}',
    '',
    'func overview(ctx context.Context, _ *mcp.CallToolRequest, _ EmptyArgs) (*mcp.CallToolResult, any, error) {',
    '\treturn apiGet(ctx, "/overview", nil)',
    '}',
    '',
    'func main() {',
    '\tserver := mcp.NewServer(&mcp.Implementation{Name: "assetx", Version: "v1.0.0"}, nil)',
    '\tmcp.AddTool(server, &mcp.Tool{',
    '\t\tName: "search_assets", Description: "搜索资产：按关键字/类型/风险分页检索"}, searchAssets)',
    '\tmcp.AddTool(server, &mcp.Tool{',
    '\t\tName: "get_asset", Description: "取单个资产详情（含路径/JS/变更情报）"}, getAsset)',
    '\tmcp.AddTool(server, &mcp.Tool{',
    '\t\tName: "list_paths", Description: "检索 URL 路径情报（后台、接口、敏感路径）"}, listPaths)',
    '\tmcp.AddTool(server, &mcp.Tool{',
    '\t\tName: "list_javascript", Description: "检索 JS 情报（含疑似泄露密钥线索）"}, listJavaScript)',
    '\tmcp.AddTool(server, &mcp.Tool{',
    '\t\tName: "overview", Description: "平台总览：资产/厂商/风险分布统计"}, overview)',
    '',
    '\t// stdio；日志只写 stderr，切勿 print 到 stdout',
    '\tif err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {',
    '\t\tlog.Fatal(err)',
    '\t}',
    '}',
  ].join('\n');
}

function mcpJavaPom(): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<project xmlns="http://maven.apache.org/POM/4.0.0"',
    '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
    '         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">',
    '  <modelVersion>4.0.0</modelVersion>',
    '  <groupId>com.example</groupId>',
    '  <artifactId>x-assetx-mcp</artifactId>',
    '  <version>1.0.0</version>',
    '  <properties>',
    '    <maven.compiler.release>17</maven.compiler.release>',
    '    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>',
    '  </properties>',
    '  <dependencies>',
    '    <dependency>',
    '      <groupId>io.modelcontextprotocol.sdk</groupId>',
    '      <artifactId>mcp</artifactId>',
    '      <version>2.0.1</version>',
    '    </dependency>',
    '  </dependencies>',
    '</project>',
  ].join('\n');
}

function mcpJavaSample(base: string): string {
  return [
    '// src/main/java/Main.java  —  X 测绘平台 MCP Server（Java 17+）',
    'import io.modelcontextprotocol.json.McpJsonDefaults;',
    'import io.modelcontextprotocol.json.McpJsonMapper;',
    'import io.modelcontextprotocol.server.McpServer;',
    'import io.modelcontextprotocol.server.McpServerFeatures.SyncToolSpecification;',
    'import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;',
    'import io.modelcontextprotocol.spec.McpSchema;',
    'import io.modelcontextprotocol.spec.McpSchema.CallToolResult;',
    'import io.modelcontextprotocol.spec.McpSchema.Tool;',
    '',
    'import java.net.URI;',
    'import java.net.URLEncoder;',
    'import java.net.http.HttpClient;',
    'import java.net.http.HttpRequest;',
    'import java.net.http.HttpResponse;',
    'import java.nio.charset.StandardCharsets;',
    'import java.time.Duration;',
    'import java.util.LinkedHashMap;',
    'import java.util.Map;',
    '',
    'public class Main {',
    '',
    '  static final String BASE = System.getenv().getOrDefault("XAI_BASE", "' + base + '");',
    '  static final String TOKEN = System.getenv().getOrDefault("XAI_TOKEN", "");',
    '  static final HttpClient HC = HttpClient.newBuilder()',
    '      .connectTimeout(Duration.ofSeconds(15)).build();',
    '',
    '  /** 调用 X 只读接口；空参数自动跳过，非 200 标记为错误。 */',
    '  static CallToolResult apiGet(String path, Map<String, Object> params) {',
    '    try {',
    '      StringBuilder q = new StringBuilder();',
    '      if (params != null) {',
    '        for (Map.Entry<String, Object> e : params.entrySet()) {',
    '          Object v = e.getValue();',
    '          if (v == null || v.toString().isEmpty()) continue;',
    "          q.append(q.length() == 0 ? '?' : '&')",
    '              .append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8))',
    "              .append('=')",
    '              .append(URLEncoder.encode(v.toString(), StandardCharsets.UTF_8));',
    '        }',
    '      }',
    '      HttpRequest req = HttpRequest.newBuilder(URI.create(BASE + path + q))',
    '          .header("Authorization", "Bearer " + TOKEN)',
    '          .header("X-AssetX-Client", "mcp")',
    '          .timeout(Duration.ofSeconds(30)).GET().build();',
    '      HttpResponse<String> res = HC.send(req, HttpResponse.BodyHandlers.ofString());',
    '      return CallToolResult.builder()',
    '          .addTextContent(res.body())',
    '          .isError(res.statusCode() != 200)',
    '          .build();',
    '    } catch (Exception ex) {',
    '      return CallToolResult.builder().addTextContent("请求失败: " + ex).isError(true).build();',
    '    }',
    '  }',
    '',
    '  /** 从工具入参里挑出需要转发的字段。 */',
    '  static Map<String, Object> pick(Map<String, Object> args, String... keys) {',
    '    Map<String, Object> out = new LinkedHashMap<>();',
    '    if (args == null) return out;',
    '    for (String k : keys) if (args.get(k) != null) out.put(k, args.get(k));',
    '    return out;',
    '  }',
    '',
    '  public static void main(String[] args) throws Exception {',
    '    McpJsonMapper json = McpJsonDefaults.getMapper();',
    '    StdioServerTransportProvider transport = new StdioServerTransportProvider(json);',
    '',
    '    String searchSchema = """',
    '        {"type":"object","properties":{',
    '          "q":{"type":"string","description":"关键字，匹配 host/url/title"},',
    '          "type":{"type":"string","description":"web/domain/subdomain/ip/port/service/cert"},',
    '          "risk":{"type":"string","description":"critical/high/medium/low/info"},',
    '          "host":{"type":"string","description":"限定域名"},',
    '          "page":{"type":"integer","description":"页码，默认 1"},',
    '          "size":{"type":"integer","description":"每页条数，最大 200"}}}""";',
    '    String idSchema = """',
    '        {"type":"object","properties":{',
    '          "asset_id":{"type":"integer","description":"资产 ID"}},"required":["asset_id"]}""";',
    '    String querySchema = """',
    '        {"type":"object","properties":{',
    '          "q":{"type":"string","description":"关键字"},',
    '          "host":{"type":"string","description":"限定域名"},',
    '          "size":{"type":"integer","description":"每页条数，最大 200"}}}""";',
    '    String emptySchema = """',
    '        {"type":"object","properties":{}}""";',
    '',
    '    var server = McpServer.sync(transport)',
    '        .serverInfo("assetx", "1.0.0")',
    '        .capabilities(McpSchema.ServerCapabilities.builder().tools(true).build())',
    '        .build();',
    '',
    '    server.addTool(SyncToolSpecification.builder()',
    '        .tool(Tool.builder("search_assets", json, searchSchema)',
    '            .description("搜索资产：按关键字/类型/风险分页检索").build())',
    '        .callHandler((exchange, request) -> apiGet("/assets",',
    '            pick(request.arguments(), "q", "type", "risk", "host", "page", "size")))',
    '        .build());',
    '',
    '    server.addTool(SyncToolSpecification.builder()',
    '        .tool(Tool.builder("get_asset", json, idSchema)',
    '            .description("取单个资产详情（含路径/JS/变更情报）").build())',
    '        .callHandler((exchange, request) -> apiGet(',
    '            "/assets/" + request.arguments().get("asset_id"), null))',
    '        .build());',
    '',
    '    server.addTool(SyncToolSpecification.builder()',
    '        .tool(Tool.builder("list_paths", json, querySchema)',
    '            .description("检索 URL 路径情报（后台、接口、敏感路径）").build())',
    '        .callHandler((exchange, request) -> apiGet("/paths",',
    '            pick(request.arguments(), "q", "host", "size")))',
    '        .build());',
    '',
    '    server.addTool(SyncToolSpecification.builder()',
    '        .tool(Tool.builder("list_javascript", json, querySchema)',
    '            .description("检索 JS 情报（含疑似泄露密钥线索）").build())',
    '        .callHandler((exchange, request) -> apiGet("/javascript",',
    '            pick(request.arguments(), "q", "host", "size")))',
    '        .build());',
    '',
    '    server.addTool(SyncToolSpecification.builder()',
    '        .tool(Tool.builder("overview", json, emptySchema)',
    '            .description("平台总览：资产/厂商/风险分布统计").build())',
    '        .callHandler((exchange, request) -> apiGet("/overview", null))',
    '        .build());',
    '',
    '    // 传输层线程会保持进程存活；客户端关闭 stdin 后自动退出。',
    '    // 切勿 System.out.println（会污染协议流），日志只写 stderr。',
    '  }',
    '}',
  ].join('\n');
}

function clientConfigSample(base: string, command: string, args: string[]): string {
  const argLine = args.length
    ? '      "args": [' + args.map((item) => '"' + item + '"').join(', ') + '],'
    : '      "args": [],';
  return [
    '{',
    '  "mcpServers": {',
    '    "assetx": {',
    '      "command": "' + command + '",',
    argLine,
    '      "env": {',
    '        "XAI_TOKEN": "xai_你的Token",',
    '        "XAI_BASE": "' + base + '"',
    '      }',
    '    }',
    '  }',
    '}',
  ].join('\n');
}

// 托管 MCP：服务端已经把这批工具接好在 POST /api/mcp（无状态 Streamable HTTP），
// 客户端只要填 URL 和 Token，不必自己写、部署、升级一个本地 server。
function hostedAddCommand(url: string): string {
  return [
    '# Claude Code：一条命令加上，随后 /mcp 就能看到 assetx',
    'claude mcp add --transport http assetx ' + url + ' \\',
    '  --header "Authorization: Bearer xai_你的Token"',
  ].join('\n');
}

function hostedConfigSample(url: string): string {
  return [
    '{',
    '  "mcpServers": {',
    '    "assetx": {',
    '      "type": "http",',
    '      "url": "' + url + '",',
    '      "headers": {',
    '        "Authorization": "Bearer xai_你的Token"',
    '      }',
    '    }',
    '  }',
    '}',
  ].join('\n');
}

function hostedProbeSample(url: string): string {
  return [
    '# 连不上时先手工打一发：能列出工具就说明 Token 和网络都没问题',
    'curl -s -X POST ' + url + ' \\',
    '  -H "Authorization: Bearer $XAI_TOKEN" \\',
    '  -H "Content-Type: application/json" \\',
    '  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'',
  ].join('\n');
}

function CodeBlock({ code }: { code: string }) {
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setDone(true);
      window.setTimeout(() => setDone(false), 1600);
    } catch { /* 剪贴板不可用时静默，用户可手动选择 */ }
  }
  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => void copy()}
        className="absolute right-2 top-2 z-10 inline-flex items-center gap-1 rounded bg-slate-700/80 px-2 py-1 text-[11px] text-slate-100 hover:bg-slate-600"
      >
        {done ? <Check size={12} /> : <Copy size={12} />}
        {done ? '已复制' : '复制'}
      </button>
      <pre className="max-h-[440px] overflow-auto rounded-md bg-slate-900 p-3 pt-9 text-xs leading-relaxed text-slate-100">
        <code className="whitespace-pre font-mono">{code}</code>
      </pre>
    </div>
  );
}

function TabBtn({ active, onClick, children }: { active: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-md px-3 py-1 text-xs font-medium transition ${
        active ? 'bg-slate-800 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
      }`}
    >
      {children}
    </button>
  );
}

function StepLabel({ children }: { children: ReactNode }) {
  return <div className="mt-1 text-xs font-medium text-slate-500">{children}</div>;
}

export default function AiApiUsage({ apiBase, mcpUrl }: { apiBase: string; mcpUrl: string }) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<'api' | 'mcp'>('api');
  const [apiLang, setApiLang] = useState<'curl' | 'python' | 'js'>('curl');
  // 默认落在托管：绝大多数人填个 URL 就完事，自建 server 是少数场景。
  const [mcpMode, setMcpMode] = useState<'hosted' | 'stdio'>('hosted');
  const [mcpLang, setMcpLang] = useState<'python' | 'node' | 'go' | 'java'>('node');

  const apiCode = apiLang === 'curl'
    ? curlSample(apiBase)
    : apiLang === 'python'
      ? pythonApiSample(apiBase)
      : jsApiSample(apiBase);

  return (
    <div className="mt-5 border-t border-slate-200 pt-4">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex items-center gap-1.5 text-sm font-medium text-slate-700 hover:text-accent"
      >
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        接入说明 · 复制即用
        <span className="ml-1 text-xs font-normal text-slate-400">API 调用 / MCP（托管直连 · 自建 stdio）</span>
      </button>

      {open && (
        <div className="mt-3 space-y-3">
          <div className="flex gap-2">
            <TabBtn active={tab === 'api'} onClick={() => setTab('api')}>API 调用</TabBtn>
            <TabBtn active={tab === 'mcp'} onClick={() => setTab('mcp')}>MCP 接入</TabBtn>
          </div>

          {tab === 'api' && (
            <div className="space-y-3">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs leading-5 text-slate-600">
                <p>
                  全部端点均为 <b>GET · 只读</b>，请求头 <code className="text-slate-700">Authorization: Bearer xai_...</code>。
                  分页响应 <code className="text-slate-700">{'{ items, total, total_exact, page, size, has_more }'}</code>，size ≤ 200；
                  大表查询可传 <code>include_total=false</code> 跳过精确计数。资产连续读取使用返回的 <code>next_cursor</code> 作为下次请求的 <code>cursor</code>，保持筛选、排序和 size 不变，不再传 page；全量读取建议 <code>sort=id&amp;dir=asc</code>，避免新增和更新打乱顺序。游标 24 小时有效。限流 5000 次 / 分钟，收到 429/503 时遵守 Retry-After。带 <code className="text-slate-700">?include_raw=true</code> 需「原始数据」权限。
                </p>
                <div className="mt-2 grid grid-cols-1 gap-x-4 gap-y-0.5 sm:grid-cols-2">
                  {ENDPOINTS.map((endpoint) => (
                    <div key={endpoint.path} className="flex items-center justify-between gap-2">
                      <code className="text-slate-500">{endpoint.path}</code>
                      <span className="text-slate-400">{endpoint.scope}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex gap-2">
                <TabBtn active={apiLang === 'curl'} onClick={() => setApiLang('curl')}>cURL</TabBtn>
                <TabBtn active={apiLang === 'python'} onClick={() => setApiLang('python')}>Python</TabBtn>
                <TabBtn active={apiLang === 'js'} onClick={() => setApiLang('js')}>JavaScript</TabBtn>
              </div>
              <CodeBlock code={apiCode} />
            </div>
          )}

          {tab === 'mcp' && (
            <div className="space-y-2">
              <p className="text-xs leading-5 text-slate-600">
                移动资产使用 <code>search_mobile_assets</code> 查询：<code>type=app|miniapp|wechat</code>，
                支持 <code>ownership</code> 归属状态、<code>new_since=today|week|watch</code> 新增时间、
                <code>vendor_id</code> 公司项目与包名 / AppID 关键词。今日按北京时间。
                大表工具默认不计算精确总数，返回 <code>total=null</code>，按 <code>has_more</code> 翻页；
                需要精确总数时传 <code>include_total=true</code>。扩展原始字段需 <code>assets:raw</code> 权限。
                <code>search_assets</code> 支持 <code>cursor</code>；连续读取传上一页的 <code>next_cursor</code>，全量读取建议 <code>sort=id, dir=asc</code>。
              </p>
              <div className="flex flex-wrap gap-2">
                <TabBtn active={mcpMode === 'hosted'} onClick={() => setMcpMode('hosted')}>托管 · 推荐</TabBtn>
                <TabBtn active={mcpMode === 'stdio'} onClick={() => setMcpMode('stdio')}>自建 stdio</TabBtn>
              </div>

              {mcpMode === 'hosted' && (
                <div className="space-y-2">
                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs leading-5 text-slate-600">
                    <p>
                      服务端已托管 MCP（无状态 Streamable HTTP），客户端<b>不用写代码、不用装依赖</b>，
                      填 URL 和 Token 即可。端点 <code className="text-slate-700">POST {mcpUrl}</code>，
                      鉴权沿用同一个 <code className="text-slate-700">xai_</code> Token，
                      权限、可见范围与限流（5000 次 / 分钟）跟 API 调用完全一致。
                    </p>
                    <div className="mt-2 grid grid-cols-1 gap-x-4 gap-y-0.5 sm:grid-cols-2">
                      {MCP_TOOLS.map((tool) => (
                        <div key={tool.name} className="flex items-center justify-between gap-2">
                          <code className="text-slate-500">{tool.name}</code>
                          <span className="text-slate-400">{tool.scope}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                  <StepLabel>方式一：Claude Code 命令行</StepLabel>
                  <CodeBlock code={hostedAddCommand(mcpUrl)} />
                  <StepLabel>方式二：写进客户端配置（Claude Desktop、Cursor、项目 .mcp.json 通用）</StepLabel>
                  <CodeBlock code={hostedConfigSample(mcpUrl)} />
                  <StepLabel>排障：手工打一发 tools/list</StepLabel>
                  <CodeBlock code={hostedProbeSample(mcpUrl)} />
                  <p className="text-[11px] leading-5 text-slate-400">
                    有 <code>url</code> 就必须写 <code>"type": "http"</code>，漏了会被当成配置错误。
                    该端点只收 POST；GET / DELETE 一律返回 405。
                  </p>
                </div>
              )}

              {mcpMode === 'stdio' && (
                <div className="space-y-2">
                  <p className="text-xs leading-5 text-slate-600">
                    客户端不支持 HTTP 传输、或想自己裁剪工具集时，用这套在本地跑一个 stdio MCP Server，
                    内部仍然调上面那批只读 API。三步：装依赖 → 保存脚本 → 加配置（填入你的 Token 与脚本<b>绝对路径</b>）。
                    Node.js 示例自动同步线上全部可用工具；其余语言是基础查询模板，可按 API 端点扩展。调用计入 MCP 统计，更新本地脚本后需重启或重新连接。
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <TabBtn active={mcpLang === 'python'} onClick={() => setMcpLang('python')}>Python</TabBtn>
                    <TabBtn active={mcpLang === 'node'} onClick={() => setMcpLang('node')}>Node.js</TabBtn>
                    <TabBtn active={mcpLang === 'go'} onClick={() => setMcpLang('go')}>Go</TabBtn>
                    <TabBtn active={mcpLang === 'java'} onClick={() => setMcpLang('java')}>Java</TabBtn>
                  </div>

                  {mcpLang === 'python' && (
                    <div className="space-y-1">
                      <StepLabel>1. 安装依赖</StepLabel>
                      <CodeBlock code={'pip install "mcp[cli]" httpx'} />
                      <StepLabel>2. 保存为 x_assetx_mcp.py</StepLabel>
                      <CodeBlock code={mcpPythonSample(apiBase)} />
                      <StepLabel>3. 加入客户端 mcpServers 配置</StepLabel>
                      <CodeBlock code={clientConfigSample(apiBase, 'python', ['/绝对路径/x_assetx_mcp.py'])} />
                    </div>
                  )}

                  {mcpLang === 'node' && (
                    <div className="space-y-1">
                      <StepLabel>1. 安装依赖</StepLabel>
                      <CodeBlock code={'npm i @modelcontextprotocol/sdk'} />
                      <StepLabel>2. 保存为 x-assetx-mcp.mjs</StepLabel>
                      <CodeBlock code={mcpNodeSample(apiBase)} />
                      <StepLabel>3. 加入客户端 mcpServers 配置</StepLabel>
                      <CodeBlock code={clientConfigSample(apiBase, 'node', ['/绝对路径/x-assetx-mcp.mjs'])} />
                    </div>
                  )}

                  {mcpLang === 'go' && (
                    <div className="space-y-1">
                      <StepLabel>1. 初始化模块并拉依赖</StepLabel>
                      <CodeBlock code={'go mod init x-assetx-mcp\ngo get github.com/modelcontextprotocol/go-sdk/mcp'} />
                      <StepLabel>2. 保存为 main.go，然后编译</StepLabel>
                      <CodeBlock code={mcpGoSample(apiBase)} />
                      <CodeBlock code={'go build -o x-assetx-mcp .'} />
                      <StepLabel>3. 加入客户端 mcpServers 配置（command 填编译产物路径，无需 args）</StepLabel>
                      <CodeBlock code={clientConfigSample(apiBase, '/绝对路径/x-assetx-mcp', [])} />
                    </div>
                  )}

                  {mcpLang === 'java' && (
                    <div className="space-y-1">
                      <StepLabel>1. 新建 Maven 工程，pom.xml（需 JDK 17+）</StepLabel>
                      <CodeBlock code={mcpJavaPom()} />
                      <StepLabel>2. 保存为 src/main/java/Main.java</StepLabel>
                      <CodeBlock code={mcpJavaSample(apiBase)} />
                      <StepLabel>3. 编译并导出依赖</StepLabel>
                      <CodeBlock code={'mvn -q compile\nmvn -q dependency:copy-dependencies -DoutputDirectory=libs'} />
                      <StepLabel>4. 加入客户端 mcpServers 配置</StepLabel>
                      <CodeBlock code={clientConfigSample(apiBase, 'java', ['-cp', '/绝对路径/target/classes:/绝对路径/libs/*', 'Main'])} />
                      <p className="text-[11px] leading-5 text-slate-400">
                        Windows 的 <code>-cp</code> 分隔符是 <code>;</code>，路径写成 <code>C:\\路径\\target\\classes;C:\\路径\\libs\\*</code>。
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
