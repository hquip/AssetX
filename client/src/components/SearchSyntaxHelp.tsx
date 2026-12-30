import { X } from 'lucide-react';
import { RISK_LABEL, TYPE_LABEL } from '../lib';

// 字段表与 server/src/lib/search.ts 的 FIELD / NUM / EXACT 一一对应，那边加字段记得同步这里。
// 默认都是模糊匹配(LIKE %值%)，只有标了「数字」「精确」的例外。
const FIELDS: Array<{ keys: string; desc: string; note?: string }> = [
  { keys: 'host', desc: '子域名' },
  { keys: 'domain', desc: '主域' },
  { keys: 'title', desc: '页面标题' },
  { keys: 'url', desc: '完整 URL' },
  { keys: 'ip', desc: 'IP 地址' },
  { keys: 'status / code', desc: 'HTTP 状态码', note: '数字' },
  { keys: 'port', desc: '端口', note: '数字' },
  { keys: 'type', desc: '资产类型', note: '精确' },
  { keys: 'risk', desc: '风险等级', note: '精确' },
  { keys: 'server', desc: '服务器标识' },
  { keys: 'framework / fw', desc: '指纹 / 框架' },
  { keys: 'tag / tags', desc: '标签' },
  { keys: 'cname', desc: 'CNAME' },
  { keys: 'icp', desc: 'ICP 备案' },
  { keys: 'org', desc: '归属组织' },
  { keys: 'asn', desc: 'ASN' },
  { keys: 'country', desc: '国家' },
  { keys: 'city', desc: '城市' },
  { keys: 'source', desc: '上报来源' },
];

const EXAMPLES: Array<{ q: string; desc: string }> = [
  { q: 'admin', desc: '不写字段名就在 子域 / URL / 标题 / 主域 / IP 里模糊找' },
  { q: 'title:"后台管理"', desc: '值里有空格就用双引号包起来' },
  { q: 'status:200 risk:high', desc: '并列条件之间默认是 AND，空格隔开即可' },
  { q: 'host:jd.com OR host:jd.hk', desc: 'OR 把左右两侧拆成互相独立的条件组' },
  { q: 'server:nginx status:403', desc: '返回 403 的 nginx 站点' },
  { q: 'type:web port:8080', desc: '跑在 8080 上的 Web 资产' },
];

/**
 * 高级搜索语法说明。后端 buildWhere 一直支持这套写法，但界面上没处可看，
 * 等于白有 —— 这个面板就是把它摊开，并且每条示例点一下就直接搜。
 */
export function SearchSyntaxHelp({
  onPick,
  onClose,
}: {
  onPick: (q: string) => void;
  onClose: () => void;
}) {
  return (
    <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3.5 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div className="text-sm font-medium text-slate-800">高级搜索语法</div>
        <button
          type="button"
          aria-label="关闭语法说明"
          onClick={onClose}
          className="text-slate-400 hover:text-slate-700"
        >
          <X size={14} />
        </button>
      </div>

      <div className="space-y-1.5">
        <div className="text-xs font-medium text-slate-600">示例（点一下直接搜）</div>
        <div className="space-y-1">
          {EXAMPLES.map((example) => (
            <div key={example.q} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <button
                type="button"
                onClick={() => onPick(example.q)}
                title={`用「${example.q}」搜索`}
                className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-800 hover:border-blue-400 hover:text-accent"
              >
                {example.q}
              </button>
              <span className="text-[11px] text-slate-500">{example.desc}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="space-y-1.5">
        <div className="text-xs font-medium text-slate-600">可用字段</div>
        <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
          {FIELDS.map((field) => (
            <div key={field.keys} className="flex items-baseline gap-1.5 text-[11px]">
              <code className="font-mono text-slate-800">{field.keys}</code>
              <span className="text-slate-500">{field.desc}</span>
              {field.note && <span className="text-slate-400">· {field.note}</span>}
            </div>
          ))}
        </div>
      </div>

      <div className="space-y-1 border-t border-slate-200 pt-2.5 text-[11px] leading-5 text-slate-500">
        <div>
          <code className="font-mono text-slate-700">type</code> 取值：
          {Object.entries(TYPE_LABEL).map(([key, label]) => `${key}(${label})`).join('、')}
        </div>
        <div>
          <code className="font-mono text-slate-700">risk</code> 取值：
          {Object.entries(RISK_LABEL).map(([key, label]) => `${key}(${label})`).join('、')}
        </div>
        <div>认不出来的字段名会被当成普通关键词处理，不会报错，所以搜不到时先核对拼写。</div>
        <div>
          <code className="font-mono text-slate-700">source:</code> 匹配的是资产自带的来源字段；
          要按上报通道筛，请用上面那个「来源 source」输入框。
        </div>
      </div>
    </div>
  );
}
