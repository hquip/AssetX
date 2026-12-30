import type { Task } from './types';
import { TASK_STATUS } from './lib';

export function taskRaw(value: unknown): Record<string, unknown> {
  try {
    const parsed = typeof value === 'string' ? JSON.parse(value) : value;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch { return {}; }
}

export function taskPresentation(task: Task) {
  const raw = taskRaw(task.raw);
  const summary = taskRaw(raw.archive_failure_summary);
  const historical = raw.historical === true || raw.analysis_mode === 'archive';
  const acknowledged = raw.delivery_status === 'delivered'
    && typeof raw.delivery_expected === 'number'
    && typeof raw.delivery_accepted === 'number'
    && raw.delivery_accepted + Number(raw.delivery_skipped ?? 0) === raw.delivery_expected
    && Number(raw.delivery_rejected ?? 0) === 0;
  const accepted = acknowledged ? Number(raw.delivery_accepted) : 0;
  let label = TASK_STATUS[task.status] || task.status;
  let reason = typeof raw.execution_error === 'string' ? raw.execution_error : '';
  let tone = task.status === 'failed' ? 'error' : task.status === 'running' ? 'running' : task.status === 'queued' ? 'waiting' : 'success';
  let issue = '';
  const executionFailed = task.status === 'failed' || raw.execution_status === 'error';
  if (executionFailed && task.found > 0 && reason) { label = '部分完成'; tone = 'waiting'; }
  if (executionFailed && reason) {
    const issues: string[] = [];
    if (/\b429\b|请求太频繁|调用.*过于频繁/i.test(reason)) issues.push('数据源限流（429）');
    if (/connection refused|connection reset|timeout|deadline|tls handshake/i.test(reason)) issues.push('数据源连接失败或超时');
    if (/quota|daily.*budget|次数.*用尽|额度.*(?:用尽|耗尽)/i.test(reason)) issues.push('数据源额度已用完');
    if (/urlscan scan detail: archive HTTP status (?:401|403)/i.test(reason)) issues.push('部分存档详情受限（401/403）');
    if (issues.length) {
      issue = issues.join('；');
      label = task.found > 0 ? '部分完成' : issues.some(x => x.includes('限流')) ? '数据源限流' : issues.some(x => x.includes('额度')) ? '额度用完' : issues.some(x => x.includes('受限')) ? '存档受限' : '数据源不可用';
      tone = 'waiting';
    }
  }

  if (historical && (task.status === 'failed' || task.status === 'done' && raw.partial_results === true)) {
    if (Number(summary.reanalyse_origin_response) > 0 && !Number(summary.temporary)) {
      reason = '旧版本误判了存档内的原网站状态码，已安排按修复后的规则重新分析；成功结果已保留。';
      label = '待重新分析'; tone = 'waiting';
    } else if (Number(summary.temporary) > 0 || raw.archive_retryable === true) {
      reason = `历史响应有 ${Number(summary.temporary) || ''} 个临时错误，可重试；成功结果已保留。`;
      label = '待重试'; tone = 'waiting';
    } else if (Number(summary.permission) > 0) {
      reason = `历史源有 ${Number(summary.permission)} 个响应返回 401/403，已暂停自动重试，需检查源站权限。`;
      label = '待权限'; tone = 'waiting';
    } else if (Number(summary.unavailable) > 0 && !Number(summary.other)) {
      reason = `有 ${Number(summary.unavailable)} 个存档已不可用，已停止自动重试。`;
      label = '存档不可用'; tone = 'waiting';
    }
    if (acknowledged && task.found > 0) label = '部分完成';
  }
  const expected = Number(raw.delivery_expected);
  const confirmed = Number(raw.delivery_accepted ?? 0) + Number(raw.delivery_skipped ?? 0);
  const pending = raw.delivery_status === 'queued' || raw.delivery_status === 'pending';
  const deliveryProgress = pending && Number.isSafeInteger(expected) && expected > 0
    && Number.isSafeInteger(confirmed) && confirmed >= 0 && confirmed <= expected
    ? `推送中 ${confirmed.toLocaleString('zh-CN')}/${expected.toLocaleString('zh-CN')} 条` : '等待推送';
  const delivery = acknowledged ? (accepted > 0 ? `已推送 ${accepted} 条` : executionFailed ? '失败记录已同步 · 本次未采到结果' : Number(raw.delivery_expected) === 0 ? '采集完成 · 未发现结果' : '投递已确认 · 结果已跳过')
    : pending ? deliveryProgress
    : raw.delivery_status === 'failed' ? '推送失败' : '';
  return { label, reason, tone, delivery, issue };
}
