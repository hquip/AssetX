import { describe, expect, it } from 'vitest';
import { taskPresentation } from './taskState';
import type { Task } from './types';
const task = (raw: unknown, found = 0): Task => ({ id: 1, ext_id: '', source: 'ghost', name: '', targets: '', node: '', status: 'failed', progress: 100, found, created_at: '', updated_at: '', raw });
describe('historical task execution and delivery', () => {
  it('shows acknowledged progress without claiming a pending batch is complete', () => {
    const p = taskPresentation(task({execution_status:'error',execution_error:'source otx: archive HTTP status 429',delivery_status:'pending',delivery_expected:27488,delivery_accepted:2500,delivery_skipped:0,delivery_rejected:0},27488));
    expect(p.label).toBe('部分完成');
    expect(p.delivery).toBe('推送中 2,500/27,488 条');
    expect(p.delivery).not.toContain('已推送');
  });
  it('waits for the completion receipt even when all data batches have arrived', () => {
    const p = taskPresentation(task({delivery_status:'pending',delivery_expected:10,delivery_accepted:10},10));
    expect(p.delivery).toBe('推送中 10/10 条');
  });
  it('does not invent progress for unknown or inconsistent legacy counters', () => {
    expect(taskPresentation(task({delivery_status:'pending'})).delivery).toBe('等待推送');
    expect(taskPresentation(task({delivery_status:'pending',delivery_expected:2,delivery_accepted:3})).delivery).toBe('等待推送');
  });
  it('shows permission failures without claiming delivery', () => {
    const p = taskPresentation(task(JSON.stringify({historical: true, archive_failure_summary: {permission: 3}})));
    expect(p.label).toBe('待权限'); expect(p.delivery).toBe(''); expect(p.reason).toContain('401/403');
  });
  it('retains the partial execution state while confirming all 243 results', () => {
    const p = taskPresentation(task({historical: true, archive_failure_summary: {temporary: 3}, delivery_status: 'delivered', delivery_expected: 243, delivery_accepted: 243, delivery_rejected: 0}, 243));
    expect(p.label).toBe('部分完成'); expect(p.delivery).toBe('已推送 243 条'); expect(p.reason).toContain('临时错误');
  });
  it('does not claim successful delivery if any result was rejected', () => {
    const p = taskPresentation(task({historical: true, delivery_status: 'delivered', delivery_expected: 243, delivery_accepted: 242, delivery_rejected: 1}, 243));
    expect(p.delivery).toBe(''); expect(p.label).toBe('失败');
  });
  it('handles malformed legacy raw data', () => {
    expect(taskPresentation(task('{invalid')).label).toBe('失败');
  });
  it('separates a delivered empty failure from successful collection', () => {
    const p = taskPresentation(task({execution_error:'source otx: archive HTTP status 429; source commoncrawl: connect: connection refused',execution_status:'error',delivery_status:'delivered',delivery_expected:0,delivery_accepted:0}));
    expect(p.label).toBe('数据源限流');
    expect(p.issue).toContain('连接失败');
    expect(p.delivery).toBe('失败记录已同步 · 本次未采到结果');
    expect(p.reason).toContain('commoncrawl');
  });
  it('keeps a successful empty search distinct from failures', () => {
    const p = taskPresentation({...task({execution_status:'done',delivery_status:'delivered',delivery_expected:0,delivery_accepted:0}),status:'done'});
    expect(p.delivery).toBe('采集完成 · 未发现结果');
    expect(p.tone).toBe('success');
  });
  it('retains partial results during a provider outage', () => {
    const p = taskPresentation(task({execution_error:'source urlscan: archive HTTP status 429',delivery_status:'delivered',delivery_expected:4,delivery_accepted:4},4));
    expect(p.label).toBe('部分完成'); expect(p.delivery).toBe('已推送 4 条');
  });
  it('preserves readable public-search results when details are private', () => {
    const p = taskPresentation(task({execution_error:'source urlscan: urlscan scan detail: archive HTTP status 403',delivery_status:'delivered',delivery_expected:7,delivery_accepted:7},7));
    expect(p.label).toBe('部分完成'); expect(p.issue).toContain('存档详情受限'); expect(p.delivery).toBe('已推送 7 条');
  });
});
