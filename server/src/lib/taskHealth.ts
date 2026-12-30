export function decorateTaskHealth<T extends Record<string,any>>(row:T):T {
  if(row.effective_status==='stalled') {
    return {...row,reported_status:row.status,status:'stalled',status_label:'停滞',
      stalled_reason:'超过一小时没有进度或发现数量变化',
      last_progress_at:row.last_progress_at};
  }
  return row;
}
