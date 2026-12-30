export function isTransientDatabaseError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const value = error as { code?: unknown; message?: unknown };
  const code = String(value.code || '');
  return code.startsWith('08') || [
    '57P01', '57P02', '57P03', '57014', '53300',
    'ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'ENETUNREACH', 'EHOSTUNREACH',
  ].includes(code) || /timeout exceeded when trying to connect|connection timeout|connection terminated unexpectedly|connection error and is not queryable/i.test(String(value.message || ''));
}
