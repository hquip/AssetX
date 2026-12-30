import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

/** A scope must be a DNS name, never an IP fragment, protocol or JS expression. */
export function scopeDomain(value: unknown): string | null {
  if (typeof value!=='string') return null;
  const raw=value.trim().replace(/^\*\./,'').replace(/\.$/,'');
  if (!raw || /[\s/@:&#<>"'(){}=;\\]/.test(raw) || isIP(raw)) return null;
  const ascii=domainToASCII(raw).toLowerCase();
  if (!ascii || ascii.length>253 || isIP(ascii)) return null;
  const labels=ascii.split('.');
  if (labels.length<2 || !/[a-z]/.test(labels[labels.length-1])) return null;
  return labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? ascii : null;
}
