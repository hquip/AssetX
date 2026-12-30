export interface RecentVendor { id: number; name: string }
export const RECENT_VENDORS_EVENT = 'x:recent-vendors';
const key = (uid: number) => `x:recent-vendors:${uid}`;

export function recentVendors(uid: number): RecentVendor[] {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(key(uid)) || '[]');
    if (!Array.isArray(value)) return [];
    return value.filter((item) => Number.isSafeInteger(item?.id) && item.id > 0 && typeof item.name === 'string').slice(0, 5);
  } catch { return []; }
}

export function rememberVendor(uid: number, item: RecentVendor) {
  try {
    const items = [item, ...recentVendors(uid).filter((previous) => previous.id !== item.id)].slice(0, 5);
    localStorage.setItem(key(uid), JSON.stringify(items));
    window.dispatchEvent(new Event(RECENT_VENDORS_EVENT));
  } catch { /* Navigation works even when browser storage is unavailable. */ }
}
