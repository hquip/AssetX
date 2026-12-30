import {createHash,createHmac,timingSafeEqual} from 'node:crypto';
import {config} from '../config';

export type AssetCursor={v:1;context:string;value:string|number|null;id:number;page:number;expires:number;ceiling?:number};
const invalid=()=>Object.assign(new Error('游标已失效或与当前筛选、权限不匹配，请从第一页重新读取'),{statusCode:400});
export function cursorContext(value:unknown):string{return createHash('sha256').update(JSON.stringify(value)).digest('hex');}
function signature(payload:string){return createHmac('sha256',config.jwtSecret).update('asset-pagination-v1\0'+payload).digest();}
export function encodeAssetCursor(state:AssetCursor):string {
  const payload=Buffer.from(JSON.stringify(state)).toString('base64url');
  return payload+'.'+signature(payload).toString('base64url');
}
export function decodeAssetCursor(token:string,context:string,now=Date.now()):AssetCursor {
  try {
    const parts=token.split('.');if(parts.length!==2)throw invalid();
    const actual=Buffer.from(parts[1],'base64url'),expected=signature(parts[0]);
    if(actual.length!==expected.length||!timingSafeEqual(actual,expected))throw invalid();
    const state=JSON.parse(Buffer.from(parts[0],'base64url').toString('utf8'));
    if(state.v!==1||state.context!==context||!Number.isSafeInteger(state.id)||state.id<1
      ||!Number.isSafeInteger(state.page)||state.page<2||!Number.isSafeInteger(state.expires)||state.expires<=now
      ||!(state.value===null||typeof state.value==='string'&&state.value.length<=4096||typeof state.value==='number'&&Number.isFinite(state.value))
      ||state.ceiling!==undefined&&(!Number.isSafeInteger(state.ceiling)||state.ceiling<state.id))throw invalid();
    return state;
  }catch{throw invalid();}
}

/** Each branch can seek its own range index. A single OR with IS NULL can
 * force PostgreSQL to rescan the entire index prefix for every page. */
export function cursorBranches(sort:string,direction:'ASC'|'DESC',value:string|number|null,id:number):Array<{sql:string;params:any[]}> {
  const op=direction==='ASC'?'>':'<';
  if(sort==='a.id')return [{sql:`a.id ${op} ?`,params:[id]}];
  if(value===null)return direction==='DESC'
    ?[{sql:`${sort} IS NULL AND a.id < ?`,params:[id]}]
    :[{sql:`${sort} IS NULL AND a.id > ?`,params:[id]},{sql:`${sort} IS NOT NULL`,params:[]}];
  const range={sql:`(${sort},a.id) ${op} (?,?)`,params:[value,id]};
  return direction==='DESC'?[range,{sql:`${sort} IS NULL`,params:[]}]:[range];
}
