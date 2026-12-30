const FIELDS='(?:aws[_-]?access[_-]?key[_-]?id|aws[_-]?secret[_-]?access[_-]?key|access[_-]?key(?:[_-]?(?:id|secret))?|secret[_-]?(?:access[_-]?)?key|secret[_-]?id|ak|sk)';
export const CLOUD_CREDENTIAL_REGEX=String.raw`(?i)(?:\b${FIELDS}\b["']?\s*[:=]\s*["']?[A-Za-z0-9/+._=-]{16,128}["']?|\bLTAI[A-Za-z0-9]{12,20}\b)`;
export function usableCloudLiteral(value:string):boolean {
  if(value.length<16||value.length>128)return false;
  const lower=value.toLowerCase();
  if(['your_','your-','example','placeholder','replace_me','replace-me','dummy','sample','process.env','import.meta.env','config.','configuration.','credentials.','settings.','options.','this.','1234567890','0123456789','abcdefghijklmnopqrstuvwxyz'].some(marker=>lower.includes(marker)))return false;
  if(['accesskeyid','accesskeysecret','awsaccesskeyid','awssecretaccesskey','secretaccesskey','secretkey','secretid'].includes(lower.replace(/[_-]/g,'')))return false;
  return new Set(value).size>=6;
}
export function extractCloudCredentials(input:string):Array<{kind:string;value:string}> {
  const text=input.replace(/\\(["'])/g,'$1'),result:Array<{kind:string;value:string}>=[],seen=new Set<string>();
  const add=(field:string,value:string)=>{
    if(!usableCloudLiteral(value))return;
    const normalized=field.toLowerCase().replace(/[_-]/g,'');
    const kind=['accesskeysecret','awssecretaccesskey','secretaccesskey','secretkey','sk'].includes(normalized)?'secret_key':'access_key_id';
    const identity=kind+':'+value;if(seen.has(identity))return;seen.add(identity);result.push({kind,value});
  };
  const quoted=new RegExp(String.raw`\b(${FIELDS})\b["']?\s*[:=]\s*(["'])([A-Za-z0-9/+._=-]{16,128})\2`,'gi');
  const environment=new RegExp(String.raw`^[\t ]*(?:export[\t ]+)?(${FIELDS})[\t ]*=[\t ]*([A-Za-z0-9/+._=-]{16,128})[\t ]*(?:#[^\r\n]*)?$`,'gmi');
  for(const match of text.matchAll(quoted))add(match[1],match[3]);
  for(const match of text.matchAll(environment))add(match[1],match[2]);
  for(const match of text.matchAll(/\bLTAI[A-Za-z0-9]{12,20}\b/g))if(!result.some(item=>item.value===match[0]))add('accessKeyId',match[0]);
  return result;
}
