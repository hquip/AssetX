import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { assessLegacyGhostRisk, assessRemainingLegacyRisk, mergeReviewedRisk } from './riskPolicy';
import { normalizeAsset } from './normalize';
const legacy = { source:'ghost',risk:'critical',status_code:404,extra:{collector:'ghost-jscrawl'},raw:{risk:'info'} };
test('field names and XML object names are inventory, not credentials', () => {
  const result=assessLegacyGhostRisk(legacy,[{rule_name:'OSKeys',matched_value:'<Key>assets/missing.js</Key>'},{rule_name:'Cloud Key',matched_value:'accessKeyId'},{rule_name:'WeCom Key',matched_value:'corpSecret'}]);
  assert.equal(result?.level,'info');
});
test('credential literals remain candidates and genuine key material remains high', () => {
  assert.equal(assessLegacyGhostRisk(legacy,[{rule_name:'Sensitive Field',matched_value:'"api_key": "random-long-candidate-value"'}])?.level,'medium');
  const {privateKey}=generateKeyPairSync('ed25519');
  const pem=privateKey.export({type:'pkcs8',format:'pem'}).toString();
  assert.equal(assessLegacyGhostRisk(legacy,[{rule_name:'Private Key',matched_value:pem}])?.level,'high');
});
test('manual, explicitly reported and confirmed risks survive denoising', () => {
  assert.equal(assessLegacyGhostRisk({...legacy,extra:{...legacy.extra,risk_review:{kind:'manual',level:'critical'}}},[{rule_name:'OSKeys'}]),null);
  assert.equal(assessLegacyGhostRisk({...legacy,raw:{risk:'high'}},[{rule_name:'OSKeys'}]),null);
  assert.equal(assessLegacyGhostRisk(legacy,[{rule_name:'OSKeys',metadata:{risk_confirmed:true}}]),null);
  assert.equal(assessLegacyGhostRisk(legacy,[]),null);
  assert.equal(assessLegacyGhostRisk({...legacy,source:'other'},[{rule_name:'OSKeys'}]),null);
});
test('keywords do not automatically prove high risk and manual decisions survive ingestion', () => {
  assert.equal(normalizeAsset({host:'example.test',title:'Swagger password reset',tags:['api-key']}).risk,'medium');
  assert.equal(normalizeAsset({host:'example.test',risk:'critical'}).risk,'critical');
  assert.equal(mergeReviewedRisk('high','info',JSON.stringify({risk_review:{kind:'manual',level:'high'}})),'high');
  assert.equal(mergeReviewedRisk('low','critical',{risk_review:{kind:'manual',level:'low'}}),'low');
  assert.equal(mergeReviewedRisk('high','info',{}),'high');
});

test('email-related domain sightings and discovery-only ports are not proved high risk', () => {
  const domain={source:'ghost',type:'subdomain',risk:'high',raw:{type:'subdomain',host:'related.local',source:'ghost',tags:['0zone-email'],title:'邮箱泄露相关域名'}};
  assert.equal(assessRemainingLegacyRisk(domain,[])?.level,'low');
  const port={source:'ghost',type:'port',risk:'high',raw:{type:'port',host:'service.local',port:8101,source:'ghost',tags:['quake'],title:'JWT login console'}};
  assert.equal(assessRemainingLegacyRisk(port,[])?.level,'medium');
  assert.equal(assessRemainingLegacyRisk({...port,raw:{...port.raw,verification:{confirmed:true}}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...domain,raw:{...domain.raw,password:'actual-credential'}},[]),null);
});
test('intact reporter metadata recovers truncated display metadata', () => {
  const asset={...legacy,extra:{truncated:true,preview:'metadata'},raw:{risk:'info',extra:{collector:'ghost-jscrawl'}}};
  assert.equal(assessRemainingLegacyRisk(asset,[{rule_name:'WeCom Key',matched_value:'corpSecret'}])?.level,'info');
  assert.equal(assessRemainingLegacyRisk({...asset,extra:{...asset.extra,risk_review:{kind:'manual',level:'critical'}}},[{rule_name:'WeCom Key'}]),null);
});
test('explicit zero findings can clear a stale floor while missing evidence remains protected', () => {
  const asset={...legacy,status_code:200,raw:{risk:'info',status_code:200,extra:{collector:'ghost-jscrawl',hae_match_count:0,finding_count:0}}};
  assert.equal(assessRemainingLegacyRisk(asset,[])?.level,'info');
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{risk:'info',extra:{collector:'ghost-jscrawl',hae_match_count:3,finding_count:0}}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,risk:'critical'}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,truncated:true}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,status_code:404}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,extra:{...asset.raw.extra,fetch_error:'timeout'}}},[]),null);
  const {privateKey}=generateKeyPairSync('ed25519');
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,extra:{...asset.raw.extra,private_key:privateKey.export({type:'pkcs8',format:'pem'}).toString()}}},[]),null);
  assert.equal(assessRemainingLegacyRisk({...asset,raw:{...asset.raw,extra:{...asset.raw.extra,private_key:privateKey.export({type:'pkcs8',format:'pem'}).toString().replaceAll('\n','\\n')}}},[]),null);
});
