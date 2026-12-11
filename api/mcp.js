import { put as putBlob } from '@vercel/blob';
import { createPublicKey, verify, randomBytes, randomUUID } from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const env = process.env;
const origin = 'https://auth0-admin-mcp.vercel.app';
const resource = origin + '/api/mcp';
const settings = () => {
  const domain = env.AUTH0_DOMAIN;
  if (!domain || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.auth0\.com$/i.test(domain) ||
      !env.MCP_AUDIENCE || !env.MCP_OWNER_SUB || !env.AUTH0_M2M_CLIENT_ID || !env.AUTH0_M2M_CLIENT_SECRET) return null;
  return { domain, issuer: 'https://' + domain + '/', audience: env.MCP_AUDIENCE, owner: env.MCP_OWNER_SUB };
};
async function json(url, options) {
  const r = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error('Upstream HTTP ' + r.status);
  return r.json();
}
function diagnostic(event, fields = {}) {
  console.info(JSON.stringify({component:'auth0-admin-mcp',event,...fields}));
}
async function authenticate(header, s) {
  const reject = reason => { diagnostic('auth_rejected',{reason}); return false; };
  if (typeof header !== 'string') return reject('missing_authorization');
  if (!header.startsWith('Bearer ') || header.length > 16000) return reject('invalid_bearer_header');
  try {
    const parts = header.slice(7).split('.');
    if (parts.length !== 3) return reject('not_jwt');
    const [h,p,sig] = parts;
    const head = JSON.parse(Buffer.from(h,'base64url'));
    const claims = JSON.parse(Buffer.from(p,'base64url'));
    const now = Math.floor(Date.now()/1000);
    if (head.alg !== 'RS256' || typeof head.kid !== 'string') return reject('invalid_signing_header');
    if (claims.iss !== s.issuer) return reject('issuer_mismatch');
    if (![claims.aud].flat().includes(s.audience)) return reject('audience_mismatch');
    if (claims.sub !== s.owner) return reject('owner_subject_mismatch');
    if (!Number.isFinite(claims.exp) || claims.exp <= now) return reject('expired_or_invalid_exp');
    if (claims.nbf !== undefined && (!Number.isFinite(claims.nbf) || claims.nbf > now)) return reject('not_yet_valid');
    if (typeof claims.scope !== 'string' || !claims.scope.split(' ').includes('admin:diagnose')) return reject('missing_required_scope');
    let jwks;
    try { jwks = await json(s.issuer + '.well-known/jwks.json'); }
    catch { return reject('jwks_fetch_failed'); }
    const key = jwks.keys.find(k => k.kid === head.kid && k.kty === 'RSA' && (!k.use || k.use === 'sig'));
    if (!key) return reject('signing_key_not_found');
    if (!verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key,format:'jwk'}),Buffer.from(sig,'base64url'))) return reject('invalid_signature');
    diagnostic('auth_accepted');
    return true;
  } catch { return reject('token_validation_exception'); }
}
async function managementToken(s) {
  const data = await json(s.issuer+'oauth/token',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    grant_type:'client_credentials',client_id:env.AUTH0_M2M_CLIENT_ID,client_secret:env.AUTH0_M2M_CLIENT_SECRET,audience:s.issuer+'api/v2/'
  })});
  if (typeof data.access_token !== 'string') throw new Error('Management token unavailable');
  return data.access_token;
}

// Explicit resource catalog; no arbitrary URLs, methods or API paths.
export const catalog = {
  applications: ['clients', ['name','description','app_type','callbacks','allowed_logout_urls','web_origins','grant_types','oidc_conformant','token_endpoint_auth_method'], ['client_id','name','description','app_type','callbacks','allowed_logout_urls','web_origins','grant_types','oidc_conformant','token_endpoint_auth_method']],
  connections: ['connections', ['name','strategy','display_name','is_domain_connection','realms'], ['id','name','strategy','display_name','is_domain_connection','realms']],
  actions: ['actions/actions', ['name','code','runtime','supported_triggers','dependencies'], ['id','name','runtime','supported_triggers','status','deployed','created_at','updated_at']],
  users: ['users', ['email','username','name','given_name','family_name','nickname','blocked','email_verified','connection','password'], ['user_id','email','username','name','blocked','email_verified','created_at','updated_at']],
  roles: ['roles', ['name','description'], ['id','name','description']],
  apis: ['resource-servers', ['name','identifier','scopes','token_lifetime','signing_alg','allow_offline_access'], ['id','name','identifier','scopes','token_lifetime','signing_alg','allow_offline_access']],
  grants: ['client-grants', ['client_id','audience','scope'], ['id','client_id','audience','scope']],
  tenant: ['tenants/settings', ['friendly_name','support_email','support_url','default_directory','default_audience','session_lifetime','idle_session_lifetime'], ['friendly_name','support_email','support_url','default_directory','default_audience','session_lifetime','idle_session_lifetime']]
};

const stringField = {type:'string',minLength:1,maxLength:4096};
const boolField = {type:'boolean'};
const arrayOf = items => ({type:'array',maxItems:100,items});
const objectOf = (properties,required=[]) => ({type:'object',properties,required,additionalProperties:false});
const fieldSchemas = {
  callbacks:arrayOf(stringField),allowed_logout_urls:arrayOf(stringField),web_origins:arrayOf(stringField),
  grant_types:arrayOf(stringField),realms:arrayOf(stringField),scope:arrayOf(stringField),
  oidc_conformant:boolField,is_domain_connection:boolField,blocked:boolField,email_verified:boolField,allow_offline_access:boolField,
  token_lifetime:{type:'integer',minimum:1,maximum:2592000},session_lifetime:{type:'number',minimum:0},idle_session_lifetime:{type:'number',minimum:0},
  code:{type:'string',minLength:1,maxLength:100000},
  supported_triggers:arrayOf(objectOf({id:stringField,version:stringField},['id','version'])),
  dependencies:arrayOf(objectOf({name:stringField,version:stringField},['name','version'])),
  scopes:arrayOf(objectOf({value:stringField,description:stringField},['value']))
};
export function validateInput(value,schema) {
  const fail=()=>{throw new Error('Invalid arguments or field value');};
  if(schema.enum&&!schema.enum.includes(value)) fail();
  if(schema.type==='object'){
    if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!Object.hasOwn(schema.properties,k))) fail();
    if((schema.required??[]).some(k=>!Object.hasOwn(value,k))) fail();
    for(const [k,v] of Object.entries(value)) validateInput(v,schema.properties[k]);
  } else if(schema.type==='array'){
    if(!Array.isArray(value)||value.length>(schema.maxItems??100)) fail();
    for(const v of value) validateInput(v,schema.items);
  } else if(schema.type==='string'){
    if(typeof value!=='string'||value.length<(schema.minLength??1)||value.length>(schema.maxLength??4096)) fail();
  } else if(schema.type==='boolean'){if(typeof value!=='boolean') fail();}
  else if(schema.type==='integer'||schema.type==='number'){
    if(typeof value!=='number'||!Number.isFinite(value)||(schema.type==='integer'&&!Number.isSafeInteger(value))||value<(schema.minimum??-Infinity)||value>(schema.maximum??Infinity)) fail();
  } else fail();
}
const actionOutput=['id','name','runtime','status','deployed','created_at','updated_at','version','number','built_at'];
const lifecycleSpecs={
  list_action_versions:['GET', '/versions',false],
  get_action_version:['GET','/versions/:version',true],
  deploy_action:['POST','/deploy',false],
  rollback_action:['POST','/versions/:version/deploy',true]
};
const lifecycleTools=Object.entries(lifecycleSpecs).map(([key,[method,,version]])=>{
  const props={id:stringField,...(version?{version_id:stringField}:{}),...(method==='POST'?{confirm:{type:'boolean',enum:[true]}}:{})};
  return {name:'auth0_'+key,description:key.replaceAll('_',' ')+'; deployment requires confirmation and protected-action configuration.',inputSchema:objectOf(props,Object.keys(props)),annotations:{readOnlyHint:method==='GET',destructiveHint:method!=='GET'}};
});
export function lifecyclePlan(name,args){
  const key=name.slice(6),spec=lifecycleSpecs[key];
  if(!Object.hasOwn(lifecycleSpecs,key)) throw new Error('Unknown operation');
  const tool=lifecycleTools.find(t=>t.name===name);
  validateInput(args,tool.inputSchema);
  for(const id of [args.id,...(spec[2]?[args.version_id]:[])]) if(!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new Error('Invalid resource ID');
  return {method:spec[0],path:'actions/actions/'+args.id+spec[1].replace(':version',args.version_id??''),output:actionOutput,resource:'actions',op:key,id:args.id};
}
export function protectWrite(plan,args,config){
  if(plan.method==='GET') return;
  if(plan.resource==='tenant'&&Object.keys(plan.body??{}).some(k=>!['friendly_name','support_email','support_url'].includes(k))) throw new Error('Tenant writes restricted to support and display settings');
  if(plan.resource==='roles'&&plan.op!=='create'&&!['assign_role_permissions','remove_role_permissions','update','delete'].includes(plan.op)) throw new Error('Protected role changes require membership preflight');
  if(plan.resource==='users'&&args.id===config.MCP_OWNER_SUB) throw new Error('Protected owner');
  if(plan.resource==='applications'||plan.resource==='grants'||plan.resource==='apis'||plan.resource==='connections'||plan.resource==='actions'){
    if(plan.op==='create'&&plan.resource!=='grants') return;
    const raw=config.MCP_PROTECTED_RESOURCE_IDS;
    if(!raw||!config.AUTH0_M2M_CLIENT_ID) throw new Error('Protected resource inventory required');
    const ids=new Set(raw.split(',').map(x=>x.trim()).filter(Boolean));
    if(!ids.size) throw new Error('Protected resource inventory required');
    ids.add(config.AUTH0_M2M_CLIENT_ID);if(config.MCP_AUDIENCE) ids.add(config.MCP_AUDIENCE);
    if(plan.resource==='grants') return;
    if((typeof args.id==='string'&&ids.has(args.id))||(typeof args.client_id==='string'&&ids.has(args.client_id))) throw new Error('Protected resource');
  }
}


const rbacSpecs={
 list_user_roles:['GET','users','roles'],assign_user_roles:['POST','users','roles'],remove_user_roles:['DELETE','users','roles'],
 list_user_permissions:['GET','users','permissions'],assign_user_permissions:['POST','users','permissions'],remove_user_permissions:['DELETE','users','permissions'],
 list_role_permissions:['GET','roles','permissions'],assign_role_permissions:['POST','roles','permissions'],remove_role_permissions:['DELETE','roles','permissions']
};
const rbacTools=Object.entries(rbacSpecs).map(([key,[method,,kind]])=>{
 const props={id:stringField,...(method==='GET'?{page:{type:'integer',minimum:0,maximum:100}}:{confirm:{type:'boolean',enum:[true]},[kind]:arrayOf(kind==='roles'?stringField:objectOf({resource_server_identifier:stringField,permission_name:stringField},['resource_server_identifier','permission_name']))})};
 return {name:'auth0_'+key,description:key.replaceAll('_',' '),inputSchema:objectOf(props,Object.keys(props).filter(k=>k!=='page')),annotations:{readOnlyHint:method==='GET',destructiveHint:method!=='GET'}};
});
export function rbacPlan(name,args,config){
 const key=name.slice(6);
 if(!Object.hasOwn(rbacSpecs,key)) throw new Error('Unknown operation');
 const [method,resource,kind]=rbacSpecs[key];
 validateInput(args,rbacTools.find(t=>t.name===name).inputSchema);
 if(!/^[A-Za-z0-9_@.|+-]{1,256}$/.test(args.id)||['.','..'].includes(args.id)) throw new Error('Invalid resource ID');
 let path=resource+'/'+encodeURIComponent(args.id)+'/'+kind;
 if(method==='GET') path+='?'+new URLSearchParams({page:String(args.page??0),per_page:'50'});
 else {
   if(!config.MCP_OWNER_SUB||!config.MCP_PROTECTED_RESOURCE_IDS) throw new Error('Protected resource inventory required');
   const protectedIds=new Set(config.MCP_PROTECTED_RESOURCE_IDS.split(',').map(x=>x.trim()).filter(Boolean));
   if(!protectedIds.size||args.id===config.MCP_OWNER_SUB||protectedIds.has(args.id)) throw new Error('Protected resource');
   if(resource==='roles'&&kind!=='permissions') throw new Error('Invalid role operation');
   if(!args[kind].length) throw new Error('Invalid empty assignment');
   if(kind==='roles'&&args.roles.some(x=>!/^rol_[A-Za-z0-9]+$/.test(x)||protectedIds.has(x))) throw new Error('Invalid or protected role');
   if(kind==='permissions'&&args.permissions.some(x=>x.resource_server_identifier===config.MCP_AUDIENCE||protectedIds.has(x.resource_server_identifier)||x.permission_name==='admin:diagnose')) throw new Error('Protected permission');
 }
 return {method,path,body:method==='GET'?undefined:{[kind]:args[kind]},output:kind==='roles'?['id','name','description']:['permission_name','description','resource_server_identifier','resource_server_name'],resource,op:key};
}


export async function checkOwnerRole(plan,args,config,get){
 if(plan.resource!=='roles'||plan.method==='GET'||plan.op==='create') return;
 if(!config.MCP_OWNER_SUB||!config.MCP_PROTECTED_RESOURCE_IDS) throw new Error('Protected resource inventory required');
 if(config.MCP_PROTECTED_RESOURCE_IDS.split(',').map(x=>x.trim()).includes(args.id)) throw new Error('Protected role');
 for(let page=0;page<100;page++){
   const result=await get('users/'+encodeURIComponent(config.MCP_OWNER_SUB)+'/roles?'+new URLSearchParams({page:String(page),per_page:'50'}));
   const roles=Array.isArray(result)?result:result?.roles;
   if(!Array.isArray(roles)||roles.some(x=>typeof x?.id!=='string')) throw new Error('Protected role inventory unavailable');
   if(roles.some(x=>x.id===args.id)) throw new Error('Protected owner role');
   if(roles.length<50) return;
 }
 throw new Error('Protected role inventory incomplete');
}


const triggerId={type:'string',minLength:1,maxLength:100};
// This dedicated operation never accepts arbitrary login Action code or replacement bindings.
const renderPilotActionId='de16c455-513e-469c-bc9a-c98323b1ab27';
const renderPilotClientId='NYss4lMV2p9Y6c9Z6baB9sexBNu71ho9';
const renderPilotActionName='RenderPilot verified Google owner';
const renderPilotExpectedCode='exports.onExecutePostLogin = async (event, api) => {\n if(event.client.client_id !== "NYss4lMV2p9Y6c9Z6baB9sexBNu71ho9") return;\n if(event.user.user_id !== "google-oauth2|108969868077374261171" || event.connection.strategy !== "google-oauth2" || event.user.email !== "bkhynes@gmail.com" || event.user.email_verified !== true) {\n api.access.deny("RenderPilot requires its verified Google owner."); return;\n }\n api.accessToken.setCustomClaim("https://renderpilot.app/email",event.user.email);\n api.accessToken.setCustomClaim("https://renderpilot.app/email_verified",true);\n};';
export async function renderPilotBindingPlan(config,get){
 const protectedIds=new Set((config.MCP_PROTECTED_RESOURCE_IDS??'').split(',').map(x=>x.trim()).filter(Boolean));
 if(!config.MCP_OWNER_SUB||!config.AUTH0_M2M_CLIENT_ID||!config.MCP_AUDIENCE||!protectedIds.has(config.AUTH0_M2M_CLIENT_ID)||!protectedIds.has(config.MCP_AUDIENCE)||protectedIds.has(renderPilotClientId)||protectedIds.has(renderPilotActionId))throw new Error('Protected resource inventory incomplete or incompatible');
 const app=await get('clients/'+renderPilotClientId+'?fields=client_id,name&include_fields=true');
 if(app.client_id!==renderPilotClientId||app.name!=='RenderPilot ChatGPT')throw new Error('Invalid RenderPilot application');
 const action=await get('actions/actions/'+renderPilotActionId);
 if(action.id!==renderPilotActionId||action.name!==renderPilotActionName||!action.deployed||action.code!==renderPilotExpectedCode||!Array.isArray(action.supported_triggers)||action.supported_triggers.length!==1||action.supported_triggers[0].id!=='post-login')throw new Error('Invalid approved RenderPilot Action');
 const deployed=await get('actions/actions/'+renderPilotActionId+'/versions/'+encodeURIComponent(action.deployed.id));
 if(deployed.code!==renderPilotExpectedCode)throw new Error('Invalid deployed RenderPilot Action code');
 const path='actions/triggers/post-login/bindings';
 const current=await get(path);
 // Auth0 binding PATCH replaces the entire list; refuse any nonempty list except our exact already-installed Action.
 // This intentionally avoids overwriting concurrent or unrelated login configuration.
 if(!Array.isArray(current?.bindings)||current.total!==undefined&&current.total!==current.bindings.length)throw new Error('Protected login inventory unavailable');
 if(current.bindings.length===1&&current.bindings[0]?.action?.id===renderPilotActionId)return null;
 if(current.bindings.length!==0)throw new Error('Protected login bindings exist; manual append required');
 return {method:'PATCH',path,body:{bindings:[{ref:{type:'action_id',value:renderPilotActionId},display_name:renderPilotActionName}]},output:['id','display_name','action']};
}
const renderPilotBindingTool={name:'auth0_bind_renderpilot_owner_action',description:'Activate only the reviewed RenderPilot owner Action on an empty post-login flow. Refuses existing unrelated bindings. Requires explicit confirmation.',inputSchema:objectOf({confirm:{type:'boolean',enum:[true]}},['confirm']),annotations:{readOnlyHint:false,destructiveHint:true}};
const flowTools=[
 {name:'auth0_update_trigger_bindings',description:'Replace ordered bindings on an explicitly allowed non-protected trigger. Requires confirmation.',inputSchema:objectOf({trigger_id:triggerId,bindings:arrayOf(objectOf({action_id:stringField,display_name:stringField},['action_id','display_name'])),confirm:{type:'boolean',enum:[true]}},['trigger_id','bindings','confirm']),annotations:{readOnlyHint:false,destructiveHint:true}},
 {name:'auth0_list_triggers',description:'List supported Action triggers',inputSchema:objectOf({}),annotations:{readOnlyHint:true}},
 {name:'auth0_list_trigger_bindings',description:'Inspect ordered Action bindings for a trigger',inputSchema:objectOf({trigger_id:triggerId},['trigger_id']),annotations:{readOnlyHint:true}},
 {name:'auth0_set_connection_application',description:'Enable or disable a connection for an application; protected inventory required',inputSchema:objectOf({connection_id:stringField,client_id:stringField,enabled:boolField,confirm:{type:'boolean',enum:[true]}},['connection_id','client_id','enabled','confirm']),annotations:{readOnlyHint:false,destructiveHint:true}}
];
export function flowPlan(name,args,config){
 const tool=flowTools.find(t=>t.name===name);
 if(!tool) throw new Error('Unknown operation');
 validateInput(args,tool.inputSchema);
 if(name==='auth0_list_triggers') return {method:'GET',path:'actions/triggers',output:['id','version','status','display_name']};
 if(name==='auth0_list_trigger_bindings'){
   if(!/^[a-z][a-z0-9-]{0,99}$/.test(args.trigger_id)) throw new Error('Invalid trigger ID');
   return {method:'GET',path:'actions/triggers/'+args.trigger_id+'/bindings',output:['id','display_name','action']};
 }
 if(name==='auth0_update_trigger_bindings'){
   if(!/^[a-z][a-z0-9-]{0,99}$/.test(args.trigger_id)) throw new Error('Invalid trigger ID');
   if(!['post-user-registration','post-change-password'].includes(args.trigger_id)||!(config.MCP_WRITABLE_TRIGGERS??'').split(',').map(x=>x.trim()).includes(args.trigger_id)) throw new Error('Protected trigger');
   const ids=new Set((config.MCP_PROTECTED_RESOURCE_IDS??'').split(',').map(x=>x.trim()).filter(Boolean));
   if(!ids.size) throw new Error('Protected resource inventory required');
   if(args.bindings.some(b=>! /^[A-Za-z0-9_-]{1,128}$/.test(b.action_id)||ids.has(b.action_id))||new Set(args.bindings.map(b=>b.action_id)).size!==args.bindings.length) throw new Error('Invalid or protected Action binding');
   return {method:'PATCH',path:'actions/triggers/'+args.trigger_id+'/bindings',body:{bindings:args.bindings.map(b=>({ref:{type:'action_id',value:b.action_id},display_name:b.display_name}))},output:['id','display_name','action'],resource:'triggers',op:'replace'};
 }
 if(!/^con_[A-Za-z0-9]+$/.test(args.connection_id)||!/^[A-Za-z0-9_-]{1,128}$/.test(args.client_id)) throw new Error('Invalid resource ID');
 protectWrite({method:'PATCH',resource:'connections',op:'update'},{id:args.connection_id,client_id:args.client_id},config);
 return {method:'PATCH',path:'connections/'+args.connection_id+'/clients',body:[{client_id:args.client_id,status:args.enabled}],output:['client_id','status']};
}


export async function checkGrant(plan,args,config,get){
 if(plan.resource!=='grants'||plan.method==='GET') return;
 const ids=new Set((config.MCP_PROTECTED_RESOURCE_IDS??'').split(',').map(x=>x.trim()).filter(Boolean));
 if(!ids.size||!config.AUTH0_M2M_CLIENT_ID||!config.MCP_AUDIENCE||!config.AUTH0_DOMAIN) throw new Error('Protected resource inventory required');
 ids.add(config.AUTH0_M2M_CLIENT_ID);ids.add(config.MCP_AUDIENCE);ids.add('https://'+config.AUTH0_DOMAIN+'/api/v2/');
 const target=plan.op==='create'?plan.body:await get('client-grants/'+encodeURIComponent(args.id));
 if(typeof target?.client_id!=='string'||typeof target?.audience!=='string') throw new Error('Protected grant inventory unavailable');
 if(ids.has(target.client_id)||ids.has(target.audience)||ids.has(args.id)) throw new Error('Protected grant');
 if(plan.op==='update'&&Object.keys(plan.body??{}).some(k=>k!=='scope')) throw new Error('Invalid grant update fields');
}


const recoveryTool={name:'auth0_send_password_reset_email',description:'Send Auth0-managed password recovery email to an existing database user; never returns a recovery link.',inputSchema:objectOf({user_id:stringField,client_id:stringField,confirm:{type:'boolean',enum:[true]}},['user_id','client_id','confirm']),annotations:{readOnlyHint:false,destructiveHint:true}};
export async function recoveryPlan(args,config,get){
 validateInput(args,recoveryTool.inputSchema);
 if(!/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(args.user_id)||!/^[A-Za-z0-9_-]{1,128}$/.test(args.client_id)) throw new Error('Invalid resource ID');
 protectWrite({method:'PATCH',resource:'applications',op:'update'},{id:args.client_id},config);
 if(!config.MCP_OWNER_SUB||args.user_id===config.MCP_OWNER_SUB) throw new Error('Protected owner');
 const user=await get('users/'+encodeURIComponent(args.user_id));
 if(user.user_id!==args.user_id||typeof user.email!=='string'||user.email_verified!==true||user.blocked===true) throw new Error('Invalid recovery target');
 const identity=user.identities?.find(i=>i.provider==='auth0'&&'auth0|'+i.user_id===args.user_id);
 if(!identity||typeof identity.connection!=='string') throw new Error('Invalid database identity');
 return {client_id:args.client_id,email:user.email,connection:identity.connection};
}


export async function checkTrigger(plan,args,config,get){
 if(plan.resource!=='triggers'||plan.method==='GET') return;
 const ids=new Set((config.MCP_PROTECTED_RESOURCE_IDS??'').split(',').map(x=>x.trim()).filter(Boolean));
 const current=await get(plan.path);
 if(!ids.size||!Array.isArray(current?.bindings)||current.bindings.some(b=>typeof b?.action?.id!=='string'||ids.has(b.action.id))) throw new Error('Protected trigger inventory unavailable or contains protected Action');
 if(current.total!==undefined&&current.total!==current.bindings.length) throw new Error('Protected trigger inventory incomplete');
 for(const b of args.bindings){
   const action=await get('actions/actions/'+b.action_id);
   if(action.id!==b.action_id||!action.deployed||!Array.isArray(action.supported_triggers)||!action.supported_triggers.some(t=>t.id===args.trigger_id)) throw new Error('Invalid deployed Action for trigger');
 }
}


const provisioningTool={name:'auth0_provision_database_user',description:'Create a database user with a server-generated password and Auth0 verification email; never returns the password.',inputSchema:objectOf({connection_id:stringField,email:stringField,name:stringField,confirm:{type:'boolean',enum:[true]}},['connection_id','email','confirm']),annotations:{readOnlyHint:false,destructiveHint:true}};
export async function provisioningPlan(args,config,get,random=randomBytes){
 validateInput(args,provisioningTool.inputSchema);
 if(!/^con_[A-Za-z0-9]+$/.test(args.connection_id)||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(args.email)||args.email.length>254) throw new Error('Invalid provisioning target');
 protectWrite({method:'PATCH',resource:'connections',op:'update'},{id:args.connection_id},config);
 const connection=await get('connections/'+args.connection_id);
 if(connection.id!==args.connection_id||connection.strategy!=='auth0'||typeof connection.name!=='string'||connection.options?.customScripts||connection.options?.enabledDatabaseCustomization) throw new Error('Invalid database connection');
 return {method:'POST',path:'users',body:{connection:connection.name,email:args.email,...(args.name?{name:args.name}:{}),password:'Aa9!'+random(32).toString('base64url'),email_verified:false,verify_email:true},output:['user_id','email','name','email_verified'],resource:'users',op:'create'};
}
const connectionOptions={
 auth0:{requires_username:boolField,disable_signup:boolField,passwordPolicy:{type:'string',enum:['none','low','fair','good','excellent']},brute_force_protection:boolField},
 'google-oauth2':{scope:arrayOf(stringField)},
 'waad':{tenant_domain:stringField,domain_aliases:arrayOf(stringField)},
 'oidc':{scope:arrayOf(stringField)}
};
const connectionTool={name:'auth0_configure_connection_options',description:'Patch allowlisted non-secret options for an existing database, Google, Azure AD or OIDC connection; preserves other options.',inputSchema:objectOf({id:stringField,strategy:{type:'string',enum:Object.keys(connectionOptions)},options:{type:'object',properties:{requires_username:boolField,disable_signup:boolField,passwordPolicy:connectionOptions.auth0.passwordPolicy,brute_force_protection:boolField,scope:arrayOf(stringField),tenant_domain:stringField,domain_aliases:arrayOf(stringField)},additionalProperties:false},confirm:{type:'boolean',enum:[true]}},['id','strategy','options','confirm']),annotations:{readOnlyHint:false,destructiveHint:true}};
export async function connectionOptionsPlan(args,config,get){
 if(!args||typeof args!=='object'||Object.keys(args).some(k=>!['id','strategy','options','confirm'].includes(k))||args.confirm!==true||typeof args.id!=='string'||!/^con_[A-Za-z0-9]+$/.test(args.id)||!Object.hasOwn(connectionOptions,args.strategy)) throw new Error('Invalid connection configuration');
 validateInput(args.options,objectOf(connectionOptions[args.strategy]));
 if(!Object.keys(args.options).length) throw new Error('Invalid empty options');
 protectWrite({method:'PATCH',resource:'connections',op:'update'},args,config);
 const current=await get('connections/'+args.id);
 if(current.id!==args.id||current.strategy!==args.strategy||!current.options||typeof current.options!=='object'||Array.isArray(current.options)) throw new Error('Invalid connection inventory');
 // Auth0 may replace the entire options object. Do not risk dropping masked credentials.
 if(args.strategy!=='auth0'||current.options.customScripts||current.options.enabledDatabaseCustomization||Object.keys(current.options).some(k=>/secret|password|credential|private.key|token|certificate/i.test(k)&&!['passwordPolicy','password_history','password_no_personal_info','password_dictionary'].includes(k))) throw new Error('Protected connection options require credential-safe merge support');
 return {method:'PATCH',path:'connections/'+args.id,body:{options:{...current.options,...args.options}},output:['id','name','strategy'],resource:'connections',op:'update'};
}


export function auditRecord(operation,phase,requestId){
 if(!/^auth0_[a-z_]+$/.test(operation)||!['requested','succeeded','failed'].includes(phase)||! /^[a-f0-9-]{36}$/.test(requestId)) throw new Error('Invalid audit metadata');
 return {schema:1,component:'auth0-admin-mcp',operation,phase,requestId,timestamp:new Date().toISOString()};
}
export async function persistAudit(record,config,send=fetch,store=putBlob){
 const clean=auditRecord(record.operation,record.phase,record.requestId);
 if(typeof record.timestamp!=='string'||!Number.isFinite(Date.parse(record.timestamp))) throw new Error('Invalid audit timestamp');
 clean.timestamp=record.timestamp;
 if(config.BLOB_READ_WRITE_TOKEN){
   await store('audit/v1/'+clean.requestId+'/'+clean.phase+'.json',JSON.stringify(clean),{access:'private',token:config.BLOB_READ_WRITE_TOKEN,contentType:'application/json',addRandomSuffix:false,allowOverwrite:false});
   return;
 }

 const endpoint=config.MCP_AUDIT_ENDPOINT;
 if(!endpoint||!config.MCP_AUDIT_TOKEN) throw new Error('Protected audit sink configuration required');
 const url=new URL(endpoint);
 if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash) throw new Error('Invalid audit endpoint');
 const response=await send(url.toString(),{method:'POST',headers:{Authorization:'Bearer '+config.MCP_AUDIT_TOKEN,'Content-Type':'application/json','Idempotency-Key':clean.requestId+':'+clean.phase},body:JSON.stringify(clean),redirect:'error',signal:AbortSignal.timeout(5000)});
 if(!response.ok) throw new Error('Protected audit sink unavailable');
}


export function protectionStatus(config){
 const ids=(config.MCP_PROTECTED_RESOURCE_IDS??'').split(',').map(x=>x.trim()).filter(Boolean);
 return {inventoryConfigured:ids.length>0,configuredResourceCount:new Set(ids).size,ownerConfigured:Boolean(config.MCP_OWNER_SUB),managementClientConfigured:Boolean(config.AUTH0_M2M_CLIENT_ID),audienceConfigured:Boolean(config.MCP_AUDIENCE),privateAuditConfigured:Boolean(config.BLOB_READ_WRITE_TOKEN)};
}
const protectionTool={name:'auth0_get_protection_status',description:'Inspect protection and private audit configuration without exposing identifiers or credentials.',inputSchema:objectOf({}),annotations:{readOnlyHint:true}};
const auditProbeTool={name:'auth0_verify_audit_storage',description:'Write a synthetic audit record only; no Auth0 tenant changes.',inputSchema:objectOf({confirm:{type:'boolean',enum:[true]}},['confirm']),annotations:{readOnlyHint:false,destructiveHint:false}};

const operations = ['list','get','create','update','delete'];
const managementTools = Object.entries(catalog).flatMap(([resource]) =>
  operations.filter(op=>resource==='tenant'?['get','update'].includes(op):true).map(op=>{
    const write=!['list','get'].includes(op);
    const properties={};
    if(resource!=='tenant'&&['get','update','delete'].includes(op)) properties.id={type:'string'};
    if(op==='list') properties.page={type:'integer',minimum:0,maximum:100};
    if(['create','update'].includes(op)) properties.fields={type:'object',properties:Object.fromEntries(catalog[resource][1].map(k=>[k,fieldSchemas[k]??stringField])),additionalProperties:false};
    if(write) properties.confirm={type:'boolean',enum:[true]};
    return {name:'auth0_manage_'+op+'_'+resource,description:op+' '+resource+' in the authenticated tenant. Writes require confirmation.',inputSchema:{type:'object',properties,required:Object.keys(properties).filter(k=>k!=='page'),additionalProperties:false},annotations:{readOnlyHint:!write,destructiveHint:write}};
  }));
export function managementPlan(name,args) {
  const match=/^auth0_manage_(list|get|create|update|delete)_(applications|connections|actions|users|roles|apis|grants|tenant)$/.exec(name);
  if(!match) throw new Error('Unknown operation');
  const [,op,resource]=match;
  const tool=managementTools.find(t=>t.name===name);
  if(!tool || !args || typeof args!=='object'||Array.isArray(args)||Object.keys(args).some(k=>!Object.hasOwn(tool.inputSchema.properties,k))||tool.inputSchema.required.some(k=>!Object.hasOwn(args,k))) throw new Error('Invalid arguments');
  validateInput(args,tool.inputSchema);
  const [base,allowed,output]=catalog[resource];
  const method={list:'GET',get:'GET',create:'POST',update:'PATCH',delete:'DELETE'}[op];
  if(method!=='GET'&&args.confirm!==true) throw new Error('Explicit confirmation required');
  let path=base;
  if(Object.hasOwn(args,'id')){
    if(typeof args.id!=='string'||! /^[A-Za-z0-9_@.|+-]{1,256}$/.test(args.id)||['.','..'].includes(args.id)) throw new Error('Invalid resource ID');
    path+='/'+encodeURIComponent(args.id);
  }
  if(op==='list'){
    const page=args.page??0;
    if(!Number.isSafeInteger(page)||page<0||page>100) throw new Error('Invalid page');
    path+='?'+new URLSearchParams({page:String(page),per_page:'50'});
  }
  if(Object.hasOwn(args,'fields')){
    if(!args.fields||typeof args.fields!=='object'||Array.isArray(args.fields)||!Object.keys(args.fields).length||Object.keys(args.fields).some(k=>!allowed.includes(k))||JSON.stringify(args.fields).length>100000) throw new Error('Invalid fields');
    if(Object.hasOwn(args.fields,'password')) throw new Error('Password changes require a separate secure workflow');
  }
  return {method,path,body:args.fields,output,resource,op};
}
export function projectResult(value,fields){
  if(Array.isArray(value)) return value.map(v=>projectResult(v,fields));
  if(!value||typeof value!=='object') return {};
  const collection=['actions','users','roles','clients','connections','resource_servers','client_grants','versions','permissions','triggers','bindings'].find(k=>Array.isArray(value[k]));
  if(collection) return {items:projectResult(value[collection],fields)};
  const clean=v=>Array.isArray(v)?v.map(clean):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).filter(([k])=>! /secret|password|credential|private.key|access.token|refresh.token|id.token|authorization|api.key/i.test(k)).map(([k,x])=>[k,clean(x)])):v;
  return Object.fromEntries(fields.filter(k=>Object.hasOwn(value,k)).map(k=>[k,clean(value[k])]));
}

const tools = [
 ...managementTools,
 ...lifecycleTools,
 ...rbacTools,
 ...flowTools,
 renderPilotBindingTool,
 recoveryTool,
 provisioningTool,
 connectionTool,
 protectionTool,
 auditProbeTool,
 {name:'auth0_list_google_connections',description:'Inspect Google social connections without returning credentials.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_enable_application_google',description:'Enable an existing Google connection for a specified application in this tenant.',inputSchema:{type:'object',properties:{client_id:{type:'string'},connection_id:{type:'string'},confirm:{type:'boolean',enum:[true]}},required:['client_id','connection_id','confirm'],additionalProperties:false},annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true}},
 {name:'auth0_list_login_actions',description:'Inspect post-login Action bindings without returning code or secrets.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_list_applications',description:'List application names and client IDs.',inputSchema:{type:'object',properties:{page:{type:'integer',minimum:0}},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_get_application',description:'Inspect callback URLs and OAuth configuration without exposing secrets.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_list_logs',description:'Inspect recent authentication failures for a specific application.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}}
];
// Owner-approved, additive-only exception for HomePilot; all generic connection writes remain protected.
export function protectGoogleEnable(args,config){
 const approved=args.client_id==='QGuPI6TBmRjJsRlrP2S2kx52YoggJ8y4'&&args.connection_id==='con_BAFD8UiQGDY7ovqq'&&args.confirm===true;
 protectWrite({method:'PATCH',resource:'connections',op:'update'},approved?{client_id:args.client_id}:{id:args.connection_id,client_id:args.client_id},config);
}
const safeApp = a => ({client_id:a.client_id,name:a.name,app_type:a.app_type,callbacks:a.callbacks,grant_types:a.grant_types,allowed_logout_urls:a.allowed_logout_urls,token_endpoint_auth_method:a.token_endpoint_auth_method});
export default async function handler(req,res) {
  res.setHeader('Cache-Control','no-store');
  const s = settings();
  const method = ['GET','POST','DELETE','OPTIONS'].includes(req.method) ? req.method : 'OTHER';
  diagnostic('request_received',{method,hasAuthorization:typeof req.headers.authorization === 'string'});
  if (!s) { diagnostic('configuration_incomplete'); return res.status(503).json({error:'Connector configuration incomplete'}); }
  if (req.headers.origin && req.headers.origin !== 'https://chatgpt.com' && req.headers.origin !== origin) { diagnostic('origin_rejected'); return res.status(403).end(); }
  if (!await authenticate(req.headers.authorization,s)) {
    res.setHeader('WWW-Authenticate','Bearer resource_metadata="'+origin+'/.well-known/oauth-protected-resource/api/mcp"');
    return res.status(401).json({error:'Unauthorized'});
  }
  if (req.method !== 'POST') {diagnostic('method_not_allowed',{method});res.setHeader('Allow','POST');return res.status(405).end();}
  const rpcMethod = req.body?.method;
  diagnostic('mcp_request',{rpcMethod:['initialize','notifications/initialized','tools/list','tools/call','ping'].includes(rpcMethod)?rpcMethod:'other'});
  const server = new Server({name:'Auth0 Admin',version:'0.4.3'},{capabilities:{tools:{}}});
  server.setRequestHandler(ListToolsRequestSchema,async()=>{diagnostic('tools_listed',{count:tools.length});return {tools};});
  server.setRequestHandler(CallToolRequestSchema,async request=>{
    const requestId=randomUUID();
    let auditOperation;
    try {
      const {name,arguments:args={}} = request.params;
      if (!tools.some(t=>t.name===name)) throw new Error('Restricted tool');
      const definition = tools.find(t=>t.name===name);
      if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).some(k=>!Object.hasOwn(definition.inputSchema.properties,k))) throw new Error('Invalid arguments');
      validateInput(args,definition.inputSchema);
      const id = args.client_id;
      if (['auth0_get_application','auth0_list_logs','auth0_enable_application_google'].includes(name) && (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id))) throw new Error('Invalid client ID');
      if(definition.annotations?.readOnlyHint===false){
        auditOperation=name;
        await persistAudit(auditRecord(name,'requested',requestId),env);
      }
      if(name===protectionTool.name) return {content:[{type:'text',text:JSON.stringify(protectionStatus(env))}]};
      if(name===auditProbeTool.name){
        await persistAudit(auditRecord(name,'succeeded',requestId),env);
        return {content:[{type:'text',text:JSON.stringify({verified:true,requestId})}]};
      }
      const token = await managementToken(s);
      const get = path => json(s.issuer+'api/v2/'+path,{headers:{Authorization:'Bearer '+token}});
      let data;
      if(name===renderPilotBindingTool.name){
        const plan=await renderPilotBindingPlan(env,get);
        if(!plan)data={alreadyBound:true};
        else{
          const response=await fetch(s.issuer+'api/v2/'+plan.path,{method:plan.method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(plan.body),redirect:'error',signal:AbortSignal.timeout(10000)});
          if(!response.ok)throw new Error('Management API HTTP '+response.status);
          const verified=await get(plan.path);
          if(!Array.isArray(verified.bindings)||verified.bindings.length!==1||verified.bindings[0]?.action?.id!==renderPilotActionId)throw new Error('Protected login binding verification failed');
          data={bound:true};
        }
      } else if(name===provisioningTool.name||name===connectionTool.name){
        const plan=name===provisioningTool.name?await provisioningPlan(args,env,get):await connectionOptionsPlan(args,env,get);
        diagnostic('management_requested',{operation:name});
        const response=await fetch(s.issuer+'api/v2/'+plan.path,{method:plan.method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(plan.body),redirect:'error',signal:AbortSignal.timeout(10000)});
        if(!response.ok) throw new Error('Management API HTTP '+response.status);
        const raw=await response.text();
        data=raw?projectResult(JSON.parse(raw),plan.output):{success:true};
        diagnostic('management_succeeded',{operation:name});
      } else if(name===recoveryTool.name){
        const body=await recoveryPlan(args,env,get);
        diagnostic('management_requested',{operation:name});
        const response=await fetch(s.issuer+'dbconnections/change_password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(10000)});
        if(!response.ok) throw new Error('Management API HTTP '+response.status);
        data={accepted:true};
        diagnostic('management_succeeded',{operation:name});
      } else if(name.startsWith('auth0_manage_')||lifecycleTools.some(t=>t.name===name)||rbacTools.some(t=>t.name===name)||flowTools.some(t=>t.name===name)){
        const plan=name.startsWith('auth0_manage_')?managementPlan(name,args):rbacTools.some(t=>t.name===name)?rbacPlan(name,args,env):flowTools.some(t=>t.name===name)?flowPlan(name,args,env):lifecyclePlan(name,args);
        protectWrite(plan,args,env);
        await checkOwnerRole(plan,args,env,get);
        await checkGrant(plan,args,env,get);
        await checkTrigger(plan,args,env,get);
        diagnostic('management_requested',{operation:name});
        const response=await fetch(s.issuer+'api/v2/'+plan.path,{method:plan.method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},...(plan.body?{body:JSON.stringify(plan.body)}:{}),redirect:'error',signal:AbortSignal.timeout(10000)});
        if(!response.ok) throw new Error('Management API HTTP '+response.status);
        const raw=await response.text();
        data=raw?projectResult(JSON.parse(raw),plan.output):{success:true};
        diagnostic('management_succeeded',{operation:name});
      } else if (name==='auth0_list_google_connections') {
        const connections = await get('connections?strategy=google-oauth2&fields=id,name,strategy&include_fields=true');
        data=connections.map(c=>({id:c.id,name:c.name,strategy:c.strategy}));
      } else if (name==='auth0_list_login_actions') {
        const result=await get('actions/triggers/post-login/bindings');
        data=(result.bindings ?? []).map(b=>({id:b.id,display_name:b.display_name,action_id:b.action?.id}));
      } else if (name==='auth0_enable_application_google') {
        if (args.confirm!==true || typeof args.connection_id!=='string' || !/^con_[A-Za-z0-9]{1,128}$/.test(args.connection_id)) throw new Error('Invalid connection or confirmation');
        protectGoogleEnable(args,env);
        const base='connections/'+encodeURIComponent(args.connection_id);
        const connection=await get(base+'?fields=id,strategy&include_fields=true');
        if(connection.id!==args.connection_id||connection.strategy!=='google-oauth2') throw new Error('Only matching Google social connections allowed');
        const app=await get('clients/'+id+'?fields=client_id,name&include_fields=true');
        if(app.client_id!==id||(id==='QGuPI6TBmRjJsRlrP2S2kx52YoggJ8y4'&&app.name!=='HomePilot')) throw new Error('Target application mismatch');
        diagnostic('google_enable_requested',{client_id:id,connection_id:args.connection_id});
        const response=await fetch(s.issuer+'api/v2/'+base+'/clients',{method:'PATCH',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify([{client_id:id,status:true}]),redirect:'error',signal:AbortSignal.timeout(10000)});
        if(!response.ok) throw new Error('Connection update HTTP '+response.status);
        diagnostic('google_enable_succeeded',{client_id:id,connection_id:args.connection_id});
        data={client_id:id,connection_id:args.connection_id,updateAccepted:true};
      } else if (name==='auth0_list_applications') {
        const page = args.page ?? 0;
        if (!Number.isSafeInteger(page)||page<0||page>100) throw new Error('Invalid page');
        data=(await get('clients?per_page=50&page='+page+'&fields=client_id,name,app_type&include_fields=true')).map(safeApp);
      } else if(name==='auth0_get_application') {
        data=safeApp(await get('clients/'+encodeURIComponent(id)));
      } else {
        const q = new URLSearchParams({q:'client_id:"'+id+'"',sort:'date:-1',per_page:'30'});
        data=(await get('logs?'+q)).map(l=>({date:l.date,type:l.type,description:l.description,client_id:l.client_id,log_id:l.log_id}));
      }
      if(auditOperation){
        try{await persistAudit(auditRecord(auditOperation,'succeeded',requestId),env);}catch{diagnostic('audit_completion_unavailable',{requestId});return {content:[{type:'text',text:JSON.stringify({result:data,warning:'Operation completed; audit completion unavailable. Do not blindly retry.'})}]};}
      }
      return {content:[{type:'text',text:JSON.stringify(data)}]};
    } catch(e) {if(auditOperation){try{await persistAudit(auditRecord(auditOperation,'failed',requestId),env);}catch{diagnostic('audit_failure_unavailable',{requestId});}}diagnostic('management_failed',{requestId});return {isError:true,content:[{type:'text',text:'Auth0 request failed: '+(/^(Invalid|Protected|Explicit|Grant writes|Tenant writes|Password changes|Management API HTTP|Upstream HTTP|Only Google|Target application)/.test(e.message)?e.message:'Operation rejected')}]};}
  });
  const transport = new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
  try {await server.connect(transport);await transport.handleRequest(req,res,req.body);diagnostic('mcp_response',{status:res.statusCode});}
  catch(e) {diagnostic('mcp_transport_error');throw e;}
  finally {await server.close();}
}
