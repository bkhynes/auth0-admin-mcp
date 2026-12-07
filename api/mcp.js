import { createPublicKey, verify } from 'node:crypto';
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
const targetClient = 'NYss4lMV2p9Y6c9Z6baB9sexBNu71ho9';
const tools = [
 {name:'auth0_list_google_connections',description:'Inspect Google social connections without returning credentials.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_enable_renderpilot_google',description:'Enable an existing Google connection for RenderPilot ChatGPT only.',inputSchema:{type:'object',properties:{connection_id:{type:'string'},confirm:{type:'boolean',enum:[true]}},required:['connection_id','confirm'],additionalProperties:false},annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true}},
 {name:'auth0_list_login_actions',description:'Inspect post-login Action bindings without returning code or secrets.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_list_applications',description:'List application names and client IDs.',inputSchema:{type:'object',properties:{page:{type:'integer',minimum:0}},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_get_application',description:'Inspect callback URLs and OAuth configuration without exposing secrets.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_list_logs',description:'Inspect recent authentication failures for a specific application.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}}
];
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
  const server = new Server({name:'Auth0 Admin',version:'0.2.0'},{capabilities:{tools:{}}});
  server.setRequestHandler(ListToolsRequestSchema,async()=>{diagnostic('tools_listed',{count:tools.length});return {tools};});
  server.setRequestHandler(CallToolRequestSchema,async request=>{
    try {
      const {name,arguments:args={}} = request.params;
      if (!tools.some(t=>t.name===name)) throw new Error('Restricted tool');
      const definition = tools.find(t=>t.name===name);
      if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).some(k=>!Object.hasOwn(definition.inputSchema.properties,k))) throw new Error('Invalid arguments');
      const id = args.client_id;
      if (['auth0_get_application','auth0_list_logs'].includes(name) && (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id))) throw new Error('Invalid client ID');
      const token = await managementToken(s);
      const get = path => json(s.issuer+'api/v2/'+path,{headers:{Authorization:'Bearer '+token}});
      let data;
      if (name==='auth0_list_google_connections') {
        const connections = await get('connections?strategy=google-oauth2&fields=id,name,strategy&include_fields=true');
        data=connections.map(c=>({id:c.id,name:c.name,strategy:c.strategy}));
      } else if (name==='auth0_list_login_actions') {
        const result=await get('actions/triggers/post-login/bindings');
        data=(result.bindings ?? []).map(b=>({id:b.id,display_name:b.display_name,action_id:b.action?.id}));
      } else if (name==='auth0_enable_renderpilot_google') {
        if (args.confirm!==true || typeof args.connection_id!=='string' || !/^con_[A-Za-z0-9]{1,128}$/.test(args.connection_id)) throw new Error('Invalid connection or confirmation');
        const base='connections/'+encodeURIComponent(args.connection_id);
        const connection=await get(base+'?fields=id,strategy&include_fields=true');
        if(connection.strategy!=='google-oauth2') throw new Error('Only Google social connections allowed');
        const app=await get('clients/'+targetClient+'?fields=client_id,name&include_fields=true');
        if(app.client_id!==targetClient || app.name!=='RenderPilot ChatGPT') throw new Error('Target application mismatch');
        diagnostic('google_enable_requested',{client_id:targetClient,connection_id:args.connection_id});
        const response=await fetch(s.issuer+'api/v2/'+base+'/clients',{method:'PATCH',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify([{client_id:targetClient,status:true}]),redirect:'error',signal:AbortSignal.timeout(10000)});
        if(!response.ok) throw new Error('Connection update HTTP '+response.status);
        diagnostic('google_enable_succeeded',{client_id:targetClient,connection_id:args.connection_id});
        data={client_id:targetClient,connection_id:args.connection_id,updateAccepted:true};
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
      return {content:[{type:'text',text:JSON.stringify(data)}]};
    } catch(e) {return {isError:true,content:[{type:'text',text:'Auth0 request failed: '+e.message}]};}
  });
  const transport = new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
  try {await server.connect(transport);await transport.handleRequest(req,res,req.body);diagnostic('mcp_response',{status:res.statusCode});}
  catch(e) {diagnostic('mcp_transport_error');throw e;}
  finally {await server.close();}
}
