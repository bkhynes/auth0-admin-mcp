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
async function authenticate(header, s) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ') || header.length > 16000) return false;
  try {
    const parts = header.slice(7).split('.');
    if (parts.length !== 3) return false;
    const [h,p,sig] = parts;
    const head = JSON.parse(Buffer.from(h,'base64url'));
    const claims = JSON.parse(Buffer.from(p,'base64url'));
    const now = Math.floor(Date.now()/1000);
    if (head.alg !== 'RS256' || typeof head.kid !== 'string' ||
        claims.iss !== s.issuer || ![claims.aud].flat().includes(s.audience) ||
        claims.sub !== s.owner || !Number.isFinite(claims.exp) || claims.exp <= now ||
        (claims.nbf !== undefined && (!Number.isFinite(claims.nbf) || claims.nbf > now)) ||
        typeof claims.scope !== 'string' || !claims.scope.split(' ').includes('admin:diagnose')) return false;
    const jwks = await json(s.issuer + '.well-known/jwks.json');
    const key = jwks.keys.find(k => k.kid === head.kid && k.kty === 'RSA' && (!k.use || k.use === 'sig'));
    return !!key && verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key,format:'jwk'}),Buffer.from(sig,'base64url'));
  } catch { return false; }
}
async function managementToken(s) {
  const data = await json(s.issuer+'oauth/token',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    grant_type:'client_credentials',client_id:env.AUTH0_M2M_CLIENT_ID,client_secret:env.AUTH0_M2M_CLIENT_SECRET,audience:s.issuer+'api/v2/'
  })});
  if (typeof data.access_token !== 'string') throw new Error('Management token unavailable');
  return data.access_token;
}
const tools = [
 {name:'auth0_list_applications',description:'List application names and client IDs.',inputSchema:{type:'object',properties:{page:{type:'integer',minimum:0}},additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_get_application',description:'Inspect callback URLs and OAuth configuration without exposing secrets.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}},
 {name:'auth0_list_logs',description:'Inspect recent authentication failures for a specific application.',inputSchema:{type:'object',properties:{client_id:{type:'string'}},required:['client_id'],additionalProperties:false},annotations:{readOnlyHint:true}}
];
const safeApp = a => ({client_id:a.client_id,name:a.name,app_type:a.app_type,callbacks:a.callbacks,grant_types:a.grant_types,allowed_logout_urls:a.allowed_logout_urls,token_endpoint_auth_method:a.token_endpoint_auth_method});
export default async function handler(req,res) {
  res.setHeader('Cache-Control','no-store');
  const s = settings();
  if (!s) return res.status(503).json({error:'Connector configuration incomplete'});
  if (req.headers.origin && req.headers.origin !== 'https://chatgpt.com' && req.headers.origin !== origin) return res.status(403).end();
  if (!await authenticate(req.headers.authorization,s)) {
    res.setHeader('WWW-Authenticate','Bearer resource_metadata="'+origin+'/.well-known/oauth-protected-resource/api/mcp"');
    return res.status(401).json({error:'Unauthorized'});
  }
  if (req.method !== 'POST') {res.setHeader('Allow','POST');return res.status(405).end();}
  const server = new Server({name:'Auth0 Admin',version:'0.1.0'},{capabilities:{tools:{}}});
  server.setRequestHandler(ListToolsRequestSchema,async()=>({tools}));
  server.setRequestHandler(CallToolRequestSchema,async request=>{
    try {
      const {name,arguments:args={}} = request.params;
      if (!tools.some(t=>t.name===name)) throw new Error('Restricted tool');
      const id = args.client_id;
      if (name !== 'auth0_list_applications' && (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id))) throw new Error('Invalid client ID');
      const token = await managementToken(s);
      const get = path => json(s.issuer+'api/v2/'+path,{headers:{Authorization:'Bearer '+token}});
      let data;
      if (name==='auth0_list_applications') {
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
  try {await server.connect(transport);await transport.handleRequest(req,res,req.body);}
  finally {await server.close();}
}
