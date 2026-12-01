export default function handler(req,res) {
  res.setHeader('Cache-Control','no-store');
  const domain=process.env.AUTH0_DOMAIN;
  if (!domain || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.auth0\.com$/i.test(domain)) return res.status(503).json({error:'Connector configuration incomplete'});
  if(req.method!=='GET'){res.setHeader('Allow','GET');return res.status(405).end();}
  return res.status(200).json({resource:'https://auth0-admin-mcp.vercel.app/api/mcp',authorization_servers:['https://'+domain+'/'],scopes_supported:['admin:diagnose'],bearer_methods_supported:['header'],resource_name:'Auth0 Admin'});
}
