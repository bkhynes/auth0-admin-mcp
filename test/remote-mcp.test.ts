import {describe,it,expect} from 'vitest';
import {protectGoogleEnable,auditRecord,persistAudit,provisioningPlan,connectionOptionsPlan,checkTrigger,recoveryPlan,checkGrant,flowPlan,checkOwnerRole,rbacPlan,validateInput,lifecyclePlan,managementPlan,protectWrite,projectResult} from '../api/mcp.js';
describe('remote MCP security',()=>{
it('rejects nested unknown fields',()=>expect(()=>managementPlan('auth0_manage_create_actions',{confirm:true,fields:{supported_triggers:[{id:'post-login',version:'v3',extra:true}]}})).toThrow());
it('rejects incorrect types',()=>expect(()=>managementPlan('auth0_manage_update_users',{id:'auth0|1',confirm:true,fields:{blocked:'true'}})).toThrow());
it('accepts valid role creation',()=>expect(managementPlan('auth0_manage_create_roles',{confirm:true,fields:{name:'Reader'}}).body).toEqual({name:'Reader'}));
it('rejects missing confirmation',()=>expect(()=>lifecyclePlan('auth0_deploy_action',{id:'abc'})).toThrow());
it('rejects path injection',()=>expect(()=>lifecyclePlan('auth0_get_action_version',{id:'../abc',version_id:'v1'})).toThrow());
it('plans deployment',()=>expect(lifecyclePlan('auth0_deploy_action',{id:'abc',confirm:true}).path).toBe('actions/actions/abc/deploy'));
it('plans version lookup',()=>expect(lifecyclePlan('auth0_get_action_version',{id:'abc',version_id:'v1'}).path).toBe('actions/actions/abc/versions/v1'));
it('fails closed without protected inventory',()=>expect(()=>protectWrite(lifecyclePlan('auth0_deploy_action',{id:'abc',confirm:true}),{id:'abc'},{})).toThrow());
it('protects configured action',()=>expect(()=>protectWrite(lifecyclePlan('auth0_deploy_action',{id:'abc',confirm:true}),{id:'abc'},{MCP_PROTECTED_RESOURCE_IDS:'abc',AUTH0_M2M_CLIENT_ID:'m2m'})).toThrow());
it('protects owner',()=>expect(()=>protectWrite({method:'DELETE',resource:'users'},{id:'owner'},{MCP_OWNER_SUB:'owner'})).toThrow());
it('redacts nested secrets',()=>expect(projectResult({details:{password:'bad',api_key:'bad',name:'ok'}},['details'])).toEqual({details:{name:'ok'}}));
it('rejects nonfinite values',()=>expect(()=>validateInput(Infinity,{type:'number'})).toThrow());
});

describe('RBAC plans',()=>{
 const config={MCP_OWNER_SUB:'auth0|owner',MCP_PROTECTED_RESOURCE_IDS:'rol_protected',MCP_AUDIENCE:'https://mcp.example'};
 it('lists user roles with encoded subject',()=>expect(rbacPlan('auth0_list_user_roles',{id:'auth0|other'},config).path).toBe('users/auth0%7Cother/roles?page=0&per_page=50'));
 it('assigns role with explicit confirmation',()=>expect(rbacPlan('auth0_assign_user_roles',{id:'auth0|other',roles:['rol_reader'],confirm:true},config).body).toEqual({roles:['rol_reader']}));
 it('blocks owner changes',()=>expect(()=>rbacPlan('auth0_remove_user_roles',{id:'auth0|owner',roles:['rol_reader'],confirm:true},config)).toThrow());
 it('blocks protected role assignment',()=>expect(()=>rbacPlan('auth0_assign_user_roles',{id:'auth0|other',roles:['rol_protected'],confirm:true},config)).toThrow());
 it('blocks owner role permissions during preflight',async()=>{const args={id:'rol_reader',permissions:[{resource_server_identifier:'api',permission_name:'read'}],confirm:true};await expect(checkOwnerRole(rbacPlan('auth0_remove_role_permissions',args,config),args,config,async()=>[{id:'rol_reader'}])).rejects.toThrow();});
 it('blocks connector permission changes',()=>expect(()=>rbacPlan('auth0_assign_user_permissions',{id:'auth0|other',permissions:[{resource_server_identifier:config.MCP_AUDIENCE,permission_name:'admin:diagnose'}],confirm:true},config)).toThrow());
});

it('fails closed on malformed owner membership',async()=>{await expect(checkOwnerRole({resource:'roles',method:'DELETE',op:'delete'},{id:'rol_test'},{MCP_OWNER_SUB:'owner',MCP_PROTECTED_RESOURCE_IDS:'other'},async()=>({}))).rejects.toThrow();});
it('permits unrelated role after membership check',async()=>{await expect(checkOwnerRole({resource:'roles',method:'DELETE',op:'delete'},{id:'rol_test'},{MCP_OWNER_SUB:'owner',MCP_PROTECTED_RESOURCE_IDS:'other'},async()=>[{id:'rol_other'}])).resolves.toBeUndefined();});

describe('general connections and triggers',()=>{
 it('lists triggers',()=>expect(flowPlan('auth0_list_triggers',{},{}).path).toBe('actions/triggers'));
 it('rejects trigger path injection',()=>expect(()=>flowPlan('auth0_list_trigger_bindings',{trigger_id:'../users'},{})).toThrow());
 it('disables an unrelated connection',()=>expect(flowPlan('auth0_set_connection_application',{connection_id:'con_test',client_id:'app',enabled:false,confirm:true},{AUTH0_M2M_CLIENT_ID:'m2m',MCP_PROTECTED_RESOURCE_IDS:'con_owner'}).body).toEqual([{client_id:'app',status:false}]));
 it('rejects protected connection modifications',()=>expect(()=>flowPlan('auth0_set_connection_application',{connection_id:'con_owner',client_id:'app',enabled:false,confirm:true},{AUTH0_M2M_CLIENT_ID:'m2m',MCP_PROTECTED_RESOURCE_IDS:'con_owner'})).toThrow());
});

describe('grant target preflight',()=>{
 const config={MCP_PROTECTED_RESOURCE_IDS:'protected',AUTH0_M2M_CLIENT_ID:'m2m',MCP_AUDIENCE:'https://connector.example',AUTH0_DOMAIN:'example.auth0.com'};
 const plan={resource:'grants',method:'DELETE',op:'delete'};
 it('rejects connector management grants',async()=>{await expect(checkGrant(plan,{id:'grant'},config,async()=>({client_id:'m2m',audience:'api'}))).rejects.toThrow();});
 it('rejects management audience grants',async()=>{await expect(checkGrant(plan,{id:'grant'},config,async()=>({client_id:'other',audience:'https://example.auth0.com/api/v2/'}))).rejects.toThrow();});
 it('permits unrelated grants',async()=>{await expect(checkGrant(plan,{id:'grant'},config,async()=>({client_id:'other',audience:'api'}))).resolves.toBeUndefined();});
 it('rejects incomplete upstream data',async()=>{await expect(checkGrant(plan,{id:'grant'},config,async()=>({}))).rejects.toThrow();});
});

describe('password recovery',()=>{
 const config={MCP_PROTECTED_RESOURCE_IDS:'protected',AUTH0_M2M_CLIENT_ID:'m2m',MCP_OWNER_SUB:'auth0|owner'};
 const args={user_id:'auth0|other',client_id:'app',confirm:true};
 const user={user_id:'auth0|other',email:'example@example.com',email_verified:true,identities:[{provider:'auth0',user_id:'other',connection:'Database'}]};
 it('uses verified upstream address',async()=>expect(await recoveryPlan(args,config,async()=>user)).toEqual({client_id:'app',email:'example@example.com',connection:'Database'}));
 it('rejects unverified address',async()=>{await expect(recoveryPlan(args,config,async()=>({...user,email_verified:false}))).rejects.toThrow();});
 it('rejects owner recovery',async()=>{await expect(recoveryPlan({...args,user_id:'auth0|owner'},config,async()=>user)).rejects.toThrow();});
 it('rejects mismatched user',async()=>{await expect(recoveryPlan(args,config,async()=>({...user,user_id:'auth0|different'}))).rejects.toThrow();});
 it('rejects missing confirmation',async()=>{await expect(recoveryPlan({...args,confirm:false},config,async()=>user)).rejects.toThrow();});
});

describe('guarded trigger updates and tenant profile',()=>{
 const config={MCP_PROTECTED_RESOURCE_IDS:'protected',MCP_WRITABLE_TRIGGERS:'post-user-registration'};
 const args={trigger_id:'post-user-registration',bindings:[{action_id:'action1',display_name:'Welcome'}],confirm:true};
 it('constructs ordered Action references',()=>expect(flowPlan('auth0_update_trigger_bindings',args,config).body).toEqual({bindings:[{ref:{type:'action_id',value:'action1'},display_name:'Welcome'}]}));
 it('blocks login trigger modifications',()=>expect(()=>flowPlan('auth0_update_trigger_bindings',{...args,trigger_id:'post-login'},{...config,MCP_WRITABLE_TRIGGERS:'post-login'})).toThrow());
 it('blocks duplicate actions',()=>expect(()=>flowPlan('auth0_update_trigger_bindings',{...args,bindings:[args.bindings[0],args.bindings[0]]},config)).toThrow());
 it('blocks replacement of protected binding',async()=>{await expect(checkTrigger(flowPlan('auth0_update_trigger_bindings',args,config),args,config,async()=>({bindings:[{action:{id:'protected'}}]}))).rejects.toThrow();});
 it('validates deployed Action',async()=>{await expect(checkTrigger(flowPlan('auth0_update_trigger_bindings',args,config),args,config,async p=>p.endsWith('/bindings')?{bindings:[]}:{id:'action1',deployed:true,supported_triggers:[{id:args.trigger_id}]})).resolves.toBeUndefined();});
 it('allows tenant display settings',()=>expect(()=>protectWrite({resource:'tenant',method:'PATCH',body:{friendly_name:'Example'}},{},{})).not.toThrow());
 it('blocks tenant audience changes',()=>expect(()=>protectWrite({resource:'tenant',method:'PATCH',body:{default_audience:'api'}},{},{})).toThrow());
});

describe('provisioning and connection options',()=>{
 const config={MCP_PROTECTED_RESOURCE_IDS:'con_owner',AUTH0_M2M_CLIENT_ID:'m2m'};
 const args={connection_id:'con_test',email:'user@example.com',confirm:true};
 const connection={id:'con_test',name:'Database',strategy:'auth0',options:{disable_signup:false}};
 it('generates password without marking email verified',async()=>{const p=await provisioningPlan(args,config,async()=>connection);expect(p.body.password.length).toBeGreaterThan(32);expect(p.body.email_verified).toBe(false);expect(p.output).not.toContain('password');});
 it('rejects protected database',async()=>{await expect(provisioningPlan({...args,connection_id:'con_owner'},config,async()=>connection)).rejects.toThrow();});
 it('rejects non-database provisioning',async()=>{await expect(provisioningPlan(args,config,async()=>({...connection,strategy:'google-oauth2'}))).rejects.toThrow();});
 it('preserves existing database options',async()=>{const p=await connectionOptionsPlan({id:'con_test',strategy:'auth0',options:{requires_username:true},confirm:true},config,async()=>connection);expect(p.body.options).toEqual({disable_signup:false,requires_username:true});});
 it('rejects arbitrary options',async()=>{await expect(connectionOptionsPlan({id:'con_test',strategy:'auth0',options:{client_secret:'x'},confirm:true},config,async()=>connection)).rejects.toThrow();});
 it('rejects masked provider credential updates',async()=>{await expect(connectionOptionsPlan({id:'con_test',strategy:'google-oauth2',options:{scope:['email']},confirm:true},config,async()=>({...connection,strategy:'google-oauth2'}))).rejects.toThrow();});
});

describe('private audit persistence',()=>{
 const id='12345678-1234-4234-8234-123456789abc';
 const record=auditRecord('auth0_manage_update_users','requested',id);
 it('stores only allowlisted metadata in private immutable blobs',async()=>{
 let saved;await persistAudit({...record,password:'never-store',secret:'never-store'},{BLOB_READ_WRITE_TOKEN:'test-token'},undefined,async(...args)=>{saved=args;});
 expect(saved[0]).toBe('audit/v1/'+id+'/requested.json');expect(JSON.parse(saved[1])).toEqual(record);
 expect(saved[2]).toMatchObject({access:'private',allowOverwrite:false,addRandomSuffix:false});
 });
 it('fails closed when storage rejects',async()=>{await expect(persistAudit(record,{BLOB_READ_WRITE_TOKEN:'test'},undefined,async()=>{throw Error('unavailable')})).rejects.toThrow();});
 it('fails closed without configured storage',async()=>{await expect(persistAudit(record,{})).rejects.toThrow();});
 it('rejects path injection in correlation ID',()=>expect(()=>auditRecord('auth0_manage_update_users','requested','../bad')).toThrow());
 it('rejects unknown phases',()=>expect(()=>auditRecord('auth0_manage_update_users','unknown',id)).toThrow());
});

describe('approved HomePilot Google enable',()=>{
 const args={client_id:'QGuPI6TBmRjJsRlrP2S2kx52YoggJ8y4',connection_id:'con_BAFD8UiQGDY7ovqq',confirm:true};
 const config={MCP_PROTECTED_RESOURCE_IDS:args.connection_id+',protected',AUTH0_M2M_CLIENT_ID:'m2m'};
 it('permits only the approved additive binding',()=>expect(()=>protectGoogleEnable(args,config)).not.toThrow());
 it('rejects another client',()=>expect(()=>protectGoogleEnable({...args,client_id:'other'},config)).toThrow());
 it('rejects missing confirmation',()=>expect(()=>protectGoogleEnable({...args,confirm:false},config)).toThrow());
 it('fails closed without inventory',()=>expect(()=>protectGoogleEnable(args,{})).toThrow());
 it('rejects a protected target client',()=>expect(()=>protectGoogleEnable(args,{...config,MCP_PROTECTED_RESOURCE_IDS:config.MCP_PROTECTED_RESOURCE_IDS+','+args.client_id})).toThrow());
 it('keeps generic connection changes blocked',()=>expect(()=>flowPlan('auth0_set_connection_application',{...args,enabled:false},config)).toThrow());
});
