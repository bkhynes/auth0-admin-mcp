import {describe,it,expect} from 'vitest';
import {validateInput,lifecyclePlan,managementPlan,protectWrite,projectResult} from '../api/mcp.js';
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
