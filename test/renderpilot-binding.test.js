import { describe, it, expect } from 'vitest';
import {renderPilotBindingPlan,flowPlan} from '../api/mcp.js';
const config={MCP_OWNER_SUB:'google-oauth2|owner',AUTH0_M2M_CLIENT_ID:'admin-client',MCP_AUDIENCE:'admin-api',MCP_PROTECTED_RESOURCE_IDS:'admin-client,admin-api'};
describe('RenderPilot binding safety',()=>{
 it('rejects missing inventory before any network access',async()=>{
  await expect(renderPilotBindingPlan({...config,MCP_PROTECTED_RESOURCE_IDS:''},()=>{throw Error('unexpected network')})).rejects.toThrow('Protected resource inventory');
 });
 it('rejects incomplete inventory',async()=>{
  await expect(renderPilotBindingPlan({...config,MCP_PROTECTED_RESOURCE_IDS:'admin-client'},()=>{throw Error('unexpected network')})).rejects.toThrow('Protected resource inventory');
 });
 it('rejects unexpected application',async()=>{
  await expect(renderPilotBindingPlan(config,async()=>({client_id:'wrong',name:'wrong'}))).rejects.toThrow('Invalid RenderPilot application');
 });
 it('rejects unreviewed Action code',async()=>{
  await expect(renderPilotBindingPlan(config,async path=>path.startsWith('clients/')?{client_id:'NYss4lMV2p9Y6c9Z6baB9sexBNu71ho9',name:'RenderPilot ChatGPT'}:{id:'de16c455-513e-469c-bc9a-c98323b1ab27',name:'RenderPilot verified Google owner',deployed:{id:'v1'},code:'unreviewed'})).rejects.toThrow('Invalid approved RenderPilot Action');
 });
 it('general login modifications remain forbidden',()=>{
  expect(()=>flowPlan('auth0_update_trigger_bindings',{trigger_id:'post-login',bindings:[],confirm:true},{...config,MCP_WRITABLE_TRIGGERS:'post-login'})).toThrow('Protected trigger');
 });
});
