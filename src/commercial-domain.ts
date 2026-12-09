import crypto from 'node:crypto';

export type Field={key:string;label:string;type?:string;required?:boolean;options?:string[];min?:number;max?:number};
export type ModuleDefinition={name:string;singular:string;prefix:string;description:string;statuses:string[];initial:string;fields:Field[]};
const f=(key:string,label:string,type='text',required=false,options?:string[]):Field=>({key,label,type,required,options});
export const workModules:Record<string,ModuleDefinition>={
 plans:{name:'IT Control Plan',singular:'Review plan',prefix:'PLN',description:'Annual programmes, review schedules, resources and assignments.',statuses:['Draft','Submitted','Approved','In Progress','Completed'],initial:'Draft',fields:[f('plan_type','Plan item type','select',false,['Scheduled review','Annual programme']),f('year','Plan year','year',true),f('lead_role','Suggested lead role'),f('start_date','Start date','date',true),f('end_date','End date','date',true),f('scope','Review scope','textarea',true),f('objectives','Objectives','textarea',true),f('frequency','Review frequency','select',true,['Annual','Half-yearly','Quarterly','Monthly','Weekly','Continuous']),f('resource_hours','Estimated hours','number'),f('notes','Planning notes','textarea'),f('planned_tests','Scheduled tests','test_schedule')]},
 risks:{name:'Risk Register',singular:'Risk',prefix:'RSK',description:'Identify risk, rate exposure and track accountable treatment.',statuses:['Identified','Assessing','Treatment','Monitoring','Closed'],initial:'Identified',fields:[f('category','Risk category','select',true,['Cybersecurity','Technology','Operational','Third party','Data','Compliance','Financial','Other']),f('cause','Cause and potential impact','textarea',true),f('likelihood','Inherent likelihood (1–5)','rating',true),f('impact','Inherent impact (1–5)','rating',true),f('existing_controls','Existing safeguards','textarea'),f('treatment','Treatment plan','textarea',true),f('residual_likelihood','Residual likelihood (1–5)','rating'),f('residual_impact','Residual impact (1–5)','rating'),f('completion','Closure rationale','textarea')]},
 reviews:{name:'Audit & Reviews',singular:'Review',prefix:'REV',description:'Plan engagements, document testing and obtain independent sign-off.',statuses:['Planned','In Progress','Pending Review','Closed'],initial:'Planned',fields:[f('review_type','Review type','select',true,['IT audit','Control review','Thematic review','Compliance review','Follow-up']),f('period_start','Period starts','date',true),f('period_end','Period ends','date',true),f('scope','Scope and objectives','textarea',true),f('criteria','Assessment criteria','textarea',true),f('procedure','Work programme / procedure','textarea',true),f('sample','Population and sample','textarea'),f('conclusion','Conclusion and recommendations','textarea'),f('evidence_ids','Evidence IDs used','evidence')]},
 slas:{name:'SLA Management',singular:'SLA',prefix:'SLA',description:'Supplier commitments, service levels, expiry and notice periods.',statuses:['Draft','Active','Under Review','Closed'],initial:'Draft',fields:[f('vendor','Vendor','text',true),f('service','Service / contract scope','textarea',true),f('start_date','Effective date','date',true),f('end_date','Expiry date','date',true),f('availability','Availability target (%)','percentage'),f('response_hours','Response target (hours)','number'),f('resolution_hours','Resolution target (hours)','number'),f('notification_minutes','Downtime notification target (minutes)','number'),f('notification_clause','Downtime notification obligation','textarea'),f('notice_days','Termination / renewal notice (days)','integer'),f('obligations','Other vendor obligations','textarea'),f('performance','Performance review notes','textarea')]},
 assets:{name:'Asset Register',singular:'Asset',prefix:'AST',description:'Accountable inventories of devices, applications and services.',statuses:['In Service','Maintenance','Retired'],initial:'In Service',fields:[f('asset_tag','Asset / application ID','text',true),f('asset_type','Asset type','select',true,['Hardware','Application','Database','Network','Cloud service','Other']),f('vendor','Vendor / manufacturer'),f('serial','Serial number / version'),f('location','Location / hosting'),f('department','Department'),f('classification','Information classification','select',true,['Public','Internal','Confidential','Restricted']),f('criticality','Business criticality','select',true,['Low','Medium','High','Critical']),f('purchase_date','Purchase / implementation date','date'),f('support_end','Support / warranty expiry','date'),f('notes','Asset notes','textarea')]},
 licences:{name:'Licence Management',singular:'Licence',prefix:'LIC',description:'Quantities, ownership, payments and two-month renewal reminders.',statuses:['Active','Pending renewal','Renewed','Inactive','Retired','Cancelled'],initial:'Active',fields:[f('sn','Register SN'),f('vendor','Vendor'),f('licence_type','Licence type','text',true),f('department','Department / asset owner / users'),f('purchase_date','Purchase / last renewal date','date'),f('expiry_date','Expiry / renewal date','date'),f('quantity_purchased','Quantity purchased','integer'),f('seat_count','Licence / seat count','integer'),f('quantity_in_use','Quantity in use','integer'),f('last_payment_date','Last payment date','date'),f('last_payment_amount','Last payment amount (GHS)','money'),f('notes','ICDD follow-up / notes','textarea')]},
 changes:{name:'Change Management',singular:'Change request',prefix:'CHG',description:'Risk assessment, independent approval, implementation and review.',statuses:['Draft','Submitted','Approved','Scheduled','In Progress','Implemented','Closed','Rejected'],initial:'Draft',fields:[f('change_type','Change type','select',true,['Standard','Normal','Emergency']),f('reason','Reason for change','textarea',true),f('impact','Business, security and service impact','textarea',true),f('implementation','Implementation plan','textarea',true),f('testing','Test plan and results','textarea',true),f('rollback','Rollback plan','textarea',true),f('planned_start','Planned start','date',true),f('planned_end','Planned end','date',true),f('outcome','Implementation outcome','textarea'),f('post_review','Post-implementation review','textarea'),f('evidence_ids','Supporting evidence','evidence')]},
 actions:{name:'Remediation Actions',singular:'Action',prefix:'ACT',description:'Assigned remediation, due dates, evidence and verified closure.',statuses:['Open','In Progress','Pending Review','Closed'],initial:'Open',fields:[f('expected_outcome','Expected outcome','textarea',true),f('progress','Progress notes','textarea'),f('completion','Completion and verification','textarea'),f('evidence_ids','Completion evidence','evidence')]},
};
export function fail(message:string,status=400):never{const e:any=new Error(message);e.status=status;throw e}
export function text(value:unknown,label:string,max=6000,required=false){if(typeof value!=='string'&&typeof value!=='number'&&value!=null)fail('Enter a valid '+label+'.');const s=String(value??'').trim();if(s.length>max||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(s))fail(label+' is too long or contains unsupported characters.');if(required&&!s)fail(label+' is required.');return s}
export function date(value:unknown,label:string,required=false){const s=text(value,label,10,required);if(s&&(!/^\d{4}-\d{2}-\d{2}$/.test(s)||!Number.isFinite(Date.parse(s+'T00:00:00Z'))||new Date(s+'T00:00:00Z').toISOString().slice(0,10)!==s))fail('Choose a valid '+label+'.');return s}
export function id(value:unknown,label:string,required=false):number|null{if(value==null||value===''){if(required)fail(label+' is required.');return null}const n=Number(value);if(!Number.isSafeInteger(n)||n<1)fail('Choose a valid '+label+'.');return n}
export function moduleName(value:string){if(!Object.hasOwn(workModules,value))fail('Module not found.',404);return value}
export function validatePlannedTests(input:unknown){
  if(input==null||input==='') return [];
  if(!Array.isArray(input)||input.length>150) fail('Schedule up to 150 tests per review.');
  const references=new Set<string>();
  return input.map(item=>{
    if(!item||typeof item!=='object'||Array.isArray(item)) fail('Enter a valid scheduled test.');
    const reference=text(item.reference,'Test reference',80,true);
    const key=reference.toLowerCase();
    if(references.has(key)) fail('Each test in a review needs a different reference.');
    references.add(key);
    const size=text(item.sample_size,'Suggested sample size',8);
    if(size&&!/^\d+$/.test(size)) fail('Suggested sample size must be a whole number.');
    return {reference,control_code:text(item.control_code,'Control code',100,true),
      title:text(item.title,'Test title',240,true),date:date(item.date,'scheduled test date',true),
      procedure:text(item.procedure,'Planned procedure',6000),sample_size:size};
  });
}

export function validateRecord(module:string,body:any){
 const definition=workModules[moduleName(module)];if(!body||typeof body!=='object'||Array.isArray(body))fail('Record could not be read.');
 const raw=body.details??{};if(typeof raw!=='object'||Array.isArray(raw))fail('Detail fields could not be read.');const details:Record<string,any>={};
 for(const field of definition.fields){
  if(field.type==='test_schedule'){details[field.key]=validatePlannedTests(raw[field.key]);continue}
  if(field.type==='evidence'){const ids=raw[field.key]??[];if(!Array.isArray(ids)||ids.length>100)fail('Select at most 100 evidence items.');details[field.key]=[...new Set(ids.map(x=>id(x,'evidence',true)))];continue}
  const s=text(raw[field.key],field.label,6000,field.required);if(s&&field.type==='date')date(s,field.label);
  if(s&&field.type==='select'&&!field.options?.includes(s))fail('Choose a valid '+field.label+'.');
  if(s&&['number','percentage','integer','money','rating','year'].includes(field.type||'')){
   if(!/^\d{1,12}(\.\d{1,2})?$/.test(s))fail(field.label+' must be a non-negative number.');
   const n=Number(s);if(['integer','rating','year'].includes(field.type!)&&!Number.isSafeInteger(n))fail(field.label+' must be a whole number.');
   if(field.type==='percentage'&&n>100)fail(field.label+' cannot exceed 100.');if(field.type==='rating'&&(n<1||n>5))fail(field.label+' must be between 1 and 5.');if(field.type==='year'&&(n<2000||n>2200))fail('Choose a valid plan year.');
  }
  details[field.key]=s;
 }
 for(const [a,b] of [['start_date','end_date'],['period_start','period_end'],['planned_start','planned_end']])if(details[a]&&details[b]&&details[b]<details[a])fail('End date must be on or after start date.');
 if(module==='licences'&&details.licence_type!=='Perpetual'&&!details.expiry_date)fail('Expiry date is required for a renewable licence.');
 const priority=text(body.priority||'Medium','priority',20,true);if(!['Low','Medium','High','Critical'].includes(priority))fail('Choose a valid priority.');
 const due=module==='licences'?details.expiry_date:module==='slas'?details.end_date:date(body.due_date,'due date',!['assets'].includes(module));
 return {title:text(body.title,'Title',240,true),description:text(body.description,'Description'),owner_id:id(body.owner_id,'owner',true),reviewer_id:id(body.reviewer_id,'reviewer'),priority,due_date:due||null,details,parent_id:id(body.parent_id,'related record'),asset_id:id(body.asset_id,'asset'),control_id:id(body.control_id,'control'),finding_id:id(body.finding_id,'finding')};
}
export function nextSteps(module:string,status:string){
 const flows:Record<string,Record<string,string[]>>={
  plans:{Draft:['Submitted'],Submitted:['Approved','Draft'],Approved:['In Progress','Draft'],'In Progress':['Completed']},
  changes:{Draft:['Submitted'],Submitted:['Approved','Rejected','Draft'],Rejected:['Draft'],Approved:['Scheduled','Draft'],Scheduled:['In Progress','Draft'],'In Progress':['Implemented'],Implemented:['Closed','In Progress']},
  reviews:{Planned:['In Progress'],'In Progress':['Pending Review'],'Pending Review':['Closed','In Progress'],Closed:['In Progress']},
  actions:{Open:['In Progress'],'In Progress':['Pending Review'],'Pending Review':['Closed','In Progress'],Closed:['Open']},
  risks:{Identified:['Assessing'],Assessing:['Treatment'],Treatment:['Monitoring'],Monitoring:['Closed','Treatment'],Closed:['Assessing']},
  slas:{Draft:['Active'],Active:['Under Review','Closed'],'Under Review':['Active','Closed']},
  assets:{'In Service':['Maintenance','Retired'],Maintenance:['In Service','Retired']},
  licences:{Active:['Pending renewal','Inactive','Retired','Cancelled'],'Pending renewal':['Active','Inactive','Cancelled'],Renewed:['Pending renewal','Inactive','Retired'],Inactive:['Active','Retired','Cancelled']},
 };return flows[module]?.[status]||[];
}
export function independentStep(module:string,to:string){return (['plans','changes'].includes(module)&&['Approved','Completed','Closed','Rejected'].includes(to))||(['reviews','actions','risks'].includes(module)&&['Closed','Monitoring'].includes(to))||module==='slas'&&to==='Active'}
export function riskScore(details:any,residual=false){const a=Number(details[residual?'residual_likelihood':'likelihood']),b=Number(details[residual?'residual_impact':'impact']);return a>=1&&a<=5&&b>=1&&b<=5?a*b:null}
export function temporaryPassword(){return 'Welcome@'+crypto.randomBytes(6).toString('base64url')+'@'}
export function minusCalendarMonths(value:string,months=2){const d=new Date(value+'T00:00:00Z'),day=d.getUTCDate(),start=new Date(Date.UTC(d.getUTCFullYear(),d.getUTCMonth()-months,1)),last=new Date(Date.UTC(start.getUTCFullYear(),start.getUTCMonth()+1,0)).getUTCDate();start.setUTCDate(Math.min(day,last));return start.toISOString().slice(0,10)}
export function renewalBucket(expiry:string,today:string){if(today<minusCalendarMonths(expiry,2))return null;const days=Math.round((Date.parse(expiry+'T00:00:00Z')-Date.parse(today+'T00:00:00Z'))/86400000);if(days<0)return 'overdue-'+Math.floor(-days/7);for(const n of [0,1,7,14,30])if(days<=n)return 'days-'+n;return 'two-months'}
export function csvCell(v:unknown){let s=String(v??'');if(/^[\s]*[=+@-]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'}
