'use strict';

const planMonths = Array.from({length:12}, (_,i) =>
  new Intl.DateTimeFormat('en-GB',{month:'long',timeZone:'UTC'}).format(Date.UTC(2000,i,1)));
const initialPlanYear = new URLSearchParams(location.search).get('year');
const schedule = {
  year: /^\d{4}$/.test(initialPlanYear || '') ? Number(initialPlanYear) : null,
  month:'all', dataset:'actual', records:[]
};

function annualUrl(){
  const query=new URLSearchParams({module:'annual-plan'});
  if(schedule.year) query.set('year',String(schedule.year));
  return '/?'+query;
}

function scheduleMonth(record){
  return record.due_date?.slice(0,4)===String(schedule.year) ? Number(record.due_date.slice(5,7)) : 0;
}

function scheduleLink(r){
  const attr=r.proposed ? 'data-action="plan-proposal" data-id="'+esc(r.reference)+'"' :
    'data-action="open-record" data-module="plans" data-id="'+esc(r.id)+'"';
  return '<button class="record-title" '+attr+'><small>'+esc(r.reference)+'</small><strong>'+esc(r.title)+'</strong></button>'+sample(r);
}

function annualRows(records){
  return table(['Review','Start date','Due date','Lead','Status','Tests','Hours'],records.map(r=>{
    const d=r.details;
    const lead=r.owner_name ? esc(r.owner_name) : esc(d.lead_role||'Unassigned')+'<small>Awaiting assignment</small>';
    return '<tr><td>'+scheduleLink(r)+'</td><td>'+fmt(d.start_date)+'</td><td>'+fmt(r.due_date)+'</td><td>'+lead+'</td><td>'+badge(r.status)+'</td><td>'+(d.planned_tests?.length||0)+'</td><td>'+esc(d.resource_hours||'—')+'</td></tr>';
  }));
}

function annualBody(){
  const reviews=schedule.records.filter(r=>r.details.plan_type==='Scheduled review');
  const programmes=schedule.records.filter(r=>r.details.plan_type!=='Scheduled review');
  const counts=Array(13).fill(0);
  reviews.forEach(r=>{counts[scheduleMonth(r)]++});
  const selected=schedule.month==='all' ? reviews : reviews.filter(r=>scheduleMonth(r)===Number(schedule.month));
  const groupTitle=schedule.month==='all'?'Scheduled reviews':Number(schedule.month)===0?'Due outside the plan year':planMonths[Number(schedule.month)-1]+' reviews';
  const monthButton=(key,label,count)=>'<button type="button" class="month-choice" data-plan-month="'+key+'" aria-pressed="'+(schedule.month===String(key))+'"><span>'+label+'</span><strong>'+count+'</strong></button>';
  const monthGrid=Array.from({length:4},(_,q)=>'<div class="plan-quarter"><h4>'+'Quarter '+(q+1)+'</h4>'+planMonths.slice(q*3,q*3+3).map((name,i)=>monthButton(q*3+i+1,name,counts[q*3+i+1])).join('')+'</div>').join('');
  const hourTotal=reviews.reduce((sum,r)=>sum+Number(r.details.resource_hours||0),0);
  return stats([['Scheduled reviews',reviews.length,'Across the selected year'],['Planned tests',reviews.reduce((sum,r)=>sum+(r.details.planned_tests?.length||0),0),'Linked to scheduled reviews'],['Planned hours',Number(hourTotal.toFixed(2)),'Estimated review time'],['Completed reviews',reviews.filter(r=>r.status==='Completed').length,'Through the approval workflow']])+
    '<section class="panel plan-calendar"><div class="panel-heading"><h3>Review calendar</h3><button type="button" class="button secondary" data-plan-month="all" aria-pressed="'+(schedule.month==='all')+'">Full year</button></div><div class="quarter-grid">'+monthGrid+'</div>'+(counts[0]?monthButton(0,'Outside the year',counts[0]):'')+'</section>'+
    '<section class="panel flush plan-list"><div class="panel-heading"><h3>'+groupTitle+'</h3><span>'+selected.length+' '+(selected.length===1?'review':'reviews')+'</span></div>'+(selected.length?annualRows(selected):'<p class="plan-empty">No reviews are scheduled for this selection.</p>')+'</section>'+
    (programmes.length?'<section class="panel flush plan-list"><div class="panel-heading"><h3>Programmes and other plans</h3></div>'+table(['Plan','Owner','Status','Due date'],programmes.map(r=>'<tr><td>'+scheduleLink(r)+'</td><td>'+esc(r.owner_name||'Unassigned')+'</td><td>'+badge(r.status)+'</td><td>'+fmt(r.due_date)+'</td></tr>'))+'</section>':'');
}

async function annualPage(){
  const query=new URLSearchParams({dataset:schedule.dataset});
  if(schedule.year) query.set('year',String(schedule.year));
  const seq=state.sequence;
  const data=await api('/api/commercial/annual-plan?'+query);
  if(seq!==state.sequence) return '';
  schedule.year=data.year;
  schedule.records=data.records;
  history.replaceState(null,'',annualUrl());
  const sources=[['actual','Work plan'],['all','Work plan and samples'],['sample','Sample records only']];
  return '<form id="annualYearForm" class="toolbar annual-toolbar"><label class="field"><span>Plan year</span>'+input('year',schedule.year,'number',true,'min="2000" max="2200"')+'</label><button class="button secondary" type="submit">View year</button><label class="field"><span>Data source</span><select id="annualSource">'+sources.map(([v,label])=>'<option value="'+v+'" '+(v===schedule.dataset?'selected':'')+'>'+label+'</option>').join('')+'</select></label><div class="toolbar-actions">'+(has('reports.read')?button('Export annual plan','annual-export'):'')+(state.boot.can_write&&schedule.dataset!=='sample'?button('＋ Schedule review','schedule-review','','primary'):'')+'</div></form><div id="annualBody">'+annualBody()+'</div>';
}

function bindAnnual(root){
  root.querySelector('#annualYearForm')?.addEventListener('submit',e=>{
    e.preventDefault();schedule.year=Number(new FormData(e.target).get('year'));schedule.month='all';go('annual-plan',true);
  });
  root.querySelector('#annualSource')?.addEventListener('change',e=>{
    schedule.dataset=e.target.value;schedule.month='all';go('annual-plan',true);
  });
  root.querySelectorAll('[data-plan-month]').forEach(b=>b.onclick=()=>{
    schedule.month=b.dataset.planMonth;
    const area=$('#annualBody');area.innerHTML=annualBody();bind(area);
    area.querySelector('[data-plan-month="'+schedule.month+'"]')?.focus();
  });
}

function scheduledTestTable(tests){
  if(!tests?.length) return '<p class="muted">No tests scheduled.</p>';
  return table(['Test / control','Planned date','Suggested sample','Planned procedure'],tests.map(t=>
    '<tr><td><small>'+esc(t.reference)+' · '+esc(t.control_code)+'</small><strong>'+esc(t.title)+'</strong></td><td>'+fmt(t.date)+'</td><td>'+esc(t.sample_size||'—')+'</td><td>'+esc(t.procedure||'—')+'</td></tr>'));
}

function showProposal(reference){
  const r=schedule.records.find(x=>x.proposed&&x.reference===reference);
  if(!r) return;
  const d=r.details;
  const facts=[['Start date',fmt(d.start_date)],['Due date',fmt(r.due_date)],['Suggested lead',d.lead_role||'Unassigned'],['Priority',r.priority],['Planned hours',d.resource_hours],['Scope',d.scope]];
  const canAssign=state.boot.can_write&&state.user.role!=='control_officer';
  openDialog(r.reference+' · '+r.title,'<div class="detail-heading">'+badge('Proposed')+'<p>'+esc(d.notes||'Select an accountable owner before submitting this review for approval.')+'</p></div><dl class="detail-fields">'+facts.map(([label,value])=>'<div><dt>'+label+'</dt><dd>'+esc(value)+'</dd></div>').join('')+'</dl><h3>Scheduled tests</h3>'+scheduledTestTable(d.planned_tests)+(canAssign?'<div class="button-row">'+button('Assign review','assign-proposal',r.reference,'primary')+'</div>':''),true);
}

function testScheduleEditor(tests){
  return '<section class="schedule-editor field wide"><h3>Scheduled tests</h3><div class="schedule-tests">'+(tests||[]).map(testEditorRow).join('')+'</div><button type="button" class="button secondary add-test-row">Add planned test</button></section>';
}

function testEditorRow(test={}){
  const formField=(label,key,type='text',required=false,limit=240)=>field(label,input('pt_'+key,test[key]??'',type,required,type==='number'?'min="0" max="99999999" step="1"':'maxlength="'+limit+'"'));
  return '<details class="planned-test"><summary>'+esc([test.reference,test.title].filter(Boolean).join(' · ')||'New planned test')+'</summary><div class="form-grid">'+
    formField('Test reference *','reference','text',true,80)+formField('Control code *','control_code','text',true,100)+formField('Test title *','title','text',true)+formField('Planned test date *','date','date',true)+formField('Suggested sample size','sample_size','number')+field('Planned procedure','<textarea name="pt_procedure" rows="2" maxlength="6000">'+esc(test.procedure||'')+'</textarea>',true)+'</div><button type="button" class="text-button remove-test-row">Remove test</button></details>';
}

function bindTestEditor(form){
  const editor=form.querySelector('.schedule-editor');
  if(!editor) return;
  editor.addEventListener('click',e=>{
    if(e.target.closest('.add-test-row')){
      const holder=editor.querySelector('.schedule-tests');
      holder.insertAdjacentHTML('beforeend',testEditorRow());
      const row=holder.lastElementChild;row.open=true;row.querySelector('input').focus();
    }
    if(e.target.closest('.remove-test-row')) e.target.closest('details').remove();
  });
  form.addEventListener('invalid',e=>{const row=e.target.closest('.planned-test');if(row) row.open=true;},true);
}

function readPlannedTests(form){
  return [...form.querySelectorAll('.planned-test')].map(row=>Object.fromEntries(
    [...row.querySelectorAll('[name^="pt_"]')].map(input=>[input.name.slice(3),input.value])
  ));
}
