import type {Pool} from 'pg';
import ExcelJS from 'exceljs';
import {fail} from './commercial-domain';

export function planYear(input:unknown){
  if(input==null||input==='') return null;
  if(!/^\d{4}$/.test(String(input))||Number(input)<2000||Number(input)>2200) fail('Choose a year from 2000 to 2200.');
  return Number(input);
}

type Access={orgId:number;id:number;role:string};
export async function annualPlan(pool:Pool,user:Access,yearInput:unknown,sourceInput:unknown){
  const requested=planYear(yearInput);
  const source=sourceInput??'actual';
  if(!['actual','all','sample'].includes(String(source))) fail('Choose a valid data source.');
  const officer=user.role==='control_officer';
  const includeSamples=source!=='actual',includeWork=source!=='sample';
  const sql=`
    WITH entries AS (
      SELECT r.id, r.reference, r.title, r.priority, r.status, r.due_date,
             r.details, u.name AS owner_name, v.name AS reviewer_name, r.is_sample,
             false AS proposed,
             coalesce(nullif(r.details->>'year',''),to_char(r.due_date,'YYYY')) AS plan_year
        FROM ecm_records r
        LEFT JOIN users u ON u.id=r.owner_id
        LEFT JOIN users v ON v.id=r.reviewer_id
       WHERE r.organization_id=$1 AND r.module='plans' AND r.archived_at IS NULL
         AND (NOT $2::boolean OR r.owner_id=$3)
         AND ((r.is_sample AND $4::boolean) OR (NOT r.is_sample AND $5::boolean))
      UNION ALL
      SELECT NULL::bigint, reference, title, priority, 'Proposed', due_date, details,
             NULL::text, NULL::text, false, true, details->>'year'
        FROM ecm_plan_proposals
       WHERE organization_id=$1 AND adopted_plan_id IS NULL AND NOT $2::boolean AND $5::boolean
    ), years AS (
      SELECT DISTINCT plan_year::int AS year FROM entries WHERE plan_year ~ '^[0-9]{4}$'
    ), selected AS (
      SELECT coalesce($6::int,
        (SELECT min(year) FROM years WHERE year >= extract(year from current_date)),
        (SELECT max(year) FROM years), extract(year from current_date)::int) AS year
    )
    SELECT s.year, e.id, e.reference, e.title, e.priority, e.status,
           to_char(e.due_date,'YYYY-MM-DD') AS due_date, e.details, e.owner_name,
           e.reviewer_name, e.is_sample, e.proposed
      FROM selected s LEFT JOIN entries e ON e.plan_year=s.year::text
     ORDER BY e.due_date NULLS LAST, e.reference`;
  const result=await pool.query(sql,[user.orgId,officer,user.id,includeSamples,includeWork,requested]);
  const year=Number(result.rows[0].year);
  const records=result.rows.filter(r=>r.reference).map(({year:_year,...r})=>r);
  return {year,records};
}

export function annualPlanWorkbook(plan:Awaited<ReturnType<typeof annualPlan>>){
  const book=new ExcelJS.Workbook();
  const reviews=book.addWorksheet('Annual review plan');
  const tests=book.addWorksheet('Scheduled tests');
  const programmes=book.addWorksheet('Programmes and other plans');
  const headings=['Reference','Review or programme','Source','Status','Priority','Start date','Due date','Suggested lead','Accountable owner','Independent reviewer','Planned hours','Scheduled tests','Scope','Objectives'];
  for(const sheet of [reviews,programmes]) sheet.addRow(headings);
  tests.addRow(['Plan reference','Review','Test reference','Control code','Test title','Scheduled date','Suggested sample size','Planned procedure']);
  for(const r of plan.records){
    const d=r.details, scheduled=d.planned_tests||[];
    const sheet=d.plan_type==='Scheduled review'?reviews:programmes;
    sheet.addRow([r.reference,r.title,r.is_sample?'Sample':r.proposed?'Proposal':'Register',r.status,r.priority,d.start_date,r.due_date,d.lead_role,r.owner_name,r.reviewer_name,d.resource_hours===''||d.resource_hours==null?null:Number(d.resource_hours),scheduled.length,d.scope,d.objectives]);
    for(const t of scheduled) tests.addRow([r.reference,r.title,t.reference,t.control_code,t.title,t.date,t.sample_size===''||t.sample_size==null?null:Number(t.sample_size),t.procedure]);
  }
  for(const sheet of book.worksheets){
    sheet.views=[{state:'frozen',ySplit:1}];
    sheet.autoFilter={from:{row:1,column:1},to:{row:1,column:sheet.columnCount}};
    const widths=sheet===tests?[20,42,21,17,42,18,22,88]:[20,44,15,16,12,16,16,25,24,24,16,18,58,58];
    sheet.columns.forEach((col,i)=>{col.width=widths[i];col.alignment={vertical:'top',wrapText:true};});
    sheet.getRow(1).height=32;
    sheet.getRow(1).font={bold:true,color:{argb:'FFFFFFFF'}};
    sheet.getRow(1).fill={type:'pattern',pattern:'solid',fgColor:{argb:'FF24483C'}};
  }
  return book;
}
