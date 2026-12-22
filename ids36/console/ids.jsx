import React,{useState,useEffect} from 'react';
import {Radar,ShieldCheck,TriangleAlert} from 'lucide-react';
import './ids.css';
const level=r=>r.test?'Test':({1:'High',2:'Medium',3:'Low'})[r.severity]||'Other';
const addr=(ip,p)=>ip.includes(':')?'['+ip+']'+(p?':'+p:''):ip+(p?':'+p:'');
const when=t=>new Date(t).toLocaleString();
export function IDS({session,Modal,exit,now}){
 const [d,set]=useState(null),[err,warn]=useState(''),[q,search]=useState(''),[filter,pick]=useState('All'),[row,select]=useState(null);
 useEffect(()=>{
 let ended=false,busy=false;
 async function fetchRows(){
  if(busy)return;busy=true;
  const ctrl=new AbortController(),timer=setTimeout(()=>ctrl.abort(),9000);
  try{
   const r=await fetch('/ids',{headers:{Authorization:'Bearer '+session.ticket},cache:'no-store',redirect:'error',signal:ctrl.signal});
   if(ended)return;
   if(r.status===401)return exit('Sign in again.');
   if(!r.ok)throw Error();
   const data=await r.json();if(!ended){set(data);warn('')}
  }catch{if(!ended)warn('Unable to read IDS events. Check the console service.')}
  finally{clearTimeout(timer);busy=false}
 }
 fetchRows();const id=setInterval(fetchRows,5000);return ()=>{ended=true;clearInterval(id)}
 },[now]);
 if(err)return <div className="warning">{err}</div>;
 if(!d)return <p>Reading sensor…</p>;
 const h=d.health,s=h.stats||{},alerts=d.rows.filter(r=>!r.test);
 const list=d.rows.filter(r=>(filter==='All'||level(r)===filter)&&[r.signature,r.sid,r.src,r.dst,r.source,r.destination,r.proto,r.category].join(' ').toLowerCase().includes(q.trim().toLowerCase()));
 return <div className="ids36">
 <section className="panel">
 <div className="head"><h2><Radar size={20}/> Suricata · ng-stu-host</h2><strong style={{color:d.live?'#47ddbc':'#ffba63'}}>{d.live?'Receiving statistics':'Statistics unavailable or stale'}</strong></div>
 <p>{s.at?'Last sensor update '+when(s.at*1000):'Waiting for EVE statistics'}{h.skipped?' · Skipped records '+h.skipped:''}{h.error?' · '+h.error:''}</p>
 <div className="metrics36">{[['Captured',s.packets],['Decoded',s.decoded],['Kernel drops',s.drops],['Capture errors',s.errors]].map(([k,v])=><div key={k}><span>{k}</span><b>{v?.toLocaleString()??'—'}</b></div>)}</div>
 </section>
 <section className="panel records">
 <div className="head"><h2>Detection history</h2><div className="row"><input aria-label="Search detection history" placeholder="Signature, device, IP or SID" value={q} onChange={e=>search(e.target.value)}/><select aria-label="Severity" value={filter} onChange={e=>pick(e.target.value)}>{['All','High','Medium','Low','Other','Test'].map(x=><option key={x}>{x}</option>)}</select></div></div>
 <p>Latest {d.rows.length} records · {alerts.length} alerts · {d.rows.length-alerts.length} tests</p>
 {!list.length?<div className="empty36"><ShieldCheck size={32}/><h2>{d.rows.length?'No matches':'No alerts recorded'}</h2><p>{d.rows.length?'Change the search or severity filter.':'Alerts appear when traffic matches a detection rule.'}</p></div>:
 <div className="tablewrap"><table><thead><tr>{['Observed','Severity','Signature','Source','Destination','Protocol'].map(x=><th key={x}>{x}</th>)}</tr></thead><tbody>
 {list.map(r=><tr key={r.key} onClick={()=>select(r)}><td>{when(r.at)}</td><td><span className="badge" style={{'--tone':({High:'#ff8194',Medium:'#ffc26a',Low:'#7caeff',Test:'#49dfc1'})[level(r)]||'#bbc2d8'}}>{level(r)}</span></td><td><button className="sig36" onClick={()=>select(r)}>{r.signature}</button></td><td>{r.source||r.src}</td><td>{r.destination||r.dst}</td><td>{r.proto}</td></tr>)}
 </tbody></table></div>}</section>
 {row&&<Modal label="Detection details" close={()=>select(null)}><div className="editor"><h3>{row.signature}</h3><dl>
 {Object.entries({'Time':when(row.at),'Severity':level(row),'Rule ID':row.sid,'Source':addr(row.src,row.sport),'Destination':addr(row.dst,row.dport),'Protocol':row.proto,'Interface':row.interface,'Category':row.category,'Sensor action':row.action,'Current IP matches':[row.source,row.destination].filter(Boolean).join(' / ')}).map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v||'—'}</dd></div>)}</dl><p>{row.test?'Controlled lab event. Exclude from risk scoring.':'Review the evidence before taking action. Device names reflect current inventory.'}</p></div></Modal>}
 </div>
}
