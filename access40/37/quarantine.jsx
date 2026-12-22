import React,{useState,useEffect,useRef} from "react";
import {ShieldBan, ShieldCheck, LockOpen, RefreshCw} from "lucide-react";
import "./quarantine.css";

export function Quarantine({session,Modal,exit}){
 const [rows,setRows]=useState(null),[item,select]=useState(null),[reason,type]=useState('');
 const [busy,save]=useState(false),[error,fail]=useState(''),[message,say]=useState('');
 const [extra,other]=useState([]);
 const seq=useRef(0);
 async function api(body){
  const r=await fetch('/quarantine',{method:body?'POST':'GET',cache:'no-store',redirect:'error',
   headers:{Authorization:'Bearer '+session.ticket,'Content-Type':'application/json'},
   body:body?JSON.stringify(body):undefined});
  if(r.status===401){exit('Session ended. Sign in again.');throw Error('Sign in again.')}
  const data=await r.json();
  if(!r.ok)throw Error(data.message||'State unavailable. Please refresh.');
  return data;
 }
 async function load(){
  const id=++seq.current;
  try{const data=await api();if(id===seq.current){setRows(data.rows);other(data.extra||[]);fail('')}}
  catch(e){if(id===seq.current){setRows(null);fail(e.message)}}
 }
 useEffect(()=>{
  if(item)return;
  load();const id=setInterval(load,6000);
  return ()=>{clearInterval(id);++seq.current};
 },[item]);
 async function confirm(){
  if(busy)return;
  save(true);say('');
  try{
   const data=await api({zone:item.zone,action:item.blocked?'release':'isolate',reason:reason.trim(),version:item.version});
   say(data.message);
  }catch(e){say('Action unconfirmed. '+e.message)}
  finally{setRows(null);save(false);select(null)}
 }
 const n=rows?.filter(r=>r.blocked).length;
 return <div className="q34">
 <section className="panel ngScope"><div className="qhead"><h2>Lab isolation</h2>
 <button className="btn" onClick={load}><RefreshCw size={15}/> Check firewall</button></div>
 <p>Quarantine controls the four lab links. Each action isolates the whole link. Other inventory records are read-only. The device keeps its inventory approval. Quarantine persists across reboots until you release the device.</p></section>
 {message&&<p role="status">{message}</p>}
 {error?<div className="warning" role="alert">{error}</div>:!rows?<p>Reading firewall…</p>:<>
 <div className="qhead"><h2>Virtual endpoints</h2><span>{n} of {rows.length} quarantined</span></div>
 <div className="qgrid">{rows.map(r=><section className={'panel qcell'+(r.blocked?' isolated':'')} key={r.zone}>
 <div className="qhead"><span className="qzone">{r.zone}</span><strong>{r.blocked?<ShieldBan size={16}/>:<ShieldCheck size={16}/>}{r.blocked?'Quarantined':'Normal policy'}</strong></div>
 <h2>{r.name||r.link}</h2><p>{r.ip} · {r.link}</p><p>Inventory MAC · {r.mac||'No unique inventory record'}</p>
 <div className="qhead qbottom"><span>{r.blocked?r.packets+' packets blocked':'Policy checks apply'}</span>
 <button className={'btn '+(r.blocked?'mint':'ngStop')} onClick={()=>{type('');select(r)}}>
 {r.blocked?<LockOpen size={16}/>:<ShieldBan size={16}/>}{r.blocked?'Release':'Quarantine device'}</button></div>
 </section>)}</div>
 <section className="panel ngScope"><h2>Other inventory devices · {extra.length}</h2>
 <p>These addresses have no dedicated lab link or match multiple records. Quarantine is unavailable.</p>
 {extra.map(x=><p key={x.id}>{x.name||'Device #'+x.id} · {x.ip} · {x.mac} · Read only</p>)}</section></>}
 {item&&<Modal label={item.blocked?'Release device?':'Quarantine device?'} pinned={busy} close={()=>select(null)}>
 <div className="editor">
 <h3>{item.name||item.zone} · {item.ip}</h3>
 <p>{item.blocked?'Restore normal policy. Previous access grants will be cleared.':'Block all IP traffic on '+item.link+', including sign-in. Existing access will be interrupted.'}</p>
 <label>Reason for audit log<textarea value={reason} rows={3} maxLength={200} onChange={e=>type(e.target.value)} placeholder="Enter at least five characters"/></label>
 <div className="row end"><button className="btn" disabled={busy} onClick={()=>select(null)}>Cancel</button>
 <button className={'btn '+(item.blocked?'mint':'ngStop')} disabled={busy||reason.trim().length<5||/[\p{Cc}\p{Cf}]/u.test(reason)} onClick={confirm}>
 {busy?'Verifying…':item.blocked?'Confirm release':'Confirm quarantine'}</button></div>
 </div></Modal>}
 </div>
}
