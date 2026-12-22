import React,{useEffect,useState,useRef} from 'react';
import {Radio,Clock3,ShieldOff} from 'lucide-react';

const date=x=>new Date(x).toLocaleString();
export function Sessions({session,exit,Modal}){
 const [rows,set]=useState(null),[msg,say]=useState(''),[error,warn]=useState(''),
 [item,select]=useState(null),[busy,save]=useState(false),[tick,reload]=useState(0);
 const lock=useRef(false);
 async function call(body){
   const ctrl=new AbortController(),timer=setTimeout(()=>ctrl.abort(),7000);
   try{
    const r=await fetch('/access-sessions',{method:body?'POST':'GET',cache:'no-store',redirect:'error',
      headers:{Authorization:'Bearer '+session.ticket,'Content-Type':'application/json'},
      signal:ctrl.signal,body:body?JSON.stringify(body):undefined});
    if(r.status===401){exit('Sign in again.');throw Error('Session expired.')}
    const data=await r.json();
    if(!r.ok)throw Error(data.message||'Session service unavailable.');
    return data;
   }finally{clearTimeout(timer)}
 }
 useEffect(()=>{
    let mounted=true;
    async function read(){
      if(lock.current||document.hidden)return;
      lock.current=true;
      try{const result=await call();if(mounted){set(result.rows);warn('')}}
      catch(e){if(mounted){warn(e.message);set(null)}}
      finally{lock.current=false}
    }
    read(); const timer=setInterval(read,1500);
    return ()=>{mounted=false;clearInterval(timer)};
 },[tick]);
 async function end(){
    if(busy)return;
    save(true);
    try{await call({id:item.id});say('Stop requested for session #'+item.id+'. Check the status below.')}
    catch(e){say(e.message)}
    finally{save(false);select(null);reload(x=>x+1)}
 }
 const live=rows?.filter(x=>!x.ended&&x.left>0)||[];
 const history=rows?.filter(x=>x.ended||!x.left)||[];
 function table(list,current){
  return <section className="panel records ngSessions"><div className="head">
    <h2>{current?<Radio size={18}/>:<Clock3 size={18}/>}{current?'Current sessions':'Session history'}</h2>
    <span>{list.length} {list.length===1?'record':'records'}</span></div>
    {!list.length?<p>{current?'No active sessions.':'No previous sessions recorded.'}</p>:
    <div className="tablewrap"><table><thead><tr>
      {['ID','User','Device','IP address','Role','Started',current?'Remaining':'Ended','Status',current?'Action':'Requested by'].map(x=><th key={x}>{x}</th>)}
    </tr></thead><tbody>{list.map(x=><tr key={x.id}>
      <td>#{x.id}</td><td>{x.username}</td><td>{x.device}</td><td>{x.ip}</td><td>{x.role}</td>
      <td>{date(x.started)}</td><td>{current?x.left+'s':x.ended?date(x.ended):'Unconfirmed'}</td>
      <td><span className="badge" style={{'--tone':x.status==='Active'?'var(--green)':x.status==='Unverified'||x.status==='Stopping'?'#ffc06a':'#b1bfd6'}}>{x.status}</span></td>
      <td>{current?<button className="btn ngStop" disabled={!!x.actor} onClick={()=>select(x)}>End session</button>:x.actor||'—'}</td>
    </tr>)}</tbody></table></div>}
  </section>
 }
 return <>
 <section className="panel ngScope"><h2>Network access · Staff, student and guest</h2>
 <p>Showing the latest 100 managed sessions. Each virtual device supports one active session at a time.</p>
 <a className="btn" href="http://127.0.0.1:8787/" target="_blank" rel="noopener noreferrer">Open login portal ↗</a><p>Unverified means the worker could not confirm access. Check the firewall before assuming the session has ended.</p></section>
 {msg&&<p role="status">{msg}</p>}
 {error?<div role="alert" className="warning">{error}</div>:rows?<>{table(live,true)}{table(history,false)}</>:<p>Checking sessions…</p>}
 {item&&<Modal label="End network session?" pinned={busy} close={()=>select(null)}>
  <p>Remove {item.role} access for {item.username} on {item.device} ({item.ip}). The account stays enabled.</p>
  <div className="row"><button className="btn" disabled={busy} onClick={()=>select(null)}>Cancel</button>
  <button className="btn ngStop" disabled={busy} onClick={end}><ShieldOff size={16}/>Confirm stop</button></div>
 </Modal>}</>
}
