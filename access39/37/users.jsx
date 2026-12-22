import React,{useState,useEffect} from 'react';
import {UserPlus,UsersRound,KeyRound,History,ShieldCheck} from 'lucide-react';

const roles=['STAFF','STUDENT','GUEST'];
const labels={create:'Add network user',edit:'Edit network user',reset:'Reset password',history:'Login history'};
const time=v=>v?new Date(v).toLocaleString():'—';

export function UsersPage({session,exit,now,Modal,events,refresh}){
  const [data,setData]=useState(null), [notice,notify]=useState(''), [error,fail]=useState('');
  const [dialog,open]=useState(null),[busy,saving]=useState(false),[message,report]=useState('');
  const [search,filter]=useState(''),[role,choose]=useState('All roles'),[reload,bump]=useState(0);
  async function request(body,signal){
    const res=await fetch('/users',{method:body?'POST':'GET',signal,redirect:'error',cache:'no-store',
      headers:{Authorization:'Bearer '+session.ticket,'Content-Type':'application/json'},
      body:body?JSON.stringify(body):undefined});
    if(res.status===401){exit('Session expired. Sign in again.');throw Error('Session expired.');}
    const obj=await res.json();
    if(!res.ok)throw Error(obj.message||'Unable to access the user directory. Check the console and PostgreSQL.');
    return obj;
  }
  useEffect(()=>{
    const ctrl=new AbortController();
    const timer=setTimeout(()=>ctrl.abort(),10000);
    let active=true;
    request(null,ctrl.signal).then(x=>{if(active){setData(x);fail('')}})
      .catch(e=>{if(active)fail(e.message)}).finally(()=>clearTimeout(timer));
    return ()=>{active=false;clearTimeout(timer);ctrl.abort()};
  },[now,reload]);
  const users=data?.users||[], devices=data?.devices||[];
  const linked=u=>devices.find(d=>d.id===u.device_id);
  const valid=(d,r)=>d?.status==='APPROVED'&&d.role===r;
  function show(action,user={}){
    notify('');report('');open({action,user,role:user.role||'GUEST',device:user.device_id||''});
  }
  const {action,user:u={},role:selected,device}=dialog||{};
  const recent=users.find(x=>x.username===u.username)?.history||[];
  const upstream=events?.filter(e=>e.username===u.username);
  async function save(e){
    e.preventDefault();
    if(busy)return;
    const f=new FormData(e.currentTarget);
    const body={action,username:u.username||'ngm_'+f.get('suffix')};
    if(action!=='create')body.revision=u.revision;
    if(action!=='reset')Object.assign(body,{display_name:f.get('display_name'),role:selected,
        enabled:f.get('status')==='enabled',device_id:device?Number(device):null});
    if(action!=='edit'){
      if(f.get('password')!==f.get('confirm')){report('Passwords do not match.');return;}
      body.password=f.get('password');
    }
    saving(true);report('');
    const ctrl=new AbortController(), timer=setTimeout(()=>ctrl.abort(),12000);
    try{
      const result=await request(body,ctrl.signal);
      open(null);notify(result.username+' · '+({create:'Account created',edit:'Changes saved',reset:'Password reset'})[action]);
      bump(v=>v+1);refresh();
    }catch(err){report(err.name==='AbortError'?'Request timed out. Refresh the directory before retrying.':err.message)}
    finally{clearTimeout(timer);saving(false);}
  }
  const shown=users.filter(x=>(role==='All roles'||role===x.role)&&
    [x.username,x.display_name,linked(x)?.name].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
  return <>
    {notice&&<div className="confirmation" role="status"><ShieldCheck size={18}/>{notice}</div>}
    {error&&<div className="warning" role="alert">{error} Refresh to reload the directory.</div>}
    <section className="panel records directory">
      <div className="head">
        <div><h2>Network users</h2><p>{data?users.length+' accounts · '+users.filter(x=>x.enabled).length+' enabled':'Loading directory…'}</p></div>
        <div className="row">
          <input type="search" aria-label="Search users" placeholder="Search name or device" value={search} onChange={e=>filter(e.target.value)} className="search"/>
          <div className="select"><select value={role} aria-label="Filter role" onChange={e=>choose(e.target.value)}>
            {['All roles',...roles].map(r=><option key={r}>{r}</option>)}</select></div>
          <button className="btn mint" disabled={!data||!!error} onClick={()=>show('create')}><UserPlus size={17}/>Add user</button>
        </div>
      </div>
      {!!data&&!error&&(shown.length?<div className="tablewrap"><table>
        <thead><tr>{['Name','Username','Role','Linked device','Account','Last lab login attempt','Manage'].map(t=><th key={t}>{t}</th>)}</tr></thead>
        <tbody>{shown.map(x=>{
          const dev=linked(x), last=x.history[0];
          return <tr key={x.username}><td>{x.display_name}</td><td>{x.username}</td><td>{x.role}</td>
            <td>{dev?.name||'Unassigned'}{dev&&!valid(dev,x.role)&&<span className="ngBad"> · Review link</span>}</td>
            <td><span className="badge" style={{'--tone':x.enabled?'var(--green)':'#ffbb65'}}><i/>{x.enabled?'Enabled':'Disabled'}</span></td>
            <td>{last?<span className={last.ok?'ngOk':'ngBad'}>{last.ok?'Accepted':'Rejected'} · {time(last.at)}</span>:'—'}</td>
            <td><div className="row"><button className="editlink" onClick={()=>show('edit',x)}>Edit</button>
              <button className="btn" onClick={()=>show('reset',x)}><KeyRound size={15}/>Reset</button>
              <button className="btn" onClick={()=>show('history',x)}><History size={15}/>History</button></div></td></tr>
        })}</tbody></table></div>:<div className="ngEmpty"><UsersRound size={34}/><h2>{users.length?'No matches':'No managed users yet'}</h2>
          <p>{users.length?'Change the search or role filter.':'Use Add user to register your first lab account. Existing RADIUS accounts stay separate.'}</p></div>)}
    </section>
    <section className="panel ngInfo"><ShieldCheck size={22}/><div><h2>Network login portal</h2>
      <p>Enable the account and link an approved device with the same role. Open the login portal from Sessions to test access.</p></div></section>
    {dialog&&<Modal label={labels[action]} wide pinned={busy} close={()=>open(null)}>
      {action==='history'?<div className="ngHistory"><h3>{u.display_name} · {u.username}</h3>
        <h4>Last 10 lab attempts</h4>{recent.length?recent.map((x,i)=><p key={i}>{time(x.at)} <strong className={x.ok?'ngOk':'ngBad'}>{x.ok?'Accepted':'Rejected'}</strong></p>):<p>No recorded lab attempts.</p>}
        <h4>Recent events from the main API</h4>{upstream?.length?upstream.map((x,i)=><p key={i}>{time(x.event_time||x.timestamp)} <strong>{x.result||x.status}</strong></p>):<p>{upstream?'No matches in the current API response.':'Authentication data unavailable.'}</p>}</div>:
        <form className="editor ngForm" onSubmit={save} autoComplete="off">
          {u.username&&<div className="identity"><UsersRound size={20}/><strong>{u.username}</strong></div>}
          {action==='create'&&<label>Username · starts with ngm_<div className="ngPrefix"><span>ngm_</span><input name="suffix" required maxLength={24} pattern="[a-z][a-z0-9_]{1,23}" placeholder="example" autoComplete="off"/></div></label>}
          {action!=='reset'&&<>
            <label>Display name<input name="display_name" required maxLength={80} defaultValue={u.display_name||''}/></label>
            <div className="formgrid"><label>Network role<select value={selected} onChange={e=>open({...dialog,role:e.target.value,device:''})}>{roles.map(x=><option key={x}>{x}</option>)}</select></label>
            <label>Account<select name="status" defaultValue={u.enabled?'enabled':'disabled'}><option value="disabled">Disabled</option><option value="enabled">Enabled</option></select></label></div>
            <label>Linked device · optional<select value={device} onChange={e=>open({...dialog,device:e.target.value})}>
              <option value="">Unassigned</option>{devices.filter(x=>valid(x,selected)||x.id===Number(device)).map(d=><option key={d.id} value={d.id}>{d.name} · {d.ip}{valid(d,selected)?'':' · Review link'}</option>)}</select></label>
            <p>Changing the role clears the previous link. Only approved devices with the same role can be assigned.</p>
          </>}
          {action!=='edit'&&<><label>New password<input name="password" type="password" autoComplete="new-password" minLength={8} maxLength={72} required/></label>
            <p>For this local lab, use 8–72 printable ASCII characters with no leading or trailing spaces.</p>
            <label>Confirm password<input name="confirm" type="password" autoComplete="new-password" minLength={8} maxLength={72} required/></label></>}
          {message&&<div className="warning" role="alert">{message}</div>}
          <div className="row end"><button className="btn" type="button" disabled={busy} onClick={()=>open(null)}>Cancel</button>
            <button className="btn mint" type="submit" disabled={busy}>{busy?'Saving…':action==='edit'?'Save changes':action==='create'?'Create user':'Reset password'}</button></div>
        </form>}
    </Modal>}
  </>;
}
