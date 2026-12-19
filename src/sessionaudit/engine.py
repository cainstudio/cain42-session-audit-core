from __future__ import annotations
import hashlib, json, time, uuid
def _h(o): return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':')).encode()).hexdigest()
class SessionAudit:
    def __init__(self): self.sessions={}
    def start(self, agent:str, metadata=None):
        sid='sess_'+uuid.uuid4().hex[:12]
        self.sessions[sid]={'session_id':sid,'agent':agent,'metadata':metadata or {},'events':[],'prev':'0'*64,'status':'active'}
        return sid
    def event(self, session_id:str, kind:str, data=None):
        s=self.sessions[session_id]
        e={'ts':time.time(),'kind':kind,'data':data or {},'prev':s['prev']}
        e['hash']=_h(e); s['events'].append(e); s['prev']=e['hash']; return e
    def close(self, session_id:str):
        self.sessions[session_id]['status']='closed'
    def verify(self, session_id:str):
        s=self.sessions[session_id]; prev='0'*64
        for e in s['events']:
            b={k:v for k,v in e.items() if k!='hash'}
            if b['prev']!=prev or _h(b)!=e['hash']: return {'ok':False}
            prev=e['hash']
        return {'ok':True,'count':len(s['events'])}
