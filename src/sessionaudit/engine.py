"""Hash-chained session log. With your own `key` a copy can be checked later; compare `head` with one kept elsewhere to
notice a log that was cut short or replaced as a whole."""
from __future__ import annotations
import copy, hashlib, hmac, json, os, threading, time, uuid

class SessionAudit:
    def __init__(self, key: bytes|None=None):
        if key is not None and (not isinstance(key, bytes) or len(key) < 16): raise ValueError('key must be at least 16 bytes')
        self._key = key or os.urandom(32); self._lock = threading.RLock(); self.sessions = {}
    def _h(self, sid, seq, o):
        return hmac.new(self._key, json.dumps([sid,seq,o],sort_keys=True,separators=(',',':'),allow_nan=False).encode(), hashlib.sha256).hexdigest()
    def _add(self, s, kind, data):
        e={'ts':time.time(),'kind':kind,'data':copy.deepcopy(data or {}),'prev':s['prev']}
        e['hash']=self._h(s['session_id'],len(s['events']),e); s['events'].append(e); s['prev']=e['hash']; return copy.deepcopy(e)
    def start(self, agent:str, metadata=None):
        if not isinstance(agent,str) or not agent.strip(): raise ValueError('agent required')
        sid='sess_'+uuid.uuid4().hex
        s={'session_id':sid,'agent':agent,'metadata':copy.deepcopy(metadata or {}),'events':[],'prev':'0'*64,'status':'active'}
        self._add(s,'session_start',{'agent':agent,'metadata':s['metadata']})
        self.sessions[sid]=s; return sid
    def event(self, session_id:str, kind:str, data=None):
        if kind in ('session_start','session_end'): raise ValueError('reserved kind')
        with self._lock:
            s=self.sessions[session_id]
            if s['status']!='active': raise ValueError('session is closed')
            return self._add(s,kind,data)
    def close(self, session_id:str):
        with self._lock:
            s=self.sessions[session_id]
            if s['status']=='active': self._add(s,'session_end',{}); s['status']='closed'
            return s['prev']
    def head(self, session_id:str): return self.sessions[session_id]['prev']
    def verify(self, session_id:str, expected_head:str|None=None):
        """count excludes the start and end records."""
        s=self.sessions[session_id]; prev='0'*64; ev=s['events']
        try:
            for i,e in enumerate(ev):
                b={k:v for k,v in e.items() if k!='hash'}
                if b['prev']!=prev or not hmac.compare_digest(self._h(session_id,i,b),e['hash']): return {'ok':False,'reason':f'event {i} altered'}
                prev=e['hash']
            if not ev or ev[0]['kind']!='session_start' or ev[0]['data']!={'agent':s['agent'],'metadata':s['metadata']}: return {'ok':False,'reason':'session details altered'}
        except (AttributeError,KeyError,TypeError,ValueError): return {'ok':False,'reason':'malformed event'}
        if (s['status']=='closed')!=(ev[-1]['kind']=='session_end'): return {'ok':False,'reason':'status altered or log cut short'}
        if prev!=s['prev'] or (expected_head is not None and prev!=expected_head): return {'ok':False,'reason':'log cut short or replaced'}
        return {'ok':True,'count':sum(e['kind'] not in ('session_start','session_end') for e in ev),'head':prev}
