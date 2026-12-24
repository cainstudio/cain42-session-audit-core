import hashlib, json, pytest
from sessionaudit.engine import SessionAudit

def make():
    a = SessionAudit(); s = a.start('agent1', {'role':'user'}); a.event(s,'tool',{'n':1}); a.event(s,'tool',{'n':2}); return a, s

def test_no_events_after_close():
    a, s = make(); a.close(s)
    with pytest.raises(ValueError): a.event(s,'tool',{})
    assert a.verify(s)['ok']

@pytest.mark.parametrize('change', [lambda x: x.update(agent='admin'), lambda x: x['metadata'].update(role='admin'), lambda x: x.update(status='active'),
    lambda x: x['events'].pop(), lambda x: x.update(events=[]), lambda x: x['events'][1]['data'].update(n=9), lambda x: x['events'].append('junk')])
def test_changes_are_seen(change):
    a, s = make(); a.close(s); change(a.sessions[s]); assert a.verify(s)['ok'] is False

def test_rebuilt_chain_needs_the_key():
    a, s = make(); x = a.sessions[s]; prev = '0'*64
    for e in x['events']:
        e.pop('hash'); e['prev'] = prev; e['hash'] = prev = hashlib.sha256(json.dumps(e,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    x['prev'] = prev; assert a.verify(s)['ok'] is False

def test_kept_head_shows_a_cut_log():
    a, s = make(); head = a.head(s); x = a.sessions[s]; x['events'].pop(); x['prev'] = x['events'][-1]['hash']
    assert a.verify(s, head)['ok'] is False

def test_callers_cannot_change_recorded_data():
    a = SessionAudit(); s = a.start('x'); d = {'n':1}; a.event(s,'t',d)['data']['n'] = 5; d['n'] = 9; assert a.verify(s)['ok']
