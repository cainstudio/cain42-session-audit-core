from sessionaudit.engine import SessionAudit
def test_session():
    a=SessionAudit(); sid=a.start('agent1')
    a.event(sid,'prompt',{'text':'hi'})
    a.event(sid,'tool_call',{'tool':'search'})
    a.close(sid)
    assert a.verify(sid)['ok'] is True
