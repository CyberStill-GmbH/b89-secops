import subprocess,xml.etree.ElementTree as ET,pathlib,datetime as dt
from backlog import evaluar
rules={}
for path in pathlib.Path('.').rglob('*.xml'):
    for r in ET.parse(path).getroot():
        i=int(r.get('id'))
        assert 110000<=i<110100 and i not in rules
        rules[i]=r
        for f in r.findall('field'):
            assert subprocess.run(['grep','-P',f.text],input=b'',capture_output=True).returncode in (0,1)
def test(parent,expected,**fields):
    hits=[r for r in rules.values() if r.findtext('if_sid')==str(parent) and all(
        f.get('name') in fields and subprocess.run(['grep','-Pq',f.text],input=fields[f.get('name')].encode()).returncode==0
        for f in r.findall('field'))]
    best=max(hits,key=lambda r:int(r.get('level')),default=None)
    assert (int(best.get('id')) if best is not None else parent)==expected,(parent,fields)
h='cloudflare.http.'
a=h+'security_action'
b='cloudflare.firewall.action'
s=h+'status'
u=h+'path'
for j,p in enumerate([102012,102014]):
    test(p,p)
    test(p,p,**{s:"200"})
    test(p,110046+j,**{b:"block",s:"504"})
    test(p,p,**{a:'allow'})
    for n,k in enumerate([a,b]):
        i=110011+10*j+n
        test(p,i,**{k:'block',s:'403'})
        for action in ('challenge','js_challenge','managed_challenge','jschallenge'):
            test(p,p,**{k:action,s:'403'})
        assert rules[i].get('level')=='3'
    test(p,p,**{a:'block'})
    test(p,p,**{a:'block',s:'000'})
    test(p,110041+j*2,**{a:'allow',b:'block'})
    test(p,110040+j*2,**{a:'block',s:'200'})
for code in ['200','504']:
    test(102012,110010,**{a:'log',s:code,u:'/login'})
test(101516,101516,**{a:'allow',s:'200'})
test(101516,101516,**{a:'block',s:'403'})
test(102024,110003,**{h+"verified_bot_category":"Search Engine Crawler"})
test(102024,102024,**{h+"verified_bot_category":"Monitoring"})
for op in ['FileDownloaded','FileDeleted','SharingSet','FileAccessed']:
    test(91537,110005 if op=='FileAccessed' else 91537,**{'office365.Operation':op})
for p in [101548,101531,100535,100504,101549,102022,102023,101509,101510]:
    assert all(r.findtext('if_sid')!=str(p) for r in rules.values())
now=dt.datetime.now(dt.timezone.utc)
for priority,owner,action,status,hours,ok in [('P2',None,'block',403,2,True),('P1',None,'block',403,2,False),('P3','Ana','block',403,2,False),('P2',None,'challenge',403,2,False),('P2',None,'block',200,2,False),('P2',None,'block',504,2,False),('P2',None,'block',403,1,False)]:
    row=dict(_id='a',portal=dict(id='a',prioridad=priority,dueno=owner,estado='Nueva'),_source=dict(rule=dict(id=102012,level=8),timestamp=(now-dt.timedelta(hours=hours)).isoformat(),data=dict(cloudflare=dict(http=dict(security_action=action,status=status)))))
    assert (evaluar(row,now)=='candidata')==ok
    http=row['_source']['data']['cloudflare']['http']
    http['origin_status']='0'
    assert (evaluar(row,now)=='candidata')==ok
    http['origin_status']='200'
    assert evaluar(row,now)!='candidata'
print(len(rules),'reglas. XML, patrones PCRE2, modelo de prioridad y simulación local correctos.')
