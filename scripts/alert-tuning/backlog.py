"""Simulación local. Entrada JSONL con _id, _source y portal unidos por ID."""
import json,sys,datetime as dt,collections,os
def evaluar(row,now):
    s=row['_source']
    p=row['portal']
    if not isinstance(row['_id'],str) or not row['_id'].strip() or row['_id']!=p['id']: return 'identidad'
    if p['prioridad'] not in ('P2','P3') or p['estado'] not in ('Nueva','En revisión'):return 'estado'
    if p['dueno'] not in (None,'Analista IA'):return 'asignada'
    if str(s['rule']['id']) not in ('102012','102014','101516') or str(s['rule']['level']) not in ('4','5','6','7','8'):return 'regla'
    if now-dt.datetime.fromisoformat(s['timestamp'])<=dt.timedelta(hours=1):return 'reciente'
    cf=s['data']['cloudflare']
    h=cf.get('http',{})
    f=cf.get('firewall',{})
    actions=[d[k] for d,k in [(h,'security_action'),(f,'action')] if k in d]
    if actions!=['block']:return 'accion'
    if "http" in cf and not ({"status","edge_response_status"} & h.keys()):return 'sin_estado_http'
    for d in (h,f):
        for k in ('status','origin_status','edge_response_status','origin_response_status'):
            if k in d:
                v=str(d[k])
                if k in ('origin_status','origin_response_status') and v=='0':
                    continue  # Cloudflare recibió respuesta HTTP solo en el borde.
                if len(v)!=3 or not v.isascii() or not v.isdigit() or v[0] not in '34':return 'respuesta'
    return 'candidata'
if __name__=='__main__':
    now=dt.datetime.now(dt.timezone.utc)
    counts=collections.Counter()
    seen=set()
    os.umask(0o077)
    with open(sys.argv[1]) as src,open(sys.argv[2],'x') as out:
        for line in src:
            try:
                r=json.loads(line)
                reason=evaluar(r,now)
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                reason='incompleta'
            if reason=='candidata':
                if r['_id'] in seen:reason='duplicada'
                else:
                    seen.add(r['_id'])
                    print(json.dumps(dict(id=r['_id'],portal=r['portal'],rule=r['_source']['rule'],timestamp=r['_source']['timestamp'])),file=out)
            counts[reason]+=1
    print(now.isoformat(),dict(counts))
