import sqlite3,json,secrets,time,struct,io,os,joblib
from pathlib import Path
from fastapi import FastAPI,Request,HTTPException,Response
from fastapi.responses import FileResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.cluster import DBSCAN
from reportlab.pdfgen.canvas import Canvas
from engine import extract,matrix,fixture

app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=['127.0.0.1','localhost','testserver'])
key=os.getenv('CYBERDNA_KEY') or secrets.token_urlsafe(16)
db=sqlite3.connect('history.db',check_same_thread=False)
db.execute('CREATE TABLE IF NOT EXISTS samples (sha TEXT PRIMARY KEY, body TEXT)')
db.execute('CREATE TABLE IF NOT EXISTS audit (stamp REAL, action TEXT, sha TEXT)')
model=joblib.load('local.joblib') if Path('local.joblib').exists() else None
attempts=[]
@app.middleware('http')
async def guard(req,call):
    if req.url.path!='/':
        now=time.monotonic()
        attempts[:]=[t for t in attempts if now-t<60]
        if len(attempts)>=120: return Response(status_code=429)
        attempts.append(now)
        if not secrets.compare_digest(req.headers.get('x-key','').encode(),key.encode()):
            return Response(status_code=401)
    res=await call(req)
    res.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
        'Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'"})
    return res

@app.get('/')
async def home(): return FileResponse('index.html')

def save(data,name,demo=False):
    start=time.perf_counter()
    try: r=extract(data)
    except (ValueError,KeyError,IndexError,struct.error,OverflowError):
        raise HTTPException(422,'Malformed or unsupported Windows PE')
    r.update(name=name[:100],demo=demo,date=time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime()),
             ms=round(1000*(time.perf_counter()-start),2))
    with db:
        db.execute('INSERT OR IGNORE INTO samples VALUES (?,?)',(r['sha'],json.dumps(r)))
        db.execute('INSERT INTO audit VALUES (?,?,?)',(time.time(),'analyze',r['sha']))
    return r['sha']

@app.post('/analyze')
async def analyze(request:Request,name:str):
    buf=bytearray()
    async for block in request.stream():
        if len(buf)+len(block)>16*1024**2: raise HTTPException(413,'16 MiB limit')
        buf.extend(block)
    return save(bytes(buf),name)

@app.post('/demo')
async def demo():
    return [save(fixture(i),f'Fixture {i+1}',True) for i in range(5)]

def records():
    return [json.loads(x[0]) for x in db.execute('SELECT body FROM samples ORDER BY rowid DESC')]

@app.get('/history')
async def history():
    rows=records()
    if rows:
        for demo_mode in (True,False):
            subset=[r for r in rows if r['demo']==demo_mode]
            if not subset: continue
            clusters=DBSCAN(eps=.05,min_samples=2,metric='cosine').fit_predict(matrix(subset))
            for r,c in zip(subset,clusters):
                r['cluster']=('D' if demo_mode else 'C')+str(c+1) if c>=0 else 'Unpaired'
    return [{k:r[k] for k in ('name','sha','cluster','demo','date')} for r in rows]

def detail(sha):
    rows=records()
    r=next((x for x in rows if x['sha']==sha),None)
    if not r: raise HTTPException(404,'Unknown sample')
    others=[x for x in rows if x['demo']==r['demo'] and x!=r]
    X=matrix([r])
    r['matches']=[]
    if others:
        scores=cosine_similarity(X,matrix(others))[0]
        r['matches']=sorted([dict(name=o['name'],sha=o['sha'],score=round(float(v)*100,2))
                             for o,v in zip(others,scores)],key=lambda x:-x['score'])[:8]
    r['prediction']='Synthetic fixture' if r['demo'] else 'Unclassified'
    if model is not None and not r['demo']:
        probs=model.predict_proba(X)[0]
        r['prediction']=f'{model.classes_[probs.argmax()]} ({probs.max():.1%} model vote)'
    return r

@app.get('/result/{sha}')
async def result(sha:str): return detail(sha)

@app.delete('/result/{sha}')
async def remove(sha:str):
    with db:
        db.execute('DELETE FROM samples WHERE sha=?',(sha,))
        db.execute('INSERT INTO audit VALUES (?,?,?)',(time.time(),'delete',sha))
    return True

@app.get('/pdf/{sha}')
async def pdf(sha:str):
    r=detail(sha)
    buf=io.BytesIO()
    c=Canvas(buf)
    lines=[r['name'],sha,r['date'],r['prediction'],'Static evidence only. Similarity does not establish lineage or safety.',
           f"{r['bits']} bit    {r['length']} bytes    Entropy {r['entropy']}    {r['ms']} ms",
           'OBSERVATIONS',*r['flags'],'SECTIONS  /  permissions, bytes, entropy',
           *[f"{s['name']}   {s['permissions']}   {s['size']}   {s['entropy']}" for s in r['sections']],
           'NEAREST RECORDS',*[f"{s['score']}%   {s['name']}" for s in r['matches']],
           'IMPORTS',*r['imports']]
    for i,line in enumerate(lines):
        if i%42==0:
            if i: c.showPage()
            c.setFont('Helvetica-Bold',18)
            c.drawString(40,785,'CyberDNA   /   Static analysis')
            c.setFont('Courier',9)
        c.drawString(40,750-i%42*16,line[:92])
    c.save()
    return Response(buf.getvalue(),media_type='application/pdf')

if __name__=='__main__':
    import uvicorn
    print('Open http://127.0.0.1:8000   Access key:',key,flush=True)
    uvicorn.run(app,host='127.0.0.1',port=8000)
