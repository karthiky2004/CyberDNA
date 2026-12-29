"""Bounded PE metadata reader. Never maps, loads or runs an image."""
import hashlib, math, struct, random
from collections import Counter
from sklearn.feature_extraction import FeatureHasher

def entropy(data):
    return round(-sum((n/len(data))*math.log2(n/len(data)) for n in Counter(data).values()),4)

def extract(data):
    def read(offset,fmt='I'):
        return struct.unpack_from('<'+fmt,data,offset)[0]
    p=read(60)
    if data[:2]!=b'MZ' or p<64 or data[p:p+4]!=b'PE\0\0':
        raise ValueError
    count, opt, size=read(p+6,'H'),p+24,read(p+20,'H')
    width={267:4,523:8}[read(opt,'H')]
    directory=opt+(96 if width==4 else 112)
    if not 1<=count<=96 or opt+size<directory:
        raise ValueError
    sections=[]
    spans=[]
    flags=[]
    for i in range(count):
        at=opt+size+i*40
        name,virtual,rva,n,pos,_,_,_,_,bits=struct.unpack_from('<8sIIIIIIHHI',data,at)
        if n and (pos<opt+size+40*count or pos+n>len(data) or any(a<pos+n and pos<b for a,b in spans)):
            raise ValueError
        spans.append((pos,pos+n))
        mode=''.join(c for c,b in zip('XRW',[29,30,31]) if bits>>b&1)
        sections.append(dict(name=name.rstrip(b'\0').decode('ascii','replace'),rva=rva,size=n,
                             offset=pos,entropy=entropy(data[pos:pos+n]),permissions=mode))
        if 'W' in mode and 'X' in mode: flags.append('Writable executable section')
    def offset(addr):
        for s in sections:
            if 0<=addr-s['rva']<s['size']:
                return s['offset']+addr-s['rva']
        raise ValueError
    def string(addr):
        a=offset(addr)
        return data[a:data.index(b'\0',a,a+256)].decode('ascii','replace')
    imports=[]
    if read(directory-4)>1 and size>=directory-opt+16 and read(directory+8):
        base=offset(read(directory+8))
        for i in range(128):
            t,_,_,lib,first=struct.unpack_from('<5I',data,base+i*20)
            if not lib: break
            dll=string(lib).lower()
            table=offset(t or first)
            for j in range(4096):
                v=read(table+j*width,'I' if width==4 else 'Q')
                if not v: break
                if len(imports)>=4096:
                    flags.append('Import list truncated')
                    break
                api='#'+str(v&65535) if v>>(8*width-1) else string(v+2)
                imports.append(dll+'!'+api)
            if len(imports)>=4096: break
    h=entropy(data)
    if h>7.3: flags.append('High file entropy')
    if not imports: flags.append('No standard imports parsed')
    hist=Counter(data)
    features={'byte'+str(i):math.sqrt(hist[i]/len(data)) for i in range(256)}
    features.update(entropy=h/8,sections=count/16,length=math.log2(len(data))/24,
                    bits=width/8,dll=float(bool(read(p+22,'H')&8192)))
    for s in sections:
        features['section:'+s['name']+s['permissions']]=(1+s['entropy']/8)/math.sqrt(count)
    for api in set(imports):
        features['api:'+api]=2/math.sqrt(len(imports))
    return dict(sha=hashlib.sha256(data).hexdigest(),length=len(data),bits=width*8,
                entropy=h,sections=sections,imports=imports,flags=sorted(set(flags)),features=features)

def matrix(rows):
    return FeatureHasher(n_features=4096).transform([r['features'] for r in rows])

def fixture(seed):
    # Non-runnable PE-shaped header with no entry point or executable code.
    data=bytearray(512)
    data[:2]=b'MZ'
    struct.pack_into('<I',data,60,128)
    struct.pack_into('<4sHH12xHHH',data,128,b'PE\0\0',332,1,224,0,267)
    struct.pack_into('<8sIIII12xI',data,376,b'.data' if seed<3 else b'.rsrc',1024,4096,1024,512,1<<30)
    rng=random.Random(seed)
    return bytes(data)+bytes(rng.randrange(16 if seed<3 else 256) for _ in range(1024))
