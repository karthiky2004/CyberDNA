"""Train only from locally reviewed feature exports."""
from pathlib import Path
import csv,json,joblib,sys
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import classification_report,confusion_matrix
from sklearn.neighbors import NearestNeighbors
from engine import matrix

def train(path):
    with open(path,encoding='utf-8-sig') as f:
        records=list(csv.DictReader(f))
    rows=[json.loads(Path(r['path']).read_text(encoding='utf8')) for r in records]
    y=[r['label'].strip() for r in records]
    groups=[r['group'].strip() for r in records]
    if len(set(y))<2 or '' in y+groups or len(set(groups))<3 or len(set(r['sha'] for r in rows))!=len(rows):
        raise ValueError('Need unique samples, two labels and at least three independent groups')
    X=matrix(rows)
    model=RandomForestClassifier(n_estimators=120,random_state=42,class_weight='balanced')
    pred=y.copy()
    hits=[]
    for tr,te in StratifiedGroupKFold(3,shuffle=True,random_state=42).split(X,y,groups):
        labels=[y[i] for i in tr]
        if set(labels)!=set(y): raise ValueError('Provide more independent groups per label')
        model.fit(X[tr],labels)
        nearest=NearestNeighbors(metric='cosine',n_neighbors=min(5,len(tr))).fit(X[tr]).kneighbors(X[te],return_distance=False)
        for i,p,ns in zip(te,model.predict(X[te]),nearest):
            pred[i]=str(p)
            hits.append(sum(labels[j]==y[i] for j in ns)/len(ns))
    metrics=dict(labels=sorted(set(y)),matrix=confusion_matrix(y,pred).tolist(),
                 precision_at_up_to_5=sum(hits)/len(hits),report=classification_report(y,pred,output_dict=True,zero_division=0))
    with open('evaluation.json','w') as f: json.dump(metrics,f,indent=2)
    joblib.dump(model.fit(X,y),'local.joblib')
if __name__=='__main__': train(sys.argv[1])
