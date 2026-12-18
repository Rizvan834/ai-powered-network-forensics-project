"""Reproducible benchmark with separate train, validation and held-out test flows."""
import argparse
import json
import platform
import time
from pathlib import Path
import numpy as np
import pandas as pd
import sklearn
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import (precision_recall_curve, precision_score, recall_score,
 f1_score, accuracy_score, confusion_matrix, roc_auc_score, average_precision_score)
from sklearn.model_selection import train_test_split

try:
    from .data_loader import load_data
    from .evidence import sha256, write_manifest
    from .timeline import build_timeline
except ImportError:
    from data_loader import load_data
    from evidence import sha256, write_manifest
    from timeline import build_timeline

SEED = 42
FOCUS = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
         "Total Length of Fwd Packets", "Total Length of Bwd Packets",
         "Flow Bytes/s", "Flow Packets/s"]
EXCLUDE = {"label","class","attack","attacktype","target","flowid","timestamp","srcip","dstip","sourceip","destinationip","sourcerow"}
MODELS = [
    ("IF baseline (2%)", "all", "if", False, False),
    ("IF calibrated", "all", "if", False, True),
    ("IF behavior features", "focus", "if", False, True),
    ("LOF behavior features", "focus", "lof", False, True),
    ("IF normal-only", "focus", "if", True, True),
    ("LOF normal-only", "focus", "lof", True, True),
]


def normalized(s):
    return str(s).lower().replace(" ","").replace("_","")


def feature_names(train, mode):
    cols = [c for c in train.select_dtypes(include=[np.number]).columns if normalized(c) not in EXCLUDE]
    if mode == "focus":
        cols = [c for c in FOCUS if c in cols]
    cols = [c for c in cols if train[c].replace([np.inf, -np.inf], np.nan).nunique(dropna=True) > 1]
    if not cols:
        raise ValueError("No usable numeric features.")
    return cols


def transform(df, cols, log):
    x = df[cols].replace([np.inf, -np.inf], np.nan).astype(float)
    if log:
        x = np.sign(x) * np.log1p(np.abs(x))
    return x


def select_threshold(y, score):
    p, r, thresholds = precision_recall_curve(y, score)
    if not len(thresholds):
        raise ValueError("Cannot calibrate on empty validation data.")
    f = 2 * p[:-1] * r[:-1] / np.maximum(p[:-1]+r[:-1], 1e-12)
    # Highest F1 on validation only, prefer highest threshold on an exact tie.
    return float(thresholds[np.flatnonzero(np.isclose(f, f.max()))[-1]])


def metrics(y, score, threshold):
    pred = score >= threshold
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[False,True]).ravel()
    return dict(accuracy=accuracy_score(y,pred), precision=precision_score(y,pred,zero_division=0),
                recall=recall_score(y,pred,zero_division=0), f1=f1_score(y,pred,zero_division=0),
                false_positive_rate=fp/(fp+tn), roc_auc=roc_auc_score(y,score),
                average_precision=average_precision_score(y,score),
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp))


def run_evaluation(source, out, timestamp_format=None, split_strategy="stratified"):
    source, out = Path(source), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if source.resolve() in [p.resolve() for p in out.glob("*")]:
        raise ValueError("Use a dedicated output directory separate from input evidence.")
    before = sha256(source)
    d = load_data(source)
    if "Label" not in d:
        raise ValueError("Benchmark requires Label with BENIGN and PortScan.")
    label = d.Label.astype(str).str.strip()
    if set(label.unique()) != {"BENIGN","PortScan"}:
        raise ValueError("Expected exactly BENIGN and PortScan labels.")
    y = label.eq("PortScan").to_numpy()
    ix = np.arange(len(d))
    if split_strategy == "chronological":
        parsed = pd.to_datetime(d["Timestamp"],format=timestamp_format,utc=True,errors="raise")
        order = np.argsort(parsed.to_numpy(),kind="stable")
        a,b = int(.6*len(d)),int(.8*len(d))
        tr,va,te = order[:a],order[a:b],order[b:]
    else:
        tr, remain = train_test_split(ix, test_size=.40, random_state=SEED, stratify=y)
        va, te = train_test_split(remain, test_size=.50, random_state=SEED, stratify=y[remain])
    if any(len(np.unique(y[i])) != 2 for i in [tr,va,te]):
        raise ValueError("Every evaluation split must contain both labels.")
    split = np.empty(len(d),dtype=object)
    split[tr],split[va],split[te] = "train","validation","test"
    pd.DataFrame({"source_row":ix+2,"split":split,"Label":label}).to_csv(out/"split_assignments.csv",index=False)
    rows, outputs = [], {}
    for name, mode, method, normal, calibrated in MODELS:
        start = time.perf_counter()
        fit_ix = tr[~y[tr]] if normal else tr
        cols = feature_names(d.iloc[fit_ix], mode)
        imputer = SimpleImputer(strategy="median")
        log = mode=="focus"
        xtr = imputer.fit_transform(transform(d.iloc[fit_ix],cols,log))
        xva = imputer.transform(transform(d.iloc[va],cols,log))
        xte = imputer.transform(transform(d.iloc[te],cols,log))
        scaler = None
        if method == "lof":
            scaler = RobustScaler()
            xtr = scaler.fit_transform(xtr)
            xva, xte = scaler.transform(xva), scaler.transform(xte)
            model = LocalOutlierFactor(n_neighbors=min(20,len(xtr)-1),novelty=True,contamination=.02)
        else:
            model = IsolationForest(n_estimators=100, contamination=.02, random_state=SEED,n_jobs=-1)
        model.fit(xtr)
        sva, ste = -model.score_samples(xva), -model.score_samples(xte)
        threshold = select_threshold(y[va],sva) if calibrated else float(-model.offset_)
        vm, tm = metrics(y[va],sva,threshold), metrics(y[te],ste,threshold)
        row = {"model":name,"training": "BENIGN only (label-informed novelty)" if normal else "mixed (unsupervised fitting)",
               "threshold_selection":"validation F1 (label-informed)" if calibrated else "train 2% contamination",
               "threshold":threshold,"feature_count":len(cols),"features":"; ".join(cols),
               "validation_f1":vm["f1"],"elapsed_seconds":time.perf_counter()-start,**tm}
        rows.append(row)
        outputs[name]=(ste,threshold,{"model":model,"features":cols,"imputer":imputer,"scaler":scaler,"log_transform":log,"threshold":threshold,"name":name,"training_source_sha256":before,"sklearn_version":sklearn.__version__})
    # The final candidate is chosen by validation performance, not test performance.
    selected = max(rows,key=lambda r:r["validation_f1"])
    pd.DataFrame(rows).to_csv(out/"model_comparison.csv",index=False)
    scores, threshold, bundle = outputs[selected["model"]]
    joblib.dump(bundle,out/"selected_model.joblib",compress=3)
    results = d.iloc[te].copy()
    results.insert(0,"source_row",te+2)
    results["anomaly_score"]=scores
    results["is_anomaly"]=scores>=threshold
    results.sort_values("anomaly_score",ascending=False).to_csv(out/"test_predictions.csv",index=False)
    build_timeline(results[results.is_anomaly], timestamp_format=timestamp_format).to_csv(out/"test_timeline.csv",index=False)
    summary = {"seed":SEED,"dataset_records":len(d),"dataset_fields":len(d.columns),
               "split_strategy":split_strategy,
               "split":{k:{"records":len(i),"portscan":int(y[i].sum()),"benign":int((~y[i]).sum())}
                        for k,i in [("train",tr),("validation",va),("test",te)]},
               "selection":"Highest validation F1; test not used for model/threshold selection.",
               "caveat":"Single dataset with unverified origin; shared traffic patterns/IPs across splits may inflate results. Not a real-world generalization estimate.",
               "selected":selected,"baseline":rows[0],
               "versions":{"python":platform.python_version(),"pandas":pd.__version__,"numpy":np.__version__,"scikit_learn":sklearn.__version__},
               "timestamp_format":timestamp_format}
    (out/"evaluation_summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    plot_results(rows,selected,y[te],scores,out,timestamp_format)
    files=[out/n for n in ["split_assignments.csv","model_comparison.csv","test_predictions.csv","test_timeline.csv","evaluation_summary.json","model_metrics.png","confusion_matrix.png","precision_recall.png","test_timeline.png","selected_model.joblib"]]
    write_manifest(source,before,out,"benchmark",files,{"seed":SEED,"split":"60/20/20","split_strategy":split_strategy, "timestamp_format":timestamp_format})
    print(json.dumps(summary,indent=2))
    return summary


def plot_results(rows, selected, y, scores, out, timestamp_format):
    plt.rcParams.update({"font.size":10,"axes.spines.top":False,"axes.spines.right":False})
    names=[r["model"] for r in rows]
    fig,ax=plt.subplots(figsize=(9,4.7))
    positions=np.arange(len(rows))
    for j,(key,color) in enumerate([("precision","#355C9B"),("recall","#28A58B"),("f1","#DB923E")]):
        ax.bar(positions+(j-1)*.24,[r[key]*100 for r in rows],width=.24,label=key.upper(),color=color)
    ax.set_xticks(positions,names,rotation=18,ha="right"); ax.set_ylabel("Held-out test (%)")
    ax.set_ylim(0,105);ax.legend(ncol=3);ax.set_title(f"Model comparison • same {len(y)} test flows")
    fig.tight_layout();fig.savefig(out/"model_metrics.png",dpi=180);plt.close(fig)
    matrix=np.array([[selected["tn"],selected["fp"]],[selected["fn"],selected["tp"]]])
    fig,ax=plt.subplots(figsize=(5.4,4.5)); ax.imshow(matrix,cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j,i,str(matrix[i,j]),ha="center",va="center",fontsize=22,
                    color="white" if matrix[i,j]>matrix.max()/2 else "#142C4C")
    ax.set_xticks([0,1],["Normal","Anomaly"]);ax.set_yticks([0,1],["BENIGN","PortScan"])
    ax.set_xlabel("Prediction");ax.set_ylabel("Reference label");ax.set_title(selected["model"])
    fig.tight_layout();fig.savefig(out/"confusion_matrix.png",dpi=180);plt.close(fig)
    p,r,_=precision_recall_curve(y,scores)
    fig,ax=plt.subplots(figsize=(6.5,4));ax.plot(r,p,color="#355C9B",lw=2,label=f"AP = {selected['average_precision']:.3f}")
    ax.axhline(y.mean(),ls="--",color="#999",label="Class prevalence")
    ax.set(xlabel="Recall",ylabel="Precision",xlim=(0,1),ylim=(0,1.02),title="Held-out precision–recall curve");ax.legend()
    fig.tight_layout();fig.savefig(out/"precision_recall.png",dpi=180);plt.close(fig)
    timeline=pd.read_csv(out/"test_timeline.csv")
    fig,ax=plt.subplots(figsize=(9,3.4))
    if len(timeline):
        t=pd.to_datetime(timeline["Timestamp"],format=timestamp_format,utc=True,errors="coerce")
        for lbl,color in [("BENIGN","#777777"),("PortScan","#DB923E")]:
            mask=timeline.Label.eq(lbl);ax.scatter(t[mask],timeline.loc[mask,"anomaly_score"],s=19,label=lbl,color=color)
        ax.legend();fig.autofmt_xdate()
    ax.set(ylabel="Anomaly score",title="Flagged held-out flows in time order (labels for evaluation)")
    fig.tight_layout();fig.savefig(out/"test_timeline.png",dpi=180);plt.close(fig)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("dataset"); p.add_argument("--output-dir",default="reports/benchmark")
    p.add_argument("--timestamp-format",default=None,help="Explicit pandas timestamp pattern; e.g. %%d/%%m/%%Y %%H:%%M:%%S")
    p.add_argument("--split",choices=["stratified","chronological"],default="stratified")
    a=p.parse_args()
    run_evaluation(a.dataset,a.output_dir,a.timestamp_format,a.split)

if __name__=="__main__":
    main()
