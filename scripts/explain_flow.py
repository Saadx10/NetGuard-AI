import argparse, sys
from pathlib import Path
import pandas as pd

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from netguard.explainer import NetGuardExplainer

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",required=True)
    p.add_argument("--row",type=int,default=0,help="Zero-based row within the loaded CSV")
    p.add_argument("--rows",type=int,default=100)
    p.add_argument("--model",choices=["Random Forest","XGBoost"],default="XGBoost")
    p.add_argument("--output",default="data/shap_explanations.csv")
    a=p.parse_args()
    df=pd.read_csv(a.input,nrows=a.rows,low_memory=False)
    df.columns=[str(c).strip() for c in df.columns]
    if a.row<0 or a.row>=len(df): raise SystemExit(f"--row must be between 0 and {len(df)-1}")
    row=df.iloc[[a.row]]
    explainer=NetGuardExplainer()
    result=explainer.explain(row,model_name=a.model,max_display=12)
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
    result.to_csv(out,index=False)
    print(f"Explanation generated for row {a.row} using {a.model}")
    print(result[["rank","feature","feature_value","shap_value","direction"]].to_string(index=False))
    print("Saved:",out.resolve())

if __name__=="__main__": main()
