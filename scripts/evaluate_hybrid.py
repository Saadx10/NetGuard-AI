import argparse
from pathlib import Path
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",default="data/hybrid_predictions.csv")
    a=p.parse_args()
    path=Path(a.input)
    df=pd.read_csv(path)
    if "actual_label" not in df.columns:
        raise SystemExit("actual_label column not found. Re-run the hybrid test so labels are retained.")
    actual=(df["actual_label"].astype(str).str.strip().str.upper()!="BENIGN").astype(int)

    # Two useful operating interpretations:
    # 1) strict: only model consensus is counted as an attack alarm.
    # 2) triage: any non-BENIGN status is sent for investigation.
    strict=(df["hybrid_status"]=="ATTACK").astype(int)
    triage=df["hybrid_status"].isin(
        ["ATTACK", "REVIEW", "ANOMALY_REVIEW"]
    ).astype(int)

    print("\nSTRICT ATTACK ALARM (ATTACK status only)")
    print(confusion_matrix(actual,strict,labels=[0,1]))
    print(classification_report(actual,strict,target_names=["BENIGN","ATTACK"],zero_division=0))

    print("\nTRIAGE ALARM (any non-BENIGN status)")
    print(confusion_matrix(actual,triage,labels=[0,1]))
    print(classification_report(actual,triage,target_names=["BENIGN","ATTACK"],zero_division=0))

if __name__=="__main__": main()
