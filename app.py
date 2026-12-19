"""
NetGuard AI - Network Intrusion Detection System
Flask backend that classifies CICIDS2017-style network flow records
as BENIGN or ATTACK using saved scikit-learn models.
"""
import csv
import io
import os
import tempfile
import time
import uuid
from collections import OrderedDict
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from flask import (
    Flask, Response, abort, jsonify, redirect, render_template,
    request, url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "network_intrusion_models.pkl")
DEMO_PATH = os.path.join(BASE_DIR, "sample_data", "demo_traffic.csv")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024  # 300 MB uploads

# --------------------------------------------------------------------------
# Model loading
# --------------------------------------------------------------------------
model_package = joblib.load(MODEL_PATH)
models = model_package["models"]
scaler = model_package["scaler"]
feature_names = list(model_package["feature_names"])
target_mapping = model_package["target_mapping"]

SCALED_MODELS = {"KNN", "Linear SVM"}
ENSEMBLE = "ALL"
ENSEMBLE_LABEL = "Ensemble (all 3 models)"
MODEL_ORDER = ["Random Forest", "KNN", "Linear SVM"]
MODEL_SHORT = {"Random Forest": "RF", "KNN": "KNN", "Linear SVM": "SVM"}

# Benchmarks taken from the training notebook (held-out test split)
BENCHMARKS = {
    "Random Forest": {"accuracy": 99.71, "precision": 99.46, "recall": 98.82, "f1": 99.14},
    "KNN":           {"accuracy": 98.25, "precision": 94.69, "recall": 94.97, "f1": 94.83},
    "Linear SVM":    {"accuracy": 93.94, "precision": 74.27, "recall": 98.11, "f1": 84.54},
}

SAMPLE_CAP_OPTIONS = [10_000, 50_000, 100_000, 250_000]
DEFAULT_CAP = 50_000

DETAIL_COLUMNS = [
    "Destination Port", "Flow Duration", "Total Fwd Packets",
    "Total Backward Packets", "Flow Bytes/s", "Flow Packets/s",
    "Packet Length Mean", "Average Packet Size", "SYN Flag Count",
    "ACK Flag Count", "RST Flag Count", "FIN Flag Count", "PSH Flag Count",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
]

SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP",
    135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

# In-memory store of recent analyses (oldest are evicted)
MAX_STORED = 6
analysis_store = OrderedDict()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class AnalysisError(Exception):
    """Problem with the uploaded data that should be shown to the user."""


def service_name(port):
    try:
        return SERVICES.get(int(port), "Unknown")
    except (TypeError, ValueError):
        return "Unknown"


def clean_label(value):
    text = str(value).replace("\ufffd", "-").replace("\u2013", "-").strip()
    return text


def count_data_rows(path):
    with open(path, "rb") as handle:
        lines = sum(1 for _ in handle)
    return max(0, lines - 1)


def load_dataset(path, cap):
    """Read a (possibly huge) CSV in chunks, sampling down to ~cap rows."""
    total_rows = count_data_rows(path)
    if total_rows == 0:
        raise AnalysisError("The uploaded CSV file is empty.")

    fraction = min(1.0, cap / total_rows)
    pieces = []
    label_column = None
    checked = False

    try:
        reader = pd.read_csv(
            path, chunksize=200_000, low_memory=False, encoding_errors="replace"
        )
        for chunk in reader:
            chunk.columns = chunk.columns.astype(str).str.strip()

            if not checked:
                missing = [c for c in feature_names if c not in chunk.columns]
                if missing:
                    preview = ", ".join(missing[:4])
                    more = f" and {len(missing) - 4} more" if len(missing) > 4 else ""
                    raise AnalysisError(
                        f"This CSV is missing {len(missing)} of the {len(feature_names)} "
                        f"required CICIDS2017 features ({preview}{more}). "
                        "Please upload a compatible dataset."
                    )
                for column in chunk.columns:
                    if column.lower() == "label":
                        label_column = column
                checked = True

            chunk = chunk.copy()
            chunk["__row"] = chunk.index.to_numpy() + 1
            if fraction < 1.0:
                chunk = chunk.sample(frac=fraction, random_state=42).sort_index()

            keep = feature_names + ["__row"] + ([label_column] if label_column else [])
            pieces.append(chunk[keep])
    except AnalysisError:
        raise
    except pd.errors.EmptyDataError:
        raise AnalysisError("The uploaded CSV file is empty.")
    except pd.errors.ParserError as error:
        raise AnalysisError(f"The CSV file could not be parsed: {error}")

    if not pieces:
        raise AnalysisError("No rows could be read from the uploaded CSV file.")

    data = pd.concat(pieces, ignore_index=True)
    return data, label_column, total_rows


def p_attack_for(name, model, X_input):
    """Return (predicted class array, probability-of-attack array)."""
    predictions = model.predict(X_input).astype(int)
    if hasattr(model, "predict_proba"):
        classes = list(model.classes_)
        index = classes.index(1) if 1 in classes else -1
        p_attack = model.predict_proba(X_input)[:, index]
    else:
        scores = model.decision_function(X_input)
        p_attack = 1.0 / (1.0 + np.exp(-np.clip(scores, -30, 30)))
    return predictions, p_attack.astype(float)


def classification_metrics(y_true, y_pred):
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    total = tp + tn + fp + fn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "accuracy": round(100 * (tp + tn) / total, 2) if total else 0.0,
        "precision": round(100 * precision, 2),
        "recall": round(100 * recall, 2),
        "f1": round(100 * f1, 2),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
    }


def threat_level(attack_pct):
    if attack_pct == 0:
        return "SECURE", "secure"
    if attack_pct < 5:
        return "LOW", "low"
    if attack_pct < 20:
        return "MODERATE", "moderate"
    if attack_pct < 50:
        return "HIGH", "high"
    return "CRITICAL", "critical"


def build_findings(summary):
    findings = []
    total = summary["processed_records"]
    attacks = summary["attack_records"]
    pct = summary["attack_percentage"]

    if attacks == 0:
        findings.append({"level": "ok", "text": "No malicious traffic was detected in the analyzed flows."})
    else:
        level = "crit" if pct >= 20 else "warn"
        findings.append({"level": level, "text": f"{attacks:,} of {total:,} flows ({pct}%) were classified as ATTACK."})

    if summary["top_ports"]:
        port = summary["top_ports"][0]
        findings.append({
            "level": "warn",
            "text": f"Most targeted service: {port['service']} (port {port['port']}) with {port['count']:,} flagged flows.",
        })

    types = [t for t in summary.get("attack_types", []) if t["total"] > 0]
    if types:
        top = max(types, key=lambda t: t["total"])
        findings.append({"level": "info", "text": f"Most common attack family in the labels: {top['name']} ({top['total']:,} flows)."})

    low = summary["low_confidence"]
    if low:
        findings.append({"level": "info", "text": f"{low:,} predictions have confidence below 70% and are worth a manual review."})

    metrics = summary.get("metrics")
    if metrics:
        findings.append({
            "level": "ok" if metrics["accuracy"] >= 97 else "warn",
            "text": f"Against the ground-truth labels the model scored {metrics['accuracy']}% accuracy "
                    f"with {metrics['fp']:,} false alarms and {metrics['fn']:,} missed attacks.",
        })

    if summary["sampled"]:
        findings.append({
            "level": "info",
            "text": f"The file has {summary['file_rows']:,} rows. A representative random sample of "
                    f"{summary['sample_size']:,} rows was analyzed to keep things fast.",
        })
    if summary["skipped_records"]:
        findings.append({"level": "info", "text": f"{summary['skipped_records']:,} records contained missing or infinite values and were skipped."})
    return findings


def run_analysis(path, model_choice, cap, source_name):
    started = time.time()
    data, label_column, file_rows = load_dataset(path, cap)

    # ---- numeric conversion and cleaning --------------------------------
    X = data[feature_names].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    valid_mask = X.notna().all(axis=1).to_numpy()
    sample_size = len(data)
    skipped = int((~valid_mask).sum())

    X_valid = X.loc[valid_mask].reset_index(drop=True)
    if X_valid.empty:
        raise AnalysisError("No valid records found. Every row contained missing or invalid values.")

    rows = data.loc[valid_mask, "__row"].to_numpy()
    X_scaled = None

    def model_input(name):
        nonlocal X_scaled
        if name in SCALED_MODELS:
            if X_scaled is None:
                X_scaled = scaler.transform(X_valid)
            return X_scaled
        return X_valid

    # ---- ground truth (optional) ----------------------------------------
    y_true = None
    attack_type = None
    if label_column:
        labels = data.loc[valid_mask, label_column].map(clean_label).reset_index(drop=True)
        attack_type = labels.to_numpy()
        y_true = (labels.str.upper() != "BENIGN").astype(int).to_numpy()

    # ---- predictions -----------------------------------------------------
    names = MODEL_ORDER if model_choice == ENSEMBLE else [model_choice]
    per_model = {}
    for name in names:
        t0 = time.time()
        pred, p_att = p_attack_for(name, models[name], model_input(name))
        per_model[name] = {"pred": pred, "p": p_att, "seconds": round(time.time() - t0, 2)}

    if model_choice == ENSEMBLE:
        p_final = np.mean([per_model[n]["p"] for n in names], axis=0)
        pred_final = (p_final >= 0.5).astype(int)
        display_name = ENSEMBLE_LABEL
    else:
        pred_final = per_model[model_choice]["pred"]
        p_final = per_model[model_choice]["p"]
        display_name = model_choice

    confidence = np.where(pred_final == 1, p_final, 1 - p_final)

    # ---- per-record table ------------------------------------------------
    records = pd.DataFrame({
        "row": rows.astype(np.int64),
        "pred": pred_final.astype(np.int8),
        "conf": (confidence * 100).round(1).astype(np.float32),
    })
    for column in DETAIL_COLUMNS:
        records[column] = X_valid[column].to_numpy()
    if y_true is not None:
        records["true"] = y_true.astype(np.int8)
        records["atype"] = attack_type
    if model_choice == ENSEMBLE:
        for name in names:
            records["vote_" + MODEL_SHORT[name]] = per_model[name]["pred"].astype(np.int8)

    # ---- summary ----------------------------------------------------------
    processed = len(records)
    attack_count = int((pred_final == 1).sum())
    benign_count = processed - attack_count
    attack_pct = round(100 * attack_count / processed, 2)
    level_text, level_key = threat_level(attack_pct)

    # confidence histogram (50-100%)
    bins = np.linspace(50, 100, 6)
    conf_values = records["conf"].to_numpy()
    hist_benign = np.histogram(conf_values[pred_final == 0], bins=bins)[0].tolist()
    hist_attack = np.histogram(conf_values[pred_final == 1], bins=bins)[0].tolist()

    # traffic timeline (order of records in the file)
    bucket_count = min(40, processed)
    bucket_ids = np.minimum((np.arange(processed) * bucket_count) // processed, bucket_count - 1)
    timeline_attack = np.bincount(bucket_ids, weights=(pred_final == 1), minlength=bucket_count).astype(int).tolist()
    timeline_total = np.bincount(bucket_ids, minlength=bucket_count).astype(int).tolist()
    timeline_benign = [t - a for t, a in zip(timeline_total, timeline_attack)]

    # top targeted ports among attacks
    top_ports = []
    if attack_count:
        ports = records.loc[records["pred"] == 1, "Destination Port"].astype(int).value_counts().head(6)
        top_ports = [{"port": int(p), "service": service_name(p), "count": int(c)} for p, c in ports.items()]

    summary = {
        "analysis_id": None,
        "source_name": source_name,
        "model": display_name,
        "model_key": model_choice,
        "created": datetime.now().strftime("%d %b %Y, %H:%M"),
        "file_rows": int(file_rows),
        "sample_size": int(sample_size),
        "sampled": bool(sample_size < file_rows),
        "processed_records": processed,
        "skipped_records": skipped,
        "benign_records": benign_count,
        "attack_records": attack_count,
        "attack_percentage": attack_pct,
        "benign_percentage": round(100 - attack_pct, 2),
        "threat_level": level_text,
        "threat_key": level_key,
        "avg_confidence": round(float(conf_values.mean()), 1),
        "low_confidence": int((conf_values < 70).sum()),
        "has_labels": y_true is not None,
        "conf_hist": {"labels": ["50-60", "60-70", "70-80", "80-90", "90-100"], "benign": hist_benign, "attack": hist_attack},
        "timeline": {"benign": timeline_benign, "attack": timeline_attack},
        "top_ports": top_ports,
        "attack_types": [],
        "metrics": None,
        "comparison": [],
    }

    if y_true is not None:
        summary["metrics"] = classification_metrics(y_true, pred_final)
        types = []
        frame = pd.DataFrame({"t": attack_type, "y": y_true, "p": pred_final})
        for name, group in frame[frame["y"] == 1].groupby("t"):
            total = len(group)
            detected = int((group["p"] == 1).sum())
            types.append({"name": name, "total": int(total), "detected": detected,
                          "rate": round(100 * detected / total, 1)})
        types.sort(key=lambda item: item["total"], reverse=True)
        summary["attack_types"] = types

    if model_choice == ENSEMBLE:
        for name in names:
            pm = per_model[name]
            entry = {
                "name": name,
                "attacks": int((pm["pred"] == 1).sum()),
                "seconds": pm["seconds"],
                "metrics": classification_metrics(y_true, pm["pred"]) if y_true is not None else None,
            }
            summary["comparison"].append(entry)
        votes = np.sum([per_model[n]["pred"] for n in names], axis=0)
        summary["unanimous"] = int(((votes == 0) | (votes == len(names))).sum())
    else:
        summary["unanimous"] = None

    summary["seconds"] = round(time.time() - started, 2)
    summary["findings"] = build_findings(summary)

    analysis_id = uuid.uuid4().hex
    summary["analysis_id"] = analysis_id
    analysis_store[analysis_id] = {"summary": summary, "records": records}
    while len(analysis_store) > MAX_STORED:
        analysis_store.popitem(last=False)
    return analysis_id


def render_home(error=None, status=200):
    return render_template(
        "index.html",
        error=error,
        benchmarks=BENCHMARKS,
        cap_options=SAMPLE_CAP_OPTIONS,
        default_cap=DEFAULT_CAP,
        demo_available=os.path.exists(DEMO_PATH),
    ), status


def parse_cap(raw):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_CAP
    return value if value in SAMPLE_CAP_OPTIONS else DEFAULT_CAP


def valid_model_choice(choice):
    return choice == ENSEMBLE or choice in models


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------
@app.route("/")
def home():
    return render_home(error=request.args.get("error"))


@app.route("/predict", methods=["POST"])
def predict():
    file = request.files.get("file")
    choice = request.form.get("model", "")
    cap = parse_cap(request.form.get("cap"))

    if file is None or file.filename == "":
        return render_home("Please select a CSV file to analyze.", 400)
    if not file.filename.lower().endswith(".csv"):
        return render_home("Only .csv files are supported.", 400)
    if not valid_model_choice(choice):
        return render_home("Please choose a classification model.", 400)

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".csv")
    try:
        file.save(tmp)
        tmp.close()
        analysis_id = run_analysis(tmp.name, choice, cap, file.filename)
    except AnalysisError as error:
        return render_home(str(error), 400)
    except Exception as error:  # pragma: no cover - unexpected failures
        app.logger.exception("Analysis failed")
        return render_home(f"Something went wrong while analyzing the file: {error}", 500)
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass

    return redirect(url_for("results", analysis_id=analysis_id), code=303)


@app.route("/demo", methods=["POST"])
def demo():
    choice = request.form.get("model") or ENSEMBLE
    if not valid_model_choice(choice):
        choice = ENSEMBLE
    if not os.path.exists(DEMO_PATH):
        return render_home("The demo dataset is not available.", 404)
    try:
        analysis_id = run_analysis(DEMO_PATH, choice, DEFAULT_CAP, "demo_traffic.csv (CICIDS2017 sample)")
    except AnalysisError as error:
        return render_home(str(error), 400)
    return redirect(url_for("results", analysis_id=analysis_id), code=303)


@app.route("/results/<analysis_id>")
def results(analysis_id):
    entry = analysis_store.get(analysis_id)
    if entry is None:
        return redirect(url_for("home", error="That analysis has expired. Please run it again."))
    return render_template("results.html", summary=entry["summary"], analysis_id=analysis_id)


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    return render_home("That file is too large (limit 300 MB).", 413)


# --------------------------------------------------------------------------
# JSON / download APIs
# --------------------------------------------------------------------------
def get_entry_or_404(analysis_id):
    entry = analysis_store.get(analysis_id)
    if entry is None:
        abort(404)
    return entry


def apply_filters(records, selected_filter, search):
    mask = np.ones(len(records), dtype=bool)
    if selected_filter == "BENIGN":
        mask &= records["pred"].to_numpy() == 0
    elif selected_filter == "ATTACK":
        mask &= records["pred"].to_numpy() == 1
    elif selected_filter == "MISMATCH" and "true" in records:
        mask &= records["true"].to_numpy() != records["pred"].to_numpy()
    elif selected_filter == "LOWCONF":
        mask &= records["conf"].to_numpy() < 70

    if search:
        text = search.strip().lstrip("#")
        if text.isdigit():
            number = int(text)
            mask = mask & ((records["row"].to_numpy() == number) | (
                records["Destination Port"].to_numpy() == number
            ))
        else:
            lowered = text.lower()
            matching_ports = [p for p, s in SERVICES.items() if lowered in s.lower()]
            port_mask = records["Destination Port"].isin(matching_ports).to_numpy().copy()
            if "atype" in records:
                type_mask = records["atype"].str.lower().str.contains(lowered, regex=False).to_numpy()
                port_mask = port_mask | type_mask
            mask = mask & port_mask
    return records[mask]


def record_payload(row, include_details=False):
    port = int(row["Destination Port"])
    payload = {
        "record_number": int(row["row"]),
        "prediction": "ATTACK" if int(row["pred"]) == 1 else "BENIGN",
        "confidence": round(float(row["conf"]), 1),
        "port": port,
        "service": service_name(port),
        "duration": float(row["Flow Duration"]),
        "fwd_packets": int(row["Total Fwd Packets"]),
        "bwd_packets": int(row["Total Backward Packets"]),
        "true_label": None,
        "correct": None,
    }
    if "true" in row:
        payload["true_label"] = str(row["atype"])
        payload["correct"] = bool(int(row["true"]) == int(row["pred"]))
    if include_details:
        payload["details"] = {c: float(row[c]) for c in DETAIL_COLUMNS}
        votes = {}
        for short in MODEL_SHORT.values():
            key = "vote_" + short
            if key in row:
                votes[short] = "ATTACK" if int(row[key]) == 1 else "BENIGN"
        payload["votes"] = votes
    return payload


@app.route("/api/predictions/<analysis_id>")
def get_predictions(analysis_id):
    entry = analysis_store.get(analysis_id)
    if entry is None:
        return jsonify({"error": "Analysis not found. Please upload the dataset again."}), 404

    records = entry["records"]
    selected_filter = request.args.get("filter", "ALL").upper()
    if selected_filter not in {"ALL", "BENIGN", "ATTACK", "MISMATCH", "LOWCONF"}:
        selected_filter = "ALL"
    search = request.args.get("search", "").strip()
    sort = request.args.get("sort", "row")

    try:
        page = max(1, int(request.args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    per_page = 25

    filtered = apply_filters(records, selected_filter, search)
    if sort == "conf_desc":
        filtered = filtered.sort_values("conf", ascending=False, kind="stable")
    elif sort == "conf_asc":
        filtered = filtered.sort_values("conf", ascending=True, kind="stable")

    total = len(filtered)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)
    chunk = filtered.iloc[(page - 1) * per_page: page * per_page]

    return jsonify({
        "records": [record_payload(r) for _, r in chunk.iterrows()],
        "total_records": int(total),
        "current_page": page,
        "total_pages": total_pages,
        "per_page": per_page,
    })


@app.route("/api/predictions/<analysis_id>/record/<int:row_number>")
def get_record(analysis_id, row_number):
    entry = get_entry_or_404(analysis_id)
    records = entry["records"]
    match = records[records["row"] == row_number]
    if match.empty:
        return jsonify({"error": "Record not found."}), 404
    return jsonify(record_payload(match.iloc[0], include_details=True))


@app.route("/api/predictions/<analysis_id>/export")
def export_predictions(analysis_id):
    entry = get_entry_or_404(analysis_id)
    selected_filter = request.args.get("filter", "ALL").upper()
    records = apply_filters(entry["records"], selected_filter, "")

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    header = ["record", "prediction", "confidence_percent", "destination_port", "service",
              "flow_duration", "fwd_packets", "bwd_packets"]
    has_truth = "true" in records
    if has_truth:
        header += ["true_label", "correct"]
    writer.writerow(header)
    for _, row in records.iterrows():
        item = record_payload(row)
        line = [item["record_number"], item["prediction"], item["confidence"], item["port"],
                item["service"], item["duration"], item["fwd_packets"], item["bwd_packets"]]
        if has_truth:
            line += [item["true_label"], item["correct"]]
        writer.writerow(line)

    filename = f"netguard_{selected_filter.lower()}_{analysis_id[:8]}.csv"
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=os.environ.get("PORT") is None)
