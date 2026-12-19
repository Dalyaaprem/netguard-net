---
title: NetGuard AI
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---

# NetGuard AI - Network Intrusion Detection

Flask app that classifies CICIDS2017 network flows as BENIGN or ATTACK with
Random Forest, KNN and Linear SVM (or all three combined).

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000 and click "Try demo data", or upload your own
CICIDS2017 CSV (for example from dataset/MachineLearningCVE).

## Project layout
    app.py                  Flask backend, analysis pipeline, JSON/CSV APIs
    models/                 Saved models, scaler and feature list (.pkl)
    sample_data/            Demo CSV (5,826 real CICIDS2017 flows with labels)
    templates/              index.html, results.html, icon sprite, nav
    static/css/app.css      Single design system for both pages
    static/js/              network.js (hero), main.js, results.js, vendor/chart.umd.js
    notebooks/              Training notebook
    dataset/                (not needed at runtime; keep your copy here)
