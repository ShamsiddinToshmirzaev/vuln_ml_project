#!/usr/bin/env bash
# VulnScan-ML — yordamchi ishga tushirish skripti
set -e
cd "$(dirname "$0")"

case "${1:-help}" in
  install)  pip install -r requirements.txt ;;
  train)    python3 train.py --regen ;;
  web)      python3 webapp/app.py ;;                       # http://127.0.0.1:5000
  demo)     python3 demo_app/vulnerable_app.py ;;          # http://127.0.0.1:5001
  secure)   python3 demo_app/secure_app.py ;;              # http://127.0.0.1:5002
  scan-static)  shift; python3 cli.py static "$@" ;;
  scan-dynamic) shift; python3 cli.py dynamic "$@" ;;
  benchmark)    python3 benchmark.py ;;
  imbalance)    python3 imbalance_study.py "${@:2}" ;;
  *) echo "Foydalanish: ./run.sh {install|train|web|demo|secure|benchmark|scan-static <yo'l>|scan-dynamic <url> --authorize}";;
esac
