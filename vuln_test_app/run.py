"""Ishga tushirish nuqtasi: python run.py  ->  http://127.0.0.1:5001"""
from app.main import create_app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)
