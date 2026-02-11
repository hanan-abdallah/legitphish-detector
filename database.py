import sqlite3

def init_db():
    conn = sqlite3.connect("phishing_logs.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS logs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 url TEXT,
                 result TEXT)""")
    conn.commit()
    conn.close()

def log_result(url, result):
    conn = sqlite3.connect("phishing_logs.db")
    c = conn.cursor()
    c.execute("INSERT INTO logs (url, result) VALUES (?, ?)", (url, result))
    conn.commit()
    conn.close()
