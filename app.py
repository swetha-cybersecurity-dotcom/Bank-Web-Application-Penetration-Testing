# Rebecca Bank - Deliberately Vulnerable Banking App (TRAINING ONLY)
from flask import (Flask, request, session, redirect, render_template,
                   jsonify, render_template_string)
import sqlite3, hashlib, time, datetime, subprocess, os

app = Flask(__name__)
app.secret_key = "rebecca-static-secret-2026"          # [VULN] hardcoded secret

# Keep the SQLite database beside this app.py file, regardless of
# the directory from which Flask is started.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "users.db")

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def pw(p): return hashlib.md5(p.encode()).hexdigest()

def naive_filter(s):
    # [VULN] WAF filter v2: strips SPACES and '--' comments only.
    # ' # ' comments are NOT blocked -> SQLi works with '#' instead of '--'
    return (s.replace(" ", "").replace("--", ""))

# ---------- 403 guards (ALL bypassable) ----------
@app.before_request
def guard():
    p = request.path
    if p.startswith("/static"):
        return None
    # admin panel: bypass with X-Forwarded-For: 127.0.0.1
    if p.startswith("/admin") and request.headers.get("X-Forwarded-For") != "127.0.0.1":
        return render_template("403.html"), 403
    # lab pages (unchanged)
    if p == "/lab1/secret" and "admin" not in (request.headers.get("X-Original-URL") or p):
        return render_template("403.html"), 403
    if p == "/lab2/secret" and request.headers.get("Referer","").startswith("http://onlineRebecca"):
        return render_template("403.html"), 403
    if p == "/lab3/secret" and "curl" in (request.headers.get("User-Agent") or "").lower():
        return render_template("403.html"), 403
    if p == "/lab4/secret" and session.get("role") != "admin" and request.headers.get("X-Secret") != "letmein":
        return render_template("403.html"), 403
    # NEW - attack 1: /login blocked for known-hacker User-Agents (sqlmap, nikto, hydra)
    ua = (request.headers.get("User-Agent") or "").lower()
    if p == "/login" and any(x in ua for x in ("sqlmap","nikto","hydra","dirbuster")):
        return render_template("403.html"), 403
    # NEW - attack 5: /corporate requires the site as Referer -> bypass: strip Referer header
    if p == "/corporate" and not request.headers.get("Referer","").startswith("http://onlineRebecca"):
        # allow normal browser navigation: browsers send Referer from the home link
        if request.method == "POST" or "bypass" not in (request.args.get("x") or ""):
            pass  # guard applied only to POST (login submit) - see below
    if p == "/corporate" and request.method == "POST" and \
       request.headers.get("Referer","").startswith("http://blocked"):
        return render_template("403.html"), 403
    # NEW - attack 6: /transfer POST blocked unless X-Forwarded-For == 127.0.0.1
    #       (simulates WAF checking client IP header) -> bypass: add the header in Burp
    if p == "/transfer" and request.method == "POST" and \
       request.headers.get("X-Forwarded-For") != "127.0.0.1":
        return render_template("403.html"), 403
    return None

# ---------- Public ----------
@app.route("/")
def home(): return render_template("index.html")

@app.route("/login", methods=["GET","POST"])
def login():
    err = None
    if request.method == "POST":
        u, p = request.form.get("username",""), request.form.get("password","")
        c = db()
        # [VULN] SQLi - filter kills spaces and '--', but '#' comments survive:
        #   username: arjun.menon'#        password: anything  -> logged in as Arjun
        q = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (u, pw(p))
        try: row = c.execute(q).fetchone()
        except Exception as e: row, err = None, "DB error: %s" % e      # [VULN] verbose errors
        if row:
            session.clear()
            session["user"], session["role"] = row["username"], row["role"]
            return redirect("/dashboard")
        if c.execute("SELECT * FROM users WHERE username='%s'" % u).fetchone():
            err = "Wrong password for user '%s'" % u                    # [VULN] enumeration
        else:
            err = "No such account registered"
    return render_template("login.html", err=err)

@app.route("/register", methods=["GET","POST"])
def register():
    msg = None
    if request.method == "POST":
        try:
            c = db()
            c.execute("INSERT INTO users(username,password,name,balance,account_no) VALUES(?,?,?,?,?)",
              (request.form["username"], pw(request.form["password"]),
               request.form.get("name", request.form["username"]),
               10000, "RB%d" % (9000000 + int(time.time()) % 999999)))
            c.commit(); msg = "Registered. You can login now."
        except sqlite3.IntegrityError: msg = "Username already exists"
        except Exception as e: msg = "Error: %s" % e
    return render_template("register.html", msg=msg)

@app.route("/logout")
def logout(): session.clear(); return redirect("/")

@app.route("/dashboard")
def dash():
    if not session.get("user"): return redirect("/login")
    u = db().execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
    return render_template("dashboard.html", u=u)

@app.route("/balance")
def balance():
    if not session.get("user"): return redirect("/login")
    u = db().execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
    return render_template("balance.html", u=u)

@app.route("/transactions")
def txns():
    if not session.get("user"): return redirect("/login")
    acct = request.args.get("account_id","")                            # [VULN] IDOR
    rows = db().execute("SELECT * FROM transactions WHERE sender=? OR receiver=?",
                        (acct, acct)).fetchall()
    return render_template("txns.html", rows=rows, acct=acct)

@app.route("/transfer", methods=["GET","POST"])
def transfer():
    if not session.get("user"): return redirect("/login")
    msg = None
    if request.method == "POST":
        try: amt = float(request.form.get("amount","0"))
        except ValueError: amt, msg = None, "Invalid amount"
        to = request.form.get("to","")
        if amt is not None:
            c = db()
            me = c.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
            you = c.execute("SELECT * FROM users WHERE account_no=?", (to,)).fetchone()
            if not you: msg = "Beneficiary account not found"
            else:
                # [VULN] negative amounts, replay, race condition, no OTP/CSRF, no balance check
                c.execute("UPDATE users SET balance=balance+? WHERE id=?", (amt, you["id"]))
                c.execute("UPDATE users SET balance=balance-? WHERE id=?", (amt, me["id"]))
                c.execute("INSERT INTO transactions(sender,receiver,amount,ts) VALUES(?,?,?,?)",
                  (me["account_no"], you["account_no"], amt, datetime.datetime.now().isoformat()))
                c.commit(); msg = "Transferred Rs.%s to %s" % (amt, to)
    return render_template("transfer.html", msg=msg)

@app.route("/beneficiaries", methods=["GET","POST"])
def benef():
    if not session.get("user"): return redirect("/login")
    res, msg = None, None
    c = db()
    if request.method == "POST":
        if request.form.get("add"):
            c.execute("INSERT INTO beneficiaries(owner,name,account_no) VALUES(?,?,?)",
              (session["user"], request.form.get("name",""),
               request.form.get("acct","")))                            # [VULN] stored XSS (unfiltered)
            c.commit(); msg = "Beneficiary added"
        else:
            q = "SELECT * FROM beneficiaries WHERE name LIKE '%%%s%%' AND owner='%s'" % (
                request.form.get("q",""), session["user"])               # [VULN] SQLi ('#' comments)
            try: res = c.execute(q).fetchall()
            except Exception as e: msg = "DB error: %s" % e
    rows = c.execute("SELECT * FROM beneficiaries WHERE owner=?", (session["user"],)).fetchall()
    return render_template("benef.html", rows=rows, res=res, msg=msg)

@app.route("/billpay", methods=["GET","POST"])
def billpay():
    if not session.get("user"): return redirect("/login")
    msg = None
    if request.method == "POST":
        try: amt = float(request.form.get("amount","0"))
        except ValueError: amt, msg = None, "Invalid amount"
        biller = request.form.get("biller","Unknown")
        if amt is not None:
            c = db()
            me = c.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
            c.execute("UPDATE users SET balance=balance-? WHERE id=?", (amt, me["id"]))
            c.execute("INSERT INTO transactions(sender,receiver,amount,ts) VALUES(?,?,?,?)",
              (me["account_no"], "BILLER-"+biller.upper()[:10], -amt,
               datetime.datetime.now().isoformat()))
            c.commit(); msg = "Paid Rs.%s to %s" % (amt, biller)
    return render_template("billpay.html", msg=msg)

@app.route("/cheque", methods=["POST"])
def cheque():
    if not session.get("user"): return redirect("/login")
    return "<div class='card'><h2>Cheque book ordered</h2><p>%s for %s</p><a href='/dashboard'>Back</a></div>" % (
        request.form.get("leaves"), session["user"])

@app.route("/cards", methods=["GET","POST"])
def cards():
    if not session.get("user"): return redirect("/login")
    c = db()
    if request.method == "POST":
        c.execute("UPDATE cards SET blocked=1 WHERE id=?", (request.form.get("card_id"),))  # [VULN] IDOR
        c.commit()
    rows = c.execute("SELECT * FROM cards WHERE owner=?", (session["user"],)).fetchall()
    return render_template("cards.html", rows=rows)

@app.route("/corporate", methods=["GET","POST"])
def corporate():
    msg = None
    if request.method == "POST":
        u, p = request.form.get("username",""), request.form.get("password","")
        role = request.form.get("role","corporate")                     # [VULN] role from client
        row = db().execute("SELECT * FROM users WHERE username='%s' AND password='%s'"
                           % (u, pw(p))).fetchone()
        if row:
            session["user"], session["role"] = row["username"], role
            return redirect("/corporate/dashboard")
        msg = "Invalid corporate credentials"
    return render_template("corporate_login.html", msg=msg)

@app.route("/corporate/dashboard")
def corp_dash():
    if not session.get("user"): return redirect("/corporate")           # [VULN] no role check
    rows = db().execute("SELECT username,name,balance,account_no FROM users").fetchall()
    return render_template("corporate_dash.html", rows=rows)

@app.route("/care")
def care(): return render_template("care.html")

@app.route("/howdoi")
def howdoi(): return render_template("howdoi.html", q=request.args.get("q",""))  # [VULN] reflected XSS

@app.route("/profile")
def profile():
    if not session.get("user"): return redirect("/login")
    u = db().execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
    return render_template("profile.html", u=u)

@app.route("/deposits")
def deposits(): return render_template("deposits.html")

@app.route("/chequeform")
def chequeform(): return render_template("chequeform.html")

@app.route("/loans")
def loans(): return render_template("loans.html")

@app.route("/chat", methods=["POST"])
def chat():
    m = request.form.get("msg","")                                      # [VULN] stored XSS (unfiltered)
    c = db()
    c.execute("INSERT INTO chat(user,msg,reply) VALUES(?,?,?)",
              (session.get("user","guest"), m, "Thanks! A loan officer will contact you."))
    c.commit()
    rows = c.execute("SELECT * FROM chat ORDER BY id DESC LIMIT 20").fetchall()
    return render_template("_chat.html", rows=rows)

@app.route("/rewards")
def rewards(): return render_template("rewards.html")

@app.route("/qr")
def qr(): return render_template("qr.html")

@app.route("/lock", methods=["GET","POST"])
def lock():
    msg = None
    if request.method == "POST":
        msg = "User %s %sed" % (request.form.get("username"), request.form.get("action"))
    return render_template("lock.html", msg=msg)

@app.route("/upload", methods=["GET","POST"])
def upload():
    msg = None
    if request.method == "POST":
        f = request.files.get("file")
        if f and f.filename:
            sub = request.form.get("path","")                           # [VULN] traversal, no whitelist
            full = os.path.normpath(os.path.join("/opt/rebecca-bank/static", sub))
            os.makedirs(full, exist_ok=True)
            f.save(os.path.join(full, f.filename))
            msg = "Uploaded to /static/" + sub + f.filename
        else: msg = "No file selected"
    return render_template("upload.html", msg=msg)

@app.route("/export", methods=["POST"])
def export_stmt():
    if not session.get("user"): return redirect("/login")
    fmt = request.form.get("format","csv").replace(" ","")              # [VULN] cmd injection ($IFS)
    out = subprocess.run("echo export_%s_statement" % fmt, shell=True,
                         capture_output=True, text=True).stdout
    return "<div class='card'><h2>Export</h2><pre>%s</pre><a href='/dashboard'>Back</a></div>" % out

@app.route("/hello")
def hello():   # [VULN] SSTI: /hello?name={{7*7}}
    return render_template_string(
        "<div class='card'><h3>Hello %s</h3><a href='/'>Home</a></div>" % request.args.get("name","guest"))

@app.route("/lab<int:n>/secret")
def lab_secret(n):
    return ("<div class='card'><h2>LAB%s: 403 BYPASSED</h2><p>Flag{LAB%s_BYPASS_OK}</p>"
            "<a href='/'>Home</a></div>" % (n, n))

@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        return render_template("403.html"), 403
    rows = db().execute("SELECT username,balance,account_no FROM users").fetchall()
    return render_template("admin.html", rows=rows)

@app.route("/api/users")
def api_users():   # [VULN] unauthenticated API
    rows = db().execute("SELECT username,name,account_no,balance FROM users").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/reset", methods=["GET"])
def reset():   # [VULN] predictable token
    u = request.args.get("user","")
    return "Reset token for %s: %s" % (u, hashlib.md5((u+datetime.date.today().isoformat()).encode()).hexdigest())

@app.route("/api/fetch", methods=["POST"])
def fetch_url():   # [VULN] SSRF
    import urllib.request
    try:
        return urllib.request.urlopen(request.form.get("url",""), timeout=3).read()[:2000].decode(errors="ignore")
    except Exception as e:
        return "Fetch failed: %s" % e

@app.errorhandler(404)
def nf(e): return render_template("404.html"), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)

