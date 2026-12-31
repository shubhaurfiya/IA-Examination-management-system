import os, secrets, sqlite3
from flask import Flask, g, request, session, redirect, abort, flash, render_template_string
from werkzeug.security import generate_password_hash as hashpw, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(16)
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ia.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, name TEXT, password TEXT,
 role TEXT CHECK(role IN ('admin','faculty','student')));
CREATE TABLE IF NOT EXISTS subjects(id INTEGER PRIMARY KEY, code TEXT UNIQUE, title TEXT, faculty_id INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS exams(id INTEGER PRIMARY KEY, subject_id INTEGER REFERENCES subjects(id), ia_no INTEGER,
 date TEXT, room TEXT, max_marks INTEGER CHECK(max_marks>0), UNIQUE(subject_id,ia_no));
CREATE TABLE IF NOT EXISTS marks(exam_id INTEGER REFERENCES exams(id), student_id INTEGER REFERENCES users(id),
 score REAL, PRIMARY KEY(exam_id,student_id));
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def init_db():
    with app.app_context():
        db().executescript(SCHEMA)
        if not db().execute("SELECT 1 FROM users").fetchone():
            for u, n, r in [("admin","Administrator","admin"),("faculty1","Demo Faculty","faculty"),("student1","Demo Student","student")]:
                db().execute("INSERT INTO users(username,name,password,role) VALUES(?,?,?,?)", (u, n, hashpw(u+"123"), r))
        db().commit()

def q(sql, *a): return db().execute(sql, a).fetchall()

def need(*roles):
    if session.get("role") not in roles: abort(403)

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]: abort(400)

def page(body, **kw):
    base = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>IA Exam System</title>
<style>body{font-family:system-ui;max-width:850px;margin:auto;padding:16px}table{width:100%;border-collapse:collapse;margin:12px 0}
td,th{border:1px solid #ccc;padding:6px;text-align:left}input,select,button{padding:7px;margin:3px}nav{border-bottom:2px solid #246;padding-bottom:8px}.msg{color:#a40}</style>
<nav><b>IA Exam System</b> {% if session.uid %}| <a href="/">Home</a> | {{session.name}} ({{session.role}}) | <a href="/logout">Logout</a>{% endif %}</nav>
{% for m in get_flashed_messages() %}<p class=msg>{{m}}</p>{% endfor %}"""
    return render_template_string(base + body, **kw)

C = '<input type=hidden name=csrf value="{{session.csrf}}">'

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear(); session.update(uid=u["id"], role=u["role"], name=u["name"])
            return redirect("/")
        flash("Invalid username or password")
    return page("<h2>Login</h2><form method=post>"+C+"<input name=username placeholder=Username required><input name=password type=password placeholder=Password required><button>Login</button></form>")

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/")
def home():
    if "uid" not in session: return redirect("/login")
    if session["role"] == "student":
        rows = q("""SELECT s.code,s.title,e.ia_no,e.date,e.room,e.max_marks,m.score FROM exams e JOIN subjects s ON s.id=e.subject_id
          LEFT JOIN marks m ON m.exam_id=e.id AND m.student_id=? ORDER BY s.code,e.ia_no""", session["uid"])
        avg = q("""SELECT s.code, ROUND(AVG(m.score*100.0/e.max_marks),1) pct FROM marks m JOIN exams e ON e.id=m.exam_id
          JOIN subjects s ON s.id=e.subject_id WHERE m.student_id=? GROUP BY s.id""", session["uid"])
        return page("""<h2>Timetable and marks</h2><table><tr><th>Subject<th>IA<th>Date<th>Room<th>Marks</tr>
{% for r in rows %}<tr><td>{{r.code}} {{r.title}}<td>{{r.ia_no}}<td>{{r.date}}<td>{{r.room}}<td>{{'-' if r.score is none else r.score}} / {{r.max_marks}}</tr>{% endfor %}</table>
<h3>IA average</h3>{% for a in avg %}<p>{{a.code}}: {{a.pct}}%</p>{% endfor %}""", rows=rows, avg=avg)
    admin = session["role"] == "admin"
    subs = q("SELECT * FROM subjects WHERE ? OR faculty_id=?", admin, session["uid"])
    exams = q("""SELECT e.*,s.code FROM exams e JOIN subjects s ON s.id=e.subject_id WHERE ? OR s.faculty_id=? ORDER BY e.date""", admin, session["uid"])
    body = """<h2>Exams</h2><table><tr><th>Subject<th>IA<th>Date<th>Room<th></tr>
{% for e in exams %}<tr><td>{{e.code}}<td>{{e.ia_no}}<td>{{e.date}}<td>{{e.room}}<td><a href="/marks/{{e.id}}">Marks</a></tr>{% endfor %}</table>
<h3>Schedule exam</h3><form method=post action=/exam>"""+C+"""<select name=subject_id>{% for s in subs %}<option value={{s.id}}>{{s.code}}</option>{% endfor %}</select>
<input name=ia_no type=number min=1 max=3 placeholder="IA no" required><input name=date type=date required><input name=room placeholder=Room required>
<input name=max_marks type=number min=1 value=50 required><button>Add</button></form>"""
    if admin:
        body += """<h3>Add user</h3><form method=post action=/user>"""+C+"""<input name=username placeholder="Username / USN" required><input name=name placeholder=Name required>
<input name=password type=password placeholder=Password required><select name=role><option>student<option>faculty</select><button>Add</button></form>
<h3>Add subject</h3><form method=post action=/subject>"""+C+"""<input name=code placeholder=Code required><input name=title placeholder=Title required>
<select name=faculty_id>{% for f in fac %}<option value={{f.id}}>{{f.name}}</option>{% endfor %}</select><button>Add</button></form>"""
    return page(body, exams=exams, subs=subs, fac=q("SELECT * FROM users WHERE role='faculty'"))

def save(sql, args):
    try:
        db().execute(sql, args); db().commit(); flash("Saved")
    except sqlite3.IntegrityError:
        flash("Not saved: duplicate or invalid entry")
    return redirect("/")

@app.post("/user")
def add_user():
    need("admin"); f = request.form
    if f["role"] not in ("student","faculty"): abort(400)
    return save("INSERT INTO users(username,name,password,role) VALUES(?,?,?,?)", (f["username"], f["name"], hashpw(f["password"]), f["role"]))

@app.post("/subject")
def add_subject():
    need("admin"); f = request.form
    return save("INSERT INTO subjects(code,title,faculty_id) VALUES(?,?,?)", (f["code"], f["title"], f["faculty_id"]))

def own(subject_id):
    need("admin","faculty")
    s = db().execute("SELECT * FROM subjects WHERE id=?", (subject_id,)).fetchone()
    if not s or (session["role"] == "faculty" and s["faculty_id"] != session["uid"]): abort(403)

@app.post("/exam")
def add_exam():
    f = request.form; own(f["subject_id"])
    return save("INSERT INTO exams(subject_id,ia_no,date,room,max_marks) VALUES(?,?,?,?,?)",
                tuple(f[k] for k in ("subject_id","ia_no","date","room","max_marks")))

@app.route("/marks/<int:eid>", methods=["GET","POST"])
def marks(eid):
    need("admin","faculty")
    e = db().execute("SELECT * FROM exams WHERE id=?", (eid,)).fetchone() or abort(404)
    own(e["subject_id"])
    students = q("SELECT u.id,u.username,u.name,m.score FROM users u LEFT JOIN marks m ON m.student_id=u.id AND m.exam_id=? WHERE u.role='student' ORDER BY u.username", eid)
    if request.method == "POST":
        for s in students:
            v = request.form.get(f"s{s['id']}", "").strip()
            if not v: continue
            try: score = float(v)
            except ValueError: score = -1
            if 0 <= score <= e["max_marks"]:
                db().execute("INSERT OR REPLACE INTO marks VALUES(?,?,?)", (eid, s["id"], score))
            else: flash(f"Skipped invalid marks for {s['username']}")
        db().commit(); flash("Valid marks saved")
        return redirect(f"/marks/{eid}")
    return page("<h2>Enter marks (max {{e.max_marks}})</h2><form method=post>"+C+"""<table><tr><th>USN<th>Name<th>Marks</tr>
{% for s in students %}<tr><td>{{s.username}}<td>{{s.name}}<td><input name="s{{s.id}}" type=number step=0.5 min=0 max={{e.max_marks}} value="{{'' if s.score is none else s.score}}"></tr>{% endfor %}</table><button>Save</button></form>""", e=e, students=students)

init_db()
if __name__ == "__main__":
    app.run()
