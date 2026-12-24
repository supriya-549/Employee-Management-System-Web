import os
import io
import csv
import base64
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import psycopg2
from psycopg2.extras import RealDictCursor

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deployment")
DATABASE_URL = os.environ.get("DATABASE_URL")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")

def db():
    return psycopg2.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ["DB_PORT"]),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        sslmode="require",
        cursor_factory=RealDictCursor
    )

def init_db():
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS app_users (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS employees (
                    emp_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    salary NUMERIC(12,2) NOT NULL CHECK (salary >= 0),
                    photo_data TEXT,
                    photo_mime TEXT
                )
            """)
            cur.execute("SELECT id FROM app_users WHERE username=%s", (ADMIN_USERNAME,))
            if not cur.fetchone():
                cur.execute(
                    "INSERT INTO app_users (username, password_hash) VALUES (%s, %s)",
                    (ADMIN_USERNAME, generate_password_hash(ADMIN_PASSWORD))
                )

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/", methods=["GET"])
def index():
    if "username" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("dashboard"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM app_users WHERE username=%s", (username,))
                user = cur.fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["username"] = username
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    q = request.args.get("q", "").strip()
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS total, COUNT(DISTINCT department) AS departments, COALESCE(AVG(salary),0) AS average FROM employees")
            stats = cur.fetchone()
            if q:
                cur.execute("""
                    SELECT emp_id, name, department, salary
                    FROM employees
                    WHERE emp_id ILIKE %s OR name ILIKE %s OR department ILIKE %s
                    ORDER BY name
                """, (f"%{q}%", f"%{q}%", f"%{q}%"))
            else:
                cur.execute("SELECT emp_id, name, department, salary FROM employees ORDER BY name")
            employees = cur.fetchall()
    return render_template("dashboard.html", stats=stats, employees=employees, q=q)

@app.route("/employee/add", methods=["POST"])
@login_required
def add_employee():
    emp_id = request.form.get("emp_id", "").strip()
    name = request.form.get("name", "").strip()
    department = request.form.get("department", "").strip()
    salary = request.form.get("salary", "").strip()
    photo = request.files.get("photo")
    if not all([emp_id, name, department, salary]):
        flash("Please fill in all required employee details.", "error")
        return redirect(url_for("dashboard"))
    try:
        salary_value = float(salary)
        if salary_value < 0:
            raise ValueError()
    except ValueError:
        flash("Enter a valid non-negative salary.", "error")
        return redirect(url_for("dashboard"))
    photo_data, photo_mime = None, None
    if photo and photo.filename:
        if photo.mimetype not in ("image/jpeg", "image/png", "image/webp"):
            flash("Photo must be JPG, PNG, or WEBP.", "error")
            return redirect(url_for("dashboard"))
        raw = photo.read(3 * 1024 * 1024 + 1)
        if len(raw) > 3 * 1024 * 1024:
            flash("Photo must be 3 MB or smaller.", "error")
            return redirect(url_for("dashboard"))
        photo_data, photo_mime = base64.b64encode(raw).decode("ascii"), photo.mimetype
    try:
        with db() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO employees (emp_id,name,department,salary,photo_data,photo_mime)
                    VALUES (%s,%s,%s,%s,%s,%s)
                """, (emp_id,name,department,salary_value,photo_data,photo_mime))
        flash("Employee added successfully.", "success")
    except psycopg2.errors.UniqueViolation:
        flash("That Employee ID already exists.", "error")
    return redirect(url_for("dashboard"))

@app.route("/employee/<emp_id>/update", methods=["POST"])
@login_required
def update_employee(emp_id):
    name = request.form.get("name", "").strip()
    department = request.form.get("department", "").strip()
    salary = request.form.get("salary", "").strip()
    photo = request.files.get("photo")
    try:
        salary_value = float(salary)
        if not name or not department or salary_value < 0:
            raise ValueError()
    except ValueError:
        flash("Enter valid name, department, and salary.", "error")
        return redirect(url_for("dashboard"))
    with db() as conn:
        with conn.cursor() as cur:
            if photo and photo.filename:
                raw = photo.read(3 * 1024 * 1024 + 1)
                if photo.mimetype not in ("image/jpeg", "image/png", "image/webp") or len(raw) > 3 * 1024 * 1024:
                    flash("Use a JPG, PNG, or WEBP photo up to 3 MB.", "error")
                    return redirect(url_for("dashboard"))
                cur.execute("""
                    UPDATE employees SET name=%s, department=%s, salary=%s, photo_data=%s, photo_mime=%s
                    WHERE emp_id=%s
                """, (name,department,salary_value,base64.b64encode(raw).decode("ascii"),photo.mimetype,emp_id))
            else:
                cur.execute("""
                    UPDATE employees SET name=%s, department=%s, salary=%s WHERE emp_id=%s
                """, (name,department,salary_value,emp_id))
            changed = cur.rowcount
    flash("Employee updated." if changed else "Employee not found.", "success" if changed else "error")
    return redirect(url_for("dashboard"))

@app.route("/employee/<emp_id>/delete", methods=["POST"])
@login_required
def delete_employee(emp_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM employees WHERE emp_id=%s", (emp_id,))
            changed = cur.rowcount
    flash("Employee deleted." if changed else "Employee not found.", "success" if changed else "error")
    return redirect(url_for("dashboard"))

@app.route("/employee/<emp_id>/photo")
@login_required
def employee_photo(emp_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT photo_data, photo_mime FROM employees WHERE emp_id=%s", (emp_id,))
            row = cur.fetchone()
    if not row or not row["photo_data"]:
        return "", 404
    return send_file(io.BytesIO(base64.b64decode(row["photo_data"])), mimetype=row["photo_mime"])

@app.route("/export")
@login_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Employee ID", "Name", "Department", "Salary"])
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT emp_id,name,department,salary FROM employees ORDER BY name")
            for row in cur.fetchall():
                writer.writerow([row["emp_id"], row["name"], row["department"], row["salary"]])
    mem = io.BytesIO(output.getvalue().encode("utf-8-sig"))
    mem.seek(0)
    return send_file(mem, mimetype="text/csv", as_attachment=True, download_name="employees.csv")

@app.route("/import", methods=["POST"])
@login_required
def import_csv():
    file = request.files.get("file")
    if not file or not file.filename.lower().endswith(".csv"):
        flash("Choose a CSV file to import.", "error")
        return redirect(url_for("dashboard"))
    try:
        stream = io.StringIO(file.stream.read().decode("utf-8-sig"))
        reader = csv.DictReader(stream)
        count = 0
        with db() as conn:
            with conn.cursor() as cur:
                for row in reader:
                    emp_id = (row.get("emp_id") or row.get("Employee ID") or row.get("ID") or "").strip()
                    name = (row.get("name") or row.get("Name") or "").strip()
                    department = (row.get("department") or row.get("Department") or "").strip()
                    salary = float(row.get("salary") or row.get("Salary") or 0)
                    if emp_id and name and department and salary >= 0:
                        cur.execute("""
                            INSERT INTO employees (emp_id,name,department,salary)
                            VALUES (%s,%s,%s,%s)
                            ON CONFLICT (emp_id) DO UPDATE SET
                            name=EXCLUDED.name, department=EXCLUDED.department, salary=EXCLUDED.salary
                        """, (emp_id,name,department,salary))
                        count += 1
        flash(f"Imported or updated {count} employee record(s).", "success")
    except Exception as exc:
        flash(f"Could not import CSV: {exc}", "error")
    return redirect(url_for("dashboard"))

@app.route("/print/<emp_id>")
@login_required
def print_employee(emp_id):
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT emp_id,name,department,salary FROM employees WHERE emp_id=%s", (emp_id,))
            employee = cur.fetchone()
    if not employee:
        flash("Employee not found.", "error")
        return redirect(url_for("dashboard"))
    return render_template("print.html", employee=employee)

# Vercel imports this module as the WSGI application.
try:
    init_db()
except Exception as e:
    # Allows the app to load and show a clear setup error when env vars are not configured.
    print("Database initialization skipped:", e)

if __name__ == "__main__":
    app.run(debug=True)
