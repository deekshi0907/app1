from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3, bcrypt, pyotp

app = Flask(__name__)
app.secret_key = "supersecretkey"
app.config["SESSION_TYPE"] = "filesystem"

# --- Database Setup ---
def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    secret TEXT
                )""")
    conn.commit()
    conn.close()

init_db()

@app.route("/")
def home():
    return redirect(url_for("register"))


# --- Registration ---
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if not username or not password:
            flash("All fields are required!")
            return redirect(url_for("register"))

        hashed_pw = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        secret = pyotp.random_base32()  # For manual 2FA setup

        try:
            conn = sqlite3.connect("database.db")
            c = conn.cursor()
            c.execute("INSERT INTO users (username, password, secret) VALUES (?, ?, ?)",
                      (username, hashed_pw, secret))
            conn.commit()
            conn.close()
            flash(f"Registration successful! Your 2FA secret is: {secret}. Add this to your authenticator app.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists!")
            return redirect(url_for("register"))

    return render_template("register.html")

# --- Login ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute("SELECT id, password, secret FROM users WHERE username=?", (username,))
        user = c.fetchone()
        conn.close()

        if user and bcrypt.checkpw(password.encode("utf-8"), user[1]):
            session["user_id"] = user[0]
            session["username"] = username
            session["secret"] = user[2]
            return redirect(url_for("two_factor"))
        else:
            flash("Invalid credentials!")
            return redirect(url_for("login"))

    return render_template("login.html")

# --- Two-Factor Authentication ---
@app.route("/2fa", methods=["GET", "POST"])
def two_factor():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        otp = request.form["otp"]
        totp = pyotp.TOTP(session["secret"])
        if totp.verify(otp):
            session["authenticated"] = True
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid OTP!")
            return redirect(url_for("two_factor"))

    return render_template("2fa.html")

# --- Dashboard ---
@app.route("/dashboard")
def dashboard():
    if "authenticated" in session and session["authenticated"]:
        return render_template("dashboard.html", username=session["username"])
    return redirect(url_for("login"))

# --- Logout ---
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)
