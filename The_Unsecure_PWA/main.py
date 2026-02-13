from flask import Flask, render_template, request, redirect, url_for, session
from flask_cors import CORS
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
import user_management as dbHandler
import pyotp
import pyqrcode
import os
import hashlib
import html
from urllib.parse import urlparse, urljoin

app = Flask(__name__)
app.secret_key = "CHANGE_ME"

# CORS – still enabled, but could be restricted further
CORS(app, resources={r"/*": {"origins": "*"}})

# CSRF protection
csrf = CSRFProtect(app)

# CSRF error handler
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    # Fail closed but user-friendly: send back to home/login
    return redirect("/")

# Helper functions
def hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

def is_safe_url(target: str) -> bool:
    host = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    return test.netloc == host.netloc

# 2FA STARTER ROUTE
@app.route("/start_2fa")
def start_2fa():
    user_secret = pyotp.random_base32()
    session["2fa_secret"] = user_secret
    return redirect(url_for("enable_2fa"))


# 2FA QR CODE PAGE
@app.route("/enable_2fa")
def enable_2fa():
    if "2fa_secret" not in session:
        return redirect("/")

    secret = session["2fa_secret"]

    otp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name="UnsecurePWAUser",
        issuer_name="Unsecure PWA Company"
    )   

    qr = pyqrcode.create(otp_uri)
    qr_path = "static/qr.png"
    qr.png(qr_path, scale=5)

    return render_template("enable_2fa.html", qr_path=qr_path)


# VERIFY 2FA TOKEN
@app.route("/verify_2fa", methods=["POST"])
def verify_2fa():
    token = request.form["token"]
    secret = session.get("2fa_secret")

    if not secret:
        return redirect("/")

    totp = pyotp.TOTP(secret)

    if totp.verify(token):
        session["2fa_passed"] = True
        return redirect("/success.html")
    else:
        return "Invalid 2FA code. Try again."


# SUCCESS / FEEDBACK
@app.route("/success.html", methods=["POST", "GET"])
def addFeedback():
    # Require 2FA before accessing this page
    if not session.get("2fa_passed"):
        return redirect("/start_2fa")

    # Open redirect protection
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        if is_safe_url(url):
            return redirect(url, code=302)

    if request.method == "POST":
        raw_feedback = request.form["feedback"]
        # XSS mitigation
        clean_feedback = html.escape(raw_feedback)
        dbHandler.insertFeedback(clean_feedback)
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value=session.get("user"))

    dbHandler.listFeedback()
    return render_template("/success.html", state=True, value=session.get("user"))

# SIGNUP
# ---------------------------
@app.route("/signup.html", methods=["POST", "GET"])
def signup():
    # Open redirect protection
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        if is_safe_url(url):
            return redirect(url, code=302)

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        dob = request.form["dob"]

        # Store hashed password instead of plaintext
        hashed_pw = hash_password(password)
        dbHandler.insertUser(username, hashed_pw, dob)

        return render_template("/index.html")

    return render_template("/signup.html")

# LOGIN / HOME
# ---------------------------
@app.route("/index.html", methods=["POST", "GET"])
@app.route("/", methods=["POST", "GET"])
def home():
    # Open redirect protection
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        if is_safe_url(url):
            return redirect(url, code=302)

    if request.method == "GET":
        msg = request.args.get("msg", "")
        return render_template("/index.html", msg=msg)

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # Compare hashed password
        isLoggedIn = dbHandler.retrieveUsers(username, hash_password(password))

        if isLoggedIn:
            session["user"] = username
            session["2fa_passed"] = False
            return redirect("/start_2fa")
        else:
            return render_template("/index.html", msg="Invalid credentials")

    return render_template("/index.html")


if __name__ == "__main__":
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.run(debug=True, host="0.0.0.0", port=5000)
