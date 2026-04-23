from flask import Flask, render_template, request, redirect, session, jsonify
import mysql.connector
import bcrypt
import pyotp
import qrcode
import jwt
import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = "supersecretkey"

# DB connection
db = mysql.connector.connect(
    host="localhost",
    user="root",
    password="",
    database="auth_system"
)
cursor = db.cursor(dictionary=True)

JWT_SECRET = "jwtsecret"

# -------------------------------
# TOKEN DECORATOR
# -------------------------------
def token_required(role=None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            token = request.headers.get("Authorization")

            if not token:
                return "Token missing"

            try:
                data = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])

                if role and data["role"] != role:
                    return "Access denied"

            except:
                return "Invalid token"

            return f(*args, **kwargs)
        return wrapper
    return decorator

# -------------------------------
# REGISTER
# -------------------------------
@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        secret = pyotp.random_base32()

        cursor.execute(
            "INSERT INTO users (name,email,password,role,twofa_secret) VALUES (%s,%s,%s,%s,%s)",
            (name,email,hashed,role,secret)
        )
        db.commit()

        # QR code
        totp_uri = pyotp.TOTP(secret).provisioning_uri(email, issuer_name="SecureApp")
        img = qrcode.make(totp_uri)
        img.save("static/qr.png")

        session['email'] = email

        return redirect('/qr')

    return render_template('register.html')

# -------------------------------
# SHOW QR
# -------------------------------
@app.route('/qr')
def qr():
    return render_template('qr.html')

# -------------------------------
# LOGIN
# -------------------------------
@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()

        if user and bcrypt.checkpw(password.encode(), user['password'].encode()):
            session['temp_user'] = user['email']
            return redirect('/verify')

        return "Login Failed"

    return render_template('login.html')

# -------------------------------
# VERIFY 2FA
# -------------------------------
@app.route('/verify', methods=['GET','POST'])
def verify():
    if request.method == 'POST':
        code = request.form['code']
        email = session.get('temp_user')

        cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()

        totp = pyotp.TOTP(user['twofa_secret'])

        if totp.verify(code):
            payload = {
                "email": user['email'],
                "role": user['role'],
                "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
            }

            token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")

            return f"Login Success<br>Token: {token}"

        return "Invalid 2FA Code"

    return render_template('verify.html')

# -------------------------------
# ROUTES
# -------------------------------
@app.route('/admin')
@token_required("Admin")
def admin():
    return "Admin Page"

@app.route('/manager')
@token_required("Manager")
def manager():
    return "Manager Page"

@app.route('/profile')
@token_required("User")
def profile():
    return "User Page"

# -------------------------------
app.run(debug=True)