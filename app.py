from flask import Flask, render_template, redirect, url_for, request, session
import random
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from itsdangerous import URLSafeTimedSerializer, SignatureExpired
from database import db
import bcrypt

from database import db  # your DB connection

app = Flask(__name__)
app.secret_key = 'notes@22'

s = URLSafeTimedSerializer(app.secret_key)


SMTP_EMAIL = "kodadinesh18@gmail.com"
SMTP_PASSWORD = "cmjm tyyz cmuq vlkx"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

def send_email(subject, receiver_email, body):
    try:
        msg = MIMEMultipart()
        msg["From"] = SMTP_EMAIL
        msg["To"] = receiver_email
        msg["Subject"] = subject

        msg.attach(MIMEText(body, "plain"))

        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_EMAIL, SMTP_PASSWORD)
        server.sendmail(SMTP_EMAIL, receiver_email, msg.as_string())
        server.quit()

        return True
    except Exception as e:
        print("Email Error:", e)
        return False

def generate_otp():
    return str(random.randint(100000, 999999))


def send_otp_email(name, email, otp):
    body = f"Hello {name}!\n\nYour OTP is: {otp}\n\n- Notes Management System"
    return send_email("OTP Verification", email, body)


@app.route('/')
def home():
    return render_template('home.html')


# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        fullname = request.form['fullname']
        email = request.form['email']
        password = request.form['password']

        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        cursor = db.cursor(buffered=True)
        cursor.execute("SELECT email FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()

        if user:
            cursor.close()
            return render_template('register.html', info="Email Already Registered")

        cursor.execute(
    "INSERT INTO users (username, email, password, two_step) VALUES (%s, %s, %s, %s)",
    (fullname, email, hashed_password, False))

        db.commit()
        cursor.close()

        return redirect(url_for('login', success="Registered Successfully!"))


    return render_template('register.html')


# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    # capture success message from redirected register route
    success_message = request.args.get('success')

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        # ensure user is always defined
        user = None
        cursor = None
        try:
            cursor = db.cursor(buffered=True)
            # fetch two_step flag too (user[3] will be two_step)
            cursor.execute("SELECT id, username, password, two_step FROM users WHERE email=%s", (email,))
            user = cursor.fetchone()
        except Exception as e:
            # log the DB error and show a generic error to the user
            print("DB error during login:", e)
            if cursor:
                cursor.close()
            return render_template('login.html', error="Something went wrong. Try again later.")
        finally:
            if cursor:
                cursor.close()

        # now safely check user (user is None or a tuple)
        if user and bcrypt.checkpw(password.encode('utf-8'), user[2].encode('utf-8')):
            # user tuple: (id, username, password, two_step)
            session['user_id'] = user[0]
            session['name'] = user[1]
            session['email'] = email
            # ensure two_step stored as bool
            session['two_step'] = bool(user[3]) if len(user) > 3 else False

            if session['two_step']:
                # generate OTP and require verification
                session['otp'] = generate_otp()
                if send_otp_email(user[1], email, session['otp']):
                    return redirect(url_for('otpverify'))
                else:
                    return render_template('login.html', error="Failed to send OTP")
            else:
                # no two-step verification enabled: mark verified and go to dashboard
                session['Verified Login'] = True
                return redirect(url_for('dashboard'))
        else:
            # invalid credentials
            return render_template('login.html', error="Invalid Email or Password")

    # GET request: show login page and any success message
    return render_template('login.html', success=success_message)

# ---------------- OTP VERIFY ----------------
@app.route('/otpverify', methods=['GET', 'POST'])
def otpverify():
    if request.method == 'POST':
        otp = request.form['otp']
        if otp == session.get('otp'):
            session.pop('otp',None)
            session['Verified Login']=True
            return redirect(url_for('dashboard'))
        else:
            return render_template('otpverify.html', info="Invalid OTP")
    return render_template('otpverify.html')


# ---------------- FORGOT PASSWORD ----------------
@app.route('/forgetpassword', methods=['GET', 'POST'])
def forgetpassword():
    if request.method == 'POST':
        email = request.form["email"]

        cursor = db.cursor(buffered=True)
        cursor.execute("SELECT email FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            token = s.dumps(email, salt='password-reset-salt')
            reset_url = url_for('resetpassword', token=token, _external=True)

            msg = Message('Password Reset Request', recipients=[email])
            msg.body = f'Click the link to reset your password:\n\n{reset_url}\n\nLink expires in 1 hour.'
            mail.send(msg)

            return render_template('forgetpassword.html', info="Password reset link sent to your email.")
        else:
            return render_template('forgetpassword.html', info="Email not registered.")

    return render_template('forgetpassword.html')

#----------------Toggle-Two_step----------------------
@app.route('/toggle_two_step', methods=['POST'])
def toggle_two_step():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    # value sent from form (string "true"/"false") or missing -> toggle server-side
    requested = request.form.get('two_step')  # "true" or "false" or None

    # prefer explicit toggle value if provided, else flip current
    if requested is not None:
        new_flag = True if requested.lower() in ('1', 'true', 'on') else False
    else:
        # flip current value in DB/session
        current = bool(session.get('two_step', False))
        new_flag = not current

    cursor = db.cursor()
    cursor.execute("UPDATE users SET two_step=%s WHERE id=%s", (1 if new_flag else 0, user_id))
    db.commit()
    cursor.close()

    # update session flag so navbar shows correct state
    session['two_step'] = new_flag

    # If request came from AJAX, return JSON; else redirect back
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return { 'two_step': new_flag }
    return redirect(request.referrer or url_for('dashboard'))

# ---------------- RESET PASSWORD ----------------
@app.route('/resetpassword/<token>', methods=['GET', 'POST'])
def resetpassword(token):
    try:
        email = s.loads(token, salt='password-reset-salt', max_age=3600)
    except SignatureExpired:
        return render_template('forgetpassword.html', info="Reset link expired. Request a new one.")

    if request.method == 'POST':
        newpassword = request.form['newpassword']
        confirmpassword = request.form['confirmpassword']

        if newpassword == confirmpassword:
            hashed_password = bcrypt.hashpw(newpassword.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

            cursor = db.cursor(buffered=True)
            cursor.execute("UPDATE users SET password=%s WHERE email=%s", (hashed_password, email))
            db.commit()
            cursor.close()

            return redirect(url_for('login'))

        return render_template('resetpassword.html', info="Passwords do not match")

    return render_template('resetpassword.html')

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

#-----------------DashBoard----------------
@app.route('/dashboard')
def dashboard():
    if 'Verified Login' in session and 'user_id' in session:
        user_id=session['user_id']
        cursor=db.cursor(dictionary=True)
        query="SELECT * from notes WHERE user_id= %s ORDER BY created_at DESC"
        cursor.execute(query,(user_id,))
        notes=cursor.fetchall()
        cursor.close()
        return render_template('dashboard.html',username=session['name'],notes=notes)
    return redirect(url_for('login'))


# ------------------ Create Note ------------------
@app.route('/createnote', methods=['POST'])
def create_note():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # reconnect if connection dropped
    try:
        if not db.is_connected():
            db.reconnect(attempts=3, delay=2)
    except Exception as e:
        print("DB reconnect failed:", e)
        return redirect(url_for('dashboard'))

    cursor = db.cursor()

    title = request.form.get('title', '').strip() or 'Untitled'
    content = request.form.get('content', '').strip()
    user_id = session['user_id']

    if not content:
        cursor.close()
        return redirect(url_for('dashboard'))

    cursor.execute(
        "INSERT INTO notes (user_id, title, content, created_at) VALUES (%s, %s, %s, NOW())",
        (user_id, title, content)
    )
    db.commit()
    cursor.close()

    return redirect(url_for('dashboard'))



#------------------deletenote-------------

@app.route('/deletenote/<int:note_id>')
def delete_note(note_id):
    if 'user_id' in session:
        cursor = db.cursor()
        cursor.execute("DELETE FROM notes WHERE id=%s AND user_id=%s", (note_id, session['user_id']))
        db.commit()
    return redirect(url_for('dashboard'))

#---------------editnote--------------
@app.route('/editnote/<int:note_id>', methods=['GET', 'POST'])
def edit_note(note_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    

    cursor = db.cursor(dictionary=True)


    if request.method == 'POST':
        new_content = request.form.get('content')
        cursor.execute("UPDATE notes SET content=%s WHERE id=%s AND user_id=%s", (new_content, note_id, session['user_id']))
        db.commit()
        return redirect(url_for('dashboard'))
    
    
    
    cursor.execute("SELECT * FROM notes WHERE id=%s AND user_id=%s", (note_id, session['user_id']))
    note = cursor.fetchone()
    cursor.close()
    if note:
        return render_template('editnote.html', note=note)
    
    
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(debug=True)
