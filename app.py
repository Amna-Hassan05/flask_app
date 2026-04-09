# -------------------- IMPORTS --------------------
import os
from dotenv import load_dotenv   # Task 4: Environment Variables

from flask import Flask, render_template, redirect, request, abort
from flask_sqlalchemy import SQLAlchemy

from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField
from wtforms.validators import DataRequired, Length, Regexp

# Task 1: Security Headers
from flask_talisman import Talisman

# Task 2: Rate Limiting
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Task 3: File Upload Security
from werkzeug.utils import secure_filename

# -------------------- LOAD ENV VARIABLES --------------------
load_dotenv()

app = Flask(__name__)

# Task 4: Use environment variables instead of hardcoding secrets
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# File upload folder config
app.config['UPLOAD_FOLDER'] = 'static/uploads'

# -------------------- SECURITY HEADERS --------------------
# Task 1: Prevent clickjacking, XSS etc.
Talisman(app, force_https=False)

# -------------------- RATE LIMITER --------------------
# Task 2: Prevent brute-force attacks
limiter = Limiter(get_remote_address, app=app,
                  default_limits=["200 per day", "50 per hour"])

# -------------------- DATABASE --------------------
db = SQLAlchemy(app)

# -------------------- DATABASE MODEL --------------------
class Users(db.Model):
    sno = db.Column(db.Integer, primary_key=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)

    # Task 5: RBAC (admin role)
    is_admin = db.Column(db.Boolean, default=False)

    def __repr__(self):
        return f"{self.sno} - {self.fname}"


# -------------------- FORM VALIDATION --------------------
class UserForm(FlaskForm):
    fname = StringField('First Name', validators=[
        DataRequired(),
        Length(min=2, max=20),
        Regexp("^[A-Za-z]*$", message="Only letters allowed")
    ])
    
    lname = StringField('Last Name', validators=[
        DataRequired(),
        Length(min=2, max=20),
        Regexp("^[A-Za-z]*$", message="Only letters allowed")
    ])
    
    submit = SubmitField('Submit')


# -------------------- HOME ROUTE --------------------
@app.route("/", methods=['GET','POST'])
def home():

    form = UserForm()

    if form.validate_on_submit():
        entry = Users(
            fname=form.fname.data,
            lname=form.lname.data
        )
        db.session.add(entry)
        db.session.commit()

    allUsers = Users.query.all()

    return render_template("index.html", form=form, allUsers=allUsers)


# -------------------- DELETE ROUTE --------------------
@app.route('/delete/<int:sno>')
def delete(sno):

    user = Users.query.filter_by(sno=sno).first()
    if user:
        db.session.delete(user)
        db.session.commit()

    return redirect("/")


# -------------------- UPDATE ROUTE --------------------
@app.route('/update/<int:sno>', methods=['GET', 'POST'])
def update(sno):

    user = Users.query.filter_by(sno=sno).first()
    form = UserForm(obj=user)

    if form.validate_on_submit():
        user.fname = form.fname.data
        user.lname = form.lname.data
        db.session.commit()

        return redirect("/")

    return render_template("update.html", form=form)


# -------------------- FILE UPLOAD --------------------
# Task 3: Secure File Upload

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/upload', methods=['GET','POST'])
def upload_file():

    if request.method == 'POST':
        file = request.files['file']

        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            return "File uploaded successfully"

        return "Invalid file type"

    return render_template("upload.html")


# -------------------- RATE LIMITED LOGIN --------------------
# Task 2: Only 5 attempts per minute
@app.route('/login', methods=['GET','POST'])
@limiter.limit("5 per minute")
def login():
    return "Login route (rate limited)"


# -------------------- RBAC (ADMIN ONLY) --------------------
# Task 5: Role-Based Access Control

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Simple check (no flask-login used)
        user = Users.query.first()  # simulate logged-in user
        if not user or not user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


@app.route('/admin')
@admin_required
def admin_panel():
    return "Admin Access Granted"


# -------------------- ERROR HANDLING --------------------
@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404

@app.errorhandler(500)
def server_error(e):
    return render_template("500.html"), 500

@app.errorhandler(403)
def forbidden(e):
    return "403 Forbidden - Admin Only", 403


# -------------------- RUN --------------------
if __name__ == "__main__":
    app.run(debug=True, port=5001)