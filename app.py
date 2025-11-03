from flask import Flask, render_template, request, redirect, url_for, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Email, Length, Regexp, EqualTo, ValidationError
from datetime import timedelta
from functools import wraps
import bleach
import re

# --------------------
# App & security config
# --------------------
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SECRET_KEY'] = 'replace_this_with_a_real_random_secret'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# For local testing set False; set True in production under HTTPS
app.config['SESSION_COOKIE_SECURE'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
csrf.init_app(app)

# --------------------
# Models
# --------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    def set_password(self, plain):
        self.password_hash = bcrypt.generate_password_hash(plain).decode('utf-8')

    def check_password(self, plain):
        return bcrypt.check_password_hash(self.password_hash, plain)


class Contact(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    email = db.Column(db.String(120))
    phone = db.Column(db.String(30))
    message = db.Column(db.Text)

with app.app_context():
    db.create_all()

# --------------------
# Forms (validation)
# --------------------
name_re = r"^[A-Za-z\s'\-]{1,80}$"

def validate_password_strength(form, field):
    """Validate password contains uppercase, lowercase, number, and special character"""
    password = field.data
    if not re.search(r'[A-Z]', password):
        raise ValidationError('Password must contain at least one uppercase letter.')
    if not re.search(r'[a-z]', password):
        raise ValidationError('Password must contain at least one lowercase letter.')
    if not re.search(r'[0-9]', password):
        raise ValidationError('Password must contain at least one number.')
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        raise ValidationError('Password must contain at least one special character.')

class RegisterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[
        DataRequired(), 
        Length(min=8, message='Password must be at least 8 characters long.'),
        validate_password_strength
    ])
    confirm = PasswordField('Confirm Password', validators=[
        DataRequired(), 
        EqualTo('password', message='Passwords must match.')
    ])
    submit = SubmitField('Register')

    def validate_email(self, field):
        if User.query.filter_by(email=field.data.lower().strip()).first():
            raise ValidationError('Email already registered.')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ContactForm(FlaskForm):
    name = StringField('Name', validators=[
        DataRequired(), 
        Regexp(name_re, message="Invalid characters in name"), 
        Length(max=80)
    ])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    phone = StringField('Phone', validators=[DataRequired(), Length(min=6, max=30)])
    message = TextAreaField('Message', validators=[DataRequired(), Length(max=2000)])
    submit = SubmitField('Send')

# --------------------
# Helpers: sanitize input
# --------------------
ALLOWED_TAGS = []   # no HTML allowed in messages
ALLOWED_ATTRS = {}

def sanitize_text(s: str) -> str:
    if not s:
        return s
    return bleach.clean(s, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)

# --------------------
# Login required decorator
# --------------------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --------------------
# Session behaviour
# --------------------
@app.before_request
def make_session_permanent():
    session.permanent = True


@app.context_processor
def inject_year():
    from datetime import datetime
    return {'current_year': datetime.now().year}


# --------------------
# Routes
# --------------------
@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        password = form.password.data
        user = User(email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        password = form.password.data
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            # Clear old session and create new one (prevent session fixation)
            session.clear()
            session['user_id'] = user.id
            session.permanent = True
            return redirect(url_for('contact'))
        return render_template('login.html', form=form, error="Invalid credentials")
    return render_template('login.html', form=form)

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect(url_for('home'))

@app.route('/contact', methods=['GET', 'POST'])
@login_required
def contact():
    form = ContactForm()
    if form.validate_on_submit():
        name = sanitize_text(form.name.data.strip())
        email = form.email.data.strip().lower()
        phone = sanitize_text(form.phone.data.strip())
        message = sanitize_text(form.message.data.strip())
        new_contact = Contact(name=name, email=email, phone=phone, message=message)
        db.session.add(new_contact)
        db.session.commit()
        return render_template('contact.html', form=form, success="Message saved successfully.")
    return render_template('contact.html', form=form)

@app.route('/messages')
@login_required
def messages():
    contacts = Contact.query.order_by(Contact.id.desc()).all()
    return render_template('messages.html', contacts=contacts)

@app.route('/users')
@login_required
def users():
    # Show registered users but DO NOT expose plaintext passwords.
    users = User.query.order_by(User.id.desc()).all()
    return render_template('users.html', users=users)

# --------------------
# Custom error handlers (avoid information disclosure)
# --------------------
@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(e):
    # log exception server-side if desired (not shown here)
    return render_template('500.html'), 500

# --------------------
# Run app (debug disabled to avoid stack traces in browser)
# --------------------
if __name__ == '__main__':
    app.run(debug=False)
