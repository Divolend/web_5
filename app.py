from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from functools import wraps
import re
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'secret-key-flask-lab5')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к этой странице необходимо авторизоваться.'
login_manager.login_message_category = 'warning'


class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    last_name = db.Column(db.String(100), nullable=True)
    first_name = db.Column(db.String(100), nullable=False)
    middle_name = db.Column(db.String(100), nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)

    role = db.relationship('Role', backref='users')

    @property
    def fio(self):
        parts = []
        if self.last_name:
            parts.append(self.last_name)
        parts.append(self.first_name)
        if self.middle_name:
            parts.append(self.middle_name)
        return ' '.join(parts)

    @property
    def is_admin(self):
        return self.role is not None and self.role.name == 'Администратор'

    def can(self, action, target=None):
        if action in ('create', 'delete', 'view_all_logs'):
            return self.is_admin
        if action in ('edit', 'view'):
            if self.is_admin:
                return True
            if target is not None and target.id == self.id:
                return True
            return False
        return False


class VisitLog(db.Model):
    __tablename__ = 'visit_logs'
    id = db.Column(db.Integer, primary_key=True)
    path = db.Column(db.String(100), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)

    user = db.relationship('User', backref='visits')


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def check_rights(action):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                flash('У вас недостаточно прав для доступа к данной странице.', 'danger')
                return redirect(url_for('index'))

            target_user = None
            if 'user_id' in kwargs:
                target_user = User.query.get(kwargs['user_id'])

            if not current_user.can(action, target_user):
                flash('У вас недостаточно прав для доступа к данной странице.', 'danger')
                return redirect(url_for('index'))

            return f(*args, **kwargs)
        return wrapper
    return decorator


@app.before_request
def log_visit():
    if request.endpoint == 'static':
        return
    try:
        log = VisitLog(
            path=request.path,
            user_id=current_user.id if current_user.is_authenticated else None
        )
        db.session.add(log)
        db.session.commit()
    except Exception:
        db.session.rollback()


def validate_login_field(value):
    errors = []
    if not value:
        errors.append('Поле не может быть пустым')
        return errors
    if len(value) < 5:
        errors.append('Логин должен содержать не менее 5 символов')
    if not re.match(r'^[a-zA-Z0-9]+$', value):
        errors.append('Логин должен состоять только из латинских букв и цифр')
    return errors


def validate_password_field(value):
    errors = []
    if not value:
        errors.append('Поле не может быть пустым')
        return errors
    if len(value) < 8:
        errors.append('Пароль должен содержать не менее 8 символов')
    if len(value) > 128:
        errors.append('Пароль должен содержать не более 128 символов')
    if not re.search(r'[A-ZА-ЯЁ]', value):
        errors.append('Пароль должен содержать хотя бы одну заглавную букву')
    if not re.search(r'[a-zа-яё]', value):
        errors.append('Пароль должен содержать хотя бы одну строчную букву')
    if not re.search(r'[0-9]', value):
        errors.append('Пароль должен содержать хотя бы одну цифру')
    if ' ' in value:
        errors.append('Пароль не должен содержать пробелы')
    allowed = re.compile(r'^[a-zA-Zа-яА-ЯёЁ0-9~!?@#$%^&*_\-+\(\)\[\]\{\}<>/\\|"\'\.,:;]+$')
    if not allowed.match(value):
        errors.append('Пароль содержит недопустимые символы')
    return errors


@app.route('/')
def index():
    users = User.query.all()
    return render_template('index.html', users=users)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        login_val = request.form.get('login', '')
        password = request.form.get('password', '')
        user = User.query.filter_by(login=login_val).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            flash('Вы успешно вошли в систему.', 'success')
            next_page = request.args.get('next')
            return redirect(next_page or url_for('index'))
        flash('Неверный логин или пароль.', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))


@app.route('/users/<int:user_id>')
@check_rights('view')
def view_user(user_id):
    user = User.query.get_or_404(user_id)
    return render_template('view_user.html', user=user)


@app.route('/users/create', methods=['GET', 'POST'])
@check_rights('create')
def create_user():
    roles = Role.query.all()

    if request.method == 'POST':
        login_val = request.form.get('login', '').strip()
        password = request.form.get('password', '')
        last_name = request.form.get('last_name', '').strip()
        first_name = request.form.get('first_name', '').strip()
        middle_name = request.form.get('middle_name', '').strip()
        role_id = request.form.get('role_id') or None

        errors = {}
        login_errors = validate_login_field(login_val)
        if login_errors:
            errors['login'] = login_errors

        password_errors = validate_password_field(password)
        if password_errors:
            errors['password'] = password_errors

        if not last_name:
            errors['last_name'] = ['Поле не может быть пустым']
        if not first_name:
            errors['first_name'] = ['Поле не может быть пустым']

        if not errors:
            existing = User.query.filter_by(login=login_val).first()
            if existing:
                errors['login'] = ['Пользователь с таким логином уже существует']

        if errors:
            return render_template('create_user.html', roles=roles, errors=errors,
                                   login=login_val, last_name=last_name,
                                   first_name=first_name, middle_name=middle_name,
                                   role_id=role_id)

        try:
            user = User(
                login=login_val,
                password_hash=generate_password_hash(password),
                last_name=last_name or None,
                first_name=first_name,
                middle_name=middle_name or None,
                role_id=int(role_id) if role_id else None
            )
            db.session.add(user)
            db.session.commit()
            flash('Пользователь успешно создан.', 'success')
            return redirect(url_for('index'))
        except Exception:
            db.session.rollback()
            flash('При сохранении данных возникла ошибка.', 'danger')
            return render_template('create_user.html', roles=roles, errors=errors,
                                   login=login_val, last_name=last_name,
                                   first_name=first_name, middle_name=middle_name,
                                   role_id=role_id)

    return render_template('create_user.html', roles=roles, errors={},
                           login='', last_name='', first_name='',
                           middle_name='', role_id='')


@app.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@check_rights('edit')
def edit_user(user_id):
    user = User.query.get_or_404(user_id)
    roles = Role.query.all()

    if request.method == 'POST':
        last_name = request.form.get('last_name', '').strip()
        first_name = request.form.get('first_name', '').strip()
        middle_name = request.form.get('middle_name', '').strip()
        role_id = request.form.get('role_id') or None

        errors = {}
        if not last_name:
            errors['last_name'] = ['Поле не может быть пустым']
        if not first_name:
            errors['first_name'] = ['Поле не может быть пустым']

        if errors:
            return render_template('edit_user.html', user=user, roles=roles, errors=errors,
                                   last_name=last_name, first_name=first_name,
                                   middle_name=middle_name, role_id=role_id)

        try:
            user.last_name = last_name or None
            user.first_name = first_name
            user.middle_name = middle_name or None
            if current_user.is_admin:
                user.role_id = int(role_id) if role_id else None
            db.session.commit()
            flash('Данные пользователя успешно обновлены.', 'success')
            return redirect(url_for('index'))
        except Exception:
            db.session.rollback()
            flash('При сохранении данных возникла ошибка.', 'danger')
            return render_template('edit_user.html', user=user, roles=roles, errors=errors,
                                   last_name=last_name, first_name=first_name,
                                   middle_name=middle_name, role_id=role_id)

    return render_template('edit_user.html', user=user, roles=roles, errors={},
                           last_name=user.last_name or '', first_name=user.first_name,
                           middle_name=user.middle_name or '',
                           role_id=str(user.role_id) if user.role_id else '')


@app.route('/users/<int:user_id>/delete', methods=['POST'])
@check_rights('delete')
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    try:
        db.session.delete(user)
        db.session.commit()
        flash('Пользователь успешно удалён.', 'success')
    except Exception:
        db.session.rollback()
        flash('При удалении пользователя возникла ошибка.', 'danger')
    return redirect(url_for('index'))


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        old_password = request.form.get('old_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        errors = {}
        if not check_password_hash(current_user.password_hash, old_password):
            errors['old_password'] = ['Неверный пароль']

        password_errors = validate_password_field(new_password)
        if password_errors:
            errors['new_password'] = password_errors

        if new_password != confirm_password:
            errors['confirm_password'] = ['Пароли не совпадают']

        if errors:
            return render_template('change_password.html', errors=errors)

        try:
            current_user.password_hash = generate_password_hash(new_password)
            db.session.commit()
            flash('Пароль успешно изменён.', 'success')
            return redirect(url_for('index'))
        except Exception:
            db.session.rollback()
            flash('При смене пароля возникла ошибка.', 'danger')

    return render_template('change_password.html', errors={})


from visit_log import bp as visit_log_bp
app.register_blueprint(visit_log_bp)


with app.app_context():
    db.create_all()
    if not Role.query.first():
        db.session.add_all([
            Role(name='Администратор', description='Полный доступ к системе'),
            Role(name='Пользователь', description='Базовый доступ'),
        ])
        db.session.commit()
    if not User.query.first():
        db.session.add_all([
            User(
                login='admin',
                password_hash=generate_password_hash('Qwerty123'),
                last_name='Иванов',
                first_name='Иван',
                middle_name='Иванович',
                role_id=1
            ),
            User(
                login='user1',
                password_hash=generate_password_hash('Qwerty123'),
                last_name='Петров',
                first_name='Пётр',
                middle_name='Петрович',
                role_id=2
            ),
        ])
        db.session.commit()


