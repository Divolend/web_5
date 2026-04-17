from flask import Blueprint, render_template, request, make_response
from flask_login import login_required, current_user
from io import StringIO
import csv

from app import db, User, VisitLog, check_rights

bp = Blueprint('visit_log', __name__, url_prefix='/visits')


@bp.route('/')
@login_required
def index():
    page = request.args.get('page', 1, type=int)
    query = VisitLog.query.order_by(VisitLog.created_at.desc())

    if not current_user.is_admin:
        query = query.filter_by(user_id=current_user.id)

    pagination = query.paginate(page=page, per_page=20, error_out=False)
    return render_template('visit_log/index.html', pagination=pagination)


@bp.route('/report/pages')
@check_rights('view_all_logs')
def report_pages():
    stats = db.session.query(
        VisitLog.path,
        db.func.count(VisitLog.id).label('count')
    ).group_by(VisitLog.path).order_by(db.func.count(VisitLog.id).desc()).all()
    return render_template('visit_log/report_pages.html', stats=stats)


@bp.route('/report/pages/export')
@check_rights('view_all_logs')
def export_pages():
    stats = db.session.query(
        VisitLog.path,
        db.func.count(VisitLog.id).label('count')
    ).group_by(VisitLog.path).order_by(db.func.count(VisitLog.id).desc()).all()

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['№', 'Страница', 'Количество посещений'])
    for i, row in enumerate(stats, 1):
        writer.writerow([i, row.path, row.count])

    response = make_response('\ufeff' + output.getvalue())
    response.headers['Content-Type'] = 'text/csv; charset=utf-8'
    response.headers['Content-Disposition'] = 'attachment; filename=pages_report.csv'
    return response


@bp.route('/report/users')
@check_rights('view_all_logs')
def report_users():
    stats = db.session.query(
        VisitLog.user_id,
        db.func.count(VisitLog.id).label('count')
    ).group_by(VisitLog.user_id).order_by(db.func.count(VisitLog.id).desc()).all()

    result = []
    for user_id, count in stats:
        if user_id:
            user = User.query.get(user_id)
            name = user.fio if user else 'Удалённый пользователь'
        else:
            name = 'Неаутентифицированный пользователь'
        result.append({'name': name, 'count': count})

    return render_template('visit_log/report_users.html', stats=result)


@bp.route('/report/users/export')
@check_rights('view_all_logs')
def export_users():
    stats = db.session.query(
        VisitLog.user_id,
        db.func.count(VisitLog.id).label('count')
    ).group_by(VisitLog.user_id).order_by(db.func.count(VisitLog.id).desc()).all()

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['№', 'Пользователь', 'Количество посещений'])
    for i, (user_id, count) in enumerate(stats, 1):
        if user_id:
            user = User.query.get(user_id)
            name = user.fio if user else 'Удалённый пользователь'
        else:
            name = 'Неаутентифицированный пользователь'
        writer.writerow([i, name, count])

    response = make_response('\ufeff' + output.getvalue())
    response.headers['Content-Type'] = 'text/csv; charset=utf-8'
    response.headers['Content-Disposition'] = 'attachment; filename=users_report.csv'
    return response
