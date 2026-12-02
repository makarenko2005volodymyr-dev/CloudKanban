import os
from functools import wraps
from flask import Flask, jsonify, request, session, render_template
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-me")

# Локально — SQLite, у хмарі — PostgreSQL через змінну DATABASE_URL
db_url = os.environ.get("DATABASE_URL", "sqlite:///app.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
db = SQLAlchemy(app)

STATUSES = ("todo", "doing", "done")


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)


class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(10), default="todo", nullable=False)

    def to_dict(self):
        return {"id": self.id, "title": self.title, "status": self.status}


with app.app_context():
    db.create_all()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify(error="Потрібен вхід"), 401
        return f(*args, **kwargs)
    return wrapper


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify(status="ok")  # для перевірки стану платформою


@app.post("/api/register")
def register():
    d = request.get_json() or {}
    name, pwd = d.get("name", "").strip(), d.get("password", "")
    if len(name) < 3 or len(pwd) < 6:
        return jsonify(error="Ім'я від 3 символів, пароль від 6"), 400
    if User.query.filter_by(name=name).first():
        return jsonify(error="Такий користувач вже є"), 409
    u = User(name=name, password_hash=generate_password_hash(pwd))
    db.session.add(u)
    db.session.commit()
    session["user_id"] = u.id
    return jsonify(name=u.name), 201


@app.post("/api/login")
def login():
    d = request.get_json() or {}
    u = User.query.filter_by(name=d.get("name", "").strip()).first()
    if not u or not check_password_hash(u.password_hash, d.get("password", "")):
        return jsonify(error="Невірне ім'я або пароль"), 401
    session["user_id"] = u.id
    return jsonify(name=u.name)


@app.post("/api/logout")
def logout():
    session.clear()
    return "", 204


@app.get("/api/me")
@login_required
def me():
    return jsonify(name=db.session.get(User, session["user_id"]).name)


@app.get("/api/tasks")
@login_required
def list_tasks():
    tasks = Task.query.filter_by(user_id=session["user_id"]).order_by(Task.id).all()
    return jsonify([t.to_dict() for t in tasks])


@app.post("/api/tasks")
@login_required
def create_task():
    title = (request.get_json() or {}).get("title", "").strip()
    if not title:
        return jsonify(error="Порожня назва"), 400
    t = Task(user_id=session["user_id"], title=title[:200])
    db.session.add(t)
    db.session.commit()
    return jsonify(t.to_dict()), 201


@app.patch("/api/tasks/<int:task_id>")
@login_required
def move_task(task_id):
    t = Task.query.filter_by(id=task_id, user_id=session["user_id"]).first_or_404()
    status = (request.get_json() or {}).get("status")
    if status not in STATUSES:
        return jsonify(error="Невірний статус"), 400
    t.status = status
    db.session.commit()
    return jsonify(t.to_dict())


@app.delete("/api/tasks/<int:task_id>")
@login_required
def delete_task(task_id):
    t = Task.query.filter_by(id=task_id, user_id=session["user_id"]).first_or_404()
    db.session.delete(t)
    db.session.commit()
    return "", 204


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)), debug=True)
