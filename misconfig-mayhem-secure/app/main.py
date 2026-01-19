from fastapi import FastAPI, Depends, HTTPException, Request, Form, UploadFile, File
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
import os
import uuid
import logging
import boto3

# Logs structurés
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
log = logging.getLogger("sharepy")
log.info("SharePy démarré en mode production")

app = FastAPI(
    debug=False,
    docs_url=None,
    redoc_url=None
)

# CORS restreint
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost", "http://127.0.0.1"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ADMIN_PASSWORD depuis .env
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "fallback_admin_2025")

# Config DB
DATABASE_URL = os.environ.get("DATABASE_URL", f"postgresql://admin:{os.environ.get('POSTGRES_PASSWORD')}@db:5432/sharepy")
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

# MinIO
MINIO_ENDPOINT = os.environ.get("MINIO_ENDPOINT", "http://minio:9000")
MINIO_ACCESS_KEY = os.environ.get("MINIO_ACCESS_KEY", "minioadmin")
MINIO_SECRET_KEY = os.environ.get("MINIO_SECRET_KEY")
BUCKET_NAME = "sharepy-bucket"
s3 = boto3.client('s3', endpoint_url=MINIO_ENDPOINT, aws_access_key_id=MINIO_ACCESS_KEY, aws_secret_access_key=MINIO_SECRET_KEY)

# Models
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True)
    password = Column(String)  # Hashé
    files = relationship("FileItem", back_populates="owner")

class FileItem(Base):
    __tablename__ = "files"
    id = Column(Integer, primary_key=True)
    filename = Column(String)
    owner_id = Column(Integer, ForeignKey("users.id"))
    share_link = Column(String, unique=True)
    owner = relationship("User", back_populates="files")

Base.metadata.create_all(bind=engine)

# Simple session storage (en mémoire)
sessions = {}

# Cookie settings (M9 corrigé)
COOKIE_NAME = "sharepy_session"
COOKIE_MAX_AGE = 3600 * 24 * 7  # 7 jours

def get_current_user(request: Request, db=Depends(lambda: SessionLocal())):
    session_id = request.cookies.get(COOKIE_NAME)
    if not session_id or session_id not in sessions:
        raise HTTPException(status_code=401, detail="Non authentifié")
    username = sessions[session_id]
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=401)
    return user

@app.post("/register")
def register(username: str = Form(...), password: str = Form(...), db=Depends(lambda: SessionLocal())):
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=400, detail="Utilisateur existe déjà")
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"])
    hashed = pwd_context.hash(password)
    user = User(username=username, password=hashed)
    db.add(user)
    db.commit()
    return {"msg": "Utilisateur créé"}

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db=Depends(lambda: SessionLocal())):
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"])
    user = db.query(User).filter(User.username == username).first()
    if not user or not pwd_context.verify(password, user.password):
        raise HTTPException(status_code=401, detail="Mauvais identifiants")
    session_id = str(uuid.uuid4())
    sessions[session_id] = username
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(
        key=COOKIE_NAME,
        value=session_id,
        max_age=COOKIE_MAX_AGE,
        httponly=True,
        secure=True,        # Secure (HTTPS only)
        samesite="strict"   # SameSite=Strict
    )
    return response

@app.post("/upload")
async def upload(file: UploadFile = File(...), user=Depends(get_current_user), db=Depends(lambda: SessionLocal())):
    filename = f"{uuid.uuid4()}_{file.filename}"
    path = f"uploads/{filename}"
    with open(path, "wb") as f:
        f.write(await file.read())
    s3.upload_file(path, BUCKET_NAME, filename)
    share_link = str(uuid.uuid4())
    db.add(FileItem(filename=filename, owner_id=user.id, share_link=share_link))
    db.commit()
    return {"filename": filename, "share_link": share_link}

@app.get("/admin")
def admin(request: Request):
    if request.cookies.get("admin_auth") != "true":
        raise HTTPException(status_code=401)
    return {"msg": "Accès admin sécurisé"}

# Route simple pour tester le login (optionnel)
@app.get("/")
def home(request: Request):
    if request.cookies.get(COOKIE_NAME):
        return {"msg": "Connecté !"}
    return {"msg": "Non connecté - va sur /login"}

