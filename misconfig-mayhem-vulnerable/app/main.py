from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware  # Pour M7
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
import os
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta, timezone
import boto3
from fastapi.responses import FileResponse
import uuid

app = FastAPI(debug=True)  # M2: Debug True + stack traces

# M7: CORS wildcard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Wildcard origins (vulnérable)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# M1: Mot de passe admin en clair dans code
ADMIN_PASSWORD = "adminpassword123"

# Configs (en env pour DB/MinIO)
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://admin:password123@db:5432/sharepy")
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

JWT_SECRET = os.environ.get("JWT_SECRET", "secret123")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

MINIO_ENDPOINT = os.environ.get("MINIO_ENDPOINT", "http://minio:9000")
MINIO_ACCESS_KEY = os.environ.get("MINIO_ACCESS_KEY", "minioadmin")
MINIO_SECRET_KEY = os.environ.get("MINIO_SECRET_KEY", "miniopassword")
BUCKET_NAME = "sharepy-bucket"
s3 = boto3.client('s3', endpoint_url=MINIO_ENDPOINT, aws_access_key_id=MINIO_ACCESS_KEY, aws_secret_access_key=MINIO_SECRET_KEY)

# Models
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    files = relationship("FileItem", back_populates="owner")

class FileItem(Base):
    __tablename__ = "files"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String)
    owner_id = Column(Integer, ForeignKey("users.id"))
    share_link = Column(String, unique=True)
    owner = relationship("User", back_populates="files")

Base.metadata.create_all(bind=engine)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, JWT_SECRET, algorithm=ALGORITHM)

async def get_current_user(token: str = Depends(oauth2_scheme), db=Depends(get_db)):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@app.post("/register")
def register(username: str = Form(...), password: str = Form(...), db=Depends(get_db)):
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=400, detail="Username already registered")
    hashed_password = get_password_hash(password)
    user = User(username=username, hashed_password=hashed_password)
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"msg": "User created"}

@app.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db=Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/upload")
async def upload_file(file: UploadFile = File(...), current_user=Depends(get_current_user), db=Depends(get_db)):
    filename = f"{uuid.uuid4()}_{file.filename}"
    with open(f"uploads/{filename}", "wb") as f:
        f.write(await file.read())
    s3.upload_file(f"uploads/{filename}", BUCKET_NAME, filename)  # To MinIO
    share_link = str(uuid.uuid4())
    file_item = FileItem(filename=filename, owner_id=current_user.id, share_link=share_link)
    db.add(file_item)
    db.commit()
    return {"filename": filename, "share_link": share_link}

@app.get("/download/{filename}")
def download_file(filename: str, current_user=Depends(get_current_user)):
    return FileResponse(f"uploads/{filename}")

@app.get("/share/{share_link}")
def share_file(share_link: str, db=Depends(get_db)):
    file = db.query(FileItem).filter(FileItem.share_link == share_link).first()
    if not file:
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(f"uploads/{file.filename}")

@app.get("/admin")
def admin(password: str):
    if password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid admin password")
    return {"msg": "Admin access granted (vulnerable!)"}