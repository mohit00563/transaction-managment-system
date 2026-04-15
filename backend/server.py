from fastapi import FastAPI, APIRouter, HTTPException, Depends, status, UploadFile, File
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone, timedelta
from passlib.context import CryptContext
from jose import JWTError, jwt
import razorpay
from fastapi_mail import FastMail, MessageSchema, ConnectionConfig
import random
import base64
import httpx
import json

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT settings
SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'your-secret-key-change-in-production')
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1440  # 24 hours

# Razorpay client
razorpay_key_id = os.environ.get('RAZORPAY_KEY_ID', '')
razorpay_key_secret = os.environ.get('RAZORPAY_KEY_SECRET', '')
razorpay_client = razorpay.Client(auth=(razorpay_key_id, razorpay_key_secret)) if razorpay_key_id else None

# Security
security = HTTPBearer()

app = FastAPI()
api_router = APIRouter(prefix="/api")

# ============ MAIL CONFIG ============

conf = ConnectionConfig(
    MAIL_USERNAME=os.environ.get("MAIL_USERNAME"),
    MAIL_PASSWORD=os.environ.get("MAIL_PASSWORD"),
    MAIL_FROM=os.environ.get("MAIL_FROM"),
    MAIL_PORT=int(os.environ.get("MAIL_PORT", 587)),
    MAIL_SERVER=os.environ.get("MAIL_SERVER"),
    MAIL_FROM_NAME=os.environ.get("MAIL_FROM_NAME"),
    MAIL_STARTTLS=True,
    MAIL_SSL_TLS=False,
    USE_CREDENTIALS=True,
)

# In-memory OTP store: { email: { "otp": "123456", "expires_at": datetime } }
otp_store = {}

# ============ MODELS ============

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    email: EmailStr
    role: str  # admin, broker, client
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class OTPRequest(BaseModel):
    email: EmailStr

class UserCreate(BaseModel):
    name: str
    email: EmailStr
    password: str
    otp: str  # OTP is now required at registration

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Property(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str
    price: float
    token_amount: float
    location: str
    image_url: str
    status: str = "available"  # available, booked
    broker_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class PropertyCreate(BaseModel):
    title: str
    description: str
    price: float
    token_amount: float
    location: str
    image_url: str

class PropertyUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    price: Optional[float] = None
    token_amount: Optional[float] = None
    location: Optional[str] = None
    image_url: Optional[str] = None
    status: Optional[str] = None

class TokenTransaction(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    property_id: str
    client_id: str
    broker_id: str
    token_amount: float
    razorpay_order_id: Optional[str] = None
    razorpay_payment_id: Optional[str] = None
    payment_status: str = "pending"  # pending, success, failed
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class PaymentOrderRequest(BaseModel):
    property_id: str
    amount: float

class PaymentVerifyRequest(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str
    property_id: str
    transaction_id: str

class Token(BaseModel):
    access_token: str
    token_type: str
    user: User

class Analytics(BaseModel):
    total_properties: int
    total_bookings: int
    total_revenue: float
    available_properties: int

class RoleUpdate(BaseModel):
    role: str

# ============ DOCUMENT VERIFICATION MODELS ============

class DocumentVerification(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    broker_id: str
    property_id: Optional[str] = None
    document_type: str  # e.g. "sale_deed", "registry", "noc", "title_deed", "other"
    file_name: str
    file_type: str  # "image" or "pdf"
    # AI analysis results
    is_authentic: Optional[bool] = None
    authenticity_score: Optional[float] = None  # 0-100
    detected_doc_type: Optional[str] = None
    extracted_details: Optional[Dict[str, Any]] = None  # owner_name, area, price, etc.
    cross_check_result: Optional[str] = None  # result of cross-checking with property listing
    fraud_flags: Optional[List[str]] = None  # list of suspicious findings
    ai_summary: Optional[str] = None
    # Admin decision
    status: str = "pending"  # pending, approved, rejected
    admin_note: Optional[str] = None
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class DocumentStatusUpdate(BaseModel):
    status: str  # approved or rejected
    admin_note: Optional[str] = None

# ============ AUTH UTILITIES ============

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")

    user_doc = await db.users.find_one({"id": user_id}, {"_id": 0})
    if user_doc is None:
        raise HTTPException(status_code=401, detail="User not found")

    if isinstance(user_doc['created_at'], str):
        user_doc['created_at'] = datetime.fromisoformat(user_doc['created_at'])

    return User(**user_doc)

# ============ OTP UTILITIES ============

def generate_otp():
    return str(random.randint(100000, 999999))

async def send_otp_email(email: str, otp: str):
    message = MessageSchema(
        subject="Your OTP Code – Verify Your Email",
        recipients=[email],
        body=f"""Hello,

Your One-Time Password (OTP) for registration is:

    {otp}

This OTP is valid for 5 minutes. Do not share it with anyone.

If you did not request this, please ignore this email.
""",
        subtype="plain"
    )
    fm = FastMail(conf)
    await fm.send_message(message)

# ============ AUTH ROUTES ============

@api_router.post("/auth/send-otp")
async def send_otp(otp_request: OTPRequest):
    """Step 1 of registration: request an OTP to verify email ownership."""
    # Check if email is already registered
    existing_user = await db.users.find_one({"email": otp_request.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    otp = generate_otp()
    otp_store[otp_request.email] = {
        "otp": otp,
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=5)
    }

    await send_otp_email(otp_request.email, otp)
    return {"message": "OTP sent to your email. It expires in 5 minutes."}


@api_router.post("/auth/register", response_model=Token)
async def register(user_input: UserCreate):
    """Step 2 of registration: submit details + OTP to create account."""

    # ── OTP verification ──────────────────────────────────────────────
    stored = otp_store.get(user_input.email)

    if not stored:
        raise HTTPException(
            status_code=400,
            detail="OTP not requested for this email. Please request an OTP first."
        )

    if datetime.now(timezone.utc) > stored["expires_at"]:
        otp_store.pop(user_input.email, None)
        raise HTTPException(
            status_code=400,
            detail="OTP has expired. Please request a new one."
        )

    if stored["otp"] != user_input.otp:
        raise HTTPException(status_code=400, detail="Invalid OTP. Please try again.")

    # Clear OTP after successful verification
    otp_store.pop(user_input.email, None)
    # ─────────────────────────────────────────────────────────────────

    # Check if user already exists (race condition guard)
    existing_user = await db.users.find_one({"email": user_input.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    # First user becomes admin automatically, others default to client
    user_count = await db.users.count_documents({})
    assigned_role = "admin" if user_count == 0 else "client"

    # Create user
    user = User(
        name=user_input.name,
        email=user_input.email,
        role=assigned_role
    )

    user_doc = user.model_dump()
    user_doc['created_at'] = user_doc['created_at'].isoformat()
    user_doc['password_hash'] = get_password_hash(user_input.password)

    await db.users.insert_one(user_doc)

    access_token = create_access_token(data={"sub": user.id})
    return Token(access_token=access_token, token_type="bearer", user=user)


@api_router.post("/auth/login", response_model=Token)
async def login(user_input: UserLogin):
    user_doc = await db.users.find_one({"email": user_input.email}, {"_id": 0})

    if not user_doc or not verify_password(user_input.password, user_doc['password_hash']):
        raise HTTPException(status_code=401, detail="Incorrect email or password")

    if isinstance(user_doc['created_at'], str):
        user_doc['created_at'] = datetime.fromisoformat(user_doc['created_at'])

    user_doc.pop('password_hash', None)
    user = User(**user_doc)

    access_token = create_access_token(data={"sub": user.id})
    return Token(access_token=access_token, token_type="bearer", user=user)


@api_router.get("/auth/me", response_model=User)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user

# ============ PROPERTY ROUTES ============

@api_router.get("/properties", response_model=List[Property])
async def get_properties(status: Optional[str] = None, current_user: User = Depends(get_current_user)):
    query = {}
    if status:
        query['status'] = status

    properties = await db.properties.find(query, {"_id": 0}).to_list(1000)

    for prop in properties:
        if isinstance(prop['created_at'], str):
            prop['created_at'] = datetime.fromisoformat(prop['created_at'])

    return properties


@api_router.get("/properties/{property_id}", response_model=Property)
async def get_property(property_id: str, current_user: User = Depends(get_current_user)):
    prop = await db.properties.find_one({"id": property_id}, {"_id": 0})

    if not prop:
        raise HTTPException(status_code=404, detail="Property not found")

    if isinstance(prop['created_at'], str):
        prop['created_at'] = datetime.fromisoformat(prop['created_at'])

    return Property(**prop)


@api_router.get("/properties/broker/{broker_id}", response_model=List[Property])
async def get_broker_properties(broker_id: str, current_user: User = Depends(get_current_user)):
    properties = await db.properties.find({"broker_id": broker_id}, {"_id": 0}).to_list(1000)

    for prop in properties:
        if isinstance(prop['created_at'], str):
            prop['created_at'] = datetime.fromisoformat(prop['created_at'])

    return properties


@api_router.post("/properties", response_model=Property)
async def create_property(property_input: PropertyCreate, current_user: User = Depends(get_current_user)):
    if current_user.role not in ["broker", "admin"]:
        raise HTTPException(status_code=403, detail="Only brokers can create properties")

    property_obj = Property(
        **property_input.model_dump(),
        broker_id=current_user.id
    )

    prop_doc = property_obj.model_dump()
    prop_doc['created_at'] = prop_doc['created_at'].isoformat()

    await db.properties.insert_one(prop_doc)
    return property_obj


@api_router.put("/properties/{property_id}", response_model=Property)
async def update_property(property_id: str, property_input: PropertyUpdate, current_user: User = Depends(get_current_user)):
    prop = await db.properties.find_one({"id": property_id}, {"_id": 0})

    if not prop:
        raise HTTPException(status_code=404, detail="Property not found")

    if current_user.role == "broker" and prop['broker_id'] != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to update this property")

    update_data = {k: v for k, v in property_input.model_dump().items() if v is not None}

    if update_data:
        await db.properties.update_one({"id": property_id}, {"$set": update_data})

    updated_prop = await db.properties.find_one({"id": property_id}, {"_id": 0})

    if isinstance(updated_prop['created_at'], str):
        updated_prop['created_at'] = datetime.fromisoformat(updated_prop['created_at'])

    return Property(**updated_prop)


@api_router.delete("/properties/{property_id}")
async def delete_property(property_id: str, current_user: User = Depends(get_current_user)):
    prop = await db.properties.find_one({"id": property_id}, {"_id": 0})

    if not prop:
        raise HTTPException(status_code=404, detail="Property not found")

    if current_user.role == "broker" and prop['broker_id'] != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to delete this property")

    await db.properties.delete_one({"id": property_id})
    return {"message": "Property deleted successfully"}

# ============ PAYMENT ROUTES ============

@api_router.post("/payment/create-order")
async def create_payment_order(order_request: PaymentOrderRequest, current_user: User = Depends(get_current_user)):
    if current_user.role != "client":
        raise HTTPException(status_code=403, detail="Only clients can make payments")

    prop = await db.properties.find_one({"id": order_request.property_id}, {"_id": 0})
    if not prop:
        raise HTTPException(status_code=404, detail="Property not found")

    if prop['status'] != "available":
        raise HTTPException(status_code=400, detail="Property is not available for booking")

    transaction = TokenTransaction(
        property_id=order_request.property_id,
        client_id=current_user.id,
        broker_id=prop['broker_id'],
        token_amount=order_request.amount
    )

    transaction_doc = transaction.model_dump()
    transaction_doc['created_at'] = transaction_doc['created_at'].isoformat()

    if razorpay_client:
        amount_in_paise = int(order_request.amount * 100)
        razor_order = razorpay_client.order.create({
            "amount": amount_in_paise,
            "currency": "INR",
            "payment_capture": 1
        })

        transaction_doc['razorpay_order_id'] = razor_order['id']
        await db.transactions.insert_one(transaction_doc)

        return {
            "order_id": razor_order['id'],
            "amount": amount_in_paise,
            "currency": "INR",
            "transaction_id": transaction.id,
            "key_id": razorpay_key_id
        }
    else:
        mock_order_id = f"order_mock_{transaction.id}"
        transaction_doc['razorpay_order_id'] = mock_order_id
        await db.transactions.insert_one(transaction_doc)

        return {
            "order_id": mock_order_id,
            "amount": int(order_request.amount * 100),
            "currency": "INR",
            "transaction_id": transaction.id,
            "key_id": "mock_key_id",
            "mock": True
        }


@api_router.post("/payment/verify")
async def verify_payment(verify_request: PaymentVerifyRequest, current_user: User = Depends(get_current_user)):
    transaction = await db.transactions.find_one({"id": verify_request.transaction_id}, {"_id": 0})

    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")

    if razorpay_client:
        try:
            razorpay_client.utility.verify_payment_signature({
                'razorpay_order_id': verify_request.razorpay_order_id,
                'razorpay_payment_id': verify_request.razorpay_payment_id,
                'razorpay_signature': verify_request.razorpay_signature
            })
            payment_status = "success"
        except:
            payment_status = "failed"
    else:
        payment_status = "success"

    await db.transactions.update_one(
        {"id": verify_request.transaction_id},
        {"$set": {
            "razorpay_payment_id": verify_request.razorpay_payment_id,
            "payment_status": payment_status
        }}
    )

    if payment_status == "success":
        await db.properties.update_one(
            {"id": verify_request.property_id},
            {"$set": {"status": "booked"}}
        )

    return {"status": payment_status}

# ============ TRANSACTION ROUTES ============

@api_router.get("/transactions", response_model=List[TokenTransaction])
async def get_transactions(current_user: User = Depends(get_current_user)):
    query = {}

    if current_user.role == "broker":
        query['broker_id'] = current_user.id
    elif current_user.role == "client":
        query['client_id'] = current_user.id

    transactions = await db.transactions.find(query, {"_id": 0}).to_list(1000)

    for txn in transactions:
        if isinstance(txn['created_at'], str):
            txn['created_at'] = datetime.fromisoformat(txn['created_at'])

    return transactions


@api_router.get("/transactions/{transaction_id}", response_model=TokenTransaction)
async def get_transaction(transaction_id: str, current_user: User = Depends(get_current_user)):
    txn = await db.transactions.find_one({"id": transaction_id}, {"_id": 0})

    if not txn:
        raise HTTPException(status_code=404, detail="Transaction not found")

    if isinstance(txn['created_at'], str):
        txn['created_at'] = datetime.fromisoformat(txn['created_at'])

    return TokenTransaction(**txn)

# ============ ADMIN ROUTES ============

@api_router.get("/admin/analytics", response_model=Analytics)
async def get_analytics(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    total_properties = await db.properties.count_documents({})
    total_bookings = await db.properties.count_documents({"status": "booked"})
    available_properties = await db.properties.count_documents({"status": "available"})

    transactions = await db.transactions.find({"payment_status": "success"}, {"_id": 0, "token_amount": 1}).to_list(10000)
    total_revenue = sum(txn['token_amount'] for txn in transactions)

    return Analytics(
        total_properties=total_properties,
        total_bookings=total_bookings,
        total_revenue=total_revenue,
        available_properties=available_properties
    )


@api_router.get("/admin/users", response_model=List[User])
async def get_all_users(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    users = await db.users.find({}, {"_id": 0, "password_hash": 0}).to_list(1000)

    for user in users:
        if isinstance(user['created_at'], str):
            user['created_at'] = datetime.fromisoformat(user['created_at'])

    return users


@api_router.get("/admin/brokers", response_model=List[User])
async def get_all_brokers(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    brokers = await db.users.find({"role": "broker"}, {"_id": 0, "password_hash": 0}).to_list(1000)

    for broker in brokers:
        if isinstance(broker['created_at'], str):
            broker['created_at'] = datetime.fromisoformat(broker['created_at'])

    return brokers


@api_router.get("/admin/clients", response_model=List[User])
async def get_all_clients(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    clients = await db.users.find({"role": "client"}, {"_id": 0, "password_hash": 0}).to_list(1000)

    for client in clients:
        if isinstance(client['created_at'], str):
            client['created_at'] = datetime.fromisoformat(client['created_at'])

    return clients


@api_router.put("/admin/users/{user_id}/role", response_model=User)
async def update_user_role(user_id: str, role_update: RoleUpdate, current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    if role_update.role not in ["admin", "broker", "client"]:
        raise HTTPException(status_code=400, detail="Invalid role")

    user_doc = await db.users.find_one({"id": user_id}, {"_id": 0})
    if not user_doc:
        raise HTTPException(status_code=404, detail="User not found")

    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot change your own role")

    await db.users.update_one({"id": user_id}, {"$set": {"role": role_update.role}})

    updated_user = await db.users.find_one({"id": user_id}, {"_id": 0, "password_hash": 0})
    if isinstance(updated_user['created_at'], str):
        updated_user['created_at'] = datetime.fromisoformat(updated_user['created_at'])

    return User(**updated_user)

# ============ DOCUMENT VERIFICATION ROUTES ============

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")

async def analyze_document_with_claude(
    file_bytes: bytes,
    file_type: str,
    file_name: str,
    property_data: Optional[dict] = None
) -> dict:
    """Use Claude claude-sonnet-4-20250514 to analyze a property document for authenticity and extract details."""

    is_image = file_type.startswith("image/")
    is_pdf = file_type == "application/pdf"

    b64_data = base64.standard_b64encode(file_bytes).decode("utf-8")

    property_context = ""
    if property_data:
        property_context = f"""
The broker claims this document belongs to the following property listing:
- Title: {property_data.get('title', 'N/A')}
- Location: {property_data.get('location', 'N/A')}
- Price: ₹{property_data.get('price', 'N/A')}
- Description: {property_data.get('description', 'N/A')}

Please cross-check any details you extract from the document against these listing details.
"""

    prompt = f"""You are an expert Indian real estate document verification specialist. 
Analyze this document uploaded by a broker for a property listing platform.{property_context}

Perform a thorough analysis and respond ONLY with a valid JSON object (no markdown, no backticks) with these exact fields:

{{
  "is_authentic": true/false,
  "authenticity_score": 0-100,
  "detected_doc_type": "one of: sale_deed, registry, noc, title_deed, encumbrance_certificate, khata, mutation_record, tax_receipt, layout_plan, other",
  "extracted_details": {{
    "owner_name": "string or null",
    "property_address": "string or null",
    "area": "string or null",
    "price_or_value": "string or null",
    "registration_date": "string or null",
    "survey_number": "string or null",
    "document_number": "string or null"
  }},
  "cross_check_result": "MATCH / MISMATCH / PARTIAL_MATCH / UNABLE_TO_VERIFY - brief explanation",
  "fraud_flags": ["list of suspicious findings, empty array if none"],
  "ai_summary": "2-3 sentence plain English summary of the document and your verdict"
}}

Key things to check for authenticity:
- Presence of official stamps, seals, signatures
- Correct formatting for the detected document type
- Consistency of details within the document
- Any signs of tampering, erasure, or digital manipulation
- Legibility and completeness"""

    if is_image:
        content = [
            {
                "type": "image",
                "source": {"type": "base64", "media_type": file_type, "data": b64_data}
            },
            {"type": "text", "text": prompt}
        ]
    elif is_pdf:
        content = [
            {
                "type": "document",
                "source": {"type": "base64", "media_type": "application/pdf", "data": b64_data}
            },
            {"type": "text", "text": prompt}
        ]
    else:
        return {
            "is_authentic": False,
            "authenticity_score": 0,
            "detected_doc_type": "other",
            "extracted_details": {},
            "cross_check_result": "UNABLE_TO_VERIFY - unsupported file type",
            "fraud_flags": ["Unsupported file format"],
            "ai_summary": "Could not analyze: unsupported file type."
        }

    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            },
            json={
                "model": "claude-sonnet-4-20250514",
                "max_tokens": 1500,
                "messages": [{"role": "user", "content": content}]
            }
        )
        response.raise_for_status()
        data = response.json()

    raw_text = "".join(
        block["text"] for block in data["content"] if block["type"] == "text"
    )
    # Strip potential markdown fences
    raw_text = raw_text.strip().lstrip("```json").lstrip("```").rstrip("```").strip()
    return json.loads(raw_text)


@api_router.post("/documents/verify", response_model=DocumentVerification)
async def upload_and_verify_document(
    file: UploadFile = File(...),
    property_id: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Broker uploads a property document; Claude AI verifies it and stores the result for admin review."""
    if current_user.role not in ["broker", "admin"]:
        raise HTTPException(status_code=403, detail="Only brokers can upload documents for verification")

    allowed_types = ["image/jpeg", "image/png", "image/webp", "image/jpg", "application/pdf"]
    if file.content_type not in allowed_types:
        raise HTTPException(status_code=400, detail=f"Unsupported file type: {file.content_type}. Use JPG, PNG, WEBP, or PDF.")

    MAX_SIZE = 10 * 1024 * 1024  # 10 MB
    file_bytes = await file.read()
    if len(file_bytes) > MAX_SIZE:
        raise HTTPException(status_code=400, detail="File too large. Maximum size is 10MB.")

    # Optionally fetch property listing for cross-check
    property_data = None
    if property_id:
        prop_doc = await db.properties.find_one({"id": property_id}, {"_id": 0})
        if prop_doc:
            property_data = prop_doc

    # Run Claude AI analysis
    try:
        analysis = await analyze_document_with_claude(file_bytes, file.content_type, file.filename, property_data)
    except Exception as e:
        logger.error(f"Claude analysis failed: {e}")
        analysis = {
            "is_authentic": None,
            "authenticity_score": None,
            "detected_doc_type": "other",
            "extracted_details": {},
            "cross_check_result": "UNABLE_TO_VERIFY - AI analysis error",
            "fraud_flags": [],
            "ai_summary": "Document analysis could not be completed. Manual review required."
        }

    file_category = "pdf" if file.content_type == "application/pdf" else "image"

    doc_verification = DocumentVerification(
        broker_id=current_user.id,
        property_id=property_id,
        document_type=analysis.get("detected_doc_type", "other"),
        file_name=file.filename or "uploaded_document",
        file_type=file_category,
        is_authentic=analysis.get("is_authentic"),
        authenticity_score=analysis.get("authenticity_score"),
        detected_doc_type=analysis.get("detected_doc_type"),
        extracted_details=analysis.get("extracted_details", {}),
        cross_check_result=analysis.get("cross_check_result"),
        fraud_flags=analysis.get("fraud_flags", []),
        ai_summary=analysis.get("ai_summary"),
        status="pending"
    )

    doc_dict = doc_verification.model_dump()
    doc_dict['created_at'] = doc_dict['created_at'].isoformat()

    await db.documents.insert_one(doc_dict)

    return doc_verification


@api_router.get("/documents", response_model=List[DocumentVerification])
async def get_documents(current_user: User = Depends(get_current_user)):
    """Get documents. Brokers see their own; admins see all."""
    query = {}
    if current_user.role == "broker":
        query["broker_id"] = current_user.id
    elif current_user.role not in ["admin"]:
        raise HTTPException(status_code=403, detail="Access denied")

    docs = await db.documents.find(query, {"_id": 0}).to_list(1000)
    for doc in docs:
        if isinstance(doc.get('created_at'), str):
            doc['created_at'] = datetime.fromisoformat(doc['created_at'])
        if doc.get('reviewed_at') and isinstance(doc['reviewed_at'], str):
            doc['reviewed_at'] = datetime.fromisoformat(doc['reviewed_at'])
    return docs


@api_router.get("/documents/{document_id}", response_model=DocumentVerification)
async def get_document(document_id: str, current_user: User = Depends(get_current_user)):
    doc = await db.documents.find_one({"id": document_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    if current_user.role == "broker" and doc["broker_id"] != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")

    if isinstance(doc.get('created_at'), str):
        doc['created_at'] = datetime.fromisoformat(doc['created_at'])
    if doc.get('reviewed_at') and isinstance(doc['reviewed_at'], str):
        doc['reviewed_at'] = datetime.fromisoformat(doc['reviewed_at'])

    return DocumentVerification(**doc)


@api_router.put("/documents/{document_id}/review", response_model=DocumentVerification)
async def review_document(
    document_id: str,
    review: DocumentStatusUpdate,
    current_user: User = Depends(get_current_user)
):
    """Admin approves or rejects a verified document. Approved docs can be published on the platform."""
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    if review.status not in ["approved", "rejected"]:
        raise HTTPException(status_code=400, detail="Status must be 'approved' or 'rejected'")

    doc = await db.documents.find_one({"id": document_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    now = datetime.now(timezone.utc)
    await db.documents.update_one(
        {"id": document_id},
        {"$set": {
            "status": review.status,
            "admin_note": review.admin_note,
            "reviewed_by": current_user.id,
            "reviewed_at": now.isoformat()
        }}
    )

    updated = await db.documents.find_one({"id": document_id}, {"_id": 0})
    if isinstance(updated.get('created_at'), str):
        updated['created_at'] = datetime.fromisoformat(updated['created_at'])
    if isinstance(updated.get('reviewed_at'), str):
        updated['reviewed_at'] = datetime.fromisoformat(updated['reviewed_at'])

    return DocumentVerification(**updated)


# ============ APP SETUP ============

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
