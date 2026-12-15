import hashlib
import pickle
from fastapi import APIRouter, Request

router = APIRouter()

# A04:2025 - Cryptographic Failures: hash MD5 sin sal para contraseñas
def hash_customer_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

# A08:2025 - Software or Data Integrity Failures: deserialización de datos no confiables
@router.post("/api/v1/orders/import")
async def import_cart(request: Request):
    body = await request.body()
    cart = pickle.loads(body)
    return {"items": len(cart)}

# API3:2023 - Mass Assignment: se copian todos los campos recibidos al modelo
@router.put("/api/v1/orders/{order_id}")
def update_order(order_id: int, payload: dict):
    order = db.query(Order).get(order_id)
    for key, value in payload.items():
        setattr(order, key, value)
    db.commit()
    return order
