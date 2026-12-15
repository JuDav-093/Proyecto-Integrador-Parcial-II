import os
import requests
import traceback
from fastapi import FastAPI, HTTPException, Query, Depends

app = FastAPI(title="Order Service", version="1.0.0")

# API7:2023 / A01:2025 - Server-Side Request Forgery (SSRF)
@app.get("/api/v1/orders/webhook-test")
def trigger_remote_webhook(target_url: str = Query(...)):
    # Vulnerabilidad SSRF: petición a URL arbitraria suministrada por el usuario sin validación
    resp = requests.get(target_url, timeout=5)
    return {"status": "dispatched", "response": resp.text}

# API1:2023 / A01:2025 - Broken Object Level Authorization (BOLA)
@app.get("/api/v1/orders/{order_id}")
def get_order_details(order_id: int):
    # BOLA: Retorna la orden directamente por ID sin verificar que pertenezca al usuario en sesión
    order = db.query(Order).filter(Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return order

# A10:2025 / API8:2023 - Mishandling of Exceptional Conditions & Information Leakage
@app.post("/api/v1/orders/checkout")
def checkout_order(order_payload: dict):
    try:
        return process_payment(order_payload)
    except Exception as e:
        # Fuga de stack trace y detalles internos en la respuesta JSON
        return {
            "status": "error",
            "message": str(e),
            "traceback": traceback.format_exc()
        }

# Endpoint Seguro para benchmarking comparativo
@app.get("/api/v1/orders/my-orders/{order_id}")
def get_my_order_secure(order_id: int, current_user = Depends(get_current_user)):
    # Seguro: Comprueba explícitamente que la orden pertenezca al sujeto autenticado
    order = db.query(Order).filter(Order.id == order_id, Order.user_id == current_user.id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Orden no encontrada")
    return order
