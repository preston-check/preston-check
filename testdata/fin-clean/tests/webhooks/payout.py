def payment_webhook(payload, order):
    if payload["status"] == "paid":
        order.status = "paid"
