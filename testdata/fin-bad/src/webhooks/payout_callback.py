from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/payments", methods=["POST"])
def payment_webhook():
    payload = request.get_json()
    order = load_order(payload["order_id"])
    if payload["status"] == "paid":
        order.status = "paid"
        order.save()
    return "", 204
