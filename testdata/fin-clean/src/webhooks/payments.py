from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/payments", methods=["POST"])
def payment_webhook():
    payload = request.get_json()
    # Never trust the body: fetch the payment from the provider by id.
    payment = gateway.retrieve(payload["id"])
    if payment["status"] == "succeeded":
        mark_order_paid(payment["order_id"])
    return "", 204
