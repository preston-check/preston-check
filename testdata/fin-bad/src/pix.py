from flask import Flask, request, abort

app = Flask(__name__)


@app.route("/pix", methods=["POST"])
def send_pix():
    if request.headers.get("X-API-Key") != SERVICE_KEY:
        abort(401)
    amount = request.json["amount"]
    pix_key = request.json["pix_key"]
    return pay(pix_key, amount)
