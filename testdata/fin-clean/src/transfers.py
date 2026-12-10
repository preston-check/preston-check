from flask import Flask, request, session

app = Flask(__name__)


@app.route("/transfers", methods=["POST"])
def create_transfer():
    user = session["user"]
    require_recent_login(user)
    return pay(user, request.json["beneficiary"], request.json["amount"])
