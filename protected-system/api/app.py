# Protected app: a simple web API that the system defends.
from flask import Flask, jsonify, request   # Flask makes web apps, jsonify sends JSON answers

app = Flask(__name__)              # create the web app

USERS = {"admin": "sercret123","student": "pass345"}
  

# Main page: visiting "/" returns a message
@app.route("/")
def home():
    return jsonify(message="Protected API is running")


# Health page: returns "ok" to show the app is alive
@app.route("/health")
def health():
    return jsonify(status="ok")

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    if username in USERS and USERS[username] == password:
        return jsonify(result="Login successful"), 200

    return jsonify(result="Wrong username or password"), 401

# Start the web server on port 5000.
# 0.0.0.0 = accept visitors from outside the container.
# Must stay at the bottom: the server keeps running here.
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
