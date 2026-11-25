# Protected app: a simple web API that the system defends.
from flask import Flask, jsonify   # Flask makes web apps, jsonify sends JSON answers

app = Flask(__name__)              # create the web app


# Main page: visiting "/" returns a message
@app.route("/")
def home():
    return jsonify(message="Protected API is running")


# Health page: returns "ok" to show the app is alive
@app.route("/health")
def health():
    return jsonify(status="ok")


# Start the web server on port 5000.
# 0.0.0.0 = accept visitors from outside the container.
# Must stay at the bottom: the server keeps running here.
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
