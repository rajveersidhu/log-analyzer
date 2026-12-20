from flask import Flask, render_template
from parser import parse_logs

app = Flask(__name__)


@app.route("/")
def home():
    try:
        return render_template("index.html", logs=parse_logs())
    except (OSError, UnicodeError):
        return render_template("index.html", logs=[], error="The configured SSH log could not be read as UTF-8."), 503


if __name__ == "__main__":
    app.run()
