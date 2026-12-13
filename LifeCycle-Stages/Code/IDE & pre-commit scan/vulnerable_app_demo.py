"""
DevSecOps IDE / pre-commit scanning demo  (TRAINING ONLY - DO NOT DEPLOY)

Open this file in VS Code with "SonarQube for IDE" (formerly SonarLint) and/or
Snyk installed, and watch the findings appear. Then try `git commit` with the
pre-commit hooks from .pre-commit-config.yaml enabled.

All credentials below are FAKE values, formatted only to look real so that
secret scanners trigger. Never put real secrets in code.
"""

import hashlib
import pickle
import random
import sqlite3
import ssl
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# PART A - HARDCODED SECRETS  (secret scanners: Gitleaks, detect-secrets,
#          SonarQube for IDE secret rules, GitHub secret scanning)
# ---------------------------------------------------------------------------
AWS_ACCESS_KEY_ID = "AKIAQ7Y3N5XZ2LK4PW8D"                       # fake
AWS_SECRET_ACCESS_KEY = "u8Jq2Lr9Xc4Vb7Nm1Kz5Hy3Tg6Fd0Sa8Pq2We4Rt"  # fake
GITHUB_TOKEN = "ghp_Zx8Kq3Lm7Np2Rt6Vw9Yb4Cd1Fg5Hj0Ks3Mn7Q"     # fake
DB_PASSWORD = "Admin@12345"                                    # hardcoded password
SLACK_WEBHOOK = "https://hooks.slack.com/services/T0FAKE001/B0FAKE002/Xy7Zq3Lm9Np2Rt6Vw8Kb4Cd1"  # fake

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefakefakefakefake
-----END RSA PRIVATE KEY-----"""                               # fake


def get_db():
    # Hardcoded credential used in a connection
    return sqlite3.connect("users.db")


# ---------------------------------------------------------------------------
# PART B - CODE VULNERABILITIES  (SAST: SonarQube for IDE, Bandit, Snyk Code)
# ---------------------------------------------------------------------------

# 1. SQL Injection (CWE-89) - user input concatenated into a query
@app.route("/user")
def get_user():
    username = request.args.get("username")
    cursor = get_db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return str(cursor.fetchall())


# 2. Command Injection (CWE-78) - shell=True with user input
@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


# 3. Code Injection (CWE-95) - eval on user input
@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))


# 4. Insecure Deserialization (CWE-502) - pickle on untrusted data
@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


# 5. Unsafe YAML load (CWE-502) - can construct arbitrary Python objects
def read_config(text):
    return yaml.load(text, Loader=yaml.Loader)


# 6. Weak hashing (CWE-327/328) - MD5 for passwords
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


# 7. Insecure randomness (CWE-330) - predictable token
def generate_reset_token():
    return str(random.randint(100000, 999999))


# 8. TLS verification disabled (CWE-295)
def call_partner_api():
    return requests.get("https://partner.example.com/api", verify=False, timeout=5)


# 9. Weak TLS context (CWE-326)
def make_ssl_context():
    return ssl._create_unverified_context()


# 10. Insecure temp file (CWE-377) - race condition
def write_temp(data):
    path = tempfile.mktemp()
    with open(path, "w") as f:
        f.write(data)
    return path


if __name__ == "__main__":
    # 11. Debug mode + binding to all interfaces (CWE-489 / CWE-605)
    app.run(host="0.0.0.0", port=5000, debug=True)
