
import os
import csv
import io
from functools import wraps
from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, session, make_response
)
from db_config import get_db_connection

app = Flask(__name__)

# Security configuration
app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("FLASK_SECRET_KEY is not configured")

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@cybershield.local")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")


# ---------------- DATABASE ----------------

def read_logs():
    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT id, timestamp, ip_address,
                   event_type, status, severity
            FROM security_logs
            ORDER BY timestamp DESC
        """)

        logs = cursor.fetchall()

        for log in logs:
            if log.get("timestamp"):
                log["timestamp"] = log["timestamp"].strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

        return logs

    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# ---------------- AUTHENTICATION ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({
                    "success": False,
                    "message": "Please login first"
                }), 401

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# ---------------- MAIN PAGES ----------------

@app.route("/")
def index():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))

    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("logged_in"):
            return redirect(url_for("dashboard"))

        return render_template("index.html")

    if not ADMIN_PASSWORD:
        return jsonify({
            "success": False,
            "message": "Admin password is not configured"
        }), 500

    data = request.get_json(silent=True) or request.form

    email = data.get("email", "").strip()
    password = data.get("password", "")

    if email == ADMIN_EMAIL and password == ADMIN_PASSWORD:
        session.clear()
        session["logged_in"] = True
        session["admin_email"] = email

        return jsonify({
            "success": True,
            "message": "Login successful",
            "redirect": url_for("dashboard")
        })

    return jsonify({
        "success": False,
        "message": "Invalid email or password"
    }), 401


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


# ---------------- LOG APIs ----------------

@app.route("/api/logs")
@login_required
def api_logs():
    try:
        logs = read_logs()
        return jsonify({
            "success": True,
            "logs": logs,
            "total": len(logs)
        })
    except Exception as error:
        app.logger.exception("Unable to fetch logs")
        return jsonify({
            "success": False,
            "message": "Unable to fetch logs"
        }), 500


@app.route("/api/status")
@login_required
def api_status():
    try:
        logs = read_logs()

        return jsonify({
            "success": True,
            "status": "Online",
            "total_events": len(logs)
        })
    except Exception:
        app.logger.exception("Status check failed")
        return jsonify({
            "success": False,
            "status": "Offline"
        }), 500


@app.route("/api/summary")
@login_required
def api_summary():
    try:
        logs = read_logs()

        safe = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "safe"
        )

        suspicious = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "suspicious"
        )

        return jsonify({
            "success": True,
            "total": len(logs),
            "safe": safe,
            "suspicious": suspicious
        })
    except Exception:
        app.logger.exception("Summary failed")
        return jsonify({"success": False}), 500


@app.route("/api/search")
@login_required
def api_search():
    query = request.args.get("q", "").strip().lower()

    try:
        logs = read_logs()

        results = [
            log for log in logs
            if query in str(log.get("ip_address", "")).lower()
            or query in str(log.get("event_type", "")).lower()
            or query in str(log.get("status", "")).lower()
            or query in str(log.get("severity", "")).lower()
        ]

        return jsonify({
            "success": True,
            "logs": results,
            "total": len(results)
        })
    except Exception:
        app.logger.exception("Search failed")
        return jsonify({"success": False}), 500


@app.route("/api/event/<ip_address>")
@login_required
def api_event(ip_address):
    try:
        logs = read_logs()

        results = [
            log for log in logs
            if log.get("ip_address") == ip_address
        ]

        return jsonify({
            "success": True,
            "logs": results,
            "total": len(results)
        })
    except Exception:
        app.logger.exception("IP lookup failed")
        return jsonify({"success": False}), 500


@app.route("/api/severity")
@login_required
def api_severity():
    try:
        logs = read_logs()
        result = {}

        for log in logs:
            severity = log.get("severity") or "Unknown"
            result[severity] = result.get(severity, 0) + 1

        return jsonify({
            "success": True,
            "severity": result
        })
    except Exception:
        app.logger.exception("Severity report failed")
        return jsonify({"success": False}), 500


@app.route("/api/event-types")
@login_required
def api_event_types():
    try:
        logs = read_logs()
        result = {}

        for log in logs:
            event_type = log.get("event_type") or "Unknown"
            result[event_type] = result.get(event_type, 0) + 1

        return jsonify({
            "success": True,
            "event_types": result
        })
    except Exception:
        app.logger.exception("Event type report failed")
        return jsonify({"success": False}), 500


@app.route("/api/suspicious-ips")
@login_required
def api_suspicious_ips():
    try:
        logs = read_logs()

        results = [
            log for log in logs
            if str(log.get("status", "")).lower() == "suspicious"
        ]

        return jsonify({
            "success": True,
            "logs": results,
            "total": len(results)
        })
    except Exception:
        app.logger.exception("Suspicious IP lookup failed")
        return jsonify({"success": False}), 500


# ---------------- ANALYTICS ----------------

@app.route("/api/analytics")
@login_required
def api_analytics():
    try:
        logs = read_logs()

        safe = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "safe"
        )

        suspicious = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "suspicious"
        )

        severity_counts = {}
        event_counts = {}

        for log in logs:
            severity = log.get("severity") or "Unknown"
            event_type = log.get("event_type") or "Unknown"

            severity_counts[severity] = (
                severity_counts.get(severity, 0) + 1
            )

            event_counts[event_type] = (
                event_counts.get(event_type, 0) + 1
            )

        return jsonify({
            "success": True,
            "total": len(logs),
            "safe": safe,
            "suspicious": suspicious,
            "severity": severity_counts,
            "event_types": event_counts
        })
    except Exception:
        app.logger.exception("Analytics failed")
        return jsonify({"success": False}), 500


# ---------------- CSV EXPORT ----------------

@app.route("/api/export")
@login_required
def export_csv():
    try:
        logs = read_logs()

        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow([
            "ID", "Timestamp", "IP Address",
            "Event Type", "Status", "Severity"
        ])

        for log in logs:
            writer.writerow([
                log.get("id"),
                log.get("timestamp"),
                log.get("ip_address"),
                log.get("event_type"),
                log.get("status"),
                log.get("severity")
            ])

        response = make_response(output.getvalue())
        response.headers["Content-Disposition"] = (
            "attachment; filename=cybershield_report.csv"
        )
        response.headers["Content-Type"] = "text/csv"

        return response

    except Exception:
        app.logger.exception("CSV export failed")
        return jsonify({
            "success": False,
            "message": "Unable to export report"
        }), 500


# ---------------- REPORT ----------------

@app.route("/api/report")
@login_required
def api_report():
    try:
        logs = read_logs()

        safe = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "safe"
        )

        suspicious = sum(
            1 for log in logs
            if str(log.get("status", "")).lower() == "suspicious"
        )

        return jsonify({
            "success": True,
            "report": {
                "total_events": len(logs),
                "safe_events": safe,
                "suspicious_events": suspicious,
                "logs": logs
            }
        })
    except Exception:
        app.logger.exception("Report generation failed")
        return jsonify({"success": False}), 500


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True,
        use_reloader=False
    )
