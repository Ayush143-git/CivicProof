
import os
import math
import sqlite3
import secrets
import json
import mimetypes

import requests
from datetime import datetime
from functools import wraps

from flask import (
    Flask, request, redirect, url_for,
    render_template_string, session, flash, abort
)
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash


# --------------------------------------------------
# 1. APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "civicproof.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")

# For the first local demonstration, the password is CivicProof@123
# Change this before deploying the application.
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

# Sightova AI-generated image detection configuration.
# Keep the API key in your terminal environment; never place it in frontend code.
SIGHTOVA_API_KEY = os.environ.get("SIGHTOVA_API_KEY", "").strip()
SIGHTOVA_API_URL = "https://sightova.com/api/v1/detect/ai"


# --------------------------------------------------
# 2. DATABASE
# --------------------------------------------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS issues (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            latitude REAL NOT NULL,
            longitude REAL NOT NULL,
            photo TEXT,
            status TEXT NOT NULL DEFAULT 'Reported',
            confirmations INTEGER NOT NULL DEFAULT 1,
            resolution_photo TEXT,
            created_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS issue_updates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issue_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            note TEXT NOT NULL,
            evidence_photo TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(issue_id) REFERENCES issues(id)
        )
    """)

    # Citizen accounts
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Keep a record of citizens who confirm an existing issue.
    db.execute("""
        CREATE TABLE IF NOT EXISTS issue_confirmations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issue_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            photo TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(issue_id, user_id),
            FOREIGN KEY(issue_id) REFERENCES issues(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Store a verification record for every citizen or admin photo upload.
    # Existing reports and their images are not modified by this table.
    db.execute("""
        CREATE TABLE IF NOT EXISTS photo_verifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issue_id INTEGER NOT NULL,
            user_id INTEGER,
            photo_filename TEXT NOT NULL,
            upload_type TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT 'Sightova',
            status TEXT NOT NULL,
            ai_generated_score REAL,
            not_ai_generated_score REAL,
            confidence REAL,
            source_label TEXT,
            c2pa_found INTEGER NOT NULL DEFAULT 0,
            c2pa_details TEXT,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(issue_id) REFERENCES issues(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Safe migration: add user_id without deleting existing reports.
    columns = [
        row["name"]
        for row in db.execute("PRAGMA table_info(issues)").fetchall()
    ]
    if "user_id" not in columns:
        db.execute("""
            ALTER TABLE issues
            ADD COLUMN user_id INTEGER REFERENCES users(id)
        """)

    # Safe migration: add detector confidence without deleting old records.
    verification_columns = [
        row["name"]
        for row in db.execute(
            "PRAGMA table_info(photo_verifications)"
        ).fetchall()
    ]
    if "confidence" not in verification_columns:
        db.execute("""
            ALTER TABLE photo_verifications
            ADD COLUMN confidence REAL
        """)

    db.commit()
    db.close()


def now():
    return datetime.now().strftime("%d %b %Y, %I:%M %p")


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_photo(file):
    if not file or not file.filename:
        return None

    if not allowed_file(file.filename):
        raise ValueError("Please upload a JPG, PNG or WEBP image.")

    original_name = secure_filename(file.filename)
    unique_name = secrets.token_hex(12) + "_" + original_name

    file.save(os.path.join(UPLOAD_FOLDER, unique_name))
    return unique_name


def verify_photo_with_sightova(photo_path):
    """
    Ask Sightova to estimate whether an image is AI-generated.

    The citizen report is never rejected just because the detector is
    unavailable. A failed scan is saved as a manual-review result.
    """
    if not SIGHTOVA_API_KEY:
        return {
            "status": "not_configured",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": (
                "AI screening was not run because the Sightova API key is "
                "not configured. The photograph was saved normally."
            )
        }

    mime_type = (
        mimetypes.guess_type(photo_path)[0] or "application/octet-stream"
    )

    try:
        with open(photo_path, "rb") as photo_file:
            response = requests.post(
                SIGHTOVA_API_URL,
                headers={
                    "X-API-Key": SIGHTOVA_API_KEY,
                    "Accept": "application/json"
                },
                files={
                    "image": (
                        os.path.basename(photo_path),
                        photo_file,
                        mime_type
                    )
                },
                timeout=(10, 90)
            )

        response.raise_for_status()
        payload = response.json()

    except requests.Timeout:
        return {
            "status": "service_error",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": (
                "Sightova did not respond before the time limit. The photo "
                "was saved and should be checked manually."
            )
        }
    except requests.HTTPError as error:
        status_code = (
            error.response.status_code
            if error.response is not None else None
        )
        if status_code == 401:
            message = (
                "Sightova rejected the API key. Check that the key was "
                "copied correctly and is active."
            )
        elif status_code == 403:
            message = (
                "Sightova denied access to this endpoint. Check your plan "
                "and API key permissions."
            )
        elif status_code == 429:
            message = (
                "The Sightova free API quota has been reached. The photo "
                "was saved and can be reviewed manually."
            )
        elif status_code == 400:
            message = (
                "Sightova could not process this image. Check that it is a "
                "supported JPG, PNG, GIF or WEBP file."
            )
        else:
            message = (
                f"Sightova returned an HTTP error ({status_code or 'unknown'}). "
                "The photo was saved for manual review."
            )

        return {
            "status": "service_error",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": message
        }
    except requests.RequestException:
        return {
            "status": "service_error",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": (
                "The Sightova verification service could not be reached. "
                "The photo was saved and should be checked manually."
            )
        }
    except (ValueError, OSError):
        return {
            "status": "service_error",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": (
                "The Sightova response could not be read. The photo was "
                "saved and should be checked manually."
            )
        }

    result = payload.get("result", {})
    if not isinstance(result, dict):
        result = {}

    try:
        ai_score = float(result["ai_probability"])
        not_ai_score = float(result["real_probability"])
        confidence = (
            float(result["confidence"])
            if result.get("confidence") is not None else None
        )
    except (KeyError, TypeError, ValueError):
        return {
            "status": "service_error",
            "ai_generated_score": None,
            "not_ai_generated_score": None,
            "confidence": None,
            "source_label": None,
            "c2pa_found": False,
            "c2pa_details": None,
            "message": (
                "Sightova returned an unexpected response without the "
                "expected scores. Please review the photo manually."
            )
        }

    verdict = str(result.get("verdict", "")).strip().lower()
    provenance_signal = result.get("provenance_signal")
    c2pa_found = bool(
        isinstance(provenance_signal, dict)
        and provenance_signal.get("source") == "c2pa"
    )

    source_label = None
    if isinstance(provenance_signal, dict):
        source_label = provenance_signal.get("generator")

    if verdict == "ai-generated" or ai_score >= 0.85:
        result_status = "possible_ai"
        message = (
            f"Sightova marked this image as possibly AI-generated "
            f"(AI probability: {ai_score * 100:.1f}%). This is an automated "
            "screening result, not proof that the image is fake."
        )
    elif verdict == "real":
        result_status = "likely_not_ai"
        message = (
            f"Sightova marked this image as likely not AI-generated "
            f"(real probability: {not_ai_score * 100:.1f}%). This does not "
            "prove that the image is an original camera photograph."
        )
    else:
        result_status = "inconclusive"
        message = (
            "Sightova returned an uncertain result. Administrator review "
            "is recommended."
        )

    if c2pa_found:
        validation = provenance_signal.get("validation_state", "available")
        message += (
            f" C2PA provenance information was returned "
            f"(validation: {validation})."
        )

    provenance_details = (
        json.dumps(provenance_signal, ensure_ascii=False)
        if isinstance(provenance_signal, dict) else None
    )

    return {
        "status": result_status,
        "ai_generated_score": ai_score,
        "not_ai_generated_score": not_ai_score,
        "confidence": confidence,
        "source_label": source_label,
        "c2pa_found": c2pa_found,
        "c2pa_details": provenance_details,
        "message": message
    }


def save_photo_verification(
    db, issue_id, user_id, photo_filename, upload_type, result
):
    """Save one Sightova screening result in the existing SQLite database."""
    db.execute("""
        INSERT INTO photo_verifications (
            issue_id, user_id, photo_filename, upload_type, provider,
            status, ai_generated_score, not_ai_generated_score, confidence,
            source_label, c2pa_found, c2pa_details, message, created_at
        )
        VALUES (?, ?, ?, ?, 'Sightova', ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        issue_id,
        user_id,
        photo_filename,
        upload_type,
        result["status"],
        result.get("ai_generated_score"),
        result.get("not_ai_generated_score"),
        result.get("confidence"),
        result.get("source_label"),
        1 if result.get("c2pa_found") else 0,
        result.get("c2pa_details"),
        result["message"],
        now()
    ))


def load_photo_verifications(db, issue_id):
    """Return verification history enriched with safe display labels."""
    rows = db.execute("""
        SELECT * FROM photo_verifications
        WHERE issue_id = ?
        ORDER BY id DESC
    """, (issue_id,)).fetchall()

    labels = {
        "possible_ai": ("Possible AI-generated", "verification-warning"),
        "likely_not_ai": ("Likely not AI-generated", "verification-good"),
        "inconclusive": ("Inconclusive - review needed", "verification-neutral"),
        "not_configured": ("Not configured", "verification-neutral"),
        "service_error": ("Service unavailable - review needed", "verification-warning")
    }
    upload_labels = {
        "issue_report": "Original report photo",
        "duplicate_confirmation": "Duplicate confirmation photo",
        "resolution_evidence": "Admin resolution photo"
    }

    results = []
    for row in rows:
        item = dict(row)
        item["status_label"], item["badge_class"] = labels.get(
            item["status"],
            ("Unknown result", "verification-neutral")
        )
        item["upload_label"] = upload_labels.get(
            item["upload_type"], "Uploaded photo"
        )
        item["ai_percent"] = (
            round(item["ai_generated_score"] * 100, 1)
            if item["ai_generated_score"] is not None else None
        )
        item["not_ai_percent"] = (
            round(item["not_ai_generated_score"] * 100, 1)
            if item["not_ai_generated_score"] is not None else None
        )
        item["confidence_percent"] = (
            round(item["confidence"] * 100, 1)
            if item.get("confidence") is not None else None
        )
        results.append(item)

    return results


# --------------------------------------------------
# 3. DUPLICATE REPORT DETECTION
# --------------------------------------------------

def distance_in_metres(lat1, lon1, lat2, lon2):
    """Calculate approximate distance between two coordinates."""

    radius = 6371000

    lat1 = math.radians(lat1)
    lon1 = math.radians(lon1)
    lat2 = math.radians(lat2)
    lon2 = math.radians(lon2)

    dlat = lat2 - lat1
    dlon = lon2 - lon1

    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1)
        * math.cos(lat2)
        * math.sin(dlon / 2) ** 2
    )

    return radius * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def find_duplicate(category, latitude, longitude):
    db = get_db()

    existing_issues = db.execute("""
        SELECT * FROM issues
        WHERE category = ?
        AND status != 'Resolved'
    """, (category,)).fetchall()

    db.close()

    for issue in existing_issues:
        distance = distance_in_metres(
            latitude,
            longitude,
            issue["latitude"],
            issue["longitude"]
        )

        if distance <= 100:
            return issue

    return None


# --------------------------------------------------
# 4. ADMIN AUTHENTICATION
# --------------------------------------------------

def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))

        return function(*args, **kwargs)

    return wrapper


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.")
            return redirect(url_for("citizen_login"))
        return function(*args, **kwargs)
    return wrapper


# --------------------------------------------------
# 5. COMMON HTML DESIGN
# --------------------------------------------------

BASE_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>{{ title }} | CivicProof</title>

    <link rel="stylesheet"
          href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">


    <style>
        :root {
            --navy: #102653;
            --navy-deep: #0b1b3d;
            --blue: #173f8a;
            --blue-dark: #102f70;
            --blue-soft: #edf3ff;
            --ink: #14213d;
            --muted: #64748b;
            --line: #e2e8f0;
            --page: #f4f7fb;
            --surface: #ffffff;
            --shadow: 0 12px 34px rgba(16, 38, 83, .075);
            --radius: 18px;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }
        html { scroll-behavior: smooth; }
        body {
            font-family: Inter, "Segoe UI", Arial, sans-serif;
            background: var(--page);
            color: var(--ink);
            line-height: 1.65;
            font-size: 16px;
        }

        nav {
            min-height: 76px;
            padding: 12px clamp(20px, 5.5vw, 88px);
            background: rgba(255,255,255,.97);
            border-bottom: 1px solid #e6ebf3;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 22px;
            flex-wrap: wrap;
            position: relative;
            z-index: 20;
        }
        .brand {
            color: var(--navy);
            font-size: 25px;
            font-weight: 850;
            letter-spacing: -.9px;
            display: flex;
            align-items: center;
            gap: 10px;
            white-space: nowrap;
        }
        .brand::before {
            content: "C";
            width: 40px;
            height: 40px;
            display: inline-grid;
            place-items: center;
            border-radius: 12px;
            color: #fff;
            background: var(--blue);
            font-size: 23px;
            font-weight: 850;
            box-shadow: 0 5px 12px rgba(23,63,138,.18);
        }
        .nav-links {
            display: flex;
            align-items: center;
            justify-content: flex-end;
            gap: 9px;
            flex-wrap: wrap;
        }
        nav a {
            color: #293b59;
            text-decoration: none;
            padding: 9px 12px;
            border-radius: 9px;
            font-size: 14px;
            font-weight: 680;
            transition: background .18s ease, color .18s ease, transform .18s ease;
        }
        nav a:not(.nav-login):not(.nav-register):hover {
            color: var(--blue);
            background: var(--blue-soft);
        }
        nav a.nav-login {
            border: 1px solid #284b86;
            background: #fff;
            color: var(--navy);
            padding: 8px 20px;
            min-width: 82px;
            text-align: center;
        }
        nav a.nav-login:hover { background: var(--blue-soft); color: var(--navy); }
        nav a.nav-register {
            border: 1px solid var(--navy);
            background: var(--navy);
            color: #fff;
            padding: 8px 20px;
            min-width: 94px;
            text-align: center;
            box-shadow: 0 5px 12px rgba(16,38,83,.13);
        }
        nav a.nav-register:hover { background: var(--blue-dark); color: #fff; transform: translateY(-1px); }
        .nav-welcome { color: var(--muted); font-size: 13px; font-weight: 650; padding: 0 5px; }

        .container {
            width: min(1240px, 91%);
            margin: 38px auto 68px;
            min-height: 62vh;
        }
        h1, h2, h3, h4 { color: var(--navy); line-height: 1.2; letter-spacing: -.45px; }
        h2 { font-size: clamp(23px, 3vw, 29px); margin-bottom: 12px; }
        h3 { font-size: 20px; margin-bottom: 8px; }
        p { margin: 8px 0; }
        a { color: var(--blue); }

        /* Homepage hero: city, road, trees and streetlights */
        .hero {
            position: relative;
            display: grid;
            grid-template-columns: minmax(0, 1fr) minmax(360px, .92fr);
            align-items: stretch;
            overflow: hidden;
            min-height: 390px;
            background: linear-gradient(115deg, #fff 0%, #f2f6fd 100%);
            border: 1px solid #dce5f2;
            border-radius: 24px;
            margin-bottom: 28px;
            box-shadow: var(--shadow);
        }
        .hero-copy {
            position: relative;
            z-index: 2;
            align-self: center;
            padding: clamp(32px, 5vw, 62px) 0 clamp(32px, 5vw, 62px) clamp(28px, 5vw, 58px);
        }
        .eyebrow {
            color: var(--blue);
            font-size: 11px;
            font-weight: 850;
            letter-spacing: 2.2px;
            text-transform: uppercase;
            margin-bottom: 14px;
        }
        .hero h1 {
            max-width: 600px;
            font-size: clamp(32px, 4vw, 48px);
            font-weight: 850;
            margin-bottom: 14px;
            letter-spacing: -1.4px;
        }
        .hero p {
            max-width: 570px;
            color: #52637f;
            font-size: 16px;
            line-height: 1.75;
            margin: 0 0 16px;
        }
        .hero-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 22px; }
        .hero-visual {
            min-height: 390px;
            position: relative;
            overflow: hidden;
            clip-path: polygon(18% 0, 100% 0, 100% 100%, 0 100%);
            background: #dbeafe;
        }
        .hero-visual img {
            display: block;
            width: 100%;
            height: 100%;
            min-height: 390px;
            object-fit: cover;
            object-position: center;
        }
        .hero-visual::after {
            content: "";
            position: absolute;
            inset: 0;
            background: linear-gradient(90deg, rgba(16,38,83,.12), transparent 42%);
            pointer-events: none;
        }
        /* Compact page headers for dashboards and account pages.
           Keep these separate from the split-image homepage .hero. */
        .page-banner {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 28px;
            padding: clamp(26px, 4vw, 42px);
            min-height: 176px;
            margin-bottom: 30px;
            border: 1px solid #dce5f2;
            border-radius: 20px;
            background: linear-gradient(115deg, #ffffff 0%, #f1f5fd 100%);
            box-shadow: var(--shadow);
        }
        .page-banner-copy { min-width: 0; }
        .page-banner .eyebrow { margin-bottom: 9px; }
        .page-banner h1 {
            margin: 0 0 10px;
            color: var(--navy);
            font-size: clamp(30px, 4vw, 40px);
            font-weight: 850;
            letter-spacing: -1px;
        }
        .page-banner p {
            max-width: 680px;
            margin: 0;
            color: #586983;
            font-size: 15px;
        }
        .page-banner-action {
            flex: 0 0 auto;
            white-space: nowrap;
            margin: 0;
            min-width: 170px;
        }
        .section-heading {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 14px;
            margin: 30px 0 15px;
        }
        .section-heading h2 { margin: 0; }
        .count-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 34px;
            padding: 5px 11px;
            border: 1px solid #d7e3f6;
            border-radius: 999px;
            background: #edf3ff;
            color: var(--navy);
            font-size: 13px;
            font-weight: 750;
        }
        .empty-state {
            padding: 28px;
            border: 1px dashed #cbd7e8;
            border-radius: 15px;
            background: rgba(255,255,255,.75);
            color: var(--muted);
        }
        .page-banner .button:hover { transform: translateY(-1px); }

        .button {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            padding: 12px 19px;
            background: var(--blue);
            color: #fff;
            border: 1px solid var(--blue);
            border-radius: 9px;
            text-decoration: none;
            cursor: pointer;
            font-size: 14px;
            font-weight: 750;
            margin: 10px 8px 0 0;
            min-height: 45px;
            transition: transform .18s ease, box-shadow .18s ease, background .18s ease;
        }
        .button:hover { background: var(--blue-dark); color: #fff; transform: translateY(-1px); box-shadow: 0 7px 18px rgba(23,63,138,.2); }
        .button-outline { color: var(--navy); background: #fff; border-color: #36578f; }
        .button-outline:hover { color: var(--navy); background: var(--blue-soft); }
        .green { background: var(--blue); border-color: var(--blue); }
        .red { background: #a83242; border-color: #a83242; }

        .card {
            background: var(--surface);
            padding: clamp(22px, 3vw, 32px);
            border: 1px solid var(--line);
            border-radius: var(--radius);
            box-shadow: var(--shadow);
            margin-bottom: 22px;
        }
        .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; margin: 26px 0; }
        .stat {
            background: var(--surface);
            padding: 24px 27px;
            border: 1px solid var(--line);
            border-top: 3px solid var(--blue);
            border-radius: 15px;
            box-shadow: 0 8px 24px rgba(16,38,83,.045);
        }
        .stat h2 { color: var(--navy); font-size: 36px; margin-bottom: 3px; font-weight: 850; font-variant-numeric: tabular-nums; }
        .stat p { color: var(--muted); font-size: 14px; font-weight: 600; }
        .issue { display: flex; gap: 24px; align-items: center; }
        .issue img { width: 190px; height: 145px; object-fit: cover; border-radius: 12px; border: 1px solid var(--line); background: #f1f5f9; }
        .issue-content { flex: 1; min-width: 0; }
        .status {
            display: inline-flex;
            align-items: center;
            background: var(--blue-soft);
            color: var(--blue);
            padding: 6px 12px;
            border: 1px solid #d8e4ff;
            border-radius: 999px;
            font-size: 13px;
            font-weight: 750;
            margin: 7px 0;
        }
        form { width: 100%; }
        form label { display: block; margin-top: 19px; margin-bottom: 3px; color: #243653; font-weight: 700; font-size: 14px; }
        input, textarea, select {
            width: 100%; padding: 13px 14px; margin-top: 7px;
            border: 1px solid #cbd5e1; border-radius: 10px;
            background: #fff; color: var(--ink); font: inherit; font-size: 15px;
            outline: none; transition: border .18s ease, box-shadow .18s ease;
        }
        input:focus, textarea:focus, select:focus { border-color: #4774bd; box-shadow: 0 0 0 4px rgba(23,63,138,.10); }
        input[type="file"] { padding: 10px; background: #f8fafc; }
        textarea { min-height: 140px; resize: vertical; }

        /* Accessible show/hide password control */
        .password-field { position: relative; width: 100%; }
        .password-field input { padding-right: 54px; }
        .password-toggle {
            position: absolute; right: 9px; top: 50%; transform: translateY(-28%);
            width: 38px; height: 36px; border: 0; border-radius: 8px;
            display: inline-grid; place-items: center; background: transparent;
            color: #64748b; cursor: pointer;
        }
        .password-toggle:hover { background: #edf3ff; color: var(--blue); }
        .password-toggle svg { width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
        .password-toggle .eye-off { display: none; }
        .password-toggle[aria-pressed="true"] .eye-on { display: none; }
        .password-toggle[aria-pressed="true"] .eye-off { display: block; }

        .flash { background: #fff6df; color: #78520a; border: 1px solid #f1dfae; padding: 14px 17px; border-radius: 11px; margin-bottom: 20px; font-weight: 600; }
        .timeline { border-left: 2px solid #cbd8ed; padding-left: 23px; margin: 25px 0 8px 7px; }
        .timeline-item { position: relative; margin-bottom: 26px; padding: 2px 0 2px 3px; }
        .timeline-item::before { content: ""; position: absolute; left: -31px; top: 5px; width: 13px; height: 13px; border-radius: 50%; background: var(--blue); border: 3px solid #eaf1ff; }
        #map { height: 430px; border-radius: 14px; border: 1px solid var(--line); margin: 18px 0 3px; z-index: 1; }
        .photo { display: block; max-width: 100%; max-height: 420px; object-fit: contain; border-radius: 12px; border: 1px solid var(--line); margin-top: 14px; }
        .verification-card {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 20px;
            padding: 18px 0;
            border-bottom: 1px solid var(--line);
        }
        .verification-card:last-child { border-bottom: 0; }
        .verification-details { flex: 1; min-width: 0; }
        .verification-thumb {
            width: 112px;
            height: 92px;
            object-fit: cover;
            border-radius: 10px;
            border: 1px solid var(--line);
        }
        .verification-badge {
            display: inline-flex;
            align-items: center;
            margin: 7px 0;
            padding: 5px 10px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 800;
        }
        .verification-warning { color: #8a351f; background: #fff0e9; border: 1px solid #f4cbbb; }
        .verification-good { color: #17613d; background: #e9f7ef; border: 1px solid #c7ead5; }
        .verification-neutral { color: #465873; background: #eef2f7; border: 1px solid #dce3ec; }
        .verification-note { color: var(--muted); font-size: 13px; margin-top: 5px; }
        @media (max-width: 600px) {
            .verification-card { flex-direction: column-reverse; }
            .verification-thumb { width: 100%; height: 170px; }
        }
        .muted { color: var(--muted); font-size: 14px; }
        hr { border: 0; border-top: 1px solid var(--line); }
        footer { background: var(--navy-deep); color: #dce6f7; text-align: center; padding: 25px 18px; margin-top: 55px; font-size: 14px; }
        button:focus-visible, a:focus-visible { outline: 3px solid #8bb4ff; outline-offset: 3px; }

        @media (max-width: 900px) {
            .page-banner { align-items: flex-start; }
            .hero { grid-template-columns: 1fr; }
            .hero-copy { padding: 38px 34px 28px; }
            .hero-visual { min-height: 250px; clip-path: none; }
            .hero-visual img { min-height: 250px; max-height: 310px; }
        }
        @media (max-width: 760px) {
            nav { padding: 13px 5%; align-items: flex-start; }
            .nav-links { justify-content: flex-start; gap: 4px; }
            nav a { padding: 8px 9px; font-size: 13px; }
            nav a.nav-login, nav a.nav-register { padding: 7px 12px; min-width: auto; }
            .container { width: 92%; margin: 24px auto 45px; }
            .hero { border-radius: 18px; }
            .page-banner {
                flex-direction: column;
                align-items: stretch;
                gap: 20px;
                min-height: 0;
                padding: 26px 22px;
                border-radius: 18px;
            }
            .page-banner-action { align-self: flex-start; min-width: 0; }
            .section-heading { align-items: flex-start; }
            .hero-copy { padding: 30px 23px 24px; }
            .hero h1 { font-size: 32px; }
            .grid { grid-template-columns: 1fr; gap: 13px; }
            .issue { align-items: flex-start; flex-direction: column; }
            .issue img { width: 100%; height: 205px; }
            .card { padding: 22px; }
            #map { height: 330px; }
            .brand { font-size: 23px; }
        }
        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; }
        }
    </style>

</head>

<body>

<nav>
    <a class="brand" href="{{ url_for('home') }}" style="text-decoration:none">CivicProof</a>

    <div class="nav-links">
        <a href="{{ url_for('home') }}">Home</a>
        <a href="{{ url_for('report_issue') }}">Report Issue</a>
        {% if session.get('user_id') %}
            <a href="{{ url_for('my_reports') }}">My Reports</a>
            <span class="nav-welcome">Hi, {{ session.get('user_name', 'Citizen') }}</span>
            <a class="nav-login" href="{{ url_for('citizen_logout') }}">Logout</a>
        {% else %}
            <a class="nav-login" href="{{ url_for('citizen_login') }}">Login</a>
            <a class="nav-register" href="{{ url_for('citizen_register') }}">Register</a>
        {% endif %}
        <a href="{{ url_for('admin_login') }}">Admin</a>
    </div>
</nav>

<div class="container">

    {% with messages = get_flashed_messages() %}
        {% for message in messages %}
            <div class="flash">{{ message }}</div>
        {% endfor %}
    {% endwith %}

    {{ content|safe }}

</div>

<footer>
    CivicProof — Evidence-based public issue accountability.
</footer>

<script>
    document.querySelectorAll('[data-password-toggle]').forEach((button) => {
        button.addEventListener('click', () => {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) return;
            const reveal = input.type === 'password';
            input.type = reveal ? 'text' : 'password';
            button.setAttribute('aria-pressed', String(reveal));
            button.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
            button.title = reveal ? 'Hide password' : 'Show password';
        });
    });
</script>

</body>
</html>
"""


def render_page(title, template, **context):
    content = render_template_string(template, **context)

    return render_template_string(
        BASE_HTML,
        title=title,
        content=content
    )


# --------------------------------------------------
# 6. HOME PAGE
# --------------------------------------------------

HOME_TEMPLATE = """
<section class="hero">
    <div class="hero-copy">
        <div class="eyebrow">Citizen Reporting Platform</div>
        <h1>Report Civic Issues with Proof &amp; Transparency</h1>
        <p>
            Raise local issues, track official action, and see real progress
            — all in one place. Together, we can build cleaner, safer neighbourhoods.
        </p>
        <div class="hero-actions">
            <a class="button green" href="{{ url_for('report_issue') }}">Report an Issue <span aria-hidden="true">→</span></a>
            <a class="button button-outline" href="#recent-issues">Track Status</a>
        </div>
    </div>
    <div class="hero-visual" aria-label="Modern city skyline, green trees, roads and streetlights">
        <img src="{{ url_for('static', filename='civicproof-city-hero.jpg') }}"
             alt="Modern city buildings beside a tree-lined road with streetlights">
    </div>
</section>

<div class="grid">
    <div class="stat">
        <h2>{{ total }}</h2>
        <p>Issues Reported</p>
    </div>
    <div class="stat">
        <h2>{{ resolved }}</h2>
        <p>Issues Resolved</p>
    </div>
    <div class="stat">
        <h2>{{ active_citizens }}</h2>
        <p>Registered Citizens</p>
    </div>
</div>

<section class="card" id="how-it-works">
    <h2>How CivicProof Works</h2>
    <p class="muted">A simple and transparent way to bring local problems to attention.</p>
    <div class="grid">
        <div>
            <h3>01. Report an issue</h3>
            <p class="muted">Share the problem, location and a photograph as evidence.</p>
        </div>
        <div>
            <h3>02. Build confirmation</h3>
            <p class="muted">Nearby reports can be grouped so citizens can support an existing issue.</p>
        </div>
        <div>
            <h3>03. Track the action</h3>
            <p class="muted">Follow status updates and resolution evidence through the public timeline.</p>
        </div>
    </div>
</section>

<div class="card">
    <h2>Issue Map</h2>
    <p class="muted">Select a marker to view an issue and its current status.</p>
    <div id="map"></div>
</div>

<h2 id="recent-issues">Recently Reported Issues</h2>
{% for issue in issues %}
<div class="card issue">
    {% if issue.photo %}
        <img src="{{ url_for('uploaded_file', filename=issue.photo) }}" alt="Photograph of {{ issue.title }}">
    {% endif %}
    <div class="issue-content">
        <h3>{{ issue.title }}</h3>
        <p>{{ issue.category }} · {{ issue.confirmations }} citizen confirmation(s)</p>
        <p class="muted">{{ issue.created_at }}</p>
        <span class="status">{{ issue.status }}</span><br>
        <a class="button" href="{{ url_for('issue_detail', issue_id=issue.id) }}">View Issue</a>
    </div>
</div>
{% else %}
<div class="card">No issues have been reported yet. Be the first to report one!</div>
{% endfor %}

<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
    const mapElement = document.getElementById('map');
    if (mapElement && window.L) {
        const map = L.map('map').setView([19.0760, 72.8777], 11);
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '&copy; OpenStreetMap contributors'
        }).addTo(map);
        const issueLocations = {{ map_data|tojson }};
        issueLocations.forEach(issue => {
            const popup = document.createElement('div');
            const title = document.createElement('strong');
            title.textContent = issue.title;
            const status = document.createElement('div');
            status.textContent = issue.status;
            const link = document.createElement('a');
            link.href = `/issue/${issue.id}`;
            link.textContent = 'View details';
            popup.append(title, status, link);
            L.marker([issue.latitude, issue.longitude]).addTo(map).bindPopup(popup);
        });
    }
</script>
"""


@app.route("/")
def home():
    db = get_db()

    issues = db.execute("""
        SELECT * FROM issues ORDER BY id DESC
    """).fetchall()

    total = db.execute(
        "SELECT COUNT(*) FROM issues"
    ).fetchone()[0]

    resolved = db.execute(
        "SELECT COUNT(*) FROM issues WHERE status = 'Resolved'"
    ).fetchone()[0]

    active_citizens = db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    db.close()

    active = total - resolved

    map_data = [
        {
            "id": issue["id"],
            "title": issue["title"],
            "latitude": issue["latitude"],
            "longitude": issue["longitude"],
            "status": issue["status"]
        }
        for issue in issues
    ]

    return render_page(
        "Home",
        HOME_TEMPLATE,
        issues=issues,
        total=total,
        active=active,
        resolved=resolved,
        active_citizens=active_citizens,
        map_data=map_data
    )


# --------------------------------------------------
# 7. REPORT AN ISSUE
# --------------------------------------------------

REPORT_TEMPLATE = """
<div class="card">
    <h2>Report a Public Issue</h2>

    <p class="muted">
        Provide accurate information so the issue can be identified.
    </p>

    <form method="POST"
          enctype="multipart/form-data">

        <label>Issue Title</label>
        <input name="title"
               placeholder="Example: Large pothole near main road"
               required maxlength="120">

        <label>Category</label>
        <select name="category" required>
            <option value="">Select category</option>
            <option>Pothole</option>
            <option>Garbage</option>
            <option>Water Leakage</option>
            <option>Damaged Streetlight</option>
            <option>Other</option>
        </select>

        <label>Description</label>
        <textarea name="description"
                  placeholder="Describe the problem and its location..."
                  required maxlength="2000"></textarea>

        <label>Latitude</label>
        <input id="latitude" name="latitude"
               type="number" step="any"
               placeholder="Example: 19.0760" required>

        <label>Longitude</label>
        <input id="longitude" name="longitude"
               type="number" step="any"
               placeholder="Example: 72.8777" required>

        <button type="button" class="button"
                onclick="getLocation()">
            Use My Current Location
        </button>

        <p id="locationMessage" class="muted"></p>

        <label>Issue Photograph</label>
        <input type="file" name="photo"
               accept="image/png,image/jpeg,image/webp"
               required>
        <p class="muted">
            When AI screening is configured, this image is sent to Sightova,
            our external image-detection provider, for an automated check.
            The result is an estimate, not proof of authenticity. Reports
            are not automatically rejected because of this result.
        </p>

        <button class="button green" type="submit">
            Submit Report
        </button>
    </form>
</div>

<script>
function getLocation() {
    const message = document.getElementById("locationMessage");

    if (!navigator.geolocation) {
        message.innerText = "Location is not supported by this browser.";
        return;
    }

    message.innerText = "Getting your location...";

    navigator.geolocation.getCurrentPosition(
        position => {
            document.getElementById("latitude").value =
                position.coords.latitude;

            document.getElementById("longitude").value =
                position.coords.longitude;

            message.innerText = "Location captured successfully.";
        },
        error => {
            message.innerText =
                "Could not get location. Please enter coordinates manually.";
        }
    );
}
</script>
"""


@app.route("/report", methods=["GET", "POST"])
@login_required
def report_issue():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()

        try:
            latitude = float(request.form.get("latitude", ""))
            longitude = float(request.form.get("longitude", ""))

            if not (-90 <= latitude <= 90):
                raise ValueError()

            if not (-180 <= longitude <= 180):
                raise ValueError()

        except (ValueError, TypeError):
            flash("Please enter valid latitude and longitude.")
            return redirect(url_for("report_issue"))

        if not title or not description:
            flash("Please complete all required fields.")
            return redirect(url_for("report_issue"))

        if category not in [
            "Pothole", "Garbage", "Water Leakage",
            "Damaged Streetlight", "Other"
        ]:
            flash("Please select a valid category.")
            return redirect(url_for("report_issue"))

        photo = request.files.get("photo")

        try:
            photo_name = save_photo(photo)
        except ValueError as error:
            flash(str(error))
            return redirect(url_for("report_issue"))

        if not photo_name:
            flash("Please upload an issue photograph.")
            return redirect(url_for("report_issue"))

        duplicate = find_duplicate(
            category, latitude, longitude
        )

        db = get_db()

        if duplicate:
            already_confirmed = db.execute("""
                SELECT id FROM issue_confirmations
                WHERE issue_id = ? AND user_id = ?
            """, (duplicate["id"], session["user_id"])).fetchone()

            if already_confirmed:
                db.close()
                try:
                    os.remove(os.path.join(UPLOAD_FOLDER, photo_name))
                except OSError:
                    pass
                flash("You have already confirmed this nearby issue.")
                return redirect(
                    url_for("issue_detail", issue_id=duplicate["id"])
                )

            # Run the external AI request before writing to SQLite so a
            # slow API response does not hold a database write lock.
            photo_check = verify_photo_with_sightova(
                os.path.join(UPLOAD_FOLDER, photo_name)
            )

            db.execute("""
                INSERT INTO issue_confirmations
                (issue_id, user_id, photo, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                duplicate["id"], session["user_id"], photo_name, now()
            ))

            db.execute("""
                UPDATE issues
                SET confirmations = confirmations + 1
                WHERE id = ?
            """, (duplicate["id"],))

            db.execute("""
                INSERT INTO issue_updates
                (issue_id, status, note, evidence_photo, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                duplicate["id"],
                duplicate["status"],
                "Another citizen reported or confirmed this nearby issue.",
                photo_name,
                now()
            ))

            save_photo_verification(
                db=db,
                issue_id=duplicate["id"],
                user_id=session["user_id"],
                photo_filename=photo_name,
                upload_type="duplicate_confirmation",
                result=photo_check
            )

            db.commit()
            db.close()

            flash(
                "A similar issue already exists nearby. "
                "Your report has been grouped with it."
            )

            return redirect(
                url_for("issue_detail", issue_id=duplicate["id"])
            )

        # Screen the photo before beginning the database write transaction.
        photo_check = verify_photo_with_sightova(
            os.path.join(UPLOAD_FOLDER, photo_name)
        )

        cursor = db.execute("""
            INSERT INTO issues
            (category, title, description, latitude, longitude,
             photo, status, confirmations, created_at, user_id)
            VALUES (?, ?, ?, ?, ?, ?, 'Reported', 1, ?, ?)
        """, (
            category,
            title,
            description,
            latitude,
            longitude,
            photo_name,
            now(),
            session["user_id"]
        ))

        issue_id = cursor.lastrowid

        db.execute("""
            INSERT INTO issue_updates
            (issue_id, status, note, evidence_photo, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            issue_id,
            "Reported",
            "Issue submitted by a citizen.",
            photo_name,
            now()
        ))

        save_photo_verification(
            db=db,
            issue_id=issue_id,
            user_id=session["user_id"],
            photo_filename=photo_name,
            upload_type="issue_report",
            result=photo_check
        )

        db.commit()
        db.close()

        flash("Your issue has been successfully submitted.")

        return redirect(
            url_for("issue_detail", issue_id=issue_id)
        )

    return render_page("Report Issue", REPORT_TEMPLATE)


# --------------------------------------------------
# 8. ISSUE DETAILS AND PUBLIC TIMELINE
# --------------------------------------------------

DETAIL_TEMPLATE = """
<div class="card">

    <h2>{{ issue.title }}</h2>

    <p class="muted">
        Issue #{{ issue.id }} · {{ issue.category }}
    </p>

    <br>

    <span class="status">{{ issue.status }}</span>

    <p style="margin-top:15px">{{ issue.description }}</p>

    {% if issue.photo %}
        <h3>Original Issue Evidence</h3>
        <img class="photo"
             src="{{ url_for('uploaded_file', filename=issue.photo) }}">
    {% endif %}

    <p style="margin-top:15px">
        <b>Citizen confirmations:</b> {{ issue.confirmations }}
    </p>


    <p>
        <b>Location:</b>
        {{ issue.latitude }}, {{ issue.longitude }}
    </p>

    <p class="muted">Created: {{ issue.created_at }}</p>

    <a class="button"
       target="_blank"
       href="https://www.openstreetmap.org/?mlat={{ issue.latitude }}&mlon={{ issue.longitude }}#map=17/{{ issue.latitude }}/{{ issue.longitude }}">
       Open Location Map
    </a>

    {% if issue.resolution_photo %}
        <hr style="margin:20px 0">

        <h3>Resolution Evidence</h3>

        <img class="photo"
             src="{{ url_for('uploaded_file', filename=issue.resolution_photo) }}">
    {% endif %}
</div>

{% if verifications %}
<div class="card">
    <h2>AI Photo Verification</h2>
    <p class="muted">
        Automated screening helps identify possible AI-generated images.
        Results are estimates and are not proof of authenticity.
    </p>

    {% for check in verifications %}
    <div class="verification-card">
        <div class="verification-details">
            <b>{{ check.upload_label }}</b>
            <span class="verification-badge {{ check.badge_class }}">
                {{ check.status_label }}
            </span>
            <p class="verification-note">{{ check.message }}</p>

            {% if check.ai_percent is not none %}
                <p class="muted">
                    AI-generated score: {{ check.ai_percent }}%
                </p>
            {% endif %}
            {% if check.confidence_percent is not none %}
                <p class="muted">
                    Detector confidence: {{ check.confidence_percent }}%
                </p>
            {% endif %}

            {% if check.source_label %}
                <p class="muted">Possible source: {{ check.source_label }}</p>
            {% endif %}

            {% if check.c2pa_found %}
                <p class="muted">C2PA provenance information detected.</p>
            {% else %}
                <p class="muted">No C2PA credentials detected. Their absence does not prove an image is genuine.</p>
            {% endif %}
            <p class="muted">{{ check.created_at }}</p>
        </div>
        <img class="verification-thumb"
             src="{{ url_for('uploaded_file', filename=check.photo_filename) }}"
             alt="Photo that was screened">
    </div>
    {% endfor %}
</div>
{% endif %}

<div class="card">
    <h2>Public Issue Timeline</h2>

    <div class="timeline">

        {% for update in updates %}
        <div class="timeline-item">

            <b>{{ update.status }}</b>

            <p>{{ update.note }}</p>

            <p class="muted">{{ update.created_at }}</p>

            {% if update.evidence_photo %}
                <img class="photo"
                     src="{{ url_for('uploaded_file', filename=update.evidence_photo) }}">
            {% endif %}

        </div>
        {% endfor %}

    </div>
</div>
"""


@app.route("/issue/<int:issue_id>")
def issue_detail(issue_id):

    db = get_db()

    issue = db.execute(
        "SELECT * FROM issues WHERE id = ?",
        (issue_id,)
    ).fetchone()

    if not issue:
        db.close()
        abort(404)

    updates = db.execute("""
        SELECT * FROM issue_updates
        WHERE issue_id = ?
        ORDER BY id DESC
    """, (issue_id,)).fetchall()

    verifications = load_photo_verifications(db, issue_id)

    db.close()

    return render_page(
        "Issue Details",
        DETAIL_TEMPLATE,
        issue=issue,
        updates=updates,
        verifications=verifications
    )


# --------------------------------------------------
# 9. CITIZEN REGISTRATION, LOGIN AND MY REPORTS
# --------------------------------------------------

REGISTER_TEMPLATE = """
<div class="card" style="max-width:600px;margin:auto">
    <h2>Create a Citizen Account</h2>
    <p class="muted">Register to submit issues and track your reports.</p>
    <form method="POST">
        <label>Full Name</label>
        <input name="full_name" required maxlength="100"
               autocomplete="name" placeholder="Enter your full name">

        <label>Email Address</label>
        <input name="email" type="email" required maxlength="254"
               autocomplete="email" placeholder="Enter your email">

        <label for="register-password">Password</label>
        <div class="password-field">
            <input id="register-password" name="password" type="password" required minlength="8" autocomplete="new-password" placeholder="At least 8 characters">
            <button class="password-toggle" type="button" data-password-toggle="register-password"
                    aria-label="Show password" aria-pressed="false">
                <svg class="eye-on" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"></path>
                    <circle cx="12" cy="12" r="3"></circle>
                </svg>
                <svg class="eye-off" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="m3 3 18 18"></path>
                    <path d="M10.6 5.2A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a16 16 0 0 1-3.1 3.8"></path>
                    <path d="M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7a10 10 0 0 0 4-.8"></path>
                    <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"></path>
                </svg>
            </button>
        </div>

        <label for="confirm-password">Confirm Password</label>
        <div class="password-field">
            <input id="confirm-password" name="confirm_password" type="password" required minlength="8" autocomplete="new-password" placeholder="Enter password again">
            <button class="password-toggle" type="button" data-password-toggle="confirm-password"
                    aria-label="Show password" aria-pressed="false">
                <svg class="eye-on" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"></path>
                    <circle cx="12" cy="12" r="3"></circle>
                </svg>
                <svg class="eye-off" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="m3 3 18 18"></path>
                    <path d="M10.6 5.2A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a16 16 0 0 1-3.1 3.8"></path>
                    <path d="M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7a10 10 0 0 0 4-.8"></path>
                    <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"></path>
                </svg>
            </button>
        </div>

        <button class="button green" type="submit">Create Account</button>
    </form>
    <p style="margin-top:18px">Already registered?
       <a href="{{ url_for('citizen_login') }}">Log in here</a>.
    </p>
</div>
"""

LOGIN_CITIZEN_TEMPLATE = """
<div class="card" style="max-width:600px;margin:auto">
    <h2>Citizen Login</h2>
    <form method="POST">
        <label>Email Address</label>
        <input name="email" type="email" required autocomplete="email">

        <label for="citizen-login-password">Password</label>
        <div class="password-field">
            <input id="citizen-login-password" name="password" type="password" required autocomplete="current-password">
            <button class="password-toggle" type="button" data-password-toggle="citizen-login-password"
                    aria-label="Show password" aria-pressed="false">
                <svg class="eye-on" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"></path>
                    <circle cx="12" cy="12" r="3"></circle>
                </svg>
                <svg class="eye-off" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="m3 3 18 18"></path>
                    <path d="M10.6 5.2A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a16 16 0 0 1-3.1 3.8"></path>
                    <path d="M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7a10 10 0 0 0 4-.8"></path>
                    <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"></path>
                </svg>
            </button>
        </div>

        <button class="button green" type="submit">Login</button>
    </form>
    <p style="margin-top:18px">New to CivicProof?
       <a href="{{ url_for('citizen_register') }}">Create an account</a>.
    </p>
</div>
"""

MY_REPORTS_TEMPLATE = """
<section class="page-banner">
    <div class="page-banner-copy">
        <div class="eyebrow">Citizen dashboard</div>
        <h1>My Reports</h1>
        <p>Welcome back, {{ user_name }}. Track the issues you submitted and confirmed.</p>
    </div>
    <a class="button green page-banner-action" href="{{ url_for('report_issue') }}">
        <span aria-hidden="true">＋</span> Report an Issue <span aria-hidden="true">→</span>
    </a>
</section>

<div class="section-heading">
    <h2>Issues I Reported</h2>
    <span class="count-pill">{{ reports|length }}</span>
</div>
{% for issue in reports %}
<div class="card issue">
    {% if issue.photo %}
        <img src="{{ url_for('uploaded_file', filename=issue.photo) }}" alt="Photo evidence for {{ issue.title }}">
    {% endif %}
    <div class="issue-content">
        <h3>{{ issue.title }}</h3>
        <p>{{ issue.category }} · {{ issue.confirmations }} citizen confirmation(s)</p>
        <p class="muted">Reported on {{ issue.created_at }}</p>
        <span class="status">{{ issue.status }}</span><br>
        <a class="button" href="{{ url_for('issue_detail', issue_id=issue.id) }}">View Issue <span aria-hidden="true">→</span></a>
    </div>
</div>
{% else %}
<div class="empty-state">
    <h3>No reports yet</h3>
    <p>You have not submitted any issues. Use the button above to report your first local issue.</p>
</div>
{% endfor %}

<div class="section-heading">
    <h2>Issues I Confirmed</h2>
    <span class="count-pill">{{ confirmed_issues|length }}</span>
</div>
{% for issue in confirmed_issues %}
<div class="card issue">
    {% if issue.photo %}
        <img src="{{ url_for('uploaded_file', filename=issue.photo) }}" alt="Photo evidence for {{ issue.title }}">
    {% endif %}
    <div class="issue-content">
        <h3>{{ issue.title }}</h3>
        <p>{{ issue.category }} · {{ issue.confirmations }} citizen confirmation(s)</p>
        <span class="status">{{ issue.status }}</span><br>
        <a class="button" href="{{ url_for('issue_detail', issue_id=issue.id) }}">View Issue <span aria-hidden="true">→</span></a>
    </div>
</div>
{% else %}
<div class="empty-state">You have not confirmed any existing issues yet.</div>
{% endfor %}
"""


@app.route("/register", methods=["GET", "POST"])
def citizen_register():
    if session.get("user_id"):
        return redirect(url_for("my_reports"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not email or not password:
            flash("Please complete all fields.")
            return redirect(url_for("citizen_register"))

        if len(full_name) > 100 or len(email) > 254:
            flash("Please check the length of your name and email.")
            return redirect(url_for("citizen_register"))

        if len(password) < 8:
            flash("Your password must contain at least 8 characters.")
            return redirect(url_for("citizen_register"))

        if password != confirm_password:
            flash("The passwords do not match.")
            return redirect(url_for("citizen_register"))

        db = get_db()
        try:
            db.execute("""
                INSERT INTO users (full_name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                full_name,
                email,
                generate_password_hash(password),
                now()
            ))
            db.commit()
        except sqlite3.IntegrityError:
            db.close()
            flash("An account with this email already exists.")
            return redirect(url_for("citizen_register"))

        db.close()
        flash("Your account has been created. Please log in.")
        return redirect(url_for("citizen_login"))

    return render_page("Citizen Registration", REGISTER_TEMPLATE)


@app.route("/login", methods=["GET", "POST"])
def citizen_login():
    if session.get("user_id"):
        return redirect(url_for("my_reports"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute("""
            SELECT * FROM users WHERE email = ? COLLATE NOCASE
        """, (email,)).fetchone()
        db.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["full_name"]
            flash("Welcome back!")
            return redirect(url_for("my_reports"))

        flash("Incorrect email or password.")

    return render_page("Citizen Login", LOGIN_CITIZEN_TEMPLATE)


@app.route("/logout")
def citizen_logout():
    session.pop("user_id", None)
    session.pop("user_name", None)
    flash("You have logged out of your citizen account.")
    return redirect(url_for("home"))


@app.route("/my-reports")
@login_required
def my_reports():
    db = get_db()

    reports = db.execute("""
        SELECT * FROM issues
        WHERE user_id = ?
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()

    confirmed_issues = db.execute("""
        SELECT issues.*
        FROM issue_confirmations
        JOIN issues ON issues.id = issue_confirmations.issue_id
        WHERE issue_confirmations.user_id = ?
        ORDER BY issue_confirmations.id DESC
    """, (session["user_id"],)).fetchall()

    db.close()

    return render_page(
        "My Reports",
        MY_REPORTS_TEMPLATE,
        reports=reports,
        confirmed_issues=confirmed_issues,
        user_name=session.get("user_name", "Citizen")
    )


# --------------------------------------------------
# 10. ADMIN LOGIN
# --------------------------------------------------

LOGIN_TEMPLATE = """
<div class="card" style="max-width:500px;margin:auto">

    <h2>Administrator Login</h2>

    <form method="POST">

        <label>Username</label>
        <input name="username" required>

        <label for="admin-login-password">Password</label>
        <div class="password-field">
            <input id="admin-login-password" name="password" type="password" required autocomplete="current-password">
            <button class="password-toggle" type="button" data-password-toggle="admin-login-password"
                    aria-label="Show password" aria-pressed="false">
                <svg class="eye-on" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"></path>
                    <circle cx="12" cy="12" r="3"></circle>
                </svg>
                <svg class="eye-off" viewBox="0 0 24 24" aria-hidden="true">
                    <path d="m3 3 18 18"></path>
                    <path d="M10.6 5.2A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a16 16 0 0 1-3.1 3.8"></path>
                    <path d="M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7a10 10 0 0 0 4-.8"></path>
                    <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"></path>
                </svg>
            </button>
        </div>

        <button class="button green" type="submit">
            Login
        </button>

    </form>

    <p class="muted" style="margin-top:15px">
        Local demo username: admin<br>
        Local demo password: CivicProof@123
    </p>
</div>
"""


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if (
            username == ADMIN_USERNAME
            and secrets.compare_digest(password, ADMIN_PASSWORD)
        ):
            session.clear()
            session["admin_logged_in"] = True

            return redirect(url_for("admin_dashboard"))

        flash("Incorrect username or password.")

    return render_page("Admin Login", LOGIN_TEMPLATE)


# --------------------------------------------------
# 11. ADMIN DASHBOARD
# --------------------------------------------------

ADMIN_TEMPLATE = """
<section class="page-banner">
    <div class="page-banner-copy">
        <div class="eyebrow">Administration</div>
        <h1>Administrator Dashboard</h1>
        <p>Review public reports, monitor progress and manage issue updates.</p>
    </div>
    <a class="button red page-banner-action" href="{{ url_for('admin_logout') }}">Logout</a>
</section>

<div class="grid">

    <div class="stat">
        <h2>{{ total }}</h2>
        <p>Total Reports</p>
    </div>

    <div class="stat">
        <h2>{{ active }}</h2>
        <p>Active Reports</p>
    </div>

    <div class="stat">
        <h2>{{ resolved }}</h2>
        <p>Resolved Reports</p>
    </div>

</div>

<h2>Manage Issues</h2>

{% for issue in issues %}

<div class="card">

    <h3>{{ issue.title }}</h3>

    <p>{{ issue.category }}</p>

    <p class="muted">
        {{ issue.confirmations }} citizen confirmation(s)
        · {{ issue.created_at }}
    </p>

    <span class="status">{{ issue.status }}</span>

    <br>

    <a class="button"
       href="{{ url_for('admin_issue', issue_id=issue.id) }}">
       Manage Issue
    </a>

    <a class="button"
       href="{{ url_for('issue_detail', issue_id=issue.id) }}">
       Public View
    </a>

</div>

{% else %}
<div class="card">There are no reports yet.</div>
{% endfor %}
"""


@app.route("/admin")
@admin_required
def admin_dashboard():

    db = get_db()

    issues = db.execute("""
        SELECT * FROM issues ORDER BY id DESC
    """).fetchall()

    total = len(issues)

    resolved = sum(
        1 for issue in issues
        if issue["status"] == "Resolved"
    )

    active = total - resolved

    db.close()

    return render_page(
        "Admin Dashboard",
        ADMIN_TEMPLATE,
        issues=issues,
        total=total,
        active=active,
        resolved=resolved
    )


# --------------------------------------------------
# 12. ADMIN ISSUE MANAGEMENT
# --------------------------------------------------

MANAGE_TEMPLATE = """
<div class="card">

    <h2>Manage Issue #{{ issue.id }}</h2>

    <h3>{{ issue.title }}</h3>

    <p>{{ issue.description }}</p>

    <p>
        <b>Current Status:</b> {{ issue.status }}
    </p>

    {% if issue.photo %}
        <img class="photo"
             src="{{ url_for('uploaded_file', filename=issue.photo) }}">
    {% endif %}

    {% if verifications %}
        <hr style="margin:20px 0">
        <h3>AI Photo Verification History</h3>
        <p class="muted">
            Treat these results as screening signals only. Review the evidence
            before making a decision.
        </p>

        {% for check in verifications %}
        <div class="verification-card">
            <div class="verification-details">
                <b>{{ check.upload_label }}</b>
                <span class="verification-badge {{ check.badge_class }}">
                    {{ check.status_label }}
                </span>
                <p class="verification-note">{{ check.message }}</p>
                {% if check.ai_percent is not none %}
                    <p class="muted">AI-generated score: {{ check.ai_percent }}%</p>
                {% endif %}
                {% if check.confidence_percent is not none %}
                    <p class="muted">Detector confidence: {{ check.confidence_percent }}%</p>
                {% endif %}
                {% if check.source_label %}
                    <p class="muted">Possible source: {{ check.source_label }}</p>
                {% endif %}
                {% if check.c2pa_found %}
                    <p class="muted">C2PA provenance information detected.</p>
                {% else %}
                    <p class="muted">No C2PA credentials detected; this is not proof of camera capture.</p>
                {% endif %}
                <p class="muted">{{ check.created_at }}</p>
            </div>
            <img class="verification-thumb"
                 src="{{ url_for('uploaded_file', filename=check.photo_filename) }}"
                 alt="Photo that was screened">
        </div>
        {% endfor %}
    {% else %}
        <hr style="margin:20px 0">
        <h3>AI Photo Verification</h3>
        <p class="muted">No verification record is available for this issue yet.</p>
    {% endif %}

    <hr style="margin:20px 0">

    <h3>Update Issue Status</h3>

    <form method="POST" enctype="multipart/form-data">

        <label>New Status</label>

        <select name="status" required>
            <option>Reported</option>
            <option>Under Review</option>
            <option>In Progress</option>
            <option>Resolved</option>
        </select>

        <label>Admin Note</label>

        <textarea name="note"
                  placeholder="Explain what action was taken..."
                  required maxlength="2000"></textarea>

        <label>Evidence Photograph (required when resolved)</label>

        <input type="file" name="evidence"
               accept="image/png,image/jpeg,image/webp">

        <button class="button green" type="submit">
            Save Update
        </button>

    </form>

</div>
"""


@app.route("/admin/issue/<int:issue_id>", methods=["GET", "POST"])
@admin_required
def admin_issue(issue_id):

    db = get_db()

    issue = db.execute(
        "SELECT * FROM issues WHERE id = ?",
        (issue_id,)
    ).fetchone()

    verifications = (
        load_photo_verifications(db, issue_id) if issue else []
    )

    db.close()

    if not issue:
        abort(404)

    if request.method == "POST":

        status = request.form.get("status", "")
        note = request.form.get("note", "").strip()

        valid_statuses = [
            "Reported", "Under Review", "In Progress", "Resolved"
        ]

        if status not in valid_statuses or not note:
            flash("Please provide a valid status and note.")
            return redirect(url_for("admin_issue", issue_id=issue_id))

        evidence = request.files.get("evidence")

        try:
            evidence_name = save_photo(evidence)
        except ValueError as error:
            flash(str(error))
            return redirect(url_for("admin_issue", issue_id=issue_id))

        if status == "Resolved" and not evidence_name:
            flash("Upload a resolution photograph before resolving the issue.")
            return redirect(url_for("admin_issue", issue_id=issue_id))

        evidence_check = None
        if evidence_name:
            evidence_check = verify_photo_with_sightova(
                os.path.join(UPLOAD_FOLDER, evidence_name)
            )

        db = get_db()

        db.execute("""
            UPDATE issues
            SET status = ?,
                resolution_photo = CASE
                    WHEN ? = 'Resolved' THEN ?
                    ELSE resolution_photo
                END
            WHERE id = ?
        """, (
            status,
            status,
            evidence_name,
            issue_id
        ))

        db.execute("""
            INSERT INTO issue_updates
            (issue_id, status, note, evidence_photo, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            issue_id,
            status,
            note,
            evidence_name,
            now()
        ))

        if evidence_name and evidence_check:
            save_photo_verification(
                db=db,
                issue_id=issue_id,
                user_id=None,
                photo_filename=evidence_name,
                upload_type="resolution_evidence",
                result=evidence_check
            )

        db.commit()
        db.close()

        flash("Issue updated successfully.")

        return redirect(url_for("admin_dashboard"))

    return render_page(
        "Manage Issue",
        MANAGE_TEMPLATE,
        issue=issue,
        verifications=verifications
    )


# --------------------------------------------------
# 13. ADMIN LOGOUT
# --------------------------------------------------

@app.route("/admin/logout")
def admin_logout():

    session.clear()

    flash("You have logged out.")

    return redirect(url_for("home"))


# --------------------------------------------------
# 14. SERVE UPLOADED PHOTOGRAPHS
# --------------------------------------------------

@app.route("/uploads/<filename>")
def uploaded_file(filename):

    if secure_filename(filename) != filename:
        abort(404)

    path = os.path.join(UPLOAD_FOLDER, filename)

    if not os.path.isfile(path):
        abort(404)

    from flask import send_from_directory

    return send_from_directory(
        UPLOAD_FOLDER,
        filename,
        as_attachment=False
    )


# --------------------------------------------------
# 15. START APPLICATION
# --------------------------------------------------

initialize_database()

if __name__ == "__main__":
    app.run(debug=True)
