import sqlite3
import json
from datetime import datetime
from app.config import DB_PATH

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Events Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        source_country TEXT,
        targeted_honeypot TEXT NOT NULL,
        service TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        session_id TEXT NOT NULL,
        detection_status TEXT NOT NULL,
        raw_payload TEXT,
        protocol TEXT DEFAULT 'TCP',
        port INTEGER DEFAULT 22,
        mitre_technique TEXT,
        collection_tier TEXT DEFAULT 'LIVE_HONEYPOT'
    );
    """)

    try:
        cursor.execute("ALTER TABLE events ADD COLUMN collection_tier TEXT DEFAULT 'LIVE_HONEYPOT';")
        conn.commit()
    except Exception:
        pass

    # Honeypots Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS honeypots (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        service_type TEXT NOT NULL,
        container_status TEXT NOT NULL,
        port INTEGER NOT NULL,
        active_sessions INTEGER DEFAULT 0,
        total_events INTEGER DEFAULT 0,
        last_activity TEXT,
        health_status TEXT NOT NULL,
        configuration TEXT,
        recent_logs TEXT
    );
    """)

    # Attacker Profiles Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS attacker_profiles (
        id TEXT PRIMARY KEY,
        ip TEXT NOT NULL UNIQUE,
        country TEXT NOT NULL,
        city TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        threat_level TEXT NOT NULL,
        services_targeted TEXT,
        attempted_credentials TEXT,
        commands_observed TEXT,
        suspicious_requests TEXT,
        behavioral_patterns TEXT,
        mitre_techniques TEXT,
        session_count INTEGER DEFAULT 1,
        asn TEXT,
        reputation TEXT
    );
    """)

    # Incidents Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        incident_number TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        affected_honeypot TEXT NOT NULL,
        service TEXT NOT NULL,
        description TEXT NOT NULL,
        detection_explanation TEXT NOT NULL,
        recommended_actions TEXT,
        containment_history TEXT,
        evidence TEXT
    );
    """)

    # Adaptive Deception History Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS deception_history (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        session_id TEXT,
        target_ip TEXT,
        previous_strategy TEXT NOT NULL,
        new_strategy TEXT NOT NULL,
        trigger TEXT NOT NULL,
        reason TEXT NOT NULL,
        decoy TEXT NOT NULL,
        outcome TEXT NOT NULL
    );
    """)

    # Auto-migration for deception_history session_id and target_ip columns
    try:
        cursor.execute("ALTER TABLE deception_history ADD COLUMN session_id TEXT")
    except Exception:
        pass
    try:
        cursor.execute("ALTER TABLE deception_history ADD COLUMN target_ip TEXT")
    except Exception:
        pass

    # Custom Skills Storage (Overrides / New additions)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS custom_skills (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        description TEXT NOT NULL,
        prerequisites TEXT,
        required_tools TEXT,
        learning_objectives TEXT,
        implementation_instructions TEXT,
        best_practices TEXT,
        security_considerations TEXT,
        validation_checklist TEXT,
        related_modules TEXT,
        status TEXT NOT NULL,
        progress_status TEXT NOT NULL,
        dependencies TEXT,
        raw_markdown TEXT
    );
    """)

    # Canary Tokens / Honeytokens Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS canary_tokens (
        id TEXT PRIMARY KEY,
        token_type TEXT NOT NULL,
        token_value TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        description TEXT,
        location TEXT NOT NULL,
        created_at TEXT NOT NULL,
        is_active INTEGER DEFAULT 1,
        trigger_count INTEGER DEFAULT 0,
        last_triggered TEXT
    );
    """)

    # Canary Alerts Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS canary_alerts (
        id TEXT PRIMARY KEY,
        token_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        user_agent TEXT,
        request_headers TEXT,
        alert_severity TEXT DEFAULT 'CRITICAL',
        details TEXT,
        FOREIGN KEY(token_id) REFERENCES canary_tokens(id)
    );
    """)

    conn.commit()
    conn.close()
