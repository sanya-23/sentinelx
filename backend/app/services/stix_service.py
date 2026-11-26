import uuid
import re
import json
from datetime import datetime, timezone
from typing import Dict, Any, List
from app.database import get_db_connection

class STIXService:
    """
    OASIS STIX 2.1 Threat Intelligence Bundle Serializer and Parser.
    Allows bi-directional integration with standard Threat Intelligence Platforms (MISP, OpenCTI, AlienVault).
    """

    def export_stix_bundle(self) -> Dict[str, Any]:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM attacker_profiles ORDER BY risk_score DESC LIMIT 20")
        attackers = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT * FROM events WHERE severity IN ('critical', 'high') ORDER BY timestamp DESC LIMIT 30")
        events = [dict(r) for r in cursor.fetchall()]
        conn.close()

        bundle_id = f"bundle--{uuid.uuid4()}"
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        stix_objects = []

        # 1. Identity Object (Producer: SentinelX)
        identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'sentinelx.cyber.local')}"
        stix_objects.append({
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_iso,
            "modified": now_iso,
            "name": "SentinelX Autonomous Cyber Deception Sensor Mesh",
            "identity_class": "system",
            "sectors": ["defense", "technology"]
        })

        # 2. Convert Attacker Profiles to Threat Actors & Indicators
        for atk in attackers:
            ip = atk["ip"]
            threat_actor_id = f"threat-actor--{uuid.uuid5(uuid.NAMESPACE_DNS, f'ta-{ip}')}"
            indicator_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'ind-{ip}')}"

            # Threat Actor
            stix_objects.append({
                "type": "threat-actor",
                "spec_version": "2.1",
                "id": threat_actor_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": f"Adversary Cluster [{ip}]",
                "description": f"Observed targeting services: {atk.get('services_targeted', '[]')}. Risk score: {atk.get('risk_score', 0)}/100.",
                "threat_actor_types": ["hostile-scanner", "brute-force-actor"],
                "sophistication": "intermediate" if atk.get("risk_score", 0) > 75 else "novice",
                "resource_level": "individual",
                "confidence": min(100, atk.get("risk_score", 50))
            })

            # Indicator Pattern
            stix_objects.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": f"Hostile Ingress IPv4: {ip}",
                "description": f"Automated honeypot intrusion detection indicator for {ip}",
                "indicator_types": ["malicious-activity", "anonymization"],
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": now_iso
            })

            # Relationship: Indicator -> Threat Actor
            rel_id = f"relationship--{uuid.uuid4()}"
            stix_objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "indicates",
                "source_ref": indicator_id,
                "target_ref": threat_actor_id
            })

        # 3. MITRE ATT&CK Patterns from Events
        seen_techniques = set()
        for evt in events:
            tech = evt.get("mitre_technique")
            if tech and tech not in seen_techniques:
                seen_techniques.add(tech)
                ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, f'mitre-{tech}')}"
                stix_objects.append({
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "created": now_iso,
                    "modified": now_iso,
                    "name": f"MITRE Technique {tech}",
                    "description": f"Observed adversarial attack pattern: {tech}",
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": tech,
                            "url": f"https://attack.mitre.org/techniques/{tech.replace('.', '/')}"
                        }
                    ]
                })

        return {
            "type": "bundle",
            "id": bundle_id,
            "objects": stix_objects
        }

    def import_stix_bundle(self, bundle: Dict[str, Any]) -> Dict[str, Any]:
        if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError("Invalid STIX 2.1 Bundle: Expected type 'bundle' with 'objects' list.")

        conn = get_db_connection()
        cursor = conn.cursor()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        imported_indicators = 0
        imported_threat_actors = 0
        ip_pattern = re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'")

        for obj in bundle.get("objects", []):
            obj_type = obj.get("type")

            if obj_type == "indicator":
                pattern = obj.get("pattern", "")
                match = ip_pattern.search(pattern)
                if match:
                    extracted_ip = match.group(1)
                    cursor.execute("SELECT id FROM attacker_profiles WHERE ip = ?", (extracted_ip,))
                    existing = cursor.fetchone()
                    if not existing:
                        prof_id = f"ATK-STIX-{uuid.uuid4().hex[:6].upper()}"
                        cursor.execute(
                            """
                            INSERT INTO attacker_profiles (id, ip, country, city, first_seen, last_seen, risk_score, threat_level, services_targeted, attempted_credentials, commands_observed, suspicious_requests, behavioral_patterns, mitre_techniques, session_count, asn, reputation)
                            VALUES (?, ?, 'External STIX Feed', 'Global', ?, ?, 85, 'HIGH', '["STIX_IOC"]', '[]', '[]', '[]', '["STIX Imported"]', '["T1046"]', 1, 'AS-CTI', 'Hostile External CTI')
                            """,
                            (prof_id, extracted_ip, now_str, now_str)
                        )
                        imported_indicators += 1
                    else:
                        cursor.execute(
                            "UPDATE attacker_profiles SET last_seen = ?, reputation = 'Hostile External CTI (STIX)' WHERE ip = ?",
                            (now_str, extracted_ip)
                        )
                        imported_indicators += 1

            elif obj_type == "threat-actor":
                imported_threat_actors += 1

        conn.commit()
        conn.close()

        return {
            "success": True,
            "imported_indicators": imported_indicators,
            "imported_threat_actors": imported_threat_actors,
            "total_objects_scanned": len(bundle.get("objects", []))
        }

stix_service = STIXService()
