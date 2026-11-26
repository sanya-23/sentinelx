import os
import re
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent / "app"

def audit_codebase():
    results = {
        "files_scanned": 0,
        "queries_analyzed": 0,
        "parameterized_queries": 0,
        "vulnerabilities_detected": [],
        "secret_findings": [],
        "overall_status": "SECURE"
    }

    sql_keywords = re.compile(r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b', re.IGNORECASE)
    unparameterized_fstring = re.compile(r'execute\s*\(\s*f["\']', re.IGNORECASE)
    unparameterized_concat = re.compile(r'execute\s*\(\s*["\'].*?\s*\+\s*\w+', re.IGNORECASE)
    unparameterized_format = re.compile(r'execute\s*\(\s*["\'].*?%\s*\(?', re.IGNORECASE)

    hardcoded_keys = re.compile(r'(?:api[_-]?key|secret|password|token)\s*=\s*["\'][a-zA-Z0-9_\-\.]{16,}["\']', re.IGNORECASE)

    for root, _, files in os.walk(BASE_DIR):
        for f in files:
            if not f.endswith(".py"):
                continue
            results["files_scanned"] += 1
            file_path = Path(root) / f
            rel_path = str(file_path.relative_to(BASE_DIR.parent))

            with open(file_path, "r", encoding="utf-8", errors="ignore") as fp:
                lines = fp.readlines()

            for idx, line in enumerate(lines, 1):
                clean = line.strip()
                if "execute(" in clean:
                    results["queries_analyzed"] += 1
                    
                    if unparameterized_fstring.search(clean):
                        results["vulnerabilities_detected"].append({
                            "file": rel_path,
                            "line": idx,
                            "type": "CWE-89: F-string SQL query construction",
                            "code": clean
                        })
                    elif unparameterized_concat.search(clean):
                        results["vulnerabilities_detected"].append({
                            "file": rel_path,
                            "line": idx,
                            "type": "CWE-89: Concatenation SQL query construction",
                            "code": clean
                        })
                    elif unparameterized_format.search(clean):
                        results["vulnerabilities_detected"].append({
                            "file": rel_path,
                            "line": idx,
                            "type": "CWE-89: % format SQL query construction",
                            "code": clean
                        })
                    elif "?" in clean or "VALUES (" in clean or "WHERE " in clean:
                        results["parameterized_queries"] += 1

                # Secret check (ignore test files, mock configs, and sha256 hashes)
                if not ("test" in rel_path or "config.py" in rel_path or "seed_data.py" in rel_path):
                    if hardcoded_keys.search(clean) and "hash" not in clean.lower():
                        results["secret_findings"].append({
                            "file": rel_path,
                            "line": idx,
                            "type": "CWE-798: Potential Hardcoded Credential",
                            "code": clean
                        })

    if results["vulnerabilities_detected"] or results["secret_findings"]:
        results["overall_status"] = "WARNINGS_FOUND"

    out_file = Path(__file__).resolve().parent / "security_audit_report.json"
    with open(out_file, "w", encoding="utf-8") as out_fp:
        json.dump(results, out_fp, indent=2)

    print("===========================================================================")
    print("SENTINELX: STATIC CODE SECURITY & SQL INJECTION AUDIT")
    print("===========================================================================")
    print(f"[*] Python Source Files Scanned : {results['files_scanned']}")
    print(f"[*] Database Query Sites Checked: {results['queries_analyzed']}")
    print(f"[*] Parameterized Query Sites   : {results['parameterized_queries']}")
    print(f"[*] CWE-89 SQLi Vulnerabilities : {len(results['vulnerabilities_detected'])}")
    print(f"[*] CWE-798 Secret Findings     : {len(results['secret_findings'])}")
    print(f"[*] Overall Security Status     : {results['overall_status']}")
    print(f"[+] Audit Report written to: {out_file}")

    return results

if __name__ == "__main__":
    audit_codebase()
