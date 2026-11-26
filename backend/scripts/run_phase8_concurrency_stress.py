"""
SENTINELX: Phase 8 Concurrency Stress Test Harness
Adversarial Verification of Concurrency Remediation in AdaptiveDeceptionEngine.
Evaluates 2, 7, 25, and 50 concurrent sessions using synchronization barriers
to detect race conditions, strategy overwrites, event misattribution, and database lost writes.
"""

import sys
import os
import json
import time
import uuid
import threading
from typing import Dict, List, Any
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.database import get_db_connection, init_db
from app.services.deception_engine import deception_engine, SessionDeceptionState

RESULTS_DIR = backend_dir.parent / "experiments" / "results" / "phase8"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

STRATEGIES_POOL = [
    "tarpit_delay",
    "fake_vulnerability_injection",
    "breadcrumb_decoy_drop",
    "interactive_sandbox_reroute",
    "silent_packet_blackhole",
    "transparent_pass"
]

def run_concurrency_level(num_sessions: int, iterations: int = 5) -> Dict[str, Any]:
    print(f"\n[*] Running Concurrency Level: {num_sessions} Sessions ({iterations} Iterations)...")
    
    total_executions = 0
    overwrites_detected = 0
    database_mismatches = 0
    exceptions_caught = []
    level_start = time.perf_counter()

    for iter_idx in range(1, iterations + 1):
        barrier = threading.Barrier(num_sessions)
        threads = []
        session_specs = []
        thread_results = [None] * num_sessions

        # Prepare distinct session specs (including NAT shared-IP scenarios)
        for i in range(num_sessions):
            # Half of the sessions share a common NAT IP to rigorously test IP vs session_id isolation
            src_ip = "198.51.100.200" if (i % 2 == 0) else f"203.0.113.{10 + (i % 40)}"
            target_strategy = STRATEGIES_POOL[i % len(STRATEGIES_POOL)]
            sid = f"SES-P8-C{num_sessions}-IT{iter_idx}-T{i:03d}-{uuid.uuid4().hex[:6]}"
            
            spec = {
                "thread_index": i,
                "session_id": sid,
                "target_ip": src_ip,
                "strategy": target_strategy,
                "service": "SSH" if (i % 2 == 0) else "HTTP",
                "mitre": "T1110" if target_strategy == "tarpit_delay" else ("T1190" if target_strategy == "fake_vulnerability_injection" else "T1059.004")
            }
            session_specs.append(spec)

        def worker(spec_idx: int):
            spec = session_specs[spec_idx]
            try:
                # Synchronize all threads at barrier before firing simultaneous update
                barrier.wait(timeout=10.0)
                
                # Execute strategy adaptation for this session
                res = deception_engine.adapt_strategy(
                    new_strategy=spec["strategy"],
                    target_ip=spec["target_ip"],
                    session_id=spec["session_id"]
                )
                
                # Read back immediately
                readback_state = deception_engine.get_session_state(spec["session_id"])
                thread_results[spec_idx] = {
                    "spec": spec,
                    "adapt_res": res,
                    "readback_strategy": readback_state.current_strategy,
                    "readback_session_id": readback_state.session_id,
                    "readback_adaptations": readback_state.adaptations_count,
                    "error": None
                }
            except Exception as e:
                thread_results[spec_idx] = {
                    "spec": spec,
                    "error": str(e)
                }

        for i in range(num_sessions):
            t = threading.Thread(target=worker, args=(i,), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=15.0)

        # Audit results for this iteration
        conn = get_db_connection()
        cursor = conn.cursor()

        for idx, res in enumerate(thread_results):
            total_executions += 1
            if not res or res.get("error"):
                exceptions_caught.append({
                    "iteration": iter_idx,
                    "session_id": session_specs[idx]["session_id"],
                    "error": res["error"] if res else "Thread timed out"
                })
                continue

            expected_strategy = res["spec"]["strategy"]
            observed_strategy = res["readback_strategy"]

            # Check 1: In-Memory Isolation (Did another thread overwrite this session's strategy?)
            if observed_strategy != expected_strategy:
                overwrites_detected += 1

            # Check 2: Database Persistence Isolation
            sid = res["spec"]["session_id"]
            cursor.execute("SELECT new_strategy, target_ip FROM deception_history WHERE session_id = ? ORDER BY timestamp DESC LIMIT 1", (sid,))
            db_row = cursor.fetchone()
            if not db_row or db_row[0] != expected_strategy:
                database_mismatches += 1

        conn.close()

    duration_sec = time.perf_counter() - level_start
    success = (overwrites_detected == 0 and database_mismatches == 0 and len(exceptions_caught) == 0)

    print(f"  Level {num_sessions} Results:")
    print(f"    - Total Executions:     {total_executions}")
    print(f"    - Strategy Overwrites:  {overwrites_detected}")
    print(f"    - Database Mismatches:  {database_mismatches}")
    print(f"    - Unhandled Exceptions: {len(exceptions_caught)}")
    print(f"    - Elapsed Time:         {duration_sec:.2f}s")
    print(f"    - Verdict:              {'PASS (Zero Contamination)' if success else 'FAIL'}")

    return {
        "concurrency_level": num_sessions,
        "iterations": iterations,
        "total_executions": total_executions,
        "strategy_overwrites": overwrites_detected,
        "database_mismatches": database_mismatches,
        "unhandled_exceptions_count": len(exceptions_caught),
        "exceptions": exceptions_caught,
        "elapsed_seconds": round(duration_sec, 3),
        "status": "PASS" if success else "FAIL"
    }

def main():
    print("=" * 80)
    print("SENTINELX: PHASE 8 INDEPENDENT CONCURRENCY STRESS HARNESS")
    print("Evaluating 2, 7, 25, and 50 concurrent sessions with synchronization barriers...")
    print("=" * 80)

    init_db()
    deception_engine.reset_sessions_for_testing()

    test_levels = [
        {"sessions": 2, "iterations": 10},
        {"sessions": 7, "iterations": 10},
        {"sessions": 25, "iterations": 5},
        {"sessions": 50, "iterations": 3}
    ]

    all_level_results = []
    overall_pass = True

    for lvl in test_levels:
        res = run_concurrency_level(lvl["sessions"], lvl["iterations"])
        all_level_results.append(res)
        if res["status"] != "PASS":
            overall_pass = False

    output_payload = {
        "benchmark_name": "PHASE 8 CONCURRENCY STRESS HARNESS",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "levels_tested": all_level_results,
        "total_sessions_simulated": sum(r["total_executions"] for r in all_level_results),
        "total_strategy_overwrites": sum(r["strategy_overwrites"] for r in all_level_results),
        "total_database_mismatches": sum(r["database_mismatches"] for r in all_level_results),
        "total_exceptions": sum(r["unhandled_exceptions_count"] for r in all_level_results),
        "overall_concurrency_status": "PASS" if overall_pass else "FAIL",
        "acceptance_criteria_met": bool(overall_pass)
    }

    out_file = RESULTS_DIR / "concurrency_stress_test_phase8.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(output_payload, f, indent=2)

    print("\n" + "=" * 80)
    print(f"CONCURRENCY STRESS SUITE VERDICT: {'ALL LEVELS PASSED (ZERO CONTAMINATION)' if overall_pass else 'FAILED'}")
    print(f"Results saved to: {out_file}")
    print("=" * 80)

if __name__ == "__main__":
    main()
