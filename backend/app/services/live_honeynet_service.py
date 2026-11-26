import socket
import threading
import select
import time
import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from app.services.honeypot_collector import honeypot_collector
from app.services.deception_engine import deception_engine

class LiveHoneynetService:
    """
    Standalone Host-Level Multi-Protocol Socket Honeynet Sensor.
    Runs purely in Python user-space without Docker or kernel dependencies.
    Binds physical listening sockets on local ports (SSH: 2222, HTTP: 8088, FTP: 2121),
    handles real TCP connections, extracts raw adversarial payloads/headers, and
    pipes telemetry directly into the SentinelX collector & AI detection pipeline.
    """

    def __init__(self):
        self.is_running = False
        self.bind_host = "127.0.0.1"
        self.ssh_port = 2222
        self.http_port = 8088
        self.ftp_port = 2121

        self.server_sockets: Dict[str, socket.socket] = {}
        self.threads: List[threading.Thread] = []
        
        self.stats = {
            "ssh_connections": 0,
            "http_connections": 0,
            "ftp_connections": 0,
            "total_payloads_captured": 0,
            "started_at": None,
            "last_interaction": None,
            "active_sockets": []
        }

    def start(self, host: str = "127.0.0.1", ssh_port: int = 2222, http_port: int = 8088, ftp_port: int = 2121) -> Dict[str, Any]:
        """Binds and starts listening sockets for all decoy protocols in daemon threads."""
        if self.is_running:
            return self.get_status()

        self.bind_host = host
        self.ssh_port = ssh_port
        self.http_port = http_port
        self.ftp_port = ftp_port
        self.is_running = True
        self.stats["started_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        # Start SSH Decoy
        try:
            s_ssh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_ssh.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_ssh.bind((self.bind_host, self.ssh_port))
            s_ssh.listen(128)
            self.server_sockets["ssh"] = s_ssh
            t_ssh = threading.Thread(target=self._run_ssh_listener, args=(s_ssh,), daemon=True)
            t_ssh.start()
            self.threads.append(t_ssh)
            self.stats["active_sockets"].append(f"SSH:{self.ssh_port}")
        except Exception as e:
            print(f"[LiveHoneynet] Failed to bind SSH on {self.bind_host}:{self.ssh_port} - {e}")

        # Start HTTP Decoy
        try:
            s_http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_http.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_http.bind((self.bind_host, self.http_port))
            s_http.listen(128)
            self.server_sockets["http"] = s_http
            t_http = threading.Thread(target=self._run_http_listener, args=(s_http,), daemon=True)
            t_http.start()
            self.threads.append(t_http)
            self.stats["active_sockets"].append(f"HTTP:{self.http_port}")
        except Exception as e:
            print(f"[LiveHoneynet] Failed to bind HTTP on {self.bind_host}:{self.http_port} - {e}")

        # Start FTP Decoy
        try:
            s_ftp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_ftp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s_ftp.bind((self.bind_host, self.ftp_port))
            s_ftp.listen(128)
            self.server_sockets["ftp"] = s_ftp
            t_ftp = threading.Thread(target=self._run_ftp_listener, args=(s_ftp,), daemon=True)
            t_ftp.start()
            self.threads.append(t_ftp)
            self.stats["active_sockets"].append(f"FTP:{self.ftp_port}")
        except Exception as e:
            print(f"[LiveHoneynet] Failed to bind FTP on {self.bind_host}:{self.ftp_port} - {e}")

        return self.get_status()

    def stop(self) -> Dict[str, Any]:
        """Stops all running socket servers cleanly."""
        self.is_running = False
        for proto, sock in list(self.server_sockets.items()):
            try:
                sock.close()
            except Exception:
                pass
        self.server_sockets.clear()
        self.stats["active_sockets"].clear()
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_running": self.is_running,
            "bind_host": self.bind_host,
            "ports": {
                "ssh": self.ssh_port,
                "http": self.http_port,
                "ftp": self.ftp_port
            },
            "active_listeners": list(self.server_sockets.keys()),
            "statistics": self.stats
        }

    def inject_raw_probe(self, protocol: str, raw_payload: str, src_ip: str = "127.0.0.1", port: Optional[int] = None) -> Dict[str, Any]:
        """
        Direct protocol emulation & ingestion pipeline test harness.
        Used for in-process testing, sandboxed validation, or feeding external
        packet captures into the live honeynet engine.
        """
        proto = protocol.upper()
        session_id = f"SES-LIVE-{proto}-{uuid.uuid4().hex[:6].upper()}"
        self.stats["total_payloads_captured"] += 1
        self.stats["last_interaction"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        if proto == "SSH":
            self.stats["ssh_connections"] += 1
            port = port or self.ssh_port
            cmd_str = None
            if "SSH-" in raw_payload:
                event_type = f"SSH Client Version Exchange: {raw_payload}"
                mitre_id = "T1046"
            elif any(c in raw_payload.lower() for c in ["password", "root", "admin", "login", "user"]):
                event_type = f"SSH Credential Brute-Force: {raw_payload}"
                mitre_id = "T1110.001"
            elif any(cmd in raw_payload.lower() for cmd in ["id", "whoami", "uname", "cat", "wget", "curl", "bash"]):
                event_type = "Decoy Interactive Shell Command Execution"
                mitre_id = "T1059.004"
                cmd_str = raw_payload
            else:
                event_type = "SSH Protocol Probe"
                mitre_id = "T1046"

            event_dict = {
                "source_ip": src_ip,
                "targeted_honeypot": "Cowrie SSH Decoy (Live Socket Sensor)",
                "service": "SSH",
                "event_type": event_type,
                "session_id": session_id,
                "raw_payload": raw_payload,
                "command": cmd_str,
                "protocol": "TCP",
                "port": port,
                "mitre_technique": mitre_id,
                "collection_tier": "LIVE_SENSOR"
            }
            res = honeypot_collector.ingest_single_event(event_dict)
            session_state = deception_engine.get_session_state(session_id)
            strat = session_state.current_strategy
            if strat == "interactive_sandbox_reroute":
                resp_text = "Welcome to Ubuntu 22.04 LTS (sentinel-sandbox$)\r\n"
            elif strat == "tarpit_delay":
                resp_text = "SSH-2.0-OpenSSH_8.9p1 (Tarpit Delay Mode Active)\r\n"
            else:
                resp_text = "Protocol mismatch or authentication failure.\r\n"
            return {"response": resp_text, "ingestion": res, "event": event_dict, "strategy": strat}

        elif proto == "HTTP":
            self.stats["http_connections"] += 1
            port = port or self.http_port
            mitre_id = "T1190"
            event_type = "HTTP Probe"
            lines = raw_payload.split("\r\n")
            req_line = lines[0] if lines else "GET / HTTP/1.1"
            parts = req_line.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            p_lower = path.lower()
            if any(k in p_lower for k in ["union", "select", "1=1", "sleep(", "benchmark"]):
                mitre_id = "T1190"
                event_type = f"SQL Injection Exploit Probe on {path}"
            elif any(k in p_lower for k in ["../", "..\\", "/etc/passwd", "win.ini"]):
                mitre_id = "T1083"
                event_type = f"Path Traversal Probe on {path}"
            elif any(k in p_lower for k in [".env", "wp-config", "actuator", "config.json"]):
                mitre_id = "T1552.001"
                event_type = f"Credential / Config File Harvest Probe on {path}"
            elif any(k in p_lower for k in ["cmd=", "eval(", "system(", "shell", "phpmyadmin"]):
                mitre_id = "T1059.004"
                event_type = f"Web Shell / Code Injection Probe on {path}"

            event_dict = {
                "source_ip": src_ip,
                "targeted_honeypot": "Dionaea HTTP Decoy (Live Socket Sensor)",
                "service": "HTTP",
                "event_type": event_type,
                "session_id": session_id,
                "raw_payload": raw_payload[:2048],
                "protocol": "TCP",
                "port": port,
                "mitre_technique": mitre_id,
                "collection_tier": "LIVE_SENSOR"
            }
            res = honeypot_collector.ingest_single_event(event_dict)
            session_state = deception_engine.get_session_state(session_id)
            strat = session_state.current_strategy
            if strat == "fake_vulnerability_injection":
                resp_text = "HTTP/1.1 500 Internal Server Error\r\nServer: Apache/2.4.52 (Ubuntu-Vulnerable-Endpoint)\r\nX-Deception-Persona: fake_vulnerability_injection\r\n\r\nJNDI/SQL exception\n"
            elif strat == "breadcrumb_decoy_drop":
                resp_text = "HTTP/1.1 200 OK\r\nSet-Cookie: canary_auth_token=CANARY-AWS-PROD-01\r\nX-Deception-Persona: breadcrumb_decoy_drop\r\n\r\n"
            else:
                resp_text = "HTTP/1.1 404 Not Found\r\nServer: Apache/2.4.52\r\n\r\n"
            return {"response": resp_text, "ingestion": res, "event": event_dict, "strategy": strat}

        elif proto == "FTP":
            self.stats["ftp_connections"] += 1
            port = port or self.ftp_port
            event_dict = {
                "source_ip": src_ip,
                "targeted_honeypot": "OpenCanary FTP Decoy (Live Socket Sensor)",
                "service": "FTP",
                "event_type": f"FTP Command Probe: {raw_payload}",
                "session_id": session_id,
                "raw_payload": raw_payload,
                "protocol": "TCP",
                "port": port,
                "mitre_technique": "T1110.001" if "user" in raw_payload.lower() or "pass" in raw_payload.lower() else "T1046",
                "collection_tier": "LIVE_SENSOR"
            }
            res = honeypot_collector.ingest_single_event(event_dict)
            return {"response": "530 Login incorrect.\r\n", "ingestion": res, "event": event_dict}

    # -------------------------------------------------------------------------
    # SSH Protocol Listener & Emulation
    # -------------------------------------------------------------------------
    def _run_ssh_listener(self, server_sock: socket.socket):
        server_sock.settimeout(1.0)
        while self.is_running:
            try:
                conn, addr = server_sock.accept()
            except socket.timeout:
                continue
            except Exception:
                break

            client_thread = threading.Thread(target=self._handle_ssh_client, args=(conn, addr), daemon=True)
            client_thread.start()

    def _handle_ssh_client(self, conn: socket.socket, addr: tuple):
        self.stats["ssh_connections"] += 1
        src_ip, src_port = addr
        session_id = f"SES-LIVE-SSH-{uuid.uuid4().hex[:6].upper()}"
        conn.settimeout(5.0)

        try:
            # 1. Send OpenSSH protocol identification banner
            banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"
            conn.sendall(banner)

            # 2. Receive client identification / version / initial packet
            data = conn.recv(1024)
            if not data:
                conn.close()
                return

            raw_str = data.decode("utf-8", errors="replace").strip()
            self.stats["total_payloads_captured"] += 1
            self.stats["last_interaction"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            # Check if this is an automated scanner sending raw auth / commands or standard SSH handshake
            event_type = "SSH Protocol Handshake / Ingress Probe"
            mitre_id = "T1046"
            command_str = None

            if "SSH-" in raw_str:
                event_type = f"SSH Client Version Exchange: {raw_str}"
                mitre_id = "T1046"
            elif any(c in raw_str.lower() for c in ["password", "root", "admin", "login", "user"]):
                event_type = f"SSH Credential Brute-Force: {raw_str}"
                mitre_id = "T1110.001"
            elif any(cmd in raw_str.lower() for cmd in ["id", "whoami", "uname", "cat", "wget", "curl", "bash"]):
                event_type = "Decoy Interactive Shell Command Execution"
                mitre_id = "T1059.004"
                command_str = raw_str

            # Ingest to SentinelX Collector
            event_payload = {
                "source_ip": src_ip,
                "targeted_honeypot": "Cowrie SSH Decoy (Live Socket Sensor)",
                "service": "SSH",
                "event_type": event_type,
                "session_id": session_id,
                "raw_payload": raw_str,
                "command": command_str,
                "protocol": "TCP",
                "port": self.ssh_port,
                "mitre_technique": mitre_id,
                "collection_tier": "LIVE_SENSOR",
                "_internal_sensor_verified": True
            }
            honeypot_collector.ingest_single_event(event_payload)

            # Adaptive Deception Response based on session strategy
            session_state = deception_engine.get_session_state(session_id)
            strat = session_state.current_strategy

            if strat == "interactive_sandbox_reroute":
                conn.sendall(b"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\r\nLast login: Tue Nov 25 04:12:00 from 198.51.100.24\r\nsentinel-sandbox$ ")
            elif strat == "breadcrumb_decoy_drop":
                conn.sendall(b"Welcome to SentinelX Cloud Sandbox\r\nexport AWS_ACCESS_KEY_ID=AKIA_CANARY_DEC_KEY_99\r\nsentinel-sandbox$ ")
            elif strat == "tarpit_delay":
                time.sleep(0.5)  # Physical socket latency injection
                conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 (Tarpit Delay Mode Active)\r\nProtocol mismatch or authentication failure.\r\n")
            else:
                time.sleep(0.1)
                conn.sendall(b"Protocol mismatch or authentication failure.\r\n")

        except Exception as e:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # HTTP Protocol Listener & Emulation
    # -------------------------------------------------------------------------
    def _run_http_listener(self, server_sock: socket.socket):
        server_sock.settimeout(1.0)
        while self.is_running:
            try:
                conn, addr = server_sock.accept()
            except socket.timeout:
                continue
            except Exception:
                break

            client_thread = threading.Thread(target=self._handle_http_client, args=(conn, addr), daemon=True)
            client_thread.start()

    def _handle_http_client(self, conn: socket.socket, addr: tuple):
        self.stats["http_connections"] += 1
        src_ip, src_port = addr
        session_id = f"SES-LIVE-HTTP-{uuid.uuid4().hex[:6].upper()}"
        conn.settimeout(5.0)

        try:
            data = conn.recv(4096)
            if not data:
                conn.close()
                return

            raw_req = data.decode("utf-8", errors="replace")
            self.stats["total_payloads_captured"] += 1
            self.stats["last_interaction"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            lines = raw_req.split("\r\n")
            request_line = lines[0] if lines else "GET / HTTP/1.1"
            parts = request_line.split(" ")
            method = parts[0] if len(parts) > 0 else "GET"
            path = parts[1] if len(parts) > 1 else "/"

            # Classify attack type based on path & body
            mitre_id = "T1046" # Discovery / Reconnaissance
            event_type = f"HTTP {method} Probe ({path})"
            
            p_lower = path.lower()
            if any(k in p_lower for k in ["union", "select", "1=1", "sleep(", "benchmark"]):
                mitre_id = "T1190"
                event_type = f"SQL Injection Exploit Probe on {path}"
            elif any(k in p_lower for k in ["../", "..\\", "/etc/passwd", "win.ini"]):
                mitre_id = "T1083"
                event_type = f"Path Traversal Probe on {path}"
            elif any(k in p_lower for k in [".env", "wp-config", "actuator", "config.json"]):
                mitre_id = "T1552.001"
                event_type = f"Credential / Config File Harvest Probe on {path}"
            elif any(k in p_lower for k in ["cmd=", "eval(", "system(", "shell", "phpmyadmin"]):
                mitre_id = "T1059.004"
                event_type = f"Web Shell / Code Injection Probe on {path}"

            # Ingest to SentinelX Collector
            event_payload = {
                "source_ip": src_ip,
                "targeted_honeypot": "Dionaea HTTP Decoy (Live Socket Sensor)",
                "service": "HTTP",
                "event_type": event_type,
                "session_id": session_id,
                "raw_payload": raw_req[:2048], # store up to 2KB
                "protocol": "TCP",
                "port": self.http_port,
                "mitre_technique": mitre_id,
                "collection_tier": "LIVE_SENSOR",
                "_internal_sensor_verified": True
            }
            honeypot_collector.ingest_single_event(event_payload)

            # Adaptive Deception Response based on session strategy
            session_state = deception_engine.get_session_state(session_id)
            strat = session_state.current_strategy

            if strat == "fake_vulnerability_injection":
                body = (
                    "<html><head><title>500 Internal Server Error</title></head><body>\n"
                    "<h1>Internal Server Error - Application Exception</h1>\n"
                    f"<pre>org.apache.logging.log4j.core.lookup.JndiLookupException: Error resolving JNDI resource\n"
                    f"SQLSyntaxErrorException: You have an error in your SQL syntax near '{path}'</pre>\n"
                    "<hr><address>Apache/2.4.52 (Ubuntu-Vulnerable-Endpoint) Server at 127.0.0.1 Port 8088</address>\n"
                    "</body></html>\n"
                )
                response = (
                    "HTTP/1.1 500 Internal Server Error\r\n"
                    "Date: " + datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT") + "\r\n"
                    "Server: Apache/2.4.52 (Ubuntu-Vulnerable-Endpoint)\r\n"
                    "X-Deception-Persona: fake_vulnerability_injection\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n" + body
                )
            elif strat == "breadcrumb_decoy_drop":
                body = "<html><body><!-- Sentinel Decoy Config: DB_URL=postgres://canary_fin:P@ss99@10.0.0.45:5432/corp --></body></html>\n"
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Set-Cookie: canary_auth_token=CANARY-AWS-PROD-01; Path=/; HttpOnly\r\n"
                    "X-Deception-Persona: breadcrumb_decoy_drop\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n" + body
                )
            elif strat == "tarpit_delay":
                time.sleep(1.0)  # Physical socket latency injection
                body = "<html><body><h1>429 Too Many Requests</h1><p>Rate limit exceeded.</p></body></html>\n"
                response = (
                    "HTTP/1.1 429 Too Many Requests\r\n"
                    "X-Deception-Persona: tarpit_delay\r\n"
                    "Content-Type: text/html\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n" + body
                )
            else:
                body = (
                    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                    "<html><head><title>404 Not Found</title></head><body>\n"
                    "<h1>Not Found</h1>\n"
                    f"<p>The requested URL {path} was not found on this server.</p>\n"
                    "<hr><address>Apache/2.4.52 (Ubuntu) Server at 127.0.0.1 Port 8088</address>\n"
                    "</body></html>\n"
                )
                response = (
                    "HTTP/1.1 404 Not Found\r\n"
                    "Date: " + datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT") + "\r\n"
                    "Server: Apache/2.4.52 (Ubuntu)\r\n"
                    "Content-Type: text/html; charset=iso-8859-1\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n" + body
                )
            conn.sendall(response.encode("utf-8"))

        except Exception as e:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # FTP Protocol Listener & Emulation
    # -------------------------------------------------------------------------
    def _run_ftp_listener(self, server_sock: socket.socket):
        server_sock.settimeout(1.0)
        while self.is_running:
            try:
                conn, addr = server_sock.accept()
            except socket.timeout:
                continue
            except Exception:
                break

            client_thread = threading.Thread(target=self._handle_ftp_client, args=(conn, addr), daemon=True)
            client_thread.start()

    def _handle_ftp_client(self, conn: socket.socket, addr: tuple):
        self.stats["ftp_connections"] += 1
        src_ip, src_port = addr
        session_id = f"SES-LIVE-FTP-{uuid.uuid4().hex[:6].upper()}"
        conn.settimeout(5.0)

        try:
            # 1. Send ProFTPD banner
            conn.sendall(b"220 ProFTPD 1.3.5 Server (SentinelX Corporate Decoy Gateway) [127.0.0.1]\r\n")

            # 2. Receive commands
            data = conn.recv(1024)
            if not data:
                conn.close()
                return

            raw_str = data.decode("utf-8", errors="replace").strip()
            self.stats["total_payloads_captured"] += 1
            self.stats["last_interaction"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            event_type = f"FTP Command Probe: {raw_str}"
            mitre_id = "T1110.001" if "user" in raw_str.lower() or "pass" in raw_str.lower() else "T1046"

            event_payload = {
                "source_ip": src_ip,
                "targeted_honeypot": "OpenCanary FTP Decoy (Live Socket Sensor)",
                "service": "FTP",
                "event_type": event_type,
                "session_id": session_id,
                "raw_payload": raw_str,
                "protocol": "TCP",
                "port": self.ftp_port,
                "mitre_technique": mitre_id,
                "collection_tier": "LIVE_SENSOR",
                "_internal_sensor_verified": True
            }
            honeypot_collector.ingest_single_event(event_payload)

            # Adaptive Deception Response based on session strategy
            session_state = deception_engine.get_session_state(session_id)
            strat = session_state.current_strategy

            if strat == "interactive_sandbox_reroute":
                conn.sendall(b"230-Welcome to SentinelX Decoy FTP Sandbox.\r\n230 User logged in, proceed.\r\n")
            elif strat == "breadcrumb_decoy_drop":
                conn.sendall(b"230-Decoy Backup Server. Backup archive at /backups/db_backup_2026.sql.gz\r\n230 User logged in.\r\n")
            elif strat == "tarpit_delay":
                time.sleep(0.5)
                conn.sendall(b"421 Service temporarily delayed. Rate limiting active.\r\n")
            else:
                conn.sendall(b"530 Login incorrect. Access denied.\r\n")

        except Exception as e:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

live_honeynet = LiveHoneynetService()
