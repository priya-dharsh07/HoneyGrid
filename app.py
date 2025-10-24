import os
import time
import socket
import threading
import io
import json
from datetime import datetime
from flask import Flask, render_template, jsonify, send_file, abort
from flask_socketio import SocketIO
from docx import Document
from docx.shared import Pt, Inches
import matplotlib.pyplot as plt
import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)
EVENTS_FILE = os.path.join(LOG_DIR, "events.jsonl")   
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

GROUP_WINDOW_SECS = 5  

app = Flask(__name__, template_folder="templates")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

_file_lock = threading.Lock()

def ensure_file():
    if not os.path.exists(EVENTS_FILE):
        open(EVENTS_FILE, "w", encoding="utf-8").close()

def read_all_events():
    ensure_file()
    rows = []
    with open(EVENTS_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows

def next_id():
    ensure_file()
    try:
        with open(EVENTS_FILE, "r", encoding="utf-8") as f:
            last = None
            for line in f:
                if line.strip():
                    last = json.loads(line)
            if last and last.get("id"):
                return int(last["id"]) + 1
    except Exception:
        pass
    return 1

def write_event(event, replace_last=False):
    with _file_lock:
        ensure_file()
        if replace_last:
            lines = []
            with open(EVENTS_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        j = json.loads(line)
                    except:
                        continue
                    lines.append(j)
            if lines and lines[-1].get("id") == event.get("id"):
                lines[-1] = event
                with open(EVENTS_FILE, "w", encoding="utf-8") as fw:
                    for j in lines:
                        fw.write(json.dumps(j, ensure_ascii=False) + "\n")
                return
        with open(EVENTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

def geo_lookup(ip):
    if ip.startswith("127.") or ip == "localhost" or ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
        return {"city": "", "country": ""}
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        j = r.json()
        if j.get("status") == "success":
            return {"city": j.get("city", "") or "", "country": j.get("country", "") or ""}
    except Exception:
        pass
    return {"city": "", "country": ""}

def classify_action(payload, path, method):
    t = (payload or "").lower()
    p = (path or "").lower()
    if any(k in t or k in p for k in ("sqlmap","union select","or 1=1","select ","information_schema")):
        return "SQL Injection"
    if any(k in t or k in p for k in ("nmap","masscan","scan","sweep")):
        return "Scan"
    if any(k in t for k in ("password","passwd","brute","login","auth","hydra")):
        return "Auth Attempt"
    if any(k in t for k in ("wget","curl","upload","phpinfo","eval(")):
        return "File upload or execution"
    if "/admin" in p or "phpmyadmin" in p or "/wp-admin" in p:
        return "Recon"
    if method and method.upper() in ("POST","PUT","PATCH"):
        return "Data Submission"
    return "Unknown"

def payload_summary(payload):
    if not payload:
        return ""
    l = len(payload)
    if l > 200:
        return f"{payload[:200].replace('\\n',' ')}... (total {l} chars)"
    return payload.replace("\n", " ")

def generate_docx(event):
    doc = Document()
    style = doc.styles['Normal']
    style.font.name = 'Calibri'
    style.font.size = Pt(11)

    doc.add_heading(f"HoneyGrid Attack Report — ID {event.get('id')}", level=1)
    doc.add_paragraph(f"Generated: {datetime.utcnow().isoformat()}Z")
    doc.add_paragraph(f"Summary: {event.get('notes','') or 'Captured session summary.'}")

    table = doc.add_table(rows=1, cols=2)
    hdr = table.rows[0].cells
    hdr[0].text = "Field"
    hdr[1].text = "Value"

    def add(k, v):
        if v is None or str(v).strip() == "":
            return
        row = table.add_row().cells
        row[0].text = k
        row[1].text = str(v)

    add("Event ID", event.get("id"))
    add("Timestamp (UTC)", event.get("ts_iso"))
    add("Source IP", event.get("source_ip"))
    add("Source Port", event.get("source_port"))
    add("Destination IP", event.get("dest_ip"))
    add("Destination Port", event.get("dest_port"))
    add("Protocol", event.get("protocol"))
    add("Requests in session", len(event.get("requests", [])))
    add("Total Bytes (recv)", event.get("recv_bytes"))
    add("Attack Action", event.get("action"))
    add("Notes", event.get("notes", ""))

    doc.add_page_break()
    doc.add_heading("Requests (chronological)", level=2)

    for i, req in enumerate(event.get("requests", []), start=1):
        doc.add_heading(f"Request #{i}", level=3)
        doc.add_paragraph(f"Time: {req.get('ts_iso')}")
        doc.add_paragraph(f"HTTP Method: {req.get('http_method') or ''}")
        doc.add_paragraph(f"URI/Resource: {req.get('uri') or ''}")
        doc.add_paragraph(f"HTTP Status: {req.get('http_status') or ''}")
        doc.add_paragraph(f"User-Agent: {req.get('user_agent') or ''}")
        doc.add_paragraph(f"Payload Summary: {req.get('payload_summary') or ''}")
        doc.add_paragraph("Raw (first 400 chars):")
        doc.add_paragraph(req.get("raw","")[:400])


    out_path = os.path.join(REPORTS_DIR, f"report_{event.get('id')}.docx")
    doc.save(out_path)
    return out_path

def new_base_event(eid, src_ip, src_port, dest_ip, dest_port, protocol, initial_request):
    return {
        "id": eid,
        "ts": time.time(),
        "ts_iso": datetime.utcnow().isoformat() + "Z",
        "source_ip": src_ip,
        "source_port": src_port,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "protocol": protocol,
        "city": initial_request.get("city",""),
        "country": initial_request.get("country",""),
        "requests": [initial_request],
        "recv_bytes": initial_request.get("recv_bytes", 0),
        "action": classify_action(initial_request.get("payload",""), initial_request.get("uri",""), initial_request.get("http_method","")),
        "notes": "",
    }

def find_recent_event(src_ip, src_port, dest_port):
    rows = read_all_events()
    if not rows:
        return None
    last = rows[-1]  
    if (last.get("source_ip") == src_ip and int(last.get("source_port", -1)) == int(src_port)
        and int(last.get("dest_port", -1)) == int(dest_port)):
        if time.time() - float(last.get("ts", 0)) <= GROUP_WINDOW_SECS:
            return last
    return None

def emit_event(ev, replaced=False):
    socketio.emit("new_event" if not replaced else "update_event", ev)

def http_honeypot(host="0.0.0.0", port=8001):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)
    print(f"[http] listening on {host}:{port}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_http_conn, args=(conn, addr, port), daemon=True).start()

def handle_http_conn(conn, addr, listen_port):
    try:
        conn.settimeout(2.0)
        raw = b""
        try:
            raw = conn.recv(8192)
        except socket.timeout:
            pass
        text = raw.decode(errors="ignore")
        lines = text.splitlines()
        first_line = lines[0] if lines else ""
        method = None
        path = None
        if first_line and " " in first_line:
            parts = first_line.split(" ")
            method = parts[0]
            path = parts[1] if len(parts) > 1 else ""
        user_agent = ""
        for ln in lines:
            if ln.lower().startswith("user-agent:"):
                user_agent = ln.split(":",1)[1].strip()
                break

        src_ip, src_port = addr[0], addr[1]
        dest_ip = conn.getsockname()[0]
        geo = geo_lookup(src_ip)
        payload = text or ""
        req = {
            "ts": time.time(),
            "ts_iso": datetime.utcnow().isoformat() + "Z",
            "http_method": method,
            "uri": path,
            "http_status": 200,
            "user_agent": user_agent,
            "payload": payload,
            "payload_summary": payload_summary(payload),
            "raw": (text[:1000] if text else ""),
            "recv_bytes": len(raw),
            "city": geo.get("city",""),
            "country": geo.get("country","")
        }

        recent = find_recent_event(src_ip, src_port, listen_port)
        if recent:
            recent_id = recent.get("id")
            recent["requests"].append(req)
            recent["recv_bytes"] = int(recent.get("recv_bytes", 0)) + req["recv_bytes"]
            recent["ts"] = time.time()
            recent["ts_iso"] = datetime.utcnow().isoformat() + "Z"
            recent["action"] = classify_action(" ".join([r.get("payload","") for r in recent["requests"]]), path or "", method)
            recent["notes"] = recent.get("notes","")
            write_event(recent, replace_last=True)
            emit_event(recent, replaced=True)
        else:
            eid = next_id()
            base = new_base_event(eid, src_ip, src_port, dest_ip, listen_port, "HTTP", req)
            write_event(base, replace_last=False)
            emit_event(base, replaced=False)

        try:
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
            conn.sendall(resp.encode())
        except:
            pass
    except Exception:
        pass
    finally:
        try: conn.close()
        except: pass

def ssh_honeypot(host="0.0.0.0", port=2222):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)
    print(f"[ssh] listening on {host}:{port}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_ssh_conn, args=(conn, addr, port), daemon=True).start()

def handle_ssh_conn(conn, addr, listen_port):
    try:
        banner = b"SSH-2.0-OpenSSH_Fake\r\n"
        try: conn.sendall(banner)
        except: pass
        conn.settimeout(2.0)
        data = b""
        try:
            data = conn.recv(4096)
        except socket.timeout:
            pass
        text = data.decode(errors="ignore")
        src_ip, src_port = addr[0], addr[1]
        dest_ip = conn.getsockname()[0]
        geo = geo_lookup(src_ip)
        req = {
            "ts": time.time(),
            "ts_iso": datetime.utcnow().isoformat() + "Z",
            "http_method": None,
            "uri": None,
            "http_status": None,
            "user_agent": "",
            "payload": text,
            "payload_summary": payload_summary(text),
            "raw": (text[:1000] if text else ""),
            "recv_bytes": len(data),
            "city": geo.get("city",""),
            "country": geo.get("country","")
        }

        recent = find_recent_event(src_ip, src_port, listen_port)
        if recent:
            recent["requests"].append(req)
            recent["recv_bytes"] = int(recent.get("recv_bytes", 0)) + req["recv_bytes"]
            recent["ts"] = time.time()
            recent["ts_iso"] = datetime.utcnow().isoformat() + "Z"
            recent["action"] = classify_action(" ".join([r.get("payload","") for r in recent["requests"]]), "", "SSH")
            write_event(recent, replace_last=True)
            emit_event(recent, replaced=True)
        else:
            eid = next_id()
            base = new_base_event(eid, src_ip, src_port, dest_ip, listen_port, "SSH", req)
            write_event(base, replace_last=False)
            emit_event(base, replaced=False)

        try: conn.sendall(b"Login incorrect\r\n")
        except: pass
    except Exception:
        pass
    finally:
        try: conn.close()
        except: pass

def tcp_honeypot(host="0.0.0.0", port=9001):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)
    print(f"[tcp] listening on {host}:{port}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_tcp_conn, args=(conn, addr, port), daemon=True).start()

def handle_tcp_conn(conn, addr, listen_port):
    try:
        conn.settimeout(2.0)
        data = b""
        try:
            data = conn.recv(4096)
        except socket.timeout:
            pass
        text = data.decode(errors="ignore")
        src_ip, src_port = addr[0], addr[1]
        dest_ip = conn.getsockname()[0]
        geo = geo_lookup(src_ip)
        req = {
            "ts": time.time(),
            "ts_iso": datetime.utcnow().isoformat() + "Z",
            "http_method": None,
            "uri": None,
            "http_status": None,
            "user_agent": "",
            "payload": text,
            "payload_summary": payload_summary(text),
            "raw": (text[:1000] if text else ""),
            "recv_bytes": len(data),
            "city": geo.get("city",""),
            "country": geo.get("country","")
        }

        recent = find_recent_event(src_ip, src_port, listen_port)
        if recent:
            recent["requests"].append(req)
            recent["recv_bytes"] = int(recent.get("recv_bytes", 0)) + req["recv_bytes"]
            recent["ts"] = time.time()
            recent["ts_iso"] = datetime.utcnow().isoformat() + "Z"
            recent["action"] = classify_action(" ".join([r.get("payload","") for r in recent["requests"]]), "", "TCP")
            write_event(recent, replace_last=True)
            emit_event(recent, replaced=True)
        else:
            eid = next_id()
            base = new_base_event(eid, src_ip, src_port, dest_ip, listen_port, "TCP", req)
            write_event(base, replace_last=False)
            emit_event(base, replaced=False)

        try: conn.sendall(b"OK\r\n")
        except: pass
    except Exception:
        pass
    finally:
        try: conn.close()
        except: pass

@app.route("/")
def index():
    return render_template("dashboard.html")

@app.route("/events")
def events_api():
    rows = read_all_events()
    out = rows[-200:]  
    return jsonify(out)

@app.route("/report/<int:event_id>")
def report_route(event_id):
    rows = read_all_events()
    found = [r for r in rows if int(r.get("id", -1)) == event_id]
    if not found:
        abort(404, "Event not found")
    ev = found[0]
    path = generate_docx(ev)
    return send_file(path, as_attachment=True)

@app.route("/logs/raw")
def raw():
    ensure_file()
    return send_file(EVENTS_FILE, as_attachment=True)

if __name__ == "__main__":
    ensure_file()
    threading.Thread(target=http_honeypot, daemon=True).start()
    threading.Thread(target=ssh_honeypot, daemon=True).start()
    threading.Thread(target=tcp_honeypot, daemon=True).start()
    print("HoneyGrid running — open http://localhost:5000")
    socketio.run(app, host="0.0.0.0", port=5000)
