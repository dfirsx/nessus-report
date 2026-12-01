"""Nessus Report — aplikasi mandiri: koneksi Nessus, upload .nessus, ringkasan VA."""
from __future__ import annotations

import json
import re
import os
import sqlite3
import tempfile
from contextlib import asynccontextmanager

from fastapi import (BackgroundTasks, FastAPI, File, Form, HTTPException,
                     Request, UploadFile)
from fastapi.responses import (HTMLResponse, JSONResponse, RedirectResponse,
                               FileResponse, Response)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, classify, rulebook as rb
from .config import MAX_UPLOAD_BYTES, SESSION_HOURS, STATIC_DIR
from .crypto import decrypt_key, encrypt_key
from .db import connect, init_db, row_to_dict, rows_to_dicts
from .docx_report import render_docx
from .nessus_client import NessusClient, NessusError, test_connection
from .nessus_file import NessusFileError, parse_nessus
from .summary import (build_summary, consolidate_findings, _targets_of,
                      render_html, render_team_report)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    auth.seed_users()
    classify.seed_rules()
    try:
        rb.seed_rulebook()
    except FileNotFoundError as exc:
        print(f"[startup] rulebook belum tersedia: {exc}")
    yield


app = FastAPI(title="Nessus Report v7 (Workflow UI)", version="7.0", lifespan=lifespan)


PUBLIC_PATHS = {"/login", "/api/login", "/api/health"}
PUBLIC_SUFFIXES = (".css", ".js", ".ico", ".png", ".svg", ".woff", ".woff2")


@app.middleware("http")
async def session_auth(request: Request, call_next):
    """Seluruh UI/API butuh session, kecuali halaman login & aset statis."""
    user = auth.user_from_token(request.cookies.get(auth.COOKIE_NAME))
    request.state.user = user
    path = request.url.path
    public = (path in PUBLIC_PATHS
              or any(path.endswith(s) for s in PUBLIC_SUFFIXES))
    if user or public:
        return await call_next(request)
    if path.startswith("/api/"):
        return JSONResponse({"detail": "Silakan login dulu."}, status_code=401)
    return RedirectResponse("/login", status_code=303)


def require_user(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(401, "Silakan login dulu.")
    return user


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user.get("role") != "admin":
        raise HTTPException(403, "Hanya admin yang bisa melakukan ini.")
    return user


# ---------------- login & sesi ----------------
class LoginIn(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def login(body: LoginIn):
    user = auth.authenticate(body.username, body.password)
    if not user:
        raise HTTPException(401, "Username atau password salah.")
    token = auth.create_session(user["id"])
    response = JSONResponse({"user": user})
    response.set_cookie(auth.COOKIE_NAME, token, httponly=True, samesite="lax",
                        max_age=SESSION_HOURS * 3600)
    return response


@app.post("/api/logout")
def logout(request: Request):
    auth.delete_session(request.cookies.get(auth.COOKIE_NAME))
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth.COOKIE_NAME)
    return response


@app.get("/api/me")
def me(request: Request):
    return {"user": require_user(request)}


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return FileResponse(STATIC_DIR / "login.html")


# ---------------- helpers ----------------
def _server_or_404(server_id: int) -> dict:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Koneksi Nessus tidak ditemukan")
    return row_to_dict(row)


def _client(server: dict) -> NessusClient:
    try:
        password = decrypt_key(server["password_enc"])
    except Exception:
        raise HTTPException(400, "Gagal mendekripsi kredensial — SECRET_KEY berubah. "
                                 "Hapus lalu tambahkan ulang koneksi ini.") from None
    return NessusClient(server["base_url"], server["username"], password, timeout=60)



WEB_METHOD_RE = re.compile(r"Using the (GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE) HTTP method", re.I)
WEB_REQUEST_RE = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(\S+)", re.I | re.M)
WEB_URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def _derive_web_data(detail: dict) -> dict:
    """Ambil metode, URL, dan payload dari plugin_output Nessus."""
    text = " ".join(str(o.get("plugin_output") or "") for o in (detail.get("outputs") or []))
    m = WEB_METHOD_RE.search(text) or WEB_REQUEST_RE.search(text)
    method = m.group(1).upper() if m else "GET"

    urls = []
    for raw in WEB_URL_RE.findall(text):
        u = raw.rstrip(".,;:)]}")
        if u and u not in urls:
            urls.append(u)

    payload = ""
    pm = re.search(r"(/[^\s\[]+)\s*\[([^\]]+)\]", text)
    if pm:
        payload = f"{method} {pm.group(1)}  |  body: {pm.group(2)}"
    else:
        qm = re.search(r"(/[^\s?]+\?[^\s]+)", text)
        if qm:
            payload = qm.group(1)

    if not urls:
        host = (detail.get("hosts") or [""])[0]
        port = str((detail.get("ports") or [""])[0] or "")
        if host:
            path = pm.group(1) if pm else "/"
            scheme = "https" if port in ("443", "8443") else "http"
            suffix = "" if port in ("", "80", "443") else f":{port}"
            urls = [f"{scheme}://{host}{suffix}{path}"]

    affected = ""
    if urls:
        shown = urls[:3]
        affected = "\n".join(shown)
        if len(urls) > len(shown):
            affected += f" (dan {len(urls) - len(shown)} URL lain)"

    return {"http_method": method, "affected_url": affected,
            "payload": payload if method != "GET" else ""}


def apply_web_extra(fields: dict, src: dict) -> dict:
    """Tampilkan URL untuk GET, URL + payload untuk metode lain (web saja)."""
    if str(src.get("category") or "").lower() != "web":
        return fields
    method = str(src.get("http_method") or "").strip().upper()
    extra = {}
    if src.get("affected_url"):
        extra["affected_url"] = {"label": "URL terdampak", "value": str(src["affected_url"])}
    if method != "GET" and src.get("payload"):
        extra["payload"] = {"label": "Payload", "value": str(src["payload"])}
    if not extra:
        return fields
    merged = {}
    for k, v in fields.items():
        if k == "affected_assets":
            merged.update(extra)
        merged[k] = v
    return merged


def _enrich_web_findings(findings: list[dict], server_id=None, scan_ids=None) -> None:
    """Isi method/URL/payload untuk temuan web dari plugin_output Nessus."""
    web = [f for f in findings if str(f.get("category") or "").lower() == "web"]
    if not web:
        return
    ids = [int(s) for s in (scan_ids or []) if str(s).isdigit()]
    if not server_id:
        conn = connect()
        row = conn.execute("SELECT id FROM servers ORDER BY id LIMIT 1").fetchone()
        conn.close()
        server_id = row[0] if row else None
    if not server_id:
        return

    client = _client(_server_or_404(server_id))
    cache = {}
    try:
        client.login()
        # Fallback: bila UI tidak mengirim scan_ids (cache lama / API mentah),
        # cari plugin-output pada scan yang tersedia di server tersebut.
        if not ids:
            try:
                ids = [int(s["scan_id"]) for s in (client.scans() or [])
                       if str(s.get("scan_id") or "").isdigit()][:12]
            except NessusError:
                ids = []
        if not ids:
            return
        for finding in web:
            if finding.get("http_method") or finding.get("affected_url") or finding.get("payload"):
                continue
            pid = str(finding.get("plugin_id") or "")
            if not pid.isdigit():
                continue
            for sid in ids:
                key = (sid, int(pid))
                if key not in cache:
                    try:
                        cache[key] = client.plugin_output(sid, int(pid))
                    except NessusError:
                        cache[key] = None
                detail = cache[key]
                if detail and (detail.get("outputs") or detail.get("hosts")):
                    finding.update(_derive_web_data(detail))
                    break
    except NessusError:
        pass
    finally:
        try:
            client.logout()
        except Exception:
            pass

def _enrich_version_findings(findings: list[dict], server_id=None, scan_ids=None) -> None:
    """Ambil plugin_output dari Nessus untuk temuan versi usang yang belum punya.

    Report custom yang disimpan hanya menyimpan ringkasan finding, bukan output
    plugin. Tanpa output ini konsolidasi tidak bisa membaca Installed version.
    """
    targets = [f for f in findings
               if re.search(r"\b(apache|php|openssl)\b", str(f.get("plugin_name") or ""), re.I)
               and "installed version" not in str(f.get("output") or "").lower()]
    if not targets:
        return
    ids = [int(x) for x in (scan_ids or []) if str(x).isdigit()]
    if not server_id:
        conn = connect()
        row = conn.execute("SELECT id FROM servers ORDER BY id LIMIT 1").fetchone()
        conn.close()
        server_id = row[0] if row else None
    if not server_id:
        return
    client = _client(_server_or_404(server_id))
    cache = {}
    try:
        client.login()
        if not ids:
            try:
                ids = [int(x["scan_id"]) for x in (client.scans() or [])
                       if str(x.get("scan_id") or "").isdigit()][:12]
            except NessusError:
                ids = []
        for finding in targets:
            pid = str(finding.get("plugin_id") or "")
            if not pid.isdigit():
                continue
            for sid in ids:
                key = (sid, int(pid))
                if key not in cache:
                    try:
                        cache[key] = client.plugin_output(sid, int(pid))
                    except NessusError:
                        cache[key] = None
                detail = cache[key]
                if not detail or not detail.get("outputs"):
                    continue
                text = "\n".join(str(o.get("plugin_output") or "") for o in detail["outputs"])
                if text.strip():
                    finding["output"] = text
                    if detail.get("hosts") and not finding.get("hosts"):
                        finding["hosts"] = detail["hosts"]
                    if detail.get("ports") and not finding.get("ports"):
                        finding["ports"] = detail["ports"]
                    break
    except NessusError:
        pass
    finally:
        try:
            client.logout()
        except Exception:
            pass


def _upload_or_404(upload_id: int) -> dict:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM uploads WHERE id=?", (upload_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Upload tidak ditemukan")
    return row_to_dict(row)


def _upload_findings(upload_id: int, include_unmatched: bool = True) -> list[dict]:
    conn = connect()
    try:
        sql = """SELECT f.*, r.finding_name_id, r.severity AS severity_rulebook,
                        r.cvss_v4_score, r.recommendation_id, r.owasp_category, r."references"
                 FROM findings f LEFT JOIN rulebook_findings r
                   ON r.finding_name_en=f.finding_name_en
                 WHERE f.upload_id=?"""
        if not include_unmatched:
            sql += " AND f.matched=1"
        sql += " ORDER BY f.severity DESC, f.host_count DESC, f.plugin_name"
        return rows_to_dicts(conn.execute(sql, (upload_id,)).fetchall())
    finally:
        conn.close()


def _detail_from_row(d: dict) -> dict:
    if d.get("_consolidated"):
        return {"plugin": {k: d.get(k) for k in ("plugin_id", "plugin_name", "severity")},
                "fields": _consolidated_fields(d), "match": {}}
    hit = rb.match_plugin(d.get("plugin_name") or "")
    ports = json.loads(d.get("ports_json") or "[]")
    hosts = json.loads(d.get("hosts_json") or "[]")
    fields = rb.copy_fields(hit, software=hit.get("software_name") or d.get("plugin_name") or "",
                            ports=ports, hosts=hosts)
    output = d.get("output") or ""
    if fields:
        fields["affected_assets"] = {
            "label": "Host / Port terdampak",
            "value": rb.format_assets(hosts, ports, rb.url_from_output(output)),
        }
    fields = _reconcile_severity(d, fields)
    return {
        "plugin": {k: d.get(k) for k in ("plugin_id", "plugin_name", "plugin_family", "severity",
                                         "host_count", "synopsis", "description", "solution",
                                         "risk_factor", "cvss", "cve", "see_also", "output")},
        "match": {k: hit.get(k) for k in ("plugin_name", "finding_name_en", "software_name", "confidence")},
        "fields": fields,
    }


# ---------------- multi-scan helpers (v2) ----------------
class MultiScanIn(BaseModel):
    scan_ids: list[int] = []
    report_name: str = ""


class MultiUploadIn(BaseModel):
    ids: list[int] = []
    report_name: str = ""


class ReportSaveIn(BaseModel):
    name: str = ""
    source: str = "upload"
    server_id: int | None = None
    ids: list[int] = []
    scan_ids: list[int] = []
    meta: dict | None = None
    findings: list[dict] = []


class CustomReportIn(BaseModel):
    name: str = ""
    meta: dict | None = None
    findings: list[dict] = []
    server_id: int | None = None
    scan_ids: list[int] = []


def _report_name(name: str, fallback: str) -> str:
    return (name or "").strip()[:200] or fallback


def _parse_report_payload(payload: str) -> tuple[list[int], str]:
    """Terima payload lama (array ids) maupun baru ({ids, name})."""
    try:
        data = json.loads(payload)
    except (ValueError, TypeError):
        raise HTTPException(400, "Payload tidak valid.") from None
    if isinstance(data, dict):
        ids = data.get("ids") or data.get("scan_ids") or []
        name = data.get("name") or data.get("report_name") or ""
    elif isinstance(data, list):
        ids, name = data, ""
    else:
        raise HTTPException(400, "Payload tidak valid.") from None
    try:
        return [int(i) for i in ids], str(name)
    except (ValueError, TypeError):
        raise HTTPException(400, "Daftar ID tidak valid.") from None


def _combine_meta(items: list[dict], name: str) -> dict:
    """Gabungkan metadata beberapa scan/upload jadi satu metadata ringkasan."""
    targets, policies, scanned = [], [], []
    hosts = 0
    host_names = set()
    for m in items:
        for h in (m.get("hosts") or []):
            host_name = (h.get("hostname") or str(h.get("host_id") or "")).strip()
            if host_name:
                host_names.add(host_name)
        value = (m.get("targets") or "").strip()
        if value and value not in targets:
            targets.append(value)
        value = (m.get("policy") or "").strip()
        if value and value not in policies:
            policies.append(value)
        value = (m.get("scanned_at") or "").strip()
        if value and value not in scanned:
            scanned.append(value)
        hosts += int(m.get("host_count") or 0)
    return {
        "name": name,
        "host_count": len(host_names) if host_names else hosts,
        "targets": ", ".join(targets),
        "policy": ", ".join(policies),
        "scanned_at": ", ".join(scanned),
        "host_names": sorted(host_names),
    }


SEV_KEYS = ("Critical", "High", "Medium", "Low", "Info")
SEV_LABELS_BY_ID = ("Info", "Low", "Medium", "High", "Critical")
SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
SEV_NAME_TO_ID = {k.lower(): v for v, k in enumerate(("Info", "Low", "Medium", "High", "Critical"))}


def _nessus_severity(value) -> str:
    """Label severity dari data Nessus (sumber angka pada ringkasan)."""
    if isinstance(value, str):
        key = value.strip().lower()
        if key in SEV_NAME_TO_ID:
            return SEV_LABELS_BY_ID[SEV_NAME_TO_ID[key]]
        return value or "Info"
    try:
        sev = int(value or 0)
    except (TypeError, ValueError):
        return "Info"
    return SEV_LABELS_BY_ID[sev] if 0 <= sev < len(SEV_LABELS_BY_ID) else "Info"


def _reconcile_severity(finding: dict, fields: dict) -> dict:
    """Samakan severity di detail dengan ringkasan.

    Ringkasan & lampiran memakai severity Nessus, sedangkan field rulebook
    memakai severity hasil pemetaan. Tampilkan keduanya dengan jelas agar tidak
    terlihat seperti kontradiksi.
    """
    rulebook_sev = str((fields.get("severity") or {}).get("value") or "").strip()
    nessus_sev = _nessus_severity(finding.get("severity"))
    out = {}
    for key, value in fields.items():
        if key == "severity":
            out["severity"] = {"label": "Severity", "value": rulebook_sev or nessus_sev}
            continue
        out[key] = value
    if "severity" not in out:
        out["severity"] = {"label": "Severity", "value": rulebook_sev or nessus_sev}
    return out


def _severity_host_names(scan_data: dict) -> dict:
    """Nama host unik per severity, diambil dari ringkasan host milik Nessus."""
    sets = {k: set() for k in SEV_KEYS}
    for h in (scan_data.get("hosts") or []):
        host = (h.get("hostname") or str(h.get("host_id") or "")).strip()
        if not host:
            continue
        for key in SEV_KEYS:
            if int(h.get(key.lower()) or 0) > 0:
                sets[key].add(host)
    return sets


def _severity_hosts(scan_data: dict) -> dict:
    return {key: len(value) for key, value in _severity_host_names(scan_data).items()}


def _enrich_top_hosts(server_id: int, summary: dict, findings: list[dict],
                      default_scan_id: int | None = None) -> dict:
    """Ganti jumlah instance dengan jumlah host unik pada temuan prioritas."""
    owner = {}
    for f in findings:
        owner.setdefault(str(f.get("plugin_id")), f)
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        for top in summary["top_findings"][:10]:
            pid = str(top.get("plugin_id") or "")
            if not pid.isdigit():
                continue
            scan_id = owner.get(pid, {}).get("_scan_id") or default_scan_id
            if not scan_id:
                continue
            try:
                detail = client.plugin_output(scan_id, int(pid))
            except NessusError:
                continue
            hosts = sorted({str(h).strip() for h in (detail.get("hosts") or []) if str(h).strip()})
            if hosts:
                top["hosts"] = hosts
                top["host_count"] = len(hosts)
    except NessusError:
        pass
    finally:
        try:
            client.logout()
        except Exception:
            pass
    return summary


def _map_findings(findings: list[dict]) -> None:
    """Tambahkan hasil pencocokan rulebook ke tiap finding (in-place)."""
    mapped = rb.map_many([f.get("plugin_name") or "" for f in findings])
    for f in findings:
        hit = mapped.get(f.get("plugin_name") or "", {})
        f["matched"] = 1 if hit.get("confidence") != "none" else 0
        f["finding_name_en"] = hit.get("finding_name_en", "")
        f["finding_name_id"] = hit.get("finding_name_id", "")


def _live_multi_data(server_id: int, scan_ids: list[int]):
    """Ambil finding dari beberapa scan dengan satu kali login."""
    ids = list(dict.fromkeys(int(i) for i in scan_ids if int(i) > 0))
    if not ids:
        raise HTTPException(400, "Pilih minimal satu scan.")
    client = _client(_server_or_404(server_id))
    findings, metas, counts = [], [], {}
    sev_hosts_sets = {key: set() for key in SEV_KEYS}
    try:
        client.login()
        for sid in ids:
            data = client.scan_findings(sid)
            metas.append(data["scan"])
            counts[sid] = len(data["findings"])
            for key, names in _severity_host_names(data["scan"]).items():
                sev_hosts_sets[key].update(names)
            for f in data["findings"]:
                f["_scan_id"] = sid
            findings.extend(data["findings"])
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        try:
            client.logout()
        except Exception:
            pass
    _map_findings(findings)
    sev_hosts = {key: len(value) for key, value in sev_hosts_sets.items()}
    return ids, metas, counts, findings, sev_hosts


def _attach_sources(summary: dict, sources: list[dict]) -> dict:
    summary["sources"] = sources
    return summary


def _live_multi_report_data(server_id: int, ids: list[int], name: str):
    """Buat (ids, summary, details) dari beberapa scan untuk laporan/penyimpanan."""
    ids, metas, counts, findings, sev_hosts = _live_multi_data(server_id, ids)
    label = _report_name(name, f"Ringkasan gabungan · {len(ids)} scan")
    meta = _combine_meta(metas, label)
    summary = build_summary(meta, findings, source="live-multi", severity_hosts=sev_hosts)
    _enrich_top_hosts(server_id, summary, findings)
    summary["report_name"] = label
    _attach_sources(summary, [{
        "scan_id": m.get("scan_id"), "name": m.get("name"), "status": m.get("status"),
        "host_count": m.get("host_count"), "findings": counts.get(m.get("scan_id"), 0),
    } for m in metas])

    owner = {str(f.get("plugin_id")): f for f in findings}
    client = _client(_server_or_404(server_id))
    details = []
    try:
        client.login()
        for top in summary["top_findings"][:10]:
            pid = str(top.get("plugin_id") or "")
            if not pid.isdigit():
                continue
            scan_id = owner.get(pid, {}).get("_scan_id")
            if not scan_id:
                continue
            try:
                detail = client.plugin_output(scan_id, int(pid))
            except NessusError:
                continue
            hit = rb.match_plugin(detail.get("plugin_name") or "")
            fields = rb.copy_fields(hit,
                                    software=hit.get("software_name") or detail.get("plugin_name") or "",
                                    ports=detail.get("ports") or [], hosts=detail.get("hosts") or [])
            fields = _reconcile_severity(detail, fields)
            details.append({"plugin": detail, "fields": fields, "match": hit})
    except NessusError:
        pass
    finally:
        try:
            client.logout()
        except Exception:
            pass
    return ids, summary, details


def _upload_multi_report_data(ids: list[int], name: str):
    """Buat (ids, summary, details) dari beberapa upload untuk laporan/penyimpanan."""
    ids = list(dict.fromkeys(int(i) for i in ids if int(i) > 0))
    if not ids:
        raise HTTPException(400, "Pilih minimal satu upload.")
    metas, findings = [], []
    for uid in ids:
        metas.append(_upload_or_404(uid))
        findings.extend(_upload_findings(uid))
    label = _report_name(name, f"Ringkasan gabungan · {len(ids)} upload")
    meta = _combine_meta(metas, label)
    summary = build_summary(meta, findings, source="upload-multi")
    summary["report_name"] = label
    _attach_sources(summary, [{
        "upload_id": m.get("id"), "name": m.get("name") or m.get("filename"),
        "host_count": m.get("host_count"), "findings": m.get("finding_count"),
    } for m in metas])
    return ids, summary, [_detail_from_row(f) for f in findings]


# ---------------- v3: laporan terpisah infra / web ----------------
def _live_details(server_id: int, summary: dict, findings: list[dict],
                  default_scan_id: int | None = None) -> list[dict]:
    """Detail plugin untuk temuan prioritas + koreksi host unik."""
    owner = {}
    for f in findings:
        owner.setdefault(str(f.get("plugin_id")), f)
    details = []
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        for top in summary["top_findings"][:10]:
            pid = str(top.get("plugin_id") or "")
            if not pid.isdigit():
                continue
            scan_id = owner.get(pid, {}).get("_scan_id") or default_scan_id
            if not scan_id:
                continue
            try:
                detail = client.plugin_output(scan_id, int(pid))
            except NessusError:
                continue
            hosts = sorted({str(h).strip() for h in (detail.get("hosts") or []) if str(h).strip()})
            if hosts:
                top["hosts"] = hosts
                top["host_count"] = len(hosts)
            hit = rb.match_plugin(detail.get("plugin_name") or "")
            fields = rb.copy_fields(hit,
                                    software=hit.get("software_name") or detail.get("plugin_name") or "",
                                    ports=detail.get("ports") or [], hosts=detail.get("hosts") or [])
            if str(summary.get("source") or "").endswith("-web"):
                detail.update(_derive_web_data(detail))
                detail["category"] = "web"
            fields = _reconcile_severity(detail, apply_web_extra(fields, detail))
            details.append({"plugin": detail, "fields": fields, "match": hit})
    except NessusError:
        pass
    finally:
        try:
            client.logout()
        except Exception:
            pass
    return details


def _other_findings(findings: list[dict], top_ids: set) -> list[dict]:
    """Temuan di luar top 10, disiapkan untuk daftar yang bisa ditampilkan."""
    rows = []
    for f in findings:
        pid = str(f.get("plugin_id") or "")
        if pid in top_ids:
            continue
        sev = int(f.get("severity") or 0)
        label = SEV_LABELS_BY_ID[sev] if 0 <= sev < len(SEV_LABELS_BY_ID) else "Info"
        hosts = f.get("hosts") or f.get("hosts_json") or []
        if isinstance(hosts, str):
            try:
                hosts = json.loads(hosts)
            except (ValueError, TypeError):
                hosts = []
        hosts = sorted({str(h).strip() for h in (hosts or []) if str(h).strip()})
        rows.append({
            "plugin_id": pid,
            "plugin_name": f.get("plugin_name") or "",
            "severity": label,
            "host_count": len(hosts) if hosts else int(f.get("host_count") or 0),
            "finding_name_en": f.get("finding_name_en") or "",
            "category": f.get("_category", "infra"),
        })
    rows.sort(key=lambda r: (-SEV_RANK.get(r["severity"], 0), -r["host_count"], r["plugin_name"]))
    return rows


def _rulebook_severity(finding: dict) -> str:
    """Ambil severity dari rulebook berdasarkan nama temuan rulebook."""
    name = str(finding.get("finding_name_en") or "").strip()
    if not name:
        return ""
    conn = connect()
    try:
        row = conn.execute(
            "SELECT severity FROM rulebook_findings WHERE finding_name_en=?", (name,)
        ).fetchone()
    finally:
        conn.close()
    return str(row[0]).strip() if row and row[0] else ""


def _consolidated_fields(finding: dict) -> dict:
    """Field tampilan untuk temuan hasil konsolidasi versi usang (tanpa daftar CVE)."""
    sev_names = ["Info", "Low", "Medium", "High", "Critical"]
    try:
        sev_label = sev_names[int(finding.get("severity") or 0)]
    except (ValueError, IndexError):
        sev_label = "Info"
    sev_label = _rulebook_severity(finding) or sev_label
    hosts = finding.get("hosts") or finding.get("hosts_json") or []
    if isinstance(hosts, str):
        try:
            hosts = json.loads(hosts)
        except (ValueError, TypeError):
            hosts = []
    ports = finding.get("ports") or finding.get("ports_json") or []
    if isinstance(ports, str):
        try:
            ports = json.loads(ports)
        except (ValueError, TypeError):
            ports = []
    assets = "Host: %s\nPort: %s" % (
        ", ".join(str(h) for h in hosts) or "-",
        ", ".join(str(p) for p in ports) or "-")
    fields = {
        "severity": {"label": "Severity", "value": sev_label},
        "cvss": {"label": "CVSS (tertinggi)", "value": finding.get("cvss_v4_score") or "-"},
        "installed": {"label": "Versi terpasang", "value": finding.get("_installed") or "-"},
        "recommended": {"label": "Versi minimum direkomendasikan", "value": finding.get("_fixed") or "-"},
        "description": {"label": "Deskripsi", "value": finding.get("description") or "-"},
        "recommendation": {"label": "Rekomendasi", "value": finding.get("solution") or "-"},
        "affected_assets": {"label": "Host / Port terdampak", "value": assets},
    }
    if finding.get("_consolidation_warning"):
        fields["warning"] = {"label": "Peringatan", "value": finding["_consolidation_warning"]}
    return fields


def _brief_detail(finding: dict) -> dict:
    """Detail sederhana untuk temuan buatan/user (tanpa plugin output Nessus)."""
    if finding.get("_consolidated"):
        return {"plugin": {"plugin_id": finding.get("plugin_id", ""),
                           "plugin_name": finding.get("plugin_name", ""),
                           "severity": finding.get("severity", "")},
                "fields": _consolidated_fields(finding), "match": {}}
    hit = rb.match_plugin(finding.get("plugin_name") or "")
    hosts = finding.get("hosts") or finding.get("hosts_json") or []
    if isinstance(hosts, str):
        try:
            hosts = json.loads(hosts)
        except (ValueError, TypeError):
            hosts = []
    ports = finding.get("ports") or finding.get("ports_json") or []
    if isinstance(ports, str):
        try:
            ports = json.loads(ports)
        except (ValueError, TypeError):
            ports = []
    ports = [str(x).strip() for x in (ports or []) if str(x).strip()]
    fields = rb.copy_fields(hit, software=finding.get("finding_name_en") or finding.get("plugin_name") or "",
                            ports=ports, hosts=hosts)
    if not hosts:
        count = int(finding.get("host_count") or 0)
        if count > 0:
            fields["affected_assets"] = {
                "label": "Host / IP terdampak",
                "value": f"Jumlah: {count} host (nama host tidak tercatat pada data scan)",
            }
    fields = _reconcile_severity(finding, fields)
    fields = apply_web_extra(fields, finding)
    return {"plugin": {"plugin_id": finding.get("plugin_id", ""),
                       "plugin_name": finding.get("plugin_name", ""),
                       "severity": finding.get("severity", "")},
            "fields": fields, "match": hit}


def _build_split(meta: dict, findings: list[dict], source: str, sources: list[dict],
                 server_id: int | None = None, default_scan_id: int | None = None,
                 custom_details: bool = False):
    """Buat ringkasan & detail terpisah untuk tim Infra dan Web Developer."""
    consolidated, consolidation_meta = consolidate_findings(findings)
    grouped = classify.classify_findings(consolidated)
    fallback = int(meta.get("host_count") or 0)
    infra = build_summary(meta, grouped["infra"], source=source + "-infra",
                          severity_hosts=classify.severity_hosts_for(grouped["infra"], fallback))
    web = build_summary(meta, grouped["web"], source=source + "-web",
                        severity_hosts=classify.severity_hosts_for(grouped["web"], fallback))
    infra["team"] = classify.CATEGORIES["infra"]["team"]
    web["team"] = classify.CATEGORIES["web"]["team"]
    for summary, group in ((infra, grouped["infra"]), (web, grouped["web"])):
        top_ids = {str(t.get("plugin_id") or "") for t in summary["top_findings"]}
        summary["other_findings"] = _other_findings(group, top_ids)
    if server_id:
        details_infra = _live_details(server_id, infra, grouped["infra"], default_scan_id)
        details_web = _live_details(server_id, web, grouped["web"], default_scan_id)
    elif custom_details:
        details_infra = [_brief_detail(f) for f in grouped["infra"]]
        details_web = [_brief_detail(f) for f in grouped["web"]]
    else:
        details_infra = [_detail_from_row(f) for f in grouped["infra"]]
        details_web = [_detail_from_row(f) for f in grouped["web"]]
    scope_hosts = sorted({str(h).strip() for h in (meta.get("host_names") or [])
                          if str(h).strip()}) or _targets_of(meta)
    target_hosts = _targets_of(meta)
    split = {
        "report_name": meta.get("name", ""),
        "source": source,
        "generated_at": infra["generated_at"],
        "infra": infra,
        "web": web,
        "counts": grouped["counts"],
        "sources": sources,
        "consolidation": consolidation_meta["stats"],
        "cve_appendix": consolidation_meta["cve_appendix"],
        "scope_targets": len(target_hosts),
        "scope_hosts": scope_hosts,
        "target_hosts": target_hosts,
    }
    return split, details_infra, details_web


def _live_split_data(server_id: int, ids: list[int], name: str, default_scan_id=None):
    ids, metas, counts, findings, _sev = _live_multi_data(server_id, ids)
    label = _report_name(name, f"Ringkasan gabungan · {len(ids)} scan")
    meta = _combine_meta(metas, label)
    sources = [{
        "scan_id": m.get("scan_id"), "name": m.get("name"), "status": m.get("status"),
        "host_count": m.get("host_count"), "findings": counts.get(m.get("scan_id"), 0),
    } for m in metas]
    split, di, dw = _build_split(meta, findings, "live-multi", sources,
                                 server_id=server_id, default_scan_id=default_scan_id)
    return ids, label, split, di, dw


def _upload_split_data(ids: list[int], name: str):
    ids = list(dict.fromkeys(int(i) for i in ids if int(i) > 0))
    if not ids:
        raise HTTPException(400, "Pilih minimal satu upload.")
    metas, findings = [], []
    for uid in ids:
        metas.append(_upload_or_404(uid))
        findings.extend(_upload_findings(uid))
    label = _report_name(name, f"Ringkasan gabungan · {len(ids)} upload")
    meta = _combine_meta(metas, label)
    sources = [{
        "upload_id": m.get("id"), "name": m.get("name") or m.get("filename"),
        "host_count": m.get("host_count"), "findings": m.get("finding_count"),
    } for m in metas]
    split, di, dw = _build_split(meta, findings, "upload-multi", sources)
    return ids, label, split, di, dw


# ---------------- health & rulebook ----------------
@app.get("/api/health")
def health():
    return {
        "ok": True,
        "rulebook": rb.stats(),
        "servers": connect().execute("SELECT COUNT(*) FROM servers").fetchone()[0],
        "uploads": connect().execute("SELECT COUNT(*) FROM uploads").fetchone()[0],
    }


@app.get("/api/rulebook")
def rulebook_info():
    return rb.stats()


@app.post("/api/rulebook/reload")
def rulebook_reload(request: Request):
    require_admin(request)
    try:
        return rb.seed_rulebook(force=True)
    except FileNotFoundError as exc:
        raise HTTPException(400, str(exc)) from None


# ---------------- Nessus API connection ----------------
class ServerIn(BaseModel):
    name: str = ""
    base_url: str
    username: str
    password: str


@app.get("/api/servers")
def list_servers():
    conn = connect()
    try:
        return {"servers": [{k: v for k, v in row_to_dict(r).items() if k != "password_enc"}
                            for r in conn.execute("SELECT * FROM servers ORDER BY id DESC").fetchall()]}
    finally:
        conn.close()


@app.post("/api/servers", status_code=201)
def add_server(body: ServerIn, request: Request):
    require_admin(request)
    try:
        info = test_connection(body.base_url, body.username, body.password)
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    name = body.name.strip() or body.base_url.rstrip("/").split("//")[-1]
    conn = connect()
    try:
        existing = conn.execute("SELECT id FROM servers WHERE base_url=? AND username=?",
                                (body.base_url.strip().rstrip("/"), body.username)).fetchone()
        if existing:
            conn.execute("UPDATE servers SET name=?, password_enc=?, last_ok_at=?, last_error='' WHERE id=?",
                         (name, encrypt_key(body.password), _now(), existing["id"]))
            server_id = existing["id"]
        else:
            cur = conn.execute(
                "INSERT INTO servers (name,base_url,username,password_enc,last_ok_at) VALUES (?,?,?,?,?)",
                (name, body.base_url.strip().rstrip("/"), body.username, encrypt_key(body.password), _now()))
            server_id = cur.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
    finally:
        conn.close()
    return {"server": {k: v for k, v in row_to_dict(row).items() if k != "password_enc"},
            "nessus": info.get("server", {})}


@app.post("/api/servers/{server_id}/test")
def test_server(server_id: int):
    server = _server_or_404(server_id)
    client = _client(server)
    conn = connect()
    try:
        token = client.login()
        props = client.properties()
        conn.execute("UPDATE servers SET last_ok_at=?, last_error='' WHERE id=?", (_now(), server_id))
        conn.commit()
        return {"ok": True, "token_received": bool(token),
                "version": props.get("nessus_version") or props.get("server_version") or "",
                "hostname": props.get("hostname", "")}
    except NessusError as exc:
        conn.execute("UPDATE servers SET last_error=? WHERE id=?", (str(exc)[:300], server_id))
        conn.commit()
        raise HTTPException(502, str(exc)) from None
    finally:
        try:
            client.logout()
        except Exception:
            pass
        conn.close()


@app.delete("/api/servers/{server_id}")
def delete_server(server_id: int, request: Request):
    require_admin(request)
    _server_or_404(server_id)
    conn = connect()
    try:
        conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/servers/{server_id}/scans")
def list_scans(server_id: int):
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        scans = client.scans()
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        client.logout()
    return {"scans": scans, "total": len(scans)}


@app.get("/api/servers/{server_id}/overview")
def server_overview(server_id: int):
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        props = client.properties()
        scans = client.scans()
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        client.logout()
    return {"server": {"type": props.get("nessus_type", ""),
                       "version": props.get("server_version", ""),
                       "plugin_set": props.get("loaded_plugin_set", "")},
            "scans": scans, "total": len(scans)}


@app.get("/api/servers/{server_id}/diagnose")
def diagnose(server_id: int):
    """Cek apakah API tulis tersedia, tanpa membuat scan nyata."""
    client = _client(_server_or_404(server_id))
    result = {"read": False, "write_scan": False, "detail": ""}
    try:
        client.login()
        try:
            result["policies"] = len(client._request("GET", "/policies").get("policies") or [])
            result["read"] = True
        except NessusError as exc:
            result["detail"] = f"baca policy gagal: {exc}"
        try:
            client._request("POST", "/scans", {"uuid": "ad629e16-03b6-8c1d-cef6-ef8c9dd3c658d24bd260ef5f9e66",
                                               "settings": {"name": ""}})
            result["write_scan"] = True
        except NessusError as exc:
            result["detail"] = str(exc)
    finally:
        try:
            client.logout()
        except Exception:
            pass
    return result


@app.get("/api/servers/{server_id}/scans/{scan_id}/findings")
def live_findings(server_id: int, scan_id: int):
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        data = client.scan_findings(scan_id)
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        client.logout()
    mapped = rb.map_many([f["plugin_name"] for f in data["findings"]])
    for f in data["findings"]:
        hit = mapped.get(f["plugin_name"], {"confidence": "none"})
        f["matched"] = 1 if hit.get("confidence") != "none" else 0
        f["finding_name_en"] = hit.get("finding_name_en", "")
        f["finding_name_id"] = hit.get("finding_name_id", "")
        f["cvss_v4_score"] = hit.get("cvss_v4_score", 0)
    clf = classify.Classifier()
    for f in data["findings"]:
        f["category"] = clf.classify(f)
    return data


@app.get("/api/servers/{server_id}/scans/{scan_id}/findings/{plugin_id}")
def live_finding_detail(server_id: int, scan_id: int, plugin_id: int):
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        detail = client.plugin_output(scan_id, plugin_id)
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        client.logout()
    hit = rb.match_plugin(detail.get("plugin_name") or "")
    fields = rb.copy_fields(hit, software=hit.get("software_name") or detail.get("plugin_name") or "",
                            ports=detail.get("ports") or [], hosts=detail.get("hosts") or [])
    outputs = " ".join(str(o.get("plugin_output") or "") for o in (detail.get("outputs") or []))
    if fields:
        fields["affected_assets"] = {"label": "Host / Port terdampak",
                                     "value": rb.format_assets(detail.get("hosts") or [],
                                                               detail.get("ports") or [],
                                                               rb.url_from_output(outputs))}
    return {"plugin": detail,
            "match": {k: hit.get(k) for k in ("plugin_name", "finding_name_en", "software_name", "confidence")},
            "fields": fields}


def _live_data(server_id: int, scan_id: int) -> dict:
    client = _client(_server_or_404(server_id))
    try:
        client.login()
        data = client.scan_findings(scan_id)
    except NessusError as exc:
        raise HTTPException(502, str(exc)) from None
    finally:
        client.logout()
    mapped = rb.map_many([f["plugin_name"] for f in data["findings"]])
    for f in data["findings"]:
        hit = mapped.get(f["plugin_name"], {})
        f["matched"] = 1 if hit.get("confidence") != "none" else 0
        f["finding_name_en"] = hit.get("finding_name_en", "")
        f["finding_name_id"] = hit.get("finding_name_id", "")
    data["severity_hosts"] = _severity_hosts(data["scan"])
    return data


@app.get("/api/servers/{server_id}/scans/{scan_id}/summary")
def live_summary(server_id: int, scan_id: int):
    _, _, split, _, _ = _live_split_data(server_id, [scan_id], "", default_scan_id=scan_id)
    return split


@app.get("/api/servers/{server_id}/scans/{scan_id}/report", response_class=HTMLResponse)
def live_report(server_id: int, scan_id: int):
    _, _, split, di, dw = _live_split_data(server_id, [scan_id], "", default_scan_id=scan_id)
    return HTMLResponse(render_team_report(split, di, dw))


@app.post("/api/servers/{server_id}/scans/summary")
def live_summary_multi(server_id: int, body: MultiScanIn):
    """Ringkasan gabungan (Infra + Web) dari beberapa scan."""
    _, _, split, _, _ = _live_split_data(server_id, body.scan_ids, body.report_name)
    return split


@app.post("/api/servers/{server_id}/scans/report", response_class=HTMLResponse)
def live_report_multi(server_id: int, payload: str = Form(...)):
    """Laporan HTML dua bagian dari beberapa scan."""
    ids, name = _parse_report_payload(payload)
    _, _, split, di, dw = _live_split_data(server_id, ids, name)
    return HTMLResponse(render_team_report(split, di, dw))


# ---------------- Upload .nessus ----------------
@app.post("/api/uploads", status_code=201)
async def upload_nessus(file: UploadFile = File(...)):
    if not (file.filename or "").lower().endswith((".nessus", ".xml")):
        raise HTTPException(400, "Pilih file .nessus atau .xml hasil ekspor Nessus.")
    blob = await file.read()
    if len(blob) > MAX_UPLOAD_BYTES:
        raise HTTPException(400, "File terlalu besar (maks 80 MB).")
    try:
        parsed = parse_nessus(blob)
    except NessusFileError as exc:
        raise HTTPException(400, str(exc)) from None

    names = [f["plugin_name"] for f in parsed["findings"]]
    hits = rb.map_many(names)
    matched = sum(1 for n in names if hits.get(n, {}).get("confidence") != "none")
    conn = connect()
    try:
        cur = conn.execute(
            """INSERT INTO uploads (filename,size,name,targets,host_count,finding_count,
                                    matched_count,policy,scanned_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            ((file.filename or "upload.nessus")[:180], len(blob), parsed["name"][:200],
             parsed["targets"], parsed["host_count"], len(parsed["findings"]), matched,
             parsed["policy"][:200], parsed["scanned_at"][:80]))
        upload_id = cur.lastrowid
        for f in parsed["findings"]:
            hit = hits.get(f["plugin_name"], {})
            conn.execute(
                """INSERT INTO findings (upload_id,plugin_id,plugin_name,plugin_family,severity,
                       host_count,matched,finding_name_en,hosts_json,ports_json,synopsis,description,
                       solution,risk_factor,cvss,cve,see_also,output)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (upload_id, f["plugin_id"], f["plugin_name"], f["plugin_family"], f["severity"],
                 f["host_count"], 0 if hit.get("confidence") == "none" else 1,
                 hit.get("finding_name_en", ""), json.dumps(f["hosts"]), json.dumps(f["ports"]),
                 f["synopsis"][:4000], f["description"][:8000], f["solution"][:6000],
                 f["risk_factor"], f["cvss"], f["cve"], f["see_also"][:2000], f["output"][:8000]))
        conn.commit()
    finally:
        conn.close()
    return {"id": upload_id, "name": parsed["name"], "hosts": parsed["host_count"],
            "findings": len(parsed["findings"]), "matched": matched,
            "policy": parsed["policy"], "targets": parsed["targets"]}


@app.get("/api/uploads")
def list_uploads():
    conn = connect()
    try:
        return rows_to_dicts(conn.execute("SELECT * FROM uploads ORDER BY id DESC LIMIT 100").fetchall())
    finally:
        conn.close()


@app.get("/api/uploads/{upload_id}/findings")
def upload_findings(upload_id: int, matched: int = 1):
    _upload_or_404(upload_id)
    rows = _upload_findings(upload_id, include_unmatched=not bool(matched))
    clf = classify.Classifier()
    result = []
    for r in rows:
        item = {k: v for k, v in r.items() if not k.endswith("_json") and k not in
                ("synopsis", "description", "solution", "output", "recommendation_id", "references",
                 "owasp_category", "cvss_v4_score", "severity_rulebook")}
        item["category"] = clf.classify(r)
        result.append(item)
    return result


@app.get("/api/uploads/{upload_id}/findings/{row_id}")
def upload_finding_detail(upload_id: int, row_id: int):
    _upload_or_404(upload_id)
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM findings WHERE id=? AND upload_id=?",
                           (row_id, upload_id)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Finding tidak ditemukan")
    return _detail_from_row(row_to_dict(row))


@app.delete("/api/uploads/{upload_id}")
def delete_upload(upload_id: int):
    _upload_or_404(upload_id)
    conn = connect()
    try:
        conn.execute("DELETE FROM findings WHERE upload_id=?", (upload_id,))
        conn.execute("DELETE FROM uploads WHERE id=?", (upload_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/uploads/{upload_id}/summary")
def upload_summary(upload_id: int):
    _, _, split, _, _ = _upload_split_data([upload_id], "")
    return JSONResponse(split)


@app.get("/api/uploads/{upload_id}/report", response_class=HTMLResponse)
def upload_report(upload_id: int):
    _, _, split, di, dw = _upload_split_data([upload_id], "")
    return HTMLResponse(render_team_report(split, di, dw))


@app.post("/api/uploads/summary")
def upload_summary_multi(body: MultiUploadIn):
    """Ringkasan gabungan (Infra + Web) dari beberapa upload .nessus."""
    _, _, split, _, _ = _upload_split_data(body.ids, body.report_name)
    return JSONResponse(split)


@app.post("/api/uploads/report", response_class=HTMLResponse)
def upload_report_multi(payload: str = Form(...)):
    """Laporan HTML dua bagian dari beberapa upload .nessus."""
    ids, name = _parse_report_payload(payload)
    _, _, split, di, dw = _upload_split_data(ids, name)
    return HTMLResponse(render_team_report(split, di, dw))


# ---------------- Report dari daftar temuan yang diedit user ----------------
def _custom_split(body: CustomReportIn):
    meta = dict(body.meta or {})
    label = (body.name or "").strip() or "Ringkasan custom"
    meta["name"] = label
    findings = [dict(f) for f in body.findings]
    for finding in findings:
        severity = finding.get("severity")
        if isinstance(severity, str):
            finding["severity"] = SEV_NAME_TO_ID.get(severity.strip().lower(), 0)
        # Tabel ringkasan dan detail memakai severity yang sama. Bila rulebook
        # memberikan severity kurasi, pakai itu (termasuk override per plugin).
        hit = rb.match_plugin(finding.get("plugin_name") or "")
        rule_sev = str(hit.get("severity") or "").strip().lower()
        if hit.get("confidence") != "none" and rule_sev in SEV_NAME_TO_ID:
            finding["severity"] = SEV_NAME_TO_ID[rule_sev]
    _enrich_web_findings(findings, getattr(body, "server_id", None), getattr(body, "scan_ids", None))
    _enrich_version_findings(findings, getattr(body, "server_id", None), getattr(body, "scan_ids", None))
    if not findings:
        raise HTTPException(400, "Tidak ada temuan untuk dibuat laporan.")
    split, di, dw = _build_split(meta, findings, "custom", [], custom_details=True)
    ids = [f.get("plugin_id") for f in findings if f.get("plugin_id")]
    return ids, label, split, di, dw


@app.post("/api/reports/preview")
def custom_preview(body: CustomReportIn, request: Request):
    require_user(request)
    _, _, split, _, _ = _custom_split(body)
    return split


@app.post("/api/reports/html", response_class=HTMLResponse)
def custom_html(body: CustomReportIn, request: Request):
    require_user(request)
    _, _, split, di, dw = _custom_split(body)
    return HTMLResponse(render_team_report(split, di, dw))


@app.post("/api/reports/html-form", response_class=HTMLResponse)
def custom_html_form(payload: str = Form(...)):
    """Versi form untuk dibuka di tab baru lewat <form target=_blank>."""
    try:
        data = json.loads(payload)
    except (ValueError, TypeError):
        raise HTTPException(400, "Payload tidak valid.") from None
    _, _, split, di, dw = _custom_split(CustomReportIn(**data))
    return HTMLResponse(render_team_report(split, di, dw))


def _docx_response(content: bytes, name: str) -> Response:
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in (name or ""))
    safe = safe.strip("._")[:120] or "laporan"
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": 'attachment; filename="%s.docx"' % safe},
    )


@app.post("/api/reports/docx")
def custom_docx(body: CustomReportIn, request: Request):
    require_user(request)
    _, _, split, di, dw = _custom_split(body)
    return _docx_response(render_docx(split, di, dw), body.name)


@app.post("/api/reports/docx-form")
def custom_docx_form(payload: str = Form(...)):
    """Versi form supaya tombol download bisa memakai <form target=_blank>."""
    try:
        data = json.loads(payload)
    except (ValueError, TypeError):
        raise HTTPException(400, "Payload tidak valid.") from None
    _, _, split, di, dw = _custom_split(CustomReportIn(**data))
    return _docx_response(render_docx(split, di, dw), data.get("name") or "")


# ---------------- Riwayat report tersimpan (v2) ----------------
@app.post("/api/reports", status_code=201)
def save_report(body: ReportSaveIn):
    """Simpan report bernama beserta ringkasan dan laporan HTML-nya."""
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "Nama report wajib diisi.")
    if body.findings:
        ids, label, summary, di, dw = _custom_split(
            CustomReportIn(name=name, meta=body.meta, findings=body.findings,
                           server_id=body.server_id, scan_ids=body.scan_ids))
        source = "custom"
    elif body.source == "live":
        if not body.server_id:
            raise HTTPException(400, "Server Nessus belum dipilih.")
        _server_or_404(body.server_id)
        ids, label, summary, di, dw = _live_split_data(body.server_id, body.ids, name)
        source = "live"
    elif body.source == "upload":
        ids, label, summary, di, dw = _upload_split_data(body.ids, name)
        source = "upload"
    else:
        raise HTTPException(400, "Sumber report tidak dikenal.")

    rendered = render_team_report(summary, di, dw)
    conn = connect()
    try:
        server_id = body.server_id if source == "live" else None
        cur = conn.execute(
            """INSERT INTO reports (name,source,server_id,findings_json,item_ids,item_count,summary_json,html)
               VALUES (?,?,?,?,?,?,?,?)""",
            (label, source, server_id,
             json.dumps(body.findings if source == "custom" else []),
             json.dumps(ids), len(ids), json.dumps(summary), rendered))
        report_id = cur.lastrowid
        conn.commit()
        row = conn.execute(
            "SELECT id,name,source,item_ids,item_count,created_at FROM reports WHERE id=?",
            (report_id,)).fetchone()
    finally:
        conn.close()
    return row_to_dict(row)


@app.get("/api/reports")
def list_reports():
    conn = connect()
    try:
        return rows_to_dicts(conn.execute(
            "SELECT id,name,source,item_ids,item_count,created_at FROM reports ORDER BY id DESC"
        ).fetchall())
    finally:
        conn.close()


@app.get("/api/reports/{report_id}")
def get_report(report_id: int):
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Report tidak ditemukan")
    data = row_to_dict(row)
    data["summary"] = json.loads(data.pop("summary_json") or "{}")
    data.pop("html", None)
    return data


@app.patch("/api/reports/{report_id}")
async def rename_report(report_id: int, request: Request):
    """Ubah nama report tersimpan."""
    require_user(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Payload tidak valid.")
    name = str(body.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Nama report wajib diisi.")
    conn = connect()
    try:
        row = conn.execute("SELECT summary_json FROM reports WHERE id=?", (report_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Report tidak ditemukan")
        try:
            summary = json.loads(row["summary_json"] or "{}")
        except Exception:
            summary = {}
        summary["report_name"] = name
        conn.execute("UPDATE reports SET name=?, summary_json=? WHERE id=?",
                     (name, json.dumps(summary), report_id))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "id": report_id, "name": name}


@app.get("/api/reports/{report_id}/html", response_class=HTMLResponse)
def report_html(report_id: int):
    conn = connect()
    try:
        row = conn.execute("SELECT html FROM reports WHERE id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Report tidak ditemukan")
    return HTMLResponse(row["html"] or "<html><body><p>Laporan tidak tersedia.</p></body></html>")


def _saved_report_data(row) -> tuple:
    """Bangun ulang split + detail dari baris report tersimpan."""
    ids = json.loads(row["item_ids"] or "[]")
    if row["source"] == "custom":
        findings = json.loads(row["findings_json"] or "[]")
        stored = json.loads(row["summary_json"] or "{}")
        meta = (stored.get("infra") or {}).get("scan") or {}
        return _custom_split(
            CustomReportIn(name=row["name"], meta=meta, findings=findings,
                           server_id=row["server_id"]))
    if row["source"] == "live":
        if not row["server_id"]:
            raise HTTPException(400, "Report ini belum menyimpan server Nessus asal.")
        return _live_split_data(row["server_id"], ids, row["name"])
    return _upload_split_data(ids, row["name"])


@app.get("/api/reports/{report_id}/docx")
def saved_report_docx(report_id: int):
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Report tidak ditemukan")
    _, _, summary, di, dw = _saved_report_data(row)
    return _docx_response(render_docx(summary, di, dw), row["name"])


@app.post("/api/reports/{report_id}/regenerate")
def regenerate_report(report_id: int, request: Request):
    """Bangun ulang ringkasan & HTML report dari data rulebook/scan terkini."""
    require_user(request)
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(404, "Report tidak ditemukan")
    _, _, summary, di, dw = _saved_report_data(row)
    rendered = render_team_report(summary, di, dw)
    conn = connect()
    try:
        conn.execute("UPDATE reports SET summary_json=?, html=? WHERE id=?",
                     (json.dumps(summary), rendered, report_id))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "name": row["name"],
            "findings": summary["counts"]["infra"] + summary["counts"]["web"]}


@app.delete("/api/reports/{report_id}")
def delete_report(report_id: int):
    conn = connect()
    try:
        conn.execute("DELETE FROM reports WHERE id=?", (report_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


# ---------------- Admin: rulebook, pengguna, database ----------------
FINDING_COLUMNS = ("finding_name_en", "finding_name_id", "severity", "cvss_v4_score",
                   "cvss_v4_vector", "description_id", "impact_id", "recommendation_id",
                   "owasp_category", "references")


class FindingIn(BaseModel):
    finding_name_en: str
    finding_name_id: str = ""
    severity: str = ""
    cvss_v4_score: float = 0
    cvss_v4_vector: str = ""
    description_id: str = ""
    impact_id: str = ""
    recommendation_id: str = ""
    owasp_category: str = ""
    references: str = ""


class RuleIn(BaseModel):
    plugin_name: str
    finding_name_en: str
    software_name: str = ""


class UserIn(BaseModel):
    username: str
    password: str
    role: str = "operator"


class PasswordIn(BaseModel):
    password: str


class RoleIn(BaseModel):
    role: str


def _finding_values(body: FindingIn) -> dict:
    data = body.model_dump()
    data["finding_name_en"] = data["finding_name_en"].strip()
    if not data["finding_name_en"]:
        raise HTTPException(400, "Nama temuan wajib diisi.")
    return data


def _insert_finding(conn, d: dict) -> None:
    conn.execute(
        """INSERT INTO rulebook_findings
           (finding_name_en, finding_name_id, severity, cvss_v4_score, cvss_v4_vector,
            description_id, impact_id, recommendation_id, owasp_category, "references")
           VALUES (:finding_name_en, :finding_name_id, :severity, :cvss_v4_score,
                   :cvss_v4_vector, :description_id, :impact_id, :recommendation_id,
                   :owasp_category, :references)""", d)


@app.get("/api/admin/overview")
def admin_overview(request: Request):
    require_admin(request)
    info = rb.stats()
    conn = connect()
    try:
        info["users"] = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        info["reports"] = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        imported = conn.execute(
            "SELECT value FROM meta WHERE key='rulebook_imported_at'").fetchone()
        info["imported_at"] = imported[0] if imported else ""
    finally:
        conn.close()
    return info


class CategoryRuleIn(BaseModel):
    pattern: str
    category: str = "infra"
    match_type: str = "contains"
    priority: int = 0
    note: str = ""


class OverrideIn(BaseModel):
    finding_key: str
    category: str = "infra"
    note: str = ""


def _valid_category(value: str) -> str:
    if value not in classify.CATEGORIES:
        raise HTTPException(400, "Kategori harus 'infra' atau 'web'.")
    return value


def _sync_saved_report_categories(plugin_ids, category: str) -> int:
    """Sinkronkan category pada findings_json report tersimpan."""
    targets = {str(x).strip() for x in plugin_ids if str(x).strip()}
    if not targets:
        return 0
    conn = connect()
    changed = 0
    try:
        rows = conn.execute("SELECT id,findings_json FROM reports").fetchall()
        for row in rows:
            try:
                findings = json.loads(row["findings_json"] or "[]")
            except Exception:
                continue
            dirty = False
            for f in findings:
                pid = str(f.get("plugin_id") or "").strip()
                if pid in targets and f.get("category") != category:
                    f["category"] = category
                    f["_key"] = "%s::%s" % (category, pid)
                    dirty = True
            if dirty:
                conn.execute("UPDATE reports SET findings_json=? WHERE id=?",
                             (json.dumps(findings), row["id"]))
                changed += 1
        conn.commit()
    finally:
        conn.close()
    return changed


def _collect_report_plugins(report_id: int | None = None):
    """Kumpulkan Plugin ID + nama dari report tersimpan. Dipakai oleh endpoint admin."""
    conn = connect()
    try:
        if report_id is None:
            rows = conn.execute(
                "SELECT id,name,item_ids,findings_json,summary_json FROM reports ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id,name,item_ids,findings_json,summary_json FROM reports "
                "WHERE id=? ORDER BY id DESC", (report_id,)).fetchall()
            if not rows:
                raise HTTPException(404, "Report tidak ditemukan")
    finally:
        conn.close()

    by_id: dict[str, dict] = {}
    saved = []
    for row in rows:
        rname = row["name"] or ("Report #%d" % row["id"])
        names: dict[str, str] = {}
        try:
            summary = json.loads(row["summary_json"] or "{}")
            for cat in ("infra", "web"):
                for f in ((summary.get(cat) or {}).get("top_findings") or []) + \
                         ((summary.get(cat) or {}).get("other_findings") or []):
                    pid = str(f.get("plugin_id") or "").strip()
                    if pid:
                        names.setdefault(pid, f.get("plugin_name") or "")
        except Exception:
            pass
        try:
            for f in json.loads(row["findings_json"] or "[]"):
                pid = str(f.get("plugin_id") or "").strip()
                if pid:
                    names.setdefault(pid, f.get("plugin_name") or "")
        except Exception:
            pass

        ids = []
        try:
            ids = [str(x).strip() for x in json.loads(row["item_ids"] or "[]") if str(x).strip()]
        except Exception:
            pass
        for pid in dict.fromkeys(ids + list(names)):
            item = by_id.setdefault(pid, {"plugin_id": pid, "plugin_name": names.get(pid, ""),
                                          "reports": [], "count": 0})
            if not item["plugin_name"] and names.get(pid):
                item["plugin_name"] = names[pid]
            item["reports"].append(rname)
            item["count"] += 1
        saved.append({"id": row["id"], "name": rname, "count": len(ids)})
    return by_id, saved


@app.get("/api/admin/plugin-candidates")
def admin_plugin_candidates(request: Request):
    """Kumpulkan Plugin ID (plus nama) dari report-report yang sudah disimpan."""
    require_admin(request)
    raw_report_id = request.query_params.get("report_id")
    report_id = None
    if raw_report_id:
        try:
            report_id = int(raw_report_id)
        except ValueError:
            raise HTTPException(400, "report_id tidak valid.")
    by_id, saved = _collect_report_plugins(report_id)
    return {"items": sorted(by_id.values(), key=lambda x: x["plugin_id"]),
            "reports": saved, "report_id": report_id}


@app.post("/api/admin/plugin-categories/bulk-keyword")
async def admin_plugin_bulk_keyword(request: Request):
    """Tetapkan kategori untuk semua Plugin ID yang namanya mengandung kata kunci."""
    require_admin(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Payload tidak valid.")
    keywords = [k.strip().lower() for k in re.split(r"[,;\n]", str(body.get("keywords") or "")) if k.strip()]
    if not keywords:
        raise HTTPException(400, "Minimal satu kata kunci wajib diisi.")
    category = _valid_category(body.get("category") or "infra")
    note = str(body.get("note") or "Klasifikasi massal kata kunci").strip()
    make_rule = bool(body.get("make_rule", True))

    by_id, _ = _collect_report_plugins(None)
    matched = []
    for pid, item in by_id.items():
        hay = (item.get("plugin_name") or "").lower() + " " + pid.lower()
        if any(k in hay for k in keywords):
            matched.append(pid)

    conn = connect()
    try:
        for pid in matched:
            conn.execute(
                """INSERT INTO plugin_categories (plugin_id,category,note,updated_at)
                   VALUES (?,?,?,datetime('now'))
                   ON CONFLICT(plugin_id) DO UPDATE SET
                     category=excluded.category, note=excluded.note, updated_at=datetime('now')""",
                (pid, category, note))
        if make_rule:
            for kw in keywords:
                exists = conn.execute(
                    "SELECT id FROM finding_categories WHERE pattern=? AND match_type='contains' AND category=?",
                    (kw, category)).fetchone()
                if not exists:
                    conn.execute(
                        """INSERT INTO finding_categories (pattern,category,match_type,priority,note)
                           VALUES (?,?,'contains',65,?)""",
                        (kw, category, "Auto dari klasifikasi massal Plugin ID"))
        conn.commit()
    finally:
        conn.close()
    synced = _sync_saved_report_categories(matched, category)
    return {"ok": True, "matched": len(matched), "keywords": keywords,
            "category": category, "sample": matched[:20], "rule_created": make_rule,
            "synced_reports": synced}


@app.get("/api/admin/plugin-categories")
def admin_plugin_categories(request: Request):
    """Daftar klasifikasi berdasarkan Plugin ID."""
    require_admin(request)
    conn = connect()
    try:
        rows = rows_to_dicts(conn.execute(
            "SELECT * FROM plugin_categories ORDER BY updated_at DESC, plugin_id").fetchall())
    finally:
        conn.close()
    return {"items": rows, "categories": classify.CATEGORIES}


@app.post("/api/admin/plugin-categories", status_code=201)
async def admin_set_plugin_category(request: Request):
    """Tetapkan satu Plugin ID ke kategori infra atau web."""
    require_admin(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Payload tidak valid.")
    pid = str(body.get("plugin_id") or "").strip()
    if not pid:
        raise HTTPException(400, "Plugin ID wajib diisi.")
    category = _valid_category(body.get("category") or "infra")
    note = str(body.get("note") or "").strip()
    conn = connect()
    try:
        conn.execute(
            """INSERT INTO plugin_categories (plugin_id,category,note,updated_at)
               VALUES (?,?,?,datetime('now'))
               ON CONFLICT(plugin_id) DO UPDATE SET
                 category=excluded.category, note=excluded.note, updated_at=datetime('now')""",
            (pid, category, note))
        conn.commit()
        row = conn.execute("SELECT * FROM plugin_categories WHERE plugin_id=?", (pid,)).fetchone()
    finally:
        conn.close()
    synced = _sync_saved_report_categories([pid], category)
    result = row_to_dict(row)
    result["synced_reports"] = synced
    return result


@app.delete("/api/admin/plugin-categories/{plugin_id}")
def admin_delete_plugin_category(plugin_id: str, request: Request):
    require_admin(request)
    conn = connect()
    try:
        conn.execute("DELETE FROM plugin_categories WHERE plugin_id=?", (plugin_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/admin/categories")
def admin_categories(request: Request):
    require_admin(request)
    conn = connect()
    try:
        rules = rows_to_dicts(conn.execute(
            "SELECT * FROM finding_categories ORDER BY priority DESC, id").fetchall())
        overrides = rows_to_dicts(conn.execute(
            "SELECT * FROM finding_overrides ORDER BY finding_key").fetchall())
    finally:
        conn.close()
    return {"categories": classify.CATEGORIES, "rules": rules, "overrides": overrides}


@app.post("/api/admin/categories/rules", status_code=201)
def admin_add_rule(body: CategoryRuleIn, request: Request):
    require_admin(request)
    if not body.pattern.strip():
        raise HTTPException(400, "Pattern wajib diisi.")
    if body.match_type not in ("contains", "exact", "family"):
        raise HTTPException(400, "match_type tidak valid.")
    category = _valid_category(body.category)
    conn = connect()
    try:
        cur = conn.execute(
            """INSERT INTO finding_categories (pattern,category,match_type,priority,note)
               VALUES (?,?,?,?,?)""",
            (body.pattern.strip(), category, body.match_type, body.priority, body.note))
        conn.commit()
        rule_id = cur.lastrowid
        row = conn.execute("SELECT * FROM finding_categories WHERE id=?", (rule_id,)).fetchone()
    finally:
        conn.close()
    return row_to_dict(row)


@app.put("/api/admin/categories/rules/{rule_id}")
def admin_update_rule_category(rule_id: int, body: CategoryRuleIn, request: Request):
    require_admin(request)
    category = _valid_category(body.category)
    conn = connect()
    try:
        cur = conn.execute(
            """UPDATE finding_categories SET pattern=?,category=?,match_type=?,priority=?,note=?
               WHERE id=?""",
            (body.pattern.strip(), category, body.match_type, body.priority, body.note, rule_id))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(404, "Aturan klasifikasi tidak ditemukan.")
        row = conn.execute("SELECT * FROM finding_categories WHERE id=?", (rule_id,)).fetchone()
    finally:
        conn.close()
    return row_to_dict(row)


@app.delete("/api/admin/categories/rules/{rule_id}")
def admin_delete_rule_category(rule_id: int, request: Request):
    require_admin(request)
    conn = connect()
    try:
        conn.execute("DELETE FROM finding_categories WHERE id=?", (rule_id,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/admin/categories/overrides", status_code=201)
def admin_set_override(body: OverrideIn, request: Request):
    require_admin(request)
    key = body.finding_key.strip()
    if not key:
        raise HTTPException(400, "Nama temuan wajib diisi.")
    category = _valid_category(body.category)
    conn = connect()
    try:
        conn.execute(
            """INSERT INTO finding_overrides (finding_key,category,note,updated_at)
               VALUES (?,?,?,datetime('now'))
               ON CONFLICT(finding_key) DO UPDATE SET
                 category=excluded.category, note=excluded.note, updated_at=datetime('now')""",
            (key, category, body.note))
        conn.commit()
    finally:
        conn.close()
    return {"finding_key": key, "category": category}


@app.delete("/api/admin/categories/overrides/{finding_key}")
def admin_delete_override(finding_key: str, request: Request):
    require_admin(request)
    conn = connect()
    try:
        conn.execute("DELETE FROM finding_overrides WHERE finding_key=?", (finding_key,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/admin/findings")
def admin_list_findings(request: Request, q: str = "", limit: int = 100):
    require_admin(request)
    conn = connect()
    try:
        if q:
            rows = conn.execute(
                """SELECT * FROM rulebook_findings
                   WHERE finding_name_en LIKE ? OR finding_name_id LIKE ?
                   ORDER BY finding_name_en LIMIT ?""",
                (f"%{q}%", f"%{q}%", limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM rulebook_findings ORDER BY finding_name_en LIMIT ?",
                (limit,)).fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()


@app.post("/api/admin/findings", status_code=201)
def admin_create_finding(body: FindingIn, request: Request):
    require_admin(request)
    data = _finding_values(body)
    conn = connect()
    try:
        if conn.execute("SELECT 1 FROM rulebook_findings WHERE finding_name_en=?",
                        (data["finding_name_en"],)).fetchone():
            raise HTTPException(409, "Temuan dengan nama ini sudah ada.")
        _insert_finding(conn, data)
        conn.commit()
    finally:
        conn.close()
    return data


@app.put("/api/admin/findings/{name}")
def admin_update_finding(name: str, body: FindingIn, request: Request):
    require_admin(request)
    data = _finding_values(body)
    conn = connect()
    try:
        if data["finding_name_en"] != name and conn.execute(
                "SELECT 1 FROM rulebook_findings WHERE finding_name_en=?",
                (data["finding_name_en"],)).fetchone():
            raise HTTPException(409, "Nama temuan baru sudah dipakai.")
        cur = conn.execute("DELETE FROM rulebook_findings WHERE finding_name_en=?", (name,))
        if cur.rowcount == 0:
            raise HTTPException(404, "Temuan tidak ditemukan.")
        if data["finding_name_en"] != name:
            conn.execute("UPDATE rulebook_rules SET finding_name_en=? WHERE finding_name_en=?",
                         (data["finding_name_en"], name))
        _insert_finding(conn, data)
        conn.commit()
    finally:
        conn.close()
    return data


@app.delete("/api/admin/findings/{name}")
def admin_delete_finding(name: str, request: Request):
    require_admin(request)
    conn = connect()
    try:
        conn.execute("DELETE FROM rulebook_rules WHERE finding_name_en=?", (name,))
        conn.execute("DELETE FROM rulebook_findings WHERE finding_name_en=?", (name,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/admin/rules")
def admin_list_rules(request: Request, q: str = "", limit: int = 200):
    require_admin(request)
    conn = connect()
    try:
        if q:
            rows = conn.execute(
                """SELECT r.*, f.finding_name_id FROM rulebook_rules r
                   LEFT JOIN rulebook_findings f ON f.finding_name_en=r.finding_name_en
                   WHERE r.plugin_name LIKE ? OR r.finding_name_en LIKE ?
                   ORDER BY r.plugin_name LIMIT ?""",
                (f"%{q}%", f"%{q}%", limit)).fetchall()
        else:
            rows = conn.execute(
                """SELECT r.*, f.finding_name_id FROM rulebook_rules r
                   LEFT JOIN rulebook_findings f ON f.finding_name_en=r.finding_name_en
                   ORDER BY r.plugin_name LIMIT ?""", (limit,)).fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()


def _validate_rule(conn, body: RuleIn) -> dict:
    plugin = body.plugin_name.strip()
    finding = body.finding_name_en.strip()
    if not plugin or not finding:
        raise HTTPException(400, "Nama plugin dan temuan wajib diisi.")
    if not conn.execute("SELECT 1 FROM rulebook_findings WHERE finding_name_en=?",
                        (finding,)).fetchone():
        raise HTTPException(400, f"Temuan '{finding}' belum ada di rulebook.")
    return {"plugin_name": plugin, "finding_name_en": finding,
            "software_name": body.software_name}


@app.post("/api/admin/rules", status_code=201)
def admin_create_rule(body: RuleIn, request: Request):
    require_admin(request)
    conn = connect()
    try:
        data = _validate_rule(conn, body)
        if conn.execute("SELECT 1 FROM rulebook_rules WHERE plugin_name=?",
                        (data["plugin_name"],)).fetchone():
            raise HTTPException(409, "Aturan plugin ini sudah ada.")
        conn.execute(
            "INSERT INTO rulebook_rules (plugin_name,finding_name_en,software_name) "
            "VALUES (:plugin_name,:finding_name_en,:software_name)", data)
        conn.commit()
    finally:
        conn.close()
    return data


@app.put("/api/admin/rules/{plugin_name}")
def admin_update_rule(plugin_name: str, body: RuleIn, request: Request):
    require_admin(request)
    conn = connect()
    try:
        data = _validate_rule(conn, body)
        if data["plugin_name"] != plugin_name and conn.execute(
                "SELECT 1 FROM rulebook_rules WHERE plugin_name=?",
                (data["plugin_name"],)).fetchone():
            raise HTTPException(409, "Nama plugin baru sudah dipakai.")
        cur = conn.execute("DELETE FROM rulebook_rules WHERE plugin_name=?", (plugin_name,))
        if cur.rowcount == 0:
            raise HTTPException(404, "Aturan tidak ditemukan.")
        conn.execute(
            "INSERT INTO rulebook_rules (plugin_name,finding_name_en,software_name) "
            "VALUES (:plugin_name,:finding_name_en,:software_name)", data)
        conn.commit()
    finally:
        conn.close()
    return data


@app.delete("/api/admin/rules/{plugin_name}")
def admin_delete_rule(plugin_name: str, request: Request):
    require_admin(request)
    conn = connect()
    try:
        conn.execute("DELETE FROM rulebook_rules WHERE plugin_name=?", (plugin_name,))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/admin/rulebook/import")
def admin_import_rulebook(request: Request):
    require_admin(request)
    try:
        return rb.seed_rulebook(force=True)
    except FileNotFoundError as exc:
        raise HTTPException(400, str(exc)) from None


@app.get("/api/admin/db/download")
def admin_download_db(request: Request, background_tasks: BackgroundTasks):
    require_admin(request)
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    tmp.close()
    source = connect()
    try:
        target = sqlite3.connect(tmp.name)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()
    background_tasks.add_task(os.unlink, tmp.name)
    return FileResponse(tmp.name, filename="nessus_report_v2.db",
                        media_type="application/octet-stream")


@app.get("/api/admin/users")
def admin_list_users(request: Request):
    require_admin(request)
    return auth.list_users()


@app.post("/api/admin/users", status_code=201)
def admin_add_user(body: UserIn, request: Request):
    require_admin(request)
    try:
        return auth.add_user(body.username, body.password, body.role)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username sudah dipakai.") from None


@app.put("/api/admin/users/{user_id}/password")
def admin_user_password(user_id: int, body: PasswordIn, request: Request):
    require_admin(request)
    try:
        auth.set_user_password(user_id, body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"ok": True}


@app.put("/api/admin/users/{user_id}/role")
def admin_user_role(user_id: int, body: RoleIn, request: Request):
    require_admin(request)
    try:
        auth.set_user_role(user_id, body.role)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"ok": True}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    admin = require_admin(request)
    if user_id == admin["id"]:
        raise HTTPException(400, "Tidak bisa menghapus akun sendiri.")
    auth.delete_user(user_id)
    return {"ok": True}


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
