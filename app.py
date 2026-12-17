"""
Phishing Awareness Dashboard – Flask Container App
"""

import json
import logging
import os
import random
import re
import socket
import threading
import time
import uuid
from html import escape, unescape
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse

# Load .env file for local development (no-op if file absent or python-dotenv not installed)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import smtplib
import base64
import bcrypt
import jwt as pyjwt
import dns.resolver
import requests
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.image import MIMEImage
from email.utils import formataddr

from flask import Flask, request, jsonify, make_response, Response, send_from_directory, session as flask_session
from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail, From, To, Subject, HtmlContent, PlainTextContent

from gemini_service import (
    generate_phishing_email as _ai_generate_email,
    is_configured as _ai_is_configured,
    ALLOWED_TYPES as _AI_ALLOWED_TYPES,
    ALLOWED_TONES as _AI_ALLOWED_TONES,
    GeminiConfigError,
)

import geoip
from config import config
from phishing_campaign_service import (
    PhishingCampaignService, mask_phone, get_send_job, start_send_job, update_send_job,
)
from tenant_service import (
    TenantService, save_chatbot_lead, list_chatbot_leads,
    list_blog_posts, get_blog_post, create_blog_post, update_blog_post, delete_blog_post,
)
from auth_clerk import auth_clerk_bp, is_clerk_configured
from auth_service import AuthService, RegistrationService, generate_temp_password

# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------

app = Flask(__name__, static_folder="static")
app.secret_key = config.SECRET_KEY
# Safety net above the largest legitimate upload (the 50 MB campaign video
# limit) - Werkzeug rejects anything bigger with a clean 413 before it's
# fully read into memory, instead of a request handler finding out partway
# through. A reverse proxy's own body-size limit (e.g. nginx
# client_max_body_size, commonly defaulted to 1 MB) can still reject a large
# upload before it ever reaches this process - see the video upload route.
app.config['MAX_CONTENT_LENGTH'] = 60 * 1024 * 1024

# Render sets RENDER=true in every service's environment automatically. In that
# environment the frontend (Vercel) and backend (Render) are different domains,
# so the session cookie must be SameSite=None + Secure or browsers will drop it
# on every cross-origin request. Locally (plain HTTP, same-origin dev) neither
# is needed or possible.
if os.environ.get("RENDER"):
    app.config["SESSION_COOKIE_SAMESITE"] = "None"
    app.config["SESSION_COOKIE_SECURE"] = True

# Register Clerk authentication blueprint
app.register_blueprint(auth_clerk_bp)

logging.basicConfig(level=logging.INFO)

# Fixed super-admin login, seeded idempotently on every startup. Overridable
# via env vars; defaults match what's documented for this deployment.
try:
    AuthService().ensure_super_admin_seeded(
        os.environ.get("SUPER_ADMIN_USERNAME", "Workmate123"),
        os.environ.get("SUPER_ADMIN_PASSWORD", "Vinit123"),
    )
except Exception as exc:
    logging.error(f"Super-admin seed failed: {exc}", exc_info=True)

_sendgrid_client = SendGridAPIClient(config.SENDGRID_API_KEY) if config.SENDGRID_API_KEY else None

# Ensure uploads directory exists at startup. Overridable via env var so
# uploads can live on a persistent disk in production (the container
# filesystem otherwise resets on every deploy/restart).
_UPLOADS_DIR = Path(os.environ.get("UPLOADS_DIR", Path(__file__).parent / "static" / "uploads"))
_UPLOADS_DIR.mkdir(parents=True, exist_ok=True)


@app.route("/static/uploads/<path:filename>")
def serve_upload(filename):
    """Explicit route so uploads still serve correctly when UPLOADS_DIR is
    redirected to a persistent disk outside the app's static/ folder."""
    return send_from_directory(_UPLOADS_DIR, filename)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_NAME_EMAIL_RE = re.compile(r"^\s*(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$")

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_WS_RE = re.compile(r"[ \t]+")
_HTML_BLANKLINES_RE = re.compile(r"\n{3,}")


def _html_to_plaintext(html: str) -> str:
    """A best-effort plain-text rendering of a campaign's HTML body.

    An HTML-only email (no text/plain alternative) is one of the most
    common, well-documented spam-filter signals - legitimate bulk senders
    virtually always include one, so its absence alone pushes a message
    toward spam regardless of content. This doesn't need to be pretty, just
    present and readable."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", html or "")
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</p>|</div>|</tr>|</li>", "\n", text)
    text = _HTML_TAG_RE.sub("", text)
    text = unescape(text)
    text = _HTML_WS_RE.sub(" ", text)
    text = "\n".join(line.strip() for line in text.splitlines())
    text = _HTML_BLANKLINES_RE.sub("\n\n", text).strip()
    return text or " "


def _bare_email(address: str) -> str:
    """Strip a 'Display Name <email@x.com>' wrapper down to just the email.

    config.PLATFORM_EMAIL_FROM is deliberately pre-wrapped like that for the
    platform's own transactional mail (see config.py), but _send_via_resend
    wraps resend_from_email in ANOTHER "name <...>" using the campaign's own
    sender name - passing the already-wrapped string through unwrapped gives
    Resend a nested "Name <Other Name <email>>" and a 422 on every send."""
    m = _NAME_EMAIL_RE.match(address or "")
    return m.group(2) if m else address


def _default_email_config() -> dict:
    """The global .env-configured provider — today's (only) behavior, used
    whenever a campaign has no email_config_id or the id can't be found.

    Prefers Resend (HTTPS) over the .env EMAIL_PROVIDER setting when a
    Resend key is configured - this host's outbound SMTP to Gmail is
    blocked at the network level, so EMAIL_PROVIDER=gmail/outlook silently
    hangs here rather than sending or erroring cleanly."""
    provider = "resend" if config.RESEND_API_KEY and config.PLATFORM_EMAIL_FROM else config.EMAIL_PROVIDER
    return {
        "provider": provider,
        "smtp_host": config.SMTP_HOST, "smtp_port": config.SMTP_PORT,
        "smtp_use_ssl": config.SMTP_USE_SSL,
        "smtp_username": config.SMTP_USERNAME, "smtp_password": config.SMTP_PASSWORD,
        "smtp_from_email": config.SMTP_FROM_EMAIL, "smtp_from_name": config.SMTP_FROM_NAME,
        "sendgrid_api_key": config.SENDGRID_API_KEY,
        "sendgrid_from_email": config.SENDGRID_FROM_EMAIL, "sendgrid_from_name": config.SENDGRID_FROM_NAME,
        "resend_api_key": config.RESEND_API_KEY, "resend_from_email": _bare_email(config.PLATFORM_EMAIL_FROM),
    }


def _resolve_email_config(email_config_id: str | None, tenant_id: str = "default") -> dict:
    """Resolve which sender profile a campaign should send through.

    Falls back to the global .env config when no profile is selected, the
    referenced profile was deleted, or the tenant settings can't be read —
    a campaign should never fail to send just because of a profile lookup.

    tenant_id must be passed explicitly (not read from the request/session)
    since this runs from the background send-job thread, which has neither.
    """
    cfg = _default_email_config()
    if not email_config_id:
        return cfg
    try:
        raw = TenantService(tenant_id=tenant_id).get_settings_raw()
        match = next((c for c in raw["email_configs"] if c.get("id") == email_config_id), None)
        if not match:
            logging.warning(f"email_config_id {email_config_id} not found – using default gateway")
            return cfg
        cfg["provider"] = match.get("provider", cfg["provider"])
        if cfg["provider"] == "sendgrid":
            cfg["sendgrid_api_key"] = match.get("sendgrid_api_key") or cfg["sendgrid_api_key"]
            cfg["sendgrid_from_email"] = match.get("sendgrid_from_email") or cfg["sendgrid_from_email"]
            cfg["sendgrid_from_name"] = match.get("sendgrid_from_name") or cfg["sendgrid_from_name"]
        else:
            cfg["smtp_host"] = match.get("smtp_host") or cfg["smtp_host"]
            cfg["smtp_port"] = int(match.get("smtp_port") or cfg["smtp_port"])
            cfg["smtp_use_ssl"] = cfg["smtp_port"] == 465
            cfg["smtp_username"] = match.get("smtp_username") or cfg["smtp_username"]
            cfg["smtp_password"] = match.get("smtp_password") or cfg["smtp_password"]
            cfg["smtp_from_email"] = match.get("smtp_from_email") or cfg["smtp_from_email"]
            cfg["smtp_from_name"] = match.get("smtp_from_name") or cfg["smtp_from_name"]
    except Exception as exc:
        logging.error(f"Email config resolution failed for {email_config_id}: {exc}", exc_info=True)
    return cfg


def _send_via_sendgrid(to_email: str, subject: str, body_html: str, sender_display_name: str,
                       cfg: dict) -> None:
    """Send via SendGrid HTTP API (port 443 – firewall-safe)."""
    message = Mail(
        from_email=From(cfg["sendgrid_from_email"], sender_display_name),
        to_emails=To(to_email),
        subject=Subject(subject),
        plain_text_content=PlainTextContent(_html_to_plaintext(body_html)),
        html_content=HtmlContent(body_html),
    )
    api_key = cfg["sendgrid_api_key"]
    if not api_key:
        raise RuntimeError("SendGrid is not configured (missing SENDGRID_API_KEY)")
    client = SendGridAPIClient(api_key) if api_key != config.SENDGRID_API_KEY else _sendgrid_client
    if client is None:
        raise RuntimeError("SendGrid is not configured (missing SENDGRID_API_KEY)")
    response = client.send(message)
    if response.status_code >= 400:
        raise RuntimeError(f"SendGrid error {response.status_code}: {response.body}")


_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")


def _default_whatsapp_config() -> dict:
    """The global .env-configured Twilio sender - used whenever a campaign
    has no whatsapp_config_id or the id can't be found. Mirrors
    _default_email_config()."""
    return {
        "account_sid": config.TWILIO_ACCOUNT_SID,
        "auth_token": config.TWILIO_AUTH_TOKEN,
        "from_number": config.TWILIO_WHATSAPP_FROM,
    }


def _resolve_whatsapp_config(whatsapp_config_id: str | None, tenant_id: str = "default") -> dict:
    """Resolve which Twilio sender profile a WhatsApp campaign should send
    through. Mirrors _resolve_email_config(): falls back to the global .env
    config when no profile is selected or it can't be found, so a campaign
    never fails to send just because of a profile lookup."""
    cfg = _default_whatsapp_config()
    if not whatsapp_config_id:
        return cfg
    try:
        raw = TenantService(tenant_id=tenant_id).get_settings_raw()
        match = next((c for c in raw.get("whatsapp_configs", []) if c.get("id") == whatsapp_config_id), None)
        if not match:
            logging.warning(f"whatsapp_config_id {whatsapp_config_id} not found – using default gateway")
            return cfg
        cfg["account_sid"] = match.get("account_sid") or cfg["account_sid"]
        cfg["auth_token"] = match.get("auth_token") or cfg["auth_token"]
        cfg["from_number"] = match.get("from_number") or cfg["from_number"]
    except Exception as exc:
        logging.error(f"WhatsApp config resolution failed for {whatsapp_config_id}: {exc}", exc_info=True)
    return cfg


def _send_via_twilio_whatsapp(to_phone: str, body: str, cfg: dict) -> dict:
    """Send a WhatsApp message via Twilio's REST API directly with `requests`
    (no twilio SDK dependency), mirroring how SendGrid is called via its
    HTTPS API rather than SMTP. Raises RuntimeError on any non-2xx response
    or Twilio error payload so the retry/backoff loop in
    _dispatch_single_whatsapp treats it the same as an SMTP failure."""
    account_sid = cfg.get("account_sid")
    auth_token = cfg.get("auth_token")
    from_number = cfg.get("from_number")
    if not account_sid or not auth_token:
        raise RuntimeError("Twilio is not configured (missing account SID / auth token)")
    if not from_number:
        raise RuntimeError("Twilio is not configured (missing WhatsApp sender number)")
    to_number = to_phone if to_phone.startswith("whatsapp:") else f"whatsapp:{to_phone}"
    from_field = from_number if from_number.startswith("whatsapp:") else f"whatsapp:{from_number}"
    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    resp = requests.post(
        url,
        data={"To": to_number, "From": from_field, "Body": body},
        auth=(account_sid, auth_token),
        timeout=30,
    )
    payload = {}
    try:
        payload = resp.json()
    except Exception:
        pass
    if resp.status_code >= 300:
        err_msg = payload.get("message") or resp.text
        raise RuntimeError(f"Twilio error {resp.status_code}: {err_msg}")
    logging.info(f"WhatsApp sent -> {to_phone} (sid={payload.get('sid')}, status={payload.get('status')})")
    return payload


def _retry_delay(attempt: int) -> float:
    """Exponential backoff with jitter for transient delivery errors."""
    return (config.SEND_RETRY_BASE_SEC * (2 ** (attempt - 1))) + random.uniform(0, 0.6)


def _is_transient_send_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    transient_markers = (
        "421", "450", "451", "452", "4.7.", "rate limit", "too many",
        "temporar", "timeout", "timed out", "try again", "server busy",
        "connection unexpectedly closed", "service not available",
    )
    return any(m in msg for m in transient_markers)


@contextmanager
def _smtp_connection(cfg: dict):
    """Open a single authenticated SMTP connection with retry (reuse for batch sends)."""
    last_err = None
    for attempt in range(3):
        try:
            if cfg["smtp_use_ssl"]:
                server = smtplib.SMTP_SSL(cfg["smtp_host"], cfg["smtp_port"], timeout=30)
            else:
                server = smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=30)
                server.ehlo()
                server.starttls()
                server.ehlo()
            server.login(cfg["smtp_username"], cfg["smtp_password"])
            break
        except Exception as e:
            last_err = e
            logging.warning(f"SMTP connect attempt {attempt+1}/3 failed: {e}")
            time.sleep(2 * (attempt + 1))  # 2s, 4s backoff
    else:
        raise last_err  # all 3 attempts failed
    try:
        yield server
    finally:
        try:
            server.quit()
        except Exception:
            pass


def _send_batch(svc, campaign, recipients, label="Send"):
    """Send to a list of recipients, reusing one SMTP connection with per-email fallback."""
    sent_count = 0
    failed_count = 0
    errors = []
    smtp_conn = None
    cfg = _resolve_email_config(campaign.get("email_config_id"), tenant_id=campaign.get("tenant_id", "default"))

    try:
        with _smtp_connection(cfg) as conn:
            smtp_conn = conn
            for i, r in enumerate(recipients):
                try:
                    _dispatch_single_email(svc, campaign, r, cfg, _conn=smtp_conn)
                    sent_count += 1
                except smtplib.SMTPServerDisconnected:
                    # Connection died mid-batch – reconnect and retry this one
                    logging.warning(f"SMTP disconnected mid-batch at {r['email']}, reconnecting...")
                    try:
                        smtp_conn.quit()
                    except Exception:
                        pass
                    time.sleep(2)
                    smtp_conn = None  # signal to use per-email fallback below
                    break
                except Exception as exc:
                    logging.error(f"{label} failed to {r['email']}: {exc}")
                    svc.mark_failed(campaign["id"], r["email"], str(exc))
                    failed_count += 1
                    errors.append(str(exc))
                if i < len(recipients) - 1:
                    time.sleep(max(0.0, config.SEND_DELAY_SEC))
    except Exception as exc:
        # Could not establish connection at all – fall back to per-email mode
        logging.warning(f"Batch SMTP connection failed: {exc}. Falling back to per-email mode.")
        smtp_conn = None

    # Handle remaining recipients (skipped after mid-batch disconnect, or all if connect failed)
    already_processed = sent_count + failed_count
    remaining = recipients[already_processed:]
    for i, r in enumerate(remaining):
        try:
            _dispatch_single_email(svc, campaign, r, cfg)  # individual connection
            sent_count += 1
        except Exception as exc:
            logging.error(f"{label} failed to {r['email']}: {exc}")
            svc.mark_failed(campaign["id"], r["email"], str(exc))
            failed_count += 1
            errors.append(str(exc))
        if i < len(remaining) - 1:
            time.sleep(max(0.0, config.SEND_FALLBACK_DELAY_SEC))

    return sent_count, failed_count, errors


# ---------------------------------------------------------------------------
# Background send jobs – fire-and-forget so one click can dispatch a large
# campaign without holding the HTTP request open for minutes (which was
# triggering Azure log-stream "Max connection open time" cutoffs and risking
# browser/proxy timeouts on big lists).
# ---------------------------------------------------------------------------

def _job_snapshot(campaign_id: str) -> dict | None:
    return get_send_job(campaign_id)


def _job_update(campaign_id: str, **fields) -> None:
    update_send_job(campaign_id, **fields)


def _run_send_job(campaign_id: str, label: str, do_validate: bool, tenant_id: str = "default") -> None:
    """Worker that performs validation (optional) + the actual SMTP send.

    Runs in a background thread so the HTTP handler can return immediately -
    there's no Flask request/session here, so the caller must pass the
    already-verified tenant_id explicitly rather than this reading it from
    a request context that doesn't exist.

    Progress + final result are written to the send_jobs table (see
    phishing_campaign_service.get_send_job/update_send_job).
    """
    try:
        svc = PhishingCampaignService(tenant_id=tenant_id)
        campaign = svc.get_campaign(campaign_id)
        if not campaign:
            _job_update(campaign_id, state="error", error="Campaign not found",
                        finished_at=datetime.now(timezone.utc).isoformat())
            return

        is_whatsapp = campaign.get("channel") == "whatsapp"

        recipients_list = svc.list_recipients(campaign_id)
        to_send = [r for r in recipients_list if r.get("status") == "pending"]

        skipped_invalid = 0
        if do_validate and to_send and not is_whatsapp:
            validation_mode = (config.PRE_SEND_VALIDATION or "dns").lower()
            if validation_mode not in {"dns", "smtp", "none"}:
                validation_mode = "dns"
            logging.info(f"Send validation mode: {validation_mode}")
            _job_update(campaign_id, state="validating")
            validated = []
            for r in to_send:
                if validation_mode == "none":
                    check = {"valid": True, "reason": "Validation disabled", "status": "valid"}
                elif validation_mode == "smtp":
                    check = _validate_email_address(r["email"])
                else:
                    check = _validate_email_dns_only(r["email"])
                if not check["valid"]:
                    svc.mark_failed(campaign_id, r["email"], f"Pre-send validation: {check['reason']}")
                    skipped_invalid += 1
                    logging.warning(f"Skipping invalid email {r['email']}: {check['reason']}")
                else:
                    validated.append(r)
            to_send = validated

        _job_update(campaign_id, state="sending", total=len(to_send),
                    skipped_invalid=skipped_invalid)

        if not to_send:
            _job_update(campaign_id, state="done", sent=0, failed=skipped_invalid,
                        finished_at=datetime.now(timezone.utc).isoformat())
            return

        if is_whatsapp:
            sent_count, failed_count, errors = _send_whatsapp_batch(svc, campaign, to_send, label=label)
        else:
            sent_count, failed_count, errors = _send_batch(svc, campaign, to_send, label=label)
        _job_update(campaign_id,
                    state="done",
                    sent=sent_count,
                    failed=failed_count + skipped_invalid,
                    error_detail=(errors[0] if errors else None),
                    finished_at=datetime.now(timezone.utc).isoformat())
    except Exception as exc:
        logging.exception(f"Background send job failed for campaign {campaign_id}")
        _job_update(campaign_id, state="error", error=str(exc),
                    finished_at=datetime.now(timezone.utc).isoformat())


def _start_send_job(campaign_id: str, label: str, queued: int, do_validate: bool, tenant_id: str = "default") -> bool:
    """Register and start a background send job. Returns False if one is already
    running for this campaign."""
    if not start_send_job(campaign_id, label, queued):
        return False
    t = threading.Thread(
        target=_run_send_job,
        args=(campaign_id, label, do_validate, tenant_id),
        name=f"send-{campaign_id[:8]}",
        daemon=True,
    )
    t.start()
    return True


# ---------------------------------------------------------------------------
# Scheduled sends – a lightweight poller checks every 20s for draft campaigns
# whose scheduled_at has arrived and launches them the same way the manual
# "Deploy" button does.
# ---------------------------------------------------------------------------

def _scheduler_loop():
    while True:
        try:
            # No Flask request context exists in this background thread, so
            # _get_tenant_id() would crash here - this instance's tenant_id
            # is unused anyway since list_due_scheduled_campaigns/
            # list_recipients/set_scheduled_at all operate across every
            # tenant or take campaign_id directly, never self.tenant_id.
            svc = PhishingCampaignService()
            for campaign in svc.list_due_scheduled_campaigns():
                recipients_list = svc.list_recipients(campaign["id"])
                to_send = [r for r in recipients_list if r.get("status") == "pending"]
                svc.set_scheduled_at(campaign["id"], None)
                if not to_send:
                    continue
                started = _start_send_job(campaign["id"], label="Scheduled Send", queued=len(to_send),
                                           do_validate=True, tenant_id=campaign["tenant_id"])
                if started:
                    _log_audit("CAMPAIGN", f"Scheduled campaign \"{campaign['name']}\" launched to {len(to_send)} recipient(s)")
        except Exception:
            logging.exception("Scheduled-send poller iteration failed")
        time.sleep(20)


def _start_scheduler():
    # Flask's debug reloader runs this module twice in a parent watcher
    # process and a child worker process; only the child (which actually
    # serves requests) should run the poller, or scheduled sends would fire
    # twice.
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    if debug_mode and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return
    threading.Thread(target=_scheduler_loop, name="campaign-scheduler", daemon=True).start()


_start_scheduler()


# ---------------------------------------------------------------------------
# CID image embedding – inline images in email HTML
# ---------------------------------------------------------------------------

_IMG_SRC_RE = re.compile(r'(<img\b[^>]*\bsrc=")([^"]+)(")', re.IGNORECASE)
_HAS_IMG_TAG_RE = re.compile(r'<img\b', re.IGNORECASE)
_FIRST_TABLE_OPEN_RE = re.compile(r'<table\b[^>]*>', re.IGNORECASE)


def _inject_header_image(body_html: str, header_image_url: str | None) -> str:
    """Make the template's uploaded header image part of the actual email,
    not just the template-card thumbnail - it was previously only ever used
    for the card, so recipients never saw it unless someone hand-pasted an
    <img> tag into the body.

    - No header_image_url -> body unchanged (no broken/empty <img>).
    - body_html already contains an <img> (e.g. a template authored with the
      image inline, like the seed "IT Password Expiration Notice" template)
      -> that first <img>'s src is swapped for header_image_url instead of
      inserting a second image. Without this, uploading a new header image
      on such a template silently did nothing - the old hardcoded src in
      the body was never touched, so "changing the logo" appeared broken.
    - Otherwise the image is inserted as the first row of the body's outer
      <table>, or prepended if there's no table wrapper.
    """
    if not header_image_url:
        return body_html
    if _HAS_IMG_TAG_RE.search(body_html):
        return _IMG_SRC_RE.sub(
            lambda m: f'{m.group(1)}{header_image_url}{m.group(3)}', body_html, count=1
        )
    header_row = (
        f'<tr><td><img src="{header_image_url}" width="600" alt="" '
        f'style="display:block;width:100%;height:auto;border:0;" /></td></tr>'
    )
    match = _FIRST_TABLE_OPEN_RE.search(body_html)
    if match:
        idx = match.end()
        return body_html[:idx] + header_row + body_html[idx:]
    return f'<img src="{header_image_url}" width="600" alt="" style="display:block;width:100%;height:auto;border:0;" />' + body_html


def _embed_images(body_html: str) -> tuple[str, list]:
    """Replace local/data: image URLs with cid: references and return MIME parts.

    Returns (updated_html, [MIMEImage parts]).
    - /static/uploads/... URLs  → read from disk
    - data:image/...;base64,... → decoded inline
    - External https:// URLs    → left untouched
    """
    parts = []
    counter = [0]

    def _repl(m):
        prefix, src, suffix = m.group(1), m.group(2), m.group(3)
        img_data = None
        subtype = "png"

        if "/static/uploads/" in src:
            fname = src.rsplit("/static/uploads/", 1)[-1].split("?")[0]
            fp = _UPLOADS_DIR / fname
            if not fp.exists():
                return m.group(0)
            img_data = fp.read_bytes()
            ext = fp.suffix.lstrip(".").lower()
            subtype = {"jpg": "jpeg", "svg": "svg+xml"}.get(ext, ext)

        elif src.startswith("data:image/"):
            try:
                hdr, b64 = src.split(",", 1)
                subtype = hdr.split(";")[0].split("/")[1]
                img_data = base64.b64decode(b64)
            except Exception:
                return m.group(0)

        if img_data is None:
            return m.group(0)  # external URL – leave as-is

        cid = f"img{counter[0]}@phishshield"
        counter[0] += 1
        part = MIMEImage(img_data, _subtype=subtype)
        part.add_header("Content-ID", f"<{cid}>")
        part.add_header("Content-Disposition", "inline")
        parts.append(part)
        return f"{prefix}cid:{cid}{suffix}"

    updated = _IMG_SRC_RE.sub(_repl, body_html)
    return updated, parts


def _send_via_smtp(to_email: str, subject: str, body_html: str, sender_display_name: str,
                   cfg: dict, _conn: smtplib.SMTP | None = None) -> None:
    """Send via Gmail or Outlook SMTP with CID-embedded images.

    Any <img src> pointing to our /static/uploads/ folder or using data: URLs
    is automatically embedded as an inline MIME attachment so images display
    in all email clients without external hosting.
    """
    # Embed local/data images as CID parts
    body_html, img_parts = _embed_images(body_html)
    plaintext = _html_to_plaintext(body_html)

    if img_parts:
        # multipart/related wraps HTML + inline images
        msg = MIMEMultipart("related")
        msg_alt = MIMEMultipart("alternative")
        msg_alt.attach(MIMEText(plaintext, "plain"))  # plain MUST precede html
        msg_alt.attach(MIMEText(body_html, "html"))
        msg.attach(msg_alt)
        for part in img_parts:
            msg.attach(part)
    else:
        msg = MIMEMultipart("alternative")
        msg.attach(MIMEText(plaintext, "plain"))  # plain MUST precede html
        msg.attach(MIMEText(body_html, "html"))

    msg["Subject"] = subject
    msg["From"] = formataddr((sender_display_name, cfg["smtp_from_email"]))
    msg["To"] = to_email

    if _conn is not None:
        _conn.send_message(msg)
    elif cfg["smtp_use_ssl"]:                       # port 465 – Gmail SSL
        with smtplib.SMTP_SSL(cfg["smtp_host"], cfg["smtp_port"], timeout=30) as s:
            s.login(cfg["smtp_username"], cfg["smtp_password"])
            s.send_message(msg)
    else:                                           # port 587 – STARTTLS
        with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=30) as s:
            s.ehlo()
            s.starttls()
            s.ehlo()
            s.login(cfg["smtp_username"], cfg["smtp_password"])
            s.send_message(msg)


def _send_via_resend(to_email: str, subject: str, body_html: str, sender_display_name: str,
                     cfg: dict, reply_to: str | None = None) -> None:
    """Send via Resend's HTTPS API - see _default_email_config() for why
    this is preferred over SMTP on this host."""
    api_key = cfg.get("resend_api_key")
    from_email = cfg.get("resend_from_email")
    if not api_key or not from_email:
        raise RuntimeError("Resend is not configured (missing RESEND_API_KEY / PLATFORM_EMAIL_FROM)")
    payload = {
        "from": f"{sender_display_name} <{from_email}>",
        "to": to_email,
        "subject": subject,
        "html": body_html,
        "text": _html_to_plaintext(body_html),
    }
    if reply_to:
        payload["reply_to"] = reply_to
    resp = requests.post(
        "https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {api_key}"},
        json=payload,
        timeout=15,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"Resend error {resp.status_code}: {resp.text}")


def _send_email(to_email: str, subject: str, body_html: str, sender_display_name: str,
                cfg: dict, _conn: smtplib.SMTP | None = None, reply_to: str | None = None) -> None:
    """Route to the configured email provider."""
    if cfg["provider"] == 'resend':
        _send_via_resend(to_email, subject, body_html, sender_display_name, cfg, reply_to=reply_to)
    elif cfg["provider"] == 'sendgrid':
        _send_via_sendgrid(to_email, subject, body_html, sender_display_name, cfg)
    else:  # gmail / outlook
        _send_via_smtp(to_email, subject, body_html, sender_display_name, cfg, _conn=_conn)


_TRACKING_PIXEL = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
    b"\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00"
    b"\x00\x0cIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18"
    b"\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def _is_valid_http_url(url: str) -> bool:
    """http(s) only, with an actual host - rejects javascript:, data:, bare
    strings like "not a url", and scheme-less input that urlparse would
    otherwise happily call "valid" with an empty netloc."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


# Letters, digits, whitespace, and the punctuation that actually shows up in
# real addresses (, . - / ' # &); deliberately excludes ! @ and everything
# else that isn't. Matches the onboarding form's client-side rule exactly -
# kept here, not inline, since it's also applied server-side below.
_ADDRESS_RE = re.compile(r"^[A-Za-z0-9\s,.\-/'#&]{5,300}$")

# Must match EMPLOYEE_RANGES in phishshield/app/onboarding/[token]/page.tsx
# exactly - that dropdown is the only source of this value, so anything
# else here means the request didn't come from it.
EMPLOYEE_RANGE_OPTIONS = {'1-50', '51-100', '101-200', '201-300', '301-500', '501-750', '751-1000', '1000+'}

# ---------------------------------------------------------------------------
# CORS – applied globally via after_request
# ---------------------------------------------------------------------------

# Wildcard origins can't be combined with credentialed requests (cookies), which
# the Clerk-backed session flow requires, so allow-list specific frontend origins.
# Add production frontend URLs via the ALLOWED_ORIGINS env var (comma-separated).
_ALLOWED_ORIGINS = {"http://localhost:3000"} | {
    o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()
}


@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin in _ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Key, Authorization, X-Switch-Tenant"
    return response


# ---------------------------------------------------------------------------
# Global error handlers – always return JSON, never HTML
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return _json_response({"error": "Not found"}, 404)


@app.errorhandler(405)
def method_not_allowed(e):
    return _json_response({"error": "Method not allowed"}, 405)


@app.errorhandler(413)
def request_entity_too_large(e):
    # Hit when a request exceeds MAX_CONTENT_LENGTH - without this, Flask's
    # default 413 response is an HTML page, which the frontend's JSON-only
    # error handling (fetcher() in lib/api.ts) can't parse into a message.
    return _json_response({"error": "Upload is too large for the server to accept"}, 413)


@app.errorhandler(500)
def internal_error(e):
    logging.error(f"Unhandled 500: {e}")
    return _json_response({"error": "Internal server error"}, 500)


@app.errorhandler(Exception)
def handle_exception(e):
    logging.error(f"Unhandled exception: {e}", exc_info=True)
    return _json_response({"error": "Internal server error"}, 500)


# ---------------------------------------------------------------------------
# RBAC – Role-based access control
# ---------------------------------------------------------------------------

_ROLE_PERMISSIONS = {
    "super_admin":     {"dashboard", "view_campaigns", "create_campaign", "view_recipients", "add_recipients", "send", "report", "manage_users",
                         "manage_employees", "manage_templates", "manage_settings", "view_audit_logs", "manage_tenants"},
    "admin":           {"dashboard", "view_campaigns", "create_campaign", "view_recipients", "add_recipients", "send", "report", "manage_users",
                         "manage_employees", "manage_templates", "manage_settings", "view_audit_logs"},
    "operator":        {"dashboard", "view_campaigns", "create_campaign", "view_recipients", "add_recipients", "send", "report",
                         "manage_employees", "manage_templates", "view_audit_logs"},
    "auditor":         {"dashboard", "view_campaigns", "view_recipients", "report", "view_audit_logs"},
    "template_author": {"view_campaigns", "create_campaign", "manage_templates"},
}

_ROLE_LABELS = {
    "super_admin": "Super Admin",
    "admin": "Admin",
    "operator": "Operator",
    "auditor": "Auditor",
    "template_author": "Template Author",
}


def _generate_session_token(user: dict) -> str:
    payload = {
        "sub": user["id"], "email": user["email"], "role": user["role"],
        "tenant_id": user.get("tenant_id"), "name": user.get("display_name") or user["email"],
        "iat": datetime.now(timezone.utc), "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return pyjwt.encode(payload, config.SECRET_KEY, algorithm="HS256")


def _get_session_info() -> dict | None:
    # X-Admin-Key carries a signed JWT issued by /api/auth/login - stateless,
    # so no server-side session lookup is needed on every request. Replaces
    # the old Clerk-cookie check entirely.
    provided = request.headers.get("X-Admin-Key") or ""
    if not provided:
        return None
    try:
        payload = pyjwt.decode(provided, config.SECRET_KEY, algorithms=["HS256"])
    except Exception:
        return None
    role = payload.get("role")
    if role not in _ROLE_LABELS:
        return None
    return {"role": role, "username": payload.get("name") or payload.get("email", "User"),
            "label": _ROLE_LABELS.get(role, role),
            "tenant_id": payload.get("tenant_id") or "default",
            "user_id": payload.get("sub")}


def _get_role() -> str | None:
    info = _get_session_info()
    return info["role"] if info else None


def _get_tenant_id() -> str:
    """Which company's data the current admin should see. Super Admin routes
    that operate across all tenants never call this - everything else does,
    including passing it into PhishingCampaignService/TenantService so every
    query is scoped automatically."""
    info = _get_session_info()
    return info["tenant_id"] if info else "default"


def _can(role: str | None, permission: str) -> bool:
    return bool(role and permission in _ROLE_PERMISSIONS.get(role, set()))


def _json_response(data, status_code: int = 200):
    return make_response(jsonify(data), status_code)


def _unauthorized():
    return _json_response({"error": "Unauthorized – provide a valid X-Admin-Key header"}, 401)


def _forbidden(permission: str):
    return _json_response({"error": f"Forbidden – your role does not allow '{permission}'"}, 403)


def _log_audit(category: str, message: str) -> None:
    # Best-effort – a logging failure should never break the action it's recording.
    try:
        info = _get_session_info()
        actor = info["username"] if info else "system"
        tenant_id = info["tenant_id"] if info else "default"
        TenantService(tenant_id=tenant_id).create_audit_log(
            actor=actor, category=category, message=message,
            ip_address=request.remote_addr or "",
        )
    except Exception as exc:
        logging.error(f"Audit log write failed: {exc}", exc_info=True)


# ---------------------------------------------------------------------------
# IST time-based greeting helpers
# ---------------------------------------------------------------------------

_IST_OFFSET = timedelta(hours=5, minutes=30)


def _ist_greeting() -> str:
    ist_hour = (datetime.now(timezone.utc) + _IST_OFFSET).hour
    if 5 <= ist_hour < 12:
        return "Good Morning"
    elif 12 <= ist_hour < 17:
        return "Good Afternoon"
    elif 17 <= ist_hour < 21:
        return "Good Evening"
    return "Good Night"


def _first_name(full_name: str, contact: str = "") -> str:
    """First name for a greeting. Recipients imported with only an address get
    name == address, so never greet with a raw email or phone number: fall back
    to a cleaned local-part (john.doe@ -> John) or a neutral "there"."""
    name = (full_name or "").strip()
    contact = (contact or "").strip()
    looks_like_contact = (
        not name or "@" in name or name == contact or name.replace("+", "").replace(" ", "").isdigit()
    )
    if looks_like_contact:
        local = (contact or name).split("@")[0]
        token = re.split(r"[._\-+0-9]+", local)[0] if local else ""
        return token.capitalize() if token else "there"
    return name.split()[0]


def _display_name(full_name: str, contact: str = "") -> str:
    """Friendly name for {{name}} - like _first_name but keeps a full real name
    when one exists, and never echoes a raw address."""
    name = (full_name or "").strip()
    contact = (contact or "").strip()
    if not name or "@" in name or name == contact or name.replace("+", "").replace(" ", "").isdigit():
        return _first_name(full_name, contact)
    return name


# ---------------------------------------------------------------------------
# Email validation – DNS/MX + SMTP RCPT TO check
# ---------------------------------------------------------------------------

# Cache MX lookups to avoid repeated DNS queries for the same domain
_mx_cache: dict[str, list[str] | None] = {}


def _get_mx_hosts(domain: str) -> list[str] | None:
    """Return list of MX hostnames for a domain, or None if no MX records exist."""
    if domain in _mx_cache:
        return _mx_cache[domain]
    try:
        answers = dns.resolver.resolve(domain, 'MX', lifetime=10)
        hosts = sorted(answers, key=lambda r: r.preference)
        result = [str(r.exchange).rstrip('.') for r in hosts]
        _mx_cache[domain] = result if result else None
        return _mx_cache[domain]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        _mx_cache[domain] = None
        return None
    except (dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout):
        # No MX but domain might exist – try A record fallback
        try:
            dns.resolver.resolve(domain, 'A', lifetime=5)
            _mx_cache[domain] = [domain]
            return _mx_cache[domain]
        except Exception:
            _mx_cache[domain] = None
            return None
    except Exception:
        return None  # Don't cache transient errors


def _validate_email_address(email: str) -> dict:
    """Validate a single email address.

    Returns dict with keys:
      - email: the email address
      - valid: True/False
      - status: 'valid', 'invalid_format', 'invalid_domain', 'undeliverable', 'unknown'
      - reason: human-readable reason
    """
    email = email.strip().lower()

    # 1. Format check
    if not _EMAIL_RE.match(email):
        return {"email": email, "valid": False, "status": "invalid_format",
                "reason": "Invalid email format"}

    domain = email.split("@", 1)[1]

    # 2. DNS/MX check – does the domain accept email?
    mx_hosts = _get_mx_hosts(domain)
    if mx_hosts is None:
        return {"email": email, "valid": False, "status": "invalid_domain",
                "reason": f"Domain '{domain}' does not exist or has no mail server (MX record)"}

    # 3. SMTP RCPT TO check – does the mailbox exist?
    from_addr = config.SMTP_FROM_EMAIL or config.SENDGRID_FROM_EMAIL or "test@example.com"
    for mx_host in mx_hosts[:2]:  # Try top 2 MX servers
        try:
            with smtplib.SMTP(mx_host, 25, timeout=10) as smtp:
                smtp.ehlo("phishshield.local")
                code, _ = smtp.mail(from_addr)
                if code != 250:
                    continue
                code, message = smtp.rcpt(email)
                smtp.rset()
                if code == 250:
                    return {"email": email, "valid": True, "status": "valid",
                            "reason": "Email address is valid and deliverable"}
                elif code == 550 or code == 551 or code == 553:
                    return {"email": email, "valid": False, "status": "undeliverable",
                            "reason": f"Mailbox does not exist ({code}: {message.decode(errors='replace')})"}
                elif code == 452 or code == 421:
                    # Temporary error – can't confirm but domain is valid
                    return {"email": email, "valid": True, "status": "unknown",
                            "reason": "Mail server busy – domain is valid but mailbox could not be verified"}
                else:
                    return {"email": email, "valid": True, "status": "unknown",
                            "reason": f"Mail server returned {code} – domain valid, mailbox unverified"}
        except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError,
                ConnectionRefusedError, OSError, TimeoutError):
            continue
        except Exception:
            continue

    # Could not connect to any MX server for RCPT check – domain is valid though
    return {"email": email, "valid": True, "status": "unknown",
            "reason": f"Domain '{domain}' has mail servers but could not verify mailbox (port 25 blocked or server rejected)"}


def _dispatch_single_email(svc: PhishingCampaignService, campaign: dict, recipient: dict,
                           email_cfg: dict | None = None, _conn: smtplib.SMTP | None = None) -> None:
    email_cfg = email_cfg or _resolve_email_config(campaign.get("email_config_id"), tenant_id=campaign.get("tenant_id", "default"))
    phishing_cfg = config.get_phishing_config()
    base_url = phishing_cfg["base_url"].rstrip("/")

    github_pages_url = phishing_cfg.get("github_pages_url", "").rstrip("/")
    redirect_url = (campaign.get("redirect_url") or "").strip() or "https://login.microsoftonline.com"
    if github_pages_url:
        from urllib.parse import quote as _urlencode
        click_track_url = (
            f"{github_pages_url}/?"
            f"t={recipient['tracking_token']}"
            f"&api={_urlencode(base_url, safe='')}"
            f"&r={_urlencode(redirect_url, safe='')}"
        )
    else:
        # Send recipients to the company-branded awareness landing page (a
        # simulated sign-in that looks like their own portal). After they
        # "sign in" they see the phishing-awareness message, whose final
        # "real sign-in" button goes to the campaign's Step-4 redirect URL.
        click_track_url = f"{base_url}/auth/verify/{recipient['tracking_token']}"

    body_html = campaign["body_html"]
    first_name = _first_name(recipient.get("name"), recipient["email"])
    greeting = _ist_greeting()
    body_html = (body_html
                 .replace("{{name}}", _display_name(recipient.get("name"), recipient["email"]))
                 .replace("{{first_name}}", first_name)
                 .replace("{{greeting}}", greeting)
                 .replace("{{email}}", recipient["email"])
                 .replace("{{phishing_link}}", click_track_url))

    # Quishing (QR phishing): {{qr_code}} becomes an image whose QR encodes the
    # same tracked verify URL the click button uses, so scanning the code with
    # a phone records exactly like a click. Only built when the template uses it.
    if "{{qr_code}}" in body_html:
        qr_src = f"{base_url}/api/phish/qr/{recipient['tracking_token']}.png"
        scan_url = f"{base_url}/q/{recipient['tracking_token']}"
        # The QR encodes scan_url, AND the image + a fallback link point to it,
        # so a recipient reading the mail on the SAME phone (who cannot scan
        # their own screen) can just tap instead. Tap or scan both record alike.
        qr_block = (
            f'<a href="{scan_url}" target="_blank" style="text-decoration:none;">'
            f'<img src="{qr_src}" width="190" height="190" '
            f'alt="Scan or tap this QR code to continue" '
            f'style="display:block;border:1px solid #e5e7eb;border-radius:12px;'
            f'padding:10px;background:#ffffff;" /></a>'
            f'<div style="margin-top:10px;font-size:12px;color:#6b7280;">'
            f'On your phone? <a href="{scan_url}" '
            f'style="color:#2563eb;font-weight:600;text-decoration:underline;">'
            f'Tap here instead of scanning &rarr;</a></div>')
        body_html = body_html.replace("{{qr_code}}", qr_block)

    # Department-aware personalisation. Only looked up when the template
    # actually references these tokens, so ordinary templates pay nothing.
    # The department comes from the recipient's employee record in this
    # campaign's tenant, with graceful fallbacks when it isn't on file.
    # Done before the body is handed off so the plain-text alternative that
    # _send_email derives from it is substituted too.
    if "{{department}}" in body_html or "{{dept_document}}" in body_html:
        dept = ""
        _tid = campaign.get("tenant_id", "default")
        if _tid and _tid != "default":
            try:
                dept = TenantService(tenant_id=_tid).get_department_by_email(recipient["email"])
            except Exception:
                dept = ""
        dept_label = dept or "Not specified"
        dept_document = f"{dept} - Confidential.xlsx" if dept else "Confidential Document.xlsx"
        body_html = (body_html
                     .replace("{{department}}", dept_label)
                     .replace("{{dept_document}}", dept_document))

    # Invisible open-tracking pixel: records an "open" as soon as the email
    # is rendered, independently of any click, so the open rate moves before
    # and separately from the click rate. /api/track/open applies its own
    # bot-UA + _MIN_OPEN_DELAY_SEC guards so scanners/auto-prefetch don't
    # inflate it. mark_clicked() still promotes a click to "opened" too, so a
    # click counts as an open even when the image is blocked by the client.
    tracking_pixel_url = f"{base_url}/api/track/open/{recipient['tracking_token']}"
    pixel_img = f'<img src="{tracking_pixel_url}" width="1" height="1" style="display:none" alt="" />'
    if "</body>" in body_html.lower():
        body_html = body_html.replace("</body>", f"{pixel_img}</body>")
        body_html = body_html.replace("</BODY>", f"{pixel_img}</BODY>")
    else:
        body_html = body_html + pixel_img

    # Default the sender identity to the company that's actually running
    # this simulation (captured at onboarding) instead of a hardcoded
    # generic name/address, unless the campaign set its own sender_name.
    tenant_id = campaign.get("tenant_id", "default")
    sender_display_name = campaign.get("sender_name") or "Security Team"
    reply_to = None
    if tenant_id != "default":
        tenant = TenantService().get_tenant(tenant_id)
        if tenant:
            if not campaign.get("sender_name"):
                sender_display_name = f"{tenant['company_name']} Security Team"
            reply_to = tenant.get("contact_email") or None

    retries = max(1, config.SEND_RETRY_COUNT)
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            _send_email(
                to_email=recipient["email"],
                subject=campaign["subject"],
                body_html=body_html,
                sender_display_name=sender_display_name,
                cfg=email_cfg,
                _conn=_conn,
                reply_to=reply_to,
            )
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            if attempt >= retries or (not _is_transient_send_error(exc)):
                break
            wait_s = _retry_delay(attempt)
            logging.warning(
                f"Transient send error for {recipient['email']} (attempt {attempt}/{retries}): {exc}. "
                f"Retrying in {wait_s:.2f}s"
            )
            time.sleep(wait_s)

    if last_exc is not None:
        raise last_exc

    svc.mark_sent(campaign["id"], recipient["email"])
    logging.info(f"Email sent -> {recipient['email']} (campaign {campaign['id']})")


def _dispatch_single_whatsapp(svc: PhishingCampaignService, campaign: dict, recipient: dict,
                              whatsapp_cfg: dict | None = None) -> None:
    """WhatsApp counterpart of _dispatch_single_email - same retry/backoff
    shape via SEND_RETRY_COUNT/SEND_RETRY_BASE_SEC, same mark_sent/mark_failed
    bookkeeping. The phone number lives in recipient['phone']; recipient['email']
    holds the same normalized number as the dedup identity key (see
    PhishingCampaignService.add_recipients), which is what mark_sent/mark_failed
    match against."""
    whatsapp_cfg = whatsapp_cfg or _resolve_whatsapp_config(
        campaign.get("whatsapp_config_id"), tenant_id=campaign.get("tenant_id", "default")
    )
    phishing_cfg = config.get_phishing_config()
    base_url = phishing_cfg["base_url"].rstrip("/")
    click_track_url = f"{base_url}/auth/verify/{recipient['tracking_token']}"

    phone = recipient.get("phone") or recipient["email"]
    message = campaign.get("message_body") or ""
    first_name = _first_name(recipient.get("name"), phone)
    greeting = _ist_greeting()
    message = (message
               .replace("{{name}}", _display_name(recipient.get("name"), phone))
               .replace("{{first_name}}", first_name)
               .replace("{{greeting}}", greeting)
               .replace("{{phishing_link}}", click_track_url))

    retries = max(1, config.SEND_RETRY_COUNT)
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            _send_via_twilio_whatsapp(phone, message, whatsapp_cfg)
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            if attempt >= retries or (not _is_transient_send_error(exc)):
                break
            wait_s = _retry_delay(attempt)
            logging.warning(
                f"Transient WhatsApp send error for {phone} (attempt {attempt}/{retries}): {exc}. "
                f"Retrying in {wait_s:.2f}s"
            )
            time.sleep(wait_s)

    if last_exc is not None:
        raise last_exc

    svc.mark_sent(campaign["id"], recipient["email"])
    logging.info(f"WhatsApp sent -> {phone} (campaign {campaign['id']})")


def _send_whatsapp_batch(svc, campaign, recipients, label="Send"):
    """WhatsApp counterpart of _send_batch. Twilio's REST API is stateless
    per-request (no persistent connection to reuse like SMTP), so this is
    simpler: same pacing (SEND_DELAY_SEC) and per-recipient retry, just no
    connection-reuse/reconnect branch."""
    sent_count = 0
    failed_count = 0
    errors = []
    cfg = _resolve_whatsapp_config(campaign.get("whatsapp_config_id"), tenant_id=campaign.get("tenant_id", "default"))
    for i, r in enumerate(recipients):
        try:
            _dispatch_single_whatsapp(svc, campaign, r, cfg)
            sent_count += 1
        except Exception as exc:
            phone = r.get("phone") or r.get("email")
            logging.error(f"{label} failed to {phone}: {exc}")
            svc.mark_failed(campaign["id"], r["email"], str(exc))
            failed_count += 1
            errors.append(str(exc))
        if i < len(recipients) - 1:
            time.sleep(max(0.0, config.SEND_DELAY_SEC))
    return sent_count, failed_count, errors


def _validate_email_dns_only(email: str) -> dict:
    """Fast validation for bulk sends: format + DNS/MX only."""
    email = (email or "").strip().lower()
    if not _EMAIL_RE.match(email):
        return {
            "email": email,
            "valid": False,
            "status": "invalid_format",
            "reason": "Invalid email format",
        }
    domain = email.split("@", 1)[1]
    mx_hosts = _get_mx_hosts(domain)
    if mx_hosts is None:
        return {
            "email": email,
            "valid": False,
            "status": "invalid_domain",
            "reason": f"Domain '{domain}' does not exist or has no mail server (MX record)",
        }
    return {
        "email": email,
        "valid": True,
        "status": "valid",
        "reason": "Domain has valid mail server (MX)",
    }


def _js_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "").replace("\r", "")


def _clerk_frontend_api(publishable_key: str) -> str:
    """Decode the Clerk Frontend API domain embedded in a publishable key.

    Clerk publishable keys are 'pk_test_' or 'pk_live_' followed by a
    base64-encoded '<frontend-api-domain>$'.
    """
    if not publishable_key:
        return ""
    try:
        _, _, encoded = publishable_key.split("_", 2)
        padded = encoded + "=" * (-len(encoded) % 4)
        return base64.b64decode(padded).decode("utf-8").rstrip("$")
    except Exception:
        return ""


# ===========================================================================
# ROUTES
# ===========================================================================

# ---------------------------------------------------------------------------
# Admin UI
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def root_redirect():
    return Response(status=302, headers={"Location": "/api/phish/ui"})


@app.route("/api/phish/ui", methods=["GET"])
def admin_ui():
    html_path = Path(__file__).parent / "static" / "admin_ui.html"
    if not html_path.exists():
        return "Admin UI not found", 404
    html = html_path.read_text(encoding="utf-8")
    html = html.replace("__CLERK_PUBLISHABLE_KEY__", _js_escape(config.CLERK_PUBLISHABLE_KEY))
    html = html.replace("__CLERK_FRONTEND_API__", _js_escape(_clerk_frontend_api(config.CLERK_PUBLISHABLE_KEY)))
    return Response(html, mimetype="text/html")


# ---------------------------------------------------------------------------
# Role check – /api/phish/me
# ---------------------------------------------------------------------------

@app.route("/api/phish/me", methods=["GET", "OPTIONS"])
def phish_me():
    if request.method == "OPTIONS":
        return "", 200
    info = _get_session_info()
    if not info:
        return _json_response({"error": "Invalid or missing key"}, 401)
    return _json_response({"role": info["role"], "label": info["label"], "username": info.get("username", "")})


# Authentication (login/logout) and user/role management now live entirely in
# Clerk: sign-in is handled by auth_clerk_bp (/api/auth/clerk/*), and roles are
# assigned per-user in the Clerk Dashboard via public_metadata.role.


# ---------------------------------------------------------------------------
# Campaign CRUD
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns", methods=["GET", "POST", "OPTIONS"])
def campaigns():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if request.method == "GET":
        if not _can(role, "view_campaigns"):
            return _unauthorized() if not role else _forbidden("view_campaigns")
    else:
        if not _can(role, "create_campaign"):
            return _unauthorized() if not role else _forbidden("create_campaign")
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        if request.method == "GET":
            return _json_response(svc.list_campaigns())
        try:
            body = request.get_json(force=True)
        except Exception:
            return _json_response({"error": "Invalid JSON body"}, 400)
        name = (body.get("name") or "").strip()
        channel = (body.get("channel") or "email").strip().lower()
        if channel not in ("email", "whatsapp"):
            return _json_response({"error": "channel must be 'email' or 'whatsapp'"}, 400)
        if len(name) > 200:
            return _json_response({"error": "Campaign name must be 200 characters or fewer"}, 400)
        sender_name = (body.get("sender_name") or "Security Team").strip()
        if len(sender_name) > 100:
            return _json_response({"error": "Sender name must be 100 characters or fewer"}, 400)
        redirect_url = (body.get("redirect_url") or "").strip()
        if redirect_url and not _is_valid_http_url(redirect_url):
            return _json_response({"error": "Redirect URL must be a valid http:// or https:// URL"}, 400)
        training_url = (body.get("training_url") or "").strip()
        # An uploaded video's own URL (always our domain) needs no extra
        # check here - only validate when it looks like a hand-typed link.
        if training_url and not training_url.startswith(config.PHISHING_BASE_URL) and not _is_valid_http_url(training_url):
            return _json_response({"error": "Training resource must be a valid http:// or https:// URL"}, 400)
        email_config_id = (body.get("email_config_id") or "").strip() or None
        whatsapp_config_id = (body.get("whatsapp_config_id") or "").strip() or None

        if channel == "whatsapp":
            message_body = (body.get("message_body") or "").strip()
            if not name or not message_body:
                return _json_response({"error": "name and message_body are required for WhatsApp campaigns"}, 400)
            if len(message_body) > 4096:
                return _json_response({"error": "Message body must be 4096 characters or fewer"}, 400)
            campaign = svc.create_campaign(
                name, subject="", body_html="", sender_name=sender_name, redirect_url=redirect_url,
                channel="whatsapp", whatsapp_config_id=whatsapp_config_id, message_body=message_body,
                training_url=training_url,
            )
        else:
            subject = (body.get("subject") or "").strip()
            body_html = (body.get("body_html") or "").strip()
            if not name or not subject or not body_html:
                return _json_response({"error": "name, subject, and body_html are required"}, 400)
            if len(subject) > 300:
                return _json_response({"error": "Subject must be 300 characters or fewer"}, 400)
            # Independent of whatever the frontend preview shows - the header
            # image becomes part of the stored body_html itself, so every
            # send path (Resend/SendGrid/SMTP) includes it with no further
            # wiring needed. See _inject_header_image for the exact rules.
            header_image_url = (body.get("header_image_url") or "").strip()
            body_html = _inject_header_image(body_html, header_image_url)
            campaign = svc.create_campaign(name, subject, body_html, sender_name, redirect_url, email_config_id,
                                           channel="email", training_url=training_url)
        _log_audit("CAMPAIGN", f"Campaign \"{name}\" created")
        return _json_response(campaign, 201)
    except Exception as exc:
        logging.error(f"Campaigns error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


@app.route("/api/phish/campaigns/<campaign_id>", methods=["GET", "DELETE", "PATCH", "PUT", "OPTIONS"])
def campaign_detail(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if request.method in ("PATCH", "PUT"):
        if not _can(role, "create_campaign"):
            return _unauthorized() if not role else _forbidden("edit_campaign")
        body = request.get_json(force=True, silent=True) or {}
        fields = {k: body[k] for k in ("name", "subject", "body_html", "sender_name",
                                        "redirect_url", "training_url", "email_config_id") if k in body}
        # Same rules as creating a campaign - PATCH is the other write path
        # into these same columns and must not be a way to bypass them.
        if "name" in fields and len((fields["name"] or "").strip()) > 200:
            return _json_response({"error": "Campaign name must be 200 characters or fewer"}, 400)
        if "subject" in fields and len((fields["subject"] or "").strip()) > 300:
            return _json_response({"error": "Subject must be 300 characters or fewer"}, 400)
        if "sender_name" in fields and len((fields["sender_name"] or "").strip()) > 100:
            return _json_response({"error": "Sender name must be 100 characters or fewer"}, 400)
        redirect_url = (fields.get("redirect_url") or "").strip()
        if redirect_url and not _is_valid_http_url(redirect_url):
            return _json_response({"error": "Redirect URL must be a valid http:// or https:// URL"}, 400)
        training_url = (fields.get("training_url") or "").strip()
        if training_url and not training_url.startswith(config.PHISHING_BASE_URL) and not _is_valid_http_url(training_url):
            return _json_response({"error": "Training resource must be a valid http:// or https:// URL"}, 400)
        if "body_html" in fields:
            fields["body_html"] = _inject_header_image(fields["body_html"], (body.get("header_image_url") or "").strip())
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        try:
            updated = svc.update_campaign(campaign_id, fields)
        except ValueError as exc:
            return _json_response({"error": str(exc)}, 409)
        if not updated:
            return _json_response({"error": "Campaign not found"}, 404)
        _log_audit("CAMPAIGN", f"Campaign \"{updated.get('name', campaign_id)}\" updated")
        return _json_response(updated)
    if request.method == "DELETE":
        if not _can(role, "create_campaign"):
            return _unauthorized() if not role else _forbidden("delete_campaign")
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        existing = svc.get_campaign(campaign_id)
        ok = svc.delete_campaign(campaign_id)
        if not ok:
            return _json_response({"error": "Campaign not found"}, 404)
        _log_audit("CAMPAIGN", f"Campaign \"{existing['name'] if existing else campaign_id}\" deleted")
        return _json_response({"message": "Campaign deleted"})
    if not _can(role, "view_campaigns"):
        return _unauthorized() if not role else _forbidden("view_campaigns")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    stats = svc.get_dashboard_stats(campaign_id)
    if not stats:
        return _json_response({"error": "Campaign not found"}, 404)
    return _json_response(stats)


# ---------------------------------------------------------------------------
# Recipients
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/recipients", methods=["GET", "POST", "OPTIONS"])
def recipients(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if request.method == "GET":
        if not _can(role, "view_recipients"):
            return _unauthorized() if not role else _forbidden("view_recipients")
    else:
        if not _can(role, "add_recipients"):
            return _unauthorized() if not role else _forbidden("add_recipients")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())

    def _masked(recipients_list):
        out = []
        for r in recipients_list:
            r = dict(r)
            if r.get("phone"):
                r["phone"] = mask_phone(r["phone"])
            out.append(r)
        return out

    if request.method == "GET":
        return _json_response(_masked(svc.list_recipients(campaign_id)))
    try:
        body = request.get_json(force=True)
    except Exception:
        return _json_response({"error": "Invalid JSON body"}, 400)
    raw_list = body.get("recipients", [])
    if not isinstance(raw_list, list):
        return _json_response({"error": "'recipients' must be a list"}, 400)

    campaign = svc.get_campaign(campaign_id)
    is_whatsapp = bool(campaign) and campaign.get("channel") == "whatsapp"

    valid = []
    invalid = []
    warnings = []
    if is_whatsapp:
        for item in raw_list:
            phone = (item.get("phone") or "").strip()
            if not _E164_RE.match(phone):
                invalid.append(phone)
                warnings.append(f"{phone or '(empty)'}: must be a valid E.164 number, e.g. +919876543210")
                continue
            valid.append({"phone": phone, "name": item.get("name", phone)})
    else:
        for item in raw_list:
            email = (item.get("email") or "").strip().lower()
            if not _EMAIL_RE.match(email):
                invalid.append(email)
                continue
            # Quick DNS/MX domain check (no SMTP probe – keep it fast)
            domain = email.split("@", 1)[1]
            mx_hosts = _get_mx_hosts(domain)
            if mx_hosts is None:
                invalid.append(email)
                warnings.append(f"{email}: domain '{domain}' has no mail server (MX record)")
                continue
            valid.append({"email": email, "name": item.get("name", email)})
    if not valid:
        return _json_response({"error": "No valid recipients provided", "invalid": invalid,
                                "warnings": warnings}, 400)
    created = svc.add_recipients(campaign_id, valid)
    result = {"added": len(created), "invalid": invalid, "recipients": _masked(created)}
    if warnings:
        result["warnings"] = warnings
    if created:
        campaign_label = campaign["name"] if campaign else campaign_id
        _log_audit("CAMPAIGN", f"{len(created)} recipient(s) added to campaign \"{campaign_label}\"")
    return _json_response(result, 201)


@app.route("/api/phish/campaigns/<campaign_id>/recipients/<recipient_id>", methods=["DELETE", "OPTIONS"])
def delete_recipient(campaign_id, recipient_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "add_recipients"):
        return _unauthorized() if not role else _forbidden("add_recipients")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    target = next((r for r in svc.list_recipients(campaign_id) if r["id"] == recipient_id), None)
    ok = svc.delete_recipient(recipient_id)
    if not ok:
        return _json_response({"error": "Recipient not found"}, 404)
    if target:
        _log_audit("CAMPAIGN", f"Recipient \"{target['email']}\" removed from campaign")
    return _json_response({"message": "Recipient deleted"})


# ---------------------------------------------------------------------------
# Validate recipients – DNS/MX + SMTP mailbox check
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/validate", methods=["POST", "OPTIONS"])
def validate_recipients(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    recipients_list = svc.list_recipients(campaign_id)
    if not recipients_list:
        return _json_response({"error": "No recipients to validate"}, 400)

    results = []
    invalid_count = 0
    valid_count = 0
    for r in recipients_list:
        # Skip already-opened/clicked recipients – they're obviously valid
        status = (r.get("status") or "").lower()
        if status in ("opened",):
            results.append({"email": r["email"], "valid": True, "status": "valid",
                            "reason": "Already delivered and opened"})
            valid_count += 1
            continue

        check = _validate_email_address(r["email"])
        results.append(check)
        if not check["valid"]:
            invalid_count += 1
            svc.mark_failed(campaign_id, r["email"], f"Validation: {check['reason']}")
        else:
            valid_count += 1

    return _json_response({
        "campaign_id": campaign_id,
        "total": len(results),
        "valid": valid_count,
        "invalid": invalid_count,
        "results": results,
    })


# ---------------------------------------------------------------------------
# Validate a single email address (ad-hoc)
# ---------------------------------------------------------------------------

@app.route("/api/phish/validate-email", methods=["POST", "OPTIONS"])
def validate_email_endpoint():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not role:
        return _unauthorized()
    try:
        body = request.get_json(force=True)
    except Exception:
        return _json_response({"error": "Invalid JSON"}, 400)
    email = (body.get("email") or "").strip().lower()
    if not email:
        return _json_response({"error": "email is required"}, 400)
    result = _validate_email_address(email)
    return _json_response(result)


# ---------------------------------------------------------------------------
# Resend campaign
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/resend", methods=["POST", "OPTIONS"])
def resend_campaign(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    reset_count = svc.reset_for_resend(campaign_id)
    if reset_count == 0:
        return _json_response({"message": "No recipients to resend to"}, 200)
    queued = len(svc.list_recipients(campaign_id))
    started = _start_send_job(campaign_id, label="Resend", queued=queued, do_validate=False,
                               tenant_id=campaign["tenant_id"])
    if not started:
        return _json_response({"error": "A send is already running for this campaign"}, 409)
    _log_audit("CAMPAIGN", f"Campaign \"{campaign['name']}\" resent to {queued} recipient(s)")
    return _json_response({
        "queued": queued,
        "reset": reset_count,
        "campaign_id": campaign_id,
        "state": "queued",
        "message": f"Resend queued for {queued} recipient(s). Running in background."
    }, 202)


# ---------------------------------------------------------------------------
# Send campaign
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/send", methods=["POST", "OPTIONS"])
def send_campaign(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    recipients_list = svc.list_recipients(campaign_id)
    to_send = [r for r in recipients_list if r.get("status") == "pending"]
    if not to_send:
        return _json_response({"message": "No pending recipients – all already sent or none added"}, 200)

    started = _start_send_job(campaign_id, label="Send", queued=len(to_send), do_validate=True,
                               tenant_id=campaign["tenant_id"])
    if not started:
        return _json_response({"error": "A send is already running for this campaign"}, 409)
    _log_audit("CAMPAIGN", f"Campaign \"{campaign['name']}\" launched to {len(to_send)} recipient(s)")
    return _json_response({
        "queued": len(to_send),
        "campaign_id": campaign_id,
        "state": "queued",
        "message": f"Send queued for {len(to_send)} recipient(s). Running in background."
    }, 202)


@app.route("/api/phish/campaigns/<campaign_id>/schedule", methods=["POST", "OPTIONS"])
def schedule_campaign(campaign_id):
    """Set (or clear, with scheduled_at: null) a future send time for a draft
    campaign. A background poller (_scheduler_loop) launches it automatically
    once that time arrives."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    body = request.get_json(force=True, silent=True) or {}
    scheduled_at = body.get("scheduled_at")
    if scheduled_at:
        try:
            parsed = datetime.fromisoformat(str(scheduled_at).replace("Z", "+00:00"))
        except ValueError:
            return _json_response({"error": "scheduled_at must be a valid ISO 8601 datetime"}, 400)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        if parsed <= datetime.now(timezone.utc):
            return _json_response({"error": "scheduled_at must be in the future"}, 400)
        svc.set_scheduled_at(campaign_id, parsed.isoformat())
        _log_audit("CAMPAIGN", f"Campaign \"{campaign['name']}\" scheduled for {parsed.isoformat()}")
        return _json_response({"scheduled_at": parsed.isoformat()})
    svc.set_scheduled_at(campaign_id, None)
    _log_audit("CAMPAIGN", f"Removed schedule for campaign \"{campaign['name']}\"")
    return _json_response({"scheduled_at": None})


@app.route("/api/phish/campaigns/<campaign_id>/send/status", methods=["GET", "OPTIONS"])
def send_campaign_status(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    snap = _job_snapshot(campaign_id)
    if snap:
        return _json_response(snap)

    # No in-memory job - either nothing was ever sent, or the backend
    # process restarted mid-send (deploy, crash, dev-server reload) and lost
    # its tracking dict. Reconstruct real progress from recipient rows
    # instead of reporting "idle", which would hide partial sends.
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign or campaign.get("status") == "draft":
        return _json_response({"campaign_id": campaign_id, "state": "idle"})
    recipients = svc.list_recipients(campaign_id)
    if not recipients:
        return _json_response({"campaign_id": campaign_id, "state": "idle"})
    sent = sum(1 for r in recipients if r.get("status") == "sent")
    failed = sum(1 for r in recipients if r.get("status") == "failed")
    pending = sum(1 for r in recipients if r.get("status") == "pending")
    return _json_response({
        "campaign_id": campaign_id,
        "state": "sending" if pending else "done",
        "sent": sent, "failed": failed, "total": len(recipients),
        "error": "Backend restarted mid-send - some recipients may be stuck pending" if pending else None,
    })


# ---------------------------------------------------------------------------
# Resend ONLY the previously-failed recipients
# (e.g. when Gmail's 2k/day quota dropped some). Flips failed -> pending and
# reuses the exact same background send pipeline as /send, so validation,
# pacing, retries, and batching are identical.
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/resend-failed", methods=["POST", "OPTIONS"])
def resend_failed_campaign(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    cleared = svc.clear_failed_recipients(campaign_id)
    if cleared == 0:
        return _json_response({"message": "No failed recipients to resend"}, 200)
    started = _start_send_job(campaign_id, label="ResendFailed", queued=cleared, do_validate=True,
                               tenant_id=campaign["tenant_id"])
    if not started:
        return _json_response({"error": "A send is already running for this campaign"}, 409)
    _log_audit("CAMPAIGN", f"Campaign \"{campaign['name']}\" resent to {cleared} previously-failed recipient(s)")
    return _json_response({
        "queued": cleared,
        "campaign_id": campaign_id,
        "state": "queued",
        "message": f"Resend queued for {cleared} previously-failed recipient(s). Running in background."
    }, 202)


# ---------------------------------------------------------------------------
# Clear failed recipients
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/failed", methods=["DELETE", "OPTIONS"])
def clear_failed(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    cleared = svc.clear_failed_recipients(campaign_id)
    return _json_response({"cleared": cleared, "campaign_id": campaign_id})


# ---------------------------------------------------------------------------
# Clear duplicate-send counter
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/duplicates", methods=["DELETE", "OPTIONS"])
def clear_duplicates(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "send"):
        return _unauthorized() if not role else _forbidden("send")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    cleared = svc.clear_duplicate_count(campaign_id)
    return _json_response({"cleared": cleared, "campaign_id": campaign_id})


# ---------------------------------------------------------------------------
# Bot / Email-scanner detection
# ---------------------------------------------------------------------------
# Email security scanners (Microsoft Defender Safe Links, Proofpoint, Mimecast,
# Google's GMail prefetcher, etc.) automatically fetch images and pre-click links
# to scan for malware. They produce false "opened" and "clicked" events.
# We filter them out using:
#   1. Known bot User-Agent strings
#   2. Missing Accept headers (real browsers always send them)
#   3. Suspicious request patterns

_BOT_UA_PATTERNS = re.compile(
    # Generic crawler/scanner words
    r"\bbot\b|crawler|spider|\bscanner\b|preview|monitor|"
    # Email security gateways
    r"safelinks|defender(?!\b\s*for\s*end)|proofpoint|mimecast|barracuda|"
    r"forcepoint|symantec|trendmicro|mcafee|sophos|cisco\s*ironport|"
    # Image/link prefetchers
    # NOTE: GmailImageProxy/GoogleImageProxy are deliberately NOT matched here
    # (removed - see git history for the old pattern). Gmail routes every
    # image load, for every real human open, through this same proxy - there
    # is no separate signature that distinguishes a genuine Gmail open from
    # one of Google's own prefetch/scan requests, so blocking it as "bot"
    # was silently discarding essentially all Gmail opens (Gmail being the
    # dominant mail client for most recipient bases). The _MIN_OPEN_DELAY_SEC
    # guard below still filters out near-instant prefetches/prescans.
    r"yahoo!\s*slurp|"
    r"outlooksafelinks|outlookconnector|outlookprotection|outlooksafelink|"
    r"bingpreview|msnbot|"
    # Headless / programmatic clients
    r"headlesschrome|phantomjs|selenium|puppeteer|playwright|"
    r"\bpython\b|\bcurl\b|\bwget\b|httpclient|okhttp|java/|libwww|"
    r"go-http-client|"
    # Social/link-preview bots
    r"facebookexternalhit|whatsapp|slackbot|telegrambot|"
    r"linkpreview|urlchecker|virustotal|urlscan",
    re.IGNORECASE,
)
# NOTE: We deliberately do NOT match "outlook" alone — the new Outlook
# desktop client identifies as "OneOutlook/x.y.z" and is a real user open.
# Only match specific scanner sub-products (OutlookSafeLinks etc.).

# Microsoft data-center IP ranges that host Defender Safe Links scanners.
# Hits from these are pre-click scans, NOT real users. Source: Microsoft
# publishes ranges via the Office 365 endpoint manifest; these are the most
# common ones we've observed in our own logs.
_MS_SCANNER_IP_PREFIXES = (
    "40.92.", "40.93.", "40.107.",
    "52.100.", "52.101.", "52.102.", "52.103.", "52.104.", "52.105.", "52.106.",
    "52.238.78.", "52.238.79.",
    "104.47.",      # Office 365 Exchange Online Protection
    "13.107.",      # Microsoft 365 Common services
    "57.155.170.", "57.155.171.",  # observed in our Defender Safe Links logs
    "4.213.",       # Azure (Defender Safe Links detonation) - observed live
)

# Network owners (ISP/org) of email-security services that fetch or "detonate"
# links before - or instead of - the human. Microsoft Defender Safe Links is
# the big one for Microsoft 365 tenants: it opens the link from Microsoft/Azure
# data centres (which is why a tracking hit can show "Microsoft Corporation" in
# a US data centre seconds after delivery, with a mobile UA, when the real
# recipient is elsewhere). Matching on the network OWNER catches the whole
# provider no matter which IP range they rotate to, instead of chasing
# individual prefixes. These providers never host real recipients, so a match
# is a safe "this is a scanner, don't count it".
_SCANNER_ORG_SUBSTRINGS = (
    "microsoft", "proofpoint", "mimecast", "barracuda", "forcepoint",
    "ironport", "cloudmark", "mailchannels", "fireeye", "area 1",
)

# Minimum seconds that must elapse between sending the email and a tracking
# hit being treated as a real human interaction. Anything faster is almost
# certainly an automated scanner / mail-client image prefetch.
#
# Kept deliberately low: the UA/IP scanner filters above already drop the
# known prefetchers (Defender, Safe Links, proxies), so this only needs to
# swallow the near-instant delivery-time fetch. A 30s window was silently
# discarding genuine opens whenever a recipient opened the mail right away
# (e.g. during a test send), which made the open rate look stuck at the
# click rate. 5s still skips the instant prescan but counts a real open.
_MIN_OPEN_DELAY_SEC = 5
_MIN_CLICK_DELAY_SEC = 10


def _client_ip() -> str:
    """Return the best-guess client IP, honouring X-Forwarded-For (Container
    Apps puts the real client IP as the FIRST entry)."""
    xff = request.headers.get("X-Forwarded-For", "") or ""
    if xff:
        # First IP in the comma-separated list is the original client.
        ip = xff.split(",")[0].strip()
    else:
        ip = request.remote_addr or ""
    # Nginx on this host prepends a stray backslash to the forwarded IP
    # (seen live as "ip=\66.249.84.133" in tracking logs) - strip any
    # leading non-IP characters so prefix checks like startswith("66.249.")
    # against known ranges (Google's image proxy, Microsoft's scanner IPs)
    # actually match instead of silently failing on every request.
    return ip.lstrip("\\").strip()


def _is_ms_scanner_ip(ip: str) -> bool:
    if not ip:
        return False
    return any(ip.startswith(p) for p in _MS_SCANNER_IP_PREFIXES)


def _is_scanner_by_org(ip: str, network_ok: bool = True) -> tuple[bool, str]:
    """Backstop for scanner IPs not in the static prefix list: look up the IP's
    network owner and match it against known mail-security providers (Microsoft
    Safe Links, Proofpoint, Mimecast, ...). This is what reliably catches
    Defender Safe Links, whose Azure ranges rotate faster than a static prefix
    list can track.

    network_ok=True does a (cached) geoip lookup, which may make one external
    call on a cold IP - fine for the open pixel and click/ping/submit hits.
    network_ok=False reads only the already-warm cache, so it never blocks the
    latency-sensitive landing-page render; the open pixel that a scanner fetches
    just before following the link has normally warmed the cache by then.
    Best-effort: on any failure or when geoip is unavailable, returns
    (False, "") so the request is NOT treated as a scanner."""
    try:
        if not ip or not geoip.enabled():
            return False, ""
        geo = geoip.lookup(ip) if network_ok else geoip.cached(ip)
        if not geo:
            return False, ""
        isp = (geo.get("isp") or "").lower()
        host = (geo.get("hostname") or "").lower()
        blob = f"{isp} {host}"
        for s in _SCANNER_ORG_SUBSTRINGS:
            if s in blob:
                return True, (isp or host or s)
        # Defender Safe Links PTRs commonly end in protection.outlook.com
        if "protection.outlook" in host or host.endswith("outlook.com"):
            return True, host
        return False, ""
    except Exception:
        return False, ""


# Google's GoogleImageProxy (what Gmail fetches every image through, tracking
# pixels included) - the rule lives in geoip.py so the bot allowlist here and
# the location enrichment there can never disagree about what counts as it.
_is_google_image_proxy = geoip.is_google_image_proxy


def _is_bot_request(network_ok: bool = True) -> tuple[bool, str]:
    """Detect if the current request is from an automated email scanner / bot.

    Returns (is_bot, reason). network_ok is forwarded to the org-owner backstop:
    pass False on latency-sensitive paths (the landing-page render) so it never
    makes a blocking geoip call.
    """
    ua = request.headers.get("User-Agent", "") or ""
    accept = request.headers.get("Accept", "") or ""
    ip = _client_ip()

    # 0. Google's own image-proxy fetcher - allowlisted ahead of the generic
    # heuristics below. It's a server-side fetcher, not a browser, so it
    # doesn't send a browser-typical Accept header and its UA is a fixed,
    # deliberately old string - both of which the checks further down would
    # otherwise flag as "bot" on every single Gmail open, since this proxy
    # fetches the image for every real human open, not just prefetch/scans.
    if _is_google_image_proxy(ip, ua):
        return False, ""

    # 1. Microsoft Defender Safe Links / EOP scanner IP ranges (fast, static)
    if _is_ms_scanner_ip(ip):
        return True, f"Microsoft scanner IP: {ip}"

    # 1b. Scanner by network owner (catches Safe Links' rotating Azure ranges
    # and other mail-security vendors by who owns the IP, not its prefix).
    org_hit, org = _is_scanner_by_org(ip, network_ok=network_ok)
    if org_hit:
        return True, f"mail-security scanner network ({org}): {ip}"

    # 2. Missing User-Agent
    if not ua:
        return True, "missing User-Agent"

    # 3. Known bot/scanner UA patterns
    if _BOT_UA_PATTERNS.search(ua):
        return True, f"bot User-Agent: {ua[:100]}"

    # 4. HEAD requests are typically scanners pre-checking links
    if request.method == "HEAD":
        return True, "HEAD request (link scanner)"

    # 5. Accept header missing entirely (real browsers always send one)
    if accept == "":
        return True, "missing Accept header"

    return False, ""


def _seconds_since_sent(svc, token: str) -> float:
    """Return seconds elapsed since the recipient's sent_at, or -1 if unknown."""
    try:
        sent_at = svc.get_sent_at_for_token(token)
        if not sent_at:
            return -1
        # sent_at is ISO 8601 UTC like "2026-05-14T19:08:43.123456+00:00" or "...Z"
        from datetime import datetime, timezone
        s = sent_at.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (datetime.now(timezone.utc) - dt).total_seconds()
        return delta
    except Exception:
        return -1


def _classify_client(ua: str) -> tuple[str, str]:
    """Classify client into (device_type, os_name) for dashboard analytics."""
    s = (ua or "").lower()

    if any(x in s for x in ["iphone", "android", "mobile", "windows phone"]):
        device = "Mobile"
    elif any(x in s for x in ["ipad", "tablet"]):
        device = "Tablet"
    elif any(x in s for x in ["windows", "macintosh", "linux", "x11", "cros"]):
        device = "Desktop"
    else:
        device = "Unknown"

    if "windows" in s:
        os_name = "Windows"
    elif any(x in s for x in ["iphone", "ipad", "ios", "cfnetwork"]):
        os_name = "iOS"
    elif "android" in s:
        os_name = "Android"
    elif any(x in s for x in ["mac os", "macintosh", "darwin"]):
        os_name = "macOS"
    elif "linux" in s:
        os_name = "Linux"
    elif "cros" in s:
        os_name = "ChromeOS"
    else:
        os_name = "Unknown"

    return device, os_name


def _log_tracking_hit(kind: str, token: str):
    """Log full request details for any tracking endpoint hit (debug aid)."""
    ua = request.headers.get("User-Agent", "") or "<empty>"
    accept = request.headers.get("Accept", "") or "<empty>"
    referer = request.headers.get("Referer", "") or "<empty>"
    ip = _client_ip() or "?"
    logging.info(
        f"TRACK[{kind}] token={token[:8]}… ip={ip} method={request.method} "
        f"UA={ua[:160]} | Accept={accept[:80]} | Referer={referer[:80]}"
    )


# ---------------------------------------------------------------------------
# Tracking pixel – records email opens
# ---------------------------------------------------------------------------

@app.route("/api/track/open/<token>", methods=["GET", "HEAD"])
def track_open(token):
    if not re.match(r'^[A-Za-z0-9_\-]{10,60}$', token):
        return Response(_TRACKING_PIXEL, mimetype="image/png",
                        headers={"Cache-Control": "no-store, no-cache"})
    _log_tracking_hit("open", token)
    is_bot, reason = _is_bot_request()
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        if is_bot:
            logging.info(f"  -> SKIPPED open (bot/scanner): {reason}")
            return Response(_TRACKING_PIXEL, mimetype="image/png",
                            headers={"Cache-Control": "no-store, no-cache"})
        elapsed = _seconds_since_sent(svc, token)
        if 0 <= elapsed < _MIN_OPEN_DELAY_SEC:
            logging.info(f"  -> SKIPPED open (too fast: {elapsed:.1f}s after send, "
                         f"likely auto-prefetch / scanner)")
            return Response(_TRACKING_PIXEL, mimetype="image/png",
                            headers={"Cache-Control": "no-store, no-cache"})
        ua = request.headers.get("User-Agent", "") or ""
        device_type, os_name = _classify_client(ua)
        svc.mark_opened(
            token,
            ip=_client_ip(),
            user_agent=ua,
            device_type=device_type,
            os_name=os_name,
        )
        logging.info(f"  -> COUNTED open (elapsed={elapsed:.1f}s, device={device_type}, os={os_name})")
    except Exception as exc:
        logging.warning(f"Tracking error for token {token}: {exc}")
    return Response(_TRACKING_PIXEL, mimetype="image/png",
                    headers={"Cache-Control": "no-store, no-cache"})


# ---------------------------------------------------------------------------
# Link click tracking – redirect + record click
# ---------------------------------------------------------------------------

@app.route("/api/track/click/<token>", methods=["GET", "HEAD"])
@app.route("/r/<token>", methods=["GET", "HEAD"])
def track_click(token):
    fallback_url = "https://www.microsoft.com"
    if not re.match(r'^[A-Za-z0-9_\-]{10,60}$', token):
        return Response(status=302, headers={"Location": fallback_url})
    _log_tracking_hit("click", token)
    redirect_to = fallback_url
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        is_bot, reason = _is_bot_request()
        elapsed = _seconds_since_sent(svc, token)
        if is_bot:
            logging.info(f"  -> SKIPPED click (bot/scanner): {reason}")
        elif 0 <= elapsed < _MIN_CLICK_DELAY_SEC:
            logging.info(f"  -> SKIPPED click (too fast: {elapsed:.1f}s after send)")
        else:
            ua = request.headers.get("User-Agent", "") or ""
            device_type, os_name = _classify_client(ua)
            svc.mark_clicked(
                token,
                ip=_client_ip(),
                user_agent=ua,
                device_type=device_type,
                os_name=os_name,
            )
            logging.info(f"  -> COUNTED click (elapsed={elapsed:.1f}s, device={device_type}, os={os_name})")
        redirect_to = svc.get_redirect_url_for_token(token) or fallback_url
    except Exception as exc:
        logging.warning(f"Click-tracking error for token {token}: {exc}")
    return Response(status=302, headers={"Location": redirect_to, "Cache-Control": "no-store, no-cache"})


# ---------------------------------------------------------------------------
# Short redirect URL – clean URL for email button hover tooltip
# ---------------------------------------------------------------------------

@app.route("/auth/verify/<token>", methods=["GET"])
def short_redirect(token):
    """Short clean URL that hides the tracking path from email hover tooltip.
    Internally delegates to the landing page logic."""
    return phishing_landing(token)


# ---------------------------------------------------------------------------
# Built-in phishing landing page - brand skins
#
# The fake login page's look is picked at request time to match whichever
# real destination the campaign's template pointed to (redirect_url), so a
# OneDrive-themed email doesn't land on a page that says "Sign in to Zoom".
# ---------------------------------------------------------------------------

_PHISH_BRANDS = {
    "microsoft": {
        "title": "Sign in to Microsoft 365",
        "bg": "#f3f2f1",
        "radius": "0",
        "btn_radius": "0",
        "accent": "#0078d4",
        "accent_hover": "#006cbe",
        "heading": "Sign in",
        "subtitle": "Use your Microsoft account",
        "brand_name": "Microsoft 365",
        "real_url": "login.microsoftonline.com",
        "support_url": "https://support.microsoft.com/",
        "fallback_url": "https://login.microsoftonline.com",
        "logo_svg": (
            '<svg width="52" height="52" viewBox="0 0 23 23" xmlns="http://www.w3.org/2000/svg">'
            '<rect x="1" y="1" width="10" height="10" fill="#f25022"/>'
            '<rect x="12" y="1" width="10" height="10" fill="#7fba00"/>'
            '<rect x="1" y="12" width="10" height="10" fill="#00a4ef"/>'
            '<rect x="12" y="12" width="10" height="10" fill="#ffb900"/>'
            '</svg>'
        ),
    },
    "google": {
        # Rendered from its own template (landing_page/google.html): a realistic
        # two-step Google sign-in ("to continue to Google Photos") that asks for
        # an email then a password and then closes. Credentials are NEVER
        # collected or stored - the fields are realism only; the typed values are
        # discarded in the browser and only the click/submit is recorded. Used
        # for the Google Photos shared-album awareness lure.
        "title": "Sign in - Google Accounts",
        "template": "google.html",
        "bg": "#ffffff",
        "radius": "8px",
        "btn_radius": "20px",
        "accent": "#1a73e8",
        "accent_hover": "#1765cc",
        "heading": "Sign in",
        "subtitle": "Use your Google Account",
        "brand_name": "Google",
        "real_url": "accounts.google.com",
        "support_url": "https://accounts.google.com/signup",
        "fallback_url": "https://accounts.google.com",
        "logo_svg": (
            '<svg width="40" height="40" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">'
            '<path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.9 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.1 8 3l5.7-5.7C34.6 6 29.6 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.7-.4-3.5z"/>'
            '<path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 15.9 18.9 13 24 13c3.1 0 5.8 1.1 8 3l5.7-5.7C34.6 6 29.6 4 24 4c-7.7 0-14.4 4.4-17.7 10.7z"/>'
            '<path fill="#4CAF50" d="M24 44c5.2 0 10-2 13.6-5.2l-6.3-5.3C29.3 35.1 26.8 36 24 36c-5.3 0-9.6-3.1-11.3-7.6l-6.5 5C9.5 39.6 16.2 44 24 44z"/>'
            '<path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-1 2.8-2.8 5.1-5.1 6.6l6.3 5.3C39.9 37.1 44 31.5 44 24c0-1.3-.1-2.7-.4-3.5z"/>'
            '</svg>'
        ),
    },
    "zoom": {
        "title": "Zoom - Sign In",
        "bg": "#f4f6f8",
        "radius": "12px",
        "btn_radius": "6px",
        "accent": "#2d8cff",
        "accent_hover": "#2681f2",
        "heading": "Sign in",
        "subtitle": "Sign in to join or start a meeting",
        "brand_name": "Zoom",
        "real_url": "zoom.us",
        "support_url": "https://zoom.us/signup",
        "fallback_url": "https://zoom.us",
        "logo_svg": (
            '<svg width="40" height="40" viewBox="0 0 32 32" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="32" height="32" rx="8" fill="#2D8CFF"/>'
            '<path fill="#fff" d="M8 12.5c0-.83.67-1.5 1.5-1.5h8c.83 0 1.5.67 1.5 1.5v3.6l3.3-2.4c.4-.3 1-.02 1 .48v6.6c0 .5-.6.78-1 .48l-3.3-2.4v1.6c0 .83-.67 1.5-1.5 1.5h-8c-.83 0-1.5-.67-1.5-1.5v-7.9z"/>'
            '</svg>'
        ),
    },
    "workday": {
        "title": "Sign In - Workday",
        "bg": "#ffffff",
        "radius": "4px",
        "btn_radius": "4px",
        "accent": "#0875e1",
        "accent_hover": "#0662bd",
        "heading": "Sign in with your organization account",
        "subtitle": "Enter your work email to continue",
        "brand_name": "Workday",
        "real_url": "workday.com",
        "support_url": "https://www.workday.com/",
        "fallback_url": "https://www.workday.com",
        "logo_svg": (
            '<svg width="130" height="34" viewBox="0 0 130 34" xmlns="http://www.w3.org/2000/svg">'
            '<circle cx="17" cy="17" r="15" fill="none" stroke="#F89C0E" stroke-width="3"/>'
            '<text x="40" y="24" font-family="Arial, sans-serif" font-size="20" font-weight="700" fill="#0875e1">workday.</text>'
            '</svg>'
        ),
    },
    "amazon": {
        # Rendered from its own template (landing_page/amazon.html): an Amazon
        # gift-card "claim your reward" page that asks for a mobile number and
        # then closes. The mobile number is never collected - the field is
        # realism only; only the click is recorded. Used for Amazon-voucher
        # awareness lures.
        "title": "Amazon.in - Claim your reward",
        "template": "amazon.html",
        "bg": "#ffffff",
        "radius": "8px",
        "btn_radius": "8px",
        "accent": "#febd69",
        "accent_hover": "#f3a847",
        "heading": "Verify to claim",
        "subtitle": "Verify your mobile number to redeem your reward",
        "brand_name": "Amazon",
        "real_url": "amazon.in",
        "support_url": "https://www.amazon.in/gp/help/customer/display.html",
        "fallback_url": "https://www.amazon.in",
        "logo_svg": "",
    },
}


def _generic_brand(url: str, host: str) -> dict:
    """A neutral sign-in skin built from whatever domain the campaign points
    at, used for any destination that isn't one of the well-known brands
    above (e.g. a company's own portal like wcspl.net). This stops custom
    domains from being dressed up as - and redirected to - Microsoft."""
    display_host = host[4:] if host.startswith("www.") else host
    label = (display_host.split(".")[0].replace("-", " ").title()
             if display_host else "Secure Portal")
    initial = escape((label[:1] or "S").upper())
    return {
        "title": f"Sign in - {label}",
        "bg": "#f4f6f8",
        "radius": "10px",
        "btn_radius": "6px",
        "accent": "#2563eb",
        "accent_hover": "#1d4ed8",
        "heading": "Sign in",
        "subtitle": f"Use your {label} account",
        "brand_name": label,
        "real_url": display_host or url,
        "support_url": url,
        # Fallback is the destination itself, so even the JS fallback path
        # lands on the entered URL rather than a Microsoft page.
        "fallback_url": url,
        "logo_svg": (
            '<svg width="48" height="48" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">'
            '<rect width="48" height="48" rx="12" fill="#2563eb"/>'
            f'<text x="24" y="31" font-family="Arial, sans-serif" font-size="22" '
            f'font-weight="700" fill="#ffffff" text-anchor="middle">{initial}</text>'
            '</svg>'
        ),
    }


def _brand_for_url(url: str) -> dict:
    host = (urlparse(url).hostname or "").lower()
    if "amazon" in host:
        return _PHISH_BRANDS["amazon"]
    if "google" in host or "gmail" in host:
        return _PHISH_BRANDS["google"]
    if "zoom.us" in host:
        return _PHISH_BRANDS["zoom"]
    if "workday" in host:
        return _PHISH_BRANDS["workday"]
    if (not host or "microsoft" in host or "office" in host or "live.com" in host
            or "outlook" in host or "sharepoint" in host or "onedrive" in host
            or "azure" in host):
        return _PHISH_BRANDS["microsoft"]
    # Any other destination: brand the page from the entered domain itself.
    return _generic_brand(url, host)


def _company_brand(tenant_id: str, redirect_to: str) -> dict | None:
    """Skin the simulated sign-in page as the recipient's own company, using
    the tenant's name, logo and primary colour from their settings.

    Applies to the "default" tenant too - it's a real, configurable tenant
    with its own name/logo/colour (Settings), not a placeholder; a campaign
    run from it should show Workmate Shield's own branding rather than
    always falling back to guessing a brand from the redirect URL. Returns
    None (letting the caller fall back to URL-based brand detection) only
    when nothing has actually been configured - including a fresh "default"
    tenant that still has the schema's literal placeholder name."""
    tenant_id = tenant_id or "default"
    try:
        raw = TenantService(tenant_id=tenant_id).get_settings_raw()
    except Exception:
        return None
    name = (raw.get("name") or "").strip()
    if not name or (tenant_id == "default" and name == "Default Company"):
        return None
    color = (raw.get("primary_color") or "#7a1220").strip() or "#7a1220"
    tagline = (raw.get("tagline") or "").strip() or "Build. Grow. Together."
    logo_url = (raw.get("logo_url") or "").strip()
    if logo_url and not logo_url.startswith("http"):
        base = config.get_phishing_config()["base_url"].rstrip("/")
        logo_url = f"{base}{logo_url}"
    if logo_url:
        logo_html = f'<img src="{escape(logo_url)}" alt="" style="max-height:52px;max-width:200px;object-fit:contain;" />'
    else:
        initial = escape((name[:1] or "C").upper())
        logo_html = (
            '<svg width="52" height="52" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">'
            f'<rect width="48" height="48" rx="12" fill="{escape(color)}"/>'
            f'<text x="24" y="31" font-family="Arial, sans-serif" font-size="22" font-weight="700" '
            f'fill="#ffffff" text-anchor="middle">{initial}</text></svg>'
        )
    return {
        "title": f"Sign in to {name}",
        "bg": "#f3f4f6", "radius": "10px", "btn_radius": "6px",
        "accent": color, "accent_hover": color,
        "heading": "Sign in", "subtitle": f"Use your {name} account",
        "brand_name": name,
        "tagline": tagline,
        "real_url": (urlparse(redirect_to).hostname or name),
        "support_url": redirect_to or "#",
        "fallback_url": redirect_to or "https://www.google.com",
        "logo_svg": "",
        "logo_html": logo_html,
    }


# ---------------------------------------------------------------------------
# Built-in phishing landing page
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Quishing (QR-code phishing) image generation.
# ---------------------------------------------------------------------------
def _qr_png(data: str, scale: int = 6, border: int = 2) -> bytes:
    import io, segno
    buf = io.BytesIO()
    segno.make(data, error="m").save(
        buf, kind="png", scale=scale, border=border, dark="#111827", light="#ffffff")
    return buf.getvalue()


@app.route("/api/phish/qr/<token>.png", methods=["GET"])
def phish_qr_token(token):
    """QR image for a simulated quishing email. It encodes the SAME tracked
    verify URL the click button uses, so scanning the code with a phone is
    recorded exactly like a click. Public + token-based (the email client
    loads it); no event is recorded here - the scan is recorded when the
    landing page opens."""
    base_url = config.get_phishing_config()["base_url"].rstrip("/")
    try:
        # Encode the dedicated QR scan landing (/q/<token>), NOT the email brand
        # landing - so a scan always opens the QR-specific awareness page.
        png = _qr_png(f"{base_url}/q/{token}")
    except Exception as exc:
        logging.error(f"QR generation failed: {exc}", exc_info=True)
        return _json_response({"error": "QR generation failed"}, 500)
    resp = make_response(png)
    resp.headers["Content-Type"] = "image/png"
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.route("/api/phish/qr.png", methods=["GET"])
def phish_qr_preview():
    """QR image for an arbitrary URL - used by the admin UI to preview QR
    templates. Just renders a QR of the given text; records nothing."""
    data = (request.args.get("data") or "").strip()
    if not data:
        return _json_response({"error": "data query param required"}, 400)
    try:
        png = _qr_png(data[:1024])
    except Exception as exc:
        logging.error(f"QR preview generation failed: {exc}", exc_info=True)
        return _json_response({"error": "QR generation failed"}, 500)
    resp = make_response(png)
    resp.headers["Content-Type"] = "image/png"
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


def _qr_awareness_html(company_name: str, primary: str) -> str:
    """Mobile-first awareness page shown after a simulated QR is scanned. It
    is generic (never an org-specific lure), collects nothing, and simply
    teaches the lesson."""
    safe_company = (company_name or "your organization").replace("<", "").replace(">", "")
    primary = primary if re.match(r"^#[0-9A-Fa-f]{6}$", primary or "") else "#7a1220"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Awareness</title></head>
<body style="margin:0;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#f1f5f9;color:#0f172a;">
<div style="max-width:480px;margin:0 auto;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;box-sizing:border-box;">
<div style="background:#fff;border-radius:18px;box-shadow:0 10px 30px rgba(15,23,42,.12);overflow:hidden;width:100%;">
<div style="background:{primary};padding:28px 24px;text-align:center;">
<div style="font-size:44px;line-height:1;">&#9888;&#65039;</div>
<h1 style="color:#fff;font-size:20px;margin:12px 0 2px;">This was a phishing test</h1>
<p style="color:#ffffffcc;font-size:13px;margin:0;">Simulated QR code &bull; {safe_company}</p>
</div>
<div style="padding:24px;">
<p style="font-size:15px;line-height:1.6;margin:0 0 16px;">You just scanned a QR code from a simulated phishing email sent by your security team. <b>No harm done</b> &mdash; but a real malicious QR code could have led you to a fake login page and stolen your password.</p>
<div style="background:#fef2f2;border:1px solid #fee2e2;border-radius:12px;padding:14px 16px;margin:0 0 16px;">
<p style="font-weight:700;font-size:13px;margin:0 0 8px;color:{primary};">How to stay safe</p>
<ul style="margin:0;padding-left:18px;font-size:13px;line-height:1.7;color:#334155;">
<li>Don&#39;t scan QR codes in unexpected emails or posters.</li>
<li>Check the link preview before opening it.</li>
<li>Never enter your password on a page reached from a QR code.</li>
<li>Report suspicious messages to your IT team.</li>
</ul></div>
<p style="font-size:12px;color:#94a3b8;margin:0;text-align:center;">Authorized security-awareness simulation. Nothing you do on this page is collected.</p>
</div></div></div></body></html>"""


@app.route("/q/<token>", methods=["GET"])
def qr_scan_landing(token):
    """Dedicated landing for a scanned simulation QR code. Records the scan
    exactly like a click (same bot/time guards as the email landing), then
    shows a generic QR-awareness page - never an org-specific lure."""
    company_name, primary = "", "#7a1220"
    if re.match(r"^[A-Za-z0-9_\-]{10,60}$", token):
        _log_tracking_hit("qr-scan", token)
        try:
            svc = PhishingCampaignService(tenant_id=_get_tenant_id())
            ctx = svc.get_campaign_context_for_token(token)
            tid = (ctx or {}).get("tenant_id") or "default"
            if tid and tid != "default":
                try:
                    t = TenantService(tenant_id=tid).get_tenant(tid)
                    company_name = (t or {}).get("company_name", "") or ""
                    primary = (t or {}).get("primary_color", "") or primary
                except Exception:
                    pass
            is_bot, reason = _is_bot_request(network_ok=False)
            elapsed = _seconds_since_sent(svc, token)
            if is_bot:
                logging.info(f"  -> SKIPPED QR scan (bot/scanner): {reason}")
            elif 0 <= elapsed < _MIN_CLICK_DELAY_SEC:
                logging.info(f"  -> SKIPPED QR scan (too fast: {elapsed:.1f}s after send)")
            else:
                ua = request.headers.get("User-Agent", "") or ""
                device_type, os_name = _classify_client(ua)
                svc.mark_clicked(token, ip=_client_ip(), user_agent=ua,
                                 device_type=device_type, os_name=os_name)
                logging.info(f"  -> COUNTED QR scan (elapsed={elapsed:.1f}s, device={device_type})")
        except Exception as exc:
            logging.warning(f"QR scan tracking error for token {token}: {exc}")
    resp = make_response(_qr_awareness_html(company_name, primary))
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers["Cache-Control"] = "no-store, no-cache"
    return resp


@app.route("/api/phish/landing/<token>", methods=["GET"])
def phishing_landing(token):
    """Render the fake login page.

    Click recording strategy (defence in depth):
      1. Server-side: if the request passes the bot/IP filter AND the
         time-window check, record the click here directly. This is the
         fallback for browsers where the in-page JS ping never fires
         (JS disabled, CSP, ad-blocker, browser extension, etc.).
      2. Client-side: the page's JS also calls /api/track/ping/<token>
         after a real-user interaction signal OR 2s after load. The DB
         `mark_clicked` uses COALESCE on `clicked_at` so the duplicate
         click only bumps `click_count`, which is the desired behaviour.
    """
    redirect_to = "https://login.microsoftonline.com"
    campaign_tenant_id = "default"
    training_url = ""
    valid_token = bool(re.match(r'^[A-Za-z0-9_\-]{10,60}$', token))
    if valid_token:
        _log_tracking_hit("landing-render", token)
        try:
            svc = PhishingCampaignService(tenant_id=_get_tenant_id())
            ctx = svc.get_campaign_context_for_token(token)
            if ctx:
                redirect_to = ctx.get("redirect_url") or redirect_to
                campaign_tenant_id = ctx.get("tenant_id") or "default"
                training_url = ctx.get("training_url") or ""
            # Server-side click fallback – only when this is clearly a real
            # browser (passes bot filter) AND the time window says it can't
            # be an automated scanner pre-fetch. network_ok=False keeps the
            # org-owner backstop cache-only here so rendering the page the
            # recipient sees never blocks on a geoip lookup; the scanner's
            # open-pixel fetch has normally warmed that cache already.
            is_bot, reason = _is_bot_request(network_ok=False)
            elapsed = _seconds_since_sent(svc, token)
            if is_bot:
                logging.info(f"  -> SKIPPED landing click (bot/scanner): {reason}")
            elif 0 <= elapsed < _MIN_CLICK_DELAY_SEC:
                logging.info(f"  -> SKIPPED landing click (too fast: {elapsed:.1f}s after send)")
            else:
                ua = request.headers.get("User-Agent", "") or ""
                device_type, os_name = _classify_client(ua)
                svc.mark_clicked(
                    token,
                    ip=_client_ip(),
                    user_agent=ua,
                    device_type=device_type,
                    os_name=os_name,
                )
                logging.info(
                    f"  -> COUNTED landing click (elapsed={elapsed:.1f}s, "
                    f"device={device_type}, os={os_name})"
                )
        except Exception as exc:
            logging.warning(f"Landing page lookup error for token {token}: {exc}")
    # Brand the simulated sign-in page as the recipient's own company when the
    # campaign belongs to a real tenant, so it looks like their portal; fall
    # back to the redirect URL's brand otherwise.
    #
    # Exception: a brand-specific pretext (e.g. an Amazon gift-voucher lure)
    # must land on that brand's page, not the company portal - so when the
    # campaign's destination is clearly Amazon, the Amazon skin wins over the
    # company brand and renders its own template (mobile-number claim page).
    _dest_host = (urlparse(redirect_to).hostname or "").lower()
    amazon_dest = "amazon" in _dest_host
    google_dest = ("google" in _dest_host) or ("gmail" in _dest_host)
    brand = ((_PHISH_BRANDS["amazon"] if amazon_dest else None)
             or (_PHISH_BRANDS["google"] if google_dest else None)
             or _company_brand(campaign_tenant_id, redirect_to)
             or _brand_for_url(redirect_to))
    template_file = brand.get("template", "index.html")
    html_path = Path(__file__).parent / "landing_page" / template_file
    if not html_path.exists():
        html_path = Path(__file__).parent / "landing_page" / "index.html"
    if not html_path.exists():
        return Response(status=302, headers={"Location": redirect_to, "Cache-Control": "no-store, no-cache"})
    html = html_path.read_text(encoding="utf-8")
    # Targets only the `const _x = '__TOKEN__';` assignment line (each is
    # unique in the template), not every occurrence of the quoted token -
    # landing_page/index.html also compares against the bare placeholder
    # string itself (e.g. `_training !== '__TRAINING_URL__'`) to detect
    # "nothing was configured". A plain .replace() of '__TOKEN__' hits
    # those comparisons too, substituting them with the same real value
    # and making the comparison always false - redirect_to and
    # training_url would silently never be treated as "set" (post-click
    # redirect always fell back to the generic brand URL, and the
    # training/video block never rendered for any campaign).
    html = html.replace("const _redirect = '__REDIRECT_URL__';", f"const _redirect = '{_js_escape(redirect_to)}';", 1)
    html = html.replace("'__ORG_NAME__'", f"'{config.ORG_NAME}'")
    html = html.replace("const _training = '__TRAINING_URL__';", f"const _training = '{_js_escape(training_url)}';", 1)
    html = html.replace("'__BRAND_FALLBACK_URL__'", f"'{_js_escape(brand['fallback_url'])}'")
    html = html.replace("__BRAND_TITLE__", escape(brand["title"]))
    html = html.replace("__BRAND_BG__", brand["bg"])
    html = html.replace("__BRAND_RADIUS__", brand["radius"])
    html = html.replace("__BRAND_BTN_RADIUS__", brand["btn_radius"])
    html = html.replace("__BRAND_ACCENT_HOVER__", brand["accent_hover"])
    html = html.replace("__BRAND_ACCENT__", brand["accent"])
    html = html.replace("__BRAND_HEADING__", escape(brand["heading"]))
    html = html.replace("__BRAND_SUBTITLE__", escape(brand["subtitle"]))
    html = html.replace("__BRAND_NAME__", escape(brand["brand_name"]))
    html = html.replace("__BRAND_REAL_URL__", escape(brand["real_url"]))
    html = html.replace("__BRAND_SUPPORT_URL__", brand["support_url"])
    html = html.replace("__BRAND_LOGO_SVG__", brand.get("logo_html") or brand.get("logo_svg", ""))
    html = html.replace("__BRAND_TAGLINE__", escape(brand.get("tagline") or "Build. Grow. Together."))
    # Inject the tracking token so the page's JS can call /api/track/ping/<token>
    # only after observing a real user-interaction event.
    safe_token = token if valid_token else ""
    placeholder = "'__TRACKING_TOKEN__'"
    if placeholder in html:
        html = html.replace(placeholder, f"'{_js_escape(safe_token)}'")
        logging.info(f"  -> injected tracking token into landing page (token={safe_token[:8]}…)")
    else:
        logging.warning("  -> landing_page/index.html is OUTDATED: '__TRACKING_TOKEN__' "
                        "placeholder missing; click ping cannot fire. Redeploy required.")
    return Response(html, mimetype="text/html", headers={
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })


# ---------------------------------------------------------------------------
# Ping tracking – cross-origin beacon
# ---------------------------------------------------------------------------

@app.route("/api/track/ping/<token>", methods=["GET", "POST", "OPTIONS"])
def track_ping(token):
    if request.method == "OPTIONS":
        return "", 200
    if not re.match(r'^[A-Za-z0-9_\-]{10,60}$', token):
        return _json_response({"ok": False})
    _log_tracking_hit("ping", token)
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        is_bot, reason = _is_bot_request()
        elapsed = _seconds_since_sent(svc, token)
        if is_bot:
            logging.info(f"  -> SKIPPED ping click (bot/scanner): {reason}")
        elif 0 <= elapsed < _MIN_CLICK_DELAY_SEC:
            logging.info(f"  -> SKIPPED ping click (too fast: {elapsed:.1f}s after send)")
        else:
            ua = request.headers.get("User-Agent", "") or ""
            device_type, os_name = _classify_client(ua)
            svc.mark_clicked(
                token,
                ip=_client_ip(),
                user_agent=ua,
                device_type=device_type,
                os_name=os_name,
            )
            logging.info(f"  -> COUNTED ping click (elapsed={elapsed:.1f}s, device={device_type}, os={os_name})")
    except Exception as exc:
        logging.warning(f"Ping-tracking error for token {token}: {exc}")
    return _json_response({"ok": True})


# ---------------------------------------------------------------------------
# Submit tracking – recipient reached the landing page's final step
# (e.g. entered a mobile number and pressed Continue). Strongest "fell for
# it" signal. The value the recipient typed is NEVER sent to or stored by
# this endpoint - the request body carries no form data; we record only the
# fact of submission, who and when.
# ---------------------------------------------------------------------------

@app.route("/api/track/submit/<token>", methods=["GET", "POST", "OPTIONS"])
def track_submit(token):
    if request.method == "OPTIONS":
        return "", 200
    if not re.match(r'^[A-Za-z0-9_\-]{10,60}$', token):
        return _json_response({"ok": False})
    _log_tracking_hit("submit", token)
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        is_bot, reason = _is_bot_request()
        elapsed = _seconds_since_sent(svc, token)
        if is_bot:
            logging.info(f"  -> SKIPPED submit (bot/scanner): {reason}")
        elif 0 <= elapsed < _MIN_CLICK_DELAY_SEC:
            logging.info(f"  -> SKIPPED submit (too fast: {elapsed:.1f}s after send)")
        else:
            ua = request.headers.get("User-Agent", "") or ""
            device_type, os_name = _classify_client(ua)
            svc.mark_submitted(
                token,
                ip=_client_ip(),
                user_agent=ua,
                device_type=device_type,
                os_name=os_name,
            )
            logging.info(f"  -> COUNTED submit (elapsed={elapsed:.1f}s, device={device_type}, os={os_name})")
    except Exception as exc:
        logging.warning(f"Submit-tracking error for token {token}: {exc}")
    # When the landing page sends the recipient here by a real navigation (a
    # GET that the browser treats as a page load, Accept: text/html), return a
    # small "verified / you may close" page. This is the reliable path: like
    # the open pixel and the landing page itself, it is an ordinary GET that
    # always reaches the backend, unlike a background sendBeacon which some
    # environments silently drop. A POST (the beacon) still gets JSON.
    wants_html = "text/html" in (request.headers.get("Accept", "") or "").lower()
    if request.method == "GET" and wants_html:
        done_html = (
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
            "<title>Verified</title><style>"
            "html,body{height:100%}body{margin:0;display:flex;align-items:center;"
            "justify-content:center;padding:24px;font-family:-apple-system,BlinkMacSystemFont,"
            "'Segoe UI',Roboto,Helvetica,Arial,sans-serif;background:#fff;color:#111}"
            ".inner{text-align:center;max-width:360px}"
            ".check{width:56px;height:56px;border-radius:50%;background:#067d62;color:#fff;"
            "display:flex;align-items:center;justify-content:center;margin:0 auto 16px;font-size:28px}"
            "h2{margin:0 0 6px;font-size:20px;font-weight:500}p{margin:0;font-size:14px;color:#555;line-height:1.5}"
            "</style></head><body><div class=\"inner\"><div class=\"check\">&#10003;</div>"
            "<h2>Verified</h2><p>Your request has been recorded. You may now close this window.</p></div>"
            "<script>try{window.close();}catch(e){}</script></body></html>"
        )
        return Response(done_html, mimetype="text/html", headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        })
    return _json_response({"ok": True})


# ---------------------------------------------------------------------------
# Report download – CSV export
# ---------------------------------------------------------------------------

@app.route("/api/phish/campaigns/<campaign_id>/report", methods=["GET", "OPTIONS"])
def download_report(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "report"):
        return _unauthorized() if not role else _forbidden("report")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    csv_content = svc.generate_csv_report(campaign_id)
    safe_name = re.sub(r"[^a-zA-Z0-9_\-]", "_", campaign.get("name", campaign_id))
    filename = f"phishing_report_{safe_name}.csv"
    return Response(csv_content, mimetype="text/csv", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
    })


@app.route("/api/phish/campaigns/<campaign_id>/device-stats", methods=["GET", "OPTIONS"])
def campaign_device_stats(campaign_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "view_campaigns"):
        return _unauthorized() if not role else _forbidden("view_campaigns")
    svc = PhishingCampaignService(tenant_id=_get_tenant_id())
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    return _json_response(svc.get_engagement_device_stats(campaign_id))


# ---------------------------------------------------------------------------
# Dashboard stats – all campaigns summary
# ---------------------------------------------------------------------------

@app.route("/api/phish/dashboard", methods=["GET", "OPTIONS"])
def dashboard_summary():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "dashboard"):
        return _unauthorized() if not role else _forbidden("dashboard")
    try:
        svc = PhishingCampaignService(tenant_id=_get_tenant_id())
        campaigns_list = svc.list_campaigns()
        summary = []
        for c in campaigns_list:
            stats = svc.get_dashboard_stats(c["id"])
            if stats:
                summary.append(stats)
        return _json_response(summary)
    except Exception as exc:
        logging.error(f"Dashboard error: {exc}", exc_info=True)
        return _json_response({"error": f"Failed to load dashboard: {exc}"}, 500)


@app.route("/api/phish/analytics/overview", methods=["GET", "OPTIONS"])
def analytics_overview():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "dashboard"):
        return _unauthorized() if not role else _forbidden("dashboard")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        return _json_response({
            "department_rates": svc.get_department_click_rates(),
            "recent_events": svc.get_recent_risk_events(limit=5),
        })
    except Exception as exc:
        logging.error(f"Analytics overview error: {exc}", exc_info=True)
        return _json_response({"error": f"Failed to load analytics: {exc}"}, 500)


# ---------------------------------------------------------------------------
# AI email generation
# ---------------------------------------------------------------------------

@app.route("/api/phish/ai/generate", methods=["POST", "OPTIONS"])
def ai_generate():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "create_campaign"):
        return _unauthorized() if not role else _forbidden("ai/generate")
    if not _ai_is_configured():
        return _json_response({"error": "Google Gemini is not configured."}, 503)
    try:
        body = request.get_json(force=True)
    except Exception:
        body = {}
    prompt_text = (body.get("prompt") or "").strip()[:2000]
    email_type = (body.get("type") or "custom").strip()
    tone = (body.get("tone") or "professional").strip()
    constraints = (body.get("constraints") or "").strip()[:500]
    if not prompt_text:
        return _json_response({"error": "prompt is required"}, 400)
    try:
        result = _ai_generate_email(
            prompt=prompt_text,
            email_type=email_type,
            tone=tone,
            constraints=constraints,
        )
    except GeminiConfigError as ex:
        return _json_response({"error": str(ex)}, 503)
    except ValueError as ex:
        return _json_response({"error": str(ex)}, 502)
    except Exception as ex:
        logging.error("AI generate error: %s", ex)
        return _json_response({"error": str(ex)}, 502)
    return _json_response(result)


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def health_check():
    return _json_response({"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()})


# ---------------------------------------------------------------------------
# Chatbot lead capture - public (no auth), used by the "Shieldy" widget
# whenever a visitor asks a question the built-in help topics can't answer.
# ---------------------------------------------------------------------------

_CHATBOT_NOTIFY_RECIPIENTS = "info@wcspl.net, support@wcspl.net"


@app.route("/api/chatbot/inquiry", methods=["POST", "OPTIONS"])
def chatbot_inquiry():
    if request.method == "OPTIONS":
        return "", 200
    body = request.get_json(force=True, silent=True) or {}
    name = (body.get("name") or "").strip()
    phone = (body.get("phone") or "").strip()
    email = (body.get("email") or "").strip()
    message = (body.get("message") or "").strip()
    if not name or not message:
        return _json_response({"error": "name and message are required"}, 400)

    try:
        save_chatbot_lead(name=name, phone=phone, email=email, message=message)
    except Exception as exc:
        logging.error(f"Failed to save chatbot lead: {exc}", exc_info=True)

    try:
        cfg = _resolve_email_config(None)
        body_html = (
            "<p><strong>New Shieldy chatbot inquiry</strong></p>"
            f"<p>Name: {escape(name)}<br>"
            f"Phone: {escape(phone) or '(not provided)'}<br>"
            f"Email: {escape(email) or '(not provided)'}</p>"
            f"<p><strong>Message:</strong><br>{escape(message)}</p>"
        )
        _send_email(
            _CHATBOT_NOTIFY_RECIPIENTS,
            f"Shieldy inquiry from {name}",
            body_html,
            "Workmate Shield Chatbot",
            cfg,
        )
    except Exception as exc:
        logging.error(f"Failed to email chatbot inquiry: {exc}", exc_info=True)

    return _json_response({"status": "received"})


@app.route("/api/admin/chatbot-leads", methods=["GET"])
def admin_chatbot_leads():
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    return _json_response(list_chatbot_leads())


# ---------------------------------------------------------------------------
# Blog - fully public reads and submissions; edit/delete gated to Super Admin
# ---------------------------------------------------------------------------

@app.route("/api/blog", methods=["GET", "POST", "OPTIONS"])
def blog_posts():
    if request.method == "OPTIONS":
        return "", 200

    if request.method == "GET":
        return _json_response(list_blog_posts())

    body = request.get_json(force=True, silent=True) or {}
    title = (body.get("title") or "").strip()
    content = (body.get("content") or "").strip()
    author_name = (body.get("author_name") or "").strip()
    author_company = (body.get("author_company") or "").strip()
    if not title or not content or not author_name:
        return _json_response({"error": "title, content, and author_name are required"}, 400)

    post = create_blog_post(title, content, author_name, author_company)
    return _json_response(post, 201)


@app.route("/api/blog/<post_id>", methods=["GET", "PUT", "DELETE", "OPTIONS"])
def blog_post_detail(post_id):
    if request.method == "OPTIONS":
        return "", 200

    if request.method == "GET":
        post = get_blog_post(post_id)
        if not post:
            return _json_response({"error": "Post not found"}, 404)
        return _json_response(post)

    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")

    if request.method == "DELETE":
        if not delete_blog_post(post_id):
            return _json_response({"error": "Post not found"}, 404)
        return _json_response({"status": "deleted"})

    body = request.get_json(force=True, silent=True) or {}
    title = (body.get("title") or "").strip()
    content = (body.get("content") or "").strip()
    if not title or not content:
        return _json_response({"error": "title and content are required"}, 400)
    updated = update_blog_post(post_id, title, content)
    if not updated:
        return _json_response({"error": "Post not found"}, 404)
    return _json_response(updated)


# ---------------------------------------------------------------------------
# Image upload – stores file in static/uploads/ and returns a public URL
# ---------------------------------------------------------------------------

_ALLOWED_IMAGE_EXTS  = {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.svg'}
_MAX_IMAGE_BYTES     = 5 * 1024 * 1024  # 5 MB


def _image_signature_matches(ext: str, data: bytes) -> bool:
    """Check the leading bytes match the claimed image type."""
    if ext in ('.jpg', '.jpeg'):
        return data[:3] == b'\xff\xd8\xff'
    if ext == '.png':
        return data[:8] == b'\x89PNG\r\n\x1a\n'
    if ext == '.gif':
        return data[:4] == b'GIF8'
    if ext == '.webp':
        return data[:4] == b'RIFF' and data[8:12] == b'WEBP'
    if ext == '.svg':
        return b'<svg' in data[:2048].lower()
    return False

@app.route("/api/phish/upload/image", methods=["POST", "OPTIONS"])
def upload_image():
    if request.method == "OPTIONS":
        resp = make_response('', 204)
        resp.headers['Access-Control-Allow-Origin']  = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Session-Token'
        return resp

    role = _get_role()
    if not role:
        return _unauthorized()

    file = request.files.get('image')
    if not file or not file.filename:
        return _json_response({'error': 'No file provided'}, 400)

    ext = Path(file.filename).suffix.lower()
    if ext not in _ALLOWED_IMAGE_EXTS:
        return _json_response({'error': f'File type not allowed. Use: {sorted(_ALLOWED_IMAGE_EXTS)}'}, 400)

    data = file.read()
    if len(data) > _MAX_IMAGE_BYTES:
        return _json_response({'error': 'File exceeds 5 MB limit'}, 400)
    if not data:
        return _json_response({'error': 'The uploaded file is empty'}, 400)
    # Trust the file's actual bytes, not just the extension the browser sent.
    if not _image_signature_matches(ext, data):
        return _json_response({'error': f'File content does not look like a valid {ext} image'}, 400)

    filename  = f"{uuid.uuid4().hex}{ext}"
    dest      = _UPLOADS_DIR / filename
    try:
        _UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    except OSError as exc:
        # Almost always a permissions problem on the uploads directory (the
        # service user must be able to write there). Surface it as JSON the
        # UI can show, instead of an opaque HTML 500 / "Failed to fetch".
        logging.error(f"Image upload could not write {dest}: {exc}", exc_info=True)
        return _json_response({'error': f'Server could not save the image ({exc.strerror or "write failed"})'}, 500)

    # Absolute URL, not relative - a relative /static/uploads/... path only
    # resolves for the SMTP send path (_embed_images rewrites it to a cid:
    # attachment) or the browser preview (same-origin). It's meaningless to
    # a real email client for Resend/SendGrid sends, which just ship the
    # HTML as-is with no local-file access - see _send_via_resend. Same
    # pattern already used for the seed template's banner_url.
    public_url = f"{config.PHISHING_BASE_URL.rstrip('/')}/static/uploads/{filename}"
    return _json_response({'url': public_url})


_ALLOWED_VIDEO_EXTS = {'.mp4', '.webm', '.pdf', '.ppt', '.pptx'}
_MAX_VIDEO_BYTES = 50 * 1024 * 1024  # 50 MB


def _video_signature_matches(ext: str, data: bytes) -> bool:
    """Check the leading bytes match the claimed training-resource file
    type - same "don't trust the extension/Content-Type alone" rule as
    images. Despite the name, this now covers the non-video document types
    (PDF/PPT/PPTX) accepted alongside video for the training resource."""
    if ext == '.mp4':
        # MP4/MOV family: an ftyp box in the first few hundred bytes (not
        # necessarily at byte 0 - some encoders write a small leading atom).
        return b'ftyp' in data[:512]
    if ext == '.webm':
        return data[:4] == b'\x1a\x45\xdf\xa3'  # EBML header (WebM/Matroska)
    if ext == '.pdf':
        return data[:5] == b'%PDF-'
    if ext == '.ppt':
        return data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'  # legacy OLE2
    if ext == '.pptx':
        return data[:4] == b'PK\x03\x04'  # ZIP/OOXML container
    return False


@app.route("/api/phish/upload/video", methods=["POST", "OPTIONS"])
def upload_video():
    """Campaign training-resource upload: a video, or a PDF/PPT/PPTX
    document. Stored the same way as template/logo images (see upload_image
    above) and referenced via the campaign's existing training_url field -
    an uploaded resource is just a URL that happens to point at our own
    /static/uploads/* instead of somewhere like YouTube, so no schema
    change or parallel field is needed."""
    if request.method == "OPTIONS":
        resp = make_response('', 204)
        resp.headers['Access-Control-Allow-Origin']  = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Session-Token'
        return resp

    role = _get_role()
    if not role:
        return _unauthorized()

    file = request.files.get('video')
    if not file or not file.filename:
        return _json_response({'error': 'No file provided'}, 400)

    ext = Path(file.filename).suffix.lower()
    if ext not in _ALLOWED_VIDEO_EXTS:
        return _json_response({'error': f'File type not allowed. Use: {sorted(_ALLOWED_VIDEO_EXTS)}'}, 400)

    # Werkzeug spools large file uploads to a temp file rather than holding
    # them fully in memory, so reading this is fine even near the 50 MB cap.
    data = file.read()
    if len(data) > _MAX_VIDEO_BYTES:
        return _json_response({'error': 'File exceeds the 50 MB limit'}, 400)
    if not data:
        return _json_response({'error': 'The uploaded file is empty'}, 400)
    if not _video_signature_matches(ext, data):
        return _json_response({'error': f'File content does not look like a valid {ext} file'}, 400)

    filename = f"{uuid.uuid4().hex}{ext}"
    dest = _UPLOADS_DIR / filename
    try:
        _UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    except OSError as exc:
        logging.error(f"Video upload could not write {dest}: {exc}", exc_info=True)
        return _json_response({'error': f'Server could not save the video ({exc.strerror or "write failed"})'}, 500)

    public_url = f"{config.PHISHING_BASE_URL.rstrip('/')}/static/uploads/{filename}"
    return _json_response({'url': public_url, 'size': len(data)})


# ---------------------------------------------------------------------------
# Employees
# ---------------------------------------------------------------------------

@app.route("/api/phish/employees", methods=["GET", "POST", "OPTIONS"])
def employees():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_employees"):
        return _unauthorized() if not role else _forbidden("manage_employees")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        if request.method == "GET":
            return _json_response(svc.list_employees())
        body = request.get_json(force=True, silent=True) or {}
        name = (body.get("name") or "").strip()
        email = (body.get("email") or "").strip().lower()
        if not name or not email:
            return _json_response({"error": "Name and email are required"}, 400)
        if len(name) > 100:
            return _json_response({"error": "Name must be 100 characters or fewer"}, 400)
        if not _EMAIL_RE.match(email):
            return _json_response({"error": "Enter a valid email address"}, 400)
        phone = (body.get("phone") or "").strip()
        # Loosely international (unlike the India-specific registration-form
        # rule) - employees are added by an org admin who may have a global
        # workforce, so this only rejects things that clearly aren't a phone
        # number rather than enforcing one country's format.
        if phone and not re.match(r"^\+?[0-9][0-9 \-()]{6,19}$", phone):
            return _json_response({"error": "Enter a valid phone number"}, 400)
        risk_rating = (body.get("riskRating") or "low").strip().lower()
        if risk_rating not in ("low", "medium", "high"):
            return _json_response({"error": "riskRating must be one of: low, medium, high"}, 400)
        employee = svc.create_employee(
            name=name, email=email,
            department=(body.get("department") or "").strip()[:100],
            manager=(body.get("manager") or "").strip()[:100],
            risk_rating=risk_rating,
            phone=phone,
        )
        if employee.get("phone"):
            employee = dict(employee)
            employee["phone"] = mask_phone(employee["phone"])
        _log_audit("EMPLOYEE", f"Employee \"{name}\" ({email}) added")
        return _json_response(employee, 201)
    except Exception as exc:
        if "unique" in str(exc).lower():
            return _json_response({"error": "An employee with this email already exists"}, 409)
        logging.error(f"Employees error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


@app.route("/api/phish/employees/<employee_id>", methods=["PUT", "DELETE", "OPTIONS"])
def employee_detail(employee_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_employees"):
        return _unauthorized() if not role else _forbidden("manage_employees")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        if request.method == "DELETE":
            existing = svc.get_employee(employee_id)
            deleted = svc.delete_employee(employee_id)
            if not deleted:
                return _json_response({"error": "Employee not found"}, 404)
            _log_audit("EMPLOYEE", f"Employee \"{existing['name'] if existing else employee_id}\" deleted")
            return _json_response({"message": "Employee deleted"})
        body = request.get_json(force=True, silent=True) or {}
        # update_employee() applies an updatable-field allowlist itself, but
        # validates nothing - this was the only path into the employees
        # table with no checks at all (create_employee above enforces
        # these same rules; PATCH must not be a way around them).
        if "email" in body:
            body["email"] = (body["email"] or "").strip().lower()
            if not body["email"] or not _EMAIL_RE.match(body["email"]):
                return _json_response({"error": "Enter a valid email address"}, 400)
        if "name" in body:
            body["name"] = (body["name"] or "").strip()
            if not body["name"]:
                return _json_response({"error": "Name is required"}, 400)
            if len(body["name"]) > 100:
                return _json_response({"error": "Name must be 100 characters or fewer"}, 400)
        if "phone" in body and body["phone"]:
            if not re.match(r"^\+?[0-9][0-9 \-()]{6,19}$", body["phone"].strip()):
                return _json_response({"error": "Enter a valid phone number"}, 400)
        if "risk_rating" in body and body["risk_rating"] not in ("low", "medium", "high"):
            return _json_response({"error": "risk_rating must be one of: low, medium, high"}, 400)
        updated = svc.update_employee(employee_id, body)
        if not updated:
            return _json_response({"error": "Employee not found"}, 404)
        _log_audit("EMPLOYEE", f"Employee \"{updated['name']}\" updated")
        return _json_response(updated)
    except Exception as exc:
        logging.error(f"Employee detail error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


@app.route("/api/phish/employees/import", methods=["POST", "OPTIONS"])
def import_employees():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_employees"):
        return _unauthorized() if not role else _forbidden("manage_employees")
    file = request.files.get("file")
    if not file or not file.filename:
        return _json_response({"error": "No file provided"}, 400)
    try:
        result = TenantService(tenant_id=_get_tenant_id()).import_employees_csv(file.read())
        _log_audit(
            "EMPLOYEE",
            f"CSV import: {result['success_count']} added, "
            f"{result['duplicate_count']} duplicates, {result['error_count']} errors",
        )
        return _json_response(result)
    except Exception as exc:
        logging.error(f"Employee import error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


# ---------------------------------------------------------------------------
# Phishing templates
# ---------------------------------------------------------------------------

@app.route("/api/phish/templates", methods=["GET", "POST", "OPTIONS"])
def templates():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if request.method == "GET":
        if not _can(role, "view_campaigns"):
            return _unauthorized() if not role else _forbidden("view_campaigns")
    else:
        if not _can(role, "manage_templates"):
            return _unauthorized() if not role else _forbidden("manage_templates")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        if request.method == "GET":
            return _json_response(svc.list_templates())
        body = request.get_json(force=True, silent=True) or {}
        name = (body.get("name") or "").strip()
        subject = (body.get("subject") or "").strip()
        template_body = (body.get("body") or "").strip()
        category = (body.get("category") or "").strip()
        if not name or not subject or not template_body or not category:
            return _json_response({"error": "Name, category, subject, and body are required"}, 400)
        template = svc.create_template(
            name=name, category=category, subject=subject, body=template_body,
            description=(body.get("description") or ""),
            thumbnail=(body.get("thumbnail") or ""),
            theme=(body.get("theme") or ""),
        )
        _log_audit("CAMPAIGN", f"Template \"{name}\" created")
        return _json_response(template, 201)
    except Exception as exc:
        logging.error(f"Templates error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


@app.route("/api/phish/templates/<template_id>", methods=["PUT", "DELETE", "OPTIONS"])
def template_detail(template_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_templates"):
        return _unauthorized() if not role else _forbidden("manage_templates")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())

        if request.method == "PUT":
            body = request.get_json(force=True, silent=True) or {}
            name = (body.get("name") or "").strip()
            subject = (body.get("subject") or "").strip()
            template_body = (body.get("body") or "").strip()
            category = (body.get("category") or "").strip()
            if not name or not subject or not template_body or not category:
                return _json_response({"error": "Name, category, subject, and body are required"}, 400)
            updated = svc.update_template(
                template_id, name=name, category=category, subject=subject, body=template_body,
                description=(body.get("description") or ""),
                thumbnail=(body.get("thumbnail") or ""),
                theme=(body.get("theme") or ""),
            )
            if not updated:
                return _json_response({"error": "Template not found or is a global template"}, 404)
            _log_audit("CAMPAIGN", f"Template \"{name}\" updated")
            return _json_response(updated)

        existing = next((t for t in svc.list_templates() if (t.get("id") == template_id)), None)
        deleted = svc.delete_template(template_id)
        if not deleted:
            return _json_response({"error": "Template not found or is a global template"}, 404)
        _log_audit("CAMPAIGN", f"Template \"{existing['name'] if existing else template_id}\" deleted")
        return _json_response({"message": "Template deleted"})
    except Exception as exc:
        logging.error(f"Template detail error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


# ---------------------------------------------------------------------------
# Audit logs
# ---------------------------------------------------------------------------

@app.route("/api/phish/audit-logs", methods=["GET", "POST", "OPTIONS"])
def audit_logs():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "view_audit_logs"):
        return _unauthorized() if not role else _forbidden("view_audit_logs")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        if request.method == "GET":
            return _json_response(svc.list_audit_logs())
        body = request.get_json(force=True, silent=True) or {}
        actor = (body.get("actor") or "").strip()
        message = (body.get("message") or "").strip()
        if not actor or not message:
            return _json_response({"error": "Actor and message are required"}, 400)
        log = svc.create_audit_log(
            actor=actor, category=(body.get("category") or "SECURITY"),
            message=message, ip_address=(body.get("ipAddress") or request.remote_addr or ""),
        )
        return _json_response(log, 201)
    except Exception as exc:
        logging.error(f"Audit logs error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


# ---------------------------------------------------------------------------
# Tenant settings + branding
# ---------------------------------------------------------------------------

@app.route("/api/tenant/settings", methods=["GET", "POST", "OPTIONS"])
def tenant_settings():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if request.method == "GET":
        if not role:
            return _unauthorized()
    else:
        if not _can(role, "manage_settings"):
            return _unauthorized() if not role else _forbidden("manage_settings")
    try:
        svc = TenantService(tenant_id=_get_tenant_id())
        if request.method == "GET":
            return _json_response(svc.to_frontend_shape())
        body = request.get_json(force=True, silent=True) or {}
        branding = body.get("branding") or {}
        for color_field in ("primary_color", "secondary_color"):
            color_val = branding.get(color_field)
            if color_val and not re.match(r"^#[0-9a-fA-F]{6}$", color_val):
                return _json_response({"error": f"{color_field} must be a 6-digit hex color like #7a1220"}, 400)
        old_name = svc.get_settings_raw().get("name")
        raw = svc.save_settings(body)
        new_name = raw.get("name")
        # If the company renamed itself, keep its registration row in sync so
        # the super-admin console shows the current name + when it changed.
        if svc.tenant_id != "default" and new_name and old_name and new_name != old_name:
            RegistrationService().rename_by_tenant(svc.tenant_id, new_name)
            _log_audit("TENANT", f"Company name changed from \"{old_name}\" to \"{new_name}\"")
        sso = body.get("sso_config") or {}
        if sso.get("client_id") or sso.get("client_secret"):
            _log_audit("SSO_CONFIG", "Microsoft Entra ID (OIDC) configuration updated")
        elif body.get("email_configs"):
            _log_audit("SMTP", "Tenant email sender configuration updated")
        else:
            _log_audit("SECURITY", "Tenant branding settings updated")
        return _json_response(svc.to_frontend_shape(raw))
    except Exception as exc:
        logging.error(f"Tenant settings error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


@app.route("/api/tenant/settings/test-email", methods=["POST", "OPTIONS"])
def test_email_config():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_settings"):
        return _unauthorized() if not role else _forbidden("manage_settings")
    body = request.get_json(force=True, silent=True) or {}
    cfg = body.get("config") or {}
    recipient = (body.get("recipient") or "").strip()
    if not recipient:
        return _json_response({"success": False, "error": "Recipient email is required"}, 400)
    try:
        provider = cfg.get("provider", "smtp")
        subject = "PhishShield test email"
        body_html = "<p>This is a test email from your PhishShield tenant settings.</p>"
        if provider == "sendgrid":
            api_key = cfg.get("sendgrid_api_key")
            if not api_key:
                return _json_response({"success": False, "error": "SendGrid API key not configured"}, 400)
            mail = Mail(
                from_email=From(cfg.get("sendgrid_from_email", ""), cfg.get("sendgrid_from_name", "")),
                to_emails=To(recipient),
                subject=Subject(subject),
                html_content=HtmlContent(body_html),
            )
            SendGridAPIClient(api_key).send(mail)
        else:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = formataddr((cfg.get("smtp_from_name", ""), cfg.get("smtp_from_email", "")))
            msg["To"] = recipient
            msg.attach(MIMEText(body_html, "html"))
            host = cfg.get("smtp_host")
            port = int(cfg.get("smtp_port") or 465)
            if not host:
                return _json_response({"success": False, "error": "SMTP host not configured"}, 400)
            if port == 465:
                with smtplib.SMTP_SSL(host, port, timeout=15) as s:
                    s.login(cfg.get("smtp_username", ""), cfg.get("smtp_password", ""))
                    s.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=15) as s:
                    s.starttls()
                    s.login(cfg.get("smtp_username", ""), cfg.get("smtp_password", ""))
                    s.send_message(msg)
        return _json_response({"success": True, "message": f"Test email sent to {recipient}"})
    except Exception as exc:
        logging.error(f"Test email error: {exc}", exc_info=True)
        return _json_response({"success": False, "error": _friendly_email_error(exc)}, 200)


def _friendly_email_error(exc: Exception) -> str:
    """Translate the low-level SMTP/HTTP exceptions we actually see in
    practice into something a tenant admin can act on, instead of a raw
    socket errno or SMTP response code."""
    if isinstance(exc, (socket.gaierror, socket.herror)):
        return "Could not resolve the SMTP host - double-check the host name for typos."
    if isinstance(exc, OSError) and exc.errno in (101, 113, 110):  # ENETUNREACH, EHOSTUNREACH, ETIMEDOUT
        return ("Could not reach that SMTP host/port from this server. Verify the host and port "
                "are correct, and that this network allows outbound connections to it.")
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return ("The SMTP server rejected the username/password. For Gmail/Outlook, make sure "
                "you're using an app password (not your regular login password) and that the "
                "account has app passwords or SMTP AUTH enabled.")
    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to the SMTP server - check the host and port."
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "The SMTP server closed the connection unexpectedly - check the port/SSL settings match what the provider expects."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return "The SMTP server rejected the From address - it may need to be a verified/authorized sender for this account."
    msg = str(exc)
    if "403" in msg and "Forbidden" in msg:
        return ("The provider rejected the request (403 Forbidden) - the API key likely lacks "
                "permission, or the sender email/domain isn't verified with that provider yet.")
    return msg


@app.route("/api/tenant/settings/test-whatsapp", methods=["POST", "OPTIONS"])
def test_whatsapp_config():
    """Sends a real test WhatsApp message using a given (unsaved) config,
    mirroring /api/tenant/settings/test-email."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_settings"):
        return _unauthorized() if not role else _forbidden("manage_settings")
    body = request.get_json(force=True, silent=True) or {}
    cfg = body.get("config") or {}
    recipient = (body.get("recipient") or "").strip()
    if not recipient:
        return _json_response({"success": False, "error": "Recipient phone number is required"}, 400)
    if not _E164_RE.match(recipient):
        return _json_response({"success": False, "error": "Recipient must be a valid E.164 number, e.g. +919876543210"}, 400)
    try:
        whatsapp_cfg = {
            "account_sid": cfg.get("account_sid", ""),
            "auth_token": cfg.get("auth_token", ""),
            "from_number": cfg.get("from_number", ""),
        }
        _send_via_twilio_whatsapp(recipient, "This is a test WhatsApp message from your PhishShield tenant settings.",
                                  whatsapp_cfg)
        return _json_response({"success": True, "message": f"Test WhatsApp message sent to {recipient}"})
    except Exception as exc:
        logging.error(f"Test WhatsApp error: {exc}", exc_info=True)
        return _json_response({"success": False, "error": str(exc)}, 200)


_CLERK_API_BASE = "https://api.clerk.com/v1"


def _clerk_headers() -> dict:
    return {"Authorization": f"Bearer {config.CLERK_SECRET_KEY}", "Content-Type": "application/json"}


@app.route("/api/admin/allowlist", methods=["GET", "POST", "OPTIONS"])
def admin_allowlist():
    """Manage who is allowed to create an account at all. Clerk's own
    allowlist restriction (enabled separately) rejects sign-up for any email
    not added here first - this is how a Super Admin controls who at a
    customer company can self-register, without building a custom invite
    flow from scratch."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_users"):
        return _unauthorized() if not role else _forbidden("manage_users")
    if not config.CLERK_SECRET_KEY:
        return _json_response({"error": "Clerk is not configured on this server"}, 500)

    if request.method == "GET":
        resp = requests.get(f"{_CLERK_API_BASE}/allowlist_identifiers", headers=_clerk_headers(), timeout=15)
        return _json_response(resp.json(), resp.status_code)

    body = request.get_json(force=True, silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return _json_response({"error": "A valid email is required"}, 400)
    resp = requests.post(
        f"{_CLERK_API_BASE}/allowlist_identifiers",
        headers=_clerk_headers(),
        json={"identifier": email, "notify": True},
        timeout=15,
    )
    if resp.status_code >= 400:
        return _json_response(resp.json(), resp.status_code)
    _log_audit("SECURITY", f"Allowlisted \"{email}\" for account sign-up")
    return _json_response(resp.json(), resp.status_code)


@app.route("/api/admin/allowlist/<identifier_id>", methods=["DELETE", "OPTIONS"])
def admin_allowlist_delete(identifier_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_users"):
        return _unauthorized() if not role else _forbidden("manage_users")
    if not config.CLERK_SECRET_KEY:
        return _json_response({"error": "Clerk is not configured on this server"}, 500)
    resp = requests.delete(
        f"{_CLERK_API_BASE}/allowlist_identifiers/{identifier_id}", headers=_clerk_headers(), timeout=15
    )
    if resp.status_code < 400:
        _log_audit("SECURITY", f"Removed allowlist entry {identifier_id}")
    return _json_response(resp.json() if resp.content else {"deleted": True}, resp.status_code)


@app.route("/api/admin/tenants", methods=["GET", "POST", "OPTIONS"])
def admin_tenants():
    """Super Admin's company registry: onboard a new client company (creates
    an isolated tenant_id + invites its first admin via Clerk, pre-tagged
    with that tenant_id so they land in the right company's data on their
    first login) and list existing ones."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    svc = TenantService()  # registry methods operate across all tenants regardless of constructor arg

    if request.method == "GET":
        return _json_response(svc.list_tenants())

    body = request.get_json(force=True, silent=True) or {}
    company_name = (body.get("company_name") or "").strip()
    contact_name = (body.get("contact_name") or "").strip()
    contact_email = (body.get("contact_email") or "").strip().lower()
    admin_email = (body.get("admin_email") or contact_email).strip().lower()
    contact_mobile = (body.get("contact_mobile") or "").strip()
    designation = (body.get("designation") or "").strip()
    primary_color = (body.get("primary_color") or "#7a1220").strip()
    if not company_name or not contact_email or not admin_email:
        return _json_response({"error": "Company name, contact email, and admin email are required"}, 400)
    if AuthService().find_by_email(admin_email):
        return _json_response({"error": f"{admin_email} already has a Workmate Shield account."}, 409)

    logo_url = (body.get("logo_url") or "").strip()
    tenant = svc.create_tenant(
        company_name=company_name, contact_email=contact_email, admin_email=admin_email,
        contact_name=contact_name, contact_mobile=contact_mobile, designation=designation,
        primary_color=primary_color, logo_url=logo_url,
    )

    auth_svc = AuthService()
    temp_password = generate_temp_password()
    auth_svc.create_user(
        email=admin_email, password=temp_password, display_name=contact_name,
        role="admin", tenant_id=tenant["id"], must_change_password=True,
    )

    invite_warning = None
    login_url = f"{config.FRONTEND_URL}/auth/login"
    try:
        _send_platform_email(
            admin_email,
            f"{company_name} is set up on Workmate Shield - here's your login",
            f"""<p>Hi {escape(contact_name or '')},</p>
                <p><strong>{escape(company_name)}</strong> has been set up on Workmate Shield.
                You can now sign in to your dashboard:</p>
                <p><a href="{login_url}">{login_url}</a></p>
                <p>Email: {escape(admin_email)}<br>Temporary password: <strong>{escape(temp_password)}</strong></p>
                <p>You'll be asked to set a new password the first time you sign in.</p>
                <p>- The Workmate Shield team</p>""",
        )
    except Exception as exc:
        logging.error(f"Onboard-company email failed: {exc}", exc_info=True)
        invite_warning = "Company created, but the login email failed to send."

    _log_audit("TENANT", f"Onboarded company \"{company_name}\" (admin: {admin_email})")
    result = dict(tenant)
    if invite_warning:
        result["invite_warning"] = invite_warning
    return _json_response(result, 201)


# ---------------------------------------------------------------------------
# Cybersecurity news feed - Super Admin dashboard only.
# Pulled from free public security RSS feeds and cached in-process; the feeds
# are only re-fetched when the cache is older than _NEWS_TTL (twice a day), so
# the dashboard never blocks on the network and we stay well-mannered to the
# sources. No API key, no user data leaves the server.
# ---------------------------------------------------------------------------
_NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
]
_NEWS_TTL = 12 * 3600  # seconds - refresh at most twice a day
_NEWS_CACHE = {"items": [], "fetched_at": 0.0}
_NEWS_LOCK = threading.Lock()
_NEWS_UA = "WorkmateShield-NewsFetcher/1.0 (+security-awareness dashboard)"


def _parse_rss_feed(source: str, xml_text: str, limit: int = 6) -> list[dict]:
    """Minimal RSS 2.0 / Atom parser - stdlib only, tolerant of feed quirks."""
    import xml.etree.ElementTree as ET
    from email.utils import parsedate_to_datetime

    out: list[dict] = []
    root = ET.fromstring(xml_text)
    atom = "{http://www.w3.org/2005/Atom}"

    nodes = root.findall(".//item")
    is_atom = False
    if not nodes:
        nodes = root.findall(f".//{atom}entry")
        is_atom = True

    for node in nodes[:limit]:
        if is_atom:
            title = (node.findtext(f"{atom}title") or "").strip()
            link_el = node.find(f"{atom}link")
            link = (link_el.get("href") if link_el is not None else "") or ""
            pub = node.findtext(f"{atom}updated") or node.findtext(f"{atom}published") or ""
        else:
            title = (node.findtext("title") or "").strip()
            link = (node.findtext("link") or "").strip()
            pub = node.findtext("pubDate") or ""

        if not title or not link:
            continue
        iso, ts = "", 0.0
        try:
            dt = parsedate_to_datetime(pub) if pub else None
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                iso, ts = dt.isoformat(), dt.timestamp()
        except Exception:
            pass
        out.append({"title": title, "link": link, "source": source,
                    "published": iso, "_ts": ts})
    return out


def _refresh_cyber_news() -> None:
    collected: list[dict] = []
    for source, url in _NEWS_FEEDS:
        try:
            resp = requests.get(url, timeout=6, headers={"User-Agent": _NEWS_UA})
            resp.raise_for_status()
            collected.extend(_parse_rss_feed(source, resp.text))
        except Exception as exc:
            logging.warning(f"Cyber-news fetch failed for {source}: {exc}")
    if collected:
        collected.sort(key=lambda it: it.get("_ts", 0.0), reverse=True)
        _NEWS_CACHE["items"] = collected[:15]
        _NEWS_CACHE["fetched_at"] = time.time()


def _get_cyber_news(force: bool = False) -> list[dict]:
    with _NEWS_LOCK:
        stale = (time.time() - _NEWS_CACHE["fetched_at"]) > _NEWS_TTL
        if force or stale or not _NEWS_CACHE["items"]:
            _refresh_cyber_news()
        return _NEWS_CACHE["items"]


@app.route("/api/admin/news", methods=["GET", "OPTIONS"])
def admin_cyber_news():
    """Latest cybersecurity headlines for the dashboard. Available to every
    logged-in organization (any authenticated role); the content is public
    threat-intel news, not tenant-specific data."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not role:
        return _unauthorized()
    force = request.args.get("refresh") == "1"
    items = _get_cyber_news(force=force)
    return _json_response({
        "items": items,
        "fetched_at": _NEWS_CACHE["fetched_at"],
        "sources": [s for s, _ in _NEWS_FEEDS],
    })


@app.route("/api/admin/tenants/<tenant_id>", methods=["GET", "PUT", "DELETE", "OPTIONS"])
def admin_tenant_detail(tenant_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")

    if request.method == "GET":
        svc = TenantService()
        tenant = svc.get_tenant(tenant_id)
        if not tenant:
            return _json_response({"error": "Company not found"}, 404)
        employees = TenantService(tenant_id=tenant_id).list_employees()
        registration = RegistrationService().get_by_tenant_id(tenant_id)
        try:
            activity = TenantService(tenant_id=tenant_id).list_audit_logs() or []
        except Exception:
            activity = []
        try:
            campaigns = PhishingCampaignService(tenant_id=tenant_id).list_campaigns()
        except Exception:
            campaigns = []
        out = dict(tenant)
        out["employees"] = employees
        out["registration"] = registration
        out["activity"] = activity[:25]
        out["campaigns"] = campaigns
        return _json_response(out)

    if tenant_id == "default":
        return _json_response({"error": "The default tenant can't be edited or deleted here"}, 400)
    svc = TenantService()

    if request.method == "DELETE":
        deleted = svc.delete_tenant(tenant_id)
        if not deleted:
            return _json_response({"error": "Company not found"}, 404)
        _log_audit("TENANT", f"Deleted company {tenant_id} and all of its data")
        return _json_response({"message": "Company deleted"})

    body = request.get_json(force=True, silent=True) or {}
    updates = {}
    for key in ("company_name", "contact_name", "contact_email", "contact_mobile", "designation", "admin_email", "primary_color", "status"):
        if key in body:
            updates[key] = body[key]
    tenant = svc.update_tenant(tenant_id, updates)
    if not tenant:
        return _json_response({"error": "Company not found"}, 404)
    _log_audit("TENANT", f"Updated company \"{tenant['company_name']}\"")
    return _json_response(tenant)


@app.route("/api/admin/tenants/<tenant_id>/campaigns/<campaign_id>/recipients",
           methods=["GET", "OPTIONS"])
def admin_tenant_campaign_recipients(tenant_id, campaign_id):
    """Super-admin drill-down: a specific tenant's campaign result + its
    recipients (per-employee open/click outcome). Tenant-scoped via the
    service, so one company's campaign id can't read another's."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    svc = PhishingCampaignService(tenant_id=tenant_id)
    campaign = svc.get_campaign(campaign_id)
    if not campaign:
        return _json_response({"error": "Campaign not found"}, 404)
    recipients = []
    for r in svc.list_recipients(campaign_id):
        r = dict(r)
        if r.get("phone"):
            r["phone"] = mask_phone(r["phone"])
        recipients.append(r)
    return _json_response({"campaign": campaign, "recipients": recipients})


# ---------------------------------------------------------------------------
# Custom email/password auth (replaces Clerk as the login path)
# ---------------------------------------------------------------------------

def _send_platform_email(to_email: str, subject: str, body_html: str) -> None:
    """Transactional email for registration/onboarding/approval - separate
    from the phishing-simulation send path above. Prefers Resend (HTTPS,
    works on this host) over SMTP (blocked here - see config.py)."""
    if config.RESEND_API_KEY and config.PLATFORM_EMAIL_FROM:
        resp = requests.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {config.RESEND_API_KEY}"},
            json={"from": config.PLATFORM_EMAIL_FROM, "to": to_email, "subject": subject, "html": body_html},
            timeout=15,
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Resend error {resp.status_code}: {resp.text}")
        return
    if config.SENDGRID_API_KEY and config.SENDGRID_FROM_EMAIL:
        _send_via_sendgrid(to_email, subject, body_html, config.SENDGRID_FROM_NAME, _default_email_config())
        return
    with _smtp_connection(_default_email_config()) as conn:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = formataddr((config.SMTP_FROM_NAME, config.SMTP_FROM_EMAIL))
        msg["To"] = to_email
        msg.attach(MIMEText(body_html, "html"))
        conn.sendmail(config.SMTP_FROM_EMAIL, [to_email], msg.as_string())


def _platform_email_template(heading: str, body_html: str,
                             cta_label: str | None = None,
                             cta_url: str | None = None) -> str:
    """Wrap transactional email content in a responsive, email-safe branded
    layout (inline styles + tables so it renders in Gmail/Outlook). `body_html`
    is trusted caller-built HTML; any user-supplied values must already be
    escaped by the caller."""
    button = ""
    if cta_label and cta_url:
        button = f"""
              <table role="presentation" cellpadding="0" cellspacing="0" style="margin:26px 0 8px;">
                <tr><td align="center" bgcolor="#7a1220" style="border-radius:8px;">
                  <a href="{cta_url}" style="display:inline-block;padding:13px 30px;font-family:Arial,Helvetica,sans-serif;font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none;border-radius:8px;">{escape(cta_label)}</a>
                </td></tr>
              </table>"""
    return f"""<!DOCTYPE html>
<html>
  <body style="margin:0;padding:0;background-color:#f4f5f7;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f4f5f7;padding:32px 12px;">
      <tr><td align="center">
        <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background-color:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e5e7eb;">
          <tr><td style="background-color:#7a1220;padding:18px 32px;">
            <table role="presentation" cellpadding="0" cellspacing="0"><tr>
              <td style="padding-right:12px;vertical-align:middle;"><img src="{config.FRONTEND_URL}/workmate-shield-logo.png" width="40" height="40" alt="Workmate Shield" style="display:block;border-radius:8px;background:#ffffff;" /></td>
              <td style="vertical-align:middle;font-family:Arial,Helvetica,sans-serif;font-size:18px;font-weight:bold;letter-spacing:0.5px;color:#ffffff;">WORKMATE <span style="color:#f4b8bf;">SHIELD</span></td>
            </tr></table>
          </td></tr>
          <tr><td style="padding:32px;font-family:Arial,Helvetica,sans-serif;color:#1f2937;">
            <h1 style="margin:0 0 16px;font-size:20px;line-height:1.3;color:#111827;">{escape(heading)}</h1>
            <div style="font-size:15px;line-height:1.65;color:#374151;">{body_html}</div>
            {button}
          </td></tr>
          <tr><td style="padding:20px 32px;border-top:1px solid #f0f0f0;font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#6b7280;line-height:1.6;">
            Regards,<br><strong style="color:#4b5563;">The Workmate Shield Team</strong>
            <p style="margin:12px 0 0;font-size:11px;color:#9ca3af;">This is an automated message from Workmate Shield. If you did not request this, please ignore this email.</p>
          </td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>"""


SUPER_ADMIN_NOTIFY_EMAIL = os.environ.get("SUPER_ADMIN_NOTIFY_EMAIL", "vinitvyaduvanshi@gmail.com")


def _notify_super_admin(subject: str, heading: str, body_html: str,
                        cta_label: str | None = None, cta_url: str | None = None) -> None:
    """Best-effort email to the platform super admin (e.g. a new company
    registration). Never raises - a failure must not break the public request
    that triggered it."""
    if not SUPER_ADMIN_NOTIFY_EMAIL:
        return
    try:
        _send_platform_email(
            SUPER_ADMIN_NOTIFY_EMAIL,
            subject,
            _platform_email_template(heading, body_html, cta_label=cta_label, cta_url=cta_url),
        )
    except Exception as exc:
        logging.warning(f"Super-admin notification failed: {exc}")


@app.route("/api/auth/login", methods=["POST", "OPTIONS"])
def auth_login():
    if request.method == "OPTIONS":
        return "", 200
    body = request.get_json(force=True, silent=True) or {}
    email = (body.get("email") or "").strip()
    password = body.get("password") or ""
    if not email or not password:
        return _json_response({"error": "Email and password are required"}, 400)

    # Email is case-insensitive (find_by_email lowercases, and every stored
    # email is lowercased at write time). The only non-email login id is the
    # seeded super-admin username, which - unlike emails - is matched
    # case-sensitively, exactly as configured.
    if "@" not in email and email != os.environ.get("SUPER_ADMIN_USERNAME", "Workmate123"):
        return _json_response({"error": "Invalid email or password"}, 401)

    svc = AuthService()
    user = svc.find_by_email(email)
    if not user or user["status"] != "active" or not svc.verify_password(user, password):
        return _json_response({"error": "Invalid email or password"}, 401)

    token = _generate_session_token(user)
    _log_audit("SECURITY", f"\"{user['email']}\" signed in")
    tenant_id = user["tenant_id"] or "default"
    company_name = TenantService(tenant_id=tenant_id).get_settings_raw()["name"]
    return _json_response({
        "token": token,
        "email": user["email"],
        "name": user["display_name"] or user["email"],
        "role": user["role"],
        "tenant_id": tenant_id,
        "company_name": company_name,
        "must_change_password": user["must_change_password"],
    })


@app.route("/api/auth/logout", methods=["POST", "OPTIONS"])
def auth_logout():
    if request.method == "OPTIONS":
        return "", 200
    # Stateless JWT - nothing to invalidate server-side; the frontend just
    # discards the token. Kept as a route so the frontend has a stable
    # endpoint to call regardless of how sessions are implemented.
    return _json_response({"logged_out": True})


@app.route("/api/auth/me", methods=["GET", "OPTIONS"])
def auth_me():
    if request.method == "OPTIONS":
        return "", 200
    info = _get_session_info()
    if not info:
        return _unauthorized()
    return _json_response(info)


@app.route("/api/auth/change-password", methods=["POST", "OPTIONS"])
def auth_change_password():
    if request.method == "OPTIONS":
        return "", 200
    info = _get_session_info()
    if not info:
        return _unauthorized()
    body = request.get_json(force=True, silent=True) or {}
    current_password = body.get("current_password") or ""
    new_password = body.get("new_password") or ""
    if len(new_password) < 8:
        return _json_response({"error": "New password must be at least 8 characters"}, 400)

    svc = AuthService()
    user = svc.find_by_id(info["user_id"])
    if not user or not svc.verify_password(user, current_password):
        return _json_response({"error": "Current password is incorrect"}, 401)
    svc.reset_password(user["id"], new_password, must_change_password=False)
    _log_audit("SECURITY", f"\"{user['email']}\" changed their password")
    return _json_response({"changed": True})


# ---------------------------------------------------------------------------
# Public registration -> onboarding -> maker-checker approval pipeline
# ---------------------------------------------------------------------------

@app.route("/api/public/register", methods=["POST", "OPTIONS"])
def public_register():
    """Step 1: basic company details from the landing page. Emails the
    contact a link to the full onboarding form (step 2) - nothing is
    reviewable by the super admin until that's submitted."""
    if request.method == "OPTIONS":
        return "", 200
    body = request.get_json(force=True, silent=True) or {}
    company_name = (body.get("company_name") or "").strip()
    contact_name = (body.get("contact_name") or "").strip()
    contact_email = (body.get("contact_email") or "").strip().lower()
    contact_mobile = (body.get("contact_mobile") or "").strip()
    designation = (body.get("designation") or "").strip()
    if not company_name or not contact_name or not contact_email:
        return _json_response({"error": "Company name, contact name, and contact email are required"}, 400)
    if not _EMAIL_RE.match(contact_email):
        return _json_response({"error": "Enter a valid email address"}, 400)
    # Mirrors the frontend's zod rule exactly - optional, but if given it
    # must be a 10-digit number. A client-only check lets anyone post
    # straight to this API and skip it entirely.
    if contact_mobile and not re.match(r"^\d{10}$", contact_mobile):
        return _json_response({"error": "Mobile number must be 10 digits"}, 400)

    reg_svc = RegistrationService()
    registration, raw_token = reg_svc.create_registration(
        company_name=company_name, contact_name=contact_name, contact_email=contact_email,
        contact_mobile=contact_mobile, designation=designation,
    )
    onboarding_url = f"{config.FRONTEND_URL}/onboarding/{raw_token}"

    email_warning = None
    try:
        onboarding_body = (
            f"<p style='margin:0 0 14px;'>Hi {escape(contact_name)},</p>"
            f"<p style='margin:0 0 14px;'>Thank you for registering <strong>{escape(company_name)}</strong> with "
            f"Workmate Shield — we are truly glad to have you with us.</p>"
            f"<p style='margin:0 0 14px;'>Please click the button below to continue your onboarding and finish "
            f"setting up your account. It only takes a couple of minutes, and we would be grateful if you could "
            f"complete it at your earliest convenience.</p>"
            f"<p style='margin:18px 0 6px;font-size:13px;color:#6b7280;'>If the button does not work, please copy and "
            f"paste this link into your browser:</p>"
            f"<p style='margin:0;font-size:13px;'><a href='{onboarding_url}' style='color:#7a1220;word-break:break-all;'>{onboarding_url}</a></p>"
        )
        _send_platform_email(
            contact_email,
            f"Please finish setting up {company_name} on Workmate Shield",
            _platform_email_template(
                "Finish setting up your account",
                onboarding_body,
                cta_label="Continue onboarding",
                cta_url=onboarding_url,
            ),
        )
    except Exception as exc:
        logging.error(f"Registration email failed: {exc}", exc_info=True)
        email_warning = "Registration received, but the onboarding email failed to send."

    # Let the platform super admin know a new company has registered.
    _notify_super_admin(
        f"New registration: {company_name}",
        "A new company has registered",
        (
            "<p style='margin:0 0 14px;'>A new company has just registered on Workmate Shield and started onboarding:</p>"
            "<table style='font-size:14px;color:#374151;border-collapse:collapse;'>"
            f"<tr><td style='padding:3px 14px 3px 0;color:#6b7280;'>Company</td><td style='padding:3px 0;'><strong>{escape(company_name)}</strong></td></tr>"
            f"<tr><td style='padding:3px 14px 3px 0;color:#6b7280;'>Contact</td><td style='padding:3px 0;'>{escape(contact_name)}</td></tr>"
            f"<tr><td style='padding:3px 14px 3px 0;color:#6b7280;'>Email</td><td style='padding:3px 0;'>{escape(contact_email)}</td></tr>"
            f"<tr><td style='padding:3px 14px 3px 0;color:#6b7280;'>Mobile</td><td style='padding:3px 0;'>{escape(contact_mobile or '-')}</td></tr>"
            f"<tr><td style='padding:3px 14px 3px 0;color:#6b7280;'>Designation</td><td style='padding:3px 0;'>{escape(designation or '-')}</td></tr>"
            "</table>"
            "<p style='margin:16px 0 0;font-size:13px;color:#6b7280;'>They will appear for your approval once they complete onboarding.</p>"
        ),
        cta_label="Open Super Admin Console",
        cta_url=f"{config.FRONTEND_URL}/dashboard/super-admin",
    )

    result = {"id": registration["id"], "company_name": registration["company_name"]}
    if email_warning:
        result["email_warning"] = email_warning
    # Local-debug convenience only - mirrors EXPOSE_LOCAL_ONBOARDING_URL used
    # elsewhere in similar flows; never enabled by default in production.
    if os.environ.get("EXPOSE_ONBOARDING_URL") == "true":
        result["debug_onboarding_url"] = onboarding_url
    return _json_response(result, 201)


@app.route("/api/public/onboarding/<token>", methods=["GET", "POST", "OPTIONS"])
def public_onboarding(token):
    if request.method == "OPTIONS":
        return "", 200
    reg_svc = RegistrationService()

    if request.method == "GET":
        reg = reg_svc.get_by_token(token)
        if not reg:
            return _json_response({"error": "This onboarding link isn't valid"}, 404)
        return _json_response({
            "company_name": reg["company_name"], "contact_name": reg["contact_name"],
            "contact_email": reg["contact_email"], "contact_mobile": reg["contact_mobile"],
            "designation": reg["designation"], "status": reg["status"],
        })

    body = request.get_json(force=True, silent=True) or {}
    address = (body.get("address") or "").strip()
    gst_number = (body.get("gst_number") or "").strip()
    employee_count = (body.get("employee_count") or "").strip()
    logo_url = (body.get("logo_url") or "").strip()
    primary_color = (body.get("primary_color") or "#7a1220").strip()
    secondary_color = (body.get("secondary_color") or "#1f2937").strip()
    if not address:
        return _json_response({"error": "Company address is required"}, 400)
    if not _ADDRESS_RE.match(address):
        return _json_response(
            {"error": "Address can only contain letters, numbers, spaces, and , . - / # &  (no ! @ or other symbols)"},
            400,
        )
    if gst_number and not re.match(r'^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$', gst_number.upper()):
        return _json_response({"error": "Enter a valid 15-character GSTIN, or leave it blank."}, 400)
    for color_label, color_val in (("Primary color", primary_color), ("Secondary color", secondary_color)):
        if not re.match(r"^#[0-9a-fA-F]{6}$", color_val):
            return _json_response({"error": f"{color_label} must be a 6-digit hex color like #7a1220"}, 400)
    if employee_count and employee_count not in EMPLOYEE_RANGE_OPTIONS:
        return _json_response({"error": "employee_count must be one of the offered ranges"}, 400)

    try:
        reg = reg_svc.submit_onboarding(token, address, gst_number, employee_count, logo_url, primary_color, secondary_color)
    except ValueError as exc:
        return _json_response({"error": str(exc)}, 409)
    if not reg:
        return _json_response({"error": "This onboarding link isn't valid"}, 404)

    # Onboarding is complete and the registration is now SUBMITTED - this is
    # the actionable moment, so prompt the super admin to review/approve.
    _notify_super_admin(
        f"Approval needed: {reg['company_name']}",
        "A company is awaiting your approval",
        (
            f"<p style='margin:0 0 14px;'><strong>{escape(reg['company_name'])}</strong> has completed onboarding "
            "and is awaiting your review and approval.</p>"
            f"<p style='margin:0 0 14px;font-size:14px;color:#374151;'>Contact: {escape(reg.get('contact_name') or '')} "
            f"&lt;{escape(reg.get('contact_email') or '')}&gt;</p>"
            "<p style='margin:0;font-size:13px;color:#6b7280;'>Open the console to verify the details, then approve, "
            "request changes, or reject.</p>"
        ),
        cta_label="Review and approve",
        cta_url=f"{config.FRONTEND_URL}/dashboard/super-admin",
    )
    return _json_response({"status": reg["status"]})


@app.route("/api/public/onboarding/<token>/logo", methods=["POST", "OPTIONS"])
def public_onboarding_logo(token):
    """Logo upload during onboarding - unauthenticated like the rest of this
    step, but scoped to a single valid registration token so it can't be
    used as an open file-upload endpoint."""
    if request.method == "OPTIONS":
        return "", 200
    reg_svc = RegistrationService()
    reg = reg_svc.get_by_token(token)
    if not reg:
        return _json_response({"error": "This onboarding link isn't valid"}, 404)

    file = request.files.get("logo")
    if not file or not file.filename:
        return _json_response({"error": "No file provided"}, 400)
    ext = Path(file.filename).suffix.lower()
    if ext not in _ALLOWED_IMAGE_EXTS:
        return _json_response({"error": f"File type not allowed. Use: {sorted(_ALLOWED_IMAGE_EXTS)}"}, 400)
    data = file.read()
    if len(data) > _MAX_IMAGE_BYTES:
        return _json_response({"error": "File exceeds 5 MB limit"}, 400)
    if not data:
        return _json_response({"error": "The uploaded file is empty"}, 400)
    # This route needs no login (only a valid onboarding token), so it gets the
    # same real-content check as the authenticated upload, not just the extension.
    if not _image_signature_matches(ext, data):
        return _json_response({"error": f"File content does not look like a valid {ext} image"}, 400)

    filename = f"{uuid.uuid4().hex}{ext}"
    try:
        _UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        (_UPLOADS_DIR / filename).write_bytes(data)
    except OSError as exc:
        logging.error(f"Onboarding logo could not be written: {exc}", exc_info=True)
        return _json_response({"error": f'Server could not save the logo ({exc.strerror or "write failed"})'}, 500)
    # Absolute, like upload_image: a bare /static/uploads/... path resolves
    # against whichever site renders it, and the dashboard's own origin
    # doesn't serve that folder, so the logo showed as a broken image.
    return _json_response({"url": f"{config.PHISHING_BASE_URL.rstrip('/')}/static/uploads/{filename}"})


@app.route("/api/admin/registrations", methods=["GET", "OPTIONS"])
def admin_registrations():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    status = request.args.get("status")
    return _json_response(RegistrationService().list_all(status=status))


@app.route("/api/admin/registrations/<registration_id>", methods=["GET", "OPTIONS"])
def admin_registration_detail(registration_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    reg = RegistrationService().get(registration_id)
    if not reg:
        return _json_response({"error": "Registration not found"}, 404)
    return _json_response(reg)


@app.route("/api/admin/registrations/<registration_id>/approve", methods=["POST", "OPTIONS"])
def admin_registration_approve(registration_id):
    """Maker-checker approval: creates the tenant + its first admin login,
    and emails the temp password. Everything up to here (registration,
    onboarding submission) was the 'maker' side; this is the 'checker'."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")

    reg_svc = RegistrationService()
    try:
        result = reg_svc.approve(registration_id)
    except ValueError as exc:
        return _json_response({"error": str(exc)}, 409)

    tenant, user, temp_password = result["tenant"], result["user"], result["temp_password"]
    login_url = f"{config.FRONTEND_URL}/auth/login"
    email_warning = None
    try:
        approve_body = (
            f"<p style='margin:0 0 14px;'>Dear {escape(tenant['contact_name'] or 'there')},</p>"
            f"<p style='margin:0 0 14px;'>We are truly delighted to let you know that "
            f"<strong>{escape(tenant['company_name'])}</strong> has been approved on Workmate Shield. "
            "Thank you so much for your patience during our review — we are honoured to have you with us and "
            "look forward to supporting your security-awareness journey every step of the way.</p>"
            "<p style='margin:0 0 14px;'>You can now sign in to your dashboard using the details below. For your "
            "security, we kindly request that you set a new password the first time you sign in.</p>"
            "<div style='margin:0 0 6px;padding:14px 16px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;font-size:14px;color:#374151;'>"
            f"<div style='margin-bottom:6px;'><span style='color:#6b7280;'>Email:</span> <strong>{escape(user['email'])}</strong></div>"
            f"<div><span style='color:#6b7280;'>Temporary password:</span> <strong style='font-family:monospace;'>{escape(temp_password)}</strong></div>"
            "</div>"
            "<p style='margin:16px 0 0;font-size:13px;color:#6b7280;'>If there is anything at all we can help with, "
            "please do not hesitate to reach out — we would be glad to assist.</p>"
        )
        _send_platform_email(
            user["email"],
            f"Welcome aboard — {tenant['company_name']} is approved on Workmate Shield",
            _platform_email_template(
                "Your account is approved",
                approve_body,
                cta_label="Sign in to your dashboard",
                cta_url=login_url,
            ),
        )
    except Exception as exc:
        logging.error(f"Approval email failed: {exc}", exc_info=True)
        email_warning = "Approved, but the notification email failed to send."

    _log_audit("TENANT", f"Approved registration for \"{tenant['company_name']}\"")
    out = {"tenant": tenant, "user_email": user["email"]}
    if email_warning:
        out["email_warning"] = email_warning
    return _json_response(out)


@app.route("/api/admin/registrations/<registration_id>/reject", methods=["POST", "OPTIONS"])
def admin_registration_reject(registration_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    body = request.get_json(force=True, silent=True) or {}
    reason = (body.get("reason") or "").strip()
    reg = RegistrationService().reject(registration_id, reason)
    if not reg:
        return _json_response({"error": "Registration not found"}, 404)
    _log_audit("TENANT", f"Rejected registration for \"{reg['company_name']}\"")
    return _json_response(reg)


@app.route("/api/admin/registrations/<registration_id>/request-changes", methods=["POST", "OPTIONS"])
def admin_registration_request_changes(registration_id):
    """Send a submitted registration back to the applicant with reviewer notes
    and a fresh onboarding link, so they can correct and resubmit."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    body = request.get_json(force=True, silent=True) or {}
    notes = (body.get("notes") or "").strip()
    if not notes:
        return _json_response({"error": "Please describe what needs to be changed."}, 400)

    result = RegistrationService().request_changes(registration_id, notes)
    if not result:
        return _json_response({"error": "Registration not found"}, 404)
    reg, raw_token = result
    onboarding_url = f"{config.FRONTEND_URL}/onboarding/{raw_token}"

    email_warning = None
    try:
        _send_platform_email(
            reg["contact_email"],
            f"Please update your Workmate Shield onboarding for {reg['company_name']}",
            _platform_email_template(
                "A few changes are needed",
                (
                    f"<p style='margin:0 0 14px;'>Hi {escape(reg.get('contact_name') or '')},</p>"
                    f"<p style='margin:0 0 14px;'>Thank you for submitting your onboarding for "
                    f"<strong>{escape(reg['company_name'])}</strong>. Before we can approve it, our team would be "
                    "grateful if you could review and update the following:</p>"
                    f"<div style='margin:0 0 14px;padding:12px 14px;background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;font-size:14px;color:#7c2d12;white-space:pre-wrap;'>{escape(notes)}</div>"
                    "<p style='margin:0 0 14px;'>Please click the button below to update your details and resubmit. "
                    "Thank you for your patience.</p>"
                    f"<p style='margin:18px 0 6px;font-size:13px;color:#6b7280;'>If the button does not work, copy and paste this link:</p>"
                    f"<p style='margin:0;font-size:13px;'><a href='{onboarding_url}' style='color:#7a1220;word-break:break-all;'>{onboarding_url}</a></p>"
                ),
                cta_label="Update my details",
                cta_url=onboarding_url,
            ),
        )
    except Exception as exc:
        logging.error(f"Request-changes email failed: {exc}", exc_info=True)
        email_warning = "Changes requested, but the email to the applicant failed to send."

    _log_audit("TENANT", f"Requested changes on registration for \"{reg['company_name']}\"")
    out = {"registration": reg}
    if email_warning:
        out["email_warning"] = email_warning
    if os.environ.get("EXPOSE_ONBOARDING_URL") == "true":
        out["debug_onboarding_url"] = onboarding_url
    return _json_response(out)


@app.route("/api/admin/registrations/<registration_id>/resend-onboarding", methods=["POST", "OPTIONS"])
def admin_registration_resend(registration_id):
    """Follow up on a pending onboarding: email the applicant a gentle reminder
    with a fresh onboarding link."""
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_tenants"):
        return _unauthorized() if not role else _forbidden("manage_tenants")
    try:
        result = RegistrationService().resend_onboarding(registration_id)
    except ValueError as exc:
        return _json_response({"error": str(exc)}, 409)
    if not result:
        return _json_response({"error": "Registration not found"}, 404)
    reg, raw_token = result
    onboarding_url = f"{config.FRONTEND_URL}/onboarding/{raw_token}"

    email_warning = None
    try:
        _send_platform_email(
            reg["contact_email"],
            f"A gentle reminder to finish setting up {reg['company_name']} on Workmate Shield",
            _platform_email_template(
                "Just a gentle reminder",
                (
                    f"<p style='margin:0 0 14px;'>Hi {escape(reg.get('contact_name') or '')},</p>"
                    f"<p style='margin:0 0 14px;'>We noticed your onboarding for <strong>{escape(reg['company_name'])}</strong> "
                    "is not quite finished yet. Whenever it is convenient, we would be truly grateful if you could take a "
                    "couple of minutes to complete it so we can get your account ready for you.</p>"
                    f"<p style='margin:18px 0 6px;font-size:13px;color:#6b7280;'>If the button does not work, please copy and paste this link:</p>"
                    f"<p style='margin:0;font-size:13px;'><a href='{onboarding_url}' style='color:#7a1220;word-break:break-all;'>{onboarding_url}</a></p>"
                ),
                cta_label="Finish onboarding",
                cta_url=onboarding_url,
            ),
        )
    except Exception as exc:
        logging.error(f"Resend onboarding email failed: {exc}", exc_info=True)
        email_warning = "Could not send the reminder email."

    _log_audit("TENANT", f"Resent onboarding link for \"{reg['company_name']}\"")
    out = {"registration": reg}
    if email_warning:
        out["email_warning"] = email_warning
    if os.environ.get("EXPOSE_ONBOARDING_URL") == "true":
        out["debug_onboarding_url"] = onboarding_url
    return _json_response(out)


@app.route("/api/auth/branding", methods=["GET", "OPTIONS"])
def branding():
    if request.method == "OPTIONS":
        return "", 200
    try:
        raw = TenantService(tenant_id=_get_tenant_id()).get_settings_raw()
        return _json_response({
            "tenant_id": _get_tenant_id(),
            "tenant_name": raw["name"],
            "logo_url": raw["logo_url"],
            "primary_color": raw["primary_color"],
            "sso_configured": bool(raw["sso_client_id"]),
        })
    except Exception as exc:
        logging.error(f"Branding error: {exc}", exc_info=True)
        return _json_response({"error": f"Server error: {exc}"}, 500)


# ---------------------------------------------------------------------------
# Team management - a tenant admin inviting their own colleagues, scoped to
# the current session's own tenant_id only (never a URL-supplied one, so one
# company's admin can never see or touch another company's team).
# ---------------------------------------------------------------------------

_TEAM_INVITABLE_ROLES = {"admin", "operator", "auditor", "template_author"}

def _team_user_view(u: dict) -> dict:
    return {
        "id": u["id"], "email": u["email"], "name": u["display_name"],
        "role": u["role"], "status": u["status"],
        "must_change_password": u["must_change_password"], "created_at": u["created_at"],
    }


@app.route("/api/tenant/team", methods=["GET", "POST", "OPTIONS"])
def tenant_team():
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_users"):
        return _unauthorized() if not role else _forbidden("manage_users")
    tenant_id = _get_tenant_id()
    auth_svc = AuthService()

    if request.method == "GET":
        return _json_response([_team_user_view(u) for u in auth_svc.list_by_tenant(tenant_id)])

    body = request.get_json(force=True, silent=True) or {}
    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip().lower()
    member_role = (body.get("role") or "operator").strip()
    if not name or not email:
        return _json_response({"error": "Name and email are required"}, 400)
    if member_role not in _TEAM_INVITABLE_ROLES:
        return _json_response({"error": f"role must be one of {sorted(_TEAM_INVITABLE_ROLES)}"}, 400)
    if auth_svc.find_by_email(email):
        return _json_response({"error": "A user with this email already exists"}, 409)

    tenant = TenantService().get_tenant(tenant_id)
    company_name = tenant["company_name"] if tenant else "your company"
    temp_password = generate_temp_password()
    user = auth_svc.create_user(
        email=email, password=temp_password, display_name=name,
        role=member_role, tenant_id=tenant_id, must_change_password=True,
    )

    email_warning = None
    login_url = f"{config.FRONTEND_URL}/auth/login"
    try:
        _send_platform_email(
            email,
            f"You've been added to {company_name} on Workmate Shield",
            f"""<p>Hi {escape(name)},</p>
                <p>You've been added as a <strong>{escape(_ROLE_LABELS.get(member_role, member_role))}</strong>
                on {escape(company_name)}'s Workmate Shield workspace. Sign in here:</p>
                <p><a href="{login_url}">{login_url}</a></p>
                <p>Email: {escape(email)}<br>Temporary password: <strong>{escape(temp_password)}</strong></p>
                <p>You'll be asked to set a new password the first time you sign in.</p>
                <p>- The Workmate Shield team</p>""",
        )
    except Exception as exc:
        logging.error(f"Team invite email failed: {exc}", exc_info=True)
        email_warning = "Added, but the invite email failed to send."

    _log_audit("SECURITY", f"Added \"{email}\" to the team as {member_role}")
    out = _team_user_view(user)
    if email_warning:
        out["email_warning"] = email_warning
    return _json_response(out, 201)


@app.route("/api/tenant/team/<user_id>", methods=["DELETE", "OPTIONS"])
def tenant_team_member(user_id):
    if request.method == "OPTIONS":
        return "", 200
    role = _get_role()
    if not _can(role, "manage_users"):
        return _unauthorized() if not role else _forbidden("manage_users")
    info = _get_session_info()
    if info and info.get("user_id") == user_id:
        return _json_response({"error": "You can't remove your own account"}, 400)
    deleted = AuthService().delete_user(user_id, _get_tenant_id())
    if not deleted:
        return _json_response({"error": "User not found"}, 404)
    _log_audit("SECURITY", f"Removed team member {user_id}")
    return _json_response({"deleted": True})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    # threaded=True: the SPA frontend fires several API calls in parallel on
    # page load, which the default single-threaded dev server serializes and
    # frequently drops (net::ERR_FAILED) under that load.
    app.run(host="0.0.0.0", port=port, debug=os.environ.get("FLASK_DEBUG", "0") == "1", threaded=True)
