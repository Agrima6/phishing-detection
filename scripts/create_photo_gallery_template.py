"""
One-off admin utility: add the "Event Photos Ready - Download Gallery"
phishing *simulation* template (the client's chosen Option A - the "your event
photos are ready to download" lure) to a tenant's template library, so it can be
chosen when building an awareness campaign.

This is a training lure that mimics a generic consumer photo-sharing service
(no company branding) telling the recipient their Family Day event photos are
ready. When the recipient clicks, the click is recorded like any other
simulation. Only the click is tracked.

The send engine fills these per-recipient tokens:
    {{first_name}}     -> recipient's first name (else "there")
    {{email}}          -> recipient's email
    {{phishing_link}}  -> the tracked simulation link

Idempotent: skips if a template of the same name already exists in the tenant.
Dry run by default; add --apply to write.

Usage (from the backend directory, with the venv):
    .venv/bin/python scripts/create_photo_gallery_template.py --list-tenants
    .venv/bin/python scripts/create_photo_gallery_template.py --tenant "<name or id>"
    .venv/bin/python scripts/create_photo_gallery_template.py --tenant "<name or id>" --apply
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

from tenant_service import TenantService  # noqa: E402

TEMPLATE_NAME = "Event Photos Ready - Download Gallery"
SUBJECT = "\U0001F4F8 Your Family Day photos are ready to download"

# NOTE: plain (non-f) string. The {{first_name}} / {{email}} / {{phishing_link}}
# tokens are literal for the send engine, and there is no %-formatting here, so
# the '%' / brace pitfalls that broke the Amazon template cannot recur.
BODY_HTML = """<html>
<body style="margin:0;padding:0;background-color:#eef1f5;font-family:Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#eef1f5;padding:24px 0;">
    <tr>
      <td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background-color:#ffffff;border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(15,23,42,0.08);">
          <!-- Header -->
          <tr>
            <td style="background-color:#0d9488;background:linear-gradient(135deg,#0d9488,#0f766e);padding:30px 40px;text-align:center;">
              <div style="font-size:34px;line-height:1;">&#128247;</div>
              <p style="margin:8px 0 0 0;font-size:22px;font-weight:700;color:#ffffff;">Your photos are ready!</p>
              <p style="margin:5px 0 0 0;font-size:13px;color:#ccfbf1;">Family Day &bull; 2025 Album</p>
            </td>
          </tr>
          <!-- Body -->
          <tr>
            <td style="padding:28px 40px 6px;">
              <p style="font-size:15px;color:#0f172a;margin:0 0 14px 0;">Hi {{first_name}},</p>
              <p style="font-size:14px;line-height:1.6;color:#334155;margin:0 0 20px 0;">
                The photos from the <strong>Family Day</strong> event are now ready to view and download.
                We've put together <strong>240+ moments</strong> from the day &mdash; find yourself in the crowd!
              </p>
              <!-- Thumbnail grid (solid colours so every email client renders them) -->
              <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 20px 0;">
                <tr>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#14b8a6;"></div></td>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#f59e0b;"></div></td>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#3b82f6;"></div></td>
                </tr>
                <tr>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#ef4444;"></div></td>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#8b5cf6;"></div></td>
                  <td style="padding:4px;"><div style="height:80px;border-radius:8px;background-color:#10b981;"></div></td>
                </tr>
              </table>
              <!-- CTA -->
              <table cellpadding="0" cellspacing="0" style="margin:6px auto 16px;">
                <tr>
                  <td align="center" style="background-color:#0d9488;border-radius:8px;">
                    <a href="{{phishing_link}}" target="_blank" style="display:inline-block;padding:14px 36px;font-size:15px;font-weight:700;color:#ffffff;text-decoration:none;">
                      View &amp; Download Photos
                    </a>
                  </td>
                </tr>
              </table>
              <p style="font-size:12px;color:#94a3b8;text-align:center;margin:0 0 22px 0;">
                This gallery link expires in 7 days.
              </p>
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="background-color:#f8fafc;padding:16px 40px;border-top:1px solid #eef1f5;text-align:center;">
              <p style="font-size:11px;color:#94a3b8;line-height:1.6;margin:0;">
                You received this because photos from your event were shared with {{email}}.
                If this wasn't meant for you, you can ignore this message.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def find_tenant(query: str) -> dict:
    tenants = TenantService().list_tenants()
    exact = [t for t in tenants if t["id"] == query or t["company_name"].strip().lower() == query.strip().lower()]
    matches = exact or [t for t in tenants if query.strip().lower() in t["company_name"].lower()]
    if len(matches) != 1:
        print(f"{len(matches)} companies match {query!r}:")
        for t in matches or tenants:
            print(f"  {t['id']}  {t['company_name']}")
        sys.exit("Pass the exact company name or its id with --tenant.")
    return matches[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", help="company name (or tenant id) as shown in Super Admin")
    ap.add_argument("--list-tenants", action="store_true")
    ap.add_argument("--apply", action="store_true", help="actually write; default is a dry run")
    args = ap.parse_args()

    if args.list_tenants:
        for t in TenantService().list_tenants():
            print(f"{t['id']}  {t['company_name']}")
        return
    if not args.tenant:
        ap.error("give --tenant (or --list-tenants)")

    tenant = find_tenant(args.tenant)
    svc = TenantService(tenant_id=tenant["id"])
    exists = any(t["name"] == TEMPLATE_NAME for t in svc.list_templates())

    print(f"Company: {tenant['company_name']} ({tenant['id']})")
    print(f"Template: {TEMPLATE_NAME!r}")
    print(f"Subject:  {SUBJECT!r}")
    if exists:
        print("Already present in this company - nothing to do.")
        return
    print("Not present yet - will be added (it appears at the TOP of Templates, newest first).")

    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply to save.")
        return

    svc.create_template(
        name=TEMPLATE_NAME,
        category="link-click",
        subject=SUBJECT,
        body=BODY_HTML,
        description=("Generic 'your event photos are ready to download' simulation "
                     "(Option A - photo-gallery lure, no company branding). The click "
                     "is tracked like any other link-click drive."),
        theme="File Sharing & Media",
        channel="email",
    )
    svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script added template: {TEMPLATE_NAME}")
    print("\nDone: template added. It now appears at the top of the Templates list.")


if __name__ == "__main__":
    main()
