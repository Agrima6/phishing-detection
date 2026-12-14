"""
One-off admin utility: add the "Event Photos Ready - Google Photos Album"
phishing *simulation* template (the client's chosen Template 1) to a tenant's
template library, so it can be chosen when building an awareness campaign.

Training lure that mimics a Google Photos "a shared album is ready" notification
(no recipient-company branding) telling the recipient their Family Day event
photos have been shared. On click, the click is recorded like any other
simulation. No photos are embedded (clean notification style).

The send engine fills these per-recipient tokens:
    {{first_name}}     -> recipient's first name (else "there")
    {{email}}          -> recipient's email
    {{phishing_link}}  -> the tracked simulation link

Idempotent: skips if a template of the same name already exists in the tenant.
Dry run by default; add --apply to write.

Usage (from the backend directory, with the venv):
    .venv/bin/python scripts/create_google_photos_template.py --list-tenants
    .venv/bin/python scripts/create_google_photos_template.py --tenant "<name or id>"
    .venv/bin/python scripts/create_google_photos_template.py --tenant "<name or id>" --apply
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

TEMPLATE_NAME = "Event Photos Ready - Google Photos Album"
SUBJECT = "Family Day 2026 – your shared album is ready"

# NOTE: plain (non-f) string. The {{first_name}} / {{email}} / {{phishing_link}}
# tokens are literal for the send engine, and there is NO %-formatting here, so
# the '%' / brace pitfall that broke the Amazon template cannot recur.
# Logo + album icon are inline SVG (render in the portal preview and modern mail
# clients); where a client strips SVG (e.g. Outlook desktop) the "Google Photos"
# wordmark still carries the branding.
BODY_HTML = """<html>
<body style="margin:0;padding:0;background-color:#f1f3f4;font-family:Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f3f4;padding:24px 0;">
    <tr>
      <td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background-color:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 1px 4px rgba(0,0,0,0.1);">
          <!-- Brand + heading -->
          <tr>
            <td style="padding:26px 30px 6px;">
              <span style="vertical-align:middle;">
                <svg viewBox="0 0 48 48" width="24" height="24" style="vertical-align:middle">
                  <path fill="#FBBC04" d="M22 10a12 12 0 0 0-12 12h12V10z"/>
                  <path fill="#EA4335" d="M26 10v12h12A12 12 0 0 0 26 10z"/>
                  <path fill="#4285F4" d="M38 26H26v12a12 12 0 0 0 12-12z"/>
                  <path fill="#34A853" d="M22 38V26H10a12 12 0 0 0 12 12z"/>
                </svg>
              </span>
              <span style="font-size:16px;font-weight:500;color:#5f6368;vertical-align:middle;margin-left:8px;">Google&nbsp;Photos</span>
              <p style="font-size:22px;font-weight:400;color:#202124;margin:24px 0 6px 0;">Your album is ready</p>
              <p style="font-size:14px;line-height:1.6;color:#3c4043;margin:0 0 20px 0;">
                Hi {{first_name}}, your photos from <strong>Family Day &ndash; December 2026</strong> have been shared with you. View the album and download your favourites.
              </p>
            </td>
          </tr>
          <!-- Album card -->
          <tr>
            <td style="padding:0 30px;">
              <table width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #e8eaed;border-radius:12px;">
                <tr>
                  <td width="62" style="padding:16px 0 16px 18px;vertical-align:middle;">
                    <svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#5f6368" stroke-width="1.7" stroke-linejoin="round">
                      <rect x="3" y="7" width="14" height="12" rx="2"></rect>
                      <path d="M7 7V5.5A1.5 1.5 0 0 1 8.5 4H19a1.5 1.5 0 0 1 1.5 1.5V16a1.5 1.5 0 0 1-1.5 1.5"></path>
                      <circle cx="7.5" cy="11" r="1.4" fill="#5f6368" stroke="none"></circle>
                      <path d="M4 17l4-3 3 2 3-3 3 4"></path>
                    </svg>
                  </td>
                  <td style="padding:16px 18px 16px 10px;vertical-align:middle;">
                    <div style="font-size:16px;font-weight:500;color:#202124;">Family Day 2026</div>
                    <div style="font-size:13px;color:#5f6368;margin-top:2px;">240 items &bull; shared album</div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- CTA -->
          <tr>
            <td style="padding:24px 30px 10px;">
              <table cellpadding="0" cellspacing="0">
                <tr>
                  <td style="background-color:#1a73e8;border-radius:6px;">
                    <a href="{{phishing_link}}" target="_blank" style="display:inline-block;padding:11px 28px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;">View album</a>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="background-color:#f8f9fa;border-top:1px solid #eef1f5;padding:16px 30px;">
              <p style="font-size:12px;color:#80868b;line-height:1.6;margin:0 0 3px 0;">You're receiving this because an album was shared with {{email}}.</p>
              <p style="font-size:12px;color:#80868b;margin:0;">Google LLC &bull; 1600 Amphitheatre Parkway, Mountain View, CA 94043</p>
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
    # Only match this tenant's OWN template (never a global one of the same name).
    existing = next((t for t in svc.list_templates()
                     if t["name"] == TEMPLATE_NAME and not t.get("is_global")), None)

    description = ("Google Photos 'shared album is ready' simulation (Template 1). "
                   "Generic event-photos lure, no recipient-company branding. The "
                   "click is tracked like any other link-click drive.")

    print(f"Company: {tenant['company_name']} ({tenant['id']})")
    print(f"Template: {TEMPLATE_NAME!r}")
    print(f"Subject:  {SUBJECT!r}")
    if existing:
        print("Already present - its subject/body will be UPDATED to the latest version.")
    else:
        print("Not present yet - will be added (it appears at the TOP of Templates, newest first).")

    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply to save.")
        return

    if existing:
        updated = svc.update_template(
            existing["id"],
            name=TEMPLATE_NAME,
            category="link-click",
            subject=SUBJECT,
            body=BODY_HTML,
            description=description,
            theme="File Sharing & Media",
        )
        if not updated:
            sys.exit("Update failed - the existing template is not editable by this tenant.")
        svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script updated template: {TEMPLATE_NAME}")
        print("\nDone: template updated with the latest content (bold 'December 2026').")
    else:
        svc.create_template(
            name=TEMPLATE_NAME,
            category="link-click",
            subject=SUBJECT,
            body=BODY_HTML,
            description=description,
            theme="File Sharing & Media",
            channel="email",
        )
        svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script added template: {TEMPLATE_NAME}")
        print("\nDone: template added. It now appears at the top of the Templates list.")


if __name__ == "__main__":
    main()
