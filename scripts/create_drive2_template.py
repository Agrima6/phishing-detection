"""
One-off admin utility: add the "OneDrive confidential file shared" phishing
*simulation* template (the client's "2nd template" format) to a tenant's
template library, so it can be chosen when building an awareness campaign.

This is a training lure, so it is deliberately imperfect: the brand reads
"G-PIT" (a misspelling of the real G-TIP) as a spot-the-fake cue for staff.

It uses two department-aware tokens the send engine fills in per recipient
from their employee record:
    {{department}}     -> the recipient's department (else "Not specified")
    {{dept_document}}  -> "<Department> - Confidential.xlsx" (else
                          "Confidential Document.xlsx")
plus the standard {{first_name}} / {{phishing_link}} tokens.

Idempotent: skips if a template of the same name already exists in the
tenant. Dry run by default; add --apply to write.

Usage (from the backend directory, with the venv active):
    python3 scripts/create_drive2_template.py --list-tenants
    python3 scripts/create_drive2_template.py --tenant "<name or id>"
    python3 scripts/create_drive2_template.py --tenant "<name or id>" --apply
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

TEMPLATE_NAME = "OneDrive Confidential File Shared - Template 2"
ACCENT = "#094ab2"

BODY_HTML = f"""<html>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:Arial, Helvetica, sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f5f9;padding:24px 0;">
    <tr>
      <td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background-color:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,0.1);">
          <tr>
            <td style="background-color:{ACCENT};padding:28px 40px;">
              <p style="margin:0;font-size:20px;font-weight:bold;color:#ffffff;">G-PIT</p>
              <p style="margin:4px 0 0 0;font-size:12px;color:rgba(255,255,255,0.85);">Confidential file shared with you</p>
            </td>
          </tr>
          <tr>
            <td style="padding:32px 40px;">
              <p style="font-size:15px;color:#1e293b;margin:0 0 16px 0;">Hi {{{{first_name}}}},</p>
              <p style="font-size:15px;color:#334155;line-height:1.6;margin:0 0 16px 0;">
                A confidential document from your department has been shared with a recipient outside the organization.
              </p>
              <table cellpadding="0" cellspacing="0" style="margin:0 0 16px 0;font-size:14px;color:#334155;">
                <tr>
                  <td style="padding:4px 12px 4px 0;color:#64748b;">Department:</td>
                  <td style="padding:4px 0;font-weight:bold;">{{{{department}}}}</td>
                </tr>
                <tr>
                  <td style="padding:4px 12px 4px 0;color:#64748b;">Shared file:</td>
                  <td style="padding:4px 0;font-weight:bold;">{{{{dept_document}}}}</td>
                </tr>
              </table>
              <p style="font-size:15px;color:#334155;line-height:1.6;margin:0 0 16px 0;">
                Click below to review who the file was shared with. This link will expire in <strong>72 hours</strong> for security purposes.
              </p>
              <table cellpadding="0" cellspacing="0" style="margin:28px 0;">
                <tr>
                  <td style="background-color:{ACCENT};border-radius:6px;">
                    <a href="{{{{phishing_link}}}}" target="_blank" style="display:inline-block;padding:14px 32px;font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none;">
                      Review Shared File
                    </a>
                  </td>
                </tr>
              </table>
              <p style="font-size:13px;color:#64748b;line-height:1.6;margin:0;">
                If you wish to verify the sender's email address and the file name, click the button above.<br>
                Shared by: G-PIT IT &lt;admin@g-tip.co.in&gt;
              </p>
            </td>
          </tr>
          <tr>
            <td style="background-color:#f8fafc;padding:20px 40px;border-top:1px solid #e2e8f0;">
              <p style="font-size:11px;color:#94a3b8;margin:0;">
                This email was sent to {{{{email}}}} as part of your organization's account security policy.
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
    if exists:
        print("Already present in this company - nothing to do.")
        return
    print("Not present yet - will be added (it appears at the top of Templates, newest first).")

    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply to save.")
        return

    svc.create_template(
        name=TEMPLATE_NAME,
        category="link-click",
        subject="A confidential document has been shared with you",
        body=BODY_HTML,
        description=("Department-aware OneDrive 'confidential file shared' simulation. Shows the "
                     "recipient's department and a per-department document name; uses a deliberately "
                     "misspelled 'G-PIT' brand as a spot-the-fake cue."),
        theme="Productivity & Collaboration",
        channel="email",
    )
    svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script added template: {TEMPLATE_NAME}")
    print("\nDone: template added.")


if __name__ == "__main__":
    main()
