"""
Load a set of QR-code phishing (quishing) email templates into the Super Admin
console (tenant_id='default'). Each template embeds the {{qr_code}} token, which
the send engine turns into a QR image encoding that recipient's tracked verify
URL - so scanning the code with a phone is recorded exactly like a click.

Authorized security-awareness simulation content: the QR leads only to the
platform's own safe awareness landing page; no real credentials are collected.

Usage (from the backend dir, with the venv):
    .venv/bin/python scripts/load_qr_templates.py              # dry run
    .venv/bin/python scripts/load_qr_templates.py --apply      # write (super admin)
    .venv/bin/python scripts/load_qr_templates.py --tenant "<name|id>" --apply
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

def render(t):
    """Brand-neutral, professional quishing email with a centered QR block."""
    return (
        '<html><body style="margin:0;padding:0;background:#eef1f5;'
        'font-family:Arial,Helvetica,sans-serif;">'
        '<table width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f5;padding:24px 0;"><tr>'
        '<td align="center"><table width="600" cellpadding="0" cellspacing="0" '
        'style="background:#ffffff;border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(15,23,42,.08);">'
        f'<tr><td style="background:{t["bar"]};padding:18px 32px;">'
        f'<span style="color:#ffffff;font-size:16px;font-weight:700;letter-spacing:.2px;">{t["brand"]}</span></td></tr>'
        f'<tr><td style="padding:28px 32px 6px;">'
        f'<p style="font-size:20px;font-weight:600;color:#111827;margin:0 0 6px;">{t["heading"]}</p>'
        f'<p style="font-size:14px;color:#374151;line-height:1.6;margin:0 0 18px;">Hi {{{{first_name}}}}, {t["lead"]}</p>'
        f'</td></tr>'
        f'<tr><td align="center" style="padding:4px 32px 10px;">'
        f'<table cellpadding="0" cellspacing="0" style="background:#f9fafb;border:1px solid #eef0f3;border-radius:14px;"><tr>'
        f'<td align="center" style="padding:20px 26px;">'
        f'{{{{qr_code}}}}'
        f'<p style="font-size:12px;color:#6b7280;margin:12px 0 0;">{t["qr_caption"]}</p>'
        f'</td></tr></table></td></tr>'
        f'<tr><td style="padding:10px 32px 24px;">'
        f'<p style="font-size:13px;color:#6b7280;line-height:1.6;margin:0 0 4px;">'
        f'<strong>How to scan:</strong> open your phone&#39;s camera, point it at the code above, '
        f'and tap the link that appears.</p>'
        f'<p style="font-size:11px;color:#9ca3af;line-height:1.6;margin:12px 0 0;">'
        f'Sent to {{{{email}}}}. If you were not expecting this, do not scan - report it to IT. '
        f'Authorized security-awareness simulation.</p></td></tr>'
        '</table></td></tr></table></body></html>'
    )


def T(subject, brand, bar, heading, lead, qr_caption, difficulty, dept, theme):
    return {"subject": subject, "brand": brand, "bar": bar, "heading": heading,
            "lead": lead, "qr_caption": qr_caption, "difficulty": difficulty,
            "dept": dept, "theme": theme}

# `theme` is the SUBCATEGORY (industry) shown in the template library's second
# filter. Keep a good spread of industries so the subcategory filter is useful.
TEMPLATES = [
    # --- IT & Security ---
    T("Action required: re-verify your Microsoft 365 access", "IT Service Desk", "#0f172a",
      "Scan to re-verify your account",
      "we are rolling out stronger sign-in security. Scan the QR code below to re-verify your Microsoft 365 account before it is temporarily suspended.",
      "Scan to re-verify your account", "Medium", "All staff", "IT & Security"),
    T("Office Wi-Fi security update - reconnect required", "Network Team", "#4338ca",
      "Reconnect to the corporate network",
      "our Wi-Fi security certificate was updated. Scan the QR code to reconnect your device and avoid losing access.",
      "Scan to reconnect", "Advanced", "All staff", "IT & Security"),
    # --- HR & Payroll ---
    T("Your payslip is ready - scan to view", "Payroll Team", "#0f766e",
      "Your latest payslip",
      "your payslip for this period is ready. Scan the QR code below to open it securely on your phone.",
      "Scan to view your payslip", "Easy", "All staff", "HR & Payroll"),
    T("Confirm your attendance for tomorrow's session", "HR Events", "#7a1220",
      "Confirm your attendance",
      "please confirm your attendance for tomorrow's mandatory session. Scan the QR code to register your seat.",
      "Scan to confirm attendance", "Easy", "All staff", "HR & Payroll"),
    # --- Legal & Compliance ---
    T("Secure document shared with you", "Document Portal", "#1e3a5f",
      "A document needs your review",
      "a confidential document has been shared with you. Scan the QR code to open and review it on your mobile device.",
      "Scan to open the document", "Medium", "All staff", "Legal & Compliance"),
    # --- Logistics & Delivery ---
    T("Parcel delivery failed - scan to reschedule", "Logistics", "#ea580c",
      "Your parcel could not be delivered",
      "we attempted to deliver a parcel addressed to you but no one was available. Scan the QR code to reschedule delivery.",
      "Scan to reschedule delivery", "Easy", "All staff", "Logistics & Delivery"),
    # --- Healthcare ---
    T("Your lab test results are ready - scan to view", "Health Services", "#0e7490",
      "Your test results are available",
      "your recent lab test results are ready. Scan the QR code to view them securely on your phone.",
      "Scan to view your results", "Medium", "Healthcare staff", "Healthcare"),
    # --- Finance & Banking ---
    T("Confirm your bank details to receive reimbursement", "Finance Team", "#065f46",
      "Reimbursement pending confirmation",
      "a reimbursement is ready to be released to you. Scan the QR code to confirm your bank details before it is processed.",
      "Scan to confirm your details", "Advanced", "All staff", "Finance & Banking"),
    # --- Retail & E-commerce ---
    T("Your reward voucher is waiting - scan to claim", "Rewards Program", "#9333ea",
      "You have an unclaimed reward",
      "you have earned a reward voucher. Scan the QR code to claim it before it expires at the end of the week.",
      "Scan to claim your reward", "Easy", "All staff", "Retail & E-commerce"),
    # --- Education ---
    T("Download your exam hall ticket", "Examinations Cell", "#b45309",
      "Your hall ticket is ready",
      "your examination hall ticket is now available. Scan the QR code to download it to your phone before exam day.",
      "Scan to download hall ticket", "Medium", "Students & staff", "Education"),
    # --- Manufacturing ---
    T("Updated shift roster - scan to view your shift", "Plant Operations", "#334155",
      "This week's shift roster",
      "the shift roster for this week has been updated. Scan the QR code to check your assigned shift and reporting time.",
      "Scan to view your shift", "Easy", "Plant & floor staff", "Manufacturing"),
]


def find_tenant(query):
    from tenant_service import TenantService
    tenants = TenantService().list_tenants()
    exact = [t for t in tenants if t["id"] == query or t["company_name"].strip().lower() == query.strip().lower()]
    matches = exact or [t for t in tenants if query.strip().lower() in t["company_name"].lower()]
    if len(matches) != 1:
        print(f"{len(matches)} companies match {query!r}.")
        for t in matches or tenants:
            print(f"  {t['id']}  {t['company_name']}")
        sys.exit("Pass the exact company name or id.")
    return matches[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", help="load for a specific company instead of the Super Admin console")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()

    from tenant_service import TenantService
    if args.tenant:
        tenant = find_tenant(args.tenant)
        svc = TenantService(tenant_id=tenant["id"])
        scope = f"{tenant['company_name']} ({tenant['id']})"
    else:
        svc = TenantService(tenant_id="default")
        scope = "SUPER ADMIN console (tenant_id='default')"

    existing = {t["name"]: t for t in svc.list_templates()}
    to_add = [t for t in TEMPLATES if t["subject"] not in existing]
    to_update = [t for t in TEMPLATES if t["subject"] in existing and not existing[t["subject"]].get("is_global")]
    print(f"Target: {scope}")
    print(f"QR templates: {len(TEMPLATES)} | to add: {len(to_add)} | to refresh (re-theme/body): {len(to_update)}")
    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply.")
        return

    added = updated = 0
    for t in TEMPLATES:
        desc = f"{t['difficulty']} - QR Phishing - {t['dept']} - Teaches: never scan unexpected QR codes."
        ex = existing.get(t["subject"])
        if ex is None:
            svc.create_template(name=t["subject"], category="qr-code", subject=t["subject"],
                                body=render(t), description=desc, theme=t["theme"],
                                thumbnail="\U0001F533", channel="email")
            added += 1
        elif not ex.get("is_global"):
            # Refresh so earlier-loaded templates pick up their new industry
            # subcategory and the tappable QR body.
            svc.update_template(ex["id"], name=t["subject"], category="qr-code",
                                subject=t["subject"], body=render(t), description=desc,
                                thumbnail=ex.get("thumbnail") or "\U0001F533", theme=t["theme"])
            updated += 1
    print(f"\nDone: added {added}, refreshed {updated} QR templates.")


if __name__ == "__main__":
    main()
