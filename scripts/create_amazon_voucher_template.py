"""
One-off admin utility: add the "Amazon ₹1,000 Gift Voucher" phishing
*simulation* template (the client's chosen Option 1 - the lucky-draw / "you've
won" lure) to a tenant's template library, so it can be chosen when building an
awareness campaign.

This is a training lure that mimics an Amazon reward email. It pairs with the
Amazon landing page (landing_page/amazon.html): when the recipient clicks, they
reach an Amazon-styled page that asks for a mobile number and then closes. The
mobile number is NEVER collected or stored - the field is realism only; only
the click is recorded.

For the Amazon landing page to render (instead of the company portal), build
the drive with a destination / redirect URL on an Amazon host, e.g.
    https://www.amazon.in
The send engine fills these per-recipient tokens:
    {{first_name}}     -> recipient's first name (else "there")
    {{email}}          -> recipient's email
    {{phishing_link}}  -> the tracked simulation link

Idempotent: skips if a template of the same name already exists in the tenant.
Dry run by default; add --apply to write.

Usage (from the backend directory, with the venv):
    .venv/bin/python scripts/create_amazon_voucher_template.py --list-tenants
    .venv/bin/python scripts/create_amazon_voucher_template.py --tenant "<name or id>"
    .venv/bin/python scripts/create_amazon_voucher_template.py --tenant "<name or id>" --apply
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

TEMPLATE_NAME = "Amazon ₹1,000 Gift Voucher - Lucky Draw"
SUBJECT = "You've won a ₹1,000 Amazon Gift Card – claim before it expires"

# Amazon brand colours
NAVY = "#131921"
YELLOW = "#febd69"
ORANGE = "#f3a847"

BODY_HTML = """<html>
<body style="margin:0;padding:0;background-color:#eaeded;font-family:'Amazon Ember',Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#eaeded;padding:24px 0;">
    <tr>
      <td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background-color:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 1px 4px rgba(0,0,0,0.12);">
          <!-- Header -->
          <tr>
            <td style="background-color:%(navy)s;padding:18px 32px;">
              <span style="font-size:26px;font-weight:700;color:#ffffff;letter-spacing:-0.5px;">amazon</span><span style="font-size:26px;font-weight:700;color:%(yellow)s;">.in</span>
            </td>
          </tr>
          <!-- Reward banner -->
          <tr>
            <td style="background:linear-gradient(90deg,%(yellow)s,%(orange)s);padding:22px 32px;">
              <p style="margin:0;font-size:22px;font-weight:700;color:#0f1111;">Congratulations, {{first_name}}!</p>
              <p style="margin:6px 0 0 0;font-size:15px;color:#0f1111;">You have been selected in this month's Amazon customer lucky draw.</p>
            </td>
          </tr>
          <!-- Body -->
          <tr>
            <td style="padding:30px 32px 10px;">
              <p style="font-size:15px;color:#0f1111;line-height:1.6;margin:0 0 18px 0;">
                As a valued Amazon customer, a <strong>&#8377;1,000 Amazon Gift Card</strong> has been reserved for your account. Confirm your details to credit the reward to your Amazon Pay balance.
              </p>
              <!-- Voucher card -->
              <table width="100%%" cellpadding="0" cellspacing="0" style="margin:0 0 22px 0;">
                <tr>
                  <td align="center" style="border:2px dashed %(orange)s;border-radius:10px;padding:22px;background-color:#fffdf7;">
                    <p style="margin:0;font-size:13px;color:#565959;letter-spacing:1px;text-transform:uppercase;">Amazon Gift Card</p>
                    <p style="margin:6px 0 2px 0;font-size:40px;font-weight:800;color:#067d62;">&#8377;1,000</p>
                    <p style="margin:0;font-size:13px;color:#565959;">Reserved for {{email}}</p>
                  </td>
                </tr>
              </table>
              <!-- CTA -->
              <table cellpadding="0" cellspacing="0" style="margin:0 auto 20px;">
                <tr>
                  <td align="center" style="background:linear-gradient(to bottom,#f7dfa5,%(yellow)s);border:1px solid #a88734;border-radius:8px;">
                    <a href="{{phishing_link}}" target="_blank" style="display:inline-block;padding:14px 46px;font-size:16px;font-weight:700;color:#0f1111;text-decoration:none;">
                      Claim Your Gift Card
                    </a>
                  </td>
                </tr>
              </table>
              <p style="font-size:13px;color:#565959;line-height:1.6;margin:0 0 6px 0;text-align:center;">
                This reward is valid for <strong>24 hours</strong>. After that it will be released to another customer.
              </p>
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="background-color:#f7f7f7;padding:18px 32px;border-top:1px solid #e7e7e7;">
              <p style="font-size:11px;color:#565959;line-height:1.6;margin:0;">
                This message was sent to {{email}}. &copy; 1996&ndash;2026, Amazon.com, Inc. or its affiliates. If you did not expect this email you can ignore it.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>""" % {"navy": NAVY, "yellow": YELLOW, "orange": ORANGE}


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
        description=("Amazon ₹1,000 gift-voucher 'lucky draw' simulation (Option 1). "
                     "Pairs with the Amazon mobile-number claim landing page. Build the "
                     "drive with destination https://www.amazon.in and send from the "
                     "'Amazon (Gmail)' profile."),
        theme="Rewards & Offers",
        channel="email",
    )
    svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script added template: {TEMPLATE_NAME}")
    print("\nDone: template added. It now appears at the top of the Templates list.")


if __name__ == "__main__":
    main()
