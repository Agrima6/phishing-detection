#!/usr/bin/env python3
"""Add or update a tenant's SMTP sender profile from the backend.

The SMTP password is NEVER taken as a command-line argument (which would land
in shell history / `ps`). It is read from the SMTP_APP_PASSWORD environment
variable if set, otherwise from a hidden interactive prompt. The value is
stored through the app's own TenantService.save_settings(), i.e. exactly the
same path the dashboard uses.

Examples (run from the backend dir, e.g. /opt/workmate-shield/backend):

  # See the tenant's current sender profiles
  .venv/bin/python scripts/set_tenant_smtp.py --tenant <TENANT_ID> --list

  # Dry run (prompts for the password, shows what it WOULD write)
  .venv/bin/python scripts/set_tenant_smtp.py --tenant <TENANT_ID> \
      --username amazon.fan.rewards@gmail.com \
      --from-email amazon.fan.rewards@gmail.com \
      --from-name "Amazon" --name "Amazon (Gmail)"

  # Actually save, then verify the login works and send a test mail
  ... same as above ... --apply --test-to you@example.com
"""
import argparse
import getpass
import os
import smtplib
import sys
import uuid
from email.mime.text import MIMEText
from email.utils import formataddr
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
sys.path.insert(0, str(ROOT))

from tenant_service import TenantService  # noqa: E402


def _print_configs(configs):
    print(f"Existing email profiles: {len(configs)}")
    for c in configs:
        print(f"  - {c.get('name') or '(no name)'} | {c.get('provider', 'smtp')} | "
              f"{c.get('smtp_from_name', '')} <{c.get('smtp_from_email', '')}> | "
              f"host={c.get('smtp_host', '')}:{c.get('smtp_port', '')} | "
              f"id={c.get('id')} | password set: {bool(c.get('smtp_password'))}")


def _smtp_test(host, port, username, password, from_email, from_name, to_email):
    msg = MIMEText("This is a test message from the Workmate Shield SMTP profile setup. "
                   "If you received it, the sender credentials work.", "plain")
    msg["Subject"] = "SMTP profile test"
    msg["From"] = formataddr((from_name, from_email))
    msg["To"] = to_email
    if int(port) == 465:
        server = smtplib.SMTP_SSL(host, int(port), timeout=30)
    else:
        server = smtplib.SMTP(host, int(port), timeout=30)
        server.starttls()
    try:
        server.login(username, password)
        server.sendmail(from_email, [to_email], msg.as_string())
    finally:
        server.quit()


def main():
    ap = argparse.ArgumentParser(description="Add/update a tenant SMTP sender profile.")
    ap.add_argument("--tenant", required=True, help="Tenant id (company) to configure.")
    ap.add_argument("--host", default="smtp.gmail.com")
    ap.add_argument("--port", type=int, default=465)
    ap.add_argument("--username", help="SMTP login username (usually the full email).")
    ap.add_argument("--from-email", dest="from_email", help="Address the mail is sent from.")
    ap.add_argument("--from-name", dest="from_name", help="Display name recipients see.")
    ap.add_argument("--name", default="", help="Label for this profile in the dashboard.")
    ap.add_argument("--list", action="store_true", help="Only list current profiles and exit.")
    ap.add_argument("--apply", action="store_true", help="Write the change (otherwise dry run).")
    ap.add_argument("--test-to", dest="test_to", default="",
                    help="After saving, log in and send a test email to this address.")
    args = ap.parse_args()

    svc = TenantService(tenant_id=args.tenant)
    raw = svc.get_settings_raw()
    configs = list(raw.get("email_configs") or [])

    print(f"Tenant: {raw.get('name')} ({args.tenant})")
    _print_configs(configs)

    if args.list:
        return

    for req in ("username", "from_email", "from_name"):
        if not getattr(args, req):
            ap.error(f"--{req.replace('_', '-')} is required unless --list is used.")

    password = os.environ.get("SMTP_APP_PASSWORD") or getpass.getpass(
        "Paste the SMTP/app password (input hidden): ")
    password = (password or "").replace(" ", "").strip()
    if not password:
        print("No password provided; aborting.")
        sys.exit(1)

    new_cfg = {
        "id": None,
        "name": args.name or args.from_name,
        "provider": "smtp",
        "smtp_host": args.host,
        "smtp_port": args.port,
        "smtp_username": args.username,
        "smtp_password": password,
        "smtp_from_email": args.from_email,
        "smtp_from_name": args.from_name,
        "smtp_use_ssl": args.port == 465,
    }

    idx = next((i for i, c in enumerate(configs)
                if (c.get("smtp_from_email", "").lower() == args.from_email.lower())), None)
    if idx is not None:
        new_cfg["id"] = configs[idx].get("id") or str(uuid.uuid4())
        configs[idx] = new_cfg
        action = "UPDATE existing"
    else:
        new_cfg["id"] = str(uuid.uuid4())
        configs.append(new_cfg)
        action = "ADD new"

    print(f"\nWill {action} profile:")
    print(f"  name   = {new_cfg['name']}")
    print(f"  host   = {args.host}:{args.port}  (ssl={new_cfg['smtp_use_ssl']})")
    print(f"  login  = {args.username}")
    print(f"  from   = \"{args.from_name}\" <{args.from_email}>")
    print(f"  passwd = {'*' * len(password)} ({len(password)} chars)")

    if not args.apply:
        print("\nDRY RUN — re-run with --apply to save.")
        return

    svc.save_settings({"email_configs": configs})
    after = svc.get_settings_raw().get("email_configs") or []
    saved = next((c for c in after if c.get("id") == new_cfg["id"]), None)
    print(f"\nSaved. id={new_cfg['id']} | password stored: {bool(saved and saved.get('smtp_password'))}")

    if args.test_to:
        print(f"Testing login + sending a test mail to {args.test_to} ...")
        try:
            _smtp_test(args.host, args.port, args.username, password,
                       args.from_email, args.from_name, args.test_to)
            print("TEST OK — login succeeded and the test email was sent.")
        except Exception as exc:
            print(f"TEST FAILED — {exc.__class__.__name__}: {exc}")
            print("The profile was still saved. Fix the credentials and re-run, "
                  "or regenerate the app password.")


if __name__ == "__main__":
    main()
