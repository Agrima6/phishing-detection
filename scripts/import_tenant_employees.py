"""
One-off admin utility: load a client company's employee list (with
departments) straight into that company's tenant, without logging in as
their admin.

The CSV uses the same headers as the dashboard's Employees > Import:
    Name,Email,Department,Manager

New emails are added. Emails already in that company are left alone,
unless --update-existing is given, in which case their Department (and
Manager, if the CSV has one) are overwritten from the CSV.

It's a dry run by default: nothing is written until you add --apply.

Usage (from the backend directory, with the venv active):
    python3 scripts/import_tenant_employees.py --list-tenants
    python3 scripts/import_tenant_employees.py --tenant "GTIP" employees.csv
    python3 scripts/import_tenant_employees.py --tenant "GTIP" employees.csv --apply
"""

import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# DATABASE_URL is read when phishing_campaign_service is imported, so .env
# has to be loaded before tenant_service is.
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

from tenant_service import TenantService  # noqa: E402


def find_tenant(query: str) -> dict:
    tenants = TenantService().list_tenants()
    exact = [t for t in tenants if t["id"] == query or t["company_name"].strip().lower() == query.strip().lower()]
    matches = exact or [t for t in tenants if query.strip().lower() in t["company_name"].lower()]
    if len(matches) != 1:
        print(f"{len(matches)} companies match {query!r}:")
        for t in matches or tenants:
            print(f"  {t['id']}  {t['company_name']}  ({t.get('employee_count', 0)} employees)")
        sys.exit("Pass the exact company name or its id with --tenant.")
    return matches[0]


def read_csv(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = []
        for raw in csv.DictReader(f):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
            if row.get("name") and row.get("email"):
                row["email"] = row["email"].lower()
                rows.append(row)
        return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?")
    ap.add_argument("--tenant", help="company name (or tenant id) as shown in Super Admin")
    ap.add_argument("--list-tenants", action="store_true")
    ap.add_argument("--update-existing", action="store_true",
                    help="overwrite Department/Manager on employees already in this company")
    ap.add_argument("--apply", action="store_true", help="actually write; default is a dry run")
    args = ap.parse_args()

    if args.list_tenants:
        for t in TenantService().list_tenants():
            print(f"{t['id']}  {t['company_name']}  ({t.get('employee_count', 0)} employees)")
        return
    if not args.csv or not args.tenant:
        ap.error("give a CSV file and --tenant")

    tenant = find_tenant(args.tenant)
    svc = TenantService(tenant_id=tenant["id"])
    existing = {e["email"].lower(): e for e in svc.list_employees()}
    rows = read_csv(args.csv)

    to_add = [r for r in rows if r["email"] not in existing]
    to_update = []
    for r in rows:
        e = existing.get(r["email"])
        if e and args.update_existing:
            changes = {}
            # "Unassigned" is a placeholder - never let it replace a real department.
            placeholder = r.get("department", "").lower() == "unassigned" and e.get("department")
            if r.get("department") and r["department"] != e.get("department") and not placeholder:
                changes["department"] = r["department"]
            if r.get("manager") and r["manager"] != e.get("manager"):
                changes["manager"] = r["manager"]
            if changes:
                to_update.append((e, changes))
    unchanged = len(rows) - len(to_add) - len(to_update)

    print(f"Company: {tenant['company_name']} ({tenant['id']})")
    print(f"Already has {len(existing)} employees. CSV rows: {len(rows)}")
    print(f"  add:       {len(to_add)}")
    print(f"  update:    {len(to_update)}")
    print(f"  unchanged: {unchanged}")
    by_dept: dict[str, int] = {}
    for r in to_add:
        by_dept[r.get("department") or "(none)"] = by_dept.get(r.get("department") or "(none)", 0) + 1
    for d, n in sorted(by_dept.items()):
        print(f"    + {d}: {n}")
    for e, ch in to_update:
        print(f"    ~ {e['email']}: {ch}")

    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply to save.")
        return

    for r in to_add:
        svc.create_employee(name=r["name"], email=r["email"],
                            department=r.get("department", ""),
                            manager=r.get("manager", ""), phone=r.get("phone", ""))
    for e, ch in to_update:
        svc.update_employee(e["id"], ch)
    svc.create_audit_log(
        "SYSTEM", "EMPLOYEE",
        f"Admin script import: {len(to_add)} added, {len(to_update)} updated",
    )
    print(f"\nDone: {len(to_add)} added, {len(to_update)} updated.")


if __name__ == "__main__":
    main()
