"""
Bulk-load the "Workmate Shield - 100 Phishing Simulation Templates" library
(10 categories x 10 scenarios) into a tenant's (or the global) template library.

These are *authorized security-awareness* simulation templates. They use
controlled, simulation-only sender domains and never ask for real passwords,
OTPs or payment details - the paired landing pages record only the click.

Each template is stored with:
    name        -> the scenario's email subject (unique across all 100)
    theme       -> one of the 10 library categories (for grouping/filtering)
    category    -> "link-click" (functional type)
    subject     -> email subject line
    body        -> complete, category-styled HTML email
    description -> "Difficulty - Target dept - Learning objective"
    channel     -> "email"

Tokens filled per-recipient by the send engine:
    {{first_name}}  {{email}}  {{phishing_link}}  {{company_name}}

Usage (from the backend dir, with the venv):
    .venv/bin/python scripts/load_100_templates.py --list-tenants
    .venv/bin/python scripts/load_100_templates.py --tenant "<name|id>"            # dry run
    .venv/bin/python scripts/load_100_templates.py --tenant "<name|id>" --apply    # write (per-tenant)
    .venv/bin/python scripts/load_100_templates.py --global --apply                # write as shared/global
    .venv/bin/python scripts/load_100_templates.py --gallery out.html              # emit preview gallery
"""

import argparse
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Category skins  (header style per library category)
# ---------------------------------------------------------------------------
SKIN = {
    "hr":       {"bar": "#0f766e", "btn": "#0f766e", "label": "Human Resources", "logo": "text"},
    "ms":       {"bar": "#f3f3f3", "btn": "#0067b8", "label": "Microsoft 365", "logo": "ms", "dark": True},
    "finance":  {"bar": "#1e3a5f", "btn": "#1e3a5f", "label": "Finance Department", "logo": "text"},
    "corp":     {"bar": "#334155", "btn": "#334155", "label": "Internal Communications", "logo": "text"},
    "google":   {"bar": "#ffffff", "btn": "#1a73e8", "label": "Google Workspace", "logo": "google", "dark": True},
    "courier":  {"bar": "#ea580c", "btn": "#ea580c", "label": "Logistics & Travel", "logo": "text"},
    "ceo":      {"plain": True},
    "health":   {"bar": "#0e7490", "btn": "#0e7490", "label": "Hospital Administration", "logo": "cross"},
    "linkedin": {"bar": "#0a66c2", "btn": "#0a66c2", "label": "LinkedIn", "logo": "linkedin"},
    "social":   {"bar": "#5b21b6", "btn": "#5b21b6", "label": "Member Services", "logo": "text"},
    "security": {"bar": "#4338ca", "btn": "#4338ca", "label": "Information Security", "logo": "shield"},
}

MS_LOGO = ('<table cellpadding="0" cellspacing="0"><tr>'
           '<td style="padding:0 6px 0 0;"><table cellpadding="0" cellspacing="0"><tr>'
           '<td style="width:11px;height:11px;background:#f25022;"></td><td style="width:2px;"></td><td style="width:11px;height:11px;background:#7fba00;"></td></tr>'
           '<tr><td style="height:2px;"></td></tr>'
           '<tr><td style="width:11px;height:11px;background:#00a4ef;"></td><td></td><td style="width:11px;height:11px;background:#ffb900;"></td></tr></table></td>'
           '<td style="font-size:15px;color:#5e5e5e;font-weight:600;">Microsoft</td></tr></table>')

GOOGLE_LOGO = ('<span style="font-size:20px;font-weight:500;letter-spacing:-.5px;">'
               '<span style="color:#4285F4;">G</span><span style="color:#EA4335;">o</span>'
               '<span style="color:#FBBC05;">o</span><span style="color:#4285F4;">g</span>'
               '<span style="color:#34A853;">l</span><span style="color:#EA4335;">e</span>'
               '<span style="color:#5f6368;font-weight:400;">&nbsp;Workspace</span></span>')

LINKEDIN_LOGO = ('<span style="font-size:19px;font-weight:700;color:#ffffff;">Linked</span>'
                 '<span style="display:inline-block;background:#ffffff;color:#0a66c2;font-weight:700;'
                 'border-radius:3px;padding:0 4px;font-size:16px;">in</span>')


def _header(skin):
    s = SKIN[skin]
    if s.get("logo") == "ms":
        inner = MS_LOGO
    elif s.get("logo") == "google":
        inner = GOOGLE_LOGO
    elif s.get("logo") == "linkedin":
        inner = LINKEDIN_LOGO
    elif s.get("logo") == "cross":
        inner = ('<span style="color:#fff;font-size:17px;font-weight:700;">&#10010; ' + s["label"] + '</span>')
    elif s.get("logo") == "shield":
        inner = ('<span style="color:#fff;font-size:16px;font-weight:700;">&#128737; ' + s["label"] + '</span>')
    else:
        color = "#1f2937" if s.get("dark") else "#ffffff"
        inner = f'<span style="color:{color};font-size:16px;font-weight:700;letter-spacing:.2px;">{s["label"]}</span>'
    return (f'<tr><td style="background:{s["bar"]};padding:18px 32px;border-bottom:'
            f'{"1px solid #e5e7eb" if s.get("dark") else "none"};">{inner}</td></tr>')


def _details(rows):
    if not rows:
        return ""
    trs = ""
    for k, v in rows:
        trs += (f'<tr><td style="padding:5px 16px 5px 0;color:#6b7280;font-size:13px;white-space:nowrap;">{k}</td>'
                f'<td style="padding:5px 0;color:#111827;font-size:13px;font-weight:600;">{v}</td></tr>')
    return (f'<table cellpadding="0" cellspacing="0" style="margin:0 0 20px 0;background:#f9fafb;'
            f'border:1px solid #eef0f3;border-radius:8px;padding:6px 14px;">{trs}</table>')


def render(t):
    """Build the complete HTML email body for one template."""
    skin = t["skin"]
    s = SKIN[skin]
    btn = s.get("btn", "#2563eb")
    details = _details(t.get("details"))

    if s.get("plain"):
        # CEO / executive impersonation - deliberately plain, text-style email.
        return (
            '<html><body style="margin:0;padding:0;background:#ffffff;'
            'font-family:Arial,Helvetica,sans-serif;color:#1f2937;">'
            '<table width="100%" cellpadding="0" cellspacing="0" style="background:#ffffff;padding:24px 0;"><tr>'
            '<td align="center"><table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;">'
            f'<tr><td style="padding:8px 8px 18px;border-bottom:1px solid #e5e7eb;">'
            f'<div style="font-size:14px;color:#111827;"><b>{t["sender_name"]}</b></div>'
            f'<div style="font-size:12px;color:#9ca3af;">{t["sender_email"]}</div></td></tr>'
            f'<tr><td style="padding:22px 8px 8px;font-size:14px;line-height:1.7;color:#1f2937;">'
            f'<p style="margin:0 0 14px;">Hi {{{{first_name}}}},</p>'
            f'<p style="margin:0 0 16px;">{t["lead"]}</p>'
            f'{details}'
            f'<p style="margin:0 0 20px;"><a href="{{{{phishing_link}}}}" style="color:#1a56db;">{t["cta"]}</a></p>'
            f'<p style="margin:0 0 4px;">Regards,</p>'
            f'<p style="margin:0;">{t["sender_name"]}</p>'
            f'<p style="margin:16px 0 0;font-size:12px;color:#9ca3af;">Sent to {{{{email}}}}. '
            f'This is an authorized security-awareness simulation.</p>'
            '</td></tr></table></td></tr></table></body></html>'
        )

    txtcol = "#1f2937" if s.get("dark") else "#ffffff"
    return (
        '<html><body style="margin:0;padding:0;background:#eef1f5;'
        'font-family:Arial,Helvetica,sans-serif;">'
        '<table width="100%" cellpadding="0" cellspacing="0" style="background:#eef1f5;padding:24px 0;"><tr>'
        '<td align="center"><table width="600" cellpadding="0" cellspacing="0" '
        'style="background:#ffffff;border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(15,23,42,.08);">'
        + _header(skin) +
        f'<tr><td style="padding:28px 32px 8px;">'
        f'<p style="font-size:20px;font-weight:600;color:#111827;margin:0 0 6px;">{t["heading"]}</p>'
        f'<p style="font-size:14px;color:#374151;line-height:1.6;margin:0 0 18px;">Hi {{{{first_name}}}}, {t["lead"]}</p>'
        f'{details}'
        f'<table cellpadding="0" cellspacing="0" style="margin:4px 0 18px;"><tr>'
        f'<td style="background:{btn};border-radius:6px;">'
        f'<a href="{{{{phishing_link}}}}" style="display:inline-block;padding:12px 30px;font-size:14px;'
        f'font-weight:600;color:#ffffff;text-decoration:none;">{t["cta"]}</a></td></tr></table>'
        f'</td></tr>'
        f'<tr><td style="background:#f8fafc;border-top:1px solid #eef1f5;padding:16px 32px;">'
        f'<p style="font-size:11px;color:#9ca3af;line-height:1.6;margin:0;">'
        f'Sent to {{{{email}}}} by {t["sender_name"]}. If you did not expect this message, do not click - '
        f'report it to IT. Authorized security-awareness simulation.</p></td></tr>'
        '</table></td></tr></table></body></html>'
    )


# ---------------------------------------------------------------------------
# The 100 templates.  (num, theme, difficulty, skin, subject, sender_name,
#   sender_email, heading, lead, cta, details)
# ---------------------------------------------------------------------------
def T(num, theme, diff, skin, subject, sname, semail, heading, lead, cta, details=None):
    return {"num": num, "theme": theme, "diff": diff, "skin": skin, "subject": subject,
            "sender_name": sname, "sender_email": semail, "heading": heading, "lead": lead,
            "cta": cta, "details": details or []}

HR = "1. HR & Payroll"
IT = "2. IT & Microsoft 365"
FIN = "3. Banking & Finance"
CC = "4. Corporate Communication"
GW = "5. Google Workspace & Cloud"
CTL = "6. Courier, Travel & Logistics"
CEO = "7. CEO Fraud & Executive Impersonation"
HC = "8. Healthcare & Hospital"
SE = "9. Social Engineering & Digital Services"
ADV = "10. Advanced & Department-Specific"

TEMPLATES = [
 # ---------------- 1. HR & Payroll ----------------
 T(1, HR, "Easy", "hr", "Your Salary Slip Is Available", "Payroll Team", "payroll@hr-workmate.net",
   "Your November payslip is ready", "your salary slip for the current pay period has been generated and is ready to view in the employee portal.",
   "View Payslip", [("Pay period", "November 2026"), ("Document", "Payslip_Nov2026.pdf")]),
 T(2, HR, "Medium", "hr", "Annual Salary Revision Update", "HR Compensation", "compensation@hr-workmate.net",
   "Your annual salary revision", "your compensation review for this cycle has been completed. Review your revised salary structure before it is finalized.",
   "Review Revision", [("Cycle", "FY 2026-27"), ("Status", "Awaiting your acknowledgement")]),
 T(3, HR, "Easy", "hr", "Update Your Employee Information", "HR Operations", "hr-ops@hr-workmate.net",
   "Please confirm your employee profile", "we are updating employee records. Please review and confirm your profile details are current.",
   "Review Profile"),
 T(4, HR, "Easy", "hr", "Pending Leave Approval", "Leave Management", "leave@hr-workmate.net",
   "Action on your leave request", "there is a pending update on your recent leave application. View the current status in the portal.",
   "View Leave Status", [("Request", "LV-20261112"), ("Status", "Pending manager action")]),
 T(5, HR, "Medium", "hr", "New HR Policy – Immediate Review", "HR Policy Desk", "policy@hr-workmate.net",
   "Updated HR policy – acknowledgement required", "a revised HR policy has been published and requires your acknowledgement before the effective date.",
   "Read & Acknowledge", [("Effective", "01 Dec 2026")]),
 T(6, HR, "Medium", "hr", "Tax Declaration Submission Reminder", "Payroll Tax Team", "tax@hr-workmate.net",
   "Submit your tax declaration", "the window to submit your investment and tax declarations is closing. Submit now to avoid higher tax deduction.",
   "Submit Declaration", [("Deadline", "20 Dec 2026")]),
 T(7, HR, "Easy", "hr", "Employee Benefits Enrollment", "Benefits Team", "benefits@hr-workmate.net",
   "Benefits enrollment is now open", "the enrollment window for this year's employee benefits is open. Make your selections before it closes.",
   "Enroll Now"),
 T(8, HR, "Medium", "hr", "Attendance Regularization Required", "Time & Attendance", "attendance@hr-workmate.net",
   "Attendance discrepancy on your record", "a discrepancy was found in your attendance for last week. Please review and regularize the flagged entries.",
   "Regularize Attendance", [("Flagged days", "2")]),
 T(9, HR, "Medium", "hr", "Performance Review Available", "Talent Management", "appraisals@hr-workmate.net",
   "Your appraisal feedback is ready", "your performance review for this cycle has been shared. Review your feedback and ratings in the portal.",
   "View Appraisal"),
 T(10, HR, "Easy", "hr", "Your Reimbursement Is Pending", "Expense Desk", "reimbursements@hr-workmate.net",
   "Reimbursement awaiting your action", "your expense reimbursement claim needs an action from you before it can be processed.",
   "View Claim", [("Claim", "EXP-20261108"), ("Amount", "pending review")]),

 # ---------------- 2. IT & Microsoft 365 ----------------
 T(11, IT, "Medium", "ms", "Microsoft 365 Account Notification", "Microsoft 365", "no-reply@m365-notice.net",
   "Unusual sign-in activity", "we detected a sign-in to your Microsoft 365 account that needs your review. Confirm it was you to keep your account secure.",
   "Review Activity", [("When", "Today, 10:42"), ("Location", "Unrecognized")]),
 T(12, IT, "Easy", "ms", "Your Password Expires Soon", "Microsoft 365", "no-reply@m365-notice.net",
   "Your password expires in 2 days", "your account password is about to expire. Update it now to avoid losing access to email and files.",
   "Keep Same Password", [("Expires", "in 2 days")]),
 T(13, IT, "Easy", "ms", "Mailbox Storage Almost Full", "Microsoft 365", "no-reply@m365-notice.net",
   "Your mailbox is 98% full", "your mailbox is almost full. Free up space now to continue sending and receiving email.",
   "Manage Storage", [("Used", "98%")]),
 T(14, IT, "Medium", "ms", "New Device Login Detected", "Microsoft 365", "no-reply@m365-notice.net",
   "New device signed in", "a new device just signed in to your account. If this wasn't you, secure your account immediately.",
   "Secure Account", [("Device", "Windows PC"), ("IP", "Unrecognized")]),
 T(15, IT, "Easy", "security", "IT Security Policy Update", "IT Security", "it-security@corp-workmate.net",
   "New IT security policy", "our IT security policy has been updated. Please review the changes and confirm you understand them.",
   "Review Policy"),
 T(16, IT, "Medium", "security", "VPN Access Renewal Required", "IT Infrastructure", "vpn-admin@corp-workmate.net",
   "Renew your VPN access", "your remote VPN access expires soon. Renew it now to keep working from outside the office.",
   "Renew VPN Access", [("Expires", "3 days")]),
 T(17, IT, "Easy", "security", "Software Update Available", "IT Helpdesk", "helpdesk@corp-workmate.net",
   "Required software update", "a mandatory update is available for your workstation. Apply it to stay compliant with IT policy.",
   "Install Update"),
 T(18, IT, "Medium", "ms", "Your Account Requires Attention", "Microsoft 365", "no-reply@m365-notice.net",
   "Action needed on your account", "your account needs attention to avoid a service interruption. Verify your details to continue using your services.",
   "Verify Account"),
 T(19, IT, "Easy", "security", "IT Helpdesk Ticket Updated", "IT Helpdesk", "helpdesk@corp-workmate.net",
   "Your support ticket was updated", "there is an update on your IT support ticket. View the latest response and next steps.",
   "View Ticket", [("Ticket", "INC-48213")]),
 T(20, IT, "Easy", "security", "Scheduled System Maintenance", "IT Operations", "it-ops@corp-workmate.net",
   "Planned maintenance this weekend", "systems will undergo scheduled maintenance this weekend. Review the schedule and prepare your work accordingly.",
   "View Schedule"),

 # ---------------- 3. Banking & Finance ----------------
 T(21, FIN, "Easy", "finance", "Corporate Expense Statement Available", "Finance Team", "statements@fin-workmate.net",
   "Your monthly expense statement", "your corporate expense statement for last month is ready for review and download.",
   "View Statement", [("Period", "November 2026")]),
 T(22, FIN, "Medium", "finance", "Invoice Approval Required", "Accounts Payable", "ap@fin-workmate.net",
   "An invoice is awaiting your approval", "an invoice assigned to you is pending approval. Review the details and approve or reject it.",
   "Review Invoice", [("Invoice", "INV-77421"), ("Vendor", "Pending verification")]),
 T(23, FIN, "Medium", "finance", "Vendor Payment Status Update", "Accounts Payable", "ap@fin-workmate.net",
   "Update on a vendor payment", "the status of a vendor payment you are tracking has changed. Review the latest payment details.",
   "View Payment", [("Reference", "PAY-20261119")]),
 T(24, FIN, "Advanced", "finance", "Finance Department – Action Required", "Finance Controller", "controller@fin-workmate.net",
   "Finance action required today", "a finance matter assigned to you needs action today to avoid a month-end delay. Review and respond.",
   "Take Action"),
 T(25, FIN, "Easy", "finance", "Credit Card Statement Ready", "Corporate Cards", "cards@fin-workmate.net",
   "Your corporate card statement", "your corporate credit card statement is now available. Review your transactions for the period.",
   "View Statement"),
 T(26, FIN, "Medium", "finance", "Pending Purchase Approval", "Procurement", "procurement@fin-workmate.net",
   "Purchase request needs your approval", "a purchase request requires your authorization before the order can be placed.",
   "Approve Request", [("PR", "PR-20261116")]),
 T(27, FIN, "Advanced", "finance", "GST Invoice Verification", "Taxation Team", "gst@fin-workmate.net",
   "Verify a GST invoice", "a GST invoice linked to your department needs verification before filing. Confirm the details are correct.",
   "Verify Invoice", [("GSTIN", "Pending match")]),
 T(28, FIN, "Easy", "finance", "Budget Utilization Report", "FP&A Team", "fpa@fin-workmate.net",
   "Your department budget report", "the latest budget utilization report for your department is ready for review.",
   "View Report", [("Quarter", "Q3 FY26-27")]),
 T(29, FIN, "Advanced", "finance", "Bank Account Verification Notice", "Treasury", "treasury@fin-workmate.net",
   "Verify banking details on file", "as part of a periodic check, the banking details on file for your department need verification.",
   "Verify Details"),
 T(30, FIN, "Medium", "finance", "Unusual Expense Activity", "Finance Monitoring", "monitoring@fin-workmate.net",
   "Unusual activity on an expense account", "unusual activity was flagged on an expense account linked to you. Review the flagged transactions.",
   "Review Activity", [("Flagged", "1 transaction")]),

 # ---------------- 4. Corporate Communication ----------------
 T(31, CC, "Easy", "corp", "Important Company Announcement", "Corporate Communications", "comms@corp-workmate.net",
   "An important announcement", "an important company-wide announcement has been published. Please read it at your earliest convenience.",
   "Read Announcement"),
 T(32, CC, "Advanced", "corp", "CEO's Office – Important Update", "Office of the CEO", "ceo-office@corp-workmate.net",
   "A message from the CEO's office", "the CEO's office has shared an important update for all employees. Please review it today.",
   "View Update"),
 T(33, CC, "Easy", "corp", "Mandatory Employee Town Hall", "Events Team", "events@corp-workmate.net",
   "Register for the town hall", "registration is open for the mandatory employee town hall. Confirm your attendance to receive the joining link.",
   "Register Now", [("Date", "Fri, 19 Dec 2026")]),
 T(34, CC, "Easy", "corp", "Updated Company Organization Chart", "Corporate Communications", "comms@corp-workmate.net",
   "New organization chart", "the company organization chart has been updated following recent changes. View the latest structure.",
   "View Org Chart"),
 T(35, CC, "Easy", "corp", "Internal Employee Survey", "People Experience", "survey@corp-workmate.net",
   "Share your feedback", "your input matters. Take a few minutes to complete this year's confidential employee survey.",
   "Start Survey"),
 T(36, CC, "Medium", "corp", "New Company Communication Policy", "Corporate Communications", "comms@corp-workmate.net",
   "Updated communication policy", "a new internal communication policy is now in effect. Review the guidelines that apply to all staff.",
   "Review Policy"),
 T(37, CC, "Advanced", "corp", "Confidential Management Update", "Management Office", "mgmt-office@corp-workmate.net",
   "Confidential update – internal only", "a confidential management update has been shared with selected employees. Access is restricted.",
   "View Securely"),
 T(38, CC, "Medium", "corp", "Department Restructuring Update", "Corporate Communications", "comms@corp-workmate.net",
   "Changes to your department", "an update on department restructuring that affects your team has been published. Please review it.",
   "Read Update"),
 T(39, CC, "Easy", "corp", "Employee Recognition Announcement", "Rewards & Recognition", "recognition@corp-workmate.net",
   "You've been recognized", "an employee recognition announcement featuring your team has been posted. View the details.",
   "View Recognition"),
 T(40, CC, "Medium", "corp", "New Internal Portal Launched", "Digital Workplace", "portal@corp-workmate.net",
   "Sign in to the new portal", "our new internal employee portal is live. Sign in with your corporate account to get started.",
   "Go to Portal"),

 # ---------------- 5. Google Workspace & Cloud ----------------
 T(41, GW, "Medium", "google", "Google Drive – File Shared With You", "Google Drive", "drive-shares@workspace-notice.net",
   "A file was shared with you", "a document has been shared with you on Google Drive. Open it to view and collaborate.",
   "Open in Drive", [("File", "Q4_Plan.xlsx"), ("Shared by", "Finance")]),
 T(42, GW, "Medium", "google", "Document Access Permission Updated", "Google Workspace", "workspace@workspace-notice.net",
   "Your access was updated", "your access permission on a shared document has changed. Review your new access level.",
   "Review Access"),
 T(43, GW, "Easy", "google", "Google Workspace Storage Alert", "Google Workspace", "workspace@workspace-notice.net",
   "You're running out of storage", "your Workspace storage is almost full. Manage your files to avoid interruptions to Gmail and Drive.",
   "Manage Storage", [("Used", "96%")]),
 T(44, GW, "Medium", "google", "Shared Folder Access Request", "Google Drive", "drive-shares@workspace-notice.net",
   "Access request to a shared folder", "someone requested access to a shared folder you own. Review and respond to the request.",
   "Review Request"),
 T(45, GW, "Easy", "google", "Cloud Backup Completed", "Workspace Backup", "backup@workspace-notice.net",
   "Your backup is complete", "your scheduled cloud backup finished successfully. Review the backup summary and restore points.",
   "View Backup"),
 T(46, GW, "Easy", "google", "New Collaboration Invitation", "Google Workspace", "workspace@workspace-notice.net",
   "You're invited to collaborate", "you've been invited to collaborate on a shared workspace. Accept the invitation to join.",
   "Accept Invite"),
 T(47, GW, "Advanced", "google", "Document Signature Required", "Workspace eSign", "esign@workspace-notice.net",
   "A document needs your signature", "a document has been routed to you for digital signature. Review and sign to complete the request.",
   "Review & Sign", [("Document", "Agreement.pdf")]),
 T(48, GW, "Medium", "google", "Cloud Access Policy Update", "Workspace Admin", "admin@workspace-notice.net",
   "Updated cloud access policy", "your organization's cloud access policy has been updated. Review what has changed for your account.",
   "Review Policy"),
 T(49, GW, "Easy", "google", "Shared Document Comment Received", "Google Docs", "docs-comments@workspace-notice.net",
   "New comment on your document", "someone left a comment on a document shared with you. Open it to view and reply.",
   "View Comment"),
 T(50, GW, "Medium", "google", "File Synchronization Issue", "Workspace Sync", "sync@workspace-notice.net",
   "Sync issue with your files", "we couldn't sync some of your files to the cloud. Review the affected files and re-authenticate if needed.",
   "Resolve Sync"),

 # ---------------- 6. Courier, Travel & Logistics ----------------
 T(51, CTL, "Easy", "courier", "Your Package Is Awaiting Delivery", "Delivery Services", "delivery@parcel-workmate.net",
   "Your package is on the way", "a package addressed to you is awaiting delivery. Confirm your delivery preferences to receive it.",
   "Track Package", [("Tracking", "WS4421890IN")]),
 T(52, CTL, "Medium", "courier", "Business Travel Approval Pending", "Travel Desk", "travel@corp-workmate.net",
   "Your travel request needs approval", "your business travel request is pending approval. Review the itinerary and confirm the details.",
   "Review Itinerary", [("Trip", "DEL - BLR")]),
 T(53, CTL, "Easy", "courier", "Flight Booking Confirmation", "Corporate Travel", "bookings@corp-workmate.net",
   "Your flight is booked", "your corporate flight booking is confirmed. Review your itinerary and download your e-ticket.",
   "View Itinerary", [("PNR", "6-digit code")]),
 T(54, CTL, "Easy", "courier", "Hotel Reservation Details Updated", "Corporate Travel", "bookings@corp-workmate.net",
   "Your hotel booking changed", "details of your hotel reservation have been updated. Review the latest booking information.",
   "View Booking"),
 T(55, CTL, "Easy", "courier", "Courier Delivery Address Confirmation", "Delivery Services", "delivery@parcel-workmate.net",
   "Confirm your delivery address", "we need you to confirm the delivery address for an incoming shipment before dispatch.",
   "Confirm Address", [("Tracking", "WS8830142IN")]),
 T(56, CTL, "Medium", "courier", "Travel Expense Reimbursement", "Travel Desk", "travel@corp-workmate.net",
   "Travel reimbursement update", "there is an update on your travel expense reimbursement. Review the status and any required action.",
   "View Reimbursement"),
 T(57, CTL, "Easy", "courier", "Company Cab Booking Confirmation", "Transport Desk", "transport@corp-workmate.net",
   "Your cab is confirmed", "your company cab booking is confirmed. Review your pickup details and driver information.",
   "View Booking"),
 T(58, CTL, "Easy", "courier", "Updated Travel Policy", "Travel Desk", "travel@corp-workmate.net",
   "Updated corporate travel policy", "the corporate travel policy has been revised. Review the changes before your next trip.",
   "Review Policy"),
 T(59, CTL, "Medium", "courier", "International Travel Advisory", "Global Mobility", "mobility@corp-workmate.net",
   "Advisory for your upcoming travel", "an advisory has been issued relevant to your upcoming international travel. Review the details.",
   "View Advisory"),
 T(60, CTL, "Easy", "courier", "Your Shipment Has Been Dispatched", "Logistics", "logistics@parcel-workmate.net",
   "Your shipment is on its way", "your shipment has been dispatched. Track it to see the latest delivery status.",
   "Track Shipment", [("Tracking", "WS1190773IN")]),

 # ---------------- 7. CEO Fraud & Executive Impersonation ----------------
 T(61, CEO, "Advanced", "ceo", "Urgent Request From Management", "Rajesh Menon", "r.menon@corp-workmate.net",
   "", "I need your help with something time-sensitive before our next meeting. Are you available right now? Please confirm via the secure link below.",
   "Confirm Availability"),
 T(62, CEO, "Advanced", "ceo", "Confidential Board Meeting Update", "Office of the Director", "director-office@corp-workmate.net",
   "", "There is a confidential update ahead of the board meeting that I'd like you to review before anyone else. Please open it securely.",
   "View Confidential Update"),
 T(63, CEO, "Advanced", "ceo", "Immediate Approval Required", "Anil Kapoor", "a.kapoor@corp-workmate.net",
   "", "I need your approval on a pending item in the next hour - I'm going into back-to-back meetings. Please review and approve.",
   "Review & Approve"),
 T(64, CEO, "Advanced", "ceo", "Updated Vendor Information", "Finance Director", "fin-director@corp-workmate.net",
   "", "One of our vendors has updated their bank details. Before we release the next payment, please verify the updated information.",
   "Verify Vendor Details"),
 T(65, CEO, "Advanced", "ceo", "Executive Presentation – Review Required", "Priya Sharma", "p.sharma@corp-workmate.net",
   "", "I've shared the executive deck for tomorrow. Please review your sections and confirm before I circulate it to the leadership team.",
   "Open Presentation"),
 T(66, CEO, "Advanced", "ceo", "Urgent Budget Approval", "Head of Finance", "head-finance@corp-workmate.net",
   "", "I need an urgent budget approval processed today. The details are in the secure document - please review and confirm.",
   "Review Budget"),
 T(67, CEO, "Advanced", "ceo", "Management Travel Arrangement", "Executive Assistant", "ea-office@corp-workmate.net",
   "", "I'm arranging travel for the management team and need you to confirm a few details urgently. Please open the secure form.",
   "Confirm Details"),
 T(68, CEO, "Advanced", "ceo", "Confidential Project Discussion", "Vikram Nair", "v.nair@corp-workmate.net",
   "", "I'd like to loop you in on a confidential project before it's announced. Please review the brief and keep this between us for now.",
   "View Project Brief"),
 T(69, CEO, "Advanced", "ceo", "New Strategic Partnership Update", "Office of the CEO", "ceo-office@corp-workmate.net",
   "", "We're finalizing a new strategic partnership. I need your quick review of the summary before the announcement goes out.",
   "Review Summary"),
 T(70, CEO, "Advanced", "ceo", "Special Management Instructions", "Managing Director", "md-office@corp-workmate.net",
   "", "I have specific instructions for you that are time-sensitive and confidential. Please open the secure note and acknowledge.",
   "Open Instructions"),

 # ---------------- 8. Healthcare & Hospital ----------------
 T(71, HC, "Easy", "health", "Hospital Employee Portal Update", "Hospital Administration", "admin@care-workmate.net",
   "Employee portal update", "the hospital employee portal has been updated. Sign in to review changes to your profile and rosters.",
   "Go to Portal"),
 T(72, HC, "Medium", "health", "Patient Management System Maintenance", "Hospital IT", "it@care-workmate.net",
   "Scheduled PMS maintenance", "the patient management system will undergo maintenance. Review the schedule and prepare your department.",
   "View Schedule"),
 T(73, HC, "Easy", "health", "Mandatory Healthcare Compliance Training", "Compliance Office", "compliance@care-workmate.net",
   "Complete your compliance training", "your mandatory healthcare compliance training is due. Complete it before the deadline to stay certified.",
   "Start Training", [("Deadline", "31 Dec 2026")]),
 T(74, HC, "Medium", "health", "Updated Hospital Security Policy", "Hospital Security", "security@care-workmate.net",
   "Updated security policy", "the hospital security policy has been revised. Review and acknowledge the updated procedures.",
   "Review Policy"),
 T(75, HC, "Easy", "health", "Employee Medical Insurance Update", "Benefits Office", "benefits@care-workmate.net",
   "Your medical insurance update", "there is an update to your employee medical insurance coverage. Review your revised benefits.",
   "View Benefits"),
 T(76, HC, "Easy", "health", "Hospital Staff Roster Updated", "Duty Roster Office", "roster@care-workmate.net",
   "Your duty roster changed", "your duty roster for the coming weeks has been updated. Review your shifts and confirm availability.",
   "View Roster"),
 T(77, HC, "Medium", "health", "Laboratory Report System Notification", "Laboratory Services", "lab@care-workmate.net",
   "Lab system notification", "an action is required in the laboratory report system. Sign in to review the pending items.",
   "Open Lab System"),
 T(78, HC, "Medium", "health", "New Hospital Data Protection Guidelines", "Information Governance", "governance@care-workmate.net",
   "New data protection guidelines", "updated patient data protection guidelines are now in effect. Review and acknowledge them.",
   "Review Guidelines"),
 T(79, HC, "Easy", "health", "Pharmacy Inventory System Alert", "Pharmacy Services", "pharmacy@care-workmate.net",
   "Pharmacy inventory alert", "an alert was raised in the pharmacy inventory system. Review the flagged items and take action.",
   "View Alert"),
 T(80, HC, "Easy", "health", "Emergency Response Training Schedule", "Training Office", "training@care-workmate.net",
   "Emergency response training", "the schedule for mandatory emergency response training has been published. Confirm your session.",
   "View Schedule"),

 # ---------------- 9. Social Engineering & Digital Services ----------------
 T(81, SE, "Easy", "linkedin", "LinkedIn Profile Viewed", "LinkedIn", "notifications@career-notice.net",
   "Someone viewed your profile", "your professional profile was viewed several times this week. See who's been looking at your profile.",
   "See Who Viewed"),
 T(82, SE, "Easy", "linkedin", "New Connection Request", "LinkedIn", "invitations@career-notice.net",
   "You have a new connection request", "a professional in your industry wants to connect with you. Review the request and respond.",
   "View Request"),
 T(83, SE, "Easy", "social", "Your Subscription Is Expiring", "Member Services", "billing@service-notice.net",
   "Your subscription expires soon", "your subscription is about to expire. Renew now to avoid losing access to your account and features.",
   "Renew Subscription", [("Expires", "in 3 days")]),
 T(84, SE, "Easy", "social", "Webinar Registration Confirmation", "Events Team", "webinars@service-notice.net",
   "Your webinar seat is reserved", "your registration for the upcoming professional webinar is confirmed. Add it to your calendar and join.",
   "View Details"),
 T(85, SE, "Medium", "social", "Your Digital Certificate Is Ready", "Certification Services", "certificates@service-notice.net",
   "Download your certificate", "your digital certificate has been issued and is ready to download. Access it from your account.",
   "Download Certificate"),
 T(86, SE, "Easy", "social", "New Training Course Assigned", "Learning & Development", "lms@corp-workmate.net",
   "A new course was assigned to you", "a new training course has been assigned to you in the learning portal. Start it before the due date.",
   "Start Course"),
 T(87, SE, "Medium", "security", "Important Security Awareness Alert", "Information Security", "awareness@corp-workmate.net",
   "Important security alert", "an important security awareness alert applies to your account. Review the recommended actions now.",
   "Review Alert"),
 T(88, SE, "Medium", "social", "Your Account Login Summary", "Account Services", "accounts@service-notice.net",
   "Your recent login summary", "here is a summary of recent activity on your account. Review it and confirm everything looks right.",
   "Review Activity"),
 T(89, SE, "Easy", "social", "New Employee Referral Received", "Talent Acquisition", "referrals@corp-workmate.net",
   "A referral was submitted", "a new employee referral linked to you has been received. Review the candidate details.",
   "View Referral"),
 T(90, SE, "Medium", "social", "Your Digital Signature Request", "eSignature Services", "esign@service-notice.net",
   "A document awaits your signature", "a document has been sent to you for electronic signature. Review and sign to complete it.",
   "Review & Sign"),

 # ---------------- 10. Advanced & Department-Specific ----------------
 T(91, ADV, "Advanced", "security", "IT Asset Verification Required", "IT Asset Management", "assets@corp-workmate.net",
   "Verify your assigned assets", "as part of an asset audit, please verify the laptop and devices assigned to you are correct.",
   "Verify Assets", [("Assets", "1 laptop, 1 phone")]),
 T(92, ADV, "Advanced", "security", "New Endpoint Security Alert", "Endpoint Security", "endpoint@corp-workmate.net",
   "Endpoint alert on your device", "a security alert was raised on your workstation. Review the alert and confirm the recommended action.",
   "Review Alert"),
 T(93, ADV, "Advanced", "security", "Critical Vulnerability Report Available", "Security Operations", "secops@corp-workmate.net",
   "Critical vulnerability report", "a critical vulnerability report relevant to your systems is available. Review it and confirm remediation.",
   "View Report"),
 T(94, ADV, "Advanced", "security", "Data Access Permission Review", "Access Governance", "access@corp-workmate.net",
   "Review your data access", "a periodic review of your data access permissions is due. Confirm the access you still require.",
   "Review Access"),
 T(95, ADV, "Advanced", "security", "New Vendor Security Assessment", "Third-Party Risk", "tprm@corp-workmate.net",
   "Vendor security assessment", "a vendor linked to your department requires a security assessment. Review and complete the questionnaire.",
   "Start Assessment"),
 T(96, ADV, "Medium", "security", "Software License Expiration Notice", "IT Licensing", "licensing@corp-workmate.net",
   "A software license is expiring", "a software license assigned to you is about to expire. Confirm whether you still need it.",
   "Review License"),
 T(97, ADV, "Advanced", "security", "Cybersecurity Incident Report", "Security Operations", "secops@corp-workmate.net",
   "Incident report – action required", "an internal cybersecurity incident report requires your review and acknowledgement.",
   "Review Incident"),
 T(98, ADV, "Medium", "security", "Employee Data Privacy Notice", "Data Privacy Office", "privacy@corp-workmate.net",
   "Updated data privacy notice", "our employee data privacy notice has been updated. Please review and acknowledge the changes.",
   "Review Notice"),
 T(99, ADV, "Advanced", "security", "Unusual Network Activity Detected", "Network Security", "netsec@corp-workmate.net",
   "Unusual network activity", "unusual network activity was detected involving your account. Review the details and confirm it was you.",
   "Review Activity"),
 T(100, ADV, "Advanced", "security", "Mandatory Cybersecurity Assessment", "Information Security", "infosec@corp-workmate.net",
   "Complete your security assessment", "you've been invited to complete a mandatory cybersecurity assessment. Begin it before the deadline.",
   "Start Assessment", [("Deadline", "28 Dec 2026")]),
]


def find_tenant(query):
    from tenant_service import TenantService
    tenants = TenantService().list_tenants()
    exact = [t for t in tenants if t["id"] == query or t["company_name"].strip().lower() == query.strip().lower()]
    matches = exact or [t for t in tenants if query.strip().lower() in t["company_name"].lower()]
    if len(matches) != 1:
        print(f"{len(matches)} companies match {query!r}:")
        for t in matches or tenants:
            print(f"  {t['id']}  {t['company_name']}")
        sys.exit("Pass the exact company name or its id with --tenant.")
    return matches[0]


def emit_gallery(path):
    cats = {}
    for t in TEMPLATES:
        cats.setdefault(t["theme"], []).append(t)
    cards = ""
    nav = ""
    for theme in sorted(cats, key=lambda x: int(x.split(".")[0])):
        anchor = "c" + theme.split(".")[0]
        nav += f'<a href="#{anchor}" style="display:inline-block;margin:0 10px 8px 0;padding:6px 12px;border:1px solid #d7deea;border-radius:999px;color:#334155;text-decoration:none;font-size:13px;">{theme}</a>'
        cards += f'<h2 id="{anchor}" style="font-size:18px;color:#0f172a;margin:34px 0 14px;border-bottom:2px solid #eef1f5;padding-bottom:8px;">{theme}</h2>'
        cards += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(560px,1fr));gap:20px;align-items:start;">'
        for t in cats[theme]:
            body = render(t).split("<body", 1)[1]
            body = "<div" + body.split(">", 1)[1].rsplit("</body>", 1)[0]
            filled = (body.replace("{{first_name}}", "Priya").replace("{{email}}", "priya@company.com")
                      .replace("{{phishing_link}}", "#").replace("{{company_name}}", "Workmate"))
            cards += (f'<div style="border:1px solid #e3e8ef;border-radius:12px;overflow:hidden;background:#fff;">'
                      f'<div style="padding:10px 16px;background:#f8fafc;border-bottom:1px solid #eef1f5;font-size:13px;color:#64748b;">'
                      f'#{t["num"]} &bull; <span style="color:#B9141A;font-weight:600;">{t["diff"]}</span> &bull; <b style="color:#334155;">{t["subject"]}</b></div>'
                      f'<div style="max-height:520px;overflow:hidden;">{filled}</div></div>')
        cards += '</div>'
    html = (f'<!doctype html><html><head><meta charset="utf-8"><title>Workmate Shield - 100 Templates</title></head>'
            f'<body style="margin:0;font-family:-apple-system,Segoe UI,Arial,sans-serif;background:#eef1f5;color:#0f172a;">'
            f'<div style="max-width:1200px;margin:0 auto;padding:26px 22px 60px;">'
            f'<h1 style="font-size:24px;margin:0 0 4px;">Workmate Shield &mdash; 100 Phishing Simulation Templates</h1>'
            f'<p style="color:#64748b;margin:0 0 18px;font-size:14px;">10 categories &bull; 100 scenarios &bull; authorized security-awareness previews</p>'
            f'<div style="margin:0 0 10px;">{nav}</div>{cards}</div></body></html>')
    Path(path).write_text(html, encoding="utf-8")
    print(f"Gallery written: {path}  ({len(TEMPLATES)} templates)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant")
    ap.add_argument("--super-admin", dest="super_admin", action="store_true",
                    help="load into the Super Admin console only (tenant_id='default', NOT visible to other orgs)")
    ap.add_argument("--global", dest="glob", action="store_true",
                    help="(discouraged) load as shared/global templates visible to EVERY org")
    ap.add_argument("--list-tenants", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--gallery", metavar="FILE", help="write an HTML preview gallery and exit")
    args = ap.parse_args()

    if args.gallery:
        emit_gallery(args.gallery)
        return

    from tenant_service import TenantService
    if args.list_tenants:
        for t in TenantService().list_tenants():
            print(f"{t['id']}  {t['company_name']}")
        return

    if args.super_admin:
        svc = TenantService(tenant_id="default")
        scope = "SUPER ADMIN console only (tenant_id='default', not visible to other orgs)"
    elif args.glob:
        svc = TenantService(tenant_id="default")
        scope = "GLOBAL (shared with all tenants)"
    elif args.tenant:
        tenant = find_tenant(args.tenant)
        svc = TenantService(tenant_id=tenant["id"])
        scope = f"{tenant['company_name']} ({tenant['id']})"
    else:
        ap.error("give --super-admin, or --tenant <name|id>, or --global, or --gallery FILE (or --list-tenants)")

    existing = {t["name"] for t in svc.list_templates()}
    to_add = [t for t in TEMPLATES if t["subject"] not in existing]
    print(f"Target: {scope}")
    print(f"Templates in library: {len(TEMPLATES)} | already present: {len(TEMPLATES) - len(to_add)} | to add: {len(to_add)}")
    if not args.apply:
        print("\nDry run - nothing written. Re-run with --apply to save.")
        return

    import tenant_service as tsmod
    for t in to_add:
        body = render(t)
        desc = f"{t['diff']} - {t['theme'].split('. ',1)[-1]} - Teaches: spot and report this lure before acting."
        if args.glob:
            # Insert as a global/shared template so every tenant sees it.
            with tsmod._db_lock:
                conn = tsmod._get_conn()
                cur = conn.cursor()
                # Match the default global-template seed: omit tenant_id so the
                # column default applies (the table's tenant_id is NOT NULL).
                cur.execute(
                    "INSERT INTO templates (id, name, category, theme, subject, body, description, thumbnail, is_global, created_at, channel) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                    (str(uuid.uuid4()), t["subject"], "link-click", t["theme"], t["subject"], body, desc, "",
                     tsmod._utcnow_iso(), "email"))
                conn.commit(); conn.close()
        else:
            svc.create_template(name=t["subject"], category="link-click", subject=t["subject"],
                                body=body, description=desc, theme=t["theme"], channel="email")
    try:
        svc.create_audit_log("SYSTEM", "TEMPLATE", f"Admin script loaded {len(to_add)} library templates")
    except Exception:
        pass
    print(f"\nDone: added {len(to_add)} templates.")


if __name__ == "__main__":
    main()
