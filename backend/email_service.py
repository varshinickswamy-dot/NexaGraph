import logging
import os
from html import escape

import resend


logger = logging.getLogger(__name__)


def send_invitation_email(
    recipient_email: str,
    invitation_code: str,
    organization_name: str,
    assigned_role: str,
    expires_at: str,
) -> bool:
    """
    Send an organization invitation through Resend's HTTPS API.

    HTTPS works on Render where outbound SMTP ports may be unavailable.
    Configure RESEND_API_KEY and RESEND_FROM_EMAIL in the Render service.
    """

    api_key = os.getenv("RESEND_API_KEY", "").strip()
    from_email = os.getenv("RESEND_FROM_EMAIL", "onboarding@resend.dev").strip()
    from_name = os.getenv("RESEND_FROM_NAME", "NexaGraph AI").strip()

    if not all((api_key, from_email, recipient_email)):
        logger.error(
            "Resend configuration is incomplete. Set RESEND_API_KEY and "
            "RESEND_FROM_EMAIL in the backend environment."
        )
        return False

    code = escape(invitation_code)
    organization = escape(organization_name)
    role = escape(assigned_role)
    expiry = escape(expires_at)
    safe_from_name = escape(from_name)

    text_body = f"""Hello,

You have been invited to join {organization_name} on NexaGraph AI.

Your assigned role: {assigned_role}

Your invitation code:
{invitation_code}

Invitation expiry: {expires_at}

Use this invitation code on the NexaGraph AI registration page
to create your account.

If you were not expecting this invitation, you can ignore this email.

Regards,
NexaGraph AI Team
"""

    html_body = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NexaGraph AI Invitation</title>
</head>
<body style="margin:0;padding:30px;background:#101525;font-family:Arial,sans-serif;color:#f8fafc;">
  <div style="max-width:560px;margin:auto;background:#192238;padding:32px;border-radius:14px;">
    <h1 style="color:#38bdf8;">NexaGraph AI</h1>
    <h2>You're invited!</h2>
    <p>You have been invited to join <strong>{organization}</strong>.</p>
    <p><strong>Assigned role:</strong> {role}</p>
    <div style="background:#0b1020;padding:22px;border-radius:10px;text-align:center;">
      <p style="color:#94a3b8;">YOUR INVITATION CODE</p>
      <h2 style="color:#38bdf8;letter-spacing:2px;word-break:break-all;">{code}</h2>
    </div>
    <p><strong>Expires:</strong> {expiry}</p>
    <p>Enter this invitation code on the NexaGraph AI registration page to create your account.</p>
    <hr style="border-color:#334155;">
    <p style="color:#94a3b8;font-size:12px;">If you were not expecting this invitation, you can safely ignore this email.</p>
    <p>Regards,<br>{safe_from_name} Team</p>
  </div>
</body>
</html>
"""

    try:
        resend.api_key = api_key
        response = resend.Emails.send(
            {
                "from": f"{from_name} <{from_email}>",
                "to": [recipient_email],
                "subject": f"You're invited to join {organization_name} on NexaGraph AI",
                "text": text_body,
                "html": html_body,
            }
        )
        message_id = getattr(response, "id", None)
        logger.info(
            "Invitation email accepted by Resend for %s (message_id=%s).",
            recipient_email,
            message_id or "unavailable",
        )
        return True

    except Exception:
        # Do not log the API key, invitation code, or provider request payload.
        logger.exception(
            "Resend invitation email failed for recipient %s.", recipient_email
        )
        return False
