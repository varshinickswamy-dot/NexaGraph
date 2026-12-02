import logging
import os
from html import escape

import httpx


logger = logging.getLogger(__name__)

RESEND_API_URL = "https://api.resend.com/emails"


def send_invitation_email(
    recipient_email: str,
    invitation_code: str,
    organization_name: str,
    assigned_role: str,
    expires_at: str,
) -> bool:
    """
    Send an organization invitation through Resend's HTTPS API.

    This avoids Render's blocked outbound SMTP ports. Configure:
      RESEND_API_KEY
      RESEND_FROM_EMAIL (default: onboarding@resend.dev)
      RESEND_FROM_NAME (default: NexaGraph AI)

    The Resend onboarding sender can only deliver to the account's verified
    recipient address until a sending domain is verified in Resend.
    """

    api_key = os.getenv("RESEND_API_KEY", "").strip()
    from_email = os.getenv(
        "RESEND_FROM_EMAIL", "onboarding@resend.dev"
    ).strip()
    from_name = os.getenv("RESEND_FROM_NAME", "NexaGraph AI").strip()

    if not api_key or not from_email or not recipient_email:
        logger.error(
            "Resend configuration incomplete: set RESEND_API_KEY and "
            "RESEND_FROM_EMAIL in the backend environment."
        )
        return False

    safe_recipient = recipient_email.strip()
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

    payload = {
        "from": f"{from_name} <{from_email}>",
        "to": [safe_recipient],
        "subject": f"You're invited to join {organization_name} on NexaGraph AI",
        "text": text_body,
        "html": html_body,
    }

    try:
        response = httpx.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=httpx.Timeout(20.0, connect=10.0),
        )

        if response.is_success:
            try:
                response_data = response.json()
            except ValueError:
                response_data = {}
            message_id = response_data.get("id", "unavailable")
            logger.info(
                "Resend accepted invitation email for %s (message_id=%s).",
                safe_recipient,
                message_id,
            )
            return True

        # Log provider status and a sanitized, bounded error body. Never log
        # the authorization header, API key, invitation code, or full payload.
        error_text = response.text[:500].replace(invitation_code, "[redacted]")
        logger.error(
            "Resend rejected invitation email for %s (HTTP %s): %s",
            safe_recipient,
            response.status_code,
            error_text,
        )
        return False

    except httpx.TimeoutException:
        logger.exception(
            "Resend request timed out while sending invitation to %s.",
            safe_recipient,
        )
        return False
    except httpx.HTTPError:
        logger.exception(
            "Resend HTTPS request failed while sending invitation to %s.",
            safe_recipient,
        )
        return False
