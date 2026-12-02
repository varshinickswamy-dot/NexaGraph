import logging
import os
import smtplib
import ssl
from email.message import EmailMessage
from html import escape

import httpx


logger = logging.getLogger(__name__)

BREVO_EMAIL_API_URL = "https://api.brevo.com/v3/smtp/email"


def _build_invitation_content(
    recipient_email: str,
    invitation_code: str,
    organization_name: str,
    assigned_role: str,
    expires_at: str,
    from_name: str,
    from_email: str,
) -> tuple[dict, EmailMessage]:
    """Build both Brevo API and SMTP representations of the same invitation."""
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
{from_name} Team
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
        "sender": {"name": from_name, "email": from_email},
        "to": [{"email": recipient_email}],
        "subject": f"You're invited to join {organization_name} on NexaGraph AI",
        "textContent": text_body,
        "htmlContent": html_body,
    }

    message = EmailMessage()
    message["Subject"] = payload["subject"]
    message["From"] = f"{from_name} <{from_email}>"
    message["To"] = recipient_email
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")
    return payload, message


def _send_with_brevo_api(payload: dict, recipient_email: str, invitation_code: str) -> bool:
    """Use Brevo's HTTPS API; this is the preferred transport on Render."""
    api_key = (os.getenv("BREVO_API_KEY", "").strip() or os.getenv("BREVO_APT_KEY", "").strip())
    if not api_key:
        return False

    try:
        response = httpx.post(
            BREVO_EMAIL_API_URL,
            headers={
                "api-key": api_key,
                "accept": "application/json",
                "content-type": "application/json",
            },
            json=payload,
            timeout=httpx.Timeout(20.0, connect=10.0),
        )
        if response.is_success:
            try:
                response_data = response.json()
            except ValueError:
                response_data = {}
            logger.info(
                "Brevo accepted invitation email for %s (message_id=%s).",
                recipient_email,
                response_data.get("messageId", "unavailable"),
            )
            return True

        error_text = response.text[:500].replace(invitation_code, "[redacted]")
        logger.error(
            "Brevo HTTPS API rejected invitation email for %s (HTTP %s): %s",
            recipient_email,
            response.status_code,
            error_text,
        )
        return False
    except httpx.TimeoutException:
        logger.exception("Brevo HTTPS API timed out while sending to %s.", recipient_email)
        return False
    except httpx.HTTPError:
        logger.exception("Brevo HTTPS API request failed while sending to %s.", recipient_email)
        return False


def _send_with_smtp(message: EmailMessage, recipient_email: str) -> bool:
    """SMTP fallback for hosts that permit outbound SMTP connections."""
    host = os.getenv("SMTP_HOST", "").strip()
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    port_text = os.getenv("SMTP_PORT", "587").strip()
    encryption = os.getenv("SMTP_ENCRYPTION", "STARTTLS").strip().upper()

    if not all((host, username, password)):
        logger.error(
            "Email is not configured: set BREVO_API_KEY for HTTPS delivery or "
            "SMTP_HOST, SMTP_USERNAME and SMTP_PASSWORD for SMTP delivery."
        )
        return False

    try:
        port = int(port_text)
        if encryption in {"STARTTLS", "TLS"}:
            with smtplib.SMTP(host, port, timeout=20) as server:
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
                server.login(username, password)
                server.send_message(message)
        elif encryption == "SSL":
            with smtplib.SMTP_SSL(
                host, port, timeout=20, context=ssl.create_default_context()
            ) as server:
                server.login(username, password)
                server.send_message(message)
        else:
            logger.error("Unsupported SMTP_ENCRYPTION value: %s", encryption)
            return False

        logger.info("SMTP server accepted invitation email for %s.", recipient_email)
        return True
    except (ValueError, OSError, smtplib.SMTPException):
        # Exception text from SMTP libraries can contain server diagnostics;
        # never log credentials, message bodies, or invitation codes.
        logger.exception("SMTP delivery failed for invitation recipient %s.", recipient_email)
        return False


def send_invitation_email(
    recipient_email: str,
    invitation_code: str,
    organization_name: str,
    assigned_role: str,
    expires_at: str,
) -> bool:
    """
    Send an organization invitation using Brevo.

    Preferred (Render-compatible HTTPS transport):
      BREVO_API_KEY
      BREVO_FROM_EMAIL
      BREVO_FROM_NAME (optional)

    SMTP fallback (only on hosts that allow outbound SMTP):
      SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD,
      SMTP_ENCRYPTION, SMTP_FROM_EMAIL, SMTP_FROM_NAME

    When BREVO_API_KEY is present, HTTPS API delivery is used and SMTP is
    not attempted. Render free instances commonly block outbound SMTP ports,
    so the HTTPS API is the recommended production transport there.
    """
    safe_recipient = (recipient_email or "").strip()
    api_key = (os.getenv("BREVO_API_KEY", "").strip() or os.getenv("BREVO_APT_KEY", "").strip())
    from_email = (
        os.getenv("BREVO_FROM_EMAIL", "").strip()
        or os.getenv("SMTP_FROM_EMAIL", "").strip()
    )
    from_name = (
        os.getenv("BREVO_FROM_NAME", "").strip()
        or os.getenv("SMTP_FROM_NAME", "").strip()
        or "Nexagraph-AI"
    )

    if not safe_recipient or not from_email:
        logger.error(
            "Email configuration incomplete: recipient and BREVO_FROM_EMAIL "
            "(or SMTP_FROM_EMAIL) are required."
        )
        return False

    payload, message = _build_invitation_content(
        recipient_email=safe_recipient,
        invitation_code=invitation_code,
        organization_name=organization_name,
        assigned_role=assigned_role,
        expires_at=expires_at,
        from_name=from_name,
        from_email=from_email,
    )

    # Render free instances commonly block outbound SMTP ports. Prefer the
    # Brevo HTTPS API whenever an API key is configured; never silently fall
    # back to SMTP on Render because that produces a misleading delivery
    # failure after waiting for a network timeout.
    if api_key:
        return _send_with_brevo_api(payload, safe_recipient, invitation_code)

    if os.getenv("RENDER", "").strip().lower() == "true":
        logger.error(
            "Brevo email is not configured for Render. Add BREVO_API_KEY "
            "(the Brevo API key, not the SMTP key) and BREVO_FROM_EMAIL "
            "(the verified sender address) to the backend environment."
        )
        return False

    # SMTP remains available for local/self-hosted deployments that permit
    # outbound SMTP. It is not the recommended transport on Render.
    return _send_with_smtp(message, safe_recipient)
