from core.config import get_settings
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from jinja2 import Template
import smtplib
import os

settings = get_settings()

SMTP_HOST = settings.SMTP_HOST
SMTP_PORT = settings.SMTP_PORT
SMTP_USER = settings.SMTP_USER
SMTP_PASS = settings.SMTP_PASS


def send_reset_password_email(to_email: str, reset_link: str, user_name: str = "User"):
    """
    Semding HTML email to password reset.
    """

    # 1️⃣ Cargar template HTML
    template_path = os.path.join("templates", "reset_password_email.html")
    with open(template_path, "r", encoding="utf-8") as f:
        html_template = f.read()

    template = Template(html_template)
    html_body = template.render(
        user_name=user_name,
        reset_url=reset_link,
        expiration_minutes=60,
        support_email=settings.SUPPORT_EMAIL
    )

    # 2️⃣ Crear fallback en texto plano
    plain_body = f"""
        Hello, {user_name}

        We received a request to reset your password.

        Reset your password using the link below:
        {reset_link}

        This link expires in 60 minutes.

        If you did not request this, ignore this email.
        """

    # 3️⃣ Construir correo multiparte
    msg = MIMEMultipart("alternative")
    msg["From"] = SMTP_USER
    msg["To"] = to_email
    msg["Subject"] = "Password Reset Request"

    msg.attach(MIMEText(plain_body, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    # 4️⃣ Enviar correo SSL
    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT) as server:
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, to_email, msg.as_string())


def send_welcome_email(to_email, name, login_link):
    """
    Sending HTML email to Welcome register
    """
    template_path = os.path.join("templates", "welcome_email.html")

    with open(template_path, "r", encoding="utf-8") as f:
        html = f.read()

    html = html.replace("{{ name }}", name)
    html = html.replace("{{ login_link }}", login_link)
    html = html.replace("{{ year }}", str(datetime.now().year))

    msg = MIMEMultipart("alternative")
    msg["From"] = SMTP_USER
    msg["To"] = to_email
    msg["Subject"] = "Welcome to Metis QA Engine 🎉"

    msg.attach(MIMEText(html, "html"))

    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT) as server:
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, to_email, msg.as_string())


def send_contact_sales_email(name, email, company, plan, message):
    """
    Email to contact sales
    """
    subject = f"[Metis QA] New Sales Inquiry ({plan or 'N/A'})"

    html = f"""
    <div style="font-family:Arial; padding:20px;">
      <h2 style="color:#1d4ed8;">Metis QA Engine – New Sales Inquiry</h2>
      <p><strong>Name:</strong> {name}</p>
      <p><strong>Email:</strong> {email}</p>
      <p><strong>Company:</strong> {company or '—'}</p>
      <p><strong>Plan:</strong> {plan or '—'}</p>
      <p><strong>Message:</strong><br>{message}</p>
      <br><br>
      <p style="color:#555;">This message was submitted through Metis QA Engine "Contact Sales".</p>
    </div>
    """

    msg = MIMEMultipart()
    msg["From"] = SMTP_USER
    msg["To"] = settings.SALES_EMAIL     
    msg["Subject"] = subject
    msg.attach(MIMEText(html, "html"))

    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT) as server:
        server.login(SMTP_USER, SMTP_PASS)
        server.sendmail(SMTP_USER, settings.SALES_EMAIL, msg.as_string())
