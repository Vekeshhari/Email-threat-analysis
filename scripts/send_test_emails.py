"""Send sample phishing and benign emails into MailHog (SMTP localhost:1025) for demos.
These samples come from the legacy send_test*.py scripts. Use only against MailHog."""
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

SMTP_HOST, SMTP_PORT = "localhost", 1025

SAMPLES = [
    dict(sender="fake_ceo@company.com", subject="Urgent: Invoice Payment Required", kind="plain",
         body="Your account is overdue. Please transfer the funds immediately. "
              "Payment link: https://www.eicar.org/download/eicar.com.txt"),
    dict(sender="fake_ce0@company.com", subject="Payment issue", kind="plain",
         body="Your payment for the hostel fee was not received. Please reply to confirm."),
    dict(sender="ceo@company.com", subject="Quarterly report", kind="plain",
         body="Hi team, the quarterly report is attached. Thanks."),
    dict(sender="security@company.com", subject="Urgent action required", kind="html",
         body="""<html><body>
           <p>Your account is suspended. Verify your identity now.</p>
           <p>Click <a href="https://www.eicar.org/download/eicar.com.txt">https://secure-payment.com</a></p>
           <p>Or use <a href="https://tinyurl.com/safadsecuenn">https://tinyurl.com/safadsecuenn</a></p>
           </body></html>"""),
    dict(sender="billing@vendor.com", subject="Download your statement", kind="html",
         body='<p><a href="https://all-free-download.com/?a=G&g=DL&id=6936215">Download PDF</a></p>'),
]


def build(sample):
    if sample["kind"] == "html":
        msg = MIMEMultipart("alternative")
        msg.attach(MIMEText(sample["body"], "html"))
    else:
        msg = MIMEText(sample["body"], "plain")
    msg["Subject"] = sample["subject"]
    msg["From"] = sample["sender"]
    msg["To"] = "user@example.com"
    return msg


if __name__ == "__main__":
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        for sample in SAMPLES:
            server.send_message(build(sample))
            print(f"sent: {sample['sender']} - {sample['subject']}")
