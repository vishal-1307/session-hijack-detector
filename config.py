"""Runtime configuration. Secrets come from the environment, with demo defaults."""

import os

ROOT = os.path.dirname(os.path.abspath(__file__))

JWT_SECRET = os.environ.get("JWT_SECRET", "demo-jwt-secret-change-me-lpu-ca")
JWT_HOURS = int(os.environ.get("JWT_HOURS", "8"))
DEMO_EXPOSE_OTP = os.environ.get("DEMO_EXPOSE_OTP", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
DATABASE_URL = (os.environ.get("DATABASE_URL") or "").strip()
SQLITE_PATH = (os.environ.get("SQLITE_PATH") or "").strip()

# Shown on the login page. Seeded on every cold start if missing.
DEMO_ACCOUNTS = (
    {
        "username": "karan",
        "password": "Password@123",
        "role": "user",
        "display_name": "Karan Mehta",
    },
    {
        "username": "admin",
        "password": "Admin@123",
        "role": "admin",
        "display_name": "SOC Admin",
    },
)

# Fictional balances for the dashboard. Not a real ledger.
ACCOUNTS = {
    "karan": {
        "holder": "Karan Mehta",
        "account": "XXXX XX4419",
        "ifsc": "LPU0000441",
        "balance": "₹2,48,930.75",
        "branch": "Phagwara Campus",
        "transactions": (
            ("UPI · Campus canteen", "− ₹186.00", "Today, 09:14"),
            ("NEFT · Scholarship credit", "+ ₹18,000.00", "Yesterday"),
            ("Card · IEEE student chapter", "− ₹1,450.00", "Monday"),
            ("UPI · Hostel mess", "− ₹2,400.00", "Monday"),
        ),
    },
    "admin": {
        "holder": "SOC Admin",
        "account": "XXXX XX9001",
        "ifsc": "LPU0000900",
        "balance": "₹50,000.00",
        "branch": "Security operations",
        "transactions": (
            ("Internal · Honeypot top-up", "− ₹500.00", "Today, 08:02"),
            ("Salary · Lab stipend", "+ ₹12,000.00", "Last Friday"),
        ),
    },
}


def on_vercel() -> bool:
    return os.environ.get("VERCEL") == "1" or bool(os.environ.get("VERCEL_ENV"))
