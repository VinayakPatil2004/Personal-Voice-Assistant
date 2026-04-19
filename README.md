# VINA First Login System (Flask)

This project implements:

1. Signup with email/password
2. Signup/Login with Google
3. Forced logout before account switching (you cannot signup/login as another user while one is active)
4. One-time login style (`remember me` session cookie)
5. Voice unlock after login (microphone-based voice + tone matching)
6. Smart logout for both password and Google sessions (Google token revoke on logout)

## Setup

```powershell
cd d:\VINA
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
Copy-Item .env.example .env
```

Now edit `.env` and add:

- `SECRET_KEY`
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`

## Google OAuth Settings

Create OAuth client in Google Cloud Console and set callback URL:

- `http://127.0.0.1:5000/auth/google/callback`

## Run

```powershell
flask --app app run --debug
```

Open:

- `http://127.0.0.1:5000`

## Workflow Implemented

1. Signup (`/signup`) or Google signup (`/auth/google/signup`)
2. Login (`/login`) or Google login (`/auth/google/login`)
3. First-time only: enroll voice sample (`/setup-voice`)
4. After login, pass voice verification (`/voice-login`)
5. Then Dashboard opens (`/dashboard`)
6. To use another account, first logout (`/logout`) then signup/login again
