import os
import base64
import io
import json
import wave
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
import numpy as np
import requests
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "replace-this-secret")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///vina.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
oauth = OAuth(app)
VOICEPRINT_DIR = Path(app.instance_path) / "voiceprints"
VOICEPRINT_DIR.mkdir(parents=True, exist_ok=True)
VOICE_PROFILE_VERSION = 2
TRUSTED_DEVICE_COOKIE = "vina_trusted_device"
TRUSTED_DEVICE_DURATION = timedelta(days=90)
VOICE_UNLOCK_DURATION = timedelta(hours=12)
VOICE_MAX_FAILURES = 5
TRUSTED_DEVICE_TOUCH_INTERVAL = timedelta(minutes=20)

# Voice anti-silence thresholds
MIN_FRAME_RMS = 0.008
MIN_ACTIVE_FRAMES = 12
MIN_PITCHED_FRAMES = 10
MIN_ACTIVE_RATIO = 0.08
MIN_VOICED_RATIO = 0.35
MIN_MEAN_BAND_RATIO = 0.30
MIN_MEAN_RMS = 0.009
MIN_STD_CENTROID = 85.0
MIN_STD_PITCH = 7.5
MAX_MEAN_ZCR = 0.21


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=True)
    google_id = db.Column(db.String(255), unique=True, nullable=True, index=True)
    voice_phrase_hash = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        if not self.password_hash:
            return False
        return check_password_hash(self.password_hash, password)


class TrustedDevice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    voice_verified_until = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    user = db.relationship("User", backref=db.backref("trusted_devices", lazy=True))


@login_manager.user_loader
def load_user(user_id: str):
    return User.query.get(int(user_id))


def logged_out_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user.is_authenticated:
            flash(
                "You are already logged in. Please logout first to create or switch account.",
                "warning",
            )
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)

    return wrapper


def wants_json_response() -> bool:
    requested_with = request.headers.get("X-Requested-With", "")
    if requested_with.lower() == "xmlhttprequest":
        return True

    accepts = request.accept_mimetypes
    return accepts["application/json"] >= accepts["text/html"]


def utcnow_naive() -> datetime:
    return datetime.utcnow().replace(microsecond=0)


def parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def hash_device_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def clear_auth_session_metadata() -> None:
    for key in [
        "voice_verified",
        "voice_verified_at",
        "voice_verified_until",
        "voice_fail_count",
        "auth_provider",
        "google_access_token",
        "google_mode",
    ]:
        session.pop(key, None)


def clear_voice_unlock_session() -> None:
    session["voice_verified"] = False
    session.pop("voice_verified_at", None)
    session.pop("voice_verified_until", None)


def set_voice_unlock_session(verified_at: datetime, unlock_until: datetime) -> None:
    verified_at = verified_at.astimezone(timezone.utc).replace(microsecond=0)
    unlock_until = unlock_until.astimezone(timezone.utc).replace(microsecond=0)
    session["voice_verified"] = True
    session["voice_verified_at"] = verified_at.isoformat()
    session["voice_verified_until"] = unlock_until.isoformat()


def get_valid_trusted_device_from_cookie() -> TrustedDevice | None:
    raw_token = (request.cookies.get(TRUSTED_DEVICE_COOKIE) or "").strip()
    if not raw_token:
        return None

    token_hash = hash_device_token(raw_token)
    device = TrustedDevice.query.filter_by(token_hash=token_hash, is_active=True).first()
    if not device:
        return None

    now = utcnow_naive()
    if device.expires_at <= now:
        device.is_active = False
        device.voice_verified_until = None
        db.session.commit()
        return None
    return device


def update_device_seen_at(device: TrustedDevice) -> None:
    now = utcnow_naive()
    if (not device.last_seen_at) or (now - device.last_seen_at >= TRUSTED_DEVICE_TOUCH_INTERVAL):
        device.last_seen_at = now
        db.session.commit()


def sync_voice_unlock_from_device(device: TrustedDevice) -> None:
    now = datetime.now(timezone.utc)
    if not device.voice_verified_until:
        clear_voice_unlock_session()
        return

    unlock_until = device.voice_verified_until.replace(tzinfo=timezone.utc)
    if unlock_until <= now:
        device.voice_verified_until = None
        db.session.commit()
        clear_voice_unlock_session()
        return

    session["voice_verified"] = True
    session["voice_verified_until"] = unlock_until.replace(microsecond=0).isoformat()
    session.setdefault("voice_verified_at", unlock_until.replace(microsecond=0).isoformat())


def update_current_device_voice_unlock(unlock_until: datetime | None) -> None:
    device = getattr(g, "trusted_device", None)
    if not device:
        return
    next_unlock = unlock_until.astimezone(timezone.utc).replace(tzinfo=None, microsecond=0) if unlock_until else None
    now = utcnow_naive()
    needs_commit = False
    if device.voice_verified_until != next_unlock:
        device.voice_verified_until = next_unlock
        needs_commit = True
    if (not device.last_seen_at) or (now - device.last_seen_at >= TRUSTED_DEVICE_TOUCH_INTERVAL):
        device.last_seen_at = now
        needs_commit = True
    if needs_commit:
        db.session.commit()


def is_voice_unlock_active() -> bool:
    unlock_until = parse_iso_utc(session.get("voice_verified_until"))
    now = datetime.now(timezone.utc)
    if not unlock_until or unlock_until <= now:
        clear_voice_unlock_session()
        update_current_device_voice_unlock(None)
        return False
    session["voice_verified"] = True
    return True


def issue_trusted_device_token(user_id: int) -> str:
    now = utcnow_naive()
    existing = get_valid_trusted_device_from_cookie()
    raw_from_cookie = (request.cookies.get(TRUSTED_DEVICE_COOKIE) or "").strip()

    if existing and existing.user_id == user_id:
        existing.last_seen_at = now
        existing.expires_at = now + TRUSTED_DEVICE_DURATION
        db.session.commit()
        return raw_from_cookie

    if existing and existing.user_id != user_id:
        existing.is_active = False
        existing.voice_verified_until = None

    raw_token = secrets.token_urlsafe(48)
    token_hash = hash_device_token(raw_token)
    db.session.add(
        TrustedDevice(
            user_id=user_id,
            token_hash=token_hash,
            created_at=now,
            last_seen_at=now,
            expires_at=now + TRUSTED_DEVICE_DURATION,
        )
    )
    db.session.commit()
    return raw_token


def attach_trusted_device_cookie(response, user_id: int):
    token = issue_trusted_device_token(user_id)
    response.set_cookie(
        TRUSTED_DEVICE_COOKIE,
        token,
        max_age=int(TRUSTED_DEVICE_DURATION.total_seconds()),
        httponly=True,
        secure=request.is_secure,
        samesite="Lax",
        path="/",
    )
    return response


def clear_trusted_device_cookie(response, deactivate_current: bool = True):
    if deactivate_current:
        device = get_valid_trusted_device_from_cookie()
        if device:
            device.is_active = False
            device.voice_verified_until = None
            db.session.commit()
    response.delete_cookie(TRUSTED_DEVICE_COOKIE, path="/")
    return response


@app.before_request
def restore_session_from_trusted_device():
    g.trusted_device = None
    device = get_valid_trusted_device_from_cookie()
    if not device:
        return

    if current_user.is_authenticated and current_user.id != device.user_id:
        return

    if not current_user.is_authenticated:
        login_user(device.user, remember=True)
        session["auth_provider"] = "trusted_device"
        clear_voice_unlock_session()

    g.trusted_device = device
    update_device_seen_at(device)
    # Removing sync_voice_unlock_from_device so closing the browser correctly "locks" VINA


def auth_response(
    *,
    success: bool,
    message: str,
    category: str,
    mode: str,
    redirect_endpoint: str | None = None,
    status_code: int = 200,
):
    redirect_url = url_for(redirect_endpoint) if redirect_endpoint else None
    if wants_json_response():
        payload = {
            "success": success,
            "message": message,
            "category": category,
            "mode": mode,
        }
        if redirect_url:
            payload["redirect_url"] = redirect_url
        return jsonify(payload), status_code

    flash(message, category)
    if redirect_url:
        return redirect(redirect_url)
    return render_template("auth_cinematic.html", initial_mode=mode)


google_client_id = os.getenv("GOOGLE_CLIENT_ID")
google_client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
if google_client_id and google_client_secret:
    oauth.register(
        name="google",
        client_id=google_client_id,
        client_secret=google_client_secret,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def get_google_client():
    return oauth.create_client("google")


def revoke_google_token(access_token: str) -> bool:
    if not access_token:
        return False
    try:
        response = requests.post(
            "https://oauth2.googleapis.com/revoke",
            params={"token": access_token},
            headers={"content-type": "application/x-www-form-urlencoded"},
            timeout=8,
        )
        return response.ok
    except requests.RequestException:
        return False


def voice_profile_path(user_id: int) -> Path:
    return VOICEPRINT_DIR / f"{user_id}.json"


def load_voice_profile(user_id: int):
    path = voice_profile_path(user_id)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def save_voice_profile(user_id: int, profile: dict) -> None:
    path = voice_profile_path(user_id)
    path.write_text(json.dumps(profile), encoding="utf-8")


def has_voice_profile(user_id: int) -> bool:
    return voice_profile_path(user_id).exists()


def _estimate_pitch(frame: np.ndarray, sample_rate: int) -> float:
    frame = frame.astype(np.float32)
    frame = frame - np.mean(frame)
    if np.max(np.abs(frame)) < 1e-4:
        return 0.0

    frame = frame * np.hamming(len(frame))
    autocorr = np.correlate(frame, frame, mode="full")[len(frame) - 1 :]
    min_lag = max(1, int(sample_rate / 320))
    max_lag = min(len(autocorr) - 1, int(sample_rate / 70))
    if max_lag <= min_lag:
        return 0.0

    search = autocorr[min_lag:max_lag]
    peak_idx = int(np.argmax(search))
    peak_lag = min_lag + peak_idx
    if autocorr[peak_lag] < autocorr[0] * 0.35:
        return 0.0
    return float(sample_rate / peak_lag)


def extract_voice_features_from_wav(wav_bytes: bytes) -> dict:
    with wave.open(io.BytesIO(wav_bytes), "rb") as wav_file:
        channels = wav_file.getnchannels()
        sample_width = wav_file.getsampwidth()
        sample_rate = wav_file.getframerate()
        total_frames = wav_file.getnframes()
        raw_audio = wav_file.readframes(total_frames)

    if sample_width != 2:
        raise ValueError("Use 16-bit PCM WAV audio.")

    audio = np.frombuffer(raw_audio, dtype=np.int16).astype(np.float32) / 32768.0
    if channels > 1:
        audio = audio.reshape(-1, channels).mean(axis=1)

    if len(audio) < sample_rate:
        raise ValueError("Audio too short. Record at least 1 second.")

    frame_size = max(256, int(0.03 * sample_rate))
    hop = max(128, int(0.01 * sample_rate))
    freqs = np.fft.rfftfreq(frame_size, d=1.0 / sample_rate)

    pitches = []
    centroids = []
    rms_values = []
    zcr_values = []
    band_ratios = []
    total_frames = 0
    active_frames = 0
    pitched_frames = 0

    for start in range(0, len(audio) - frame_size, hop):
        total_frames += 1
        frame = audio[start : start + frame_size]
        rms = float(np.sqrt(np.mean(frame**2)))
        if rms < MIN_FRAME_RMS:
            continue

        active_frames += 1
        zcr = float(np.mean(np.abs(np.diff(np.sign(frame)))) / 2.0)
        spectrum = np.abs(np.fft.rfft(frame * np.hanning(len(frame))))
        centroid = float(np.sum(freqs * spectrum) / (np.sum(spectrum) + 1e-8))
        speech_band = (freqs >= 300) & (freqs <= 3400)
        band_ratio = float(np.sum(spectrum[speech_band]) / (np.sum(spectrum) + 1e-8))
        pitch = _estimate_pitch(frame, sample_rate)
        if 70 <= pitch <= 320:
            pitches.append(pitch)
            pitched_frames += 1
        centroids.append(centroid)
        rms_values.append(rms)
        zcr_values.append(zcr)
        band_ratios.append(band_ratio)

    if len(centroids) < MIN_ACTIVE_FRAMES:
        raise ValueError("No clear speech detected. Please speak closer to the mic.")
    if pitched_frames < MIN_PITCHED_FRAMES:
        raise ValueError("Speech pitch not detected. Please speak clearly.")

    active_ratio = float(active_frames / max(total_frames, 1))
    voiced_ratio = float(pitched_frames / max(active_frames, 1))
    mean_band_ratio = float(np.mean(band_ratios))

    mean_pitch = float(np.mean(pitches)) if pitches else 0.0
    std_pitch = float(np.std(pitches)) if pitches else 0.0
    mean_centroid = float(np.mean(centroids))
    std_centroid = float(np.std(centroids))
    mean_rms = float(np.mean(rms_values))
    mean_zcr = float(np.mean(zcr_values))

    if std_centroid < MIN_STD_CENTROID:
        raise ValueError("Audio has low speech variation. Please speak naturally.")
    if std_pitch < MIN_STD_PITCH:
        raise ValueError("Pitch variation too low. Please speak a full sentence.")
    if mean_zcr > MAX_MEAN_ZCR:
        raise ValueError("Audio looks noisy. Reduce background noise and try again.")

    return {
        "vector": [
            mean_pitch,
            std_pitch,
            mean_centroid,
            std_centroid,
            mean_rms,
            mean_zcr,
        ],
        "tone": [mean_pitch, mean_centroid],
        "sample_rate": sample_rate,
        "total_frames": total_frames,
        "active_frames": active_frames,
        "pitched_frames": pitched_frames,
        "active_ratio": active_ratio,
        "voiced_ratio": voiced_ratio,
        "mean_band_ratio": mean_band_ratio,
        "mean_rms": mean_rms,
        "mean_pitch": mean_pitch,
        "std_pitch": std_pitch,
        "mean_centroid": mean_centroid,
        "std_centroid": std_centroid,
        "mean_zcr": mean_zcr,
    }


def compare_voice_features(reference: dict, probe: dict) -> dict:
    ref_vec = np.array(reference["vector"], dtype=np.float32)
    probe_vec = np.array(probe["vector"], dtype=np.float32)

    ref_norm = float(np.linalg.norm(ref_vec))
    probe_norm = float(np.linalg.norm(probe_vec))
    cosine = float(np.dot(ref_vec, probe_vec) / ((ref_norm * probe_norm) + 1e-8))

    ref_pitch, ref_centroid = reference["tone"]
    probe_pitch, probe_centroid = probe["tone"]
    pitch_diff = abs(ref_pitch - probe_pitch)
    centroid_diff = abs(ref_centroid - probe_centroid)

    if ref_pitch < 70:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "Stored voice profile is weak. Re-enroll your voice.",
        }
    if reference.get("std_pitch", 0.0) < MIN_STD_PITCH or reference.get("std_centroid", 0.0) < MIN_STD_CENTROID:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "Stored voice profile is weak. Re-enroll your voice.",
        }
    if probe.get("active_ratio", 0.0) < MIN_ACTIVE_RATIO:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "No speech detected. Please speak during verification.",
        }
    if probe.get("voiced_ratio", 0.0) < MIN_VOICED_RATIO:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "No clear voice tone detected. Please try again.",
        }
    if probe.get("mean_band_ratio", 0.0) < MIN_MEAN_BAND_RATIO:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "Audio looks like noise/silence. Please speak clearly.",
        }
    if probe.get("mean_rms", 0.0) < MIN_MEAN_RMS:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "Voice is too low. Speak louder and closer to mic.",
        }
    if probe.get("std_centroid", 0.0) < MIN_STD_CENTROID:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "No natural speech pattern detected. Please speak clearly.",
        }
    if probe.get("std_pitch", 0.0) < MIN_STD_PITCH:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "Pitch pattern too flat. Please speak a full sentence.",
        }
    if probe.get("mean_zcr", 0.0) > MAX_MEAN_ZCR:
        return {
            "matched": False,
            "cosine": cosine,
            "pitch_diff": pitch_diff,
            "centroid_diff": centroid_diff,
            "reason": "High background noise detected. Try a quieter place.",
        }

    matched = cosine >= 0.82 and pitch_diff <= 55 and centroid_diff <= 900
    return {
        "matched": matched,
        "cosine": cosine,
        "pitch_diff": pitch_diff,
        "centroid_diff": centroid_diff,
        "reason": "Voice not matched. Please try again.",
    }


@app.route("/")
def home():
    if current_user.is_authenticated:
        if not has_voice_profile(current_user.id):
            return redirect(url_for("setup_voice"))
        
        # Act like a mobile phone lock: Opening the app (root URL) locks the screen
        clear_voice_unlock_session()
        update_current_device_voice_unlock(None)
        
        return redirect(url_for("voice_login"))
    return redirect(url_for("login"))


@app.route("/signup", methods=["GET", "POST"])
@logged_out_required
def signup():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([name, email, password, confirm_password]):
            return auth_response(
                success=False,
                message="Please fill all fields.",
                category="danger",
                mode="signup",
                status_code=400,
            )
        if password != confirm_password:
            return auth_response(
                success=False,
                message="Passwords do not match.",
                category="danger",
                mode="signup",
                status_code=400,
            )
        if len(password) < 8:
            return auth_response(
                success=False,
                message="Password must be at least 8 characters.",
                category="danger",
                mode="signup",
                status_code=400,
            )
        if User.query.filter_by(email=email).first():
            return auth_response(
                success=False,
                message="Account already exists. Please login.",
                category="warning",
                mode="signup",
                redirect_endpoint="login",
                status_code=409,
            )

        user = User(name=name, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        login_user(user, remember=True)
        session["auth_provider"] = "password"
        session.pop("google_access_token", None)
        clear_voice_unlock_session()
        response = auth_response(
            success=True,
            message="Signup complete. Please enroll your voice to wake VINA.",
            category="success",
            mode="signup",
            redirect_endpoint="setup_voice",
        )
        return attach_trusted_device_cookie(app.make_response(response), user.id)

    return render_template("auth_cinematic.html", initial_mode="signup")


@app.route("/login", methods=["GET", "POST"])
@logged_out_required
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if not user:
            return auth_response(
                success=False,
                message="No account found. Please signup first.",
                category="danger",
                mode="login",
                redirect_endpoint="signup",
                status_code=404,
            )
        if not user.password_hash:
            return auth_response(
                success=False,
                message="This account uses Google login. Please continue with Google.",
                category="warning",
                mode="login",
                status_code=400,
            )
        if not user.check_password(password):
            return auth_response(
                success=False,
                message="Invalid credentials.",
                category="danger",
                mode="login",
                status_code=401,
            )

        login_user(user, remember=True)
        session["auth_provider"] = "password"
        session.pop("google_access_token", None)
        clear_voice_unlock_session()
        if has_voice_profile(user.id):
            response = auth_response(
                success=True,
                message="Login successful. Verify your voice to open VINA.",
                category="success",
                mode="login",
                redirect_endpoint="voice_login",
            )
            return attach_trusted_device_cookie(app.make_response(response), user.id)
        response = auth_response(
            success=True,
            message="Login successful. Please enroll your voice first.",
            category="warning",
            mode="login",
            redirect_endpoint="setup_voice",
        )
        return attach_trusted_device_cookie(app.make_response(response), user.id)

    return render_template("auth_cinematic.html", initial_mode="login")


@app.route("/auth/google/<mode>")
@logged_out_required
def google_auth(mode: str):
    if mode not in {"signup", "login"}:
        return "Invalid mode", 400

    google = get_google_client()
    if not google:
        flash("Google login is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.", "danger")
        return redirect(url_for("login"))

    session["google_mode"] = mode
    redirect_uri = url_for("google_callback", _external=True)
    return google.authorize_redirect(redirect_uri, prompt="select_account")


@app.route("/auth/google/callback")
@logged_out_required
def google_callback():
    google = get_google_client()
    if not google:
        flash("Google login is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.", "danger")
        return redirect(url_for("login"))

    token = google.authorize_access_token()
    access_token = token.get("access_token")
    userinfo = token.get("userinfo")
    if not userinfo:
        userinfo_response = google.get("https://openidconnect.googleapis.com/v1/userinfo")
        userinfo = userinfo_response.json() if userinfo_response.ok else None
    if not userinfo:
        flash("Unable to read your Google profile.", "danger")
        return redirect(url_for("login"))

    google_id = userinfo.get("sub")
    email = (userinfo.get("email") or "").lower()
    name = userinfo.get("name") or "Google User"
    mode = session.pop("google_mode", "login")

    user = None
    if google_id:
        user = User.query.filter_by(google_id=google_id).first()
    if not user and email:
        user = User.query.filter_by(email=email).first()

    if mode == "signup":
        if user:
            flash("Account already exists. Please login instead.", "warning")
            return redirect(url_for("login"))
        user = User(name=name, email=email, google_id=google_id)
        db.session.add(user)
        db.session.commit()
        login_user(user, remember=True)
        session["auth_provider"] = "google"
        if access_token:
            session["google_access_token"] = access_token
        clear_voice_unlock_session()
        flash("Google signup complete. Enroll your voice now.", "success")
        return attach_trusted_device_cookie(redirect(url_for("setup_voice")), user.id)

    if not user:
        flash("No account found. Please signup first.", "danger")
        return redirect(url_for("signup"))

    if google_id and not user.google_id:
        user.google_id = google_id
        db.session.commit()

    login_user(user, remember=True)
    session["auth_provider"] = "google"
    if access_token:
        session["google_access_token"] = access_token
    clear_voice_unlock_session()
    flash("Google login successful.", "success")
    if not has_voice_profile(user.id):
        flash("Please enroll your voice first.", "warning")
        return attach_trusted_device_cookie(redirect(url_for("setup_voice")), user.id)
    flash("Verify your voice to open VINA.", "success")
    return attach_trusted_device_cookie(redirect(url_for("voice_login")), user.id)


@app.route("/setup-voice", methods=["GET"])
@login_required
def setup_voice():
    return render_template("setup_voice.html", has_profile=has_voice_profile(current_user.id))


@app.route("/dashboard")
@login_required
def dashboard():
    if not has_voice_profile(current_user.id):
        flash("Please enroll your voice to continue.", "warning")
        return redirect(url_for("setup_voice"))

    if not is_voice_unlock_active():
        flash("Please complete voice login to open your dashboard.", "warning")
        return redirect(url_for("voice_login"))

    voice_verified_at = session.get("voice_verified_at")
    voice_verified_until = session.get("voice_verified_until")
    return render_template(
        "dashboard.html",
        voice_verified_at=voice_verified_at,
        voice_verified_until=voice_verified_until,
        has_profile=has_voice_profile(current_user.id),
    )


@app.route("/wake-vina")
@login_required
def wake_vina():
    if not has_voice_profile(current_user.id):
        flash("Please enroll your voice first.", "warning")
        return redirect(url_for("setup_voice"))
    clear_voice_unlock_session()
    update_current_device_voice_unlock(None)
    session["voice_fail_count"] = 0
    return redirect(url_for("voice_login"))


@app.route("/voice/enroll", methods=["POST"])
@login_required
def voice_enroll():
    payload = request.get_json(silent=True) or {}
    audio_b64 = (payload.get("audio") or "").strip()
    if not audio_b64:
        return jsonify({"success": False, "message": "No audio received."}), 400

    try:
        wav_bytes = base64.b64decode(audio_b64)
        features = extract_voice_features_from_wav(wav_bytes)
        profile = {
            "version": VOICE_PROFILE_VERSION,
            "vector": features["vector"],
            "tone": features["tone"],
            "sample_rate": features["sample_rate"],
            "active_ratio": features["active_ratio"],
            "voiced_ratio": features["voiced_ratio"],
            "mean_band_ratio": features["mean_band_ratio"],
            "mean_rms": features["mean_rms"],
            "mean_pitch": features["mean_pitch"],
            "std_pitch": features["std_pitch"],
            "mean_centroid": features["mean_centroid"],
            "std_centroid": features["std_centroid"],
            "mean_zcr": features["mean_zcr"],
            "updated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        }
        save_voice_profile(current_user.id, profile)
    except ValueError as err:
        return jsonify({"success": False, "message": str(err)}), 400
    except Exception:
        return jsonify({"success": False, "message": "Unable to process voice sample."}), 500

    clear_voice_unlock_session()
    update_current_device_voice_unlock(None)
    session["voice_fail_count"] = 0
    return jsonify({"success": True, "message": "Voice enrolled successfully."})


@app.route("/voice/verify", methods=["POST"])
@login_required
def voice_verify():
    profile = load_voice_profile(current_user.id)
    if not profile:
        return jsonify({"success": False, "message": "Please enroll your voice first."}), 400
    if profile.get("version") != VOICE_PROFILE_VERSION:
        return (
            jsonify(
                {
                    "success": False,
                    "message": "Security update applied. Please re-enroll your voice once.",
                }
            ),
            400,
        )
    if profile.get("voiced_ratio", 0.0) < MIN_VOICED_RATIO or profile.get("mean_band_ratio", 0.0) < MIN_MEAN_BAND_RATIO:
        return (
            jsonify(
                {
                    "success": False,
                    "message": "Stored voice profile is weak. Please re-enroll with clear speech.",
                }
            ),
            400,
        )

    payload = request.get_json(silent=True) or {}
    audio_b64 = (payload.get("audio") or "").strip()
    if not audio_b64:
        return jsonify({"success": False, "message": "No audio received."}), 400

    try:
        wav_bytes = base64.b64decode(audio_b64)
        probe = extract_voice_features_from_wav(wav_bytes)
        verdict = compare_voice_features(profile, probe)
    except ValueError as err:
        return jsonify({"success": False, "message": str(err)}), 400
    except Exception:
        return jsonify({"success": False, "message": "Unable to process voice sample."}), 500

    if verdict["matched"]:
        verified_at = datetime.now(timezone.utc).replace(microsecond=0)
        unlock_until = verified_at + VOICE_UNLOCK_DURATION
        set_voice_unlock_session(verified_at, unlock_until)
        update_current_device_voice_unlock(unlock_until)
        session["voice_fail_count"] = 0
        return jsonify(
            {
                "success": True,
                "message": "Voice and tone matched. VINA unlocked.",
                "unlock_until": unlock_until.isoformat(),
                "score": round(verdict["cosine"], 3),
            }
        )

    clear_voice_unlock_session()
    update_current_device_voice_unlock(None)
    attempts = int(session.get("voice_fail_count", 0)) + 1
    session["voice_fail_count"] = attempts
    if attempts >= VOICE_MAX_FAILURES:
        logout_user()
        clear_auth_session_metadata()
        response = jsonify(
            {
                "success": False,
                "message": "Too many failed voice attempts. Please login again with password or Google.",
                "attempts": attempts,
                "require_password": True,
                "redirect_url": url_for("login"),
            }
        )
        response.status_code = 423
        return clear_trusted_device_cookie(response, deactivate_current=True)
    return (
        jsonify(
            {
                "success": False,
                "message": verdict.get("reason", "Voice not matched. Please try again."),
                "score": round(verdict["cosine"], 3),
                "attempts": attempts,
                "attempts_remaining": max(0, VOICE_MAX_FAILURES - attempts),
            }
        ),
        401,
    )


@app.route("/voice-login", methods=["GET"])
@login_required
def voice_login():
    profile = load_voice_profile(current_user.id)
    if not profile:
        flash("Please enroll your voice first.", "warning")
        return redirect(url_for("setup_voice"))
    if profile.get("version") != VOICE_PROFILE_VERSION:
        flash("Security update applied. Re-enroll your voice once.", "warning")
        return redirect(url_for("setup_voice"))

    if is_voice_unlock_active():
        flash("Voice already verified on this device.", "success")
        return redirect(url_for("dashboard"))
    return render_template("voice_login.html")


@app.route("/vina")
@login_required
def vina():
    if has_voice_profile(current_user.id) and not is_voice_unlock_active():
        flash("Voice verification required to open VINA.", "warning")
        return redirect(url_for("voice_login"))
    return render_template("vina.html")


@app.route("/set-password", methods=["GET", "POST"])
@login_required
def set_password():
    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return render_template("set_password.html")
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("set_password.html")
        current_user.set_password(password)
        db.session.commit()
        flash("Password saved. You can login using email/password too.", "success")
        return redirect(url_for("dashboard"))
    return render_template("set_password.html")


@app.route("/logout")
@login_required
def logout():
    provider = session.get("auth_provider", "password")
    google_revoked = False
    if provider == "google":
        google_token = session.get("google_access_token")
        google_revoked = revoke_google_token(google_token) if google_token else False

    logout_user()
    clear_auth_session_metadata()
    if provider == "google":
        if google_revoked:
            flash("Logged out from VINA and revoked Google login token.", "success")
        else:
            flash("Logged out from VINA. Google session in browser may still exist.", "warning")
    else:
        flash("Logged out successfully.", "success")
    return clear_trusted_device_cookie(redirect(url_for("login")), deactivate_current=True)


@app.cli.command("init-db")
def init_db():
    db.create_all()
    print("Database initialized.")


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(debug=True)
