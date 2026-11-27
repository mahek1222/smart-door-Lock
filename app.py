import os, io, json, base64, secrets, time, threading
from functools import wraps
import numpy as np
import face_recognition
import requests
from PIL import Image
from flask import Flask, request, jsonify, render_template, session
from werkzeug.security import check_password_hash, generate_password_hash
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FACES_DIR = os.path.join(BASE_DIR, "known_faces")
load_dotenv(os.path.join(BASE_DIR, ".env"))

# ---------- Telegram (all alerts and OTPs are sent here) ----------
BOT_TOKEN = os.getenv("BOT_TOKEN")
CHAT_ID = os.getenv("CHAT_ID")

# ---------- Passwords ----------
# Hashes saved by set_password.py or Owner Settings live in credentials.json and
# take priority over the hashes in .env.
CRED_FILE = os.path.join(BASE_DIR, "credentials.json")
ENV_DOOR_HASH = os.getenv("PASSWORD_HASH")
ENV_ADMIN_HASH = os.getenv("ADMIN_PASSWORD_HASH")   # optional


def load_credentials():
    try:
        with open(CRED_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}


creds = load_credentials()


def door_hash():
    return creds.get("door_hash") or ENV_DOOR_HASH


def admin_hash():
    return creds.get("admin_hash") or ENV_ADMIN_HASH or door_hash()


def save_credentials():
    tmp = CRED_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(creds, f)
    os.replace(tmp, CRED_FILE)


class BadHash(Exception):
    """The stored password hash cannot be used on this PC."""


def verify(hash_, password):
    try:
        return check_password_hash(hash_, password)
    except Exception as err:
        print(f"[HASH ERROR] {err.__class__.__name__}: {err}")
        print("[HASH ERROR] Fix: stop the app and run   python set_password.py")
        raise BadHash()


# ---------- Settings ----------
MAX_FACE_TRIES = 4           # scans per attempt
FACE_LOCK_SECONDS = 30       # lock after a failed face attempt
MAX_PASSWORD_TRIES = 5
PASSWORD_LOCK_SECONDS = 300
FACE_TOLERANCE = 0.5         # lower = stricter
MAX_PHOTOS = 5               # max owner photos
ADMIN_SESSION_SECONDS = 600  # owner login stays valid 10 minutes
OTP_VALID_SECONDS = 300      # door OTP valid 5 minutes

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,     # reject requests over 8 MB
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
)


def jbody():
    return request.get_json(silent=True) or {}


def now_str(ts=None):
    return time.strftime("%d %b %Y, %I:%M %p", time.localtime(ts or time.time()))


# ---------- Telegram ----------
KINDS = ("alert", "success", "otp", "info")
ICONS = {"alert": "\U0001F6A8", "success": "\u2705", "otp": "\U0001F510", "info": "\u2139\ufe0f"}


def _telegram(method, **kwargs):
    """Call the Telegram API. Prints the reason in the terminal if it fails."""
    try:
        r = requests.post(f"https://api.telegram.org/bot8848497670:AAH66nKSQokP__MyCCmIvkBvE7xi9Jljq_U/{method}",
                          timeout=15, **kwargs)
        if r.status_code != 200:
            print(f"[TELEGRAM ERROR {r.status_code}] {r.text}")
        return r.status_code == 200
    except Exception as e:
        print("[TELEGRAM ERROR]", e)
        return False


def notify(kind, title, body, image=None):
    """Send a message to the owner's Telegram. Returns True if Telegram accepted it."""
    if kind not in KINDS:
        kind = "info"
    text = f"{ICONS[kind]} {title}\n{body}\n\U0001F552 {now_str()}"
    if image and _telegram("sendPhoto", data={"chat_id": CHAT_ID, "caption": text},
                           files={"photo": ("visitor.jpg", image)}):
        return True
    return _telegram("sendMessage", data={"chat_id": CHAT_ID, "text": text})


def small_jpeg(pil, size=480, quality=80):
    img = pil.copy()
    img.thumbnail((size, size))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


# ---------- Door control (ESP32 + servo over Wi-Fi) ----------
# DOOR_URL = the ESP32's address, for example  http://10.51.167.150
# DOOR_TOKEN = the same secret text that is written in the ESP32 sketch.
# If DOOR_URL is empty, the app only prints "DOOR UNLOCKED" (simulation mode).
def _clean_door_url(raw):
    url = (raw or "").strip().rstrip("/")
    if url.endswith("/unlock"):                 # accept  http://IP/unlock  as well
        url = url[:-len("/unlock")]
    if url and not url.lower().startswith(("http://", "https://")):
        url = "http://" + url                   # accept  10.51.167.150  without http://
    return url


DOOR_URL = _clean_door_url(os.getenv("DOOR_URL"))
DOOR_TOKEN = (os.getenv("DOOR_TOKEN") or "").strip()


def door_request(method, path, timeout=4):
    """Call the ESP32. Returns (status_code, text).
    status_code is None when the ESP32 could not be reached; text then explains why."""
    try:
        r = requests.request(method, f"{DOOR_URL}{path}",
                             headers={"X-Door-Token": DOOR_TOKEN}, timeout=timeout)
        return r.status_code, r.text.strip()
    except requests.exceptions.Timeout:
        return None, ("No answer (timeout). Is the ESP32 powered, and is this PC on the SAME "
                      "Wi-Fi / hotspot as the ESP32?")
    except requests.exceptions.ConnectionError as err:
        low = str(err).lower()
        if "10061" in low or "refused" in low:
            return None, ("Connection refused. Something is at that IP address, but it is NOT the "
                          "ESP32's web server. The IP in .env is probably wrong - read the ESP32's "
                          "address in the Arduino Serial Monitor and update DOOR_URL.")
        return None, f"Cannot connect ({err.__class__.__name__}). Check DOOR_URL and the Wi-Fi."
    except Exception as err:
        return None, f"Unexpected error: {err.__class__.__name__}: {err}"


def unlock():
    """Ask the ESP32 to turn the servo. Returns True only if the ESP32 confirmed."""
    if not DOOR_URL:
        print("DOOR UNLOCKED (simulation: DOOR_URL is not set in .env)")
        return True
    code, text = door_request("POST", "/unlock")
    if code == 200:
        print("Unlock command sent to the ESP32")
        return True
    if code is None:
        print("[DOOR ERROR]", text)
    elif code == 401:
        print("[DOOR ERROR] ESP32 refused the token (401). DOOR_TOKEN in .env must be exactly "
              "the same as DOOR_TOKEN in the Arduino sketch.")
    elif code == 404:
        print("[DOOR ERROR] ESP32 answered 404. Use the ESP32's address only (http://IP), "
              "and make sure the sketch with the /unlock route is uploaded.")
    else:
        print(f"[DOOR ERROR] ESP32 answered {code}: {text}")
    return False


# ---------- Owner faces ----------
IMG_EXT = (".jpg", ".jpeg", ".png")
faces_lock = threading.Lock()
known_encodings = []
os.makedirs(FACES_DIR, exist_ok=True)


def list_photos():
    return sorted(f for f in os.listdir(FACES_DIR) if f.lower().endswith(IMG_EXT))


def load_faces():
    global known_encodings
    encs = []
    for f in list_photos():
        path = os.path.join(FACES_DIR, f)
        try:
            img = face_recognition.load_image_file(path)
        except Exception as err:
            print(f"Skipping {f}: not a valid image file ({err.__class__.__name__}). "
                  f"File size: {os.path.getsize(path)} bytes")
            continue
        found = face_recognition.face_encodings(img)
        if found:
            encs.append(found[0])
        else:
            print(f"Skipping {f}: no face found in this photo")
    with faces_lock:
        known_encodings = encs
    print(f"Loaded {len(encs)} owner face(s)")


load_faces()


def decode_image(data_url):
    """Return a PIL RGB image from a data URL, or None if invalid."""
    try:
        raw = base64.b64decode(data_url.split(",", 1)[1])
        img = Image.open(io.BytesIO(raw))
        img.load()
        return img.convert("RGB")
    except Exception:
        return None


# ---------- Attempt tracking / lockouts (per client IP) ----------
locks = {}      # key -> time when lock ends
counters = {}   # key -> number of tries


def lock_remaining(key):
    left = int(locks.get(key, 0) - time.time())
    return left if left > 0 else 0


def client():
    return request.remote_addr or "unknown"


# ---------- OTP storage (server-side) ----------
pending_otps = {}   # sid -> {"otp","expires","tries"}


def get_sid():
    if "sid" not in session:
        session["sid"] = secrets.token_hex(16)
    return session["sid"]


# ---------- Owner-only decorator ----------
def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if time.time() > session.get("admin_until", 0):
            session.pop("admin_until", None)
            return jsonify(ok=False, auth=False, msg="Owner login required."), 401
        return fn(*args, **kwargs)
    return wrapper


# ---------- Error handling ----------
@app.errorhandler(Exception)
def handle_error(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    if isinstance(e, BadHash):
        return jsonify(ok=False, msg="The saved password hash is invalid or not supported on this PC. "
                                     "Run set_password.py in the project folder, then restart the app."), 500
    app.logger.exception(e)     # full details are printed in the terminal
    return jsonify(ok=False, msg=f"Server error: {e.__class__.__name__}. Check the terminal."), 500


# ---------- Pages ----------
@app.route("/")
def index():
    return render_template("index.html")


# ---------- Face unlock ----------
@app.route("/api/face", methods=["POST"])
def face_unlock():
    key = "face:" + client()

    wait = lock_remaining(key)
    if wait:
        return jsonify(ok=False, retry=False,
                       msg=f"Face unlock locked. Try again in {wait} seconds.")

    with faces_lock:
        encs_known = list(known_encodings)
    if not encs_known:
        locks[key] = time.time() + FACE_LOCK_SECONDS
        notify("alert", "Face unlock attempt",
               f"Someone tried Face Unlock, but no owner photo is set.\nFrom: {client()}")
        return jsonify(ok=False, retry=False,
                       msg="No owner photo set. Add one in Owner Settings. Owner notified.")

    pil = decode_image(jbody().get("image", ""))
    if pil is None:
        return jsonify(ok=False, retry=False, msg="Invalid image.")
    pil.thumbnail((640, 640))               # smaller = faster
    img = np.array(pil)

    counters[key] = counters.get(key, 0) + 1
    final = counters[key] >= MAX_FACE_TRIES

    encodings = face_recognition.face_encodings(img)
    if encodings:
        distances = face_recognition.face_distance(encs_known, encodings[0])
        if distances.min() <= FACE_TOLERANCE:
            counters[key] = 0
            if not unlock():
                notify("alert", "Door controller not responding",
                       "An owner face was recognized, but the door controller (NodeMCU) did not respond.")
                return jsonify(ok=False, retry=False,
                               msg="Face recognized, but the door controller is not responding.")
            notify("success", "Door opened", "Door opened successfully (face recognized).")
            return jsonify(ok=True, retry=False, msg="Door opened successfully")

    if final:
        counters[key] = 0
        locks[key] = time.time() + FACE_LOCK_SECONDS
        notify("alert", "Unknown person tried to unlock your door",
               f"Someone tried to unlock your door! Face not recognized.\nFrom: {client()}",
               image=small_jpeg(pil))
        return jsonify(ok=False, retry=False,
                       msg="Face not recognized. Owner has been notified.")

    msg = "No face detected, trying again..." if not encodings else "Not matched, trying again..."
    return jsonify(ok=False, retry=True, msg=msg)


# ---------- Door: password + OTP ----------
@app.route("/api/password", methods=["POST"])
def password_step():
    hash_ = door_hash()
    if not hash_:
        return jsonify(ok=False, msg="No password is set yet. Run set_password.py.")

    key = "pw:door:" + client()
    wait = lock_remaining(key)
    if wait:
        return jsonify(ok=False, msg=f"Too many wrong passwords. Try again in {wait} seconds.")

    pw = jbody().get("password", "")
    if not verify(hash_, pw):
        counters[key] = counters.get(key, 0) + 1
        notify("alert", "Wrong door password",
               f"Someone tried to unlock your door with a WRONG PASSWORD.\nFrom: {client()}")
        if counters[key] >= MAX_PASSWORD_TRIES:
            counters[key] = 0
            locks[key] = time.time() + PASSWORD_LOCK_SECONDS
            notify("alert", "Door password locked",
                   "The password option is locked for 5 minutes after too many wrong tries.")
            return jsonify(ok=False, msg="Too many wrong passwords. Locked for 5 minutes.")
        return jsonify(ok=False, msg="Wrong password. Owner notified.")

    counters[key] = 0
    otp = f"{secrets.randbelow(1000000):06d}"
    if not notify("otp", "Door OTP",
                  f"Your door OTP is {otp}\nValid for 5 minutes. Do not share it."):
        return jsonify(ok=False, msg="Could not send the OTP to Telegram. "
                                     "Check BOT_TOKEN and CHAT_ID in .env, then try again.")
    pending_otps[get_sid()] = {"otp": otp, "expires": time.time() + OTP_VALID_SECONDS,
                               "tries": 0}
    return jsonify(ok=True, msg="OTP sent to the owner's Telegram")


@app.route("/api/otp", methods=["POST"])
def otp_step():
    rec = pending_otps.get(get_sid())
    if not rec or time.time() > rec["expires"]:
        return jsonify(ok=False, expired=True, msg="OTP expired. Enter password again.")

    rec["tries"] += 1
    if rec["tries"] > 3:
        pending_otps.pop(get_sid(), None)
        notify("alert", "Too many wrong OTP attempts",
               f"Too many wrong OTP attempts at your door.\nFrom: {client()}")
        return jsonify(ok=False, expired=True, msg="Too many attempts. Enter password again.")

    entered = str(jbody().get("otp", "")).encode()
    if secrets.compare_digest(entered, rec["otp"].encode()):
        if not unlock():
            notify("alert", "Door controller not responding",
                   "The OTP was correct, but the door controller (NodeMCU) did not respond.")
            return jsonify(ok=False, msg="OTP is correct, but the door controller is not responding. Try again.")
        pending_otps.pop(get_sid(), None)
        notify("success", "Door opened", "Door opened successfully (password + OTP).")
        return jsonify(ok=True, msg="Door opened successfully")

    notify("alert", "Wrong OTP",
           f"Someone entered a WRONG OTP while trying to unlock your door.\nFrom: {client()}")
    return jsonify(ok=False, msg="Wrong OTP.")


# ---------- Owner login (opens Owner Settings) ----------
@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    hash_ = admin_hash()
    if not hash_:
        return jsonify(ok=False, msg="No password is set yet. Run set_password.py.")

    key = "owner:" + client()
    wait = lock_remaining(key)
    if wait:
        return jsonify(ok=False, msg=f"Too many wrong passwords. Try again in {wait} seconds.")

    if not verify(hash_, jbody().get("password", "")):
        counters[key] = counters.get(key, 0) + 1
        notify("alert", "Wrong owner password",
               f"Someone tried to log in to the Owner area with a WRONG PASSWORD.\nFrom: {client()}")
        if counters[key] >= MAX_PASSWORD_TRIES:
            counters[key] = 0
            locks[key] = time.time() + PASSWORD_LOCK_SECONDS
            notify("alert", "Owner login locked",
                   "Owner login is locked for 5 minutes after too many wrong tries.")
            return jsonify(ok=False, msg="Too many wrong passwords. Locked for 5 minutes.")
        return jsonify(ok=False, msg="Wrong password. Owner notified.")

    counters[key] = 0
    session["admin_until"] = time.time() + ADMIN_SESSION_SECONDS
    notify("info", "Owner logged in", "The Owner area was opened (valid for 10 minutes).")
    return jsonify(ok=True, msg="Welcome, owner.")


@app.route("/api/admin/status")
def admin_status():
    left = int(session.get("admin_until", 0) - time.time())
    out = {"admin": left > 0, "seconds_left": max(left, 0)}
    if left > 0:
        out["count"] = len(list_photos())
    return jsonify(out)


@app.route("/api/admin/logout", methods=["POST"])
def admin_logout():
    session.pop("admin_until", None)
    return jsonify(ok=True)


# ---------- Owner Settings (owner login required) ----------
@app.route("/api/admin/photo", methods=["POST"])
@admin_required
def admin_photo():
    data = jbody()
    replace = bool(data.get("replace"))

    pil = decode_image(data.get("image", ""))
    if pil is None:
        return jsonify(ok=False, msg="That is not a valid image.")
    pil.thumbnail((1024, 1024))

    faces = face_recognition.face_locations(np.array(pil))
    if len(faces) == 0:
        return jsonify(ok=False, msg="No face found in the photo. Use a clear, front-facing photo.")
    if len(faces) > 1:
        return jsonify(ok=False, msg="More than one face found. Use a photo of only the owner.")

    if not replace and len(list_photos()) >= MAX_PHOTOS:
        return jsonify(ok=False, msg=f"Maximum {MAX_PHOTOS} photos. Tick 'Replace existing' to start over.")

    buf = io.BytesIO()
    pil.save(buf, format="JPEG", quality=92)     # re-encoded: strips metadata and odd content
    jpeg = buf.getvalue()

    if replace:
        for f in list_photos():
            os.remove(os.path.join(FACES_DIR, f))
    name = f"owner_{int(time.time())}_{secrets.token_hex(2)}.jpg"
    with open(os.path.join(FACES_DIR, name), "wb") as fh:
        fh.write(jpeg)
    load_faces()

    notify("info", "Owner photo " + ("replaced" if replace else "added"),
           "A reference photo was changed in Owner Settings.", image=small_jpeg(pil))
    return jsonify(ok=True, count=len(list_photos()), msg="Photo saved.")


@app.route("/api/admin/clear", methods=["POST"])
@admin_required
def admin_clear():
    for f in list_photos():
        os.remove(os.path.join(FACES_DIR, f))
    load_faces()
    notify("info", "Owner photos removed",
           "All owner photos were removed. Face unlock is disabled until a new photo is added.")
    return jsonify(ok=True, count=0, msg="All photos removed.")


@app.route("/api/admin/password", methods=["POST"])
@admin_required
def admin_change_password():
    data = jbody()
    target = data.get("target", "door")
    if target not in ("door", "admin"):
        return jsonify(ok=False, msg="Invalid choice.")

    key = "chg:" + client()
    wait = lock_remaining(key)
    if wait:
        return jsonify(ok=False, msg=f"Too many wrong attempts. Try again in {wait} seconds.")

    current = data.get("current", "")
    new = data.get("new", "")

    # The current OWNER password must be re-entered, even though already logged in.
    if not admin_hash() or not verify(admin_hash(), current):
        counters[key] = counters.get(key, 0) + 1
        notify("alert", "Wrong current password",
               "A wrong current password was entered while trying to change a password.")
        if counters[key] >= MAX_PASSWORD_TRIES:
            counters[key] = 0
            locks[key] = time.time() + PASSWORD_LOCK_SECONDS
            session.pop("admin_until", None)
            notify("alert", "Password change locked",
                   "Password change is locked for 5 minutes after too many wrong tries.")
            return jsonify(ok=False, auth=False, msg="Too many wrong attempts. Logged out.")
        return jsonify(ok=False, msg="Current owner password is wrong.")
    counters[key] = 0

    if len(new) < 8:
        return jsonify(ok=False, msg="New password must be at least 8 characters.")
    if new.lower() in ("password", "12345678", "123456789", "qwertyui"):
        return jsonify(ok=False, msg="That password is too easy to guess.")

    if target == "door":
        # If the owner has no separate Owner password yet, keep the current one so
        # changing the door password doesn't silently change it.
        if not (creds.get("admin_hash") or ENV_ADMIN_HASH):
            creds["admin_hash"] = admin_hash()
        creds["door_hash"] = generate_password_hash(new, method="pbkdf2:sha256")
        label = "door"
    else:
        creds["admin_hash"] = generate_password_hash(new, method="pbkdf2:sha256")
        label = "Owner"
    save_credentials()

    notify("info", "Password changed", f"The {label} password was changed in Owner Settings.")
    return jsonify(ok=True, msg=f"{label.capitalize()} password changed.")


# ---------- Startup checks ----------
def startup_checks():
    problems = []
    if not os.getenv("SECRET_KEY"):
        problems.append("SECRET_KEY is missing in .env (a temporary key is being used)")
    h = door_hash()
    if not h:
        problems.append("No password set. Run:  python set_password.py")
    elif not h.startswith(("scrypt:", "pbkdf2:")):
        problems.append("The saved password hash looks wrong. Fix: run  python set_password.py")
    else:
        try:
            check_password_hash(h, "test")
        except Exception as err:
            problems.append(f"The saved password hash cannot be used ({err.__class__.__name__}: {err}). "
                            "Fix: run  python set_password.py")
    if not BOT_TOKEN:
        problems.append("BOT_TOKEN is missing in .env (Telegram alerts and OTP will not work)")
    if not CHAT_ID:
        problems.append("CHAT_ID is missing in .env (Telegram alerts and OTP will not work)")
    if DOOR_URL and not DOOR_TOKEN:
        problems.append("DOOR_URL is set but DOOR_TOKEN is missing in .env")
    for p in problems:
        print("[CONFIG PROBLEM]", p)
    if not problems:
        print("Config check OK")
    print("Alerts and OTPs are sent to the owner's Telegram.")
    if not DOOR_URL:
        print("Door hardware: OFF (simulation mode). Set DOOR_URL in .env to use the ESP32.")
    else:
        code, text = door_request("GET", "/status", timeout=3)
        if code == 200:
            print(f"Door controller: ONLINE at {DOOR_URL} ({text})")
        elif code == 401:
            print("[CONFIG PROBLEM] ESP32 found, but it refused the token. "
                  "DOOR_TOKEN must match the sketch exactly.")
        elif code is None:
            print(f"[CONFIG PROBLEM] Door controller NOT reachable at {DOOR_URL}")
            print("                 ", text)
        else:
            print(f"[CONFIG PROBLEM] Door controller answered {code}: {text}")

startup_checks()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
