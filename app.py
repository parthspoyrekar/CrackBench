from flask import Flask, render_template, request
import hashlib
import time
import json
import os
import itertools
import math
import string

app = Flask(__name__)
HISTORY_FILE = "history.json"

COMMON_WORDS = [
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "696969", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "654321", "pussy", "superman",
    "1qaz2wsx", "7777777", "fuckyou", "121212", "000000", "qazwsx", "123qwe",
    "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter",
    "buster", "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "fuckme", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george", "computer",
    "admin", "welcome", "login", "passw0rd", "admin123", "root", "toor", "guest",
    "test", "user", "pass", "secret", "changeme"
]

def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return []

def save_history(entry):
    history = load_history()
    history.insert(0, entry)
    history = history[:10]
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)

def hash_text(text, algo="sha256"):
    if algo == "md5":
        return hashlib.md5(text.encode()).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(text.encode()).hexdigest()
    return hashlib.sha256(text.encode()).hexdigest()

def leet_variants(word):
    subs = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}
    variants = set()
    current = word.lower()
    variants.add(current)
    # basic single & common leet conversions
    variants.add(current.capitalize())
    variants.add(current.upper())
    for k, v in subs.items():
        if k in current:
            variants.add(current.replace(k, v, 1))
    # full leet pass
    full = current
    for k, v in subs.items():
        full = full.replace(k, v)
    variants.add(full)
    return variants

def build_dictionary_candidates(custom_text=""):
    suffixes = ["", "1", "12", "123", "1234", "2024", "2025", "!", "@", "@123", "#1"]
    candidates = []
    seen = set()
    base_words = list(COMMON_WORDS)
    if custom_text.strip():
        base_words = [w.strip() for w in custom_text.splitlines() if w.strip()] + base_words

    for word in base_words:
        for variant in leet_variants(word):
            for suf in suffixes:
                cand = f"{variant}{suf}"
                if cand not in seen:
                    seen.add(cand)
                    candidates.append(cand)
                    if len(candidates) >= 25000:
                        return candidates
    return candidates

def calculate_strength(password):
    length = len(password)
    pool = 0
    if any(c.islower() for c in password): pool += 26
    if any(c.isupper() for c in password): pool += 26
    if any(c.isdigit() for c in password): pool += 10
    if any(c in string.punctuation for c in password): pool += 32
    if pool == 0: pool = 1
    entropy = length * math.log2(pool)
    # estimates at 10,000 guesses/sec (online/slow) and 10^9/sec (offline GPU)
    online_seconds = (2 ** entropy) / 10_000
    offline_seconds = (2 ** entropy) / 1_000_000_000

    if entropy < 28:
        label, color = "Critical / Very Weak", "danger"
    elif entropy < 40:
        label, color = "Weak", "warning"
    elif entropy < 60:
        label, color = "Moderate", "info"
    else:
        label, color = "Strong", "success"

    def fmt_time(sec):
        if sec < 1: return "< 1 second"
        if sec < 60: return f"{sec:.1f} seconds"
        if sec < 3600: return f"{sec/60:.1f} minutes"
        if sec < 86400: return f"{sec/3600:.1f} hours"
        if sec < 31536000: return f"{sec/86400:.1f} days"
        years = sec / 31536000
        if years > 1_000_000_000:
            return f"{years:.2e} years"
        return f"{years:.1f} years"

    return {
        "entropy": round(entropy, 1),
        "pool": pool,
        "length": length,
        "label": label,
        "color": color,
        "online_time": fmt_time(online_seconds),
        "offline_time": fmt_time(offline_seconds),
    }

def run_dictionary_attack(target_hash, algo, custom_words):
    candidates = build_dictionary_candidates(custom_words)
    start = time.perf_counter()
    trace = []
    cracked = False
    cracked_password = None
    attempts = 0

    for i, cand in enumerate(candidates, 1):
        attempts = i
        h = hash_text(cand, algo)
        if i <= 12 or h == target_hash:
            trace.append({"attempt": i, "candidate": cand, "hash_preview": h[:16] + "...", "match": h == target_hash})
        if h == target_hash:
            cracked = True
            cracked_password = cand
            break

    elapsed = time.perf_counter() - start
    return {
        "mode": "dictionary",
        "cracked": cracked,
        "cracked_password": cracked_password,
        "attempts": attempts,
        "total_tested": len(candidates),
        "elapsed": round(elapsed, 4),
        "rate": int(attempts / elapsed) if elapsed > 0 else attempts,
        "trace": trace[-15:],
        "keyspace": len(candidates),
    }

def run_bruteforce_attack(target_hash, algo, target_password, charset_choice):
    charsets = {
        "digits": string.digits,
        "lowercase": string.ascii_lowercase,
        "alphanumeric": string.digits + string.ascii_lowercase,
    }
    charset = charsets.get(charset_choice, string.digits)
    # Validate target chars
    if any(ch not in charset for ch in target_password.lower()):
        return {
            "mode": "bruteforce",
            "error": f"Target contains characters outside selected charset ({charset_choice}). Choose a matching preset or charset.",
            "cracked": False,
        }

    max_len = len(target_password)
    # safety cap 500,000 attempts
    MAX_ATTEMPTS = 500_000
    keyspace = sum(len(charset) ** l for l in range(1, max_len + 1))
    start = time.perf_counter()
    attempts = 0
    cracked = False
    cracked_password = None
    trace = []

    for length in range(1, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            attempts += 1
            cand = "".join(combo)
            h = hash_text(cand, algo)
            if attempts <= 12 or h == target_hash:
                trace.append({"attempt": attempts, "candidate": cand, "hash_preview": h[:16] + "...", "match": h == target_hash})
            if h == target_hash:
                cracked = True
                cracked_password = cand
                break
            if attempts >= MAX_ATTEMPTS:
                break
        if cracked or attempts >= MAX_ATTEMPTS:
            break

    elapsed = time.perf_counter() - start
    return {
        "mode": "bruteforce",
        "cracked": cracked,
        "cracked_password": cracked_password,
        "attempts": attempts,
        "total_tested": keyspace,
        "keyspace": keyspace,
        "capped": attempts >= MAX_ATTEMPTS and not cracked,
        "elapsed": round(elapsed, 4),
        "rate": int(attempts / elapsed) if elapsed > 0 else attempts,
        "trace": trace[-15:],
    }

def get_mitigations(cracked, mode):
    tips = [
        "Enforce minimum 12-16 character passphrases instead of short passwords or PINs.",
        "Implement account lockout and rate limiting after 5 failed login attempts.",
        "Never store passwords with fast hashes (MD5/SHA-256 alone); use Argon2id, bcrypt, or PBKDF2 with per-user salt.",
        "Enable Multi-Factor Authentication (MFA) so stolen passwords alone cannot compromise accounts.",
        "Block common dictionary words and breached passwords during signup using a deny-list."
    ]
    if cracked and mode == "dictionary":
        return ["CRITICAL: Password found in common/dictionary mutations. Never use predictable words, names, or common suffix patterns like @123.", *tips[:4]]
    if cracked and mode == "bruteforce":
        return ["CRITICAL: Short predictable key cracked by brute force. Increase length to at least 12+ mixed characters.", *tips[:4]]
    return ["GOOD RESILIENCE against this specific simulation mode, but always pair strong passwords with MFA and slow salted hashing.", *tips[:3]]

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    strength = None
    mitigations = []
    form_data = {
        "target_password": "admin123",
        "algo": "sha256",
        "mode": "dictionary",
        "charset": "digits",
        "custom_words": ""
    }

    if request.method == "POST":
        form_data["target_password"] = request.form.get("target_password", "").strip()
        form_data["algo"] = request.form.get("algo", "sha256")
        form_data["mode"] = request.form.get("mode", "dictionary")
        form_data["charset"] = request.form.get("charset", "digits")
        form_data["custom_words"] = request.form.get("custom_words", "")

        pwd = form_data["target_password"]
        if pwd:
            target_hash = hash_text(pwd, form_data["algo"])
            strength = calculate_strength(pwd)

            if form_data["mode"] == "dictionary":
                result = run_dictionary_attack(target_hash, form_data["algo"], form_data["custom_words"])
            else:
                result = run_bruteforce_attack(target_hash, form_data["algo"], pwd, form_data["charset"])

            result["target_hash"] = target_hash
            result["algo"] = form_data["algo"]
            mitigations = get_mitigations(result.get("cracked", False), form_data["mode"])

            if "error" not in result:
                save_history({
                    "target_masked": pwd[0] + "*" * max(1, len(pwd)-1),
                    "algo": form_data["algo"],
                    "mode": form_data["mode"],
                    "cracked": result["cracked"],
                    "attempts": result["attempts"],
                    "elapsed": result["elapsed"],
                    "time": time.strftime("%H:%M:%S")
                })

    history = load_history()
    return render_template(
        "index.html",
        result=result,
        strength=strength,
        mitigations=mitigations,
        history=history,
        form_data=form_data
    )

if __name__ == "__main__":
    app.run(debug=True)
