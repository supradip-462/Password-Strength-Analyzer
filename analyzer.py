# analyzer.py
# Password Strength Analyzer - Core Logic
# Written by Supradip Bhattacharjee
# Thiranex Cyber Security Internship | Intern ID: THX-JUL2726-337
# Started: 27 July 2026

import math
import re
import os
import secrets
import string

# path to the common passwords list (I downloaded a small version of rockyou)
DICT_FILE = os.path.join(os.path.dirname(__file__), "common_passwords.txt")

# just some word pools for generating passphrases
NOUNS = ["Tiger", "Falcon", "Storm", "Cipher", "Vault", "Shield", "Blaze", "Nexus", "Titan", "Orbit"]
ADJECTIVES = ["Dark", "Swift", "Iron", "Neon", "Silent", "Sharp", "Brave", "Cyber", "Royal", "Deep"]


def load_common_passwords():
    """loads the common password list from file. returns an empty set if file not found"""
    passwords = set()
    if os.path.exists(DICT_FILE):
        with open(DICT_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pw = line.strip().lower()
                if pw:
                    passwords.add(pw)
    return passwords


# load once when module imports
COMMON_PASSWORDS = load_common_passwords()


def get_pool_size(password):
    """figure out how large the character pool is based on what chars are used"""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32  # rough estimate for special chars
    return pool


def calculate_entropy(password):
    """
    Shannon entropy formula: E = length * log2(pool_size)
    Higher is better. Anything above 60 bits is generally considered strong.
    """
    if not password:
        return 0.0
    pool = get_pool_size(password)
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def crack_time_estimate(entropy):
    """
    Estimate how long it would take to brute force this password
    assuming an attacker using a fast GPU rig doing ~100 billion hashes/sec
    (this is realistic for offline MD5 attacks in 2024)
    """
    if entropy <= 0:
        return "instantly"

    # average case = half the keyspace
    combos = 2 ** entropy
    hashes_per_sec = 1e11
    secs = combos / (2 * hashes_per_sec)

    if secs < 1:
        return "less than 1 second"
    elif secs < 60:
        return f"{secs:.1f} seconds"
    elif secs < 3600:
        return f"{secs / 60:.1f} minutes"
    elif secs < 86400:
        return f"{secs / 3600:.1f} hours"
    elif secs < 365 * 86400:
        return f"{secs / 86400:.1f} days"
    elif secs < 1000 * 365 * 86400:
        return f"{secs / (365 * 86400):.1f} years"
    elif secs < 1e9 * 365 * 86400:
        return f"{secs / (1000 * 365 * 86400):.1f} thousand years"
    else:
        return "practically uncrackable"


def detect_patterns(password):
    """check for common weak patterns that reduce real-world security"""
    found = []

    # keyboard rows
    if re.search(r"(qwerty|asdfgh|zxcvbn|1q2w3e)", password.lower()):
        found.append("keyboard walk pattern (e.g. qwerty)")

    # sequential numbers
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|7890|9876|8765|7654|6543|5432|4321|3210)", password):
        found.append("sequential number run")

    # repeating characters
    if re.search(r"(.)\1{2,}", password):
        found.append("3+ repeated characters in a row")

    # only letters or only numbers
    if password.isalpha():
        found.append("only letters (no digits or symbols)")
    if password.isdigit():
        found.append("only digits")

    return found


def score_password(password):
    """
    Gives a score out of 100 based on:
    - length (main contributor)
    - character variety
    - not being in the common list
    - no bad patterns
    """
    score = 0
    tips = []

    length = len(password)

    # length scoring
    if length >= 20:
        score += 40
    elif length >= 16:
        score += 35
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    elif length >= 6:
        score += 5
    else:
        tips.append("Use at least 8 characters (12+ is better).")

    # character variety
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    variety_count = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety_count * 12

    if not has_lower:
        tips.append("Add some lowercase letters.")
    if not has_upper:
        tips.append("Add at least one uppercase letter.")
    if not has_digit:
        tips.append("Include numbers.")
    if not has_symbol:
        tips.append("Throw in a symbol like !, @, # etc.")

    # common password penalty
    leaked = password.lower() in COMMON_PASSWORDS
    if leaked:
        score = max(0, score - 60)
        tips.insert(0, "This password is extremely common and appears in breach databases. Please change it immediately.")

    # pattern penalties
    patterns = detect_patterns(password)
    score -= len(patterns) * 10
    for p in patterns:
        tips.append(f"Weak pattern found: {p}. Avoid predictable sequences.")

    score = max(0, min(100, score))

    # rating label
    if score >= 85:
        rating = "Very Strong"
        color = "success"
    elif score >= 65:
        rating = "Strong"
        color = "info"
    elif score >= 45:
        rating = "Moderate"
        color = "warning"
    elif score >= 25:
        rating = "Weak"
        color = "danger"
    else:
        rating = "Very Weak"
        color = "danger"

    if not tips:
        tips.append("Looks good! No obvious weaknesses found.")

    return {
        "score": score,
        "rating": rating,
        "color": color,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "length_ok": length >= 12,
        "leaked": leaked,
        "patterns": patterns,
        "tips": tips,
    }


def analyze(password):
    """main function - runs full analysis and returns everything as a dict"""
    entropy = calculate_entropy(password)
    crack_time = crack_time_estimate(entropy)
    strength = score_password(password)
    suggestions = suggest_passwords(password)

    return {
        "length": len(password),
        "entropy": entropy,
        "crack_time": crack_time,
        "score": strength["score"],
        "rating": strength["rating"],
        "color": strength["color"],
        "is_leaked": strength["leaked"],
        "is_unique": not strength["leaked"],
        "complexity": {
            "length_ok": strength["length_ok"],
            "lowercase": strength["has_lower"],
            "uppercase": strength["has_upper"],
            "digits": strength["has_digit"],
            "symbols": strength["has_symbol"],
        },
        "patterns": strength["patterns"],
        "tips": strength["tips"],
        "suggestions": suggestions,
    }


def suggest_passwords(original=""):
    """
    Generate 3 types of stronger password options:
    1. A passphrase (easy to remember, very hard to crack)
    2. A random 16-char complex password
    3. A tweaked version of the user's input if they gave one
    """
    results = []

    # --- Option 1: Passphrase ---
    w1 = secrets.choice(ADJECTIVES)
    w2 = secrets.choice(NOUNS)
    w3 = secrets.choice(ADJECTIVES)
    num = secrets.randbelow(900) + 100
    sym = secrets.choice("!@#$%")
    passphrase = f"{w1}{w2}{w3}{num}{sym}"
    results.append({
        "type": "Passphrase (easy to remember)",
        "password": passphrase,
        "entropy": calculate_entropy(passphrase),
    })

    # --- Option 2: Random complex 16-char password ---
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    rand_pwd = "".join(secrets.choice(chars) for _ in range(16))
    # make sure it hits all character types (retry if not)
    attempts = 0
    while not (re.search(r"[a-z]", rand_pwd) and re.search(r"[A-Z]", rand_pwd)
               and re.search(r"[0-9]", rand_pwd) and re.search(r"[^a-zA-Z0-9]", rand_pwd)):
        rand_pwd = "".join(secrets.choice(chars) for _ in range(16))
        attempts += 1
        if attempts > 20:
            break

    results.append({
        "type": "Random strong password (16 chars)",
        "password": rand_pwd,
        "entropy": calculate_entropy(rand_pwd),
    })

    # --- Option 3: Enhanced version of user input ---
    if original and len(original) >= 3:
        prefix = secrets.choice(["T@", "S#", "Cx$", "9!"])
        suffix = str(secrets.randbelow(99) + 1) + secrets.choice("!@#$")
        enhanced = f"{prefix}{original.capitalize()}{suffix}"
        results.append({
            "type": "Improved version of your password",
            "password": enhanced,
            "entropy": calculate_entropy(enhanced),
        })

    return results
