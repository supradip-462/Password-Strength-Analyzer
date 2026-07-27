# README.md
# Password Strength Analyzer
## Thiranex Cyber Security Internship — Task 1

**Intern:** Supradip Bhattacharjee  
**ID:** THX-JUL2726-337  
**Duration:** 27 July 2026 – 26 August 2026

---

## What this project does

This is a tool I built for the first internship task — a password strength analyzer.

You give it a password and it tells you:
- How strong it is (score out of 100)
- The entropy in bits and estimated brute-force crack time
- Whether it shows up in known leaked password lists
- What's wrong with it and how to fix it
- Three stronger password alternatives

There's also a SQLite database integration to track password history per user and block reuse of recent passwords (using PBKDF2-SHA256 hashing with salt).

---

## Files

```
First-Project/
├── analyzer.py          # core strength logic, entropy calc, suggestions
├── database.py          # SQLite setup, password hashing, reuse check
├── app.py               # Flask server (web UI)
├── cli.py               # command line version
├── test_analyzer.py     # unit tests
├── common_passwords.txt # list of common/leaked passwords to check against
├── requirements.txt     # pip dependencies
├── templates/
│   └── index.html       # main web page
└── static/
    ├── style.css
    └── script.js
```

---

## How to run it

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run tests first (to make sure everything works)
```bash
python -m unittest test_analyzer.py
```
Should see: `Ran 7 tests in X.XXs OK`

### 3. Launch the web app
```bash
python app.py
```
Then open `http://127.0.0.1:5000` in your browser.

### 4. Or use the CLI
```bash
# analyze a specific password
python cli.py -p "YourPassword123!"

# test with DB reuse check for a user
python cli.py -p "YourPassword123!" -u supradip

# just generate some strong passwords
python cli.py --generate
```

---

## Features covered from the task sheet

| Requirement | Done? |
|---|---|
| Check password length | ✓ |
| Check complexity (upper/lower/digits/symbols) | ✓ |
| Check uniqueness (not in common list) | ✓ |
| Suggest stronger alternatives | ✓ |
| Database integration for reuse prevention | ✓ |

---

## Notes on implementation

**Entropy formula:** `E = length × log₂(pool_size)` — gives total bits. Above 60 bits is considered strong.

**Crack time:** Assumes 10^11 hashes/second (roughly what a fast GPU cluster can do against MD5 offline). Real-world numbers vary a lot depending on the hash function used.

**Password hashing:** Using `hashlib.pbkdf2_hmac` with SHA-256, 100,000 iterations, and a random 16-byte salt per password. This is the same approach used by Django and many other production systems.

**Common passwords list:** Currently just a small sample for testing. In a real deployment you'd use the full RockYou list or HaveIBeenPwned API.
