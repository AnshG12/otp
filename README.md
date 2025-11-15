# Secure OTP CLI (otp.py)

A small command-line one-time-password (OTP) utility implemented in Python. It provides a simple secure OTP generator and verifier with expiry and rate-limiting, storing minimal state in a file.

This script is intended as an educational/demo tool and includes security-minded defaults (restricted state file permissions, short expiry, limited attempts). See the Security section for production recommendations.

## Files

- `otp.py` — main script. Generates and verifies 4-digit OTPs using a SHA-256 hash seed and a small deterministic mapping function.
- `otp_state.txt` — runtime state file (created when an OTP is generated). Contains hash, timestamp, salt, and attempts remaining.

## Features

- Generates a 4-digit numeric OTP derived from a SHA-256 hash of: generation timestamp + random salt + secret salt.
- OTP expiry window (default 5 minutes).
- Rate-limiting: configurable max attempts (default 5).
- Secure comparison using `secrets.compare_digest` and file permissions restricted to the owner (0600).

## Quick start (macOS / zsh)

1. Ensure you have Python 3 installed.
2. Run the script:

```zsh
python3 otp.py
```

3. From the interactive menu choose:

- `1` to generate a new OTP — the OTP will be displayed and stored (state in `otp_state.txt`).
- `2` to verify — enter the 4-digit OTP you received.
- `3` to exit (this also clears any stored OTP state).

Example generate flow:

```text
--- Secure OTP System (IIIT-D Spec) ---
1. Generate OTP
2. Verify OTP
3. Exit
Enter your choice (1-3): 1

Generating new OTP...
---------------------------------
  Your new OTP is: 1234
---------------------------------
(Valid for 5 minutes, 5 attempts.)
```

Example verify flow:

```text
Enter your choice (1-3): 2
Enter your 4-digit OTP: 1234

======================
  Verification: Successful
======================
```

## Configuration

Configuration is at the top of `otp.py` as constants. Key values:

- `HASH_FILE` — path to the OTP state file (default `otp_state.txt`).
- `OTP_EXPIRY_MINUTES` — minutes until expiry (default `5`).
- `MAX_ATTEMPTS` — allowed verification attempts (default `5`).
- `SECRET_SALT` — static secret string used as part of the hashing input. (See Security recommendations.)

Change these constants in the script or refactor them to environment variables if you prefer.

## How it works (brief)

1. When generating: the script uses current ISO timestamp + a cryptographically-random salt from `secrets.token_hex()` + a static `SECRET_SALT`, computes SHA-256 of that concatenation and stores the hex digest and metadata in `otp_state.txt` with restricted permissions.
2. The OTP value is derived from the first 8 hex chars of the SHA-256 digest, converted to an integer and modulo 10000, zero-padded to 4 digits.
3. When verifying: the script reads the stored state, checks attempts left and expiry, re-computes the hash using the stored timestamp and salt + `SECRET_SALT`, derives the expected OTP and compares it securely with the user input.

## Security notes and recommendations

This utility is designed with some security-minded defaults, but it is not a production-ready secure service as-is. Consider the following improvements before using in production:

- Move `SECRET_SALT` out of the code. Use an environment variable or a secure secrets manager. Example: `os.environ.get('OTP_SECRET_SALT')`.
- Do not log sensitive data. The current logging level is INFO; avoid logging secrets or OTPs.
- Consider stronger user authentication and transport protection if OTPs are delivered over a network.
- Use atomic, secure storage for state (or avoid persistent state entirely by using time-based OTP algorithms like TOTP).
- The state file `otp_state.txt` should live on secure storage and be accessible only to the intended user/process. The script sets file mode to `0600` on creation.
- Rate-limiting and account lockout should be coupled with user identity to avoid denial-of-service where a single file lock affects all users.

## Troubleshooting

- "No active OTP found" — generate an OTP first (menu option 1).
- "OTP has expired" — generate a new OTP; check your system clock.
- "OTP locked due to too many failed attempts" — the state file is cleared on lock; generate a new OTP.
- If `otp_state.txt` appears corrupted, the script will clear it; you can also remove it manually.

## Extending / Developer notes

- Tests: Not included. Add unit tests for `F()` and the expiry/attempts logic.
- Packaging: Convert to a small CLI package and add argument parsing for non-interactive usage.
- Replace file-backed state with a datastorage backend if used in multi-user environments.

## License

This repository contains example/demo code. No specific license file is included — add one if you plan to reuse or distribute.

---

If you'd like, I can:

- Move `SECRET_SALT` to an environment variable and update `otp.py` to read it.
- Add a small unit test for `F()`.
- Add a `requirements.txt` or packaging metadata.

Tell me which of these you'd like next.
