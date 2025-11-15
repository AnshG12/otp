import hashlib
import datetime
import os
import logging
import secrets

# --- Configuration ---
HASH_FILE = "otp_state.txt"           # OTP state file (text)
OTP_EXPIRY_MINUTES = 5                # Expiry window
MAX_ATTEMPTS = 5                      # Rate-limiting
SECRET_SALT = "IIITD_SECURE_SALT"     # Static secret salt (adds unpredictability)

# Configure logging (would normally go to secure file)
logging.basicConfig(level=logging.INFO,
                    format='[%(asctime)s] [%(levelname)s] - %(message)s')
# --- End Configuration ---


def F(H: str) -> str:
    """
    Function F: Converts hash H into a 4-digit numeric OTP.
    Takes first 8 hex chars, converts to integer, then modulo 10000.
    Returns zero-padded 4-digit string.
    """
    hash_substring = H[:8]
    hash_int = int(hash_substring, 16)
    otp_value = hash_int % 10000
    return f"{otp_value:04d}"


def clear_state():
    """Deletes the OTP state file safely."""
    if os.path.exists(HASH_FILE):
        try:
            os.remove(HASH_FILE)
        except OSError as e:
            logging.error(f"Could not delete {HASH_FILE}: {e}")


def generate_otp():
    """
    Generates a secure OTP based on datetime + random salt + secret key.
    Stores hash H, timestamp, and attempts left in text file.
    """
    print("\nGenerating new OTP...")
    now = datetime.datetime.now()
    current_time_str = now.isoformat()

    # Add random salt and a secret to make H unpredictable
    random_salt = secrets.token_hex(8)
    salted_input = f"{current_time_str}|{random_salt}|{SECRET_SALT}"
    H = hashlib.sha256(salted_input.encode()).hexdigest()

    # Generate the OTP using F(H)
    O = F(H)

    # Prepare state for storage: timestamp, hash, attempts, salt
    state_data = f"{H}\n{current_time_str}\n{random_salt}\n{MAX_ATTEMPTS}"

    # Write securely to text file
    try:
        with open(HASH_FILE, "w") as f:
            f.write(state_data)
        os.chmod(HASH_FILE, 0o600)  # Restrict file to owner only
    except IOError as e:
        print(f"Error: Could not write to {HASH_FILE}. {e}")
        return

    print("---------------------------------")
    print(f"  Your new OTP is: {O}")
    print("---------------------------------")
    print(f"(Valid for {OTP_EXPIRY_MINUTES} minutes, {MAX_ATTEMPTS} attempts.)")
    logging.info("OTP generated and stored securely.")


def verify_otp():
    """
    Verifies OTP with expiry, rate-limiting, and secure comparison.
    """
    O_input = input("Enter your 4-digit OTP: ").strip()
    if not (O_input.isdigit() and len(O_input) == 4):
        print("Error: OTP must be exactly 4 digits.")
        return

    # Read state from file
    if not os.path.exists(HASH_FILE):
        print("Error: No active OTP found. Please generate one first.")
        return

    try:
        with open(HASH_FILE, "r") as f:
            lines = [line.strip() for line in f.readlines()]
        if len(lines) != 4:
            print("Error: OTP state file corrupted.")
            clear_state()
            return

        H, timestamp_str, random_salt, attempts_str = lines
        attempts_left = int(attempts_str)
    except Exception as e:
        print(f"Error reading state: {e}")
        clear_state()
        return

    # 1. Check attempts left
    if attempts_left <= 0:
        print("[ALERT] OTP locked due to too many failed attempts.")
        logging.warning("Locked OTP attempted again.")
        clear_state()
        return

    # 2. Check expiry
    try:
        generation_time = datetime.datetime.fromisoformat(timestamp_str)
    except ValueError:
        print("Error: Invalid timestamp format.")
        clear_state()
        return

    if datetime.datetime.now() - generation_time > datetime.timedelta(minutes=OTP_EXPIRY_MINUTES):
        print("[EXPIRED] OTP has expired.")
        logging.info("OTP expired and deleted.")
        clear_state()
        return

    # 3. Recompute expected OTP using same random_salt + secret
    salted_input = f"{timestamp_str}|{random_salt}|{SECRET_SALT}"
    recomputed_H = hashlib.sha256(salted_input.encode()).hexdigest()
    O_expected = F(recomputed_H)

    # 4. Compare securely
    if secrets.compare_digest(O_input, O_expected):
        print("\n======================")
        print("  Verification: Successful")
        print("======================")
        logging.info("OTP verified successfully.")
        clear_state()
    else:
        # Failed verification
        attempts_left -= 1
        print("\n======================")
        print("  Verification: Unsuccessful")
        print("======================")
        print(f"[LOG] Attempts remaining: {attempts_left}")

        # Update file with decremented attempts
        try:
            with open(HASH_FILE, "w") as f:
                f.write(f"{H}\n{timestamp_str}\n{random_salt}\n{attempts_left}")
        except IOError as e:
            print(f"Error updating attempts: {e}")

        if attempts_left <= 0:
            print("[ALERT] OTP locked due to too many failed attempts.")
            logging.critical("Final OTP attempt failed; OTP locked.")
            clear_state()


def main():
    """CLI menu for OTP generation and verification."""
    while True:
        print("\n--- Secure OTP System (IIIT-D Spec) ---")
        print("1. Generate OTP")
        print("2. Verify OTP")
        print("3. Exit")
        choice = input("Enter your choice (1-3): ").strip()

        if choice == "1":
            generate_otp()
        elif choice == "2":
            verify_otp()
        elif choice == "3":
            clear_state()
            print("Exiting. State cleared.")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
