"""
app.py
Simple beginner-friendly user-register / login / change-password example
Uses: mysql-connector-python, bcrypt
"""

import mysql.connector
from mysql.connector import errorcode
import bcrypt
import getpass
import sys
from datetime import datetime

# --- CONFIG: change these to match your MySQL setup ---
DB_CONFIG = {
    "host": "localhost",
    "user": "your_mysql_user",
    "password": "your_mysql_password",
    "database": "myapp_db",   # create this DB first or leave blank and create in code
    "port": 3306
}
# --------------------------------------------------------

def get_connection(cfg):
    """Return a MySQL connection (caller should close)."""
    return mysql.connector.connect(**cfg)

def ensure_database_and_table(cfg):
    """Create database (if needed) and users table if missing."""
    temp_cfg = cfg.copy()
    # Connect without database to possibly create it
    db_name = temp_cfg.pop("database", None)
    cnx = mysql.connector.connect(
        host=temp_cfg.get("host"),
        user=temp_cfg.get("user"),
        password=temp_cfg.get("password"),
        port=temp_cfg.get("port", 3306)
    )
    try:
        cursor = cnx.cursor()
        if db_name:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
            cursor.execute(f"USE `{db_name}`;")
        # Create users table
        create_table = """
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(100) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB;
        """
        cursor.execute(create_table)
        cnx.commit()
    finally:
        cursor.close()
        cnx.close()

# ------------------ User functions ------------------

def register_user(cfg, username, password):
    """Register a new user, store hashed password. Returns True on success, False if username exists."""
    # generate bcrypt salt + hash
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()               # default cost ~12
    hashed = bcrypt.hashpw(password_bytes, salt)

    cnx = get_connection(cfg)
    try:
        cursor = cnx.cursor()
        sql = "INSERT INTO users (username, password_hash) VALUES (%s, %s);"
        try:
            cursor.execute(sql, (username, hashed.decode("utf-8")))
            cnx.commit()
            return True
        except mysql.connector.IntegrityError as e:
            # likely duplicate username
            return False
    finally:
        cursor.close()
        cnx.close()

def verify_login(cfg, username, password):
    """Verify username/password. Returns True if OK, False otherwise."""
    cnx = get_connection(cfg)
    try:
        cursor = cnx.cursor(dictionary=True)
        cursor.execute("SELECT id, username, password_hash FROM users WHERE username = %s LIMIT 1;", (username,))
        row = cursor.fetchone()
        if not row:
            return False
        stored_hash = row["password_hash"].encode("utf-8")
        password_bytes = password.encode("utf-8")
        return bcrypt.checkpw(password_bytes, stored_hash)
    finally:
        cursor.close()
        cnx.close()

def change_password(cfg, username, current_password, new_password):
    """
    Change password for username after verifying current_password.
    Returns True on success, False on failure (wrong password / user not found).
    """
    # verify first
    if not verify_login(cfg, username, current_password):
        return False

    # hash new password
    new_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt())

    cnx = get_connection(cfg)
    try:
        cursor = cnx.cursor()
        sql = "UPDATE users SET password_hash = %s WHERE username = %s;"
        cursor.execute(sql, (new_hash.decode("utf-8"), username))
        cnx.commit()
        return cursor.rowcount == 1
    finally:
        cursor.close()
        cnx.close()

# ------------------ Minimal CLI ------------------

def prompt_register():
    username = input("Choose a username: ").strip()
    if not username:
        print("username can't be empty.")
        return
    pw = getpass.getpass("Choose a password: ")
    pw2 = getpass.getpass("Repeat password: ")
    if pw != pw2:
        print("Passwords don't match.")
        return
    ok = register_user(DB_CONFIG, username, pw)
    if ok:
        print("Registered ✅")
    else:
        print("Username already taken. Try another.")

def prompt_login():
    username = input("Username: ").strip()
    pw = getpass.getpass("Password: ")
    if verify_login(DB_CONFIG, username, pw):
        print(f"Welcome back, {username} ✅")
    else:
        print("Invalid username or password ❌")

def prompt_change_password():
    username = input("Username: ").strip()
    current = getpass.getpass("Current password: ")
    newpw = getpass.getpass("New password: ")
    newpw2 = getpass.getpass("Repeat new password: ")
    if newpw != newpw2:
        print("New passwords do not match.")
        return
    ok = change_password(DB_CONFIG, username, current, newpw)
    if ok:
        print("Password changed successfully ✅")
    else:
        print("Failed to change password — wrong current password or user not found.")

def main():
    try:
        ensure_database_and_table(DB_CONFIG)
    except mysql.connector.Error as e:
        print("Error connecting to MySQL — please check your DB_CONFIG settings.")
        print("MySQL error:", e)
        sys.exit(1)

    print("Simple auth demo — choose action:")
    while True:
        print("\n1) Register\n2) Login\n3) Change password\n4) Quit")
        choice = input("Enter choice: ").strip()
        if choice == "1":
            prompt_register()
        elif choice == "2":
            prompt_login()
        elif choice == "3":
            prompt_change_password()
        elif choice == "4":
            print("Bye.")
            break
        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()
