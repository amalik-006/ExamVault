import os
import time

from app.auth.password import (
    vault_hash,
    hash_password,
    verify_password
)
class Auth:

    def __init__(self, db):

        self.db = db

        self.requests = {}

        self.max_attempts = 5

        self.lock_duration = 300

        self.session_duration = 1800

        self.rate_limit_count = 10

        self.rate_limit_time = 60

    def create_user(self, username, password,
                    role, centre_id=None):

        if role not in ["admin", "committee", "centre"]:
            return False

        if role == "centre" and not centre_id:
            return False

        if len(password) < 8:
            return False

        with self.db.transaction():

            user = self.db.fetchone(
                "SELECT username FROM users WHERE username=?",
                (username,)
            )

            if user is not None:
                return False

            password_hash = hash_password(password)

            self.db.execute(
                """INSERT INTO users
                (username, password_hash, role, centre_id)
                VALUES (?, ?, ?, ?)""",
                (username, password_hash, role, centre_id)
            ).close()

        return True
        
    def rate_limit(self, ip):

        now = time.time()

        if ip not in self.requests:
            self.requests[ip] = []

        recent = []

        for t in self.requests[ip]:

            if now - t < self.rate_limit_time:
                recent.append(t)

        self.requests[ip] = recent

        if len(recent) >= self.rate_limit_count:
            return False

        self.requests[ip].append(now)

        return True
    
    def login(self, username, password, ip="local"):

        # Check rate limit
        if not self.rate_limit(ip):
            print("Too many requests")
            return None

        now = time.time()

        with self.db.transaction():

            # Retrieve user information
            user = self.db.fetchone(
                """SELECT password_hash, failed_attempts,
                locked_until FROM users WHERE username=?"""
                + self.db.for_update,
                (username,)
            )

            if user is None:
                print("Invalid credentials")
                return None

            stored_hash = user[0]
            attempts = user[1]
            locked_until = user[2]

            # Check whether account is locked
            if locked_until > now:
                print("Account is locked")
                return None

            # Reset expired lockout
            if locked_until != 0:
                attempts = 0
                locked_until = 0

            # Verify password using our algorithm
            if not verify_password(password, stored_hash):

                attempts += 1

                if attempts >= self.max_attempts:

                    locked_until = now + self.lock_duration

                    print("Account locked for 5 minutes")

                else:

                    print("Invalid credentials")

                self.db.execute(
                    """UPDATE users SET failed_attempts=?,
                    locked_until=? WHERE username=?""",
                    (attempts, locked_until, username)
                ).close()

                return None

            # Reset failed attempts on successful login
            self.db.execute(
                """UPDATE users SET failed_attempts=0,
                locked_until=0 WHERE username=?""",
                (username,)
            ).close()

        # Create login session
        token = self.create_session(username)

        print("Login successful")

        return token

    def create_session(self, username):

        # Generate a random 256-bit token
        token = os.urandom(32).hex()

        # Hash token using our own algorithm
        token_hash = vault_hash(token.encode()).hex()

        expires = time.time() + self.session_duration

        with self.db.transaction():

            self.db.execute(
                """INSERT INTO sessions
                (token, username, expires_at)
                VALUES (?, ?, ?)""",
                (token_hash, username, expires)
            ).close()

        return token

    def get_user(self, token):

        if not token:
            return None

        token_hash = vault_hash(token.encode()).hex()

        now = time.time()

        with self.db.transaction():

            user = self.db.fetchone(
                """SELECT users.username,
                users.role, users.centre_id
                FROM sessions
                JOIN users
                ON sessions.username = users.username
                WHERE sessions.token=?
                AND sessions.expires_at>?""",
                (token_hash, now)
            )

        return user

    def require_role(self, token, role):

        user = self.get_user(token)

        if user is None:
            raise PermissionError("Invalid session")

        if user[1] != role:
            raise PermissionError("Access denied")

        return user

    def logout(self, token):

        if not token:
            return

        token_hash = vault_hash(token.encode()).hex()

        with self.db.transaction():

            self.db.execute(
                "DELETE FROM sessions WHERE token=?",
                (token_hash,)
            ).close()

        print("Logged out successfully")

if __name__ == "__main__":

    from app.auth.database import connect_db
    from getpass import getpass

    db = connect_db()

    auth = Auth(db)

    while True:

        print("\n1. Create user")
        print("2. Login")
        print("3. Exit")

        choice = input("Enter choice: ")

        if choice == "1":

            username = input("Username: ")
            password = getpass("Password: ")


            print("\nSelect role:")
            print("1. Admin")
            print("2. Committee")
            print("3. Centre")

            role_choice = input("Enter choice: ")
            if role_choice == "1":
                role = "admin"

            elif role_choice == "2":
                role = "committee"

            elif role_choice == "3":
                role = "centre"

            else:
                print("Invalid role")
                continue

            centre_id = None

            if role == "centre":
                centre_id = input("Centre ID: ")

            result = auth.create_user(
                username, password, role, centre_id
            )

            if result:
                print("User created successfully")
            else:
                print("User creation failed")

        elif choice == "2":

            username = input("Username: ")
            password = getpass("Password: ")

            token = auth.login(username, password)

            if token:

                user = auth.get_user(token)

                print("Username:", user[0])
                print("Role:", user[1])
                print("Centre ID:", user[2])

                try:

                    auth.require_role(token, "admin")

                    print("Admin access granted")

                except PermissionError:

                    print("Admin access denied")

                auth.logout(token)

        elif choice == "3":

            break

        else:

            print("Invalid choice")

    db.conn.close()