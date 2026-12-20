
import time

from app.crypto.key_manager import restore_key_material
from app.auth.password import vault_hash


class Approvals:

    def __init__(self, auth, audit=None):

        self.auth = auth
        self.db = auth.db
        self.audit = audit

        self.required = 2

        # Temporarily store submitted shares
        self.shares = {}

        # Store expected share fingerprints
        self.assigned = {}

    # Calculate a fingerprint of a share
    def fingerprint(self, share):

        index, data = share

        return vault_hash(
            bytes([index]) + data
        ).hex()

    # Administrator creates an examination
    def create_exam(self, token, exam_id):

        self.auth.require_role(token, "admin")

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT exam_id FROM examinations
                WHERE exam_id=?""",
                (exam_id,)
            )

            if exam is not None:
                return False

            self.db.execute(
                """INSERT INTO examinations
                VALUES (?, 0)""",
                (exam_id,)
            ).close()

        return True

    # Register which share belongs to which member
    def assign_shares(self, token, exam_id, assignments):

        self.auth.require_role(token, "admin")

        if exam_id in self.assigned:
            raise ValueError("Shares already assigned")

        if len(assignments) != 3:
            raise ValueError("Three members required")

        indexes = set()
        fingerprints = {}

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT released FROM examinations
                WHERE exam_id=?""",
                (exam_id,)
            )

            if exam is None or exam[0]:
                raise ValueError("Invalid examination")

            for username, share in assignments.items():

                user = self.db.fetchone(
                    "SELECT role FROM users WHERE username=?",
                    (username,)
                )

                if user is None or user[0] != "committee":
                    raise ValueError("Invalid committee member")

                if share[0] not in [1, 2, 3]:
                    raise ValueError("Invalid share index")

                if share[0] in indexes:
                    raise ValueError("Duplicate share")

                indexes.add(share[0])

                fingerprints[username] = self.fingerprint(share)

        self.assigned[exam_id] = fingerprints

    # Committee member submits approval
    def approve(self, token, exam_id, share):

        user = self.auth.require_role(
            token, "committee"
        )

        username = user[0]

        expected = self.assigned.get(
            exam_id, {}
        ).get(username)

        if expected is None:

            self.invalid_approval(
                username,
                exam_id,
                "No assigned share"
            )

            print("No share assigned to this member")
            return False

        if self.fingerprint(share) != expected:

            self.invalid_approval(
                username,
                exam_id,
                "Incorrect share"
            )

            print("Incorrect share")
            return False

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT released FROM examinations
                WHERE exam_id=?"""
                + self.db.for_update,
                (exam_id,)
            )

            if exam is None or exam[0]:
                print("Invalid examination")
                return False

            existing = self.db.fetchone(
                """SELECT username FROM approvals
                WHERE exam_id=? AND username=?""",
                (exam_id, username)
            )

            if existing is not None:
                print("Already approved")
                return False

            self.db.execute(
                """INSERT INTO approvals
                VALUES (?, ?, ?)""",
                (exam_id, username, time.time())
            ).close()

        # Keep submitted share in memory
        if exam_id not in self.shares:
            self.shares[exam_id] = {}

        self.shares[exam_id][username] = share
        if self.audit is not None:

            self.audit.append(
                username,
                "COMMITTEE_APPROVAL",
                {"exam": exam_id}
            )

        print("Approval recorded")

        return True

    # Count committee approvals
    def count_approvals(self, exam_id):

        with self.db.transaction():

            result = self.db.fetchone(
                """SELECT COUNT(*) FROM approvals
                WHERE exam_id=?""",
                (exam_id,)
            )

            return result[0]

    # Check if enough approvals exist
    def is_authorized(self, exam_id):

        count = self.count_approvals(exam_id)

        shares = self.shares.get(exam_id, {})

        if count < self.required:
            return False

        if len(shares) < self.required:
            return False

        return True

    # Reconstruct encryption keys
    def recover_keys(self, token, exam_id):

        self.auth.require_role(token, "admin")

        if not self.is_authorized(exam_id):

            raise PermissionError(
                "Two committee approvals required"
            )

        shares = list(
            self.shares[exam_id].values()
        )

        keys = restore_key_material(shares[:2])

        return keys

    def invalid_approval(self, username, exam_id, reason):

        if self.auth.alerts is not None:

            self.auth.alerts.report_event(
                "INVALID_COMMITTEE_AUTH",
                actor=username,
                details={
                    "exam": exam_id,
                    "reason": reason
                }
            )

# Testing section
if __name__ == "__main__":

    from app.auth.auth import Auth
    from app.auth.database import connect_db
    from app.crypto.key_manager import generate_key_material
    from getpass import getpass

    db = connect_db()

    auth = Auth(db)

    approvals = Approvals(auth)

    admin = None
    member1 = None
    member2 = None

    try:

        # Login as administrator
        print("\nAdministrator login")

        admin_name = input("Admin username: ")

        admin = auth.login(
            admin_name,
            getpass("Password: ")
        )

        if not admin:
            raise SystemExit("Admin login failed")

        auth.require_role(admin, "admin")

        # Login as first committee member
        print("\nFirst committee member login")

        name1 = input("Username: ")

        member1 = auth.login(
            name1,
            getpass("Password: ")
        )

        if not member1:
            raise SystemExit("First member login failed")

        auth.require_role(member1, "committee")

        name1 = auth.get_user(member1)[0]

        # Login as second committee member
        print("\nSecond committee member login")

        name2 = input("Username: ")

        member2 = auth.login(
            name2,
            getpass("Password: ")
        )

        if not member2:
            raise SystemExit("Second member login failed")

        auth.require_role(member2, "committee")

        name2 = auth.get_user(member2)[0]

        # Check that both members are different
        if name1 == name2:
            raise SystemExit("Two different members required")

        # Check that members belong to the assigned committee
        committee = ["member1", "member2", "member3"]

        if name1 not in committee or name2 not in committee:
            raise SystemExit("Member not assigned to committee")

        # Create a test examination
        exam_id = input("\nEnter new exam ID: ")

        if not approvals.create_exam(admin, exam_id):
            raise SystemExit("Exam already exists")

        # Generate encryption keys and three shares
        original = generate_key_material()

        member_shares = {
            "member1": original.shares[0],
            "member2": original.shares[1],
            "member3": original.shares[2]
        }

        # Assign shares to committee members
        approvals.assign_shares(
            admin,
            exam_id,
            member_shares
        )

        # Test without approvals
        print("\nTest 1: No approvals")

        try:
            approvals.recover_keys(admin, exam_id)

        except PermissionError:
            print("Access correctly denied")

        # First member approves
        print("\nTest 2: First approval by", name1)

        approvals.approve(
            member1, exam_id, member_shares[name1]
        )

        print("Approvals:", approvals.count_approvals(exam_id))

        print("Authorized:", approvals.is_authorized(exam_id))

        # Try duplicate approval
        print("\nTest 3: Duplicate approval")

        approvals.approve(
            member1, exam_id, member_shares[name1]
        )

        # Try incorrect share
        print("\nTest 4: Incorrect share")

        approvals.approve(
            member2, exam_id, member_shares[name1]
        )

        # Second member approves
        print("\nTest 5: Second approval by", name2)

        approvals.approve(
            member2, exam_id, member_shares[name2]
        )

        print("Approvals:", approvals.count_approvals(exam_id))

        print("Authorized:", approvals.is_authorized(exam_id))

        # Reconstruct keys
        print("\nTest 6: Key reconstruction")

        recovered = approvals.recover_keys(admin, exam_id)

        if (
            recovered.aes_key == original.aes_key
            and
            recovered.examlock_key == original.examlock_key
        ):

            print("Keys reconstructed successfully")

        else:

            print("Key reconstruction failed")

    except PermissionError as error:

        print(error)

    finally:

        # Remove sessions even if an error occurs
        auth.logout(admin)
        auth.logout(member1)
        auth.logout(member2)

        db.conn.close()
