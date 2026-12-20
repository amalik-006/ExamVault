
from app.crypto.pipeline import encrypt_exam, decrypt_exam

from app.integrity.alerts import (
    AlertManager,
    HoneytokenRegistry,
    ConsoleSink
)

from app.integrity.audit_log import AuditLog


class Access:

    def __init__(self, auth, approvals, audit_key):

        self.auth = auth
        self.approvals = approvals
        self.db = auth.db

        self.audit = AuditLog(self.db, audit_key)

        self.alerts = AlertManager(
            self.db,
            self.audit,
            sinks=[ConsoleSink()]
        )

        self.honeytokens = HoneytokenRegistry(
            self.db, self.alerts
        )
        self.auth.alerts = self.alerts
        self.auth.audit = self.audit

        self.approvals.audit = self.audit

        self.released_keys = {}

    # Upload examination paper
    def upload_paper(self, token, exam_id,
                     centre_id, paper, keys):

        user = self.auth.require_role(token, "admin")

        aad = (exam_id + ":" + centre_id).encode()

        ciphertext, nonce = encrypt_exam(
            paper,
            keys.aes_key,
            keys.examlock_key,
            aad
        )

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT released FROM examinations
                WHERE exam_id=?""" + self.db.for_update,
                (exam_id,)
            )

            if exam is None or exam[0]:
                return False

            centre = self.db.fetchone(
                """SELECT username FROM users
                WHERE role='centre' AND centre_id=?""",
                (centre_id,)
            )

            if centre is None:
                return False

            existing = self.db.fetchone(
                """SELECT exam_id FROM papers
                WHERE exam_id=? AND centre_id=?""",
                (exam_id, centre_id)
            )

            if existing is not None:
                return False

            self.db.execute(
                """INSERT INTO papers
                (exam_id, centre_id, ciphertext, nonce)
                VALUES (?, ?, ?, ?)""",
                (exam_id, centre_id, ciphertext, nonce)
            ).close()

        self.audit.append(
            user[0],
            "PAPER_UPLOADED",
            {"exam": exam_id, "centre": centre_id}
        )

        print("Paper uploaded successfully")

        return True

    # Release examination after two approvals
    def release_exam(self, token, exam_id):

        user = self.auth.require_role(token, "admin")

        if not self.approvals.is_authorized(exam_id):

            print("Two committee approvals required")

            self.alerts.report_event(
                "INVALID_COMMITTEE_AUTH",
                actor=user[0],
                details={"exam": exam_id}
            )

            return False

        keys = self.approvals.recover_keys(
            token, exam_id
        )

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT released FROM examinations
                WHERE exam_id=?""" + self.db.for_update,
                (exam_id,)
            )

            if exam is None or exam[0]:
                return False

            result = self.db.fetchone(
                "SELECT COUNT(*) FROM papers WHERE exam_id=?",
                (exam_id,)
            )

            if result[0] == 0:
                print("No papers uploaded")
                return False

            self.db.execute(
                """UPDATE examinations SET released=1
                WHERE exam_id=?""",
                (exam_id,)
            ).close()

        self.released_keys[exam_id] = keys

        self.audit.append(
            user[0],
            "EXAM_RELEASED",
            {"exam": exam_id}
        )

        print("Examination released successfully")

        return True

    # Register a decoy resource
    def create_honeytoken(self, token, resource):

        self.auth.require_role(token, "admin")

        if self.honeytokens.is_honeytoken(resource):
            return False

        self.honeytokens.register(
            resource,
            resource,
            "Decoy examination resource"
        )

        print("Honeytoken created")

        return True

    # Download examination paper
    def download_paper(self, token, exam_id,
                       centre_id, ip="local"):

        user = self.auth.get_user(token)

        actor = None

        if user is not None:
            actor = user[0]

        details = {
            "exam": exam_id,
            "centre": centre_id
        }

        # Check for honeytoken access
        if self.honeytokens.touch(
            exam_id, actor=actor, ip=ip
        ):

            print("Resource unavailable")
            return None

        # Check session and role
        if user is None or user[1] != "centre":

            self.alerts.report_event(
                "UNAUTHORIZED_DOWNLOAD",
                actor=actor,
                ip=ip,
                details=details
            )

            print("Access denied")
            return None

        # Check centre ownership
        if user[2] != centre_id:

            self.alerts.report_event(
                "CROSS_CENTRE_ACCESS",
                actor=actor,
                ip=ip,
                details=details
            )

            print("Access denied")
            return None

        with self.db.transaction():

            exam = self.db.fetchone(
                """SELECT released FROM examinations
                WHERE exam_id=?""",
                (exam_id,)
            )

            paper = self.db.fetchone(
                """SELECT ciphertext, nonce FROM papers
                WHERE exam_id=? AND centre_id=?""",
                (exam_id, centre_id)
            )

        # Check release status
        if exam is None or not exam[0]:

            self.alerts.report_event(
                "UNAUTHORIZED_DOWNLOAD",
                actor=actor,
                ip=ip,
                details=details
            )

            print("Examination unavailable")
            return None

        if paper is None:

            print("Paper not found")
            return None

        # Retrieve reconstructed keys
        keys = self.released_keys.get(exam_id)

        if keys is None:

            print("Release keys unavailable")
            return None

        ciphertext = bytes(paper[0])
        nonce = bytes(paper[1])

        aad = (exam_id + ":" + centre_id).encode()

        # Decrypt paper
        try:

            plaintext = decrypt_exam(
                ciphertext,
                keys.aes_key,
                keys.examlock_key,
                nonce,
                aad
            )

        except Exception:

            self.alerts.report_event(
                "INTEGRITY_FAILURE",
                actor=actor,
                ip=ip,
                details=details
            )

            print("Paper verification failed")
            return None

        self.audit.append(
            actor,
            "PAPER_DOWNLOADED",
            details
        )

        print("Download successful")

        return plaintext


# Testing section
if __name__ == "__main__":

    from app.auth.auth import Auth
    from app.auth.approvals import Approvals
    from app.auth.database import connect_db
    from app.crypto.key_manager import generate_key_material
    from getpass import getpass

    db = connect_db()

    auth = Auth(db)
    approvals = Approvals(auth)

    tokens = []

    try:

        # Get valid audit secret
        while True:

            audit_key = getpass(
                "Audit log secret (minimum 16 bytes): "
            ).encode()

            if len(audit_key) >= 16:
                break

            print("Secret is too short. Try again.")

        access = Access(auth, approvals, audit_key)

        # Administrator login
        print("\nAdministrator login")

        admin_name = input("Username: ")

        admin = auth.login(
            admin_name,
            getpass("Password: ")
        )

        tokens.append(admin)

        if not admin:
            raise SystemExit("Administrator login failed")

        auth.require_role(admin, "admin")

        # First committee member login
        print("\nFirst committee member login")

        name1 = input("Username: ")

        member1 = auth.login(
            name1,
            getpass("Password: ")
        )

        tokens.append(member1)

        if not member1:
            raise SystemExit("First member login failed")

        auth.require_role(member1, "committee")

        name1 = auth.get_user(member1)[0]

        # Second committee member login
        print("\nSecond committee member login")

        name2 = input("Username: ")

        member2 = auth.login(
            name2,
            getpass("Password: ")
        )

        tokens.append(member2)

        if not member2:
            raise SystemExit("Second member login failed")

        auth.require_role(member2, "committee")

        name2 = auth.get_user(member2)[0]

        # Ensure two different committee members
        if name1 == name2:
            raise SystemExit("Two different members required")

        committee = ["member1", "member2", "member3"]

        if name1 not in committee or name2 not in committee:
            raise SystemExit("Member not assigned to committee")

        # Examination centre login
        print("\nExamination centre login")

        centre_name = input("Username: ")

        centre = auth.login(
            centre_name,
            getpass("Password: ")
        )

        tokens.append(centre)

        if not centre:
            raise SystemExit("Centre login failed")

        centre_user = auth.require_role(
            centre, "centre"
        )

        # Get centre ID from authenticated account
        centre_id = centre_user[2]

        # Select another centre for testing
        if centre_id == "c1":
            other_centre = "c3"

        elif centre_id == "c3":
            other_centre = "c1"

        else:
            raise SystemExit("Unknown test centre")

        print("Your centre ID:", centre_id)

        # Create examination
        exam_id = input("\nEnter new exam ID: ")

        if not approvals.create_exam(admin, exam_id):
            raise SystemExit("Exam already exists")

        # Generate encryption keys
        original = generate_key_material()

        # Assign shares
        member_shares = {
            "member1": original.shares[0],
            "member2": original.shares[1],
            "member3": original.shares[2]
        }

        approvals.assign_shares(
            admin,
            exam_id,
            member_shares
        )

        # Sample examination papers
        paper1 = b"Question 1: Explain cryptography."

        paper2 = b"Question 1: Explain authentication."

        # Test 1
        print("\nTest 1: Upload papers")

        uploaded1 = access.upload_paper(
            admin, exam_id, "c1", paper1, original
        )

        uploaded2 = access.upload_paper(
            admin, exam_id, "c3", paper2, original
        )

        if not uploaded1 or not uploaded2:
            raise SystemExit("Paper upload failed")

        # Test 2
        print("\nTest 2: Download before release")

        result = access.download_paper(
            centre, exam_id, centre_id
        )

        if result is not None:
            raise SystemExit("Early download test failed")

        # Test 3
        print("\nTest 3: Release without approvals")

        if access.release_exam(admin, exam_id):
            raise SystemExit("Unauthorized release test failed")

        # Test 4
        print("\nTest 4: First approval by", name1)

        if not approvals.approve(
            member1, exam_id, member_shares[name1]
        ):
            raise SystemExit("First approval failed")

        if access.release_exam(admin, exam_id):
            raise SystemExit("Single approval test failed")

        # Test 5
        print("\nTest 5: Second approval by", name2)

        if not approvals.approve(
            member2, exam_id, member_shares[name2]
        ):
            raise SystemExit("Second approval failed")

        if not access.release_exam(admin, exam_id):
            raise SystemExit("Examination release failed")

        # Test 6
        print("\nTest 6: Authorized download")

        downloaded = access.download_paper(
            centre, exam_id, centre_id
        )

        if centre_id == "c1":
            expected_paper = paper1

        else:
            expected_paper = paper2

        if downloaded == expected_paper:

            print("Correct paper received")
            print(downloaded.decode())

        else:

            raise SystemExit("Download test failed")

        # Test 7
        print("\nTest 7: Cross-centre access")

        result = access.download_paper(
            centre, exam_id, other_centre
        )

        if result is not None:
            raise SystemExit("Cross-centre test failed")

        # Test 8
        print("\nTest 8: Incorrect role")

        result = access.download_paper(
            admin, exam_id, centre_id
        )

        if result is not None:
            raise SystemExit("Role restriction test failed")

        # Test 9
        print("\nTest 9: Honeytoken detection")

        resource = "FINAL_EXAM_ANSWERS_" + exam_id

        if not access.create_honeytoken(admin, resource):
            raise SystemExit("Honeytoken creation failed")

        result = access.download_paper(
            centre, resource, centre_id
        )

        if result is not None:
            raise SystemExit("Honeytoken test failed")

        # Test 10
        print("\nTest 10: Audit log verification")

        result = access.audit.verify()

        print(result.summary())

        print("\nAll access-control tests completed")

    except PermissionError as error:

        print(error)

    finally:

        for token in tokens:

            if token:
                auth.logout(token)

        db.conn.close()
