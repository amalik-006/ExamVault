from getpass import getpass

from app.auth.auth import Auth
from app.auth.database import connect_db
from app.auth.approvals import Approvals
from app.distribution.access import Access


db = connect_db()

try:

    auth = Auth(db)
    approvals = Approvals(auth)

    audit_key = getpass("Audit secret: ").encode()

    if len(audit_key) < 16:
        raise SystemExit("Audit secret too short")

    access = Access(auth, approvals, audit_key)

    username = input("Enter a nonexistent test username: ")

    for i in range(5):

        print("\nLogin attempt:", i + 1)

        auth.login(username, "wrongpassword")

    print("\nMonitoring test completed")

finally:

    db.conn.close()