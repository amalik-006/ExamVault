from getpass import getpass
from app.integrity.db import connect_mysql

def connect_db():

    password = getpass("Enter MySQL password: ")

    db = connect_mysql(
        host="localhost",
        port=3306,
        user="root",
        password=password,
        database="examvault"
    )

    return db


if __name__ == "__main__":

    db = connect_db()

    print("Database connected successfully")

    tables = db.fetchall("SHOW TABLES")

    for table in tables:
        print(table[0])

    db.conn.close()
    