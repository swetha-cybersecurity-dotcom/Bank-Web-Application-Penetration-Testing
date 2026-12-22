
import sqlite3
import hashlib
import os

# Automatically determine the script directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Automatically set database path
DB_PATH = os.path.join(BASE_DIR, "users.db")

# Connect to SQLite database
db = sqlite3.connect(DB_PATH)
c = db.cursor()

c.executescript("""
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE,
  password TEXT,
  name TEXT,
  balance REAL DEFAULT 50000,
  account_no TEXT,
  role TEXT DEFAULT 'user'
);

CREATE TABLE IF NOT EXISTS beneficiaries(
  id INTEGER PRIMARY KEY,
  owner TEXT,
  name TEXT,
  account_no TEXT
);

CREATE TABLE IF NOT EXISTS transactions(
  id INTEGER PRIMARY KEY,
  sender TEXT,
  receiver TEXT,
  amount REAL,
  ts TEXT
);

CREATE TABLE IF NOT EXISTS chat(
  id INTEGER PRIMARY KEY,
  user TEXT,
  msg TEXT,
  reply TEXT
);

CREATE TABLE IF NOT EXISTS cards(
  id INTEGER PRIMARY KEY,
  owner TEXT,
  card_no TEXT,
  blocked INTEGER DEFAULT 0
);
""")

users = [
    ("arjun.menon","Arjun@Demo2026!"),
    ("priya.sharma","Priya@Secure26!"),
    ("rahul.verma","Rahul@BankDemo26!"),
    ("ananya.iyer","Ananya@Demo26#"),
    ("rohit.kapoor","Rohit@Secure26#"),
    ("neha.reddy","Neha@DemoBank26!"),
    ("vikram.nair","Vikram@Secure26!"),
    ("kavya.patel","Kavya@BankDemo26#"),
    ("aditya.rao","Aditya@Secure26!"),
    ("meera.krishnan","Meera@Demo26#"),
    ("sanjay.mehta","Sanjay@BankDemo26!"),
    ("divya.shah","Divya@Secure26#"),
    ("karan.joshi","Karan@DemoBank26!"),
    ("swati.agarwal","Swati@Secure26#"),
    ("manish.gupta","Manish@Demo26!"),
    ("isha.malhotra","Isha@BankDemo26#"),
    ("akash.singh","Akash@Secure26!"),
    ("nisha.kumar","Nisha@DemoBank26#"),
    ("rohan.desai","Rohan@Secure26!"),
    ("tanvi.bose","Tanvi@Demo26#"),
]

for i, (u, p) in enumerate(users, 1):
    c.execute(
        """INSERT OR IGNORE INTO users
        (username,password,name,balance,account_no)
        VALUES(?,?,?,?,?)""",
        (
            u,
            hashlib.md5(p.encode()).hexdigest(),
            u.split(".")[0].title(),
            50000 + i * 1000,
            "RB%07d" % (1000000 + i)
        )
    )

    c.execute(
        "INSERT OR IGNORE INTO cards(owner,card_no) VALUES(?,?)",
        (u, "4532%012d" % i)
    )

c.execute(
    """INSERT OR IGNORE INTO users
    (username,password,name,balance,account_no,role)
    VALUES(?,?,?,?,?,?)""",
    (
        "admin",
        hashlib.md5(b"admin123").hexdigest(),
        "Bank Admin",
        0,
        "RB000",
        "admin"
    )
)

db.commit()
db.close()

print("DB ready: 20 users + admin/admin123")
print(f"Database location: {DB_PATH}")
