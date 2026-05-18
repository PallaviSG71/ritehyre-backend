from pymongo import MongoClient
import json

url = "mongodb://localhost:27017/"
client = MongoClient(url)
db = client.get_database("ritehyre_local")
users_db = db.get_collection("users")

print("Checking users collection...")
for user in users_db.find():
    email = user.get('email')
    phone = user.get('phone_no')
    password = user.get('password')
    print(f"User: Email={email} ({type(email).__name__}), Phone={phone} ({type(phone).__name__}), Password={'SET' if password else 'NOT SET'}")

print("\nChecking for users WITHOUT email:")
for user in users_db.find({'email': {'$exists': False}}):
    print(f"Missing Email: Phone={user.get('phone_no')} ({type(user.get('phone_no')).__name__})")
