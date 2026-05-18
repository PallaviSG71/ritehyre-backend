from pymongo import MongoClient
client = MongoClient('mongodb://localhost:27017/')
db = client['ritehyre_local']
collection = db['companies']
user = collection.find_one({'$or': [{'email': 'me@gmail.com'}, {'contact_email': 'me@gmail.com'}]})
if user:
    print(f"FOUND: email={user.get('email')}, contact_email={user.get('contact_email')}, phone={user.get('phone_no')}, password={user.get('password')}")
else:
    print("NOT FOUND")
