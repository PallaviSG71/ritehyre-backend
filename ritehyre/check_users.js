var users = db.companies.find({
    "$or": [
        {"email": "me@gmail.com"},
        {"contact_email": "me@gmail.com"}
    ]
}, {password: 1, email: 1, contact_email: 1, phone_no: 1}).toArray();
print(JSON.stringify(users, null, 2));
