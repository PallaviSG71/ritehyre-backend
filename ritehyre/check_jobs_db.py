from pymongo import MongoClient
import json
from bson import ObjectId

class JSONEncoder(json.JSONEncoder):
    def default(self, o):
        if isinstance(o, ObjectId):
            return str(o)
        return json.JSONEncoder.default(self, o)

client = MongoClient("mongodb://localhost:27017/")
db = client.get_database("ritehyre_local")
jobs_db = db.get_collection('jobs')

job = jobs_db.find_one()
print(json.dumps(job, indent=2, cls=JSONEncoder))
