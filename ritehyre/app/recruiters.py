from django.shortcuts import render
from django.http import HttpResponse
from django.http import JsonResponse
from pymongo import MongoClient
import random
from bson import ObjectId
from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from bson.json_util import dumps
import json
import datetime
import time

from .models import Recruiter, Job, Application
from rest_framework.authtoken.models import Token
from drf_yasg.utils import swagger_auto_schema
from . import schemas
from bson.errors import InvalidId
from django.db.models import Q
import json, uuid, datetime
from .password_utils import verify_password, hash_password_if_needed
from django.contrib.auth.hashers import make_password





from rest_framework import status
from django.conf import settings
from rest_framework.permissions import AllowAny

# from datetime import timedelta
from django.core.files import File
from app import views
from django.db.models.functions import Concat
from django.db.models import F, Value, CharField
from .models import Application

# jwt imports below
from rest_framework.views import APIView
from rest_framework.decorators import api_view
from rest_framework.permissions import IsAuthenticated, AllowAny

# REST framework token authentication
from django.contrib.auth.models import User
from django.contrib.auth import authenticate, login
from rest_framework.authtoken.models import Token

#import for generating unique ID for every JD
import uuid


#local import of database url
url = "mongodb://localhost:27017/"

client = MongoClient(url)
db = client.get_database("ritehyre_local")

#package to examine the file type 
import os
from PyPDF2 import PdfReader
from docx import Document
from .models import Recruiter, Job, Application

#package to convert keys to title case
from caseconverter import titlecase

#package to import OpenAI api
from openai import OpenAI
from .models import Recruiter

import re

@api_view(['POST'])
@permission_classes([AllowAny])
def get_otp(request):
    data = request.data
    phone_number = data.get('phone_number')

    if not phone_number:
        return Response({'errmsg': 'Phone number required'}, status=400)

    recruiters_db = db.get_collection('recruiters')
    otp = generate_otp(phone_number)

    user = recruiters_db.find_one({'phone_no': str(phone_number)})
    if user is None:
        recruiters_db.insert_one({
            "phone_no": str(phone_number),
            'sms_otp': str(otp),
            'status': 'phone_no_verification'
        })
    else:
        recruiters_db.update_one(
            {"phone_no": str(phone_number)},
            {"$set": {'sms_otp': str(otp)}}
        )

    print(f"Your OTP is: {otp}")
    return Response({'successmsg': f"OTP sent to {phone_number}", 'otp': otp})

# =============================================================================
# login_otp - Recruiter login with credentials
# Endpoint: POST /verifyrecruiterotp/
# Description: Authenticates recruiter with phone/email and password.
#              Creates Django user if needed, returns JWT token.
# Request: { id: str (phone/email), password: str }
# Response: { successmsg, authtoken } or { alertmsg }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.login_request,
    responses={200: schemas.auth_response, 400: schemas.error_response},
    operation_description="Recruiter login with phone/email and password",
    tags=['Recruiter - Authentication']
)
@api_view(['POST'])
@permission_classes([AllowAny])
def login_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    password = data['password']
    login_id = str(data.get('id', '')).strip()
    recruiters_db = db.get_collection('recruiters')
    
    # Try finding recruiter by phone or email (case-insensitive)
    query = {
        '$or': [
            {'phone_no': login_id},
            {'email': login_id},
            {'email': login_id.lower()}
        ]
    }
    
    # If input is numeric, also try matching as integer phone number
    if login_id.isdigit():
        query['$or'].append({'phone_no': int(login_id)})
        
    user = recruiters_db.find_one(query)
    if user == None:
        return JsonResponse({"errmsg":"User does not exist. Are you sure you registered?"}, status=200)

    user_email = user.get('email')
    user_name = user.get('name', 'Recruiter')
    
    if verify_password(password, user.get('password')):
        # Auto-hash legacy plaintext password for backward compatibility
        hash_password_if_needed(password, user.get('password'), recruiters_db, {'_id': user['_id']})
        
        # Sync with Django User using email as username
        django_username = user_email if user_email else str(login_id)
        try:
            django_user = User.objects.get(email=user_email) if user_email else User.objects.get(username=django_username)
        except User.DoesNotExist:
            try:
                django_user = User.objects.get(username=django_username)
            except User.DoesNotExist:
                django_user = User.objects.create_user(username=django_username, email=user_email or "", password=password)
                django_user.first_name = user_name[:30]
                django_user.save()
        except User.MultipleObjectsReturned:
            django_user = User.objects.filter(email=user_email).first()

        # Sync password
        if not django_user.check_password(password):
            django_user.set_password(password)
            django_user.save()

        token, _ = Token.objects.get_or_create(user=django_user)
        return JsonResponse({
            'successmsg': 'Login successful!', 
            'authtoken': str(token),
            'user_id': django_username,
            'role': user.get('role', 'recruiter'),
            'recruiter_name': user_name
        }, status=200)

    else:
        return JsonResponse({"alertmsg":"Wrong password or email, please try again."}, status=200)



@api_view(['POST'])
@permission_classes([AllowAny])
def verify_sms_otp(request):
    data = request.data
    phone_number = data.get('phone_number') or data.get('phonenumber')
    otp = data.get('otp')


    if not phone_number or not otp:
        return Response({'errmsg': 'Phone number and OTP required'}, status=400)

    recruiters_db = db.get_collection('recruiters')
    user = recruiters_db.find_one({"phone_no": str(phone_number)})

    if not user:
        return Response({'errmsg': 'User not found. Please request OTP first.'}, status=404)

    if user.get('sms_otp') != str(otp):
        return Response({'errmsg': 'Wrong OTP, please try again.'}, status=400)

    recruiters_db.update_one(
        {"phone_no": str(phone_number)},
        {"$set": {'status': 'phone_verified'}}
    )

    return Response({'successmsg': 'OTP Verified!'})


@api_view(['POST'])
@permission_classes([AllowAny])
def email_verify_otp(request):
    data = request.data
    email = data.get('email')
    otp = data.get('otp')

    if not email or not otp:
        return Response({'errmsg': 'Email and OTP required'}, status=400)

    users_db = db.get_collection('recruiters')
    user = users_db.find_one({"email": str(email)})

    if not user:
        return Response({'errmsg': 'User not found'}, status=404)

    if user.get('email_otp') != str(otp):
        return Response({'errmsg': 'Wrong OTP, please try again.'}, status=400)

    
    users_db.update_one({"email": str(email)}, {"$set": {'status': 'email_verified'}})

    return Response({'successmsg': 'Email verified successfully!'})

def generate_otp(seed=None):
    """Generate a 6-digit OTP."""
    return str(random.randint(100000, 999999))
@api_view(['POST'])
@permission_classes([AllowAny])
def email_otp(request):
    data = request.data
    email = data.get('email')
   
    phone_number = data.get('phone_number') or data.get('phonenumber')

    if not email or not phone_number:
        return Response({'errmsg': 'Email and phone number required'}, status=400)

    users_db = db.get_collection('recruiters')
    otp = generate_otp(email)
    print(f"Recruiter Email OTP: {otp}")  

    
    user = users_db.find_one({'phone_no': str(phone_number)})
    if user is None:
        return Response(
            {'errmsg': 'User does not exist. Please register your phone number first.'}, 
            status=404
        )

    
    users_db.update_one(
        {"phone_no": str(phone_number)},
        {"$set": {
            'email': email,
            'email_otp': str(otp),
            'status': 'email_verification'
        }}
    )

    return Response({
        'successmsg': f'Email OTP sent to {email}',
        'otp': otp  
    })

@permission_classes([IsAuthenticated])
@api_view(['POST', 'GET'])
def post_a_job(request):
    jobs_db = db.get_collection('jobs')

    if request.method == 'GET':
        try:
            # Fetch all jobs
            jobs = list(jobs_db.find({}))
            # Use bson.json_util.dumps to handle ObjectId
            return JsonResponse({"jobs": json.loads(dumps(jobs))}, status=200)
        except Exception as e:
            return JsonResponse({"errmsg": str(e)}, status=500)

    elif request.method == 'POST':
        try:
            data = json.loads(request.body.decode("utf-8"))
            user_data = data.get('data', {})
            job_poster_id = user_data.get('id')

            # Use role for all users; fallback to type for legacy company
            user_type = user_data.get('role') or user_data.get('type')

            if not job_poster_id or not user_type:
                return JsonResponse({"errmsg": "User ID or role missing"}, status=400)

            if user_type == 'company':
                user_type = 'company'

            # Select collection based on role
            if user_type == 'recruiter':
                job_poster_db = db.get_collection('recruiters')
            elif user_type == 'company':
                job_poster_db = db.get_collection('companies')
            else:
                return JsonResponse({"errmsg": "Invalid user type"}, status=400)

            # Standardized user lookup for both recruiters and companies
            query = {
                "$or": [
                    {"email": job_poster_id},
                    {"company_email": job_poster_id},
                    {"phone_no": job_poster_id},
                    {"phone_number": job_poster_id}
                ]
            }
            job_poster = job_poster_db.find_one(query)

            if not job_poster:
                return JsonResponse(
                    {"errmsg": f"User {job_poster_id} does not exist in {user_type} records."},
                    status=404
                )

            # Set fields depending on role
            if user_type == 'recruiter':
                poster_name = job_poster.get('name', 'Recruiter')
                poster_email = job_poster.get('company_email', job_poster.get('email', 'Not Specified'))
                admin_id = job_poster.get('admin_id') # Company ID for members
                
                # Fetch company name from recruiter or admin
                company_name = job_poster.get('company_name')
                if (not company_name or company_name == "Not Specified") and admin_id:
                    admin_company = db.get_collection('companies').find_one({"_id": safe_objectid(admin_id)})
                    if admin_company:
                        company_name = admin_company.get('company_name')
                
                company_name = company_name or 'Not Specified'
                if admin_id:
                    admin_id = str(admin_id)
                else:
                    admin_id = None
            else:  # company
                if job_poster.get('role') == 'member':
                    admin_id = str(job_poster.get('admin_id'))
                    poster_name = job_poster.get('name', 'Company Member')
                    # Try to fetch company name from admin
                    admin_company = job_poster_db.find_one({"_id": safe_objectid(admin_id)})
                    company_name = admin_company.get('company_name', 'Not Specified') if admin_company else 'Not Specified'
                else:
                    poster_name = job_poster.get('contact_person') or job_poster.get('name') or 'Company'
                    company_name = job_poster.get('company_name', 'Not Specified')
                    admin_id = str(job_poster['_id'])
                
                poster_email = job_poster.get('company_email') or job_poster.get('email') or job_poster.get('contact_email') or 'Not Specified'

            # Remove unnecessary fields
            user_data.pop('id', None)
            user_data.pop('role', None)
            user_data.pop('type', None)

            # Generate Job ID
            job_id = str(uuid.uuid4())
            user_data['job_id'] = job_id
            user_data['posted_by'] = poster_name
            
            # Normalize title
            job_title = user_data.get('jobtitle') or user_data.get('job_title') or user_data.get('jobdesignation') or "Untitled Role"
            user_data['job_title'] = job_title

            # Convert paragraph fields into list
            list_fields = [
                'keyresponsibilities',
                'requiredexperience',
                'musthaverequirements',
                'goodtohaverequirements',
                'qualifications'
            ]

            for field in list_fields:
                value = user_data.get(field, "")
                if value:
                    if isinstance(value, str):
                        # Split by newline or period
                        items = re.split(r'[\n.]', value)
                        user_data[field] = [item.strip() for item in items if item.strip()]
                    elif not isinstance(value, list):
                        user_data[field] = [str(value)]
                else:
                    user_data[field] = ["Not Specified"]

            # Replace empty string fields
            for key, value in user_data.items():
                if value == "":
                    user_data[key] = "Not Specified"

            # Prepare job document
            job_document = {
                "poster_id": str(job_poster['_id']),
                "poster_name": poster_name,
                "posted_by": poster_name, # Store both for compatibility
                "company_name": user_data.get('companyname', company_name),
                "poster_email": poster_email,
                "admin_id": admin_id,
                "posted_on": datetime.datetime.now().strftime("%d %b %Y"),
                "posted_date": str(datetime.date.today()), # Store both for compatibility
                "created_at": datetime.datetime.now(),
                **user_data
            }

            jobs_db.insert_one(job_document)

            return JsonResponse({"successmsg": "Job posted successfully!", "job_id": job_id}, status=201)

        except Exception as e:
            return JsonResponse({"errmsg": str(e)}, status=500)



@swagger_auto_schema(
    method='post',
    request_body=schemas.get_job_details_request,
    responses={200: schemas.get_job_details_response, 400: schemas.error_response},
    operation_description="Get all job details posted by recruiter or company",
    tags=['Recruiter/Company - Jobs']
)
@permission_classes([IsAuthenticated])
@api_view(['POST'])
def get_job_details(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        recruiter_id = data.get('recruiterid')
        company_id = data.get('companyid')
        user_id = recruiter_id or company_id

        if not user_id:
            return JsonResponse({"errmsg": "User ID missing"}, status=400)

        recruiters_db = db.get_collection('recruiters')
        companies_db = db.get_collection('companies')
        jobs_db = db.get_collection('jobs')

        user_details = None
        user_type = None

        user_query = {
            "$or": [
                {"_id": safe_objectid(user_id)},
                {"email": user_id},
                {"company_email": user_id},
                {"contact_email": user_id},
                {"phone_no": user_id},
                {"phone_number": user_id}
            ]
        }

        # 🔍 Search in both collections
        recruiter_details = recruiters_db.find_one(user_query)
        company_details = companies_db.find_one(user_query)

        if not recruiter_details and not company_details:
            return JsonResponse(
                {"errmsg": "User does not exist. Please register first."},
                status=200
            )

        # 🔹 Build query to find jobs for this specific account
        search_ids = []
        search_emails = []

        def collect_own_info(details, u_type):
            u_oid = str(details['_id'])
            search_ids.append(u_oid)
            try:
                search_ids.append(ObjectId(u_oid))
            except:
                pass
            
            # Emails
            for field in ['email', 'company_email', 'contact_email']:
                if details.get(field):
                    search_emails.append(details.get(field))

        if recruiter_details:
            collect_own_info(recruiter_details, "recruiter")
        if company_details:
            collect_own_info(company_details, "company")
        
        # Get all relevant emails for searching
        search_emails = list(set([e for e in search_emails if e]))

        query = {"$or": [
            {"poster_id": {"$in": search_ids + [str(id) for id in search_ids]}},
            {"posterid": {"$in": search_ids + [str(id) for id in search_ids]}},
            {"poster_email": {"$in": search_emails}},
        ]}

        job_records = list(jobs_db.find(query))

        job_list = []
        for job in job_records:
            jd_found = False
            
            # Check for legacy nested job fields (ending in _jd or _jb)
            for field, value in job.items():
                if (field.endswith('_jd') or field.endswith('_jb')) and isinstance(value, dict):
                    # Determine Job ID for this nested entry
                    nested_job_id = value.get('job_id')
                    if not nested_job_id:
                        parts = field.split('_')
                        if len(parts) > 0:
                            nested_job_id = parts[0]
                            value['job_id'] = nested_job_id
                    
                    # --- APPLICANT COUNT FOR NESTED JOB ---
                    # In aggregated docs, applies are in '{job_id}_applies' in the same document
                    nested_applies = job.get(f"{nested_job_id}_applies", [])
                    nested_count = len(nested_applies) if isinstance(nested_applies, list) else 0

                    # Normalize common field name differences
                    if 'job_title' in value and 'jobdesignation' not in value:
                        value['jobdesignation'] = value['job_title']
                    if 'jobtitle' in value and 'jobdesignation' not in value:
                        value['jobdesignation'] = value['jobtitle']
                    
                    # Inject applicant count
                    value['applicants_count'] = nested_count
                    job_list.append(value)
                    jd_found = True

            # If no legacy _jd field, use the top-level document
            if not jd_found:
                # Convert ObjectId to string
                job['_id'] = str(job['_id'])
                
                # --- APPLICANT COUNT FOR TOP-LEVEL JOB ---
                current_job_id = job.get('job_id')
                applies = job.get('applies', [])
                if current_job_id:
                    applies_field = f'{current_job_id}_applies'
                    if applies_field in job:
                        applies = job[applies_field]
                
                calc_count = len(applies) if isinstance(applies, list) else 0

                # Normalize common field name differences
                if 'job_title' in job and 'jobdesignation' not in job:
                    job['jobdesignation'] = job['job_title']
                if 'jobtitle' in job and 'jobdesignation' not in job:
                    job['jobdesignation'] = job['jobtitle']
                if 'jobtitle' in job and 'job_title' not in job:
                    job['job_title'] = job['jobtitle']
                if 'job_title' in job and 'jobtitle' not in job:
                    job['jobtitle'] = job['job_title']
                
                # Normalize location and salary
                if 'joblocation' in job and 'location' not in job:
                    job['location'] = job['joblocation']
                if 'location' in job and 'joblocation' not in job:
                    job['joblocation'] = job['location']
                
                if 'salary' in job and 'ctc' not in job:
                    job['ctc'] = job['salary']
                if 'ctc' in job and 'salary' not in job:
                    job['salary'] = job['ctc']

                if 'posted_date' in job and 'posted_on' not in job:
                    job['posted_on'] = job['posted_date']

                # Inject applicant count
                job['applicants_count'] = calc_count
                job_list.append(job)

        if not job_list:
            return JsonResponse(
                {"errmsg": "You have not uploaded any jobs yet."},
                status=200
            )

        # Prepare user info (use first available as primary)
        primary_details = company_details or recruiter_details
        user_info = {
            'poster_id': str(primary_details['_id']),
            'poster_name': primary_details.get('name', ''),
            'email': primary_details.get('email', ''),
            'user_type': "company" if company_details else "recruiter"
        }

        return JsonResponse({
            'user_details': user_info,
            'jobs': job_list
        }, status=200)


    except Exception as e:
        print(f"Error in get_job_details: {e}")
        return JsonResponse({"errmsg": str(e)}, status=500)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def recruiter_jobs(request):
    """
    Return all jobs relevant to the recruiter
    """
    try:
        user = request.user
        recruiter = Recruiter.objects.filter(user=user).first()
        if not recruiter:
            return JsonResponse({"errmsg": "Recruiter not found"}, status=404)

        jobs = Job.objects.filter(company=recruiter.company)  # only jobs from their company
        jobs_list = [{"id": j.id, "title": j.title, "status": j.status} for j in jobs]

        return JsonResponse({"all_jobs": jobs_list})

    except Exception as e:
        return JsonResponse({"errmsg": str(e)}, status=500)


def recruiter_applications(request):
    try:
        # Fetch all applications for jobs of the logged-in recruiter
        applications = Application.objects.filter(
            job__recruiter__user_id=request.user.id
        ).select_related('job', 'candidate')  # Efficiently fetch related objects

        # Build a list of dictionaries to return as JSON
        applications_list = []
        for app in applications:
            applications_list.append({
                'id': app.id,
                'status': app.status,
                'job_title': app.job.title,
                'candidate_name': f"{app.candidate.first_name} {app.candidate.last_name}"
            })

        return JsonResponse(applications_list, safe=False, status=200)

    except Exception as e:
        # Log the error if needed
        print(f"Error in recruiter_applications: {e}")
        return JsonResponse({'error': 'Failed to fetch applications'}, status=500)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_all_jobs(request):
    """
    Return jobs posted by the logged-in recruiter only
    """
    try:
        recruiter = Recruiter.objects.get(user=request.user)

        jobs = Job.objects.filter(recruiter=recruiter).values(
            "id",
            "title",
            "location",
            "job_type",
            "experience",
            "salary",
            "created_at",
        )

        return JsonResponse(
            {"all_jobs": list(jobs)},
            status=200
        )

    except Recruiter.DoesNotExist:
        return JsonResponse(
            {"errmsg": "Recruiter profile not found"},
            status=404
        )

    except Exception as e:
        return JsonResponse(
            {"errmsg": "Something went wrong", "details": str(e)},
            status=500
        )
    
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def all_recruiters(request):
    """
    Return a list of all recruiters with their details.
    """
    try:
        recruiters = Recruiter.objects.all()
        data = []

        for r in recruiters:
            data.append({
                "id": r.id,
                "name": r.name,
                "email": r.email,
                "phonenumber": r.phonenumber,
                "companyname": r.company.name if r.company else "",
                "city": r.city,
            })

        return JsonResponse(data, safe=False)

    except Exception as e:
        return JsonResponse({"errmsg": str(e)}, status=500)

@permission_classes([IsAuthenticated])
@api_view(['POST','GET'])
def search_candidates(request):
    data = json.loads(request.body.decode("utf-8"))
    skill = data['skills']
    all_candidates = []

    users_db = db.get_collection('users')
    users = users_db.find({'keyskills':{'$exists':True}})

    for user in users:
        
        keyskillset = list(user['keyskills'].split(','))
        if skill in keyskillset:
            res = {
                'name': user['name'],
                'age': user['age'],
                'occupation': user['occupation'],
                'email': user['email'],
                'gender': user['gender'],
                'keyskills': list(keyskillset)

            }
            all_candidates.append(res)
        else:
            res = {'alertmsg':"The skill you're looking for doesn't exist."}

    return Response(all_candidates)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_applicant_details(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        job_id = data.get("jobid")

        if not job_id:
            return Response(
                {"errmsg": "jobid is required"},
                status=400
            )

        jobs_db = db.get_collection("jobs")
        users_db = db.get_collection("users")

        job_key = f"{job_id}_jd"
        applies_key = f"{job_id}_applies"

        # 🔍 Try finding in legacy nested structure or new top-level structure
        job = jobs_db.find_one({
            "$or": [
                {f"{job_key}.job_id": job_id},
                {"job_id": job_id}
            ]
        })

        if not job:
            return Response(
                {"errmsg": "Job not found"},
                status=404
            )

        # If it's a legacy job, the applications are under applies_key.
        # If it's a new job, they might be under 'applies' or the same applies_key.
        applications = job.get(applies_key, job.get('applies', []))

        if not applications:
            return Response(
                {"alertmsg": "No applicants yet"},
                status=200
            )

        applicants = []

        for app in applications:
            candidate = users_db.find_one(
                {"_id": ObjectId(app["candidateid"])},
                {"password": 0}
            )

            if candidate:
                applicants.append({
                    "candidate_id": str(candidate.get("_id")),  # <-- added
                    "application_id": app.get("application_id"),
                    "status": app.get("status"),
                    "applied_time": app.get("applied_time"),
                    "name": candidate.get("name", ""),
                    "gender": candidate.get("gender", ""),
                    "age": candidate.get("age", ""),
                    "email": candidate.get("email", ""),
                    "phone": candidate.get("phone_no", ""),
                })

        return Response(
            {"applicants": applicants},
            status=200
        )

    except Exception as e:
        print("GET APPLICANT DETAILS ERROR:", e)
        return Response(
            {"errmsg": "Internal server error"},
            status=500
        )
def safe_objectid(value):
    """Return ObjectId if valid, else None"""
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        return None

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def send_offer(request):
    try:
        recruiter_id = request.data.get("recruiter_id")
        recruiter_type = request.data.get("recruiter_type")

        # 🔥 FIX 1 — fallback if recruiter_type is missing
        if not recruiter_type:
            recruiter_type = "recruiter"

        recruiter_type = recruiter_type.lower()

        if recruiter_type not in ["recruiter", "company"]:
            return Response(
                {"errmsg": "Invalid recruiter type"},
                status=400
            )

        jobdata = request.data.get("jobdata")
        candidatedata = request.data.get("candidatedata")

        if not recruiter_id or not jobdata or not candidatedata:
            return Response(
                {"errmsg": "Missing required fields"},
                status=400
            )

        offers_collection = db.get_collection("job_offers")
        
        # Look up recruiter/company name to fill 'posted_by'
        posted_by = "Recruiter"
        if recruiter_type == "recruiter":
            rec_db = db.get_collection('recruiters')
            rec_user = rec_db.find_one({'$or': [{'phone_no': recruiter_id}, {'email': recruiter_id}, {'company_email': recruiter_id}]})
            if rec_user:
                posted_by = rec_user.get('name') or rec_user.get('recruiter_name') or "Recruiter"
        else:
            comp_db = db.get_collection('companies')
            comp_user = comp_db.find_one({'$or': [{'phone_no': recruiter_id}, {'email': recruiter_id}, {'company_email': recruiter_id}]})
            if comp_user:
                posted_by = comp_user.get('company_name') or comp_user.get('contact_person') or "Company"

        offer_document = {
            "recruiter_id": recruiter_id,
            "recruiter_type": recruiter_type,
            "candidate_id": candidatedata.get("candidate_id") or candidatedata.get("id") or candidatedata.get("phone"),
            "job_id": jobdata.get("job_id"),
            "company_name": jobdata.get("company_name") or jobdata.get("companyname"),
            "role": jobdata.get("job_title") or jobdata.get("jobdesignation") or jobdata.get("jobtitle") or jobdata.get("role"),
            "salary": jobdata.get("ctc") or jobdata.get("salary"),
            "location": jobdata.get("joblocation") or jobdata.get("location"),
            "posted_by": posted_by,
            "status": "pending",
            "offered_time": datetime.datetime.now()
        }

        offers_collection.insert_one(offer_document)

        return Response({
            "successmsg": "Offer sent successfully"
        })

    except Exception as e:
        print("SEND OFFER ERROR:", str(e))
        return Response({"errmsg": str(e)}
        , status=500)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_offer_details(request):
    data = json.loads(request.body.decode("utf-8"))
    users_db = db.get_collection('users')
    offers_db = db.get_collection('offers')
    job_offers_db = db.get_collection('job_offers')
    jobs_collection = db.get_collection('jobs')
    
    email = data.get('email')
    name = data.get('name')

    # Find user by email or name
    user = None
    if email:
        user = users_db.find_one({'email': email})
    if not user and name:
        user = users_db.find_one({'legal_name': name}) or users_db.find_one({'name': name})
    
    if user is None:
        return JsonResponse({'errmsg':"Candidate not found. Please check the name and email."}, status=400)
    
    candidate_oid = str(user['_id'])
    all_offers = []

    # 1. 🔍 From 'offers' collection
    legacy_doc = offers_db.find_one({'candidate_id': candidate_oid})
    if legacy_doc:
        for single_offer in legacy_doc.get('offers', []):
            job_id = single_offer.get('job_id')
            if not job_id: continue

            # Robust job lookup
            job_key = f'{job_id}_jd'
            job = jobs_collection.find_one({"$or": [{f"{job_key}.job_id": job_id}, {"job_id": job_id}]})
            
            if job:
                job_data = job.get(job_key, job) if (job_key in job) else job
                all_offers.append({
                    'title': job_data.get('job_title') or job_data.get('jobdesignation') or job_data.get('jobtitle') or 'N/A',
                    'companyname': job_data.get('company_name') or job_data.get('companyname') or 'N/A',
                    'salary': job_data.get('ctc') or job_data.get('salary') or 'N/A',
                    'experience': job_data.get('overall_experience') or job_data.get('experience') or 'N/A',
                    'jobtype': job_data.get('work_mode') or job_data.get('job_type') or 'N/A',
                    'keyskills': ", ".join(job_data.get('must_have_requirements', [])) if isinstance(job_data.get('must_have_requirements'), list) else 'N/A',
                    'status': single_offer.get('status', 'pending'),
                    'job_id': job_id
                })

    # 2. 🔍 From 'job_offers' collection
    job_offers_cursor = job_offers_db.find({
        "$or": [
            {"candidate_id": candidate_oid},
            {"candidate_id": user.get('email')},
            {"candidate_id": user.get('phone_no')}
        ]
    })
    for jo in job_offers_cursor:
        # Avoid duplicates
        if any(o.get('job_id') == jo.get('job_id') for o in all_offers if jo.get('job_id')):
            continue

        all_offers.append({
            'title': jo.get('role') or jo.get('job_title') or 'N/A',
            'companyname': jo.get('company_name') or 'N/A',
            'salary': jo.get('salary') or 'N/A',
            'experience': jo.get('experience', 'N/A'),
            'jobtype': jo.get('job_type', 'N/A'),
            'keyskills': jo.get('keyskills', 'N/A'),
            'status': jo.get('status', 'pending'),
            'job_id': jo.get('job_id', str(jo['_id']))
        })

    if not all_offers:
        return JsonResponse({'successmsg': 'User does not have any existing offers.'}, status=200)

    return Response(all_offers, status=200)

# =============================================================================
# add_a_member - Add team member under admin
# Endpoint: POST /addamember/
# Description: Creates new user with 'member' role linked to admin.
#              Creates Django user, prevents duplicate members.
# Request: { data: { type, name, email, phonenumber, ... }, adminDetails: { id } }
# Response: { successmsg }
# =============================================================================
@permission_classes([IsAuthenticated])
@api_view(['POST'])
def add_a_member(request):
    data = json.loads(request.body.decode("utf-8"))
    client_type = data['data'].pop('type')
    admin_data = data['adminDetails']
    data = data['data']
    all_members = []

    if client_type == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif client_type == 'company':
        client_db = db.get_collection('companies')


    client = client_db.find_one({'$or': [{'phone_no': admin_data['id']}, {'email': admin_data['id']}, {'company_email': admin_data['id']}]})
    if client == None:
        return JsonResponse({"errmsg":"User does not exist. Are you sure you registered?"}, status=404)

    # Determine if admin was found by phone or email for later updates
    is_phone = client.get('phone_no') == admin_data['id']
    admin_primary_key = 'phone_no' if is_phone else 'company_email'

    # Handle Django User (Auth) setup
    email = data.get('email')
    password = data.get('password')
    # Use email as unique username (names can clash)
    username = email if email else data.get('phonenumber')

    if not username:
        return JsonResponse({"errmsg": "Email or phone number is required."}, status=400)

    try:
        # Check if user already exists
        django_user = User.objects.filter(Q(email=email) | Q(username=username)).first()
        if not django_user:
            django_user = User.objects.create_user(username=username, email=email, password=password)
            django_user.first_name = data.get('name', '')
            django_user.last_name = data.get('name', '')
            django_user.save()
        else:
            if password:
                django_user.set_password(password)
                django_user.save()
        
        token, _ = Token.objects.get_or_create(user=django_user)
    except Exception as e:
        return JsonResponse({"errmsg": f"Authentication setup failed: {str(e)}"}, status=500)

    # Prepare logic for separate document (member login)
    hashed_password = make_password(password)
    member_doc = {
        'phone_no': data.get('phonenumber'),
        'name': data.get('name'),
        'email': data.get('email'),
        'gender': data.get('gender'),
        'password': hashed_password,
        'job_designation': data.get('role'),
        'role': 'member',
        'admin_id': client['_id'],
        'status': 'active'
    }

    # Insert or update separate document
    existing_in_db = client_db.find_one({'$or': [{'email': email}, {'phone_no': data.get('phonenumber')}]})
    if existing_in_db:
        client_db.update_one({'_id': existing_in_db['_id']}, {'$set': member_doc})
        member_oid = str(existing_in_db['_id'])
    else:
        new_user = client_db.insert_one(member_doc)
        member_oid = str(new_user.inserted_id)

    # Maintain admin's member list
    all_members = list(client.get('members', []))
    
    # Check for duplicates in list
    already_in_list = False
    for m in all_members:
        if m.get('member_email') == email:
            already_in_list = True
            break
            
    if not already_in_list:
        if admin_data['id'] == data.get('phonenumber') or admin_data['id'] == data.get('email'):
            return JsonResponse({'alertmsg': 'You cannot add yourself!'}, status=400)
            
        all_members.append({
            'member_id': member_oid,
            'member_email': email
        })

    # Update admin record
    client_db.update_one({admin_primary_key: admin_data['id']}, {'$set': {'members': all_members}})
    
    res = {'successmsg': 'Member added successfully! The user can login to access their profile.'}
    return JsonResponse(res, status=200)


@api_view(['POST'])
def recruiter_registration(request):
    try:
        # ✅ Load JSON safely
        data = json.loads(request.body.decode("utf-8"))

        recruiter_email = data.get('recruiteremail')
        password = data.get('password')

        # ✅ Validate required fields
        if not recruiter_email or not password:
            return JsonResponse(
                {'errmsg': 'Email and Password are required'},
                status=400
            )

        username = recruiter_email   # Now safe ✅

        recruiters_db = db.get_collection('recruiters')

        recruiter = recruiters_db.find_one({'email': recruiter_email})

        if recruiter is None:
            return JsonResponse(
                {'errmsg': 'User does not exist. Please register first.'},
                status=404
            )

        # ✅ Update recruiter details
        recruiter_details = {
            'name': username,
            'age': data.get('age'),
            'gender': data.get('gender'),
            'job_designation': data.get('jobdesignation'),
            'company_name': data.get('companyname'),
            'field': data.get('field'),
            'company_address': data.get('address'),
            'city': data.get('city'),
            'state': data.get('state'),
            'zip_code': data.get('zip'),
            'pan_number': data.get('pan_number'),
            'gst_number': data.get('gst_number'),
            'director_identification_number': data.get('director_identification_number'),
            'corporate_identification_number': data.get('corporate_identification_number'),
            'password': password,
            'role': 'admin',
            'status': 'recruiter_registration'
        }

        recruiters_db.update_one(
            {'email': recruiter_email},
            {'$set': recruiter_details}
        )

        # ✅ Django Authentication
        user = authenticate(request, username=username, password=password)

        if user is None:
            django_user = User.objects.create_user(
                username=username,
                email=recruiter_email,
                password=password
            )

            token, _ = Token.objects.get_or_create(user=django_user)

            return Response(
                {'authtoken': str(token), 'successmsg': 'User created successfully!'},
                status=200
            )
        else:
            token, _ = Token.objects.get_or_create(user=user)

            return Response(
                {'authtoken': str(token), 'successmsg': 'User updated successfully!'},
                status=200
            )

    except Exception as e:
        print("ERROR:", str(e))
        return JsonResponse({'errmsg': str(e)}, status=500)





# @permission_classes([IsAuthenticated])
# @api_view(['POST','GET'])
# def view_candidate_profile(request):
#     data = json.loads(request.body.decode("utf-8"))
#     candidate_data = data['candidatedata']
#     users_db = db.get_collection('users')
#     candidate = users_db.find_one({'email': candidate_data['email']},{'_id':0})
#     if candidate == None:
#         return JsonResponse({'errmsg':'User does not exist. Please recheck the email and try again later.'})
#     candidate_details = {
#         "name" : candidate['name'],
#         "email": candidate['email'],
#         "age": candidate['age'],
#         "gender": candidate['gender'],
#         "occupation": candidate['occupation']
#     }

#     return JsonResponse({'data':candidate_details, 'successmsg': 'Details retrieved successfully!'})


@permission_classes([IsAuthenticated])
@api_view(['POST'])
def jd_upload(request):
    if 'selectedfile' not in request.FILES:
        return JsonResponse({"errmsg": "No file found in request"}, status=400)

    api_key = os.getenv("PERPLEXITY_API_KEY")
    file_obj = request.FILES['selectedfile']
    filename = file_obj.name
    file_extension = os.path.splitext(filename)[1].lower()

    try:
        if file_extension == '.txt':
            content = file_obj.read().decode('utf-8')

        elif file_extension == '.pdf':
            jd_reader = PdfReader(file_obj)
            content = ''
            for page in jd_reader.pages:
                text = page.extract_text()
                if text:
                    content += text + '\n'

        elif file_extension == '.docx':
            jd_file = Document(file_obj)
            content = '\n'.join([p.text for p in jd_file.paragraphs])

        else:
            return JsonResponse({
                'errmsg': "Unsupported file type",
                'supported_types': "Supported types: .txt, .pdf, .docx"
            }, status=400)

        # Prepare AI prompt
        jd_extraction_prompt = f"""I want the response in JSON object. I'm attaching the file containing JD. Format:
{{
job_title: str,
company_name: str,
ctc: string,
work_mode: string,
notice_period: str,
timings: str,
location: str,
gender: str,
age_limit: str,
about_the_role: str,
key_responsibilities: [responsibility1, responsibility2, …],
required_experience:[experience1, experience2, …],
overall_experience: str,
must_have_requirements: [requirement1, requirement2, …],
good_to_have_requirements: [requirement1, requirement2, …],
qualifications: [qualification1, qualification2, …]
}} 
Replace null with 'Not Specified'. File content: {content}"""

        messages = [
            {"role": "system", "content": "You are an AI assistant. Output must be JSON."},
            {"role": "user", "content": jd_extraction_prompt},
        ]

        client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")
        response = client.chat.completions.create(
            model="sonar-pro",
            messages=messages
        )

        extracted_data = response.choices[0].message.content

        # Try parsing JSON
        try:
            extracted_data = json.loads(extracted_data)
        except json.JSONDecodeError:
            # Try extracting first {...} block
            start_index = extracted_data.find('{')
            end_index = extracted_data.rfind('}') + 1
            if start_index != -1 and end_index != 0:
                dict_string = extracted_data[start_index:end_index]
                try:
                    extracted_data = json.loads(dict_string)
                except json.JSONDecodeError:
                    return JsonResponse({"alertmsg": "Error decoding AI output. Try uploading the document again."}, status=400)
            else:
                return JsonResponse({"alertmsg": "Unable to parse document. Please try again."}, status=400)

        # Identify fields with null/empty values
        fields_with_null_values = views.get_null_fields(extracted_data, event='whole', file='jd')

        return JsonResponse({
            'successmsg': 'JD extracted successfully!',
            'data': extracted_data,
            'nullfields': fields_with_null_values
        }, status=200)

    except Exception as e:
        print("JD UPLOAD ERROR:", str(e))
        return JsonResponse({"errmsg": str(e)}, status=500)


def convert_keys_recursive(item):
    excluded_key = "posted_by"
    if isinstance(item, dict):
        new_dict = {}
        for key, value in item.items():
            converted_key = titlecase(key)
            
            if key.strip().lower() == excluded_key.lower():
                new_dict[converted_key] = value
            else:
                new_dict[converted_key] = convert_keys_recursive(value)
                
        return new_dict
    
    elif isinstance(item, list):
        if any(isinstance(element, str) and "@" in element and ".com" in element for element in item):
            return item
        else:
            return [convert_keys_recursive(element) for element in item]
            
    elif isinstance(item, str):
        if "@" in item and ".com" in item:
            return item
        else:
            return titlecase(item)
            
    else:
        return item

def case_converter_function(data):
    converted_data = convert_keys_recursive(data)
    return converted_data

@permission_classes([IsAuthenticated])
@api_view(['POST','GET'])
def change_application_status(request):
 
    data = json.loads(request.body.decode("utf-8"))
    print(data)
    
    return Response('')


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def record_user_history(request):
    try:
        data = request.data  
        user_type = data.get('type')
        user_id = data.get('id')
        event = data.get('event')
        pathname = data.get('pathname')

        if not all([user_type, user_id, event, pathname]):
            return JsonResponse(
                {'error': 'Missing required fields'},
                status=400
            )

        collection_map = {
            'candidate': 'users',
            'recruiter': 'recruiters',
            'company': 'companies'
        }

        collection_name = collection_map.get(user_type)
        if not collection_name:
            return JsonResponse({'error': 'Invalid user type'}, status=400)

        client_db = db.get_collection(collection_name)

        client = client_db.find_one({
            '$or': [{'phone_no': user_id}, {'email': user_id}]
        })

        if not client:
            return JsonResponse({'error': 'User does not exist'}, status=404)

        user_history = client.get('user_history', [])

        if event == 'login':
            user_history.append(pathname)
        elif event == 'logout':
            user_history = []

        client_db.update_one(
            {'_id': client['_id']},
            {'$set': {'user_history': user_history}}
        )

        return JsonResponse({'msg': 'User history saved'}, status=200)

    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def recruiter_profile(request):
    """
    Fetch recruiter profile using the user_id stored in frontend session (from login)
    """
    recruiters_db = db.get_collection('recruiters')

    try:
        data = json.loads(request.body.decode("utf-8"))
    except:
        return JsonResponse({"errmsg": "Invalid JSON"}, status=400)

    recruiter_id = data.get("recruiterid")  # must match frontend
    print(f"DEBUG: Fetching profile for recruiter_id: {recruiter_id}")
    if not recruiter_id:
        return JsonResponse({"errmsg": "Recruiter ID required"}, status=400)

    # Robust lookup
    def find_rec_robustly(identifier):
        if not identifier: return None
        return recruiters_db.find_one({
            "$or": [
                {"email": identifier},
                {"email": str(identifier).lower()},
                {"phone_no": identifier},
                {"phone_no": str(identifier)},
                {"company_email": identifier}
            ]
        })

    # Search by _id (ObjectId) first
    try:
        recruiter = recruiters_db.find_one({"_id": ObjectId(recruiter_id)})
    except:
        recruiter = None

    # Fallback: search by email/phone/identifier
    if not recruiter:
        recruiter = find_rec_robustly(recruiter_id)

    # Fallback: search by authenticated user if recruiter_id failed
    if not recruiter:
        auth_id = getattr(request.user, "email", None) or request.user.username
        recruiter = find_rec_robustly(auth_id)
        
    # Fallback: search by Django profile
    if not recruiter:
        try:
            from .models import Recruiter
            profile = Recruiter.objects.filter(user=request.user).first()
            if profile and profile.phonenumber:
                recruiter = find_rec_robustly(profile.phonenumber)
        except:
            pass

    if not recruiter:
        print(f"DEBUG: Recruiter NOT found for ID: {recruiter_id}")
        return JsonResponse({"errmsg": "Recruiter not found"}, status=404)

    print(f"DEBUG: Recruiter found: {recruiter.get('name')}")

    # Return ALL fields needed by the frontend
    return JsonResponse({
        "name": recruiter.get("name", ""),
        "gender": recruiter.get("gender", ""),
        "email": recruiter.get("email", ""),
        "phone_no": recruiter.get("phone_no", ""),
        "company_name": recruiter.get("company_name", ""),
        "company_type": recruiter.get("company_type", ""),
        "company_address": recruiter.get("company_address", ""),
        "job_designation": recruiter.get("job_designation", ""),
        "address": recruiter.get("address", ""),
        "city": recruiter.get("city", ""),
        "state": recruiter.get("state", ""),
        "zip_code": recruiter.get("zip_code", ""),
        "image": recruiter.get("image", ""),
    }, status=200)



@api_view(['POST'])
@permission_classes([IsAuthenticated])
def recruiter_profile_update(request):
    recruiters_db = db.get_collection('recruiters')

    data = json.loads(request.body.decode("utf-8"))
    recruiter_id = data.get("recruiterid")
    if not recruiter_id:
        return JsonResponse({"errmsg": "Recruiter ID required"}, status=400)

    # Robust lookup
    def find_rec_robustly(identifier):
        if not identifier: return None
        return recruiters_db.find_one({
            "$or": [
                {"email": identifier},
                {"email": str(identifier).lower()},
                {"phone_no": identifier},
                {"phone_no": str(identifier)},
                {"company_email": identifier}
            ]
        })

    # Search by _id (ObjectId) first
    try:
        recruiter = recruiters_db.find_one({"_id": ObjectId(recruiter_id)})
    except:
        recruiter = None

    # Fallback: search by email/phone/identifier
    if not recruiter:
        recruiter = find_rec_robustly(recruiter_id)

    # Fallback: search by authenticated user if recruiter_id failed
    if not recruiter:
        auth_id = getattr(request.user, "email", None) or request.user.username
        recruiter = find_rec_robustly(auth_id)
        
    # Fallback: search by Django profile
    if not recruiter:
        try:
            from .models import Recruiter
            profile = Recruiter.objects.filter(user=request.user).first()
            if profile and profile.phonenumber:
                recruiter = find_rec_robustly(profile.phonenumber)
        except:
            pass

    if not recruiter:
        return JsonResponse({"errmsg": "Recruiter not found"}, status=404)

    update_fields = {
        k: v for k, v in data.items()
        if k in [
            "name", "gender", "company_name", "company_type",
            "company_address", "job_designation",
            "phone_no", "address", "city", "state", "zip_code"
        ] and v
    }

    recruiters_db.update_one(
        {"_id": recruiter["_id"]},
        {"$set": update_fields}
    )

    return JsonResponse({"success": True}, status=200)



# =============================================================================
# get_all_members - Get team members under admin
# Endpoint: POST /getmembersofcompany/
# Description: Returns all users with 'member' role linked to admin.
# Request: { type, id }
# Response: { successmsg, all_members: [...] }
# =============================================================================
@api_view(['POST'])
def get_all_members(request):
    data = json.loads(request.body.decode("utf-8"))
    
    members = []
    client_type = data.get('type', '').lower()
    
    if client_type == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif client_type == 'company':
        client_db = db.get_collection('companies')
    elif client_type == 'admin' or not client_type:
        # If type is 'admin' or missing, we need to locate the admin in either collection
        recruiters_db = db.get_collection('recruiters')
        companies_db = db.get_collection('companies')
        
        client = recruiters_db.find_one({'$or': [{'phone_no': data.get('id')}, {'email': data.get('id')}, {'company_email': data.get('id')}]})
        if client:
            client_db = recruiters_db
        else:
            client = companies_db.find_one({'$or': [{'phone_no': data.get('id')}, {'email': data.get('id')}, {'company_email': data.get('id')}]})
            if client:
                client_db = companies_db
            else:
                return JsonResponse({'errmsg': 'Admin user not found. Please login again.'}, status=404)
    else: 
        return JsonResponse({'errmsg': 'Please provide the client type (recruiter or company).'}, status=400)
    
    # If client was already found during 'admin' fallback, skip direct lookup
    if 'client' not in locals() or client is None:
        client = client_db.find_one({'$or': [{'phone_no': data.get('id')}, {'email': data.get('id')}, {'company_email': data.get('id')}]})
        if client == None:
            return JsonResponse({'errmsg': 'User not found. Are you sure you are an admin?'}, status=404)
    
    # Retrieve members through two methods to ensure 100% data coverage (legacy and new)
    members_list = []
    member_ids_seen = set()

    # Method 1: Direct admin_id reference (Primary method)
    # Support both ObjectId and string representations for admin_id
    from bson import ObjectId
    admin_oid = client.get('_id')
    
    direct_members = client_db.find({
        'role': 'member',
        '$or': [
            {'admin_id': admin_oid},
            {'admin_id': str(admin_oid)}
        ]
    })

    for member in direct_members:
        m_id = str(member['_id'])
        if m_id not in member_ids_seen:
            # Deep string conversion for ObjectIds
            for k, v in member.items():
                from bson import ObjectId
                if isinstance(v, ObjectId):
                    member[k] = str(v)
            member['_id'] = m_id
            members_list.append(member)
            member_ids_seen.add(m_id)

    # Method 2: Members listed in admin's array (Fallback for older or specifically listed members)
    admin_members_array = client.get('members', [])
    if isinstance(admin_members_array, list):
        from bson import ObjectId
        ids_to_fetch = []
        for m_item in admin_members_array:
            if isinstance(m_item, dict) and m_item.get('member_id'):
                m_id = str(m_item['member_id'])
                if m_id not in member_ids_seen:
                    try:
                        ids_to_fetch.append(ObjectId(m_id))
                    except:
                        pass # Invalid ID format
        
        if ids_to_fetch:
            array_members = client_db.find({'_id': {'$in': ids_to_fetch}})
            for member in array_members:
                m_id = str(member['_id'])
                if m_id not in member_ids_seen:
                    # Deep string conversion for ObjectIds
                    for k, v in member.items():
                        if isinstance(v, ObjectId):
                            member[k] = str(v)
                    member['_id'] = m_id
                    members_list.append(member)
                    member_ids_seen.add(m_id)

    return JsonResponse({
        'all_members': members_list,
        'successmsg': 'All team members fetched successfully.'
    }, status=200, safe=False)

@api_view(['POST'])
def check_documents_status(request):
    data = json.loads(request.body.decode("utf-8"))

    # Determine collection
    client_type = data.get('type')
    if client_type == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif client_type == 'company':
        client_db = db.get_collection('companies')
    else:
        return JsonResponse({'errmsg': 'Invalid client type.'}, status=400)

    # Lookup by phone or email
    id_value = data.get('id')
    if not id_value:
        return JsonResponse({'errmsg': 'ID is required.'}, status=400)

    client = client_db.find_one({'phone_no': id_value}) or client_db.find_one({'email': id_value})
    if not client:
        return JsonResponse({'errmsg': 'User not found. You have to register first.'}, status=400)

    # Relaxed role check - allow if it's the user themselves or if they are an admin
    # This is important because company accounts might not have a 'role' field yet.
    # client_role = client.get('role')
    # if client_role != 'admin':
    #     return JsonResponse({'errmsg': 'Documents only available for admin.'}, status=403)

    # Prepare documents - handle both string and dictionary formats
    raw_documents = {
        'pan': client.get('pan_number', ''),
        'gst': client.get('gst_number', ''),
        'din': client.get('director_identification_number', ''),
        'cin': client.get('corporate_identification_number', '')
    }

    verified_documents = []
    unverified_or_invalid_documents = []

    for doc_key, doc_value in raw_documents.items():
        if isinstance(doc_value, dict):
            number = doc_value.get('number', '')
            verified = doc_value.get('verified', False)
        else:
            number = str(doc_value) if doc_value else ''
            verified = False

        masked_number = number[:3] + '*' * (len(number)-4) + number[-1] if len(number) > 4 else number

        doc_info = {'document': doc_key, 'number': masked_number, 'status': 'Verified' if verified else 'Not Verified'}

        if verified:
            verified_documents.append(doc_info)
        else:
            unverified_or_invalid_documents.append(doc_info)

    return JsonResponse({
        'successmsg': 'Documents status retrieved successfully.',
        'verified_documents': verified_documents,
        'unverified_or_invalid_documents': unverified_or_invalid_documents
    }, status=200)



@api_view(['POST'])
@permission_classes([IsAuthenticated])
def remove_member(request):
    """
    Remove a recruiter/member by ID
    """
    try:
        data = json.loads(request.body.decode("utf-8"))
    except Exception:
        return JsonResponse({'errmsg': 'Invalid request data.'}, status=400)

    member_id = data.get('member_id')
    if not member_id:
        return JsonResponse({'errmsg': 'Member ID is required.'}, status=400)

    try:
        obj_id = ObjectId(member_id)
    except Exception:
        return JsonResponse({'errmsg': 'Invalid member ID.'}, status=400)

    recruiters_db = db.get_collection('recruiters')
    companies_db = db.get_collection('companies')

    # Find the member
    member = recruiters_db.find_one({'_id': obj_id})
    collection_to_delete_from = recruiters_db

    if not member:
        member = companies_db.find_one({'_id': obj_id})
        collection_to_delete_from = companies_db
        
    if not member:
        return JsonResponse({'errmsg': 'Member not found.'}, status=404)

    # Delete the member
    result = collection_to_delete_from.delete_one({'_id': obj_id})
    if result.deleted_count == 1:
        return JsonResponse({'successmsg': 'Member removed successfully.'}, status=200)
    else:
        return JsonResponse({'errmsg': 'Failed to remove member.'}, status=500)

@api_view(['POST'])
def edit_recruiter_profile(request):
    data = json.loads(request.body.decode("utf-8"))
    recruiters_db = db.get_collection('recruiters')

    if 'id' not in data:
        return JsonResponse({'errmsg': 'Please login and try again after sometime.'}, status=401)

    user = recruiters_db.find_one({'phone_no': data['id']}) or \
           recruiters_db.find_one({'email': data['id']})

    if not user:
        return JsonResponse({'errmsg': 'User not found.'}, status=404)

    edited_list = user.get('edited', [])
    field_found = False

    for item in edited_list:
        if item['edited_field'] == data['field']:
            field_found = True
            edited_date = datetime.datetime.strptime(item['edited_time'], '%Y-%m-%d %H:%M:%S.%f')
            time_interval = (datetime.datetime.now() - edited_date).days

            if time_interval < 90:
                return JsonResponse({
                    'alertmsg': f"You cannot change '{data['field']}' for another {90-time_interval} days."
                }, status=400)

            item['edited_time'] = str(datetime.datetime.now())

    if not field_found:
        edited_list.append({
            'edited_field': data['field'],
            'edited_time': str(datetime.datetime.now())
        })

    recruiters_db.update_one(
        {'_id': user['_id']},
        {'$set': {data['field']: data['value'], 'edited': edited_list}}
    )

    updated_user = recruiters_db.find_one({'_id': user['_id']}, {'_id': 0})

    return JsonResponse({
        'successmsg': f"{data['field'].capitalize()} was updated successfully.",
        'updated_user': updated_user
    }, status=200)

def convert_objectid(data):
    if isinstance(data, list):
        return [convert_objectid(item) for item in data]
    elif isinstance(data, dict):
        new_data = {}
        for key, value in data.items():
            if isinstance(value, ObjectId):
                new_data[key] = str(value)
            else:
                new_data[key] = convert_objectid(value)
        return new_data
    else:
        return data

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_candidate_and_offer_details(request):
    """
    Returns all candidates offered for a specific job along with job details.
    Expects JSON body: { "jobid": "<job_id>" }
    """

    try:
        data = json.loads(request.body.decode("utf-8"))
    except json.JSONDecodeError:
        return JsonResponse({'errmsg': 'Invalid JSON.'}, status=400)

    job_id = data.get('jobid')
    if not job_id:
        return JsonResponse({'errmsg': "Missing 'jobid' in request."}, status=400)

    jobs_db = db.get_collection('jobs')
    offers_db = db.get_collection('offers')
    users_db = db.get_collection('users')

    # Find job title
    job_title = None
    job_key = f'{job_id}_jd'
    job_doc = jobs_db.find_one({
        "$or": [
            {f"{job_key}.job_id": job_id},
            {"job_id": job_id}
        ]
    })

    if job_doc:
        # Case 1: Legacy nested structure
        if job_key in job_doc:
            job_title = job_doc[job_key].get('job_title', job_doc[job_key].get('jobdesignation', 'Unknown'))
        # Case 2: New top-level structure
        else:
            job_title = job_doc.get('jobdesignation', job_doc.get('jobtitle', 'Unknown'))

    if not job_title:
        return JsonResponse({'errmsg': 'Job not found', 'jobid': job_id}, status=404)

    all_matching_offers = []

    # 1. 🔍 From consolidated 'offers' collection
    for candidate in offers_db.find({'offers.job_id': job_id}):
        try:
            candidate_obj_id = ObjectId(candidate['candidate_id'])
        except:
            continue

        candidate_details = users_db.find_one({'_id': candidate_obj_id})
        if not candidate_details:
            continue

        for single_job in candidate.get('offers', []):
            if single_job.get('job_id') == job_id:
                merged = {
                    **single_job,
                    'name': candidate_details.get('name', 'Unknown'),
                    'age': candidate_details.get('age', 'Unknown'),
                    'gender': candidate_details.get('gender', 'Unknown'),
                    'job_title': job_title
                }
                all_matching_offers.append(merged)

    # 2. 🔍 From individual 'job_offers' collection
    job_offers_db = db.get_collection('job_offers')
    for jo in job_offers_db.find({'job_id': job_id}):
        # Find candidate details
        candidate_id = jo.get('candidate_id')
        candidate_details = None
        try:
             candidate_details = users_db.find_one({'$or': [{'_id': ObjectId(candidate_id)}, {'email': candidate_id}, {'phone_no': candidate_id}]})
        except:
             candidate_details = users_db.find_one({'$or': [{'email': candidate_id}, {'phone_no': candidate_id}]})
        
        if not candidate_details:
            continue

        # Avoid duplicates if they exist in both collections
        if any(o.get('candidate_id') == str(candidate_details['_id']) for o in all_matching_offers):
            continue

        all_matching_offers.append({
            'job_id': job_id,
            'status': jo.get('status', 'pending'),
            'offered_time': str(jo.get('offered_time', '')),
            'name': candidate_details.get('name', 'Unknown'),
            'age': candidate_details.get('age', 'Unknown'),
            'gender': candidate_details.get('gender', 'Unknown'),
            'job_title': job_title
        })

    # 🔥 Convert ObjectId before returning
    all_matching_offers = convert_objectid(all_matching_offers)

    return JsonResponse({
        'successmsg': 'Details retrieved successfully',
        'details': all_matching_offers,
        'jobid': job_id
    }, status=200)


@api_view(['POST'])
def update_job_applicant_status(request):
    data = json.loads(request.body.decode("utf-8"))
    print(data)
    
    # Fields required: Job ID, Recruiter/Company ID, Status(str), candidateID
    
    
    
    return Response('', status=200)


@api_view(['POST'])
def verify_documents(request):
    data = json.loads(request.body.decode("utf-8"))
    
    id_value = data.get('id')
    document_type = data.get('document')

    # Try finding the user in both collections
    company = db.get_collection('companies').find_one({'$or': [{'email': id_value}, {'phone_no': id_value}]})
    recruiter = None
    
    if not company:
        recruiter = db.get_collection('recruiters').find_one({'$or': [{'email': id_value}, {'phone_no': id_value}]})
    
    target_db = db.get_collection('companies') if company else db.get_collection('recruiters')
    user = company or recruiter

    if not user:
        return JsonResponse({'errmsg': 'User not found.'}, status=404)
    
    # Map frontend document codes to database field names
    field_map = {
        'pan': 'pan_number',
        'gst': 'gst_number',
        'director_identification_number': 'director_identification_number',
        'corporate_identification_number': 'corporate_identification_number'
    }
    
    db_field = field_map.get(document_type)

    if not db_field:
        return JsonResponse({'errmsg': f"Invalid document type: {document_type}"}, status=400)
    
    current_val = user.get(db_field, '')
    
    # Safely transform to dictionary format if it's currently a string or empty
    if isinstance(current_val, dict):
        new_val = {**current_val, 'verified': True}
    else:
        new_val = {'number': str(current_val), 'verified': True}
        
    target_db.update_one({'_id': user['_id']}, {'$set': {db_field: new_val}})
    
    return JsonResponse({'successmsg': f"{document_type.replace('_', ' ').capitalize()} verified successfully."}, status=200)


@permission_classes([IsAuthenticated])
@api_view(['POST'])
def get_criteria_report(request):
    from . import functions
    import polars as pl
    extracted_files = []
    files_list = request.FILES.getlist('profiles')
    criteria_sheet = request.FILES.get('jdOrCriteriaSheetFile')
    if not criteria_sheet:
        return JsonResponse({'errmsg': 'Criteria sheet file is required.'}, status=400)
    
    criteria_sheet_extension = os.path.splitext(criteria_sheet.name)[1].lower()
    if not files_list:
        return JsonResponse({"errmsg": "No candidate profiles uploaded."}, status=400)

    
    api_key = api_key = os.getenv("PERPLEXITY_API_KEY")
    
    for file in files_list: 
        file_name = file.name
        file_contents = functions.read_file_contents_resume(file)
        data_to_push = {'name':file_name,'contents':file_contents}
        extracted_files.append(data_to_push)
    print(f"Length of exrtacted_files: {len(extracted_files)}")

    if criteria_sheet_extension == '.xlsx':
        df = pl.read_excel(criteria_sheet.read())
        
    
    else:
        return JsonResponse({'errmsg': "Unsupported file type", 'supported_types': "Supported types: .xlsx"}, status=400)

    for file in files_list: 
        file_name = file.name
        file_contents = functions.read_file_contents_resume(file)
        data_to_push = {'name':file_name,'contents':file_contents}
        extracted_files.append(data_to_push)
    print(f"Length of exrtacted_files: {len(extracted_files)}")
    criteria_sheet = request.FILES.get('jdOrCriteriaSheetFile')
    
    criteria_reports = []
    for file in extracted_files: 
        criteria_sheet_prompt = """The resume of the Candidate and Criteria Sheet will be provided. Analyze both files and give me an score of how well the candidate fits the criteria sheet provided based on the 'Category' and 'Criteria' column of the table. Values of the columns in input data 'Category' and 'Criteria' columns must be the same as provided. Provide the result in the following JSON Format:
    "candidate_name": str,
    "total_score_percent": "integer",
    "criteria_scores": [
      {
        "category": "string"(Same value as in the criteria sheet),
        "criteria": "string"(Same value as in the criteria sheet, not the same content of the column 'Remarks'),
        "score": "integer (0 to 100)",
        "justification": "string"
      }, ...],
    "criteria_excluded": [
      { 
        "category" : "string"(Same value as in the criteria sheet),
        "criteria": "string"(Same value as in the criteria sheet , not the same content of the column 'Remarks'),
        "reason_for_exclusion": "string"
      }, ...],
    "comments": "string"
}
""" + f"Resume: {str(file['contents'])}, Criteria Sheet: {str(df.write_json())}"
    

        start_time = time.perf_counter()
        prompt_message = [
        {
            "role": "system",
            "content": (
                "You are an artificial intelligence assistant and you need to "
                "engage in a helpful, detailed, polite conversation with a user."
                "You are a helpful assistant designed to output JSON."
            ),
        },
        {   
            "role": "user",
            "content": criteria_sheet_prompt
        },
        ]
        client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")

    # chat completion without streaming
        response = client.chat.completions.create(
            model="sonar-pro",
            messages=prompt_message,
        )


        extracted_data = response.choices[0].message.content
        end_time = time.perf_counter()
        
        total_time = end_time - start_time
        print(f"Time taken for API execution: {total_time} seconds")
        
        try:
            extracted_data = json.loads(extracted_data)
        except json.JSONDecodeError:

            start_index = extracted_data.find('{')
            end_index = extracted_data.rfind('}') + 1
            if start_index != -1 and end_index != 0:
                dict_string = extracted_data[start_index:end_index]
                try:
                    extracted_data = json.loads(dict_string)
                    print(extracted_data)
                except json.JSONDecodeError as e:
                    return Response(f"Error decoding JSON: {e}")
        
        
        data_to_push = {'filename': file['name'], 'criteria_sheet_report':extracted_data}
        criteria_reports.append(data_to_push)
    
    report_dictionary = {
    item['filename']: item['criteria_sheet_report'] 
    for item in criteria_reports
    }

    client_id = request.POST['id']
    client_type = request.POST['client_type']
    if client_type == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif client_type == 'company':
        client_db = db.get_collection('companies')
    user = client_db.find_one({'phone_no': client_id})
    if user == None:
        user = client_db.find_one({'email': client_id})
    client_id = str(user['_id'])
    compatibility_db = db.get_collection('compatibility_scores')
    compatibility_collection_entry = compatibility_db.find_one({'user_id': client_id})
    if compatibility_collection_entry == None:
        compatibility_db.insert_one({'user_id': client_id})

        data_to_store = {
            'criteria_reports': report_dictionary,
            'generated_time': str(datetime.datetime.now())
        }
        compatibility_db.update_one({'user_id': client_id}, {'$set': data_to_store})
    
    return JsonResponse({'successmsg': 'Criteria sheet analyzed successfully!', 'reports': report_dictionary}, status=200)
