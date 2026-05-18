from django.shortcuts import render
from django.http import HttpResponse
from django.http import JsonResponse
from pymongo import MongoClient
# import random
from bson import ObjectId
from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated, AllowAny
import datetime
import json
# import datetime
# from datetime import timedelta
# from django.core.files import File
from app import views, functions
from drf_yasg.utils import swagger_auto_schema
# REST framework token authentication
from django.contrib.auth.models import User
from django.contrib.auth import authenticate
from rest_framework.authtoken.models import Token
from . import schemas
from django.contrib.auth.hashers import make_password
from .password_utils import verify_password, hash_password_if_needed



from .models import Company, Job, Application
from .serializers import CompanySerializer, JobSerializer, ApplicationSerializer


#local import of database url
url = "mongodb://localhost:27017/"

client = MongoClient(url)
db = client.get_database("ritehyre_local")


@api_view(['POST','GET'])
def get_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    phone_number = data['phone_number']
    companies_db = db.get_collection('companies')
    user_otp = views.generate_otp(phone_number)
    user = companies_db.find_one({'phone_no':str(phone_number)})
    if user == None:
        user = companies_db.insert_one({"phone_no":str(phone_number),'sms_otp':str(user_otp), 'status':'phone_no_verification'})
    else:
        user = companies_db.update_one({"phone_no":str(phone_number)},{"$set":{'sms_otp':str(user_otp)}})        
    
    response = f"Your otp is : {user_otp}"
    print(response)
    return HttpResponse(user_otp)


# =============================================================================
# login - Company login with credentials
# Endpoint: POST /companylogin/
# Description: Authenticates company with phone/email and password.
#              Creates Django user if needed, returns JWT token.
# Request: { id: str (phone/email), password: str }
# Response: { successmsg, authtoken }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.login_request,
    responses={200: schemas.auth_response, 200:schemas.error_response},
    operation_description="Company login with phone/email and password",
    tags=['Company - Authentication']
)
@api_view(['POST'])
def login(request):
    data = json.loads(request.body.decode("utf-8"))
    password = data['password']
    id = str(data.get('id', '')).strip()
    companies_db = db.get_collection('companies')
    
    # Try finding company by phone or email (case-insensitive)
    query = {
        '$or': [
            {'phone_no': id},
            {'email': id},
            {'email': id.lower()}
        ]
    }
    
    # If input is numeric, also try matching as integer phone number
    if id.isdigit():
        query['$or'].append({'phone_no': int(id)})
        
    user = companies_db.find_one(query)
    if user == None:
        return JsonResponse({"errmsg":"User does not exist. Are you sure you registered?"}, status=200)

    username = user['name']
    user_email = user['email']
    if verify_password(password, user['password']):
        hash_password_if_needed(password, user['password'], companies_db, query)
        
        # Sync with Django User using email as username for uniqueness
        django_username = user_email
        try:
            django_user = User.objects.get(email=user_email)
            # Ensure username matches our expectation if it was created differently before
            # but usually email is the safest lookup.
        except User.DoesNotExist:
            # Try getting by username if email lookup failed, to avoid IntegrityError
            try:
                django_user = User.objects.get(username=django_username)
            except User.DoesNotExist:
                django_user = User.objects.create_user(username=django_username, email=user_email, password=password)
                django_user.first_name = user.get('name', username)[:30]
                django_user.save()
        except User.MultipleObjectsReturned:
            django_user = User.objects.filter(email=user_email).first()
        
        # Sync password
        if not django_user.check_password(password):
            django_user.set_password(password)
            django_user.save()
            
        token, _ = Token.objects.get_or_create(user=django_user)
        companies_db.update_one(query, {"$set": {'status': 'dashboard'}})
        
        # User document must be re-fetched because update_one returns an UpdateResult, not the document
        user_doc = companies_db.find_one(query)
        
        return JsonResponse({
            'successmsg':'Login successful!', 
            'authtoken': str(token),
            'user_id': user_doc.get('phone_no') or user_doc.get('email') or str(id),
            'role': user_doc.get('role', 'admin'),
            'company_name': user_doc.get('company_name', ''),
            'personal_email': user_doc.get('email', ''),
            'company_email': user_doc.get('contact_email', ''),
        }, status=200)

    else:
        res = {"alertmsg":"Wrong password or email, please try again."}
    return JsonResponse(res, status=200)


@swagger_auto_schema(
    method='post',
    request_body=schemas.email_verify_otp_request,
    responses={200: schemas.success_response, 400: schemas.error_response},
    operation_description="Verify email OTP for company",
    tags=['Company - Authentication']
)
@api_view(['POST'])
def email_verify_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    otp = data.get('otp')
    email = data.get('email')
    phone_number = data.get('phone_number')

    if not otp or (not email and not phone_number):
        return JsonResponse({'errmsg': 'OTP and (email or phone) are required.'}, status=400)

    companies_db = db.get_collection('companies')
    
    # Use both if available for uniqueness, else fallback to either
    query = {}
    if email:
        query['email'] = str(email)
    if phone_number:
        query['phone_no'] = str(phone_number)
        
    user = companies_db.find_one(query)

    if user is None:
        return JsonResponse({'errmsg': 'Email is not registered. Please provide your email to move forward with the registration.'}, status=404)

    if user.get('email_otp') != str(otp):
        return JsonResponse({"alertmsg": "Wrong OTP, please try again."}, status=401)
    
    # Success
    return JsonResponse({"successmsg": "OTP verified successfully!"}, status=200)




@api_view(['POST','GET'])
def email_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    print(data)
    email = data['email']
    phone_number = data['phone_number']
    companies_db = db.get_collection('companies')
    user_otp = views.generate_otp(email)
    user = companies_db.find_one({'phone_no':phone_number})
    if user == None:
        return JsonResponse({'errmsg':'User does not exist. Please provide you phone number first.'})
    else:
        user = companies_db.update_one({"phone_no":phone_number},{"$set":{'email':email, 'email_otp':str(user_otp),'status':'email_verification'}})        
    
    response = f"Your otp is : {user_otp}"
    print(response)
    # Corrected HttpResponse to not pass email as content_type
    return JsonResponse({'successmsg': 'OTP generated', 'otp': user_otp})


@api_view(['POST','GET'])
def verify_sms_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    otp = data['otp']
    phone_number = data['phonenumber']
    companies_db = db.get_collection('companies')
    user = companies_db.find_one({"phone_no": str(phone_number)})
    if user == None:
        return JsonResponse({'errmsg':'User does not exist. Please provide you phone number first.'})
    else:
        if user['sms_otp'] != otp:
            res = {"alertmsg":"Wrong OTP, please try again."}
            
        elif user['sms_otp'] == otp:
            res = {"successmsg":"Otp verified!"}

    return JsonResponse(res)


# =============================================================================
# company_profile - Get company profile details
# Endpoint: POST /companyprofile/
# Description: Retrieves company info. If member, returns admin company details.
#              Updates user status to 'dashboard'. Requires authentication.
# Request: { companyid: str (phone/email) }
# Response: { company_details, admin_company_details (if member) }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.company_profile_request,
    responses={200: schemas.company_profile_response, 400: schemas.error_response},
    operation_description="Get company profile details",
    tags=['Company - Profile']
)
@permission_classes([IsAuthenticated])
@api_view(['POST'])
def company_profile(request):
    data = json.loads(request.body.decode("utf-8"))
    company_id = str(data.get('companyid', ''))
    companies_db = db.get_collection('companies')
    company = companies_db.find_one({'$or': [{'phone_no': company_id}, {'email': company_id}]})

    if company == None:
        return JsonResponse({"errmsg":"User does not exist. Are you sure you registered?"}, status=200)

    companies_db.update_one({'$or': [{'phone_no': company_id}, {'email': company_id}]},{'$set': {'status':'dashboard'}})
    
    if company.get('role') == 'member':
        admin_details = companies_db.find_one({'_id': ObjectId(str(company['admin_id']))})
        
        # Consistent member profile mapping
        member_res = {
            'name': company.get('name', ''),
            'companyname': admin_details.get('company_name', '') if admin_details else company.get('company_name', ''),
            'industrysector': admin_details.get('industry_sector', '') if admin_details else company.get('industry_sector', ''),
            'contactemail': company.get('contact_email', company.get('email', '')),
            'phonenumber': company.get('phone_no', ''),
            'city': admin_details.get('city', company.get('city', '')) if admin_details else company.get('city', ''),
            'email': company.get('email', ''),
            'designation': company.get('job_designation', ''),
            'image': company.get('image', ''),
            'role': 'member'
        }
        
        # Summary of the organization they belong to
        admin_company_info = {
            'companyname': admin_details.get('company_name', '') if admin_details else '',
            'address': admin_details.get('address', '') if admin_details else '',
            'industrysector': admin_details.get('industry_sector', '') if admin_details else '',
            'city': admin_details.get('city', '') if admin_details else '',
        }
        
        return JsonResponse({'company_details': member_res, 'admin_company_details': admin_company_info}, status=200)
    
    else:
        res = {
            'name': company.get('name', ''),
            'companyname': company.get('company_name', ''),
            'aboutcompany': company.get('about_company', ''),
            'industrysector': company.get('industry_sector', ''),
            'companywebsite': company.get('company_website', ''),
            'contactemail': company.get('contact_email', ''),
            'phonenumber': company.get('phone_no', ''),
            'socialmediaurl': company.get('social_media_url', ''),
            'city': company.get('city', ''),
            'zipcode': company.get('zip_code', ''),
            'designation': company.get('job_designation', ''),
            'email': company.get('email', ''),
            'image': company.get('image', ''),
            'role': 'admin'
        }
        return JsonResponse({'company_details': res}, status=200)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def company_profile_update(request):
    companies_db = db.get_collection('companies')
    
    data = json.loads(request.body.decode("utf-8"))

    company_id = data.get('companyid')
    if not company_id:
        return JsonResponse({"errmsg": "Company ID required"}, status=400)

    company = companies_db.find_one({"email": company_id}) or companies_db.find_one({"phone_no": company_id})
    if not company:
        return JsonResponse({"errmsg": "Company not found"}, status=404)

    field_map = {
        "name": "name",
        "companyname": "company_name",
        "designation": "job_designation",
        "aboutcompany": "about_company",
        "industrysector": "industry_sector",
        "companywebsite": "company_website",
        "contactemail": "email",
        "phonenumber": "phone_no",
        "socialmediaurl": "social_media_url",
        "city": "city",
        "zipcode": "zip_code"
    }

    update_fields = {db_field: data[field] for field, db_field in field_map.items() if field in data}
    
    companies_db.update_one({"_id": company["_id"]}, {"$set": update_fields})

    return JsonResponse({"success": "Profile updated successfully"}, status=200)





@api_view(['POST'])
def company_registration(request):
    data = json.loads(request.body.decode("utf-8"))

    # ✅ Safely handle both formats (with or without "data")
    if 'data' not in data:
        data = {'data': data}

    for field in data['data']:
        if data['data'][field] == '' or data['data'][field] is None:
            return JsonResponse({'errmsg': "Please fill all the fields."}, status=400)

    username = str(data['data']['phone_no']) # Use phone_no as canonical username
    password = data['data']['password']
    email = data['data']['email']

    companies_db = db.get_collection('companies')
    company = companies_db.find_one({'phone_no': data['data']['phone_no']})

    if company == None:
        return JsonResponse({'errmsg': 'User does not exist. Please register first.'}, status=404)

    else:
        companies_db.update_one(
            {'phone_no': data['data']['phone_no']},
            {'$set': {'status': 'company_registration'}}
        )

        company = companies_db.update_one(
            {'phone_no': data['data']['phone_no']},
            {'$set': data['data']}
        )

        if request.method == 'POST':
            user = authenticate(request._request, username=username, password=password)

            if user is None:
                django_user = User.objects.create_user(
                    username=username,
                    email=email,
                    password=password
                )
                django_user.first_name = username
                django_user.last_name = username
                django_user.save()

                token, _ = Token.objects.get_or_create(user=django_user)
                response = {
                    'authtoken': str(token),
                    'successmsg': 'User created successfully!'
                }

                return Response(response, status=200)

            elif user is not None:

                token, _ = Token.objects.get_or_create(user=user)
                request.user = user
                request.user.username = username
                request.user.token = token

                response = {
                    'authtoken': str(token),
                    'successmsg': 'User updated successfully!'
                }

                return Response(response, status=200)

@api_view(["POST"])
@permission_classes([IsAuthenticated])
def company_jobs(request):
    jobs_db = db.get_collection('jobs')

    try:
        data = json.loads(request.body.decode("utf-8"))
        company_id = data.get("companyid")
    except json.JSONDecodeError:
        return JsonResponse({"errmsg": "Invalid JSON in request body"}, status=400)

    if not company_id:
        return JsonResponse({"errmsg": "Company ID is required"}, status=400)

    # Fetch jobs posted by this company
    jobs_cursor = jobs_db.find({"company_id": company_id})
    jobs_list = []
    for job in jobs_cursor:
        job = dict(job)
        jobs_list.append({
            "jobtitle": job.get("job_title", ""),
            "location": job.get("location", ""),
            "posteddate": str(job.get("posted_date", "")),
            "status": job.get("status", ""),
            "jobid": str(job.get("_id")),
        })

    return JsonResponse(jobs_list, safe=False)




@api_view(['POST'])
@permission_classes([IsAuthenticated])
def company_applications(request):
    applications_db = db.get_collection('applications')

    try:
        data = json.loads(request.body.decode("utf-8"))
        company_id = data.get("companyid")
    except json.JSONDecodeError:
        return JsonResponse({"errmsg": "Invalid JSON in request body"}, status=400)

    if not company_id:
        return JsonResponse({"errmsg": "Company ID is required"}, status=400)

    # Fetch applications for this company's jobs
    applications_cursor = applications_db.find({"company_id": company_id})
    applications_list = []
    for app in applications_cursor:
        app = dict(app)
        applications_list.append({
            "candidate_name": app.get("candidate_name", ""),
            "job_title": app.get("job_title", ""),
            "status": app.get("status", ""),
            "applied_date": str(app.get("applied_date", "")),
            "application_id": str(app.get("_id")),
        })

    return JsonResponse(applications_list, safe=False)
@api_view(['POST'])
def edit_company_profile(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
    except:
        return JsonResponse({'errmsg': 'Invalid JSON.'}, status=400)
    
    companies_db = db.get_collection('companies')
    if 'id' in data:
        typeofid = 'phone_no'
        company = companies_db.find_one({'phone_no': data['id']})
        if company == None:
            company = companies_db.find_one({'email': data['id']})
            typeofid = 'email'
            if company == None:
                return JsonResponse({'errmsg': 'User not found.'}, status=404)
            
        # Simplified update - removed 90-day restriction per user request
        companies_db.update_one({typeofid:data['id']},{'$set':{data['field']:data['value']}})
            
        return JsonResponse({'successmsg':f"{data['field'].replace('_', ' ').capitalize()} updated successfully."}, status=200)
        
    else:
        return JsonResponse({'errmsg': 'Please login and try again after sometime.'}, status=401)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def change_email_send_verification_code(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        old_email = data.get('oldemail')
        new_email = data.get('newemail')
        user_type = data.get('type')
        email_type = data.get('typeofemail')

        if not all([old_email, new_email, user_type]):
            return JsonResponse({'errmsg': 'Missing required fields.'}, status=400)

        # 1. Select collection
        if user_type == 'company':
            client_db = db.get_collection('companies')
            search_field = 'email' if email_type == 'personal_email' else 'contact_email'
        elif user_type == 'candidate':
            client_db = db.get_collection('users')
            search_field = 'email'
        elif user_type == 'recruiter':
            client_db = db.get_collection('recruiters')
            search_field = 'email'
        else:
            return JsonResponse({'errmsg': 'Invalid user type.'}, status=400)

        # 2. Find user
        client = client_db.find_one({search_field: old_email})
        if not client:
            return JsonResponse({'errmsg': 'User not found with the provided email.'}, status=404)

        # 3. Generate and Save OTP
        otp = views.generate_otp(old_email)
        print(f"OTP for {new_email}: {otp}") # In production, this would be emailed
        
        client_db.update_one({'_id': client['_id']}, {'$set': {'email_otp': otp}})
        
        return JsonResponse({
            'successmsg': f"A verification code has been sent to {new_email}.",
            'otp': otp
        }, status=200)

    except Exception as e:
        print("ERROR:", str(e))
        return JsonResponse({'errmsg': str(e)}, status=500)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def change_email_confirmation(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        old_email = data.get('oldemail')
        new_email = data.get('newemail')
        user_type = data.get('type')
        email_type = data.get('typeofemail')

        if not all([old_email, new_email, user_type]):
            return JsonResponse({'errmsg': 'Missing required fields.'}, status=400)

        # 1. Select collection and target field
        if user_type == 'company':
            client_db = db.get_collection('companies')
            update_field = 'email' if email_type == 'personal_email' else 'contact_email'
        elif user_type == 'candidate':
            client_db = db.get_collection('users')
            update_field = 'email'
        elif user_type == 'recruiter':
            client_db = db.get_collection('recruiters')
            update_field = 'email'
        else:
            return JsonResponse({'errmsg': 'Invalid user type.'}, status=400)

        # 2. Find and Update user
        client = client_db.find_one({update_field: old_email})
        if not client:
            return JsonResponse({'errmsg': 'User not found.'}, status=404)

        client_db.update_one({'_id': client['_id']}, {'$set': {update_field: new_email}})

        # 3. Sync with Django User (if username was the email)
        try:
            from django.contrib.auth.models import User
            # Try to find by old email
            django_user = User.objects.filter(username=old_email).first() or \
                          User.objects.filter(email=old_email).first()
            if django_user:
                django_user.email = new_email
                # Only update username if it was the same as the email
                if django_user.username == old_email:
                    django_user.username = new_email
                django_user.save()
        except Exception as e:
            print(f"Warning: Could not sync Django email: {e}")

        msg = "Company's E-Mail" if (user_type == 'company' and email_type == 'company_email') else "E-Mail"
        return JsonResponse({'successmsg': f'{msg} has been updated successfully.'}, status=200)

    except Exception as e:
        print("ERROR:", str(e))
        return JsonResponse({'errmsg': str(e)}, status=500)


# =============================================================================
# change_email_or_password_or_phno_send_verification_code
# Endpoint: POST /sendverificationcode/
# Description: Sends OTP for account credential changes (email/password/phone).
#              Works for candidate, recruiter, and company users.
# Request: { type, change_type, oldemail/client_phonenumber/client_email, ... }
# Response: { successmsg, otp }
# =============================================================================
@api_view(['POST'])
def change_email_or_password_or_phno_send_verification_code(request):
    data = json.loads(request.body.decode("utf-8"))
    # print(data)

    if data['change_type'] == "email":
        otp = functions.generate_otp(data['oldemail'])
        if data['type'] == 'company':
            client_db = db.get_collection('companies')
            if data['typeofemail'] == 'personal_email':
                client = client_db.find_one({'email': data['oldemail']})
                if client == None:
                    return JsonResponse({'errmsg':'User not found.'}, status=404)
                client = client_db.update_one({'email': data['oldemail']},{'$set':{'email_otp':otp}})
                return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
            elif data['typeofemail'] == 'company_email':
                client = client_db.find_one({'contact_email': data['oldemail']})
                if client == None:
                    return JsonResponse({'errmsg':'User not found.'}, status=404)
                client = client_db.update_one({'contact_email': data['oldemail']},{'$set':{'email_otp':otp}})
                return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
        elif data['type'] == 'candidate':
            client_db = db.get_collection('users')
        elif data['type'] == 'recruiter':
            client_db = db.get_collection('recruiters')
        else:
            return JsonResponse({'errmsg':'Please login.'}, status=401)
            
        # Find user by old email or session ID
        client = client_db.find_one({
            '$or': [
                {'email': data.get('oldemail')},
                {'phone_no': data.get('id')},
                {'email': data.get('id')}
            ]
        })
        if client == None:
            return JsonResponse({'errmsg':'User not found.'}, status=404)
            
        client_db.update_one({'_id': client['_id']}, {'$set': {'email_otp': otp}})
        return JsonResponse({'successmsg': f"Your OTP is: {otp}", 'otp': otp}, status=200)

    elif data['change_type'] == "password":
        if data['otp_sent_to'] == 'phone':
            otp = functions.generate_otp(data['client_phonenumber'])
        elif data['otp_sent_to'] == 'email':
            otp = functions.generate_otp(data['client_email'])
        else:
            return JsonResponse({'errmsg': 'Invalid otp_sent_to value. Must be phone or email.'}, status=400)
        
        if data['type'] == 'company':
            client_db = db.get_collection('companies')
            client = client_db.find_one({'phone_no': data['client_phonenumber']})
            if client == None:
                client = client_db.find_one({'email': data['client_email']})
                if client == None:
                    return JsonResponse({'errmsg': 'User not found.'}, status=404)
                
                client = client_db.update_one({'phone_no': data['client_phonenumber']},{'$set':{f"{data['otp_sent_to']}_otp":otp}})
                return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
        elif data['type'] == 'candidate':
                client_db = db.get_collection('users')
                client = client_db.find_one({'phone_no': data['client_phonenumber']})
                if client == None:
                    client = client_db.find_one({'email': data['client_email']})
                    if client == None:
                        return JsonResponse({'errmsg': 'User not found.'}, status=404)
                
                client = client_db.update_one({'phone_no': data['client_phonenumber']},{'$set':{f"{data['otp_sent_to']}_otp":otp}})
                return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
        elif data['type'] == 'recruiter':
                client_db = db.get_collection('recruiters')
                client = client_db.find_one({'phone_no': data['client_phonenumber']})
                if client == None:
                    client = client_db.find_one({'email': data['client_email']})
                    if client == None:
                        return JsonResponse({'errmsg': 'User not found.'}, status=404)
                
                client = client_db.update_one({'phone_no': data['client_phonenumber']},{'$set':{f"{data['otp_sent_to']}_otp":otp}})
                return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
        else:
            return JsonResponse({'errmsg':'Please login.'}, status=401)
        
    elif data['change_type'] == "phonenumber":
        if data['otp_sent_to'] == 'phone_no':
            otp = functions.generate_otp(data['client_phonenumber'])
        elif data['otp_sent_to'] == 'email':
            otp = functions.generate_otp(data['client_email'])
        else:
            return JsonResponse({'errmsg': 'Invalid otp_sent_to value. Must be phone_no or email.'}, status=400)
        
        if data['type'] == 'company':
            client_db = db.get_collection('companies')
            client = client_db.find_one({'email': data['client_email']})
            if client == None:
                return JsonResponse({'errmsg': 'User not found.'}, status=404)
            
            client = client_db.update_one({'phone_no': data['client_phonenumber']},{'$set':{f"{data['otp_sent_to']}_otp":otp}})
            return JsonResponse({'successmsg': f"Your OTP is: {otp}",'otp':otp}, status=200)
        elif data['type'] == 'candidate':
            client_db = db.get_collection('users')
            client = client_db.find_one({
                '$or': [
                    {'phone_no': data.get('client_phonenumber')},
                    {'phone_no': data.get('id')},
                    {'email': data.get('id')},
                    {'email': data.get('client_email')}
                ]
            })
            if client == None:
                return JsonResponse({'errmsg': 'User not found.'}, status=404)
                
            client_db.update_one({'_id': client['_id']}, {'$set': {f"{data['otp_sent_to']}_otp": otp}})
            return JsonResponse({'successmsg': f"Your OTP is: {otp}", 'otp': otp}, status=200)
        elif data['type'] == 'recruiter':
            client_db = db.get_collection('recruiters')
            client = client_db.find_one({
                '$or': [
                    {'phone_no': data.get('client_phonenumber')},
                    {'phone_no': data.get('id')},
                    {'email': data.get('id')},
                    {'email': data.get('client_email')}
                ]
            })
            if client == None:
                return JsonResponse({'errmsg': 'User not found.'}, status=404)

            if data['otp_sent_to'] == 'phone_no':
                client_db.update_one({'_id': client['_id']}, {'$set': {"sms_otp": otp}})
            elif data['otp_sent_to'] == 'email':
                client_db.update_one({'_id': client['_id']}, {'$set': {"email_otp": otp}})
            return JsonResponse({'successmsg': f"Your OTP is: {otp}", 'otp': otp}, status=200)
        else:
            return JsonResponse({'errmsg':'Please login.'}, status=401)
    


# =============================================================================
# change_email_or_password_or_phno_confirmation
# Endpoint: POST /confirmcredentialchange/
# Description: Confirms credential change after OTP verification.
#              Updates email/password/phone for all user types.
#              Removes Google ID on email change for security.
# Request: { type, change_type, oldemail/newemail/password, ... }
# Response: { successmsg }
# =============================================================================
@api_view(['POST'])
def change_email_or_password_or_phno_confirmation(request):
    data = json.loads(request.body.decode("utf-8"))

    if data['change_type'] == 'email':
        if data['type'] == 'candidate':
            client_db = db.get_collection('users')
            client = client_db.find_one({
                '$or': [
                    {'email': data.get('oldemail')},
                    {'phone_no': data.get('id')},
                    {'email': data.get('id')}
                ]
            })
            if client == None:
                return JsonResponse({'errmsg':'User not found.'}, status=200)
            
            old_email = client.get('email', data.get('oldemail'))
            client_db.update_one({'_id': client['_id']}, {'$set': {'email': data['newemail']}})
            if 'google_id' in client:
                client_db.update_one({'email': data['newemail']},{'$unset':{'google_id':1}})
            # Update Django User email
            # Update Django User email
            try:
                django_user = User.objects.filter(Q(email=old_email) | Q(username=old_email)).first()
                if django_user:
                    django_user.email = data['newemail']
                    django_user.username = data['newemail']
                    django_user.save()
            except Exception:
                pass  # Django user doesn't exist, nothing to update
            return JsonResponse({'successmsg': 'E-Mail has been updated. Redirecting to login...'}, status=200)
        elif data['type'] == 'recruiter':
            client_db = db.get_collection('recruiters')
            client = client_db.find_one({
                '$or': [
                    {'email': data.get('oldemail')},
                    {'phone_no': data.get('id')},
                    {'email': data.get('id')}
                ]
            })
            if client == None:
                return JsonResponse({'errmsg':'User not found.'}, status=200)
            
            old_email = client.get('email', data.get('oldemail'))
            client_db.update_one({'_id': client['_id']}, {'$set': {'email': data['newemail']}})
            if 'google_id' in client:
                client_db.update_one({'email': data['newemail']},{'$unset':{'google_id':1}})
            # Update Django User email
            try:
                django_user = User.objects.filter(Q(email=old_email if 'old_email' in locals() else data['oldemail']) | Q(username=old_email if 'old_email' in locals() else data['oldemail'])).first()
                if django_user:
                    django_user.email = data['newemail']
                    django_user.username = data['newemail']
                    django_user.save()
            except Exception:
                pass  # Django user doesn't exist, nothing to update
            return JsonResponse({'successmsg': 'E-Mail has been updated.'}, status=200)
        elif data['type'] == 'company':
            client_db = db.get_collection('companies')
            if data['typeofemail'] == 'personal_email':
                client = client_db.find_one({'email': data['oldemail']})
                if client == None:
                    return JsonResponse({'errmsg':'User not found.'}, status=200)
                client_db.update_one({'email': data['oldemail']},{'$set':{'email':data['newemail']}})
                if 'google_id' in client:
                    client_db.update_one({'email': data['newemail']},{'$unset':{'google_id':1}})
                # Update Django User email
                try:
                    django_user = User.objects.get(email=data['oldemail'])
                    django_user.email = data['newemail']
                    django_user.save()
                except User.DoesNotExist:
                    pass  # Django user doesn't exist, nothing to update
                except User.MultipleObjectsReturned:
                    # Update all matching users (edge case)
                    User.objects.filter(email=data['oldemail']).update(email=data['newemail'])
                return JsonResponse({'successmsg': 'E-Mail has been updated.'}, status=200)
            elif data['typeofemail'] == 'company_email':
                client = client_db.find_one({'contact_email': data['oldemail']})
                if client == None:
                    return JsonResponse({'errmsg':'User not found.'}, status=200)
                client_db.update_one({'contact_email': data['oldemail']},{'$set':{'contact_email':data['newemail']}})
                if 'google_id' in client:
                    client_db.update_one({'contact_email': data['newemail']},{'$unset':{'google_id':1}})
                return JsonResponse({'successmsg': "Company's E-Mail has been updated."}, status=200)
            else:
                return JsonResponse({'errmsg':'Invalid email type.'}, status=400)
        else:
            return JsonResponse({'errmsg':'Please login first.'}, status=200)

    elif data['change_type'] == 'password':
        if data['type'] == 'candidate':
            client_db = db.get_collection('users')
        elif data['type'] == 'recruiter':
            client_db = db.get_collection('recruiters')
        elif data['type'] == 'company':
            client_db = db.get_collection('companies')
        type_of_field = 'phone_no'
        client = client_db.find_one({type_of_field: data['client_phonenumber']})
        if client == None:
            type_of_field = 'email'
            client = client_db.find_one({type_of_field: data['client_email']})
            return JsonResponse({'errmsg':'User not found.'}, status=200)
        if verify_password(data['password'], client['password']):
            return JsonResponse({'errmsg':'Password is same as old password.'}, status=200)
        else:
            hashed_new_password = make_password(data['newpassword'])
            client = client_db.update_one({type_of_field: data['client_phonenumber']},{'$set':{'password':hashed_new_password}})


        return JsonResponse({'successmsg': 'Password has been updated.'}, status=200)
    
    elif data['change_type'] == 'phonenumber':
        user_type = data['type']
        old_phone = str(data['oldphonenumber'])
        new_phone = str(data['newphonenumber'])
        
        if user_type == 'candidate':
            client_db = db.get_collection('users')
        elif user_type == 'recruiter':
            client_db = db.get_collection('recruiters')
        elif user_type == 'company':
            client_db = db.get_collection('companies')
        else:
             return JsonResponse({'errmsg':'Invalid user type.'}, status=400)

        # Standardize search field
        client = client_db.find_one({'$or': [{'phone_no': old_phone}, {'phone_number': old_phone}]})
        if client == None:
            return JsonResponse({'errmsg':'User record not found.'}, status=404)
        
        # Update MongoDB
        id_field = 'phone_number' if (user_type == 'recruiter' and 'phone_number' in client) else 'phone_no'
        client_db.update_one({'_id': client['_id']}, {'$set': {id_field: new_phone}})
        
        # Sync with Django User
        try:
            from django.contrib.auth.models import User
            django_user = User.objects.filter(username=old_phone).first()
            if django_user:
                django_user.username = new_phone
                django_user.save()
        except Exception as e:
            print(f"Django sync error: {e}")

        return JsonResponse({'successmsg': 'Phone Number has been updated successfully.'}, status=200)


@api_view(['POST'])
def add_phone_number_send_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    if data['type'] == 'company':
        client_db = db.get_collection('companies')
    elif data['type'] == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif data['type'] == 'candidate':
        client_db = db.get_collection('users')
    client = client_db.find_one({'phone_no': data['oldphonenumber']})
    if client == None:
        return JsonResponse({'errmsg':'User not found.'}, status=200)
    
    if 'newphonenumber' in data:
        generated_otp = functions.generate_otp(data['newphonenumber'])
    
    client = client_db.update_one({'phone_no': data['oldphonenumber']},{'$set':{'sms_otp':generated_otp}})

    return JsonResponse({'successmsg': f"OTP: {generated_otp}","otp":generated_otp}, status=200)


@api_view(['POST'])
def add_phone_number_verify_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    if data['type'] == 'company':
        client_db = db.get_collection('companies')
    elif data['type'] == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif data['type'] == 'candidate':
        client_db = db.get_collection('users')
    client = client_db.find_one({'phone_no': data['oldphonenumber']})
    if client == None:
        return JsonResponse({'errmsg':'User not found.'}, status=200)

    if client['sms_otp'] == data['otp']:
        client_db.update_one({'phone_no': data['oldphonenumber']},{'$set':{'sms_otp':None, "backup_phone_no":data['newphonenumber']}})
        return JsonResponse({'successmsg': 'OTP verified.'}, status=200)
    else:
        return JsonResponse({'errmsg':'Invalid OTP.'}, status=200)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def request_token(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        member_id = data.get('id')
        user_type = data.get('type', 'company') # Default to company but support recruiter
        
        target_db = db.get_collection('companies') if user_type == 'company' else db.get_collection('recruiters')
        member = target_db.find_one({'$or': [{'phone_no': member_id}, {'email': member_id}]})
        
        if not member:
            return JsonResponse({'errmsg': 'Member record not found.'}, status=404)
            
        admin_id = member.get('admin_id')
        if not admin_id:
            return JsonResponse({'errmsg': 'No administrator linked to this account.'}, status=400)
        
        token_requests_db = db.get_collection('token_requests')
        
        request_doc = {
            'member_id': str(member['_id']),
            'member_name': member.get('name', 'Unknown Member'),
            'member_email': member.get('email', member.get('contact_email', '')),
            'admin_id': str(admin_id),
            'admin_type': user_type, # Track which collection the admin is in
            'status': 'pending',
            'requested_at': datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        }
        
        token_requests_db.insert_one(request_doc)
        return JsonResponse({'successmsg': 'Token request submitted successfully!'}, status=200)
    except Exception as e:
        return JsonResponse({'errmsg': str(e)}, status=500)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_token_requests(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        admin_id = data.get('id')
        user_type = data.get('type', 'company')
        
        target_db = db.get_collection('companies') if user_type == 'company' else db.get_collection('recruiters')
        admin = target_db.find_one({'$or': [{'phone_no': admin_id}, {'email': admin_id}]})
        
        if not admin:
            return JsonResponse({'errmsg': 'Administrator record not found.'}, status=404)
            
        token_requests_db = db.get_collection('token_requests')
        query = {'admin_id': str(admin['_id']), 'status': 'pending'}
        
        requests = list(token_requests_db.find(query).sort('requested_at', -1))
        
        for req in requests:
            req['_id'] = str(req['_id'])
            
        return JsonResponse({'requests': requests}, status=200)
    except Exception as e:
        return JsonResponse({'errmsg': str(e)}, status=500)
