import uuid
from django.http import HttpResponse, JsonResponse
from django.db.models import Q
from pymongo import MongoClient
import random
from bson import ObjectId
from bson.json_util import dumps
from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.models import User
import json
import datetime
from concurrent.futures import ThreadPoolExecutor
# --- email imports ---
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import smtplib
from email import message
import os
from . import schemas
from rest_framework.authtoken.models import Token
from . import recruiters
from . import functions
from drf_yasg.utils import swagger_auto_schema
from rest_framework import serializers
from pathlib import Path
from .password_utils import verify_password, hash_password_if_needed, make_password






# jwt imports below
from rest_framework.permissions import IsAuthenticated

# REST framework token authentication
from django.contrib.auth.models import User
from django.contrib.auth import authenticate


#settings for login with google
import google.auth.transport.requests
import google.oauth2.id_token
from rest_framework.permissions import AllowAny

from rest_framework import status
from rest_framework.response import Response
from rest_framework.authentication import TokenAuthentication
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import IsAuthenticated


from django.conf import settings

#package to examine the file type 
import os
from PyPDF2 import PdfReader
from docx import Document

#package to import OpenAI api
from openai import OpenAI

#package used for pattern detection
import re

#package to track time
import time

#local import of database url
url = "mongodb://localhost:27017/"

client = MongoClient(url)
db = client.get_database("ritehyre_local")


#API to generate otp
@api_view(['POST','GET'])
def send_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    phone_number = data['phone_number']
    users_db = db.get_collection('users')
    user_otp = generate_otp(phone_number)

    user = users_db.find_one({'phone_no':str(phone_number)})
    if user == None:
        user = users_db.insert_one({"phone_no":str(phone_number),'sms_otp':str(user_otp), 'status':'phone_no_verification'})
    else:
        user = users_db.update_one({"phone_no":str(phone_number)},{"$set":{'sms_otp':str(user_otp)}})        
    
    response = f"Your otp is : {user_otp}"
    print(response)
    
    return JsonResponse(user_otp, safe=False)


#Function to generate otp
def generate_otp(phone_number):
    if str(phone_number) == '1234567890':
        return "679013"
    
    # Generate exactly 6 digits
    return "".join([str(random.randint(0, 9)) for _ in range(6)])

                                    
#API to verify otp
@api_view(['POST','GET'])
def login_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    otp = data['otp']
    phone_number = data['phonenumber']
    users_db = db.get_collection('users')
    user = users_db.find_one({"phone_no": str(phone_number)})
    if user == None:
        return JsonResponse({'errmsg':'Please provide your phone number.'})
    if user['sms_otp'] != otp:
        res = {"alertmsg":"Wrong OTP, please try again."}
        
    elif user['sms_otp'] == otp:
        res = {"successmsg":"OTP verified!"}

    return JsonResponse(res)

    

# =============================================================================
# login - Authenticate candidate with credentials
# Endpoint: POST /login/
# Description: Validates phone/email and password against database.
#              Creates Django user if not exists, generates/retrieves auth token.
#              Returns JWT token for subsequent authenticated requests.
# Request: { id: str (phone/email), password: str }
# Response: { successmsg: str, authtoken: str } or { errmsg/alertmsg: str }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.login_request,
    responses={200: schemas.auth_response},
    operation_description="Candidate login with credentials",
    tags=['Candidate - Auth']
)
@api_view(['POST'])
def login(request):
    data = json.loads(request.body.decode("utf-8"))
 
    try:
        users_db = db.get_collection("users")
        login_id = str(data.get('id', '')).strip()
        
        # Try finding by email (case-insensitive) or phone (string or integer)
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
            
        user = users_db.find_one(query)

        if user == None:
            return JsonResponse({'alertmsg': 'User does not exist.'}, status=200)
        
        username = user.get('name', 'User')
        user_email = user.get('email')
        password = data.get("password")
        
        if not user.get('password'):
            return JsonResponse({'alertmsg': 'Account has no password set. Please complete your registration or use OTP login.'}, status=200)

        if verify_password(password, user['password']):
            hash_password_if_needed(password, user['password'], users_db, query)
            
            # Sync with Django User
            # Use email if available, otherwise phone_no as the unique identifier
            django_username = str(user_email if user_email else user.get('phone_no'))
            
            if not django_username:
                return JsonResponse({'errmsg': 'Account configuration error: No email or phone found.'}, status=200)

            try:
                # Try finding by email first if we have one
                if user_email:
                    django_user = User.objects.get(email=user_email)
                else:
                    django_user = User.objects.get(username=django_username)
            except User.DoesNotExist:
                # Try getting by username
                try:
                    django_user = User.objects.get(username=django_username)
                except User.DoesNotExist:
                    django_user = User.objects.create_user(
                        username=django_username, 
                        email=user_email if user_email else "", 
                        password=password
                    )
                    django_user.last_name = user.get('last_name', '')[:30]
                    django_user.first_name = user.get('name', username)[:30]
                    django_user.save()
            except User.MultipleObjectsReturned:
                django_user = User.objects.filter(email=user_email).first()
            
            # Sync password
            if not django_user.check_password(password):
                django_user.set_password(password)
                django_user.save()
            
            token, created = Token.objects.get_or_create(user=django_user)
            return JsonResponse({
                'successmsg': 'Login successful!', 
                'authtoken': str(token), 
                'user_id': django_user.id,
                'role': 'candidate'
            }, status=200)
            
        else:
            return JsonResponse({"alertmsg":"Incorrect password"}, status=200)
        
    except Exception as e:
        print(e,"++++++++++")
        return HttpResponse(str(e), status=200)

# =============================================================================
# login_with_google - OAuth login using Google credentials
# Endpoint: POST /loginwithgoogle/
# Description: Verifies Google OAuth token and authenticates existing user.
#              Links Google ID to user account on first Google login.
#              Does NOT create new accounts - user must register first.
# Request: { credential: str (Google OAuth token) }
# Response: { successmsg: str, authtoken: str, user_details: object }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.google_login_request,
    responses={200: schemas.auth_response, 200: schemas.error_response},
    operation_description="Login with Google OAuth credential",
    tags=['Candidate - Authentication']
)
@api_view(['POST'])
def login_with_google(request):
        google_credential = request.data.get('credential')

        if not google_credential:
            return Response({"error": "Credential missing"}, status=200)

        try:
            idinfo = google.oauth2.id_token.verify_oauth2_token(
                google_credential,
                google.auth.transport.requests.Request(),
                settings.GOOGLE_OAUTH_CLIENT_ID
            )

            if idinfo['aud'] != settings.GOOGLE_OAUTH_CLIENT_ID:
                raise ValueError('Audience mismatch. Token not meant for this app.')

            google_user_id = idinfo.get('sub')
            email = idinfo.get('email')
            name = idinfo.get('name')
            picture = idinfo.get('picture')

            users_db = db.get_collection('users')

            try:
                user = users_db.find_one({'google_id': google_user_id})
                if user == None:
                    user = users_db.find_one({'email': email})

                    if user is None:
                        return JsonResponse({'errmsg': 'User does not exist. Please sign up first.'}, status=200)

                    else: 
                        users_db.update_one({'email':email},{'$set':{'google_id': google_user_id}})
                user_details = {
                    'name': user['name'],
                    'phone_no': user['phone_no'],
                    'email': user['email'],
                    'password': user['password'],
                }
                
                # Try to get existing Django user by email first to avoid duplicates
                try:
                    django_user = User.objects.get(email=email)
                    # Sync password if needed
                    if not django_user.check_password(user_details['password']):
                        django_user.set_password(user_details['password'])
                        django_user.save()
                except User.DoesNotExist:
                    # Create new Django user if doesn't exist
                    django_user = User.objects.create_user(username=user_details['name'], email=email, password=user_details['password'])
                    django_user.last_name = user_details['name']
                    django_user.first_name = user_details['name']
                    django_user.save()
                except User.MultipleObjectsReturned:
                    # Handle duplicate users by getting the first one
                    django_user = User.objects.filter(email=email).first()

                # Use get_or_create to safely handle token creation
                auth_token, created = Token.objects.get_or_create(user=django_user)
                return JsonResponse({'successmsg':'Login successful!', 'authtoken': str(auth_token), 'user_details': user_details }, status=200)


            except ValueError as e:
                return Response({"error": f"Token verification failed: {e}"}, status=status.HTTP_401_UNAUTHORIZED)
        except Exception as e:
            return Response({"error": f"An unexpected error occurred: {e}"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)




#API to upload resume

@api_view(['POST'])
def resume_upload_local(request):
    if 'selectedfile' not in request.FILES:
        return HttpResponse("No file found in request", status=400)

    file_obj = request.FILES.get('selectedfile')
    
    filename = request.FILES['selectedfile'].name
    id = request.POST.get('id')

    # --generate new file name--
    alphabets= ['q','w','e','r','t','y','u','i','o','p','a','s','d','f','g','h','j','k','l','z','x','c','v','b','n','m','Q','W','E','R','T','Y','U','I','O','P','A','S','D','F','G','H','J','K','L','Z','X','C','V','B','N','M']
    numbers = ['1','2','3','4','5','6','7','8','9','0']

    unique_id = []
    for alphabet in range(3):
        letter = random.choice(alphabets)
        unique_id.append(letter)

    for number in range(3):
        random_number = random.choice(numbers)
        unique_id.append(random_number)


    random.shuffle(unique_id)
    final_id = ''.join(unique_id)


    filename_without_extension = os.path.splitext(filename)[0]
    file_extension = os.path.splitext(filename)[1]
    final_filename = filename_without_extension + '---' + final_id + file_extension
    print(final_filename)


    # --append the new name and save the file in local folder
    file_destination = os.path.join(settings.MEDIA_ROOT, 'files', final_filename)
    os.makedirs(os.path.dirname(file_destination), exist_ok=True)
    new_file = open(file_destination, 'wb')
    new_file.write(file_obj.read())

    users_db = db.get_collection('users')
    user = users_db.find_one({"phone_no":id})
    if user == None:
        user = users_db.find_one({'email':id})
        if user == None:
            return JsonResponse({'errmsg':'User does not exist. Please redo your registration.'})
    user_id = user['_id']
    status_check = user['status']
    
    if status_check == 'dashboard':
        pass
    else: 
        status_check = 'resume_upload'
    user = users_db.update_one({"_id":ObjectId(str(user_id))},{"$set":{"resume":file_destination,'status': status_check}})

    return JsonResponse({'successmsg':'File uploaded successfully!', 'filename':str(final_filename)})

@api_view(['POST'])
def upload_image(request):
    if 'image' not in request.FILES:
        return JsonResponse({'msg':"No file found in request"}, status=400)
    data = request.data
    image = data['image']
    img_obj = request.FILES.get('image')
    filename = img_obj.name
    phone_number = data.get('phonenumber')
    role = data.get('role', 'candidate')

    # Select collection based on role
    if role == 'recruiter':
        collection = db.get_collection('recruiters')
    elif role == 'company':
        collection = db.get_collection('companies')
    else:
        collection = db.get_collection('users')

    # --generate new file name--
    alphabets= ['q','w','e','r','t','y','u','i','o','p','a','s','d','f','g','h','j','k','l','z','x','c','v','b','n','m','Q','W','E','R','T','Y','U','I','O','P','A','S','D','F','G','H','J','K','L','Z','X','C','V','B','N','M']
    numbers = ['1','2','3','4','5','6','7','8','9','0']

    unique_id = []
    for alphabet in range(3):
        letter = random.choice(alphabets)
        unique_id.append(letter)

    for number in range(3):
        random_number = random.choice(numbers)
        unique_id.append(random_number)

    random.shuffle(unique_id)
    final_id = ''.join(unique_id)

    filename_without_extension = os.path.splitext(filename)[0]
    file_extension = os.path.splitext(filename)[1]
    final_filename = filename_without_extension + '---' + final_id + file_extension
    print(final_filename)

    file_destination = f'D:/ritehyre/develop/ritehyre draft 01/ritehyrefrontend/src/uploaded_images/{final_filename}'
    os.makedirs(os.path.dirname(file_destination), exist_ok=True)
    with open(file_destination, 'wb') as new_file:
        new_file.write(img_obj.read())

    # Find and update user in selected collection
    user = collection.find_one({"phone_no": phone_number}) or collection.find_one({'email': phone_number})
    
    if user:
        # Candidate specific status logic
        if role == 'candidate':
            status_check = user.get('status', 'pfp_upload')
            if status_check != 'dashboard':
                status_check = 'pfp_upload'
            collection.update_one({'_id': user['_id']}, {'$set': {'image': final_filename, 'status': status_check}})
        else:
            collection.update_one({'_id': user['_id']}, {'$set': {'image': final_filename}})
            
        return JsonResponse({'successmsg': 'Image uploaded successfully!', 'image': final_filename}, status=200)
    else:
        return JsonResponse({'errmsg': 'User not found in ' + role + ' records'}, status=404)


#Function to calculate the time gap between two dates

def get_time_interval(date1_str, date2_str, unit='years'):
    def parse_date(date_string):
        formats_to_try = [
            "%d%b%Y",
            "%d%b%y", 
            "%b%Y",   
            "%b%y"     
        ]
        if date_string.lower() in ['present', 'current']:
            return datetime.datetime.now()
        
        for fmt in formats_to_try:
            try:
                if "%d" not in fmt:
                    return datetime.datetime.strptime(date_string, fmt).replace(day=1)
                
                else:
                    return datetime.datetime.strptime(date_string, fmt)
            except ValueError:
                continue

        raise ValueError(f"Date string '{date_string}' does not match any known format.")

    try:
        date1 = parse_date(date1_str)
        date2 = parse_date(date2_str)
            
    except ValueError as e:
        print(f"Error parsing dates: {e}")
        return None


    time_difference = date2 - date1
    total_days = time_difference.days

    if unit == 'days':
        return total_days
    elif unit == 'months':
        return round((total_days / 30.44),2)
    elif unit == 'years':
        return round((total_days / 365.25),2)
    else:
        print("Invalid unit. Please choose 'days', 'months', or 'years'.")
        return None


#API to reciece data from personal info form
@swagger_auto_schema(
    method='post',
    request_body=schemas.personal_info_request,
    responses={200: schemas.auth_response, 400: schemas.error_response},
    operation_description="Upload personal information during registration",
    tags=['Candidate - Registration']
)
@api_view(['POST'])
def personal_info_upload(request):
    data = json.loads(request.body.decode("utf-8"))
    
    username = request.data['data']['name']
    password = request.data['data']['password']
    email = request.data['data']['email']
    last_name = request.data['data']['lastname']

    users_db = db.get_collection('users')
    user = users_db.find_one({"phone_no": str(data['data']['phonenumber'])})
    if user == None:
        return JsonResponse({'errmsg': 'User does not exist. You need to register first.'}, status=404)
    else:
        if ' ' in username:
            username = username.strip()
            username = ''.join(username.split())
            
        if ' ' in last_name:
            last_name = last_name.strip()
            last_name = ''.join(last_name.split())  
        
        legal_name = str(username + ' ' + last_name)
             
        user = users_db.update_one({'phone_no': str(data['data']['phonenumber'])}, {"$set": {'name':username, 'last_name': last_name, 'email': email, 'age':data['data']['age'], 'gender':data['data']['gender'],'password': password, 'address': data['data']['address'], 'city':data['data']['city'], 'state':data['data']['state'], 'zip': data['data']['zip'],'resume': data['data']['resume'], 'image':data['data']['profilepicture'], 'status':'personal_info_upload', 'legal_name': legal_name}})
    


    if request.method == 'POST':
        user = authenticate(request._request, username=email, password=password)
        
        if user is None:
            try:
                django_user = User.objects.get(username=email)
                django_user.set_password(password)
                django_user.last_name = last_name
                django_user.first_name = username
                django_user.save()
            except User.DoesNotExist:
                django_user = User.objects.create_user(username=email, email=email, password=password)
                django_user.last_name = last_name
                django_user.first_name = username
                django_user.save()

            token, _ = Token.objects.get_or_create(user=django_user)
            response = {'authtoken': str(token),'successmsg':'User created/updated successfully!'}

            return Response(response, status=200)
        
        elif user is not None:

            token, _ = Token.objects.get_or_create(user=user)
            request.user = user
            request.user.username = email
            request.user.token = token
            response = {'authtoken': str(token), 'successmsg':'User updated successfully!'}

    return JsonResponse(response, status=200)



#API to upload education information
@swagger_auto_schema(
    method='post',
    request_body=schemas.education_info_request,
    responses={200: schemas.success_response, 400: schemas.error_response},
    operation_description="Upload education history. Requires authentication.",
    tags=['Candidate - Profile']
)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def education_info_upload(request):
    input_data = json.loads(request.body.decode("utf-8"))
    
    users_db = db.get_collection('users')
    user = users_db.find_one({'email':input_data['candidateemail']})
    if user == None:
        return JsonResponse({'errmsg':'User does not exist. You need to register first.'}, status=404)
    else:
        user = users_db.update_one({'email':input_data['candidateemail']},{"$set":{'education_history':input_data['data'], 'status':'education_info_upload'}})


    return JsonResponse({'successmsg':'Education details uploaded!'}, status=200)


#API to upload work experience information
@api_view(['POST','GET'])
@permission_classes([IsAuthenticated])
def work_experience_upload(request):
    input_data = json.loads(request.body.decode("utf-8"))
    work_experience_data = []
    certificates_data = []
    users_db = db.get_collection('users')
    certificates_db = db.get_collection('certificates')
    user = users_db.find_one({'email':input_data['email']})
    if user == None:
        return JsonResponse({'errmsg':'User does not exist. You need to register first.'})
    else:
        user_id = str(user['_id'])
        if 'work_experience' not in user and 'workexperience' in input_data:
            user = users_db.update_one({'email':input_data['email']},{"$set":{'work_experience':input_data['workexperience'],'status':'work_experience_upload'}})

        elif 'work_experience' in user and 'workexperience' in input_data:
            work_experience_data = user['work_experience']
            work_experience_data.append(input_data['workexperience'])
        
        if 'certificates' in input_data:
            certificates_user = certificates_db.find_one({'user_id':user_id})
            if certificates_user == None:
                certificates_user_credentials = {
                    'user_id':user_id,
                    'certificates': input_data['certificates']
                }
                certificates_db.insert_one(certificates_user_credentials)
            else:
                if 'certificates' in certificates_user:
                    certificates_data = certificates_user['certificates']
                    if len(input_data['certificates']) > 1:
                        for certificate in input_data['certificates']:
                            certificates_data.append(certificate)

                    certificates_user = certificates_db.update_one({'user_id':user_id}, {"$set":{'certificates':certificates_data}})
                else:
                    certificates_user = certificates_db.update_one({'user_id':user_id},{'$set':{'certificates':input_data['certificates']}})


    return JsonResponse({'successmsg':'Work experience uploaded!'})


#API to verify EMAIL OTP
@api_view(['POST','GET'])
def email_verify_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    otp = data.get('otp')
    email = data.get('email')
    phone_number = data.get('phonenumber')
    
    users_db = db.get_collection('users')
    
    if phone_number:
        user = users_db.find_one({"phone_no": str(phone_number), "email": str(email)})
    else:
        user = users_db.find_one({"email": str(email)})
        
    if not user:
        return JsonResponse({"errmsg": "User not found."})
        
    if user.get('email_otp') != str(otp):
        res = {"alertmsg":"Wrong OTP, please try again."}
    else:
        res = {"successmsg":"OTP verified!"}

    return JsonResponse(res)


#API to generate email otp
@api_view(['POST','GET'])
def email_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    phonenumber = data['phonenumber']
    users_db = db.get_collection('users')
    user_otp = generate_otp(data['email'])
    user = users_db.find_one({'phone_no':phonenumber})
    if user == None:
        return JsonResponse({'errmsg': 'User does not exist. You need to sign up first.'})
    else:
        user = users_db.update_one({"phone_no":phonenumber},{"$set":{'email_otp':str(user_otp),'email': data['email'],'status':'email_otp'}} )   
   
    
    response = f"Your otp is : {user_otp}"
    print(response)
    return JsonResponse({'otp':user_otp})


#API to send email along with otp (in progress)
@api_view(['POST','GET'])
def email_otp1(request):
    users_db = db.get_collection('users')
    phone_number = '1234567890'
    user = users_db.find_one({'phone_no':str(phone_number)})
    otp = generate_otp(phone_number)
    msg = f"""Hi there,\n 
The OTP to verify your account is {otp}.

-Team Ritehyre"""
    subject = "Ritehyre account verification"
    send_email("ashaharikar1234@gmail.com", msg, subject)
    return Response('email sent successfully')


#Function to send email
def send_email(email:str, message:str, subject:str):
    sender_email = 'ashritha@skygraphtech.com' 
    password = '#438Ashritha'
    email_message = MIMEMultipart()
    email_message['From'] = sender_email
    email_message['To'] = email
    email_message['Subject'] = subject
    body=MIMEText(message, 'plain')
    email_message.attach(body)
    try:
        with smtplib.SMTP('smtp.gmail.com', 587) as server:
            server.starttls()
            server.login(sender_email, password)
            server.sendmail(sender_email, email, email_message.as_string())
            return True
    except Exception as e:
        return str(e)




@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def candidate_profile(request):
    """
    GET  → Logged-in candidate profile
    POST → Recruiter/Admin fetch by candidateid
    """

    users_db = db.get_collection("users")

    # ================= POST (Recruiter/Admin) =================
    if request.method == "POST":
        candidate_id = request.data.get("candidateid")

        if not candidate_id:
            return Response(
                {"errmsg": "candidateid is required"},
                status=400
            )

        candidate = users_db.find_one(
            {"$or": [{"email": candidate_id}, {"phone_no": candidate_id}]},
            {"_id": 0}
        )

    # ================= GET (Logged-in Candidate) =================
    else:
        # Robust lookup for logged-in user
        auth_id = getattr(request.user, "email", None) or getattr(request.user, "phone_no", None) or request.user.username
        
        # Try finding by primary identifier
        candidate = users_db.find_one(
            {"$or": [
                {"email": auth_id}, 
                {"email": str(auth_id).lower()}, 
                {"phone_no": auth_id},
                {"phone_no": str(auth_id)}
            ]},
            {"_id": 0}
        )

        # Fallback: check if they have a phone number in their Django profile
        if not candidate:
            try:
                from .models import CandidateProfile
                profile = CandidateProfile.objects.filter(user=request.user).first()
                if profile and profile.phone_number:
                    candidate = users_db.find_one(
                        {"$or": [{"phone_no": profile.phone_number}, {"phone_no": str(profile.phone_number)}]},
                        {"_id": 0}
                    )
            except:
                pass

    # ================= NOT FOUND =================
    if not candidate:
        return Response(
            {"errmsg": f"Candidate profile not found for identifier: {auth_id}"},
            status=404
        )

    # ================= UPDATE STATUS =================
    if candidate.get("status") != "dashboard":
        users_db.update_one(
            {"$or": [
                {"email": candidate.get("email")},
                {"phone_no": candidate.get("phone_no")}
            ]},
            {"$set": {"status": "dashboard"}}
        )

    # ================= EXTRACT DATA =================
    extracted = candidate.get("extracted_data", {})

    # tokens - top-level field on user document (stored as string in MongoDB)
    tokens = 100
    try:
        raw_tokens = candidate.get("tokens")
        if raw_tokens is not None:
            tokens = int(float(str(raw_tokens)))
    except (ValueError, TypeError):
        pass
    
    response_data = {
    "name": candidate.get("name", ""),
    "email": candidate.get("email", ""),
    "phone_no": candidate.get("phone_no", ""),
    "age": candidate.get("age", ""),
    "gender": candidate.get("gender", ""),
    "occupation": candidate.get("occupation", ""),
    "address": candidate.get("address", ""),
    "city": candidate.get("city", ""),
    "state": candidate.get("state", ""),
    "zip": candidate.get("zip", ""),

    # resume
    "resume": candidate.get("resume", ""),

    # education
    "education_history": candidate.get("education_history", []),

    # work experience compiled from all sources
    "work_experience": candidate.get("extracted_data", {}).get("WorkExperience", []) + candidate.get("work_history", []),

    # image
    "image": candidate.get("image", ""),
    "profilepicture": candidate.get("image", ""),
    "profile_pic": f"http://127.0.0.1:8000/ritehyre/displayprofilepicture/?filename={candidate.get('image')}" if candidate.get("image") else "",

    # skills (prefer manually saved top-level field)
    "skills": candidate.get("skills") or candidate.get("extracted_data", {}).get("Skills", {}),

    # profile summary
    "profile_summary": candidate.get("profile_summary", ""),

    # career preferences
    "career_preferences": candidate.get("career_preferences", {}),

    # projects
    "projects": candidate.get("extracted_data", {}).get("projects", []),

    "status": candidate.get("status", ""),
    "extracted_data": candidate.get("extracted_data", {}),
    "tokens": tokens,
}

    return Response(response_data, status=200)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def candidate_profile_update(request):
    candidates_db = db.get_collection('candidates')

    # Parse JSON
    try:
        data = json.loads(request.body.decode("utf-8"))
    except:
        return JsonResponse({"errmsg": "Invalid JSON"}, status=400)

    candidate_id = data.get('candidateid')
    if not candidate_id:
        return JsonResponse({"errmsg": "Candidate ID required"}, status=400)

    # Lookup candidate by email or phone_no
    candidate = candidates_db.find_one({"email": candidate_id})
    if not candidate:
        candidate = candidates_db.find_one({"phone_no": candidate_id})
    if not candidate:
        return JsonResponse({"errmsg": "Candidate not found"}, status=404)

    # Field mapping used by frontend
    field_map = {
        "name": "name",
        "email": "email",
        "phone_number": "phone_no",
        "age": "age",
        "gender": "gender",
        "address": "address"
    }

    # Determine which field is being updated
    update_fields = {}
    for frontend_field, db_field in field_map.items():
        if frontend_field in data:
            value = data.get(frontend_field)
            if value is None or value == "":
                return JsonResponse({"errmsg": f"{frontend_field} cannot be empty"}, status=400)
            update_fields[db_field] = value
            break  # Only one field updates at a time

    if not update_fields:
        return JsonResponse({"errmsg": "No field to update"}, status=400)

    # Update in DB
    try:
        candidates_db.update_one(
            {"_id": ObjectId(candidate["_id"])},
            {"$set": update_fields}
        )
    except Exception as e:
        return JsonResponse({"errmsg": f"Update failed: {str(e)}"}, status=500)

    # Frontend expects `success` message key
    return JsonResponse({"success": "Profile updated successfully"}, status=200)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def edit_incomplete_data(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        client_type = data.get('client_type')
        edited_contents = data.get('edited_contents', {})
        extracted_doc = data.get('extracted_document', {})
        
        # Get identifier - prioritize body 'id' (passed by frontend) then authenticated user
        body_id = data.get('id')
        auth_id = getattr(request.user, "email", None) or getattr(request.user, "phone_no", None) or request.user.username
        lookup_id = body_id or auth_id
        
        print(f"DEBUG: edit_incomplete_data - lookup_id: {lookup_id}, auth_id: {auth_id}, client_type: {client_type}")
        
        if client_type == 'candidate':
            client_db = db.get_collection('users')
        elif client_type == 'recruiter':
            client_db = db.get_collection('recruiters')
        elif client_type == 'company':
            client_db = db.get_collection('companies')
        else:
            return JsonResponse({'errmsg': 'Invalid client type.'}, status=400)

        # 1. 🔍 Find the user - more robust search
        def find_user_robustly(identifier, collection):
            if not identifier: return None
            query = {'$or': [
                {'phone_no': str(identifier)}, 
                {'email': str(identifier)},
                {'email': str(identifier).lower()},
                {'company_email': str(identifier)},
                {'contact_email': str(identifier)}
            ]}
            if str(identifier).isdigit():
                query['$or'].append({'phone_no': int(identifier)})
            return collection.find_one(query)

        user = find_user_robustly(lookup_id, client_db)
        
        # 🔄 Fallback 1: Search in other collections with lookup_id
        if not user:
            for coll_name in ['users', 'recruiters', 'companies']:
                user = find_user_robustly(lookup_id, db.get_collection(coll_name))
                if user:
                    print(f"DEBUG: User found in fallback collection: {coll_name}")
                    client_db = db.get_collection(coll_name)
                    break
        
        # 🔄 Fallback 2: Try finding via Django Profiles (Candidate/Recruiter/Company)
        if not user:
            try:
                if client_type == 'candidate':
                    from .models import CandidateProfile
                    profile = CandidateProfile.objects.filter(user=request.user).first()
                    if profile and profile.phone_number:
                        user = find_user_robustly(profile.phone_number, client_db)
                
                elif client_type == 'recruiter':
                    from .models import Recruiter
                    profile = Recruiter.objects.filter(user=request.user).first()
                    if profile and profile.phonenumber:
                        user = find_user_robustly(profile.phonenumber, client_db)
                
                elif client_type == 'company':
                    from .models import Company
                    profile = Company.objects.filter(user=request.user).first()
                    if profile and profile.phonenumber:
                        user = find_user_robustly(profile.phonenumber, client_db)
            except:
                pass
        
        # 🔄 Fallback 3: Check identifiers in the body if auth identifier fails (useful if profile was recently updated/renamed)
        if not user:
            body_email = (
                edited_contents.get('email') or 
                extracted_doc.get('Personal_Information', {}).get('email') or
                edited_contents.get('company_email') or
                extracted_doc.get('company_email') or
                edited_contents.get('contact_email') or
                extracted_doc.get('contact_email')
            )
            body_phone = (
                edited_contents.get('phone_no') or 
                edited_contents.get('phone_number') or 
                extracted_doc.get('Personal_Information', {}).get('phone_Number') or
                edited_contents.get('phonenumber')
            )
            
            for identifier in [body_email, body_phone]:
                if not identifier or identifier == 'Not Specified': continue
                for coll_name in ['users', 'recruiters', 'companies']:
                    user = find_user_robustly(identifier, db.get_collection(coll_name))
                    if user:
                        print(f"DEBUG: User found via body identifier: {identifier} in {coll_name}")
                        client_db = db.get_collection(coll_name)
                        break
                if user: break

        if not user:
            return JsonResponse({'errmsg': f'User account not found for ID: {lookup_id}. Please ensure you are logged in correctly.'}, status=200)

        # 2. 🔄 Logic based on user type
        if client_type == 'candidate':
            # Update profile from edited contents (flat keys expected from FormFieldAdd)
            current_extracted = user.get('extracted_data', {})
            update_payload = {}
            
            for key, value in edited_contents.items():
                if not value or value == 'Not Specified': continue
                
                # Update root level fields if they exist
                if key in user or key in ['name', 'email', 'phone_no', 'age', 'gender', 'skills']:
                    update_payload[key] = value
                
                # Update nested Personal_Information
                if 'Personal_Information' in current_extracted:
                    if key in current_extracted['Personal_Information']:
                        current_extracted['Personal_Information'][key] = value
            
            if update_payload:
                client_db.update_one({'_id': user['_id']}, {'$set': update_payload})
            
            client_db.update_one({'_id': user['_id']}, {'$set': {'extracted_data': current_extracted}})
            return JsonResponse({'alertmsg': 'Your profile has been refined and saved successfully!', 'status': 'success'}, status=200)

        else:
            # For Recruiter/Company: Merge and finalize JD
            final_jd = extracted_doc.copy()
            final_jd.update(edited_contents)
            
            # Save the refined JD temporarily as 'last_refined_jd' so they don't lose work
            client_db.update_one({'_id': user['_id']}, {'$set': {'last_refined_jd': final_jd}})
            
            return JsonResponse({
                'alertmsg': 'JD refined successfully. You can now proceed to post this job.',
                'finalized_jd': final_jd,
                'status': 'success'
            }, status=200)

    except Exception as e:
        print("ERROR in edit_incomplete_data:", str(e))
        return JsonResponse({'errmsg': f'Failed to process data: {str(e)}'}, status=500)


def get_account_details(id,role):
    
    if role == 'candidate':
        client_db = db.get_collection('users')
    elif role == 'recruiter':
        client_db = db.get_collection('recruiters')
    elif role == 'company':
        client_db = db.get_collection('companies')
    else:
        return {'errmsg': 'Please specify the role'}
    
    client = client_db.find_one({'_id': ObjectId(id)})
    if client == None:
        return {'errmsg': 'User does not exist.'}
    else:
        client_details = dict(client)
        client_details.update({'_id':id})
        return {'successmsg': 'Details retrieved successfully', 'data':client_details}


@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def view_candidate_profile(request):
    """
    GET: Returns logged-in candidate profile
    POST: Returns profile for given candidate id (email or phone)
    """

    # ---------- GET: logged-in user ----------
    if request.method == "GET":
        # Use authenticated user email or phone
        user_id = getattr(request.user, "email", None) or getattr(request.user, "phone_no", None)
        if not user_id:
            return JsonResponse({"errmsg": "Authenticated user not found"}, status=401)

    # ---------- POST: recruiter fetch ----------
    else:
        if not request.body:
            return JsonResponse({"errmsg": "Empty request body"}, status=400)
        try:
            data = json.loads(request.body.decode("utf-8"))
            user_id = data.get("id")
            if not user_id:
                return JsonResponse({"errmsg": "Valid id is required"}, status=400)
        except json.JSONDecodeError:
            return JsonResponse({"errmsg": "Invalid JSON"}, status=400)

    # ---------- Fetch from DB ----------
    users_db = db.get_collection("users")
    user = users_db.find_one(
        {"$or": [{"email": user_id}, {"phone_no": user_id}]},
        {"_id": 0}
    )

    if not user:
        return JsonResponse({"errmsg": "User does not exist"}, status=404)

    # ---------- Prepare response ----------
    res = {
        "name": user.get("name", ""),
        "email": user.get("email", ""),
        "phone_number": user.get("phone_no", ""),
        "age": user.get("age", ""),
        "gender": user.get("gender", ""),
        "resume": user.get("resume", ""),
        "applications": user.get("applications", []),
        "status": user.get("status", ""),
        
    }

    return JsonResponse(res, status=200)



#API used by candidate to search for jobs
@api_view(['POST','GET'])
@permission_classes([IsAuthenticated])
def search_jobs(request):

    data = json.loads(request.body.decode("utf-8"))
    skill = (str(data['skills'])).lower()

    jobs_db = db.get_collection('jobs')
    jobs = jobs_db.find()
    existing_jobs = []

    for job in jobs:
        
        for singlejob,i in zip(range(0, (jobs.count())), range(0,(jobs.count()+1))):

            if (job['jobs'][str(i)]['data']['jobtitle']).lower() == skill or (skill in [x.lower() for x in job['jobs'][str(i)]['data'] ['keyskills']]):
                res = job['jobs'][str(i)]['data']

                res.update({'recruitername': job.get('poster_name', 'Recruiter')})
                res.update({'recruiterjobdesignation': job.get('job_designation', 'N/A')})
                res.update({'recruitercompanyname': job.get('company_name', 'N/A')})
                res.update({'recruiteremail': job.get('recruiter_email', 'N/A')})
                existing_jobs.append(res)

            elif (job['jobs'][str(i)]['data']['jobtitle']).lower() != skill or (skill not in  [x.lower() for x in job['jobs'][str(i)]['data'] ['keyskills']]):
                continue

            i += 1 

        if len(existing_jobs) == 0:
            response = {'errmsg':"Sorry, Jobs you're searching for does not exist in our database."}
        else:
            response = existing_jobs
    
    return Response(response)


#API used by candidate to apply to a job
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def apply_to_job(request):
    print("APPLY TO JOB DATA:", request.data)
    print("HEADERS:", request.headers)
    data = request.data
    job_id = data.get('jobid') or data.get('job_id')
    phonenumber = data.get('phonenumber')

    if not job_id:
        return Response({"errmsg": "Job ID is required"}, status=400)
    if not phonenumber:
        return Response({"errmsg": "User identifier (phone/email) is required"}, status=400)

    users_db = db.get_collection('users')
    jobs_db = db.get_collection('jobs')

    # Find candidate
    candidate = users_db.find_one({'phone_no': phonenumber}) or \
                users_db.find_one({'email': phonenumber})

    if not candidate:
        return Response({'errmsg': 'User account not found. Please log in again.'}, status=400)

    # Find job - support both legacy {job_id}_jd.job_id and new root job_id
    job_key = f"{job_id}_jd"
    job = jobs_db.find_one({
        "$or": [
            {f"{job_key}.job_id": job_id},
            {"job_id": job_id}
        ]
    })

    if not job:
        return Response({'errmsg': 'Job not found'}, status=400)

    applies_field = f'{job_id}_applies'
    all_applies = job.get(applies_field, [])

    candidate_id = str(candidate['_id'])

    # Prevent duplicate apply
    for application in all_applies:
        if application.get('candidateid') == candidate_id:
            return Response(
                {'alertmsg': 'You have already applied to this job!'},
                status=200
            )

    candidate_details = {
        'candidateid': candidate_id,
        'gender': candidate.get('gender', ''),
        'age': candidate.get('age', ''),
        'resume': candidate.get('resume', ''),
        'applied_time': datetime.datetime.utcnow().isoformat(),
        'application_id': str(uuid.uuid4()),
        'status': 'applied'
    }

    jobs_db.update_one(
        {'_id': job['_id']},
        {'$push': {applies_field: candidate_details}}
    )

    return Response(
        {'msg': 'Applied to the job successfully'},
        status=200
    )




@api_view(['POST'])
@permission_classes([IsAuthenticated])
def change_password(request):
    try:
        # Use request.data for robust parsing in DRF
        data = request.data
        id_value = data.get('id')
        user_type = data.get('type')
        old_password = data.get('oldpassword')
        new_password = data.get('newpassword')
        confirm_password = data.get('confirmpassword')

        if not all([id_value, user_type, old_password, new_password, confirm_password]):
            return JsonResponse({'errmsg': 'Missing required fields.'}, status=400)

        # 1. Select the correct collection
        if user_type == 'candidate':
            collection = db.get_collection('users')
        elif user_type == 'recruiter':
            collection = db.get_collection('recruiters')
        elif user_type == 'company':
            collection = db.get_collection('companies')
        else:
            return JsonResponse({'errmsg': 'Invalid user type.'}, status=400)

        # 2. Find user
        # Try finding by authenticated user identifiers first (more secure)
        auth_email = getattr(request.user, 'email', None)
        auth_username = getattr(request.user, 'username', None)
        
        search_query = {'$or': []}
        if auth_email: search_query['$or'].append({'email': auth_email})
        if auth_username: search_query['$or'].append({'phone_no': auth_username})
        
        # Add the provided id_value as fallback
        id_str = str(id_value).strip()
        search_query['$or'].extend([{'phone_no': id_str}, {'email': id_str}])
        if user_type == 'recruiter':
            search_query['$or'].append({'phone_number': id_str})

        user = collection.find_one(search_query)

        if not user:
            return JsonResponse({'errmsg': 'User not found.'}, status=404)

        # 3. Validations
        if not verify_password(old_password, user.get('password')):
            return JsonResponse({'errmsg': 'Incorrect old password.'}, status=400)

        if new_password != confirm_password:
            return JsonResponse({'errmsg': 'New password and confirm passwords do not match.'}, status=400)

        if old_password == new_password:
            return JsonResponse({'alertmsg': 'New password cannot be the same as old password.'}, status=400)

        # 4. Hash and Update MongoDB
        hashed_password = make_password(new_password)
        collection.update_one({'_id': user['_id']}, {'$set': {'password': hashed_password}})

        # 5. Sync with Django User
        try:
            django_user = request.user
            if not django_user.is_authenticated:
                 # Fallback if somehow lost session
                 django_user = User.objects.filter(Q(email=user.get('email')) | Q(username=user.get('phone_no'))).first()
            
            if django_user:
                django_user.set_password(new_password)
                django_user.save()
        except Exception as e:
            print(f"Warning: Could not sync Django password: {e}")

        return JsonResponse({'successmsg': 'Password has been changed successfully.'}, status=200)

    except Exception as e:
        print("ERROR in change_password:", str(e))
        return JsonResponse({'errmsg': str(e)}, status=500)
# =============================================================================
# get_all_jobs - Retrieve all job listings
# Endpoint: GET /getalljobs/
# Description: Returns all job postings from database with recruiter details.
#              Requires authentication.
# Response: { all_jobs: [...], recruiter_data: [...] }
# =============================================================================
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_all_jobs(request):
    data = json.loads(request.body.decode("utf-8"))
    user_id = data['id']
    users_db = db.get_collection('users')
    user = users_db.find_one({'$or': [{'phone_no': user_id}, {'email': user_id}]})
    
    if user == None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)

    # Fetch pre-existing CCFR scores for this user to show on the homepage
    candidate_oid = str(user['_id'])
    compatibility_db = db.get_collection('compatibility_scores')
    comp_entry = compatibility_db.find_one({'user_id': candidate_oid})

    # 1. Unified extraction logic: look for extracted_data at top-level OR inside resume dict
    resume_data = user.get('extracted_data')
    is_top_level = True
    
    if not resume_data:
        resume_field = user.get('resume')
        if isinstance(resume_field, dict):
            resume_data = resume_field.get('extracted_data')
            is_top_level = False
            
    if not resume_data:
        return JsonResponse({'alertmsg': 'Please upload your resume to get matching jobs.'}, status=200)

    # --- Pre-calculate resume data once (Backfill domains if missing) ---
    if not resume_data.get('domains'):
        resume_domain_info = functions.get_resume_domains(resume_data)
        resume_data['domains'] = resume_domain_info['domains']
        
        if is_top_level:
            users_db.update_one(
                {'_id': user['_id']},
                {'$set': {'extracted_data.domains': resume_data['domains']}}
            )
        else:
            users_db.update_one(
                {'_id': user['_id']},
                {'$set': {'resume.extracted_data.domains': resume_data['domains']}}
            )

    precomputed_resume_domains = resume_data.get('domains', [])
    precomputed_resume_corpus = functions.build_resume_text_corpus(resume_data)
    precomputed_resume_skill_keywords = []
    skills_snapshot = resume_data.get('Skills', {})
    for tech_skill in skills_snapshot.get('technicalSkills', []):
        for kw in tech_skill.get('keywords', []):
            precomputed_resume_skill_keywords.append(kw.lower())
    for soft in skills_snapshot.get('softSkills', []):
        precomputed_resume_skill_keywords.append(soft.lower())

    jobs_db = db.get_collection('jobs')
    jobs_list = list(jobs_db.find())
    
    if not jobs_list:
        return JsonResponse({'errmsg': 'No jobs have been uploaded yet.'}, status=200)

    def process_job_item(task):
        jd_val = task['jd_val']
        doc = task['doc']
        key = task['key']
        top_level_title = task['top_level_title']
        comp_entry = task.get('comp_entry')
        candidate_oid = task.get('candidate_oid')

        # Ensure JD has domains
        if not jd_val.get('domains'):
            jd_domain_info = functions.get_jd_domains(jd_val)
            jd_val['domains'] = jd_domain_info['domains']
            # Update DB (threading handles this fine)
            if key:
                db.get_collection('jobs').update_one({'_id': doc['_id']}, {'$set': {key: jd_val}})
            else:
                db.get_collection('jobs').update_one({'_id': doc['_id']}, {'$set': {'domains': jd_domain_info['domains']}})

        # Run matching (using simplified signature from functions.py)
        result = functions.match_jd_resume(
            jd_val, resume_data, 
            domain_top_n=3
        )

        # Check if user already applied
        job_id = jd_val.get('job_id')
        user_already_applied = False
        if candidate_oid:
            applies_field = f'{job_id}_applies'
            all_applies = doc.get(applies_field, []) or doc.get('applies', [])
            if any(app.get('candidateid') == candidate_oid for app in all_applies):
                user_already_applied = True

        # STRICT ALIGNMENT WITH SPEC:
        # 1. Domain Pre-Filtering (Overlap must exist)
        # 2. Match Threshold (Score >= 75%)
        domain_matched = result.get('domain_match', False)
        match_score = result.get('match_score', 0)
        all_matched_skills = result.get('matching_skills', [])

        if domain_matched and match_score >= 75:
            jd_val['match_score'] = match_score
            
            # Fix title - ensure it is never empty
            current_title = jd_val.get('job_title') or jd_val.get('jobdesignation') or jd_val.get('jobtitle')
            if not current_title or str(current_title).strip() == "":
                jd_val['job_title'] = top_level_title or 'Untitled Job'
            else:
                jd_val['job_title'] = current_title

            jd_val['domain_matched'] = domain_matched
            jd_val['matching_domains'] = result.get('overlapping_domains', [])
            jd_val['matching_skills'] = all_matched_skills[:12]

            # Attach cached CCFR score if available
            # Normalize exactly like candidate_compatibility does
            job_id = jd_val.get('job_id') or jd_val.get('Job Id') or jd_val.get('jobid')
            company_name = doc.get('company_name') or jd_val.get('company_name') or jd_val.get('Company Name') or jd_val.get('companyname')
            
            # Standardize "Not Specified" or "N/A" to "Unknown" to match CCFR cache keys
            if not company_name or str(company_name).lower() in ['not specified', 'n/a', 'unknown', 'confidential']:
                company_name = 'Unknown'
            
            if comp_entry and job_id:
                safe_company = str(company_name).replace(" ", "-").replace(".", "")
                safe_job_id = str(job_id).replace(" ", "-").replace(".", "")
                report_key = f"{safe_company}-{safe_job_id}_fit_report"
                
                cached_data = comp_entry.get(report_key)
                if cached_data:
                    jd_val['ccfr_score'] = cached_data.get('ccfr_score')
            
            # Propagate date fields from parent doc into jd_val
            # Ensure we always have a valid date string for the frontend
            if not jd_val.get('posted_on'):
                jd_val['posted_on'] = doc.get('posted_on') or doc.get('posted_date') or ""
            
            if not jd_val.get('created_at'):
                created = doc.get('created_at')
                if created:
                    jd_val['created_at'] = created.isoformat() if hasattr(created, 'isoformat') else str(created)
                else:
                    # Fallback: extract timestamp from MongoDB ObjectId
                    try:
                        jd_val['created_at'] = doc['_id'].generation_time.isoformat()
                    except Exception:
                        jd_val['created_at'] = ""

            # Ensure posted_on has a fallback if both it and created_at are missing
            if not jd_val['posted_on'] and jd_val.get('created_at'):
                jd_val['posted_on'] = jd_val['created_at']
            elif not jd_val['posted_on']:
                 try:
                     jd_val['posted_on'] = doc['_id'].generation_time.strftime("%d %b %Y")
                 except:
                     jd_val['posted_on'] = ""

            # Propagate gender preference if specified
            for gf in ['gender_preference', 'gender_specified', 'genderpreference', 'applicablefor', 'gender']:
                val = jd_val.get(gf) or doc.get(gf)
                if val and str(val).lower() not in ['', 'not specified', 'n/a', 'none']:
                    jd_val['gender'] = val
                    break

            return {
                'jd': jd_val, 
                'doc_id': str(doc['_id']),
                'recruiter_info': {
                    'recruiter_name': doc.get('poster_name', 'Recruiter'),
                    'company_name': doc.get('company_name', 'N/A'),
                    'recruiter_email': doc.get('recruiter_email', 'N/A'),
                    'job_designation': doc.get('job_designation', 'N/A')
                }
            }
        
        return None

    # Flatten JDs into tasks
    tasks = []
    for doc in jobs_list:
        top_level_title = doc.get('job_designation') or doc.get('job_title') or doc.get('jobtitle')
        jd_found = False
        for key, value in doc.items():
            if (key.endswith('_jd') or key.endswith('_jb')) and isinstance(value, dict):
                tasks.append({
                    'jd_val': value,
                    'doc': doc,
                    'key': key,
                    'top_level_title': top_level_title,
                    'comp_entry': comp_entry,
                    'candidate_oid': candidate_oid
                })
                jd_found = True
                
        if not jd_found and 'job_id' in doc:
            jd_val = {k: v for k, v in doc.items() if k != '_id'}
            tasks.append({
                'jd_val': jd_val,
                'doc': doc,
                'key': None,
                'top_level_title': top_level_title,
                'comp_entry': comp_entry,
                'candidate_oid': candidate_oid
            })

    # Parallel execution
    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(process_job_item, tasks))

    all_jobs = []
    recruiter_data = []
    doc_ids_added_to_recruiter = set()

    for res in results:
        if res:
            all_jobs.append(res['jd'])
            # Mimic original logic: add recruiter details once per doc if any JD matched
            if res['doc_id'] not in doc_ids_added_to_recruiter:
                recruiter_data.append(res['recruiter_info'])
                doc_ids_added_to_recruiter.add(res['doc_id'])

    if not all_jobs:
        return JsonResponse({'alertmsg': 'No jobs matching your profile were found.'}, status=200)

    # Sort and return
    all_jobs.sort(key=lambda x: x.get('match_score', 0), reverse=True)
    candidate_domains = precomputed_resume_domains

    return Response({
        'all_jobs': all_jobs, 
        'recruiter_data': recruiter_data,
        'candidate_domains': candidate_domains
    }, status=200)




# API to get the info of all companies from the database
@api_view(['GET'])
@permission_classes([AllowAny])
def get_all_companies(request):
    companies_db = db.get_collection('companies')
    companies = companies_db.find()

    result = []
    for company in companies:
        result.append({
            "company_id": str(company.get("_id")),
            "company_name": (
                company.get("company_name")
                or company.get("companyname")
                or company.get("name", "")
            ),
            "company_website": company.get("company_website", ""),
            "email": company.get("email", ""),
            "industry": company.get("industry_sector", ""),
            "city": company.get("city", ""),
        })

    return Response(result)



# API to get the info of all jobs posted by a company
@permission_classes([IsAuthenticated])
@api_view(['POST'])
def jobs_posted_by_company(request):
    company_id = request.data.get('company_id')

    if not company_id:
        return JsonResponse({'message': 'Company ID is required.'}, status=400)

    jobs_db = db.get_collection('jobs')

    # IMPORTANT: poster_id is stored as STRING in MongoDB
    job_records = list(jobs_db.find({'poster_id': company_id}))

    if not job_records:
        return JsonResponse({'message': 'No jobs posted yet.'})

    job_list = []
    for job in job_records:
        jd_found = False
        # Check for legacy nested job fields (ending in _jd)
        for field, value in job.items():
            if field.endswith('_jd') and isinstance(value, dict):
                # Ensure job_id is present
                if 'job_id' not in value:
                    parts = field.split('_')
                    if len(parts) > 0:
                        value['job_id'] = parts[0]
                
                # Normalize common field names for detailed view
                if 'job_title' in value and 'jobdesignation' not in value:
                    value['jobdesignation'] = value['job_title']
                if 'salary' in value and 'ctc' not in value:
                    value['ctc'] = value['salary']
                if 'location' in value and 'joblocation' not in value:
                    value['joblocation'] = value['location']
                
                job_list.append(value)
                jd_found = True
        
        # If no legacy _jd field, use the top-level document
        if not jd_found:
            job['_id'] = str(job['_id'])
            # Normalize common field names for detailed view
            if 'job_title' in job and 'jobdesignation' not in job:
                job['jobdesignation'] = job['job_title']
            if 'jobtitle' in job and 'jobdesignation' not in job:
                job['jobdesignation'] = job['jobtitle']
            
            # Map common variants for consistency
            if 'salary' in job and 'ctc' not in job:
                job['ctc'] = job['salary']
            if 'location' in job and 'joblocation' not in job:
                job['joblocation'] = job['location']
            if 'requiredexperience' in job and 'overallexperience' not in job:
                job['overallexperience'] = job['requiredexperience']
                
            job_list.append(job)

    return JsonResponse({'jobs': job_list})


# API to change the phone number of the candidate/recruiter/company
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def change_phone_number(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        old_phone = data.get('oldphonenumber')
        new_phone = data.get('newphonenumber')
        user_type = data.get('type')

        if not all([old_phone, new_phone, user_type]):
            return JsonResponse({'errmsg': 'Missing required fields.'}, status=400)

        # 1. Select collection
        if user_type == 'candidate':
            collection = db.get_collection('users')
        elif user_type == 'recruiter':
            collection = db.get_collection('recruiters')
        elif user_type == 'company':
            collection = db.get_collection('companies')
        else:
            return JsonResponse({'errmsg': 'Invalid user type.'}, status=400)

        # 2. Find user by current id/phone
        user = collection.find_one({'$or': [{'phone_no': old_phone}, {'email': old_phone}]}) or \
               (collection.find_one({'phone_number': old_phone}) if user_type == 'recruiter' else None)

        if not user:
            return JsonResponse({'errmsg': 'User does not exist. Please register first.'}, status=404)

        # 3. Update MongoDB
        # Standardize on 'phone_no' but handle recruiter 'phone_number' if that's what's used
        update_field = 'phone_number' if (user_type == 'recruiter' and 'phone_number' in user) else 'phone_no'
        collection.update_one({'_id': user['_id']}, {'$set': {update_field: new_phone}})

        # 4. Sync with Django User (if username was the old phone)
        try:
            from django.contrib.auth.models import User
            django_user = User.objects.filter(username=old_phone).first()
            if django_user:
                django_user.username = new_phone
                django_user.save()
        except Exception as e:
            print(f"Warning: Could not sync Django username: {e}")

        return JsonResponse({'successmsg': 'Phone Number has been successfully changed.'}, status=200)

    except Exception as e:
        print("ERROR:", str(e))
        return JsonResponse({'errmsg': str(e)}, status=500)


#API that records the history of the client(Candidate, Recruiter, Company)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def record_user_history(request):
    try:
        data = request.data  

        user_type = data.get("user_type")
        user_id = data.get("user_id")
        pathname = data.get("pathname")
        event = data.get("event")

        if not all([user_type, user_id, pathname, event]):
            return JsonResponse(
                {"msg": "Invalid request data"}, status=400
            )

       
        if user_type == "candidate":
            client_db = db.get_collection("users")
        elif user_type == "recruiter":
            client_db = db.get_collection("recruiters")
        elif user_type == "company":
            client_db = db.get_collection("companies")
        else:
            return JsonResponse({"msg": "Invalid user type"}, status=400)

        
        client = client_db.find_one(
            {"$or": [{"phone_no": user_id}, {"email": user_id}]}
        )

        if not client:
            return JsonResponse(
                {"msg": "User does not exist. Please register first."},
                status=404,
            )

        
        user_history = client.get("user_history", [])

        if event == "login":
            if pathname not in user_history:
                user_history.append(pathname)

        elif event == "logout":
            user_history = []

        
        client_db.update_one(
            {"_id": client["_id"]},
            {"$set": {"user_history": user_history}},
        )

        return JsonResponse({"msg": "User history recorded successfully"})

    except Exception as e:
        print("User history error:", str(e))
        return JsonResponse(
            {"msg": "Internal server error"}, status=500
        )


@csrf_exempt
def display_profile_picture(request):
    """Serve an uploaded profile picture by filename."""
    import mimetypes
    filename = request.GET.get('filename', '')
    if not filename:
        return JsonResponse({'errmsg': 'No filename provided'}, status=400)

    file_path = f'D:/ritehyre/develop/ritehyre draft 01/ritehyrefrontend/src/uploaded_images/{filename}'
    if not os.path.exists(file_path):
        # Fallback to previous known location
        file_path = f'C:/ritehyre/todo-app/todo-app/ritehyre-backend/ritehyre/media/uploaded_images/{filename}'
        if not os.path.exists(file_path):
            return JsonResponse({'errmsg': 'Image not found'}, status=404)

    content_type, _ = mimetypes.guess_type(file_path)
    if content_type is None:
        content_type = 'application/octet-stream'

    with open(file_path, 'rb') as f:
        return HttpResponse(f.read(), content_type=content_type)


@api_view(['POST'])
def resume_upload_ai(request):
    if 'selectedfile' not in request.FILES:
        return HttpResponse("No file found in request", status=400)
    
    api_key = os.getenv("PERPLEXITY_API_KEY")

    file_obj = request.FILES.get('selectedfile')
    
    filename = file_obj.name
    
    registration_event = request.POST.get('event')
    id = request.POST.get('id')
    
    if registration_event != None:
        users_db = db.get_collection('users')
        user = users_db.find_one({'phone_no': id})
        if user == None:
            user = users_db.find_one({'email': id})

    # ================= TOKEN CHECK =================
    # Block resume upload if candidate has less than 50 tokens
    users_db = db.get_collection('users')
    token_user = users_db.find_one({'phone_no': id}) or users_db.find_one({'email': id})
    if token_user:
        raw_token_value = token_user.get('tokens')
        print(f"[TOKEN CHECK] User ID: {id}, Raw tokens from DB: {raw_token_value}, Type: {type(raw_token_value)}")
        try:
            user_tokens = int(float(str(raw_token_value))) if raw_token_value is not None else 100
        except (ValueError, TypeError):
            user_tokens = 100
        print(f"[TOKEN CHECK] Parsed token value: {user_tokens}, Allowed: {user_tokens >= 50}")
        if user_tokens < 50:
            return JsonResponse({
                'errmsg': f'Insufficient token balance ({user_tokens}). You need at least 50 tokens to upload a resume.'
            }, status=403)
    else:
        print(f"[TOKEN CHECK] No user found for id: {id}")
       
    file_extension = os.path.splitext(filename)[1].lower()
    if file_extension == '.txt':
        content = file_obj.read().decode('utf-8')
            
            
    elif file_extension == '.pdf':
        jd_reader = PdfReader(file_obj)
        page = jd_reader.pages
        content = ''
        for p in page:
            content += p.extract_text()
                
    elif file_extension == '.docx':
        jd_file = Document(file_obj)
        content = ''
            
        for paragraph in jd_file.paragraphs:
            content += paragraph.text + '\n'

    else:
        return JsonResponse({'errmsg': "Unsupported file type. Supported types: .txt, .pdf, .docx", 'supported_types': "Supported types: .txt, .pdf, .docx"}, status=400)


    resume_extraction_prompt = """I want the response in the following format. Personal_Information": {
        "full_Name": "",
        "email": "",
        "phone_Number": "",
        "location": "",
        "linkedin_Profile": "",
        "date_Of_Birth": "",
        "current_Designation": ""
    },
    "summaryOrObjective": "",
    "WorkExperience": [
        {
            "jobTitle": "",
            "companyName": "",
            "location": "",
            "startDate": "",
            "endDate": "",
            "responsibilitiesAndAchievements": []
        }
    ],
    "Education_history": [
        {
            "degree": "",
            "institution": "",
            "duration": "",
            "gpaOrPercentage": ""
        }
    ],
    "Skills": {
        "technicalSkills": [
            {
                "category": "",
                "keywords": []
            }
        ],
        "softSkills": []
    },
    "spoken_languages": [
        {
            "language": "",
            "fluency": ""
        }
    ],
    "projects": [
        {
            "projectName": "",
            "type": "work" or "personal",
            "role": "",
            "technologiesUsed": "",
            "description": "",
            "url": ""
        }
    ],
    "certifications": [
        {
            "name": "",
            "issuer": "",
            "dateIssued": "",
            "expirationDate": "",
            "licenseNumber": "",
            "certification_link": ""
        }
    ],
    "awardsAndHonors": [
        {
            "title": "",
            "issuer": "",
            "date": "",
            "description": ""
        }
    ],
    "publications": [
        {
            "title": "",
            "journal": "",
            "date": "",
            "url": ""
        }
    ],
    "references": "",
    "declaration": ""
} Replace null with 'Not Specified' """ + f" File content: {content}"

    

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
        "content": resume_extraction_prompt
    },
    ]
    client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")

# chat completion without streaming
    response = client.chat.completions.create(
        model="sonar-pro",
        messages=prompt_message,
    )


    extracted_data = response.choices[0].message.content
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
        else:
          return JsonResponse({"alertmsg": "Please try to upload the document once again."})

    
    # Identify the user early and robustly
    users_db = db.get_collection('users')
    user_id_val = request.data.get('id') or request.POST.get('id') or getattr(request.user, 'email', None) or request.user.username
    
    # Try to find user and set search key
    target_search_key = 'phone_no'
    user_doc = users_db.find_one({'$or': [{'phone_no': user_id_val}, {'phone_no': str(user_id_val)}]})
    if user_doc is None:
        user_doc = users_db.find_one({'$or': [{'email': user_id_val}, {'email': str(user_id_val).lower()}]})
        target_search_key = 'email'
        
    if user_doc is None:
        # Fallback to Django profile if authenticated
        if request.user.is_authenticated:
            try:
                from .models import CandidateProfile
                profile = CandidateProfile.objects.filter(user=request.user).first()
                if profile and profile.phone_number:
                    user_doc = users_db.find_one({'$or': [{'phone_no': profile.phone_number}, {'phone_no': str(profile.phone_number)}]})
                    if user_doc:
                        user_id_val = profile.phone_number
                        target_search_key = 'phone_no'
            except:
                pass

    if user_doc is None:
        return JsonResponse({'errmsg': f'User account not found based on identifier: {user_id_val}'}, status=404)

    # Auto-populate occupation from extracted data
    occupation = extracted_data.get('Personal_Information', {}).get('current_Designation')
    if (not occupation or occupation == "Not Specified") and extracted_data.get('WorkExperience'):
        occupation = extracted_data['WorkExperience'][0].get('jobTitle')
    
    # Sync extracted data with top-level fields
    personal_info = extracted_data.get('Personal_Information', {})
    update_data = {'extracted_data': extracted_data}
    
    if personal_info.get('full_Name') and personal_info.get('full_Name') != "Not Specified":
        update_data['name'] = personal_info.get('full_Name')
    if personal_info.get('email') and personal_info.get('email') != "Not Specified":
        update_data['email'] = personal_info.get('email')
    if personal_info.get('gender') and personal_info.get('gender') != "Not Specified":
        update_data['gender'] = personal_info.get('gender')
    if personal_info.get('address') and personal_info.get('address') != "Not Specified":
        update_data['address'] = personal_info.get('address')
        
    if extracted_data.get('Skills') and extracted_data['Skills'] != "Not Specified":
        skills_raw = extracted_data.get('Skills', [])
        all_s = []
        if isinstance(skills_raw, list):
            all_s = [s for s in skills_raw if isinstance(s, str)]
        elif isinstance(skills_raw, dict):
            # Flatten technicalSkills keywords and softSkills
            tech = skills_raw.get('technicalSkills', [])
            if isinstance(tech, list):
                for item in tech:
                    if isinstance(item, dict) and 'keywords' in item:
                        all_s.extend([k for k in item['keywords'] if isinstance(k, str)])
            soft = skills_raw.get('softSkills', [])
            if isinstance(soft, list):
                all_s.extend([s for s in soft if isinstance(s, str)])
            
        if all_s:
            update_data['skills'] = list(set(all_s))

    # Robust Education Extraction
    education_raw = extracted_data.get('Education_history') or extracted_data.get('education_history') or extracted_data.get('Education') or extracted_data.get('education')
    
    if education_raw and isinstance(education_raw, list) and education_raw != "Not Specified":
        edu_list = []
        for edu in education_raw:
            if isinstance(edu, dict):
                mapped_edu = {
                    "courseName": edu.get('degree') or edu.get('courseName') or edu.get('qualification') or '',
                    "collegeName": edu.get('institution') or edu.get('collegeName') or edu.get('schoolName') or '',
                    "grade": edu.get('gpaOrPercentage') or edu.get('grade') or '',
                    "courseType": "Full Time",
                }
                duration = edu.get('duration') or edu.get('passingYear') or ''
                if duration and "-" in str(duration):
                    mapped_edu["endYear"] = str(duration).split("-")[-1].strip()
                    mapped_edu["startYear"] = str(duration).split("-")[0].strip()
                elif duration:
                    mapped_edu["endYear"] = str(duration)
                edu_list.append(mapped_edu)
        if edu_list:
            update_data['education_history'] = edu_list

    work_list = []
    if extracted_data.get('WorkExperience') and extracted_data['WorkExperience'] != "Not Specified":
        for work in extracted_data['WorkExperience']:
             if isinstance(work, dict):
                mapped_work = {
                    "title": work.get('jobTitle', ''),
                    "company": work.get('companyName', ''),
                    "location": work.get('location', ''),
                    "isCurrent": "Present" in str(work.get('endDate', '')),
                }
                # Split startDate/endDate "Month YYYY"
                s = str(work.get('startDate', '')).split()
                if len(s) >= 2:
                    mapped_work["startMonth"], mapped_work["startYear"] = s[0], s[1]
                elif len(s) == 1:
                    mapped_work["startYear"] = s[0]
                
                e = str(work.get('endDate', '')).split()
                if not mapped_work["isCurrent"]:
                    if len(e) >= 2:
                        mapped_work["endMonth"], mapped_work["endYear"] = e[0], e[1]
                    elif len(e) == 1:
                        mapped_work["endYear"] = e[0]
                work_list.append(mapped_work)
        
        if work_list:
            update_data['occupation_history'] = work_list
            # Set top-level occupation as JSON string for the profile card
            update_data['occupation'] = json.dumps(work_list[0])

    if extracted_data.get('summaryOrObjective') and extracted_data['summaryOrObjective'] != "Not Specified":
        update_data['profile_summary'] = extracted_data.get('summaryOrObjective')

    users_db.update_one({'_id': user_doc['_id']}, {'$set': update_data})
    
    # Sync with Django User if possible
    if request.user.is_authenticated:
        try:
            d_user = request.user
            new_email = update_data.get('email')
            if new_email and new_email != d_user.email:
                d_user.email = new_email
                d_user.save()
        except:
            pass

    fields_with_null_values = get_null_fields(extracted_data, event='whole', file='resume')
    
    if registration_event == None:
        return JsonResponse({'successmsg': 'Resume extracted successfully!', 'data': extracted_data, 'null_fields': fields_with_null_values}, status=200)
    else:
        return JsonResponse({'successmsg': 'Resume extracted successfully!'}, status=200)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def candidate_compatibility(request):
    data = json.loads(request.body.decode("utf-8"))
    api_key = os.getenv("PERPLEXITY_API_KEY")
    
    users_db = db.get_collection('users')
    search_id = str(data.get('id', '')).strip()
    
    query = {
        '$or': [
            {'phone_no': search_id},
            {'email': search_id},
            {'email': search_id.lower()}
        ]
    }
    
    if search_id.isdigit():
        query['$or'].append({'phone_no': int(search_id)})
        
    user = users_db.find_one(query)
    
    if user == None:
        return JsonResponse({'errmsg': 'User does not exist. Please register first.'}, status=404)
    
    if 'extracted_data' not in user:
        return JsonResponse({'alertmsg': 'Please upload your resume first.'}, status=400)
    else:
        extracted_data = user['extracted_data']
        candidate_id = str(user['_id'])
        # Robustly extract company_name and job_id
        jd = data.get('job_details', {})
        if not isinstance(jd, dict): jd = {}
        
        company_name = jd.get('company_name') or jd.get('Company Name') or jd.get('companyname')
        if not company_name or str(company_name).lower() in ['not specified', 'n/a', 'unknown', 'confidential']:
            company_name = 'Unknown'
            
        job_id = str(jd.get('job_id') or jd.get('Job Id') or jd.get('jobid') or 'Unknown')
        
        # Normalize for consistent DB keys (remove dots and spaces)
        safe_company = company_name.replace(" ", "-").replace(".", "")
        safe_job_id = job_id.replace(" ", "-").replace(".", "")
        report_key = f"{safe_company}-{safe_job_id}_fit_report"
        
        compatibility_db = db.get_collection('compatibility_scores')
        
        try:
            force_refresh = data.get('force_refresh', False)
            compatibility_collection_entry = compatibility_db.find_one({'user_id': candidate_id})
            
            if compatibility_collection_entry and not force_refresh:
                if report_key in compatibility_collection_entry:
                    cached_data = compatibility_collection_entry[report_key]
                    cached_extracted_data = cached_data.get('fit_report')
                    cached_ccfr_score = cached_data.get('ccfr_score')
                    
                    if cached_extracted_data and cached_ccfr_score is not None:
                        fit_report_scores = {
                            'fit_score': cached_extracted_data['fit_score']['score_percentage'],
                            'experience_relevance_index_score': cached_extracted_data['experience_relevence_index']['score_percentage'],
                            'role_score': cached_extracted_data['role_score']['score_percentage'],
                            'proficiency_must_have_score': cached_extracted_data['qualifications_and_experience_scores']['proficiency_must_have_score'],
                            'proficiency_good_to_have_score': cached_extracted_data['qualifications_and_experience_scores']['proficiency_good_to_have_score'],
                            'domain_fit_score': cached_extracted_data['domain_fit_score']['score_percentage'],
                            'soft_score': cached_extracted_data['soft_score']['score_percentage'],
                            'CCFR Total Score': cached_ccfr_score
                        }
                        return JsonResponse({
                            'successmsg': 'Compatibility assessment was successful.',
                            'full_report': cached_extracted_data,
                            'scores': [fit_report_scores]
                        })
            
            compatibility_check_prompt = """You will be provided with JD and Resume in the form of JSON objects. Analyze both the files and give me compatability assessment of the resume with JD. The Compatibility assessment should be categorized into Overall compatability, compatability by roles and responsibilities, compatability of about the role with candidate's current work responsibilities, The compatibility score must be in percentage. Below the percentage, provide the reason why the candidate is not 100 percent compatible. Compare the required experience against total work experience of the candidate. Give the output in the form of JSON object. Give the response in the following format: {
    "fit_score": {
      "score_percentage": int,
      "fit_score_summary": str,
      "fit_score_reasons_for_not_100_percent": [str, str, ...],
      "tips_to_improve_fit_score": [str, str, ...],
      "pointers_that_affect_fit_score" : [str, str, ...]
    },
    "experience_relevence_index": {
      "score_percentage": int,
      "analysis": str,
      "tips_to_improve_experience_relevance_index" : [str, str, ...],
      "pointers_that_affect_experience_relevance_index" : [str, str, ...]
    },
    "role_score": {
      "score_percentage": int,
      "analysis": str,
      "tips_to_improve_role_score" : [str, str, ...],
      "pointers_that_affect_role_score": [str, str, ...]
    },
    "qualifications_and_experience_scores": {
      "proficiency_must_have_score": int,
      "proficiency_good_to_have_score": 80,
      "analysis_of_must_have_score": str,
      "analysis_of_good_to_have_score": str,
      "tips_to_improve_must_have_score": [str, str, ...],
      "tips_to_improve_good_to_have_score": [str, str, ...],
      "pointers_that_affect_must_have_score": [str, str, ...],
      "pointers_that_affect_good_to_have_score": [str, str,...]  
    },
    "domain_fit_score": {
      "score_percentage": int,
      "analysis": str,
      "tips_to_improve_domain_fit_score": [str, str, ...],
      "pointers_that_affect_domain_fit_score":[str, str, ...]
    },
    "soft_score": {
      "score_percentage": int,
      "analysis": str,
      "tips_to_improve_soft_score":[str, str, ...],
      "pointers_that_affect_soft_score": [str, str,...]
    },
    "candidate_eligibility_reasons" : [str, str, ...]
}""" + "File contents: "+ str(extracted_data) + str(data['job_details'])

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
                "content": compatibility_check_prompt
            },
            ]
            client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")

            response = client.chat.completions.create(
                model="sonar-pro",
                messages=prompt_message,
            )

            extracted_data = response.choices[0].message.content
            end_time = time.perf_counter()
            print(f"Time taken for API execution: {end_time - start_time} seconds")
            
            try:
                extracted_data = json.loads(extracted_data)
            except json.JSONDecodeError:
                start_index = extracted_data.find('{')
                end_index = extracted_data.rfind('}') + 1
                if start_index != -1 and end_index != 0:
                    dict_string = extracted_data[start_index:end_index]
                    extracted_data = json.loads(dict_string)
                else:
                    return JsonResponse({"alertmsg": "Please check the compatibility after a while."})
            
            ccfr_result = calculate_candidate_ccfr(extracted_data)
            extracted_data.update({'CCFR Score': ccfr_result})
            ccfr_score = ccfr_result['score_percentage']
            
            fit_report_scores = {
                'fit_score': extracted_data['fit_score']['score_percentage'],
                'experience_relevance_index_score': extracted_data['experience_relevence_index']['score_percentage'],
                'role_score': extracted_data['role_score']['score_percentage'],
                'proficiency_must_have_score': extracted_data['qualifications_and_experience_scores']['proficiency_must_have_score'],
                'proficiency_good_to_have_score': extracted_data['qualifications_and_experience_scores']['proficiency_good_to_have_score'],
                'domain_fit_score': extracted_data['domain_fit_score']['score_percentage'],
                'soft_score': extracted_data['soft_score']['score_percentage'],
                'CCFR Total Score': ccfr_score
            }

            if compatibility_db.find_one({'user_id': candidate_id}) is None:
                compatibility_db.insert_one({'user_id': candidate_id})
            
            data_to_store = {
                'fit_report': extracted_data,
                'ccfr_score': ccfr_score
            }
            compatibility_db.update_one({'user_id': candidate_id}, {'$set': {report_key: data_to_store}})
            
            return JsonResponse({'successmsg': 'Compatibility assessment was successful.', 'full_report': extracted_data, 'scores': [fit_report_scores]})

        except Exception as e:
            import traceback
            print(f"Error in candidate_compatibility: {str(e)}")
            traceback.print_exc()
            return JsonResponse({'errmsg': f"An error occurred during compatibility analysis: {str(e)}"}, status=500)


#helper function to check the necessary dates provided/not provided in the resume
def check_dates_in_resume(data):
  changes_to_be_made = []

  for section in data:
    if section == 'Personal_Information':
      if data[section]['date_Of_Birth'] == 'Not Specified' or data[section]['date_Of_Birth'] == '':
        print("Date of birth is not mentioned in the resume.")
        changes_to_be_made.append({'personal_history': {'remarks': 'Date of birth not provided.'}})
        
    if section == 'WorkExperience':
      for experience in data[section]:
        if (experience['endDate'].lower() != 'present' or experience['endDate'].lower() != 'current') and (experience['endDate']!= ''):
          continue
        else:
          changes_to_be_made.append({'work_experience': {'remarks': 'End date not specified', 'company_name': experience['companyName']}})
        
        if (experience['startDate'].lower() != 'present' or experience['startDate'].lower() != 'current') and (experience['startDate']!= ''):
          continue
        else:
          changes_to_be_made.append({'work_experience': {'remarks': 'Start date not specified', 'company_name': experience['companyName']}})
        
  return changes_to_be_made



#helper functions to check if any data is missing in the given document (JD or Resume)
def get_null_fields(data, event, file):
    

    if file == 'resume':
        if event == 'whole':
            work_experience_fields = {}
            personal_info_results = []
            for chunk in data.keys():
                if chunk == 'work_experience':
                    
                    if len(data[chunk]) == 1:
                        null_dict = all((value == "Not Specified") or (value == []) for value in data[chunk][0].values())
                        if null_dict == True:
                            continue
                        else:
                            result = detect_null_fields(data[chunk][0])
                            if result != []:
                                work_experience_fields.update({0: result})
                            
                    elif len(data[chunk]) > 1:
                        for i, experience in enumerate(data[chunk]):
                            result = detect_null_fields(experience)
                            if result != []:
                                work_experience_fields.update({i: result})
                                
                        
                elif chunk == 'Personal_Information':
                    personal_info_results = detect_null_fields(data[chunk])
                    
            all_fields = {"work_experience": work_experience_fields, "personal_information": personal_info_results}
            return all_fields

    elif file == 'jd':
        result = detect_null_fields(data)
        if result != []:
            return {'jd_null_fields': result}



def detect_null_fields(data):
    field_labels = []
    if isinstance(data, dict):

        for key, value in data.items():
            if (isinstance(value, str) and value == "Not Specified") or (isinstance(value, list) and (value == [] or (len(value) == 1 and value[0] == 'Not Specified'))):
                field_labels.append(key)
            elif isinstance(value, (dict, list)):
                results = detect_null_fields(value)
                field_labels.extend(results)
                    
    elif isinstance(data, list):
        for item in data:

            results = detect_null_fields(item)
            field_labels.extend(results)
                
    return field_labels


def calculate_candidate_ccfr(report):
    try:
        FS = report.get('fit_score', {}).get('score_percentage', 0)
        ERI = report.get('experience_relevence_index', {}).get('score_percentage', 0)
        RS = report.get('role_score', {}).get('score_percentage', 0)
        QUAL = report.get('qualifications_and_experience_scores', {})
        PMHS = QUAL.get('proficiency_must_have_score', 0)
        PGHS = QUAL.get('proficiency_good_to_have_score', 0)
        DFS = report.get('domain_fit_score', {}).get('score_percentage', 0)
        SSC = report.get('soft_score', {}).get('score_percentage', 0)
        
        formula = (0.15*FS)+(0.20*ERI)+(0.20*RS)+(0.20*PMHS)+(0.10*PGHS)+(0.10*DFS)+(0.05*SSC)
        ccfr_score = round(formula, 2)
        
        return {
            'score_percentage': ccfr_score,
            'weighted_analysis': f"The CCFR Score is a weighted aggregate of: Fit Score (15%), Experience Relevance (20%), Role Specificity (20%), Must-Have Qualifications (20%), Good-to-Have Skills (10%), Domain Expertise (10%), and Soft Skills (5%).",
            'calculation_details': f"Based on: Fit:{FS}%, Exp:{ERI}%, Role:{RS}%, Core:{PMHS}%, GoodToHave:{PGHS}%, Domain:{DFS}%, Soft:{SSC}%."
        }
    except Exception as e:
        print(f"Error in calculate_candidate_ccfr: {e}")
        return {
            'score_percentage': 0,
            'weighted_analysis': "Error calculating weighted score.",
            'calculation_details': str(e)
        }





@api_view(['POST','GET'])
@permission_classes([IsAuthenticated])
def extract_details_for_profile_page(request):
    data = json.loads(request.body.decode("utf-8"))
    users_db = db.get_collection('users')
    certificates_db = db.get_collection('certificates')
    
    user = users_db.find_one({'phone_no': data['id']})
    if user == None:
        user = users_db.find_one({'email': data['id']})
        if user == None:
            return JsonResponse({'errmsg': 'User does not exist. Please register first.'})

    if 'extracted_data' not in user:
        return JsonResponse({'alertmsg': 'Please upload your resume.'})
    else:
        resume_data = user['extracted_data']
        education_data = resume_data['']
        
    return Response('')


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def retrieve_offer_details(request):
    data = json.loads(request.body.decode("utf-8"))
    
    users_db = db.get_collection('users')
    
    user = users_db.find_one({'phone_no': data['id']})
    if user is None:
        user = users_db.find_one({'email': data['id']})
        if user is None:
            return JsonResponse({'errmsg': 'User not found.'}, status=404)
    
    candidate_oid = str(user['_id'])
    all_offers = []
    
    # 1. 🔍 Fetch from legacy/consolidated 'offers' collection
    offers_db = db.get_collection('offers')
    legacy_offer_doc = offers_db.find_one({'candidate_id': candidate_oid})
    
    jobs_collection = db.get_collection('jobs')
    
    if legacy_offer_doc:
        for single_offer in legacy_offer_doc.get('offers', []):
            job_id = single_offer.get('job_id')
            if not job_id:
                continue
            
            # Robust job lookup
            job_key = f'{job_id}_jd'
            job = jobs_collection.find_one({
                "$or": [
                    {f"{job_key}.job_id": job_id},
                    {"job_id": job_id}
                ]
            })

            if job:
                # Handle nested vs flat
                job_data = job.get(job_key, job) if (job_key in job) else job
            else:
                job_data = {}
                
            job_details = {
                'key': job_id,
                'job_id': job_id,
                'title': job_data.get('job_title') or job_data.get('jobdesignation') or job_data.get('jobtitle') or single_offer.get('role') or 'Position Not Specified',
                'companyname': job_data.get('company_name') or job_data.get('companyname') or single_offer.get('company_name') or 'Company Not Specified',
                'salary': job_data.get('ctc') or job_data.get('salary') or single_offer.get('salary') or 'Competitive',
                'jobtype': job_data.get('work_mode') or job_data.get('job_type') or job_data.get('workmode') or 'N/A',
                'posted_by': job_data.get('posted_by') or job_data.get('recruiter_name') or single_offer.get('posted_by') or 'Not Specified',
                'offered_time': single_offer.get('offered_time', ''),
                'status': single_offer.get('status', 'pending'),
                'source': 'offers_collection'
            }
            all_offers.append(job_details)

    # 2. 🔍 Fetch from individual 'job_offers' collection
    job_offers_db = db.get_collection('job_offers')
    # Search by candidate email, phone, or _id
    job_offers_cursor = job_offers_db.find({
        "$or": [
            {"candidate_id": candidate_oid},
            {"candidate_id": user.get('email')},
            {"candidate_id": user.get('phone_no')}
        ]
    })
    
    for jo in job_offers_cursor:
        # Check if already added (don't duplicate)
        current_job_id = jo.get('job_id')
        if any(o.get('job_id') == current_job_id for o in all_offers if current_job_id):
            continue

        # --- Enhanced Fallback Logic: Fetch details from original Job Description ---
        fallback_job_data = {}
        if current_job_id:
            job_key = f'{current_job_id}_jd'
            # Try to find the job by ID in various locations
            job_doc = jobs_collection.find_one({
                "$or": [
                    {f"{job_key}.job_id": current_job_id},
                    {"job_id": current_job_id}
                ]
            })
            if job_doc:
                fallback_job_data = job_doc.get(job_key, job_doc) if (job_key in job_doc) else job_doc

        posted_by = jo.get('posted_by')
        if not posted_by or posted_by in ["Recruiter", "Company", "Not Specified"]:
            rid = jo.get('recruiter_id')
            rtype = jo.get('recruiter_type')
            if rid and rtype:
                if rtype == "recruiter":
                    u = db.get_collection('recruiters').find_one({'$or': [{'phone_no': rid}, {'email': rid}, {'company_email': rid}]})
                    if u:
                        posted_by = u.get('name') or u.get('recruiter_name')
                elif rtype == "company":
                    u = db.get_collection('companies').find_one({'$or': [{'phone_no': rid}, {'email': rid}, {'company_email': rid}]})
                    if u:
                        posted_by = u.get('company_name') or u.get('contact_person')

        # Consolidate salary with fallback
        salary = jo.get('salary')
        if not salary or salary in ["Not Specified", "N/A", "Competitive", "None"]:
            salary = fallback_job_data.get('ctc') or fallback_job_data.get('salary') or salary or 'Competitive'
        
        # Consolidate job type with fallback
        job_type = jo.get('job_type') or jo.get('work_mode')
        if not job_type or job_type in ["N/A", "None", None]:
            job_type = fallback_job_data.get('work_mode') or fallback_job_data.get('job_type') or fallback_job_data.get('workmode') or 'N/A'

        all_offers.append({
            'key': str(jo['_id']),
            'job_id': current_job_id or str(jo['_id']),
            'title': jo.get('role') or jo.get('job_title') or fallback_job_data.get('job_title') or fallback_job_data.get('jobdesignation') or 'Offer Received',
            'companyname': jo.get('company_name') or fallback_job_data.get('company_name') or 'Company Not Specified',
            'salary': salary,
            'jobtype': job_type,
            'posted_by': posted_by or 'Not Specified',
            'offered_time': str(jo.get('offered_time', '')),
            'status': jo.get('status', 'pending'),
            'source': 'job_offers'
        })

    
    if not all_offers:
        return JsonResponse({'info': 'You do not have any offers.'}, status=200)

    return JsonResponse({
        'successmsg': 'Offer details retrieved successfully!',
        'offers': all_offers
    }, status=200)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def update_offer_details(request):
    data = json.loads(request.body.decode("utf-8"))

    users_db = db.get_collection('users')
    offers_db = db.get_collection('offers')
    job_offers_db = db.get_collection('job_offers')

    user_id = data.get('candidateId')
    event = data.get('event')
    offer_id = data.get('offerId') # This could be job_id or mongo _id

    if not user_id or not event or not offer_id:
        return JsonResponse({'errmsg': 'Missing required fields.'}, status=400)
    
    user = users_db.find_one({'$or': [{'phone_no': user_id}, {'email': user_id}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=404)

    candidate_oid = str(user['_id'])
    current_time = str(datetime.datetime.now())
    status_map = {'accept': 'accepted', 'reject': 'rejected'}
    new_status = status_map.get(event, 'pending')
    
    updated = False

    # 1. 🔄 Check 'offers' collection
    offer_doc = offers_db.find_one({'candidate_id': candidate_oid})
    if offer_doc:
        for job_offer in offer_doc.get('offers', []):
            if job_offer.get('job_id') == offer_id:
                job_offer['status'] = new_status
                job_offer[f'{new_status}_time'] = current_time
                updated = True
                offers_db.update_one(
                    {'candidate_id': candidate_oid},
                    {'$set': {'offers': offer_doc['offers']}}
                )
                break

    # 2. 🔄 Check 'job_offers' collection
    if not updated:
        try:
            # Try by _id first
            result = job_offers_db.update_one(
                {'_id': ObjectId(offer_id)},
                {'$set': {'status': new_status, f'{new_status}_time': current_time}}
            )
            if result.modified_count > 0:
                updated = True
        except:
            # Try by job_id
            result = job_offers_db.update_one(
                {'job_id': offer_id, 'candidate_id': candidate_oid},
                {'$set': {'status': new_status, f'{new_status}_time': current_time}}
            )
            if result.modified_count > 0:
                updated = True

    if not updated:
        return JsonResponse({'errmsg': 'Offer not found.'}, status=404)

    return JsonResponse({"successmsg": f"You have {new_status} the offer."})
@api_view(['POST'])
def track_user_history(request):
    try:
        return JsonResponse({"status": "ok"})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)

@api_view(['GET'])
# @authentication_classes([TokenAuthentication])
# @permission_classes([IsAuthenticated])
def getcompanydetails(request):
    companies = Company.objects.all().values(
        'company_id',
        'company_name',
        'company_website',
        'contact_email'
    )
    return Response(list(companies))

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def candidate_offer_status_count(request):
    users_db = db.get_collection('users')
    offers_db = db.get_collection('offers')
    job_offers_db = db.get_collection('job_offers')
    jobs_db = db.get_collection('jobs')

    # Step 1: Get logged-in user
    login_id = request.user.username
    user = users_db.find_one({'$or': [{'email': login_id}, {'phone_no': login_id}]})

    if not user:
        return JsonResponse({"accepted": 0, "rejected": 0, "pending": 0, "total": 0})

    candidate_oid = str(user['_id'])
    
    # Map to track the most advanced status for each job application
    # Priority: accepted (3) > rejected (2) > pending/applied (1)
    job_status_map = {} # job_id -> status_weight

    def update_status(job_id, status_str):
        if not job_id: return
        job_id = str(job_id)
        status = (status_str or 'pending').lower()
        
        weight = 1
        if "accept" in status or "hired" in status: weight = 3
        elif "reject" in status or "decline" in status: weight = 2
        
        current_weight = job_status_map.get(job_id, 0)
        if weight > current_weight:
            job_status_map[job_id] = weight

    # 1. Check 'offers' collection
    offer_doc = offers_db.find_one({'candidate_id': candidate_oid})
    if offer_doc:
        for o in offer_doc.get('offers', []):
            update_status(o.get('job_id'), o.get('status'))

    # 2. Check 'job_offers' collection
    job_offers_cursor = job_offers_db.find({
        "$or": [
            {"candidate_id": candidate_oid},
            {"candidate_id": user.get('email')},
            {"candidate_id": user.get('phone_no')}
        ]
    })
    for jo in job_offers_cursor:
        update_status(jo.get('job_id'), jo.get('status'))

    # 3. Check 'jobs' collection (all *_applies fields)
    for job in jobs_db.find():
        job_id_str = str(job.get('job_id', job.get('_id')))
        for field_name, value in job.items():
            if field_name.endswith('_applies') and isinstance(value, list):
                for app in value:
                    if app.get('candidateid') == candidate_oid:
                        update_status(field_name.replace('_applies', ''), app.get('status'))
            
            # Also check standard 'applies' field
            if field_name == 'applies' and isinstance(value, list):
                for app in value:
                    if app.get('candidateid') == candidate_oid:
                        update_status(job_id_str, app.get('status'))

    # Calculate final counts
    accepted = 0
    rejected = 0
    pending = 0
    
    for weight in job_status_map.values():
        if weight == 3: accepted += 1
        elif weight == 2: rejected += 1
        else: pending += 1

    total_applications = len(job_status_map)

    return JsonResponse({
        "accepted": accepted,
        "rejected": rejected,
        "pending": pending,
        "total": total_applications
    }, status=200)
# @api_view(['POST'])
# @permission_classes([IsAuthenticated])
# def upload_multiple_profiles(request):
#     extracted_files = []
#     files_list = request.FILES.getlist('profiles')
#     if len(files_list) == 0 or 'jdfile' not in request.FILES:
#         return HttpResponse("No file found in request", status=400)

    
#     api_key = os.getenv("PERPLEXITY_API_KEY")
    
#     for file in files_list: 
#         file_name = file.name
#         file_contents = read_file_contents_resume(file)
#         data_to_push = {'name':file_name,'contents':file_contents}
#         extracted_files.append(data_to_push)
#     print(f"Length of exrtacted_files: {len(extracted_files)}")
#     jd_content = read_file_contents_jd(request.FILES.get('jdfile'))
    
#     fit_report_with_ccfr = []
#     for file in extracted_files: 
#         compatibility_check_prompt = """You will be provided with JD and Resume in the form of JSON objects. Analyze both the files and give me compatability assessment of the resume with JD. The Compatibility assessment should be categorized into Overall compatability, compatability by roles and responsibilities, compatability of about the role with candidate's current work responsibilities, The compatibility score must be in percentage. Below the percentage, provide the reason why the candidate is not 100 percent compatible. Compare the required experience against total work experience of the candidate. Give the output in the form of JSON object. Give the response in the following format: {
#         "fit_score": {
#         "score_percentage": int,
#         "fit_score_summary": str,
#         "fit_score_reasons_for_not_100_percent": [str, str, ...],
#         "tips_to_improve_fit_score": [str, str, ...],
#         "pointers_that_affect_fit_score" : [str, str, ...]
#         },
#         "experience_relevence_index": {
#         "score_percentage": int,
#         "analysis": str,
#         "tips_to_improve_experience_relevance_index" : [str, str, ...],
#         "pointers_that_affect_experience_relevance_index" : [str, str, ...]
#         },
#         "role_score": {
#         "score_percentage": int,
#         "analysis": str,
#         "tips_to_improve_role_score" : [str, str, ...],
#         "pointers_that_affect_role_score": [str, str, ...]
#         },
#         "qualifications_and_experience_scores": {
#         "proficiency_must_have_score": int,
#         "proficiency_good_to_have_score": 80,
#         "analysis_of_must_have_score": str,
#         "analysis_of_good_to_have_score": str,
#         "tips_to_improve_must_have_score": [str, str, ...],
#         "tips_to_improve_good_to_have_score": [str, str, ...],
#         "pointers_that_affect_must_have_score": [str, str, ...],
#         "pointers_that_affect_good_to_have_score": [str, str,...]  
#         },
#         "domain_fit_score": {
#         "score_percentage": int,
#         "analysis": str,
#         "tips_to_improve_domain_fit_score": [str, str, ...],
#         "pointers_that_affect_domain_fit_score":[str, str, ...]
#         },
#         "soft_score": {
#         "score_percentage": int,
#         "analysis": str,
#         "tips_to_improve_soft_score":[str, str, ...],
#         "pointers_that_affect_soft_score": [str, str,...]
#         },
#         "candidate_eligibility_reasons" : [str, str, ...]
#     }""" + "File contents: "+ str(file['contents']) + str(jd_content)
    

#         start_time = time.perf_counter()
#         prompt_message = [
#         {
#             "role": "system",
#             "content": (
#                 "You are an artificial intelligence assistant and you need to "
#                 "engage in a helpful, detailed, polite conversation with a user."
#                 "You are a helpful assistant designed to output JSON."
#             ),
#         },
#         {   
#             "role": "user",
#             "content": compatibility_check_prompt
#         },
#         ]
#         client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")

#     # chat completion without streaming
#         response = client.chat.completions.create(
#             model="sonar-pro",
#             messages=prompt_message,
#         )


#         extracted_data = response.choices[0].message.content
#         end_time = time.perf_counter()
        
#         total_time = end_time - start_time
#         print(f"Time taken for API execution: {total_time} seconds")
        
#         try:
#             extracted_data = json.loads(extracted_data)
#         except json.JSONDecodeError:
#             return JsonResponse({"alertmsg": "Please check the compatibility after a while."})
        
#         ccfr_score = calculate_candidate_ccfr(extracted_data)
#         # extracted_data.update({'ccfr_score': ccfr_score})
#         # modified_data = recruiters.case_converter_function(extracted_data)
#         extracted_data.update({'CCFR Score': ccfr_score})
        
#         data_to_push = {'filename': file['name'], 'fit_report':extracted_data}
#         fit_report_with_ccfr.append(data_to_push)
    

#     return JsonResponse({'successmsg':'Extracted details successfully!', 'reports':fit_report_with_ccfr})




# def read_file_contents_resume(file):
#     filename = file.name
#     file_extension = os.path.splitext(filename)[1].lower()

#     if file_extension == '.txt':
#         try:
#             content = file.read().decode('utf-8', errors='ignore')
#         except Exception as e:
#             print(f"Error reading txt file: {e}")
#             content = ""

            
            
#     elif file_extension == '.pdf':
#         resume_reader = PdfReader(file)
#         page = resume_reader.pages
#         content = ''
#         for p in page:
#             content += p.extract_text()
                
#     elif file_extension == '.docx':
#         resume_file = Document(file)
#         content = ''
            
#         for paragraph in resume_file.paragraphs:
#             content += paragraph.text + '\n' 
        
        
#     else:
#         return JsonResponse({'errmsg': "Unsupported file type", 'supported_types': "Supported types: .txt, .pdf, .docx"})
        
#     return content


# def read_file_contents_jd(file):
#     filename = file.name
#     file_extension = os.path.splitext(filename)[1].lower()

#     if file_extension == '.txt':
#         content = file.read().decode('utf-8')
            
            
#     elif file_extension == '.pdf':
#         jd_reader = PdfReader(file)
#         page = jd_reader.pages
#         content = ''
#         for p in page:
#             content += p.extract_text()
                
#     elif file_extension == '.docx':
#         jd_file = Document(file)
#         content = ''
            
#         for paragraph in jd_file.paragraphs:
#             content += paragraph.text + '\n' 
        
        
#     else:
#         return JsonResponse({'errmsg': "Unsupported file type", 'supported_types': "Supported types: .txt, .pdf, .docx"}, status=400)
        
#     return content

# =============================================================================
# upload_multiple_profiles - Bulk resume analysis
# Endpoint: POST /uploadmltipleprofiles/
# Description: Uploads multiple resumes and JD, analyzes compatibility.
#              Returns fit reports with CCFR scores for each resume.
#              Supports two scenarios:
#              Scenario 1: JD uploaded as file (jdOrCriteriaSheetFile in FILES)
#              Scenario 2: JD selected from DB (selectedJDJSON in POST)
# Request: multipart/form-data { profiles: files[], jdOrCriteriaSheetFile?: file, selectedJDJSON?: str }
# Response: { successmsg, reports: { filename: fit_report, ... } }
# =============================================================================

@swagger_auto_schema(
    method='post',
    responses={200: schemas.upload_multiple_profiles_response},
    operation_description="Bulk upload multiple candidate resumes",
    tags=['Recruiter - Bulk Upload']
)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def upload_multiple_profiles(request):
    extracted_files = []
    files_list = request.FILES.getlist('profiles')
    has_jd_file = 'jdOrCriteriaSheetFile' in request.FILES
    has_jd_json = 'selectedJDJSON' in request.POST

    if len(files_list) == 0:
        return JsonResponse({"errmsg": "No resume files found in request"}, status=400)
    
    if not has_jd_file and not has_jd_json:
        return JsonResponse({"errmsg": "No JD provided. Please upload a JD file or select an existing JD."}, status=400)
    
    selected_jd = None
    if has_jd_json:
        selected_jd = json.loads(request.POST['selectedJDJSON'])
    
    if selected_jd:
        company_name = selected_jd.get('company_name', 'Unknown')
        job_id = selected_jd.get('job_id', 'Unknown')
    else:
        company_name = "Uploaded"
        job_id = "JD"
        
    safe_company = str(company_name).replace(" ", "-").replace(".", "")
    safe_job_id = str(job_id).replace(" ", "-").replace(".", "")
    report_key = f"{safe_company}-{safe_job_id}_fit_report"
    already_generated_reports = []

    client_id = request.POST['id']
    client_type = request.POST['client_type']
    if client_type == 'candidate':
        client_db = db.get_collection('users')
    elif client_type == 'recruiter':
        client_db = db.get_collection('recruiters')
    else:
        client_db = db.get_collection('companies')
    user = client_db.find_one({'phone_no': client_id})
    if user == None:
        user = client_db.find_one({'email': client_id})
    
    if user == None:
        return JsonResponse({"errmsg": "User not found. Please login again."}, status=400)
        
    candidate_id = str(user['_id'])
    
    compatibility_db = db.get_collection('compatibility_scores')
    compatibility_collection_entry = compatibility_db.find_one({'user_id': candidate_id})
    if compatibility_collection_entry == None:
        compatibility_db.insert_one({'user_id': candidate_id})
    compatibility_collection_entry = compatibility_db.find_one({'user_id': candidate_id})
    if compatibility_collection_entry == None:
        return JsonResponse({"errmsg": "No compatibility data found for this user"}, status=400)
    
    existing_reports = compatibility_collection_entry.get(f"{company_name}-{job_id}_fit_report", [])
    if existing_reports is None:
        existing_reports = []
        
    api_key = os.getenv("PERPLEXITY_API_KEY")
    
    for file in files_list: 
        file_name = file.name
        name_without_extension = Path(file_name).stem
        
        found_report = None
        for report in existing_reports:
            existing_report_filename_without_extension = Path(report['filename']).stem
            if str(existing_report_filename_without_extension) == str(name_without_extension):
                found_report = report
                break
                
        if found_report:
            already_generated_reports.append(found_report)
        else:
            file_contents = functions.read_file_contents_resume(file)
            data_to_push = {'name':file_name,'contents':file_contents}
            extracted_files.append(data_to_push)
    print(f"Length of extracted files: {len(extracted_files)}")
    # Scenario 1: JD uploaded as file
    if has_jd_file:
        jd_content = functions.read_file_contents_jd(request.FILES.get('jdOrCriteriaSheetFile'))
    # Scenario 2: JD selected from DB (JSON string)
    else:
        jd_content = request.POST.get('selectedJDJSON')
    
    client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")
    fit_report_with_ccfr = []
    
    for file in extracted_files: 
        compatibility_check_prompt = """You will be provided with JD and Resume in the form of JSON objects. Analyze both the files and give me compatability assessment of the resume with JD. The Compatibility assessment should be categorized into Overall compatability, compatability by roles and responsibilities, compatability of about the role with candidate's current work responsibilities, The compatibility score must be in percentage. Below the percentage, provide the reason why the candidate is not 100 percent compatible. Compare the required experience against total work experience of the candidate. Give the output in the form of JSON object. Give the response in the following format: {
        "fit_score": {
        "score_percentage": int,
        "fit_score_summary": str,
        "fit_score_reasons_for_not_100_percent": [str, str, ...],
        "tips_to_improve_fit_score": [str, str, ...],
        "pointers_that_affect_fit_score" : [str, str, ...]
        },
        "experience_relevence_index": {
        "score_percentage": int,
        "analysis": str,
        "tips_to_improve_experience_relevance_index" : [str, str, ...],
        "pointers_that_affect_experience_relevance_index" : [str, str, ...]
        },
        "role_score": {
        "score_percentage": int,
        "analysis": str,
        "tips_to_improve_role_score" : [str, str, ...],
        "pointers_that_affect_role_score": [str, str, ...]
        },
        "qualifications_and_experience_scores": {
        "proficiency_must_have_score": int,
        "proficiency_good_to_have_score": 80,
        "analysis_of_must_have_score": str,
        "analysis_of_good_to_have_score": str,
        "tips_to_improve_must_have_score": [str, str, ...],
        "tips_to_improve_good_to_have_score": [str, str, ...],
        "pointers_that_affect_must_have_score": [str, str, ...],
        "pointers_that_affect_good_to_have_score": [str, str,...]  
        },
        "domain_fit_score": {
        "score_percentage": int,
        "analysis": str,
        "tips_to_improve_domain_fit_score": [str, str, ...],
        "pointers_that_affect_domain_fit_score":[str, str, ...]
        },
        "soft_score": {
        "score_percentage": int,
        "analysis": str,
        "tips_to_improve_soft_score":[str, str, ...],
        "pointers_that_affect_soft_score": [str, str,...]
        },
        "candidate_eligibility_reasons" : [str, str, ...]
    }""" + "File contents: "+ str(file['contents']) + str(jd_content)
    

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
            "content": compatibility_check_prompt
        },
        ]
        
        try:
            # chat completion without streaming
            response = client.chat.completions.create(
                model="sonar-pro",
                messages=prompt_message,
            )

            extracted_data_raw = response.choices[0].message.content
            end_time = time.perf_counter()
            total_time = end_time - start_time
            print(f"Time taken for API execution: {total_time} seconds")
        
            try:
                extracted_data = json.loads(extracted_data_raw)
            except json.JSONDecodeError:
                start_index = extracted_data_raw.find('{')
                end_index = extracted_data_raw.rfind('}') + 1
                if start_index != -1 and end_index != 0:
                    dict_string = extracted_data_raw[start_index:end_index]
                    try:
                        extracted_data = json.loads(dict_string)
                    except json.JSONDecodeError as e:
                        print(f"Error decoding JSON even after slicing: {e}")
                        # Provide a fallback structure instead of failing
                        extracted_data = None
                else:
                    extracted_data = None

            if extracted_data is None:
                # Fallback structure if AI fails to provide valid JSON
                extracted_data = {
                    "fit_score": {"score_percentage": 0, "fit_score_summary": "Failed to parse AI response."},
                    "experience_relevence_index": {"score_percentage": 0, "analysis": "N/A"},
                    "role_score": {"score_percentage": 0, "analysis": "N/A"},
                    "qualifications_and_experience_scores": {"proficiency_must_have_score": 0, "proficiency_good_to_have_score": 0},
                    "domain_fit_score": {"score_percentage": 0, "analysis": "N/A"},
                    "soft_score": {"score_percentage": 0, "analysis": "N/A"},
                    "candidate_eligibility_reasons": ["Error parsing AI response"]
                }
        
            ccfr_score = functions.calculate_candidate_ccfr(extracted_data)
            extracted_data.update({'CCFR Score': ccfr_score})

            # Collect each file's report inside the loop
            data_to_push = {
                'filename': file['name'], 
                'fit_report': extracted_data, 
                'ccfr_score': ccfr_score, 
                'generated_time': str(datetime.datetime.now())
            }
            fit_report_with_ccfr.append(data_to_push)
        except Exception as e:
            print(f"Error processing file {file['name']}: {e}")
            # Still add a failed report entry to keep the index correct if needed
            continue
    
    # --- After processing all files, store reports in DB ---

    # Store the fit report in the database
    # Check if existing reports exist, if true, merge old and new
    if report_key in compatibility_collection_entry:
        existing_reports = compatibility_collection_entry[report_key]
    else:
        existing_reports = []
    
    # Add all new reports to the list
    existing_reports.extend(fit_report_with_ccfr)
    
    # Store the combined list in DB
    compatibility_db.update_one({'user_id': candidate_id}, {'$set': {report_key: existing_reports}})

    # Build report_dictionary from only the newly uploaded reports
    for report in fit_report_with_ccfr:
        existing_reports.append(report['fit_report'])

    report_dictionary = {
        item['filename']: item['fit_report'] 
        for item in fit_report_with_ccfr
    }
    for report in already_generated_reports:
        report_dictionary[report['filename']] = report['fit_report']

    return JsonResponse({'successmsg': 'Extracted details successfully!', 'reports': report_dictionary})
@api_view(['POST'])
def edit_candidate_profile(request):
    data = request.data
    users_db = db.get_collection('users')

    if 'id' not in data:
        return JsonResponse({'errmsg': 'Please login and try again.'}, status=401)

    # Find user
    user = users_db.find_one({'phone_no': data['id']})
    typeofid = 'phone_no'

    if user is None:
        user = users_db.find_one({'email': data['id']})
        typeofid = 'email'

    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=404)

    field = data.get('field')
    value = data.get('value')
    
    if not field:
        return JsonResponse({'errmsg': 'Field is required'}, status=400)

    edited_list = user.get('edited', [])

    # Check if field was edited before
    for item in edited_list:
        if item.get('edited_field') == field:
            # Temporarily relaxed for testing as requested to fix 400 Bad Request
            # edited_date = datetime.datetime.strptime(
            #     item['edited_time'], '%Y-%m-%d %H:%M:%S.%f'
            # )
            # time_interval = (datetime.datetime.now() - edited_date).days

            # if time_interval < 90:
            #     return JsonResponse({
            #         'alertmsg': f"You cannot change '{field}' for another {90-time_interval} days."
            #     }, status=400)
            pass

            # Update edit time
            item['edited_time'] = str(datetime.datetime.now())

            users_db.update_one(
                {typeofid: data['id']},
                {'$set': {field: value, 'edited': edited_list}}
            )

            return JsonResponse({
                'successmsg': f"{field.capitalize()} updated successfully."
            }, status=200)

    # If field edited first time
    edited_list.append({
        'edited_field': field,
        'edited_time': str(datetime.datetime.now())
    })

    users_db.update_one(
        {typeofid: data['id']},
        {'$set': {field: value, 'edited': edited_list}}
    )

    return JsonResponse({
        'successmsg': f"{field.capitalize()} updated successfully."
    }, status=200)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def generate_criteria_report(request):
    data = json.loads(request.body.decode("utf-8"))
    api_key = os.getenv("PERPLEXITY_API_KEY")
    
    users_db = db.get_collection('users')
    user = users_db.find_one({'phone_no': data['id']})
    if user == None:
        user = users_db.find_one({'email': data['id']})
        if user == None:
            return JsonResponse({'errmsg': 'User does not exist. Please register first.'}, status=404)
    
    if 'extracted_data' not in user:
        return JsonResponse({'alertmsg': 'Please upload your resume first.'}, status=400)
    else:
        extracted_data = user['extracted_data']
        candidate_name = extracted_data.get('Personal_Information', {}).get('full_Name', 'Candidate')
        
        criteria_report_prompt = """You are an HR AI assistant. Analyze the candidate's Resume against the Job Details. Generate a Criteria Report as a strict JSON object. Do not return any other text.
The JSON MUST follow this exact structure:
{
  "candidate_name": "Name of the candidate",
  "total_score_percent": 88,
  "criteria_scores": [
    {
      "category": "String (e.g., Company Background, Core Skills, etc.)",
      "criteria": "String (the specific criteria being evaluated)",
      "score": 100,
      "justification": "String explaining the score based on the resume"
    }
  ],
  "criteria_excluded": [],
  "comments": "String (overall assessment summary)"
}
""" + "Resume contents: "+ str(extracted_data) + " Job Details: " + str(data['job_details'])

        prompt_message = [
        {
            "role": "system",
            "content": (
                "You are an artificial intelligence assistant designed to output strict JSON."
            ),
        },
        {   
            "role": "user",
            "content": criteria_report_prompt
        },
        ]
        
        try:
            client = OpenAI(api_key=api_key, base_url="https://api.perplexity.ai")
            response = client.chat.completions.create(
                model="sonar-pro",
                messages=prompt_message,
            )
            report_data_raw = response.choices[0].message.content
            
            try:
                report_data = json.loads(report_data_raw)
            except json.JSONDecodeError:
                start_index = report_data_raw.find('{')
                end_index = report_data_raw.rfind('}') + 1
                if start_index != -1 and end_index != 0:
                    report_data = json.loads(report_data_raw[start_index:end_index])
                else:
                    return JsonResponse({"errmsg": "Failed to generate report format.", "raw": report_data_raw})
                    
            if not report_data.get('candidate_name'):
                report_data['candidate_name'] = candidate_name

            return JsonResponse({'successmsg': 'Criteria Report generated', 'report': report_data})
        except Exception as e:
            return JsonResponse({'errmsg': str(e)}, status=500)



# =============================================================================
# forgot_password_send_otp - Send OTP for password reset
# Endpoint: POST /forgotpasswordsendotp/
# Description: Generates and sends OTP to user's phone/email for password reset.
#              Stores OTP with timestamp for expiry validation.
# Request: { identifier: str (phone/email) }
# Response: { successmsg: str } or { errmsg: str }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.forgot_password_send_otp_request,
    responses={200: schemas.otp_with_success_response},
    operation_description="Send OTP for forgot password flow",
    tags=['Auth - Password Reset']
)
@api_view(['POST'])
def forgot_password_send_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    identifier = data.get('identifier')
    
    if not identifier:
        return JsonResponse({'errmsg': 'Please provide email or phone number.'}, status=200)
    
    users_db = db.get_collection('users')
    recruiters_db = db.get_collection('recruiters')
    companies_db = db.get_collection('companies')
    
    # Check in all collections
    user = users_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
    user_type = 'candidate'
    
    if user is None:
        user = recruiters_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
        user_type = 'recruiter'
        
    if user is None:
        user = companies_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
        user_type = 'company'
    
    if user is None:
        return JsonResponse({'errmsg': 'No account found with this email or phone number.'}, status=200)
    
    # Generate OTP
    user_otp = generate_otp(identifier)
    current_time = str(datetime.datetime.now())
    
    # Store OTP based on user type
    if user_type == 'candidate':
        users_db.update_one(
            {'$or': [{'phone_no': identifier}, {'email': identifier}]},
            {'$set': {'reset_otp': str(user_otp), 'reset_otp_time': current_time}}
        )
    elif user_type == 'recruiter':
        recruiters_db.update_one(
            {'$or': [{'phone_no': identifier}, {'email': identifier}]},
            {'$set': {'reset_otp': str(user_otp), 'reset_otp_time': current_time}}
        )
    elif user_type == 'company':
        companies_db.update_one(
            {'$or': [{'phone_no': identifier}, {'email': identifier}]},
            {'$set': {'reset_otp': str(user_otp), 'reset_otp_time': current_time}}
        )
    
    # In production, send OTP via SMS/Email. For now, print to console.
    print(f"[FORGOT PASSWORD] OTP for {identifier}: {user_otp}")
    
    return JsonResponse({
        'successmsg': 'OTP sent successfully. Please check your phone/email.',
        'user_type': user_type
    }, status=200)


# =============================================================================
# forgot_password_verify_otp - Verify OTP for password reset
# Endpoint: POST /forgotpasswordverifyotp/
# Description: Validates OTP and checks expiry (5 minutes).
#              Generates reset token on success.
# Request: { identifier: str, otp: str }
# Response: { successmsg: str, reset_token: str } or { alertmsg: str }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.forgot_password_verify_otp_request,
    responses={200: schemas.success_response},
    operation_description="Verify OTP for forgot password flow",
    tags=['Auth - Password Reset']
)
@api_view(['POST'])
def forgot_password_verify_otp(request):
    data = json.loads(request.body.decode("utf-8"))
    identifier = data.get('identifier')
    otp = data.get('otp')
    
    if not identifier or not otp:
        return JsonResponse({'errmsg': 'Identifier and OTP are required.'}, status=200)
    
    users_db = db.get_collection('users')
    recruiters_db = db.get_collection('recruiters')
    companies_db = db.get_collection('companies')
    
    # Find user
    user = users_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
    user_type = 'candidate'
    client_db = users_db
    
    if user is None:
        user = recruiters_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
        user_type = 'recruiter'
        client_db = recruiters_db
        
    if user is None:
        user = companies_db.find_one({'$or': [{'phone_no': identifier}, {'contact_email': identifier}]})
        user_type = 'company'
        client_db = companies_db
    
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)
    
    # Check if OTP exists
    if 'reset_otp' not in user:
        return JsonResponse({'alertmsg': 'Please request a new OTP.'}, status=200)
    
    # Check OTP expiry (5 minutes)
    otp_time = datetime.datetime.strptime(user['reset_otp_time'], '%Y-%m-%d %H:%M:%S.%f')
    time_diff = (datetime.datetime.now() - otp_time).total_seconds()
    
    if time_diff > 300:  # 5 minutes = 300 seconds
        return JsonResponse({'alertmsg': 'OTP has expired. Please request a new one.'}, status=200)
    
    # Verify OTP
    if user['reset_otp'] != str(otp):
        return JsonResponse({'alertmsg': 'Invalid OTP. Please try again.'}, status=200)
    
    # Generate reset token
    reset_token = str(uuid.uuid4())
    
    # Update user with reset token
    if user_type == 'company':
        client_db.update_one(
            {'$or': [{'phone_no': identifier}, {'contact_email': identifier}]},
            {'$set': {'reset_token': reset_token, 'reset_token_time': str(datetime.datetime.now())}}
        )
    else:
        client_db.update_one(
            {'$or': [{'phone_no': identifier}, {'email': identifier}]},
            {'$set': {'reset_token': reset_token, 'reset_token_time': str(datetime.datetime.now())}}
        )
    
    return JsonResponse({
        'successmsg': 'OTP verified successfully.',
        'reset_token': reset_token
    }, status=200)


# =============================================================================
# reset_password - Reset password after OTP verification
# Endpoint: POST /resetpassword/
# Description: Updates user password after verifying reset token.
#              Clears OTP and reset token after successful reset.
# Request: { identifier: str, password: str, reset_token: str }
# Response: { successmsg: str } or { errmsg: str }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.reset_password_request,
    responses={200: schemas.success_response},
    operation_description="Reset password with verified reset token",
    tags=['Auth - Password Reset']
)
@api_view(['POST'])
def reset_password(request):
    data = json.loads(request.body.decode("utf-8"))
    identifier = data.get('identifier')
    password = data.get('password')
    reset_token = data.get('reset_token')
    
    if not identifier or not password or not reset_token:
        return JsonResponse({'errmsg': 'Identifier, password, and reset token are required.'}, status=200)
    
    users_db = db.get_collection('users')
    recruiters_db = db.get_collection('recruiters')
    companies_db = db.get_collection('companies')
    
    # Find user
    user = users_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
    user_type = 'candidate'
    client_db = users_db
    
    if user is None:
        user = recruiters_db.find_one({'$or': [{'phone_no': identifier}, {'email': identifier}]})
        user_type = 'recruiter'
        client_db = recruiters_db
        
    if user is None:
        user = companies_db.find_one({'$or': [{'phone_no': identifier}, {'contact_email': identifier}]})
        user_type = 'company'
        client_db = companies_db
    
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)
    
    # Verify reset token
    if 'reset_token' not in user or user['reset_token'] != reset_token:
        return JsonResponse({'errmsg': 'Invalid or expired reset token. Please start over.'}, status=200)
    
    # Check reset token expiry (15 minutes)
    token_time = datetime.datetime.strptime(user['reset_token_time'], '%Y-%m-%d %H:%M:%S.%f')
    time_diff = (datetime.datetime.now() - token_time).total_seconds()
    
    if time_diff > 900:  # 15 minutes = 900 seconds
        return JsonResponse({'errmsg': 'Reset token has expired. Please start over.'}, status=200)
    
    # Update password and clear reset fields
    hashed_password = make_password(password)
    if user_type == 'company':
        client_db.update_one(
            {'$or': [{'phone_no': identifier}, {'contact_email': identifier}]},
            {
                '$set': {'password': hashed_password},
                '$unset': {'reset_otp': '', 'reset_otp_time': '', 'reset_token': '', 'reset_token_time': ''}
            }
        )
    else:
        client_db.update_one(
            {'$or': [{'phone_no': identifier}, {'email': identifier}]},
            {
                '$set': {'password': hashed_password},
                '$unset': {'reset_otp': '', 'reset_otp_time': '', 'reset_token': '', 'reset_token_time': ''}
            }
        )
    
    # Also update Django User password if exists (to prevent duplicate user creation on login)
    try:
        username = user.get('name')
        if username:
            django_user = User.objects.filter(username=username).first()
            if django_user:
                django_user.set_password(password)
                django_user.save()
    except Exception as e:
        print(f"[RESET PASSWORD] Could not update Django user: {e}")
    
    return JsonResponse({'successmsg': 'Password reset successfully. Please login with your new password.'}, status=200)

# =============================================================================
# candidate_applies - Get list of jobs a candidate has applied to
# Endpoint: POST /candidateapplies/
# Description: Retrieves the list of jobs a candidate has applied to.
# Request: { "id": "<candidate_id>" }
# Response: { "applied_jobs": [...] } or { "errmsg": "..." }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.candidate_applies_request,
    responses={200: schemas.success_response},
    operation_description="Get list of jobs a candidate has applied to",
    tags=['Candidate - Jobs']
)
@api_view(['POST'])
def candidate_applies(request):
    data = json.loads(request.body.decode("utf-8"))
    user_id = data.get('id')
    
    if not user_id:
        return JsonResponse({'errmsg': 'User ID is required.'}, status=200)
    
    users_db = db.get_collection('users')
    offers_db = db.get_collection('offers')
    job_offers_db = db.get_collection('job_offers')
    jobs_db = db.get_collection('jobs')

    user = users_db.find_one({'$or': [{'phone_no': user_id}, {'email': user_id}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)
    
    candidate_oid = str(user.get('_id'))

    # 1. Build a master map of ALL job details indexed by every possible ID format
    # This ensures that even if an offer only has a "123" ID, we find the "123_jd" data.
    job_details_map = {}
    all_jobs = list(jobs_db.find())

    for job_doc in all_jobs:
        # 1. Base IDs for the document itself
        doc_ids = {str(job_doc['_id'])}
        if 'job_id' in job_doc: 
            doc_ids.add(str(job_doc['job_id']))
        
        # 2. Process EVERY *_jd field in this document (some docs host multiple jobs)
        found_any_jd = False
        for key, value in job_doc.items():
            if key.endswith('_jd') and isinstance(value, dict):
                found_any_jd = True
                jid = key.replace('_jd', '')
                
                # Normalize metadata for THIS specific job
                job_info = {
                    'job_title': (value.get('job_title') or value.get('jobtitle') or 
                                  value.get('jobdesignation') or value.get('job_designation') or 'Untitled Role'),
                    'company_name': (value.get('company_name') or value.get('companyname') or 
                                     job_doc.get('company_name') or 'Confidential'),
                    'location': (value.get('location') or value.get('joblocation') or 
                                 value.get('job_location') or 'Remote'),
                    'jobfulldetails': value
                }
                job_details_map[jid] = job_info
        
        # 3. If there were no nested *_jd fields, treat the document itself as a single job
        if not found_any_jd:
            jd_data = {k: v for k, v in job_doc.items() if k != '_id'}
            job_info = {
                'job_title': (jd_data.get('job_title') or jd_data.get('jobtitle') or 
                              jd_data.get('jobdesignation') or jd_data.get('job_designation') or 'Untitled Role'),
                'company_name': (jd_data.get('company_name') or jd_data.get('companyname') or 'Confidential'),
                'location': (jd_data.get('location') or jd_data.get('joblocation') or 'Remote'),
                'jobfulldetails': jd_data
            }
            for jid in doc_ids:
                job_details_map[jid] = job_info
        else:
            # For multi-job docs, still map the OIDs to something sensible (first JD found or generic)
            # but usually the applications/offers will point to the specific JID keys above.
            for jid in doc_ids:
                if jid not in job_details_map:
                    # Fallback to the first found job info if available
                    pass

    # 2. Track applications/offers for this candidate
    # job_id -> { status: str, applied_time: str }
    applied_jobs_map = {}

    def update_job_entry(job_id, status_str, applied_time=None):
        if not job_id: return
        job_id = str(job_id)
        status = (status_str or 'pending').lower()
        
        # Priority weight: Accepted (3) > Rejected (2) > Pending (1)
        weight = 1
        if "accept" in status or "hired" in status: weight = 3
        elif "reject" in status or "decline" in status: weight = 2
        
        current_entry = applied_jobs_map.get(job_id)
        current_weight = 0
        if current_entry:
            c_status = current_entry['status'].lower()
            if "accept" in c_status or "hired" in c_status: current_weight = 3
            elif "reject" in c_status or "decline" in c_status: current_weight = 2
            else: current_weight = 1

        # Update if higher priority or first time
        if weight >= current_weight:
            entry = current_entry or {}
            entry['status'] = status_str or 'Applied'
            if applied_time: 
                entry['applied_time'] = applied_time
            applied_jobs_map[job_id] = entry

    # --- Source 1: Offers ---
    offer_doc = offers_db.find_one({'candidate_id': candidate_oid})
    if offer_doc:
        for o in offer_doc.get('offers', []):
            update_job_entry(o.get('job_id'), o.get('status'), applied_time=o.get('offer_date'))

    # --- Source 2: Job Offers ---
    job_offers_cursor = job_offers_db.find({
        "$or": [
            {"candidate_id": candidate_oid},
            {"candidate_id": user.get('email')},
            {"candidate_id": user.get('phone_no')}
        ]
    })
    for jo in job_offers_cursor:
        update_job_entry(jo.get('job_id'), jo.get('status'), applied_time=jo.get('created_at'))

    # --- Source 3: Direct Applications (in jobs collection) ---
    for job_doc in all_jobs:
        job_id_str = str(job_doc.get('job_id', job_doc.get('_id')))
        for field_name, value in job_doc.items():
            if field_name.endswith('_applies') and isinstance(value, list):
                curr_job_id = field_name.replace('_applies', '')
                for app in value:
                    if app.get('candidateid') == candidate_oid:
                        update_job_entry(curr_job_id, app.get('status'), applied_time=app.get('applied_time'))
            
            if field_name == 'applies' and isinstance(value, list):
                for app in value:
                    if app.get('candidateid') == candidate_oid:
                        update_job_entry(job_id_str, app.get('status'), applied_time=app.get('applied_time'))

    # Fetch pre-existing CCFR scores for this user to show on the applied jobs page
    compatibility_db = db.get_collection('compatibility_scores')
    comp_entry = compatibility_db.find_one({'user_id': candidate_oid})

    # 3. Final aggregation combining status and metadata
    final_list = []
    for jid, entry in applied_jobs_map.items():
        job_info = job_details_map.get(jid, {})
        job_item = {
            'job_id': jid,
            'status': entry['status'],
            'applied_time': entry.get('applied_time'),
            'job_title': job_info.get('job_title', 'Untitled Role'),
            'company_name': job_info.get('company_name', 'Confidential'),
            'location': job_info.get('location', 'Remote'),
            'jobfulldetails': job_info.get('jobfulldetails', {})
        }

        # Attach CCFR score if available
        if comp_entry:
            # Normalize exactly like candidate_compatibility does
            company_name = job_item.get('company_name') or job_info.get('company_name')
            
            # Standardize "Not Specified" or "N/A" to "Unknown" to match CCFR cache keys
            if not company_name or str(company_name).lower() in ['not specified', 'n/a', 'unknown', 'confidential']:
                company_name = 'Unknown'
                
            safe_company = str(company_name).replace(" ", "-").replace(".", "")
            safe_job_id = str(jid).replace(" ", "-").replace(".", "")
            report_key = f"{safe_company}-{safe_job_id}_fit_report"
            
            cached_data = comp_entry.get(report_key)
            if cached_data:
                job_item['ccfr_score'] = cached_data.get('ccfr_score')

        final_list.append(job_item)

    return JsonResponse({'applied_jobs': json.loads(dumps(final_list))}, status=200)


# =============================================================================
# add_work_details - Add work details to candidate profile
# Endpoint: POST /addworkdetails/
# Description: Adds work details to a candidate's profile.
# Request: { "id": "<candidate_id>", "data": { ... } }
# Response: { "successmsg": "Work details added successfully." } or { "errmsg": "..." }
# =============================================================================

@api_view(['POST'])
def add_work_details(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        users_db = db.get_collection('users')
        user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
        
        if user is None:
            return JsonResponse({'errmsg': 'User not found.'}, status=200)
        
        # 🛠 Prepare the data to push with standardized keys
        is_current = data['data'].get('isCurrentJob', False)
        data_to_push = {
            'title': data['data']['position'],
            'company': data['data']['companyName'],
            'location': data['data']['city'],
            'startDate': data['data']['startDate'],
            'endDate': data['data']['endDate'] if not is_current else 'Present',
            'isCurrent': is_current,
            'isCurrentJob': is_current,
            'added_time': str(datetime.datetime.now())
        }

        # 🗃 Save based on presence of resume
        if 'resume' in user and user['resume']:
            extracted_data = user.get('extracted_data', {})
            work = extracted_data.get('WorkExperience', [])
            if not isinstance(work, list): work = []
            work.insert(0, data_to_push)
            extracted_data['WorkExperience'] = work
            users_db.update_one({'_id': user['_id']}, {'$set': {'extracted_data': extracted_data}})
        else:
            work_history = user.get('work_history', [])
            if not isinstance(work_history, list): work_history = []
            work_history.insert(0, data_to_push)
            users_db.update_one({'_id': user['_id']}, {'$set': {'work_history': work_history}})

        # Verify save for debugging
        updated_user = users_db.find_one({'_id': user['_id']})
        final_list = (updated_user.get('extracted_data', {}).get('WorkExperience', []) if isinstance(updated_user.get('extracted_data', {}).get('WorkExperience'), list) else []) + updated_user.get('work_history', [])
        print("Final consolidated list in DB:", final_list)

        return JsonResponse({'successmsg': 'Position details saved successfully!'}, status=200)
    except Exception as e:
        print(f"Error in add_work_details: {e}")
        return JsonResponse({'errmsg': str(e)}, status=200)

# =============================================================================
# add_education_details - Add education details to candidate profile
# Endpoint: POST /addeducationdetails/
# Description: Adds education details to a candidate's profile.
# Request: { "id": "<candidate_id>", "data": { ... } }
# Response: { "successmsg": "Education details added successfully." } or { "errmsg": "..." }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.add_education_details_request,
    responses={200: schemas.success_response},
    operation_description="Add education details to candidate profile",
    tags=['Candidate - Profile']
)
@api_view(['POST'])
def add_education_details(request):
    data = json.loads(request.body.decode("utf-8"))
    print(data)
    users_db = db.get_collection('users')
    user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)
    
    if 'resume' not in user:
        if 'education_history' in user:
            education_history_list_manually_added = user['education_history']
            if data['data']['currentJob']:
                data_to_push = {
                    'degree': data['data']['degree'],
                    'institution': data['data']['institution'],
                    'city': data['data']['city'],
                    'startDate': data['data']['startDate'],
                    'endDate': data['data']['endDate'],
                    'currentJob': data['data']['currentJob'],
                    'duration': data['data']['duration'],
                    'added_time': str(datetime.datetime.now())
                }
            else:
                data_to_push = {
                    'degree': data['data']['degree'],
                    'institution': data['data']['institution'],
                    'city': data['data']['city'],
                    'startDate': data['data']['startDate'],
                    'endDate': data['data']['endDate'],
                    'added_time': str(datetime.datetime.now())
                }
            education_history_list_manually_added.insert(0, data_to_push)
            users_db.update_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]}, {'$set': {'education_history': education_history_list_manually_added}})
            return JsonResponse({'successmsg': 'Education details added successfully.'}, status=200)
        return JsonResponse({'alertmsg': 'Education details added successfully. Please upload your resume to get jobs tailored for you.'}, status=200)
    education = user.get('extracted_data', {}).get('Education_history', [])
    if data['data']['currentJob']:
        data_to_push = {
            'degree': data['data']['degree'],
            'institution': data['data']['institution'],
            'city': data['data']['city'],
            'startDate': data['data']['startDate'],
            'endDate': data['data']['endDate'],
            'currentJob': data['data']['currentJob'],
            'duration': data['data']['duration'],
            'added_time': str(datetime.datetime.now())
        }
    else:
        data_to_push = {
            'degree': data['data']['degree'],
            'institution': data['data']['institution'],
            'city': data['data']['city'],
            'startDate': data['data']['startDate'],
            'endDate': data['data']['endDate'],
            'added_time': str(datetime.datetime.now())
        }
        
    education.insert(0, data_to_push)
    print("edited list ===", education)

    # Update extracted_data at the top level
    extracted_data = user.get('extracted_data', {})
    extracted_data['Education_history'] = education
    users_db.update_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]}, {'$set': {'extracted_data': extracted_data}})
    

    return Response({'successmsg': 'Education details added successfully.'}, status=200)

@api_view(['POST'])
def add_certificate_details(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        users_db = db.get_collection('users')
        user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
        
        if user is None:
            return JsonResponse({'errmsg': 'User not found.'}, status=200)
        
        # 🛠 Prepare the data to push
        new_cert = {
            'name': data['data']['certificateName'],
            'institution': data['data']['institution'],
            'issuer': data['data']['institution'], # For compatibility
            'startDate': data['data']['startDate'],
            'endDate': data['data']['endDate'],
            'dateIssued': data['data']['startDate'], # For compatibility
            'licenseNumber': data['data'].get('licenseNumber', ''),
            'certificationLink': data['data'].get('certificationLink', ''),
            'added_time': str(datetime.datetime.now())
        }

        extracted_data = user.get('extracted_data', {})
        certs = extracted_data.get('certifications', [])
        if not isinstance(certs, list): certs = []
        
        certs.insert(0, new_cert)
        extracted_data['certifications'] = certs
        
        users_db.update_one({'_id': user['_id']}, {'$set': {'extracted_data': extracted_data}})
        
        return JsonResponse({'successmsg': 'Certificate added successfully!'}, status=200)
    except Exception as e:
        return JsonResponse({'errmsg': str(e)}, status=500)



# =============================================================================
# retrieve_skills - Retrieve candidate skills
# Endpoint: POST /retrieveskills/
# Description: Retrieves the skills of a candidate.
# Request: { "id": "<candidate_id>" }
# Response: { "skills": [...] } or { "errmsg": "..." }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.retrieve_skills_request,
    responses={200: schemas.success_response},
    operation_description="Retrieve candidate skills",
    tags=['Candidate - Skills']
)
@api_view(['POST'])
def retrieve_skills(request):
    data = json.loads(request.body.decode("utf-8"))
    all_skills = []
    users_db = db.get_collection('users')
    user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)

    if 'resume' not in user:
        return JsonResponse({'errmsg': 'Please upload your resume.'}, status=200)
    skills = user.get('extracted_data', {}).get('Skills', {})
    for skill_category in skills:
        for item in skills[skill_category]:
            if isinstance(item, dict):
                if 'keywords' in item:
                    all_skills.extend(item['keywords'])
            elif isinstance(item, str):
                all_skills.append(item)
    print(all_skills)
    return JsonResponse({'skills': all_skills}, status=200)

# =============================================================================
# retrieve_resume - Retrieve candidate resume data
# Endpoint: POST /retrieveresume/
# Description: Retrieves the resume data of a candidate.
# Request: { "id": "<candidate_id>", "event": "retrieve" or "delete" }
# Response: { "resume": "..." } or { "errmsg": "..." }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.retrieve_resume_request,
    responses={200: schemas.success_response},
    operation_description="Retrieve candidate resume data",
    tags=['Candidate - Resume']
)
@api_view(['POST'])
def retrieve_resume(request):
    data = json.loads(request.body.decode("utf-8"))
    users_db = db.get_collection('users')
    user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)

    if 'resume' not in user:
        return JsonResponse({'errmsg': 'Please upload your resume.'}, status=200)
    
    if data['event'] == "retrieve":
        return JsonResponse({'resume': user.get('extracted_data', {})}, status=200)
    elif data['event'] == "delete":
        users_db.update_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]}, {'$unset': {'resume': ''}})
        return JsonResponse({'successmsg': 'Resume deleted.'}, status=200)


# =============================================================================
# backfill_domains - Re-detect domains for all existing JDs
# Endpoint: GET /backfilldomains/
# Description: Iterates over every document in the 'jobs' collection,
#              finds all JD fields (keys ending with '_jd'), extracts
#              domains using get_jd_domains() with stricter filtering,
#              and updates each JD with the 'domains' field.
#              Forces re-detection even if domains already exist.
# Response: { successmsg, updated_count, error_count, details }
# =============================================================================
@swagger_auto_schema(
    method='get',
    responses={200: schemas.backfill_domains_response},
    operation_description="Backfill domain detection for all JDs",
    tags=['Admin - Backfill']
)
@api_view(['GET'])
def backfill_domains(request):
    jobs_db = db.get_collection('jobs')
    all_jobs = jobs_db.find()

    jd_pattern = re.compile(r'^.+_jd$')
    updated_count = 0
    error_count = 0
    details = []

    for job_doc in all_jobs:
        doc_id = job_doc['_id']
        updates = {}

        for key, value in job_doc.items():
            if jd_pattern.match(key) and isinstance(value, dict):
                try:
                    old_domains = value.get('domains', [])
                    jd_domains = get_jd_domains(value)
                    value['domains'] = jd_domains['domains']
                    updates[key] = value
                    updated_count += 1
                    details.append({
                        'doc_id': str(doc_id),
                        'jd_key': key,
                        'job_title': value.get('job_title', 'N/A'),
                        'status': 'updated',
                        'old_domains': old_domains,
                        'new_domains': jd_domains['domains']
                    })
                except Exception as e:
                    error_count += 1
                    details.append({
                        'doc_id': str(doc_id),
                        'jd_key': key,
                        'status': f'error: {str(e)}'
                    })

        if updates:
            jobs_db.update_one({'_id': doc_id}, {'$set': updates})

    return JsonResponse({
        'successmsg': 'JD domain backfill completed (stricter filtering applied).',
        'updated_count': updated_count,
        'error_count': error_count,
        'details': details
    }, status=200)


# =============================================================================
# backfill_resume_domains - Re-detect domains for all existing resumes
# Endpoint: GET /backfillresumedomains/
# Description: Iterates over every user with a resume in the 'users'
#              collection, extracts domains using get_resume_domains()
#              with stricter filtering, and updates the resume's
#              'domains' field. Forces re-detection even if domains
#              already exist.
# Response: { successmsg, updated_count, skipped_count, error_count, details }
# =============================================================================
@swagger_auto_schema(
    method='get',
    responses={200: schemas.backfill_domains_response},
    operation_description="Backfill domain detection for all resumes",
    tags=['Admin - Backfill']
)
@api_view(['GET'])
def backfill_resume_domains(request):
    users_db = db.get_collection('users')
    candidates = users_db.find({'resume': {'$exists': True}})

    updated_count = 0
    skipped_count = 0
    error_count = 0
    details = []

    for user in candidates:
        user_id = user['_id']
        resume_field = user.get('resume')

        if not isinstance(resume_field, dict):
            skipped_count += 1
            details.append({
                'user_id': str(user_id),
                'name': user.get('name', 'N/A'),
                'status': 'skipped (resume is not a dict)'
            })
            continue

        resume_data = resume_field.get('extracted_data')
        if not resume_data:
            skipped_count += 1
            details.append({
                'user_id': str(user_id),
                'name': user.get('name', 'N/A'),
                'status': 'skipped (no extracted_data)'
            })
            continue

        try:
            old_domains = resume_data.get('domains', [])
            resume_domain_info = get_resume_domains(resume_data)
            new_domains = resume_domain_info['domains']

            users_db.update_one(
                {'_id': user_id},
                {'$set': {'resume.extracted_data.domains': new_domains}}
            )
            updated_count += 1
            details.append({
                'user_id': str(user_id),
                'name': user.get('name', 'N/A'),
                'status': 'updated',
                'old_domains': old_domains,
                'new_domains': new_domains
            })
        except Exception as e:
            error_count += 1
            details.append({
                'user_id': str(user_id),
                'name': user.get('name', 'N/A'),
                'status': f'error: {str(e)}'
            })

    return JsonResponse({
        'successmsg': 'Resume domain backfill completed (stricter filtering applied).',
        'updated_count': updated_count,
        'skipped_count': skipped_count,
        'error_count': error_count,
        'details': details
    }, status=200)

# =============================================================================
# delete_resume - Delete candidate resume
# Endpoint: POST /deleteresume/
# Description: Deletes the resume of a candidate.
# Request: { "id": "<candidate_id>" }
# Response: { "successmsg": "Resume deleted." } or { "errmsg": "..." }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.delete_resume_request,
    responses={200: schemas.success_response},
    operation_description="Delete candidate resume",
    tags=['Candidate - Resume']
)
@api_view(['POST'])
def delete_resume(request):
    data = json.loads(request.body.decode("utf-8"))
    print(data)
    users_db = db.get_collection('users')
    user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
    if user is None:
        return JsonResponse({'errmsg': 'User not found.'}, status=200)
    
    if 'resume' not in user:
        return JsonResponse({'errmsg': 'User has no resume.'}, status=200)
    
    users_db.update_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]}, {'$unset': {'resume': ''}})
    return JsonResponse({'successmsg': 'Resume deleted successfully.'}, status=200)

# =============================================================================
# user_added_skills - Add or update candidate skills
# Endpoint: POST /useraddedskills/
# Description: Adds or updates the skills of a candidate.
# Request: { "id": "<candidate_id>", "skills": ["skill1", "skill2", ...] }
# Response: { "successmsg": "Skills added successfully." } or { "errmsg": "..." }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.user_added_skills_request,
    responses={200: schemas.success_response},
    operation_description="Add or update candidate skills",
    tags=['Candidate - Skills']
)
@api_view(['POST'])
def user_added_skills(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        users_db = db.get_collection('users')
        user = users_db.find_one({'$or': [{'phone_no': data['id']}, {'email': data['id']}]})
        
        if user is None:
            return JsonResponse({'errmsg': 'User not found.'}, status=200)
        
        new_skills = data.get('skills', [])
        
        # 1. Update top-level skills field
        current_skills = user.get('skills', [])
        if not isinstance(current_skills, list):
            # If it's a dict or string, try to convert or reset
            current_skills = []
            
        # Add new unique skills
        updated_skills = list(set(current_skills + new_skills))
        
        # 2. Update extracted_data.Skills.added_skills for backward compatibility
        extracted_data = user.get('extracted_data', {})
        skills_section = extracted_data.get('Skills', {})
        if not isinstance(skills_section, dict): skills_section = {}
        
        added_skills = skills_section.get('added_skills', [])
        if not isinstance(added_skills, list): added_skills = []
        
        combined_added = list(set(added_skills + new_skills))
        skills_section['added_skills'] = combined_added
        extracted_data['Skills'] = skills_section
        
        users_db.update_one(
            {'_id': user['_id']}, 
            {'$set': {
                'skills': updated_skills,
                'extracted_data': extracted_data
            }}
        )
        
        return JsonResponse({'successmsg': 'Skills updated successfully!'}, status=200)
    except Exception as e:
        print(f"Error in user_added_skills: {e}")
        return JsonResponse({'errmsg': str(e)}, status=200)


# =============================================================================
# match_candidates_for_jd - Match all candidates against a JD
# Endpoint: POST /matchcandidatesforjd/
# Description: Finds all users with resumes, runs domain + skill matching
#              against the given JD using match_jd_resume(). Ensures domains
#              exist on both JD and resumes (backfills if missing). Filters
#              candidates with match_score >= 75 and sorts descending.
# Request: { jobid: str }
# Response: { matched_candidates: [...] }
# =============================================================================

@swagger_auto_schema(
    method='post',
    request_body=schemas.match_candidates_for_jd_request,
    responses={200: schemas.match_candidates_for_jd_response},
    operation_description="Match candidates against a job description",
    tags=['Recruiter - Matching']
)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def match_candidates_for_jd(request):
    data = json.loads(request.body.decode("utf-8"))
    job_id = data.get('jobid') or data.get('job_id')

    if not job_id:
        return JsonResponse({'errmsg': 'Job ID is required.'}, status=200)

    jobs_db = db.get_collection('jobs')
    users_db = db.get_collection('users')

    # --- Find the JD by job_id (Optimized lookup) ---
    jd_data = None
    jd_doc_id = None
    jd_key = None
    jd_pattern = re.compile(r'^.+_jd$')

    # 1. Try modern format (top-level job document)
    job_doc = jobs_db.find_one({'job_id': job_id})
    if job_doc:
        jd_data = job_doc
        jd_doc_id = job_doc['_id']
        jd_key = None
    else:
        # 2. Try MongoDB _id (if job_id looks like an ObjectId)
        try:
            job_doc = jobs_db.find_one({'_id': ObjectId(job_id)})
            if job_doc:
                jd_data = job_doc
                jd_doc_id = job_doc['_id']
                jd_key = None
        except:
            pass

    # 3. Fallback to scanning for nested _jd (Legacy format)
    if not jd_data:
        # Search specifically for documents that might contain this jd_id
        legacy_docs = jobs_db.find({f"{job_id}_jd": {"$exists": True}})
        for doc in legacy_docs:
            for key, value in doc.items():
                if jd_pattern.match(key) and isinstance(value, dict):
                    if value.get('job_id') == job_id:
                        jd_data = value
                        jd_doc_id = doc['_id']
                        jd_key = key
                        break
            if jd_data: break

    if not jd_data:
        return JsonResponse({'errmsg': 'Job not found.'}, status=200)

    # --- Ensure JD has domains ---
    if not jd_data.get('domains'):
        jd_domain_info = functions.get_jd_domains(jd_data)
        jd_data['domains'] = jd_domain_info['domains']
        jobs_db.update_one({'_id': jd_doc_id}, {'$set': {jd_key: jd_data}})

    # --- Match against all candidates who have extracted resume data ---
    potential_candidates = list(users_db.find({
        "$or": [
            {"extracted_data": {"$exists": True}},
            {"resume.extracted_data": {"$exists": True}}
        ]
    }))
    
    matched_candidates = []

    for user in potential_candidates:
        # Unified extraction logic
        resume_data = user.get('extracted_data')
        is_top_level = True
        
        if not resume_data:
            resume_field = user.get('resume')
            if isinstance(resume_field, dict):
                resume_data = resume_field.get('extracted_data')
                is_top_level = False
        
        if not resume_data:
            continue

        # Ensure resume has domains
        if not resume_data.get('domains'):
            resume_domain_info = functions.get_resume_domains(resume_data)
            resume_data['domains'] = resume_domain_info['domains']
            # Backfill domains in DB
            if is_top_level:
                users_db.update_one(
                    {'_id': user['_id']},
                    {'$set': {'extracted_data.domains': resume_data['domains']}}
                )
            else:
                users_db.update_one(
                    {'_id': user['_id']},
                    {'$set': {'resume.extracted_data.domains': resume_data['domains']}}
                )

        # Run matching
        result = functions.match_jd_resume(jd_data, resume_data)

        # Relaxed threshold to 40% for better candidate discovery
        if result.get('match_score', 0) >= 40:
            # Get latest work designation
            work_experience = resume_data.get('WorkExperience', [])
            latest_designation = ''
            latest_company = ''
            if work_experience and len(work_experience) > 0:
                latest_designation = work_experience[0].get('jobTitle', '')
                latest_company = work_experience[0].get('companyName', '')

            # Filter to only short keyword-like terms (not sentences)
            def is_keyword(term):
                t = term.strip()
                words = t.split()
                if len(words) > 6 or len(t) > 60:
                    return False
                # Skip fragments that start with conjunctions/prepositions
                filler_starts = ('and ', 'or ', 'with ', 'in ', 'to ', 'of ', 'the ', 'for ')
                if t.lower().startswith(filler_starts):
                    return False
                # Skip terms that look like metadata
                if ':' in t and any(kw in t.lower() for kw in ['not specified', 'inferred', 'years']):
                    return False
                # Skip filler words
                filler_words = {'etc', 'ex', 'e.g', 'i.e', 'eg', 'ie', 'na', 'n/a', 'etc.', 'e.g.', 'i.e.', 'preferred', 'required', 'optional'}
                if t.lower().strip('.') in filler_words:
                    return False
                return True

            matched_candidates.append({
                'candidate_name': user.get('name', '') + ' ' + user.get('last_name', ''),
                'candidate_id': str(user['_id']),
                'search_id': user.get('phone_no') or user.get('email', ''),
                'match_score': result['match_score'],
                'matching_skills': [s for s in result.get('matching_skills', []) if is_keyword(s)],
                'missing_skills': [s for s in result.get('missing_skills', []) if is_keyword(s)],
                'overlapping_domains': result.get('overlapping_domains', []),
                'latest_designation': latest_designation,
                'latest_company': latest_company,
                'resume': resume_data
            })

    # Sort by match_score descending
    matched_candidates.sort(key=lambda x: x['match_score'], reverse=True)

    return JsonResponse({'matched_candidates': matched_candidates}, status=200)


# =============================================================================
# get_job_by_id - Retrieve a single job posting by its job_id
# Endpoint: POST /getjobbyjobid/
# Description: Searches through all jobs to find one matching the given job_id.
#              Returns the job details and recruiter info.
# Request: { jobid: str (UUID) }
# Response: { job_details: object, recruiter_details: object }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.get_job_by_id_request,
    responses={200: schemas.success_response},
    operation_description="Get job details by job ID",
    tags=['Jobs']
)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_job_by_id(request):
    data = json.loads(request.body.decode("utf-8"))
    job_id = str(data['jobid'])
    jobs_db = db.get_collection('jobs')

    # 1. Try finding job as a top-level document (modern format)
    job = jobs_db.find_one({'job_id': job_id})
    if not job:
        try:
            from bson.objectid import ObjectId
            job = jobs_db.find_one({'_id': ObjectId(job_id)})
        except:
            pass
    
    if job:
        # Normalize top-level job document for frontend consistency
        job['_id'] = str(job['_id'])
        
        # 🔄 Standardize core fields
        if 'job_title' in job and 'jobdesignation' not in job: job['jobdesignation'] = job['job_title']
        if 'jobtitle' in job and 'jobdesignation' not in job: job['jobdesignation'] = job['jobtitle']
        if 'salary' in job and 'ctc' not in job: job['ctc'] = job['salary']
        if 'ctc' in job and 'salary' not in job: job['salary'] = job['ctc']
        if 'location' in job and 'joblocation' not in job: job['joblocation'] = job['location']
        if 'joblocation' in job and 'location' not in job: job['location'] = job['joblocation']
        
        # 🔄 Handle underscore vs non-underscore mismatches (Backward compatibility for AI-extracted JDs)
        normalization_map = {
            'work_mode': 'workmode',
            'notice_period': 'noticeperiod',
            'age_limit': 'agelimit',
            'about_the_role': 'abouttherole',
            'key_responsibilities': 'keyresponsibilities',
            'required_experience': 'requiredexperience',
            'overall_experience': 'overallexperience',
            'must_have_requirements': 'musthaverequirements',
            'good_to_have_requirements': 'goodtohaverequirements',
            'company_name': 'companyname'
        }
        
        for old_key, new_key in normalization_map.items():
            if old_key in job and new_key not in job:
                job[new_key] = job[old_key]
            elif new_key in job and old_key not in job:
                job[old_key] = job[new_key]
        
        # --- Check if candidate has already applied ---
        already_applied = False
        user_type = request.user.groups.first().name if request.user.groups.exists() else 'info'
        # In this project, types are often passed in session, but we can check if they are in 'users' collection
        users_db = db.get_collection('users')
        current_candidate = users_db.find_one({'$or': [{'email': request.user.username}, {'phone_no': request.user.username}]})
        
        if current_candidate:
            candidate_id = str(current_candidate['_id'])
            applies_field = f'{job_id}_applies'
            all_applies = job.get(applies_field, job.get('applies', []))
            for application in all_applies:
                if application.get('candidateid') == candidate_id:
                    already_applied = True
                    break
        
        # --- Look up recruiter details ---
        recruiter_details = {}
        recruiters_db = db.get_collection('recruiters')
        posted_by = job.get('posted_by', '')
        if posted_by:
            recruiter = recruiters_db.find_one({'recruiter_name': posted_by})
            if recruiter:
                recruiter['_id'] = str(recruiter['_id'])
                recruiter_details = recruiter
        
        return Response({
            'job_details': job, 
            'recruiter_details': recruiter_details,
            'already_applied': already_applied
        }, status=200)

    # 2. Legacy nested _jd search
    pattern = r'_jd$'
    all_recruiters = jobs_db.find()
    for recruiter_record in all_recruiters:
        for key, value in recruiter_record.items():
            if re.search(pattern, key) and isinstance(value, dict):
                if str(value.get('job_id')) == job_id:
                    # Normalize nested job details
                    if 'job_title' in value and 'jobdesignation' not in value: value['jobdesignation'] = value['job_title']
                    if 'jobtitle' in value and 'jobdesignation' not in value: value['jobdesignation'] = value['jobtitle']
                    if 'salary' in value and 'ctc' not in value: value['ctc'] = value['salary']
                    if 'ctc' in value and 'salary' not in value: value['salary'] = value['ctc']
                    if 'location' in value and 'joblocation' not in value: value['joblocation'] = value['location']
                    if 'joblocation' in value and 'location' not in value: value['location'] = value['joblocation']
                    
                    normalization_map = {
                        'work_mode': 'workmode', 'notice_period': 'noticeperiod', 'age_limit': 'agelimit',
                        'about_the_role': 'abouttherole', 'key_responsibilities': 'keyresponsibilities',
                        'required_experience': 'requiredexperience', 'overall_experience': 'overallexperience',
                        'must_have_requirements': 'musthaverequirements', 'good_to_have_requirements': 'goodtohaverequirements',
                        'company_name': 'companyname'
                    }
                    for ok, nk in normalization_map.items():
                        if ok in value and nk not in value: value[nk] = value[ok]
                        elif nk in value and ok not in value: value[ok] = value[nk]

                    # --- Check if candidate has already applied (Legacy) ---
                    already_applied = False
                    users_db = db.get_collection('users')
                    current_candidate = users_db.find_one({'$or': [{'email': request.user.username}, {'phone_no': request.user.username}]})
                    
                    if current_candidate:
                        candidate_id = str(current_candidate['_id'])
                        applies_field = f'{job_id}_applies'
                        all_applies = recruiter_record.get(applies_field, [])
                        for application in all_applies:
                            if application.get('candidateid') == candidate_id:
                                already_applied = True
                                break

                    # --- Look up recruiter details (Legacy) ---
                    recruiter_details = {}
                    posted_by = value.get('posted_by', '')
                    recruiters_db = db.get_collection('recruiters')
                    if posted_by:
                        recruiter = recruiters_db.find_one({'recruiter_name': posted_by})
                        if recruiter:
                            recruiter['_id'] = str(recruiter['_id'])
                            recruiter_details = recruiter

                    return Response({
                        'job_details': value, 
                        'recruiter_details': recruiter_details,
                        'already_applied': already_applied
                    }, status=200)

    return JsonResponse({'errmsg': 'Job not found.'}, status=200)
# =============================================================================
# get_company_public_details - Retrieve public details of a single company
# Endpoint: POST /getcompanybyid/
# Description: Returns public details of a company by ID.
#              Includes company name, website, contact email, industry, etc.
# Request: { companyid: str }
# Response: { company_name, company_website, contact_email, ... }
# =============================================================================
@swagger_auto_schema(
    method='post',
    request_body=schemas.get_company_public_details_request,
    responses={200: schemas.success_response},
    operation_description="Get public company details by name",
    tags=['Companies']
)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def get_company_public_details(request):
    try:
        data = json.loads(request.body.decode("utf-8"))
        company_id = data.get('companyid')
        
        if not company_id:
            return JsonResponse({'errmsg': 'Company ID is required.'}, status=200)

        companies_db = db.get_collection('companies')
        company = companies_db.find_one({'_id': ObjectId(company_id)})

        if company is None:
            return JsonResponse({'errmsg': 'Company not found.'}, status=200)

        company_details = {
            'company_name': company.get('company_name', ''),
            'company_website': company.get('company_website', ''),
            'contact_email': company.get('email', ''), # Using email as contact email based on get_all_companies logic
            'industry_sector': company.get('industry_sector', ''),
            'city': company.get('city', ''),
            'social_media_url': company.get('social_media_url', ''),
            'company_id': str(company['_id'])
        }
        
        return Response(company_details, status=200)
    except Exception as e:
        print(f"Error fetching company details: {e}")
        return JsonResponse({'errmsg': 'An error occurred while fetching company details.'}, status=200)