"""
RiteHyre API Schemas
=====================
This module defines request and response schemas for all RiteHyre APIs.
Used with drf-yasg for Swagger/OpenAPI documentation.
"""

from drf_yasg import openapi



# ============================================================================
# COMMON RESPONSE SCHEMAS
# ============================================================================

success_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING, description='Success message'),
    }
)

error_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'errmsg': openapi.Schema(type=openapi.TYPE_STRING, description='Error message'),
    }
)

alert_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'alertmsg': openapi.Schema(type=openapi.TYPE_STRING, description='Alert/Warning message'),
    }
)

auth_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'authtoken': openapi.Schema(type=openapi.TYPE_STRING, description='Authentication token'),
    }
)


# ============================================================================
# CANDIDATE/USER SCHEMAS (views.py)
# ============================================================================

# --- OTP Schemas ---
send_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['phone_number', 'event'],
    properties={
        'phone_number': openapi.Schema(type=openapi.TYPE_STRING, description='10-digit phone number'),
        'event': openapi.Schema(type=openapi.TYPE_STRING, enum=['register', 'login'], description='OTP event type'),
    }
)

verify_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['otp', 'phonenumber'],
    properties={
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='6-digit OTP'),
        'phonenumber': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number'),
    }
)

email_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email', 'phonenumber'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL, description='Email address'),
        'phonenumber': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number'),
    }
)

email_verify_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email', 'otp'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='6-digit OTP'),
    }
)

# --- Login Schemas ---
login_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'password'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number or email'),
        'password': openapi.Schema(type=openapi.TYPE_STRING, description='User password'),
    }
)

google_login_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['credential'],
    properties={
        'credential': openapi.Schema(type=openapi.TYPE_STRING, description='Google OAuth credential token'),
    }
)

# --- Personal Info Schemas ---
personal_info_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['data'],
    properties={
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'name': openapi.Schema(type=openapi.TYPE_STRING, description='First name'),
                'lastname': openapi.Schema(type=openapi.TYPE_STRING, description='Last name'),
                'password': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
                'phonenumber': openapi.Schema(type=openapi.TYPE_STRING),
                'age': openapi.Schema(type=openapi.TYPE_STRING),
                'gender': openapi.Schema(type=openapi.TYPE_STRING, enum=['Male', 'Female', 'Other']),
                'address': openapi.Schema(type=openapi.TYPE_STRING),
                'city': openapi.Schema(type=openapi.TYPE_STRING),
                'state': openapi.Schema(type=openapi.TYPE_STRING),
                'zip': openapi.Schema(type=openapi.TYPE_STRING),
                'resume': openapi.Schema(type=openapi.TYPE_STRING),
                'profilepicture': openapi.Schema(type=openapi.TYPE_STRING),
            }
        )
    }
)

# --- Education Info Schemas ---
education_info_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['candidateemail', 'data'],
    properties={
        'candidateemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'data': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'degree': openapi.Schema(type=openapi.TYPE_STRING),
                    'institution': openapi.Schema(type=openapi.TYPE_STRING),
                    'year': openapi.Schema(type=openapi.TYPE_STRING),
                    'grade': openapi.Schema(type=openapi.TYPE_STRING),
                }
            )
        )
    }
)

# --- Work Experience Schemas ---
work_experience_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'workexperience': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'company': openapi.Schema(type=openapi.TYPE_STRING),
                    'designation': openapi.Schema(type=openapi.TYPE_STRING),
                    'start_date': openapi.Schema(type=openapi.TYPE_STRING),
                    'end_date': openapi.Schema(type=openapi.TYPE_STRING),
                }
            )
        ),
        'certificates': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
    }
)

# --- Candidate Profile Schemas ---
candidate_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number or email'),
    }
)

candidate_profile_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'name': openapi.Schema(type=openapi.TYPE_STRING),
        'phone_number': openapi.Schema(type=openapi.TYPE_STRING),
        'age': openapi.Schema(type=openapi.TYPE_STRING),
        'email': openapi.Schema(type=openapi.TYPE_STRING),
        'gender': openapi.Schema(type=openapi.TYPE_STRING),
        'resume': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Apply to Job Schemas ---
apply_to_job_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['phonenumber', 'recruiteremail', 'jobid'],
    properties={
        'phonenumber': openapi.Schema(type=openapi.TYPE_STRING, description='Candidate phone/email'),
        'recruiteremail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'jobid': openapi.Schema(type=openapi.TYPE_STRING, description='Job UUID'),
    }
)

# --- Change Password Schemas ---
change_password_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'type', 'oldpassword', 'newpassword', 'confirmpassword'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number'),
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'oldpassword': openapi.Schema(type=openapi.TYPE_STRING),
        'newpassword': openapi.Schema(type=openapi.TYPE_STRING),
        'confirmpassword': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Image Upload Schema (multipart/form-data) ---
image_upload_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['image', 'phonenumber'],
    properties={
        'image': openapi.Schema(type=openapi.TYPE_FILE, description='Profile image file'),
        'phonenumber': openapi.Schema(type=openapi.TYPE_STRING),
    }
)


# ============================================================================
# RECRUITER SCHEMAS (recruiters.py)
# ============================================================================

# --- Recruiter Registration ---
recruiter_registration_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['data'],
    properties={
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'name': openapi.Schema(type=openapi.TYPE_STRING),
                'recruiteremail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
                'password': openapi.Schema(type=openapi.TYPE_STRING),
                'age': openapi.Schema(type=openapi.TYPE_STRING),
                'gender': openapi.Schema(type=openapi.TYPE_STRING),
                'jobdesignation': openapi.Schema(type=openapi.TYPE_STRING),
                'companyname': openapi.Schema(type=openapi.TYPE_STRING),
                'field': openapi.Schema(type=openapi.TYPE_STRING),
                'address': openapi.Schema(type=openapi.TYPE_STRING),
                'city': openapi.Schema(type=openapi.TYPE_STRING),
                'state': openapi.Schema(type=openapi.TYPE_STRING),
                'zip': openapi.Schema(type=openapi.TYPE_STRING),
                'pan_number': openapi.Schema(type=openapi.TYPE_STRING),
                'gst_number': openapi.Schema(type=openapi.TYPE_STRING),
                'director_identification_number': openapi.Schema(type=openapi.TYPE_STRING),
                'corporate_identification_number': openapi.Schema(type=openapi.TYPE_STRING),
            }
        )
    }
)

# --- Recruiter Profile ---
recruiter_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['recruiterid'],
    properties={
        'recruiterid': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number or email'),
    }
)

recruiter_profile_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'recruiter_data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'name': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING),
                'phone_no': openapi.Schema(type=openapi.TYPE_STRING),
                'job_designation': openapi.Schema(type=openapi.TYPE_STRING),
                'company_name': openapi.Schema(type=openapi.TYPE_STRING),
                'company_address': openapi.Schema(type=openapi.TYPE_STRING),
            }
        ),
        'company_data': openapi.Schema(type=openapi.TYPE_OBJECT, description='Company details if member'),
    }
)

# --- Post a Job ---
post_job_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['data'],
    properties={
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'id': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter phone/email'),
                'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['recruiter', 'company']),
                'job_title': openapi.Schema(type=openapi.TYPE_STRING),
                'ctc': openapi.Schema(type=openapi.TYPE_STRING),
                'work_mode': openapi.Schema(type=openapi.TYPE_STRING, enum=['Remote', 'Hybrid', 'On-site']),
                'notice_period': openapi.Schema(type=openapi.TYPE_STRING),
                'location': openapi.Schema(type=openapi.TYPE_STRING),
                'about_the_role': openapi.Schema(type=openapi.TYPE_STRING),
                'key_responsibilities': openapi.Schema(type=openapi.TYPE_STRING),
                'required_experience': openapi.Schema(type=openapi.TYPE_STRING),
                'overall_experience': openapi.Schema(type=openapi.TYPE_STRING),
                'must_have_requirements': openapi.Schema(type=openapi.TYPE_STRING),
                'good_to_have_requirements': openapi.Schema(type=openapi.TYPE_STRING),
                'qualifications': openapi.Schema(type=openapi.TYPE_STRING),
            }
        )
    }
)

# --- Get Job Details ---
get_job_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['recruiterid'],
    properties={
        'recruiterid': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter phone/email'),
    }
)

get_job_details_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'recruiter_details': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'poster_id': openapi.Schema(type=openapi.TYPE_STRING),
                'poster_name': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING),
                'recruiter_name': openapi.Schema(type=openapi.TYPE_STRING),
            }
        ),
        'jobs': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(type=openapi.TYPE_OBJECT)
        ),
    }
)

# --- Get Applicant Details ---
get_applicant_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['jobid', 'recruitername'],
    properties={
        'jobid': openapi.Schema(type=openapi.TYPE_STRING, description='Job UUID'),
        'recruitername': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

get_applicant_details_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'applicants': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'name': openapi.Schema(type=openapi.TYPE_STRING),
                    'gender': openapi.Schema(type=openapi.TYPE_STRING),
                    'age': openapi.Schema(type=openapi.TYPE_STRING),
                    'applied_time': openapi.Schema(type=openapi.TYPE_STRING),
                    'application_id': openapi.Schema(type=openapi.TYPE_STRING),
                }
            )
        )
    }
)

# --- Send Offer ---
send_offer_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'type', 'candidatedata', 'jobdata'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter/Company phone/email'),
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['recruiter', 'company']),
        'candidatedata': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'applicantData': openapi.Schema(
                    type=openapi.TYPE_ARRAY,
                    items=openapi.Schema(
                        type=openapi.TYPE_OBJECT,
                        properties={
                            'candidateid': openapi.Schema(type=openapi.TYPE_STRING),
                        }
                    )
                )
            }
        ),
        'jobdata': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'job_id': openapi.Schema(type=openapi.TYPE_STRING),
            }
        ),
    }
)

# --- Add a Member ---
add_member_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['data', 'adminDetails'],
    properties={
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['recruiter', 'company']),
                'name': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
                'phonenumber': openapi.Schema(type=openapi.TYPE_STRING),
                'gender': openapi.Schema(type=openapi.TYPE_STRING),
                'password': openapi.Schema(type=openapi.TYPE_STRING),
                'role': openapi.Schema(type=openapi.TYPE_STRING, description='Job designation'),
            }
        ),
        'adminDetails': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'id': openapi.Schema(type=openapi.TYPE_STRING, description='Admin phone/email'),
            }
        ),
    }
)

# --- JD Upload Response ---
jd_upload_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'job_title': openapi.Schema(type=openapi.TYPE_STRING),
                'company_name': openapi.Schema(type=openapi.TYPE_STRING),
                'ctc': openapi.Schema(type=openapi.TYPE_STRING),
                'work_mode': openapi.Schema(type=openapi.TYPE_STRING),
                'notice_period': openapi.Schema(type=openapi.TYPE_STRING),
                'location': openapi.Schema(type=openapi.TYPE_STRING),
                'about_the_role': openapi.Schema(type=openapi.TYPE_STRING),
                'key_responsibilities': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
                'required_experience': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
                'overall_experience': openapi.Schema(type=openapi.TYPE_STRING),
                'must_have_requirements': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
                'good_to_have_requirements': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
                'qualifications': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
            }
        ),
        'nullfields': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
    }
)


# ============================================================================
# COMPANY SCHEMAS (company.py)
# ============================================================================

# --- Company Registration ---
company_registration_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['data'],
    properties={
        'data': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'name': openapi.Schema(type=openapi.TYPE_STRING, description='Contact person name'),
                'phone_no': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
                'password': openapi.Schema(type=openapi.TYPE_STRING),
                'company_name': openapi.Schema(type=openapi.TYPE_STRING),
                'about_company': openapi.Schema(type=openapi.TYPE_STRING),
                'industry_sector': openapi.Schema(type=openapi.TYPE_STRING),
                'company_website': openapi.Schema(type=openapi.TYPE_STRING),
                'contact_email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
                'social_media_url': openapi.Schema(type=openapi.TYPE_STRING),
                'address': openapi.Schema(type=openapi.TYPE_STRING),
                'city': openapi.Schema(type=openapi.TYPE_STRING),
                'zip_code': openapi.Schema(type=openapi.TYPE_STRING),
                'job_designation': openapi.Schema(type=openapi.TYPE_STRING),
                'role': openapi.Schema(type=openapi.TYPE_STRING, default='admin'),
            }
        )
    }
)

# --- Company Profile ---
company_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['companyid'],
    properties={
        'companyid': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number or email'),
    }
)

company_profile_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'company_details': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'name': openapi.Schema(type=openapi.TYPE_STRING),
                'companyname': openapi.Schema(type=openapi.TYPE_STRING),
                'aboutcompany': openapi.Schema(type=openapi.TYPE_STRING),
                'industrysector': openapi.Schema(type=openapi.TYPE_STRING),
                'companywebsite': openapi.Schema(type=openapi.TYPE_STRING),
                'contactemail': openapi.Schema(type=openapi.TYPE_STRING),
                'phonenumber': openapi.Schema(type=openapi.TYPE_STRING),
                'socialmediaurl': openapi.Schema(type=openapi.TYPE_STRING),
                'city': openapi.Schema(type=openapi.TYPE_STRING),
                'zipcode': openapi.Schema(type=openapi.TYPE_STRING),
                'designation': openapi.Schema(type=openapi.TYPE_STRING),
                'email': openapi.Schema(type=openapi.TYPE_STRING),
            }
        ),
        'admin_company_details': openapi.Schema(type=openapi.TYPE_OBJECT, description='Admin company details if member'),
    }
)

# --- Edit Company Profile ---
edit_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'field', 'value'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Phone number or email'),
        'field': openapi.Schema(type=openapi.TYPE_STRING, description='Field name to edit'),
        'value': openapi.Schema(type=openapi.TYPE_STRING, description='New value'),
    }
)

# --- Change Email ---
change_email_send_code_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'oldemail'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'typeofemail': openapi.Schema(type=openapi.TYPE_STRING, enum=['personal_email', 'company_email'], description='Required for company type'),
        'oldemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
    }
)

change_email_confirm_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'oldemail', 'newemail'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'typeofemail': openapi.Schema(type=openapi.TYPE_STRING, enum=['personal_email', 'company_email']),
        'oldemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'newemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
    }
)


# ============================================================================
# FILE UPLOAD SCHEMAS
# ============================================================================

resume_upload_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'filename': openapi.Schema(type=openapi.TYPE_STRING, description='Generated filename'),
    }
)

image_upload_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'image': openapi.Schema(type=openapi.TYPE_STRING, description='Generated image filename'),
    }
)


# ============================================================================
# JOB LISTING SCHEMAS
# ============================================================================

get_all_jobs_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'jobs': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(type=openapi.TYPE_OBJECT)
        ),
        'recruiter_data': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'recruiter_name': openapi.Schema(type=openapi.TYPE_STRING),
                    'company_name': openapi.Schema(type=openapi.TYPE_STRING),
                    'recruiter_email': openapi.Schema(type=openapi.TYPE_STRING),
                    'job_designation': openapi.Schema(type=openapi.TYPE_STRING),
                }
            )
        ),
    }
)

jobs_by_company_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['companyname'],
    properties={
        'companyname': openapi.Schema(type=openapi.TYPE_STRING),
    }
)


# ============================================================================
# ADDITIONAL SCHEMAS
# ============================================================================


search_candidates_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['skills'],
    properties={
        'skills': openapi.Schema(type=openapi.TYPE_STRING, description='Skill to search for'),
    }
)

# --- View Candidate Profile (Recruiter) ---
view_candidate_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['candidatedata'],
    properties={
        'candidatedata': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
            }
        )
    }
)

# --- Company OTP Schemas ---
company_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['phone_number', 'event'],
    properties={
        'phone_number': openapi.Schema(type=openapi.TYPE_STRING),
        'event': openapi.Schema(type=openapi.TYPE_STRING, enum=['register', 'login']),
    }
)

company_email_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email', 'phone_number'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'phone_number': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Change Phone Number ---
change_phone_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'newphonenumber'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Current phone/email'),
        'newphonenumber': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Offer Details ---
retrieve_offer_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Candidate phone number or email'),
    }
)

retrieve_offer_details_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'offers': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'key': openapi.Schema(type=openapi.TYPE_STRING, description='Job ID'),
                    'title': openapi.Schema(type=openapi.TYPE_STRING),
                    'companyname': openapi.Schema(type=openapi.TYPE_STRING),
                    'salary': openapi.Schema(type=openapi.TYPE_STRING),
                    'jobtype': openapi.Schema(type=openapi.TYPE_STRING),
                    'offered_time': openapi.Schema(type=openapi.TYPE_STRING),
                }
            )
        ),
    }
)

update_offer_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'event', 'offerdetails'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Candidate phone number or email'),
        'event': openapi.Schema(type=openapi.TYPE_STRING, enum=['accept', 'reject'], description='Action to perform'),
        'offerdetails': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'key': openapi.Schema(type=openapi.TYPE_STRING, description='Job ID'),
            }
        ),
    }
)

# --- Record User History ---
record_user_history_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['userid', 'action'],
    properties={
        'userid': openapi.Schema(type=openapi.TYPE_STRING),
        'action': openapi.Schema(type=openapi.TYPE_STRING),
    }
)


# --- Resume Upload AI ---
resume_upload_ai_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'data': openapi.Schema(type=openapi.TYPE_OBJECT, description='Extracted resume data'),
        'nullfields': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
    }
)

# --- Candidate Compatibility ---
candidate_compatibility_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'job_details'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Candidate phone number or email'),
        'job_details': openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'company_name': openapi.Schema(type=openapi.TYPE_STRING),
                'job_id': openapi.Schema(type=openapi.TYPE_STRING),
            }
        ),
        'event': openapi.Schema(type=openapi.TYPE_STRING, description='Optional event type'),
    }
)

candidate_compatibility_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'full_report': openapi.Schema(type=openapi.TYPE_OBJECT, description='Full compatibility report'),
        'scores': openapi.Schema(
            type=openapi.TYPE_ARRAY,
            items=openapi.Schema(
                type=openapi.TYPE_OBJECT,
                properties={
                    'fit_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'experience_relevance_index_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'role_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'proficiency_must_have_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'proficiency_good_to_have_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'domain_fit_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                    'soft_score': openapi.Schema(type=openapi.TYPE_INTEGER),
                }
            )
        ),
    }
)

# --- Edit Incomplete Data ---
edit_incomplete_data_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'data'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING),
        'data': openapi.Schema(type=openapi.TYPE_OBJECT, description='Data fields to update'),
    }
)

# --- Check Documents Status ---
check_documents_status_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter/Company ID'),
    }
)

# --- Get All Members ---
get_all_members_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'type'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING),
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['recruiter', 'company']),
    }
)

# --- Edit Recruiter Profile ---
edit_recruiter_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'field', 'value'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING),
        'field': openapi.Schema(type=openapi.TYPE_STRING),
        'value': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Edit Candidate Profile ---
edit_candidate_profile_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'field', 'value'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING),
        'field': openapi.Schema(type=openapi.TYPE_STRING),
        'value': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Get Candidate And Offer Details ---
get_candidate_and_offer_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['applicationid'],
    properties={
        'applicationid': openapi.Schema(type=openapi.TYPE_STRING),
    }
)


# --- Upload Multiple Profiles ---
upload_multiple_profiles_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'processed': openapi.Schema(type=openapi.TYPE_INTEGER),
        'failed': openapi.Schema(type=openapi.TYPE_INTEGER),
    }
)

# --- OTP Response ---
otp_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='Generated OTP'),
    }
)


# ============================================================================
# PASSWORD RESET SCHEMAS
# ============================================================================

# --- Forgot Password Send OTP ---
forgot_password_send_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['identifier'],
    properties={
        'identifier': openapi.Schema(type=openapi.TYPE_STRING, description='Email or phone number'),
    }
)

# --- Forgot Password Verify OTP ---
forgot_password_verify_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['identifier', 'otp'],
    properties={
        'identifier': openapi.Schema(type=openapi.TYPE_STRING, description='Email or phone number'),
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='6-digit OTP'),
    }
)

# --- Reset Password ---
reset_password_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['identifier', 'password', 'reset_token'],
    properties={
        'identifier': openapi.Schema(type=openapi.TYPE_STRING, description='Email or phone number'),
        'password': openapi.Schema(type=openapi.TYPE_STRING, description='New password'),
        'reset_token': openapi.Schema(type=openapi.TYPE_STRING, description='Reset token from OTP verification'),
    }
)


# ============================================================================
# OTP + SUCCESS RESPONSE SCHEMAS
# ============================================================================

otp_with_success_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='Generated OTP code'),
    }
)


# ============================================================================
# CREDENTIAL CHANGE SCHEMAS
# ============================================================================

# --- Send Verification Code (email/password/phone change) ---
verify_code_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'change_type'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'change_type': openapi.Schema(type=openapi.TYPE_STRING, enum=['email', 'password', 'phonenumber']),
        'typeofemail': openapi.Schema(type=openapi.TYPE_STRING, enum=['personal_email', 'company_email'], description='Required for company email changes'),
        'oldemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL, description='Required for email change'),
        'otp_sent_to': openapi.Schema(type=openapi.TYPE_STRING, enum=['phone', 'email'], description='Required for password change'),
        'client_phonenumber': openapi.Schema(type=openapi.TYPE_STRING),
        'client_email': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Confirm Credential Change ---
confirm_credential_change_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'change_type'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'change_type': openapi.Schema(type=openapi.TYPE_STRING, enum=['email', 'password']),
        'oldemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'newemail': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'password': openapi.Schema(type=openapi.TYPE_STRING, description='New password for password changes'),
    }
)

# --- Add/Change Phone Number ---
add_phone_number_send_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'oldphonenumber'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'oldphonenumber': openapi.Schema(type=openapi.TYPE_STRING),
        'newphonenumber': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

add_phone_number_verify_otp_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['type', 'oldphonenumber', 'otp'],
    properties={
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['candidate', 'recruiter', 'company']),
        'oldphonenumber': openapi.Schema(type=openapi.TYPE_STRING),
        'newphonenumber': openapi.Schema(type=openapi.TYPE_STRING),
        'otp': openapi.Schema(type=openapi.TYPE_STRING, description='OTP sent to phone'),
    }
)


# ============================================================================
# RECRUITER ADDITIONAL SCHEMAS
# ============================================================================

# --- JD Upload (multipart) ---
jd_upload_request_manual = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'file': openapi.Schema(type=openapi.TYPE_FILE, description='JD file (.pdf, .docx, .txt)'),
        'recruiterid': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter phone/email'),
    }
)

# --- Search Candidates Response ---
search_candidates_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'data': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_OBJECT, description='Matching candidate data')),
    }
)

# --- Verify Documents ---
verify_documents_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id', 'type'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter/Company phone/email'),
        'type': openapi.Schema(type=openapi.TYPE_STRING, enum=['recruiter', 'company']),
        'pan_number': openapi.Schema(type=openapi.TYPE_STRING),
        'gst_number': openapi.Schema(type=openapi.TYPE_STRING),
        'director_identification_number': openapi.Schema(type=openapi.TYPE_STRING),
        'corporate_identification_number': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Get Criteria Report ---
get_criteria_report_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'files': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_FILE), description='Resume files'),
        'criteriasheet': openapi.Schema(type=openapi.TYPE_FILE, description='Criteria spreadsheet (.xlsx)'),
    }
)


# ============================================================================
# VIEWS.PY ADDITIONAL SCHEMAS
# ============================================================================

# --- Get All Companies ---
get_all_companies_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'companies': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_OBJECT)),
    }
)

# --- Jobs by Company ---
jobs_by_company_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'jobs': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_OBJECT)),
    }
)

# --- User Added Skills ---
user_added_skills_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email', 'skills'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'skills': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_STRING)),
    }
)

# --- Retrieve Skills ---
retrieve_skills_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
    }
)

# --- Match Candidates for JD ---
match_candidates_for_jd_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['job_id', 'recruiter_id'],
    properties={
        'job_id': openapi.Schema(type=openapi.TYPE_STRING, description='Job UUID'),
        'recruiter_id': openapi.Schema(type=openapi.TYPE_STRING, description='Recruiter phone/email'),
    }
)

match_candidates_for_jd_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'matched_candidates': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_OBJECT)),
        'total_candidates_scanned': openapi.Schema(type=openapi.TYPE_INTEGER),
        'total_matched': openapi.Schema(type=openapi.TYPE_INTEGER),
    }
)

# --- Delete Resume ---
delete_resume_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
    }
)

# --- Retrieve Resume ---
retrieve_resume_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
    }
)

# --- Get Job By ID ---
get_job_by_id_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['job_id'],
    properties={
        'job_id': openapi.Schema(type=openapi.TYPE_STRING, description='Job UUID'),
    }
)

# --- Get Company Public Details ---
get_company_public_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['company_name'],
    properties={
        'company_name': openapi.Schema(type=openapi.TYPE_STRING),
    }
)

# --- Add Education Details ---
add_education_details_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['email', 'data'],
    properties={
        'email': openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_EMAIL),
        'data': openapi.Schema(type=openapi.TYPE_ARRAY, items=openapi.Schema(type=openapi.TYPE_OBJECT)),
    }
)

# --- Candidate Applies ---
candidate_applies_request = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    required=['id'],
    properties={
        'id': openapi.Schema(type=openapi.TYPE_STRING, description='Candidate phone or email'),
    }
)

# --- Backfill Domains ---
backfill_domains_response = openapi.Schema(
    type=openapi.TYPE_OBJECT,
    properties={
        'successmsg': openapi.Schema(type=openapi.TYPE_STRING),
        'total_updated': openapi.Schema(type=openapi.TYPE_INTEGER),
        'errors': openapi.Schema(type=openapi.TYPE_INTEGER),
    }
)

