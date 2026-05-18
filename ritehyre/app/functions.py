
##functions related to filter the domain of the JD and Resume, and match the JD and Resume incase of domain match -- start
import re
import random
import os
from rapidfuzz import fuzz
from .domains_dict import technical_domains, non_technical_domains
from django.http import JsonResponse
from bson import ObjectId
from pymongo import MongoClient
from PyPDF2 import PdfReader
from docx import Document
import polars as pl
from caseconverter import titlecase

# --- Database connection (shared across utility functions) ---
_url = "mongodb://localhost:27017/"
_client = MongoClient(_url)
_db = _client.get_database("ritehyre_local")

def _keyword_in_text(keyword, text_lower):
  """Check if a keyword appears in text using word-boundary matching.
  Handles special chars like 'ci/cd', 'c++', 'c#' by escaping them for regex.
  """
  pattern = r'\b' + re.escape(keyword.lower()) + r'\b'
  return bool(re.search(pattern, text_lower))


def detect_domains(text, top_n=5, min_keyword_hits=2, min_percent=8):
  """Detect which domains a piece of text belongs to.

  Scans lowercased text for keywords from both technical_domains and
  non_technical_domains dictionaries using word-boundary matching to
  avoid false positives (e.g. 'c' matching inside 'content').

  Stricter filtering:
    - A domain must have at least `min_keyword_hits` keyword matches.
    - A domain must match at least `min_percent`% of its total keywords.

  Returns:
    dict with:
      - domains: list of domain name strings, sorted by score desc, top N
      - category: 'technical', 'non_technical', or 'mixed'
  """
  text_lower = text.lower()
  domain_scores = {}  # domain_name -> (count, total_keywords, percentage)
  tech_total = 0
  non_tech_total = 0

  for domain, keywords in technical_domains.items():
    count = sum(1 for kw in keywords if _keyword_in_text(kw, text_lower))
    total_kw = len(keywords)
    pct = (count / total_kw * 100) if total_kw else 0
    if count >= min_keyword_hits and pct >= min_percent:
      domain_scores[domain] = (count, total_kw, pct)
      tech_total += count

  for domain, keywords in non_technical_domains.items():
    count = sum(1 for kw in keywords if _keyword_in_text(kw, text_lower))
    total_kw = len(keywords)
    pct = (count / total_kw * 100) if total_kw else 0
    if count >= min_keyword_hits and pct >= min_percent:
      domain_scores[domain] = (count, total_kw, pct)
      non_tech_total += count

  # Determine broad category
  if tech_total > 0 and non_tech_total > 0:
    category = 'mixed'
  elif tech_total > 0:
    category = 'technical'
  elif non_tech_total > 0:
    category = 'non_technical'
  else:
    category = 'unknown'

  # Sort by percentage descending (higher % = stronger signal), then by count
  sorted_domains = sorted(
    domain_scores.items(),
    key=lambda x: (x[1][2], x[1][0]),
    reverse=True
  )
  top_domains = [name for name, _ in sorted_domains[:top_n]]

  return {
    'domains': top_domains,
    'category': category,
  }


def get_jd_domains(jd, top_n=3):
  # Check if domains are already extracted
  if jd.get('domains') and isinstance(jd.get('domains'), list):
      return {'domains': jd['domains'], 'category': jd.get('category', 'technical')}

  sections = [
    'about_the_role', 'key_responsibilities', 'must_have_requirements', 
    'good_to_have_requirements', 'job_description', 'description', 
    'requirements', 'jobdescription', 'responsibilities',
    'keyresponsibilities', 'musthaverequirements', 'goodtohaverequirements',
    'requiredexperience', 'qualifications'
  ]
  fragments = []
  for section in sections:
    if section in jd:
      fragments.extend(collect_text_from_value(jd[section]))
  
  # Fallback to analyzing the entire JD if no specific sections found
  if not fragments:
      fragments = collect_text_from_value(jd)
  text = ' '.join(fragments)
  return detect_domains(text, top_n=top_n)


def get_resume_domains(resume, top_n=3):
  # Check if domains are already extracted
  if resume.get('domains') and isinstance(resume.get('domains'), list):
      return {'domains': resume['domains'], 'category': resume.get('category', 'technical')}

  fragments = collect_text_from_value(resume.get('summaryOrObjective', ''))
  fragments += collect_text_from_value(resume.get('WorkExperience', []))
  fragments += collect_text_from_value(resume.get('Skills', {}))
  fragments += collect_text_from_value(resume.get('certifications', []))
  text = ' '.join(fragments)
  return detect_domains(text, top_n=top_n)


def extract_skill_terms_from_jd(jd):
  sections = [
    'must_have_requirements', 'good_to_have_requirements', 'key_responsibilities', 'about_the_role',
    'musthaverequirements', 'goodtohaverequirements', 'keyresponsibilities', 'requiredexperience', 'qualifications'
  ]
  terms = []

  for section in sections:
    if section not in jd or not jd[section]:
      continue

    value = jd[section]
    items = [value] if isinstance(value, str) else value

    for item in items:
      # Extract parenthesized content as separate terms: "firewalls (WFP, iptables)" -> "firewalls", "WFP", "iptables"
      paren_matches = re.findall(r'\(([^)]+)\)', item)
      for match in paren_matches:
        for sub in re.split(r'[,/]', match):
          cleaned = sub.strip().strip('.')
          if cleaned and len(cleaned) > 1:
            terms.append(cleaned)

      # Remove parenthesized content, then split on commas and slashes
      cleaned_item = re.sub(r'\([^)]*\)', '', item)
      for sub in re.split(r'[,/]', cleaned_item):
        cleaned = sub.strip().strip('.')
        # Skip generic filler phrases
        if cleaned and len(cleaned) > 1 and cleaned.lower() not in (
          'and', 'or', 'with', 'in', 'to', 'of', 'the', 'a', 'an',
          'experience', 'ability', 'strong', 'excellent', 'proficiency',
          'good', 'knowledge', 'understanding', 'familiarity', 'exposure', 'e.g', 'i.e', 'etc', 'preferred', 'responsibilities', 'requirements', 'ex',
        ):
          terms.append(cleaned)

  # Deduplicate while preserving order
  seen = set()
  unique_terms = []
  for t in terms:
    key = t.lower().strip()
    if key not in seen:
      seen.add(key)
      unique_terms.append(t)

  return unique_terms


def build_resume_text_corpus(resume):
  """Build a single lowercase text blob from all resume sections for searching."""
  fragments = collect_text_from_value(resume.get('summaryOrObjective', ''))
  fragments += collect_text_from_value(resume.get('WorkExperience', []))
  fragments += collect_text_from_value(resume.get('Skills', {}))
  fragments += collect_text_from_value(resume.get('certifications', []))
  fragments += collect_text_from_value(resume.get('projects', []))
  return ' '.join(fragments).lower()


def check_domain_match(jd, resume, top_n=3):
  """Check if the JD and resume belong to overlapping domains.

  Args:
    jd: The extracted JD dictionary.
    resume: The extracted resume dictionary.
    top_n: Number of top domains to compare for overlap.

  Returns:
    A dict with:
      - domain_match: bool indicating whether domains overlap
      - jd_domains: list of top JD domain names
      - jd_category: 'technical', 'non_technical', or 'mixed'
      - resume_domains: list of top resume domain names
      - resume_category: 'technical', 'non_technical', or 'mixed'
      - overlapping_domains: list of shared domain names
  """
  jd_domain_info = get_jd_domains(jd, top_n=top_n)
  resume_domain_info = get_resume_domains(resume, top_n=top_n)

  jd_top_domains = set(jd_domain_info['domains'])
  resume_top_domains = set(resume_domain_info['domains'])
  overlapping_domains = sorted(jd_top_domains & resume_top_domains)

  return {
    'domain_match': bool(overlapping_domains),
    'jd_domains': jd_domain_info['domains'],
    'jd_category': jd_domain_info['category'],
    'resume_domains': resume_domain_info['domains'],
    'resume_category': resume_domain_info['category'],
    'overlapping_domains': overlapping_domains,
  }


def match_jd_resume(jd, resume, fuzzy_threshold=55, domain_top_n=3):
  """Match JD requirements against resume using direct text matching (no AI).

  First performs a domain-level pre-filter: if the top domains of the JD and
  resume don't overlap at all, the candidate is skipped.

  For each skill term extracted from the JD:
    1. Check if it exists as a substring in the resume text (exact, case-insensitive)
    2. If not, use rapidfuzz partial_ratio against resume keywords for fuzzy match

  Args:
    jd: The extracted JD dictionary.
    resume: The extracted resume dictionary.
    fuzzy_threshold: Minimum rapidfuzz score (0-100) to consider a fuzzy match.
    domain_top_n: Number of top domains to compare for overlap.

  Returns:
    A dict with domain info, match_score, matching_skills, and missing_skills.
  """

  # --- Domain pre-filter ---
  domain_result = check_domain_match(jd, resume, top_n=domain_top_n)

  if not domain_result['domain_match']:
    return {
      **domain_result,
      'match_score': 0,
      'matching_skills': [],
      'missing_skills': [],
      'total_jd_terms': 0,
      'message': 'Domain mismatch — candidate skipped'
    }

  # --- Skill-level matching (existing logic) ---
  jd_terms = extract_skill_terms_from_jd(jd)
  resume_corpus = build_resume_text_corpus(resume)

  # Also collect resume skill keywords as a list for fuzzy matching
  resume_skill_keywords = []
  skills_data = resume.get('Skills', {})
  for tech_skill in skills_data.get('technicalSkills', []):
    for kw in tech_skill.get('keywords', []):
      resume_skill_keywords.append(kw.lower())
  for soft in skills_data.get('softSkills', []):
    resume_skill_keywords.append(soft.lower())

  matching = []
  missing = []

  for term in jd_terms:
    term_lower = term.lower().strip()

    # Step 1: Exact substring match in the full resume text
    if term_lower in resume_corpus:
      matching.append(term)
      continue

    # Step 2: Fuzzy match against resume skill keywords
    found = False
    for kw in resume_skill_keywords:
      score = fuzz.partial_ratio(term_lower, kw)
      if score >= fuzzy_threshold:
        matching.append(term)
        found = True
        break

    if not found:
      # Step 3: Fuzzy match against the full resume corpus (token_set_ratio for longer text)
      corpus_score = fuzz.token_set_ratio(term_lower, resume_corpus)
      if corpus_score >= fuzzy_threshold:
        matching.append(term)
      else:
        missing.append(term)

  total = len(jd_terms)
  match_score = (len(matching) / total * 100) if total else 0

  return {
    **domain_result,
    'match_score': round(match_score, 2),
    'matching_skills': matching,
    'missing_skills': missing,
    'total_jd_terms': total
  }


def collect_text_from_value(value):
  """Recursively collect all text strings from a value that may be a string,
  list of strings, list of dicts, or nested dict."""
  texts = []
  if isinstance(value, str):
    if value and value != 'Not Specified':
      texts.append(value)
  elif isinstance(value, list):
    for item in value:
      texts.extend(collect_text_from_value(item))
  elif isinstance(value, dict):
    for v in value.values():
      texts.extend(collect_text_from_value(v))
  return texts


##functions related to filter the domain of the JD and Resume, and match the JD and Resume incase of domain match -- end


# =============================================================================
# MIGRATED UTILITY FUNCTIONS
# The following functions were originally defined in views.py or recruiters.py
# but were cross-imported by other files, creating circular dependency risks.
# They have been moved here to functions.py so that views.py, recruiters.py,
# and company.py can all import them from a single shared location.
# =============================================================================


# =============================================================================
# generate_otp - Generate a 6-digit OTP for phone/email verification
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: views.py (internally), recruiters.py (get_otp), company.py
#          (get_otp, email_otp, change_email_or_password_or_phno_send_verification_code,
#           add_phone_number_send_otp)
# Purpose: Generates a random 6-digit OTP string for user verification.
#          Special case: phone '1234567890' always returns '679013' (test).
# =============================================================================
def generate_otp(phone_number):
    otp = ""
    number = 0
    if phone_number == '1234567890':
        otp = "679013"
    else:    
        while number <= 5:
            random_number = str(random.randint(0,10))
            if len(otp) == 6:
                break
            else:
                otp += random_number
            number += 1     
    
    return otp


# =============================================================================
# detect_null_fields - Recursively find fields with 'Not Specified' or empty values
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: get_null_fields() below
# Purpose: Walks a dict/list structure and returns a list of keys whose
#          values are 'Not Specified' or empty lists. Used to flag incomplete
#          data after AI extraction of resumes/JDs.
# =============================================================================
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


# =============================================================================
# get_null_fields - Get null/missing fields from extracted resume or JD data
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: views.py (resume_upload_ai), recruiters.py (jd_upload)
# Purpose: Inspects extracted data from resumes or JDs and returns a dict
#          of fields that are null/'Not Specified'. Helps the frontend
#          highlight which fields need manual input.
# Parameters:
#   - data: the extracted data dictionary
#   - event: 'whole' to check all sections
#   - file: 'resume' or 'jd' to determine which sections to inspect
# =============================================================================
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


# =============================================================================
# read_file_contents_resume - Extract text content from a resume file
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: views.py (upload_multiple_profiles), recruiters.py (get_criteria_report)
# Purpose: Reads the contents of a resume file (.txt, .pdf, .docx) and
#          returns the text as a string. Used when processing uploaded files.
# =============================================================================
def read_file_contents_resume(file):
    filename = file.name
    file_extension = os.path.splitext(filename)[1].lower()

    if file_extension == '.txt':
        try:
            with open(file, 'r') as file:
                jd_content = file.read()
                jd_content = jd_content.replace('\n\n', '')
        except UnicodeDecodeError:
            try:
                with open(file, "r", encoding="latin-1") as file:
                    jd_content = file.read()
            except Exception as e:
                print(e)
            
            
    elif file_extension == '.pdf':
        resume_reader = PdfReader(file)
        page = resume_reader.pages
        content = ''
        for p in page:
            content += p.extract_text()
                
    elif file_extension == '.docx':
        resume_file = Document(file)
        content = ''
            
        for paragraph in resume_file.paragraphs:
            content += paragraph.text + '\n' 
        
        
    else:
        return JsonResponse({'errmsg': "Unsupported file type", 'supported_types': "Supported types: .txt, .pdf, .docx"})
        
    return content


# =============================================================================
# read_file_contents_jd - Extract text content from a JD file
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: views.py (internally for JD processing)
# Purpose: Reads the contents of a JD file (.txt, .pdf, .docx) and
#          returns the text as a string. Similar to read_file_contents_resume
#          but with slightly different error handling for .txt files.
# =============================================================================
def read_file_contents_jd(file):
    filename = file.name
    file_extension = os.path.splitext(filename)[1].lower()

    if file_extension == '.txt':
        content = file.read().decode('utf-8')
            
            
    elif file_extension == '.pdf':
        jd_reader = PdfReader(file)
        page = jd_reader.pages
        content = ''
        for p in page:
            content += p.extract_text()
                
    elif file_extension == '.docx':
        jd_file = Document(file)
        content = ''
            
        for paragraph in jd_file.paragraphs:
            content += paragraph.text + '\n' 
        
        
    else:
        return JsonResponse({'errmsg': "Unsupported file type", 'supported_types': "Supported types: .txt, .pdf, .docx"}, status=400)
        
    return content


# =============================================================================
# get_account_details - Retrieve user account details by ID and role
# -----------------------------------------------------------------------------
# Originally defined in: views.py
# Used by: recruiters.py (get_applicant_details)
# Purpose: Looks up a user in the appropriate MongoDB collection based on
#          their role (candidate/recruiter/company) and returns their details.
#          This is a helper function not tied to any HTTP request.
# =============================================================================
def get_account_details(id, role):
    
    if role == 'candidate':
        client_db = _db.get_collection('users')
    elif role == 'recruiter':
        client_db = _db.get_collection('recruiters')
    elif role == 'company':
        client_db = _db.get_collection('companies')
    else:
        return {'errmsg': 'Please specify the role'}
    
    client = client_db.find_one({'_id': ObjectId(id)})
    if client == None:
        return {'errmsg': 'User does not exist.'}
    else:
        client_details = dict(client)
        client_details.update({'_id':id})
        return {'successmsg': 'Details retrieved successfully', 'data':client_details}


# =============================================================================
# convert_keys_recursive - Recursively convert dict keys and string values to title case
# -----------------------------------------------------------------------------
# Originally defined in: recruiters.py
# Used by: case_converter_function() below, views.py (commented out calls)
# Purpose: Title-cases all keys and string values in a nested dict/list
#          structure. Preserves email addresses and the 'posted_by' field as-is.
#          Used for normalizing AI-extracted data before display.
# =============================================================================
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


# =============================================================================
# case_converter_function - Wrapper to convert extracted data keys to title case
# -----------------------------------------------------------------------------
# Originally defined in: recruiters.py
# Used by: views.py (commented out at L865, L1552)
# Purpose: Convenience wrapper around convert_keys_recursive().
# =============================================================================
def case_converter_function(data):
    converted_data = convert_keys_recursive(data)
    return converted_data


# =============================================================================
# check_dates_in_resume - Check for missing dates in resume data
# -----------------------------------------------------------------------------
# Used by: views.py (candidate_compatibility)
# Purpose: Validates that essential dates (DOB, start/end dates) are present.
#          Returns a list of issues found.
# =============================================================================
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


# =============================================================================
# calculate_candidate_ccfr - Calculate Candidate Compatibility Fit Ratio (CCFR)
# -----------------------------------------------------------------------------
# Used by: views.py (candidate_compatibility)
# Purpose: Computes the CCFR score based on the provided compatibility report.
#          Formula: (0.15*FS) + (0.20*ERI) + (0.20*RS) + (0.20*PMHS) + (0.10*PGHS) + (0.10*DFS) + (0.05*SSC)
# =============================================================================
def calculate_candidate_ccfr(report):
    FS = report['fit_score']['score_percentage']
    ERI = report['experience_relevence_index']['score_percentage']
    RS = report['role_score']['score_percentage']
    PMHS = report['qualifications_and_experience_scores']['proficiency_must_have_score']
    PGHS = report['qualifications_and_experience_scores']['proficiency_good_to_have_score']
    DFS = report['domain_fit_score']['score_percentage']
    SSC = report['soft_score']['score_percentage']
  
    formula = (0.15*FS)+(0.20*ERI)+(0.20*RS)+(0.20*PMHS)+(0.10*PGHS)+(0.10*DFS)+(0.05*SSC)
    return round(formula,2)

