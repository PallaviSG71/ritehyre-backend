"""
Password utility functions for secure password handling.
"""
from django.contrib.auth.hashers import make_password, check_password as django_check_password


def is_password_hashed(password):
    """Check if password is already hashed (contains algorithm identifier with $)."""
    if not password or not isinstance(password, str):
        return False
    # Django hashed passwords follow the format: <algorithm>$<iterations>$<salt>$<hash>
    return '$' in password and len(password) > 30


def verify_password(plain_password, stored_password):
    """Verify password - handles both hashed and legacy plaintext passwords."""
    if is_password_hashed(stored_password):
        return django_check_password(plain_password, stored_password)
    else:
        # Legacy plaintext comparison
        return plain_password == stored_password


def hash_password_if_needed(password, stored_password, user_collection, user_query):
    """Hash and update password if it was stored as plaintext (backward compatibility)."""
    if not is_password_hashed(stored_password):
        hashed = make_password(password)
        user_collection.update_one(user_query, {'$set': {'password': hashed}})
