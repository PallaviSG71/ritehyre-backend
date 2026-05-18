from django.contrib.auth.backends import BaseBackend

# class AuthCodeBackend(BaseBackend):
#     def authenticate(self, request, username=None):
#         try:
#             user = CustomUser.objects.get(username=username)
#             return user
#         except CustomUser.DoesNotExist:
#             return None

#     def get_user(self, user_id):
#         try:
#             return CustomUser.objects.get(pk=user_id)
#         except CustomUser.DoesNotExist:
#             return None
