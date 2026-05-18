from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone



class Company(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    companyname = models.CharField(max_length=200)
    contactemail = models.EmailField()
    phonenumber = models.CharField(max_length=20)
    industry = models.CharField(max_length=100, blank=True)
    location = models.CharField(max_length=100, blank=True)

    def __str__(self):
        return self.companyname



class Recruiter(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    company = models.ForeignKey(
        Company,
        on_delete=models.CASCADE,
        related_name="recruiters",
        null=True,
        blank=True
    )
    phonenumber = models.CharField(max_length=15)
    city = models.CharField(max_length=100)

    def __str__(self):
        return self.user.username



class CandidateProfile(models.Model):
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="candidate_profile"
    )
    name = models.CharField(max_length=100)
    phone_number = models.CharField(max_length=15)
    city = models.CharField(max_length=100, blank=True)
    skills = models.TextField(blank=True)
    resume = models.FileField(upload_to="resumes/", null=True, blank=True)

    def __str__(self):
        return self.name



class Job(models.Model):
    recruiter = models.ForeignKey(
        Recruiter,
        on_delete=models.CASCADE,
        related_name="jobs",
        null=True,
        blank=True
    )
    title = models.CharField(max_length=255)
    job_type = models.CharField(max_length=50, default="Not Specified")
    experience = models.CharField(max_length=50, default="0-1 years")
    salary = models.CharField(max_length=50, default="Not Disclosed")
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return self.title



class Application(models.Model):
    STATUS_CHOICES = (
        ("Applied", "Applied"),
        ("Shortlisted", "Shortlisted"),
        ("Hired", "Hired"),
        ("Rejected", "Rejected"),
    )

    job = models.ForeignKey(
        Job,
        on_delete=models.CASCADE,
        related_name="applications"
    )
    candidate = models.ForeignKey(
        CandidateProfile,
        on_delete=models.CASCADE,
        related_name="applications"
    )
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="Applied"
    )
    applied_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.job.title} - {self.candidate.name} - {self.status}"



class UserHistory(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    page = models.CharField(max_length=255)
    event = models.CharField(max_length=50)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} - {self.page}"
