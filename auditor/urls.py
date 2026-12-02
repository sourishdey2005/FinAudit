from django.urls import path
from . import views

app_name = "auditor"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("batch/<int:batch_id>/", views.workbench, name="workbench"),
    path("finding/<int:finding_id>/review/", views.review_finding, name="review_finding"),
    path("batch/<int:batch_id>/signoff/", views.sign_off_batch, name="sign_off_batch"),
    path("policy/ingest/", views.ingest_policy_api, name="ingest_policy"),
    path("api/quota/", views.quota_status_api, name="quota_status"),
]