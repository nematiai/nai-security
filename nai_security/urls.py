from django.urls import path

from . import views

app_name = 'nai_security'

urlpatterns = [
    path('csp-report/', views.csp_report, name='csp_report'),
    path('altcha/challenge/', views.altcha_challenge, name='altcha_challenge'),
]
