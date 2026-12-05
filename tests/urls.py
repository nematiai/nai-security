from django.contrib import admin
from django.urls import include, path

from nai_security.views import security_txt

urlpatterns = [
    path('admin/', admin.site.urls),
    path('security/', include('nai_security.urls')),
    path('.well-known/security.txt', security_txt),
]
