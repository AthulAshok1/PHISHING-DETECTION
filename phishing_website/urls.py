"""phishing_website URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/4.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from phishingapp.views import *
from django.conf import settings
from django.conf.urls.static import static
from django.views.generic import TemplateView
urlpatterns = [
    path('admin/', admin.site.urls),
    path('',index,name='index'),
    path('index/',index,name='index'),                  
    path('About/',About,name='About'),
    path('Contact/',Contact,name='Contact'),
    path('feedback/',feedback,name='feedback'),
    path('Login/',Login,name='Login'),
    path('adminpage/',adminpage,name='adminpage'),
    path('Registration/',Registration,name='Registration'),
    path('Urlentery/',Urlentery,name='Urlentery'),
    path('UrlPattern/',UrlPattern,name='UrlPattern'),
    path('Accuracy/',Accuracy,name='Accuracy'),
    path('feedbackview/',feedbackview,name='feedbackview'),
    path('registrationaction/',registrationaction,name='registrationaction'),
    path('accuracyaction/',accuracyaction,name='accuracyaction'),
    path('feedbackaction/',feedbackaction,name='feedbackaction'),
    path('urlpatternaction/',urlpatternaction,name='urlpatternaction'),
    path('loginaction/',loginaction,name='urlloginaction'),
    path('logout/',logout,name='logout'),
    path('usersview/',usersview,name='usersview'),
    path('deleteuser/',deleteuser,name='deleteuser'),
    path('viewurl/',viewurl,name='viewurl'),
    path('deleteurl/',deleteurl,name='deleteurl'),
    path('userpage/',userpage,name='userpage'),
    path('checkurl/', check_phishing, name='check_phishing'),
    path('deletfeedback/', deletfeedback, name='deletfeedback'),
    
   
]
