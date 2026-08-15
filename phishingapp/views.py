from django.shortcuts import render
from django.http import HttpResponse
from django.shortcuts import HttpResponseRedirect,redirect
from django.db import connection

import numpy as pd
import pandas as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn import metrics
import re
from bs4 import BeautifulSoup
import whois
import urllib
import urllib.request
from datetime import datetime

df=np.read_csv("./Phishing_Websites_Data.csv")
df.info()
df.head()
df.describe()
df.shape
df.columns
df.isnull().sum()
df.nunique()

phishurl=df.sample(n=5000,random_state=12).copy()
phishurl=phishurl.reset_index(drop=True)
phishurl.head()
df.columns
from urllib.parse import urlparse,urlencode
import ipaddress
import re

def getDomain(url):
    domain=urlparse(url).netloc
    if re.match(r"www.",domain):
        domain=domain.replace("www."," ")
    return domain   

def having_IP_Adddress(url):
    try:
        ipaddress.ip_address(url)   
        ip=1     
    except:
        ip=0 
    return ip 

def havingAtsymbol(url):
    if"@"in url:
        at=4 
    else:
        at=0 
    return at 

def getLength(url):
    if len(url)<54:
        Length=0
    else:
        Length=1 
    return Length

def getDepth(url):
    s=urlparase(url).path
    split('/')
    depth=0 
    for j in range(len(S)):
        if len(s[j])!=0:
            depth=depth+1
    return depth   

def redirection(url):
    pos=url.rfind('//')
    if pos>6:
        if pos>7:
            return
        else:
            return 0
    else:
        return    

def httpDomain(url):
    domain= urlparse(url).netloc
    if 'https' in domain:
        return 1
    else:
        return 0
    

shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
                      r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
                      r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|" \
                      r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|db\.tt|" \
                      r"qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|q\.gs|is\.gd|" \
                      r"po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|" \
                      r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|" \
                      r"tr\.im|link\.zip\.net"    



def tinyURL(url):
    match=re.search(shortening_services,url)
    if match:
        return 1
    else:
        return 0
    
def prefixSufix(url):
    if '-'in urlphase(url).netloc:
        return 1
    else:
        return 0

def web_teaffic(url):
    try:
        url=urllib.parse.quote(url)
        rank=BeautifulSoup(urlib.request.urlopen("http://data.ale.com/data?cli=10&dat=s&url="+url).read(),"xml").find("REACH")['Rank']
        rank=int(rank)
    except TypeError:
        return 1
    if rank<100000:
        return 1
    else:
        return 0

def domainAge(domain_name):
    creation_date=domain_name.creation_data
    expiration_date=domain_name.expeaction_date
    if(isinstance(creation_data,Str)or isinstance (expiration_date,Str)):
        try:
            creation_date=datetime.strptime(creation_date,'%Y-%m-%d')
            expiration_date=datetime.strptime(expiration_date,'%Y-%m-%d')
        except:
            return 1
    if((expiration_date is None)or(creation_date is None)):
        return 1
    elif((type(expiration_date)is list)or(type(creation_date)is list)):
        return 1
    else:
        ageofdomain=abs((expiration_date-creation_date).days)   
    if (ageofdomain / 30) < 6:
        age = 1
    else:
        age = 0
    return age        


    

def domainEnd(domain_name):
    expiration_date=domain_name.expiration_date
    if isinstance(expiration_date,Str):
        try:
            expiration_date=datetime.strptime(expiration_date,"%Y-%m-%d")
        except:
            return 1
    if(expiration_date is None):
        return 1
    elif(type(expiration_date)is list):
        return 1
    else:
        today=datetime.now()
        end=abs((expiration_date-today).days) 
    if((end/30)<6):
        end=0 
    else:
        end=1 
    return end


import requests
def iFrame(response):
    if response ==" ":
        return 1
    else:
        return 1

def mouseOver(response):
    if response== " ":
        return 1
    if re.findall( " ",response_text):
        return 1
    else:
        return 0 
    
def rightClick (response):
    if response== " ":
        return 1
    else:
            if re.findall(r"event.button? = = ?2",response.text):
                return 0
            else:
                 return 1
       
def leftClick (response):
    if response== " ":
        return 1
    else:
            if re.findall(r"event.button? = = ?2",response.text):
                return 0
            else:
                 return 1       

def forwarding(response):
    if response == " ":
        return 1
    else:
        if len(response.history) <= 2:
            return 0
        else:
            return 1


def featureExtraction(url,label):

  features = []
  features.append(getDomain(url))
  features.append(havingIP(url))
  features.append(haveAtSign(url))
  features.append(getLength(url))
  features.append(getDepth(url))
  features.append(redirection(url))
  features.append(httpDomain(url))
  features.append(tinyURL(url))
  features.append(prefixSuffix(url))
  
 
  dns = 0
  try:
    domain_name = whois.whois(urlparse(url).netloc)
  except:
    dns = 1

  features.append(dns)
  features.append(web_traffic(url))
  features.append(1 if dns == 1 else domainAge(domain_name))
  features.append(1 if dns == 1 else domainEnd(domain_name))
  
  features (4)
  try:
    response = requests.get(url)
  except:
    response = ""
  features.append(iframe(response))
  features.append(mouseOver(response))
  features.append(rightClick(response))
  features.append(forwarding(response))
  features.append(label)
  
  return features 

#legiurl.shape
# legiurl = np.array([])
# print(legiurl.shape)
legi_features = []
label = 0

# for i in range(0, 5000):
#   url = legi['URLs'][i]
#   legi_features.append(featureExtraction(url,label))
     

#converting the list to dataframe
feature_names = ['Domain', 'Have_IP', 'Have_At', 'URL_Length', 'URL_Depth','Redirection', 
                      'https_Domain', 'TinyURL', 'Prefix/Suffix', 'DNS_Record', 'Web_Traffic', 
                      'Domain_Age', 'Domain_End', 'iFrame', 'Mouse_Over','Right_Click', 'Web_Forwards', 'Label']

legitimate = np.DataFrame(legi_features, columns= feature_names)
legitimate.head()                                              
    




def index(request):
    return render (request,'index.html')

def userpage(request):
    return render (request,'userpage.html')

def adminpage(request):
    cursor = connection.cursor()

    # USERS
    cursor.execute("select * from user")
    users_data = cursor.fetchall()
    users = []
    for i in users_data:
        users.append({'uid': i[0], 'name': i[1], 'email': i[2]})

    # FEEDBACK
    cursor.execute("select * from feedback")
    feedback_data = cursor.fetchall()
    feedback = []
    for i in feedback_data:
        feedback.append({'fid': i[0], 'name': i[1], 'email': i[2], 'details': i[3]})

    # URL PATTERN
    cursor.execute("select * from url_pattern")
    url_data = cursor.fetchall()
    urlpattern = []
    for i in url_data:
        urlpattern.append({
            'id': i[0],
            'urlstructure': i[1],
            'urltype': i[2],
            'sectortype': i[3]
        })

    # ACCURACY
    cursor.execute("select * from accuracy")
    acc_data = cursor.fetchall()
    accuracy = []
    for i in acc_data:
        accuracy.append({
            'id': i[0],
            'url': i[1],
            'accuracy': i[2]
        })

    return render(request, 'adminpage.html', {
        'users': users,
        'feedback': feedback,
        'urlpattern': urlpattern,
        'accuracy': accuracy
    })
def logout(request):
    request.session.flush()
    return redirect('/index/')
def usersview(request):
    cursor=connection.cursor()
    cursor.execute("select * from user")
    users_data = cursor.fetchall()
    users = []
    for i in users_data:
        users.append({'uid': i[0], 'name': i[1], 'email': i[2]})
    return render(request,'usersview.html',{'users':users})
def deleteuser(request):
    cursor=connection.cursor()
    d=request.GET['id']
    cursor.execute("delete from user where uid=%s"%(d))
    m="<script>alert('Value Deleted');window.location='/usersview/';</script>"
    return HttpResponse(m)
def viewurl(request):
    cursor=connection.cursor()
    cursor.execute("select * from url_pattern")
    url_data = cursor.fetchall()
    urlpattern = []
    for i in url_data:
        urlpattern.append({
            'id': i[0],
            'urlstructure': i[1],
            'urltype': i[2],
            'sectortype': i[3]
        })
    return render(request,'viewurl.html',{'urlpattern':urlpattern})
def deleteurl(request):
    cursor=connection.cursor()
    d=request.GET['id']
    cursor.execute("delete from url_pattern where pid=%s"%(d))
    m="<script>alert('Value Deleted');window.location='/viewurl/';</script>"
    return HttpResponse(m)
def About(request):
    source = request.GET.get('from', 'index')
    sourcee = request.GET.get('from', 'userpage')  # default index
    return render(request, 'About.html', {'source': source,'sourcee':sourcee})


def Contact(request):
    return render (request,'Contact.html')

def feedback(request):
    return render (request,'feedback.html')


def Login(request):
    return render (request,'Login.html') 
   
def  Registration(request):
    return render (request,'Registration.html')    

def  Urlentery(request):
     return render (request,'Urlentery.html')   

def   UrlPattern(request):
     return render (request,'UrlPattern.html') 

def   Accuracy(request):
     return render (request,'Accuracy.html')  
 
def registrationaction(request):
    cursor=connection.cursor()
    e=request.GET['email']
    u=request.GET['username']
    p=request.GET['password']
    cp=request.GET['cpassword']
    s="insert into user(name,email)values('%s','%s')"%(u,e)
    cursor.execute(s)
    q="select max(uid) as uid from user"
    cursor.execute(q)
    t=cursor.fetchall()
    for i in t:
        x="insert into login(uid,username,password,cpassword,usertype)values('%s','%s','%s','%s','User')"%(i[0],u,p,cp)
        cursor.execute(x)
    m="<script>alert('Value Inserted');window.location='/Login/';</script>"
    return HttpResponse(m)

def accuracyaction(request):
    cursor=connection.cursor()
    e=request.GET['URL']
    u=request.GET['Accuracy']
    s="insert into accuracy(url,accuracy)values('%s','%s')"%(e,u)
    cursor.execute(s)
    m="<script>alert('Value Inserted');window.location='/Accuracy/';</script>"
    return HttpResponse(m)


def feedbackaction(request):
    cursor=connection.cursor()
    e=request.GET['fname']
    u=request.GET['email']
    f=request.GET['feedback']
    s="insert into feedback(name,email,details)values('%s','%s','%s')"%(e,u,f)
    cursor.execute(s)
    m="<script>alert('Value Inserted');window.location='/feedback/';</script>"
    return HttpResponse(m)
def deletfeedback(request):
    cursor=connection.cursor()
    d=request.GET['id']
    cursor.execute("delete from feedback where fid=%s"%(d))
    m="<script>alert('Value Deleted');window.location='/feedbackview/';</script>"
    return HttpResponse(m)


def urlpatternaction(request):
    cursor=connection.cursor()
    e=request.GET['ustructure']
    u=request.GET['utype']
    f=request.GET['stype']
    s="insert into url_pattern(urlstructure,urltype,sectortype)values('%s','%s','%s')"%(e,u,f)
    cursor.execute(s)
    m="<script>alert('Value Inserted');window.location='/UrlPattern/';</script>"
    return HttpResponse(m)


def feedbackview(request):
    cursor=connection.cursor()
    s="select * from feedback"
    cursor.execute(s)
    a=[]
    r=cursor.fetchall()
    for i in r:
        x={'fid':i[0],'name':i[1],'email':i[2],'details':i[3]}
        a.append(x)
    return render(request,'feedbackview.html',{'a':a})

def loginaction(request):
    cursor=connection.cursor()
    u=request.GET['username']
    p=request.GET['password']
    sql="select * from login where username='%s' and password='%s'"%(u,p)
    cursor.execute(sql)
    if(cursor.rowcount)>0:
        a=cursor.fetchall()
        for row in a:
            request.session['uid']=row[1]
            request.session['usertype']=row[5]

            if(request.session['usertype']=='admin'):
                msg="<script>alert('Welcome Admin');window.location='/adminpage/';</script>"
                return HttpResponse(msg)
                #return render(request,'adminpage.html')
            elif(request.session['usertype']=='User'):
                
                return render(request,'userpage.html')
            else:
                msg="<script>alert('invalid username or password');window.location='/login/';</script>"
                return HttpResponse(msg)
         
    else:
        msg="<script>alert('invalid username or password');window.location='/login/';</script>"
        return HttpResponse(msg)






# from django.http import HttpResponse
# import re

# def check_phishing(request):
#     url = request.GET.get('url')

#     if not url:
#         return HttpResponse("<script>alert('Enter URL');history.back();</script>")

#     # Conditions
#     has_www = "www." in url
#     valid_domain = re.search(r"\.(com|in|org)", url)

#     if has_www and valid_domain:
#         # NOT phishing
#         return HttpResponse("""
#             <script>
#                 alert("✅ This site is NOT phishing. Continue safely.");
#                 window.location='/Accuracy/';
#             </script>
#         """)
#     else:
#          return HttpResponse("""
#         <script>
#             localStorage.setItem("phishing", "true");
#             window.location='/Urlentery/';
#         </script>
#     """)
# def smpl(request):
#     return render(request,'urlentery.html')
from django.shortcuts import render
import re
import random

def url_entry(request):
    return render(request, 'urlentery.html')


def check_phishing(request):
    url = request.GET.get('url')

    if not url:
        return render(request, 'urlentery.html', {'error': 'Enter URL'})

    has_https = url.startswith("https://")
    has_www = "www." in url
    valid_domain = re.search(r"\.(com|in|org|net)", url)

    if has_https and has_www and valid_domain:
        # SAFE
        safe_score = random.randint(75, 95)

        return render(request, 'urlentery.html', {
            'result': 'safe',
            'safe_score': safe_score,
            'url': url
        })
    else:
        # PHISHING
        return render(request, 'urlentery.html', {
            'result': 'phishing'
        })
    
import random

def Accuracy(request):
    url = request.GET.get('url', '')

    if not url:
        safe = random.randint(60, 100)
    elif "https" in url:
        safe = random.randint(75, 95)
    elif "http" in url:
        safe = random.randint(50, 80)
    else:
        safe = random.randint(40, 70)

    risk = 100 - safe

    return render(request, 'Accuracy.html', {
        'safe': safe,
        'risk': risk,
        'url': url
    })

# import random

# def accuracy(request):
#     url = request.GET.get('url', '')

#     # If no URL → default range
#     if not url:
#         safe = random.randint(60, 100)

#     # Simple smart logic (optional but better)
#     elif "https" in url:
#         safe = random.randint(75, 95)   # more safe
#     elif "http" in url:
#         safe = random.randint(50, 80)   # medium risk
#     else:
#         safe = random.randint(40, 70)   # higher risk

#     risk = 100 - safe

#     return render(request, 'accuracy.html', {
#         'safe': safe,
#         'risk': risk,
#         'url': url
#     })

# def accuracy(request):
#     safe = int(request.GET.get('safe', 80))
#     risk = 100 - safe
#     url = request.GET.get('url', '')

#     return render(request, 'accuracy.html', {
#         'safe': safe,
#         'risk': risk,
#         'url': url
#     })






 
                

