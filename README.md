# 🔐 Phishing Detection System

A Django-based web application for analyzing URLs and identifying potentially phishing websites using URL-based security features and machine-learning-related data analysis.

## 📌 Features

* User registration and login
* URL submission and analysis
* Phishing URL detection
* URL feature extraction
* Admin dashboard
* URL pattern management
* Feedback management
* MySQL database integration

## 🤖 Machine Learning & Data Analysis

The project uses a phishing website dataset to extract URL and webpage features for phishing analysis.

### ML/Data Analysis Libraries

* **Pandas** – dataset handling and analysis
* **NumPy** – numerical processing
* **Scikit-learn** – machine-learning utilities
* **Matplotlib** – data visualization
* **Seaborn** – statistical visualization

Dataset:

```text
Phishing_Websites_Data.csv
```

## 🏗️ Project Structure

```text
PHISHING-DETECTION/
│
├── phishing_website/
│   ├── manage.py
│   │
│   ├── phishing_website/
│   │   ├── settings.py
│   │   ├── urls.py
│   │   ├── asgi.py
│   │   └── wsgi.py
│   │
│   ├── phishingapp/
│   │   ├── migrations/
│   │   ├── static/
│   │   ├── templates/
│   │   ├── admin.py
│   │   ├── apps.py
│   │   ├── models.py
│   │   ├── tests.py
│   │   └── views.py
│   │
│   └── Phishing_Websites_Data.csv
│
├── requirements.txt
├── .gitignore
└── README.md
```

## 🛠️ Technologies

* **Python**
* **Django**
* **MySQL**
* **Pandas**
* **NumPy**
* **Scikit-learn**
* **BeautifulSoup**
* **Requests**
* **WHOIS**
* **HTML / CSS**

## ⚙️ Installation

```bash
git clone https://github.com/AthulAshok1/PHISHING-DETECTION.git
cd PHISHING-DETECTION
pip install -r requirements.txt
```

Configure MySQL in `settings.py`, then run:

```bash
python manage.py migrate
python manage.py runserver
```

Open:

```text
http://127.0.0.1:8000/
```

## 🔐 Purpose

This project is developed for **educational and cybersecurity research purposes**, focusing on phishing detection and URL security analysis.

## 👨‍💻 Author

**Athul Ashok**

GitHub: https://github.com/AthulAshok1
