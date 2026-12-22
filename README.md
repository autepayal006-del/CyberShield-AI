\# 🛡️ CyberShield AI – Cyber Threat Detection and Security Monitoring System



\## 📌 Project Overview



CyberShield AI is a web-based cybersecurity monitoring application designed to monitor security logs, identify suspicious activities using stored log classifications, and display security information through an admin dashboard.



The system uses Python Flask for backend development, MySQL for database management, and HTML, CSS, and JavaScript for the frontend.



\## ✨ Features



\- Admin Login System

\- Security Logs Monitoring

\- Safe and Suspicious Activity Classification

\- Security Alerts Dashboard

\- IP Address Search

\- Security Analytics

\- Event Severity Analysis

\- Recent Activity Monitoring

\- CSV Report Export

\- Dashboard Charts



\## 🛠️ Technologies Used



| Technology | Purpose |

|---|---|

| HTML | Webpage Structure |

| CSS | Styling |

| JavaScript | Frontend Functionality |

| Python | Backend Development |

| Flask | Web Framework |

| MySQL | Database |

| Chart.js | Data Visualization |

| Pandas | Data Processing |

| Scikit-learn | Future Machine Learning Integration |



\## 🏗️ System Architecture



1\. Security log data is collected.

2\. Log records are stored in the MySQL database.

3\. Flask retrieves the stored security logs.

4\. Existing Safe and Suspicious labels are displayed.

5\. The dashboard presents alerts, statistics, and analytics.

6\. Admin can search logs and export reports.



\## ⚙️ Installation and Setup



\### 1. Clone the Repository



```bash

git clone https://github.com/autepayal006-del/CyberShield-AI.git

cd CyberShield-AI

```



\### 2. Create Virtual Environment



```bash

python -m venv venv

venv\\Scripts\\activate

```



\### 3. Install Dependencies



```bash

pip install -r requirements.txt

```



\### 4. Configure MySQL



Create a database named:



```sql

CREATE DATABASE cybershield\_db;

```



Create the security logs table:



```sql

USE cybershield\_db;



CREATE TABLE security\_logs (

&#x20;   id INT AUTO\_INCREMENT PRIMARY KEY,

&#x20;   timestamp DATETIME,

&#x20;   ip\_address VARCHAR(45),

&#x20;   event\_type VARCHAR(100),

&#x20;   status VARCHAR(30),

&#x20;   severity VARCHAR(20)

);

```



\### 5. Configure Environment Variables



Set the following variables in Windows CMD:



```cmd

set MYSQL\_PASSWORD=YOUR\_MYSQL\_PASSWORD

set ADMIN\_EMAIL=admin@cybershield.local

set ADMIN\_PASSWORD=YOUR\_ADMIN\_PASSWORD

```



Generate a secure Flask secret key:



```cmd

python -c "import secrets; print(secrets.token\_hex(32))"

```



Copy the generated key and configure it:



```cmd

set FLASK\_SECRET\_KEY=YOUR\_GENERATED\_SECRET\_KEY

```



Do not publish actual passwords or secret keys.



\### 6. Run the Application



```bash

python app.py

```



Open the application:



http://127.0.0.1:5000



\## 🗄️ Database Structure



\*\*Table: security\_logs\*\*



| Column | Description |

|---|---|

| id | Unique log ID |

| timestamp | Event date and time |

| ip\_address | Source IP address |

| event\_type | Type of security event |

| status | Safe or Suspicious |

| severity | Low, Medium, or High |



\## 🔮 Future Scope



\- Integrate a trained Machine Learning model.

\- Implement automated threat classification.

\- Add real-time security log monitoring.

\- Improve alert management.

\- Add advanced threat analytics.

\- Implement role-based access control.



\## ⚠️ Current Implementation Note



The current version displays classifications from existing database labels. An active Machine Learning threat detection model has not yet been integrated.



\## 👩‍💻 Developer



\*\*Payal Aute\*\*



B.Tech – Computer Science and Engineering



GitHub: https://github.com/autepayal006-del



\## 📄 License



This project is developed for educational and academic purposes.

