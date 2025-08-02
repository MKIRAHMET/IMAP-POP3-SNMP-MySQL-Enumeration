🕵️‍♂️ Penetration Test Report: Enumerating and Exploiting Mail Services on a Target Server

🎯 Target Overview

- Target IP: 10.129.xxx.xxx  
- Services in Scope: SMTP, IMAP, POP3  
- Objective: Identify valid credentials, enumerate mail server details, retrieve sensitive information (flags) from email accounts.

🛠️ Tools & Techniques

- Nmap — For scanning open ports, service detection, and SSL certificate enumeration.  
- OpenSSL s_client — To connect securely and inspect mail services.  
- Manual IMAP and POP3 Commands — For detailed mailbox enumeration and data retrieval.  
- Credentials discovered via initial SMTP enumeration — Used for authenticated access.

---

Step 1: Initial Port and Service Enumeration 🔍

A comprehensive network scan targeting common mail and infrastructure ports:

```
sudo nmap -sC -sV -p22,25,53,110,143,993,995,3306 10.129.xxx.xxx
```

Key Findings:

PortServiceVersionNotes110/tcpPOP3Dovecot pop3dOpen, SSL supported143/tcpIMAPDovecot imapdOpen, SSL supported25/tcpSMTP[Filtered]Used for user enumeration

SSL certificate inspection from Nmap’s ssl-cert script on POP3 returned:

Common Name (CN): ***.inlanefreight.htb  
Organization Name: InlaneFreight Ltd  
Location: London, UK

Step 2: Credential Discovery 🔐

From SMTP enumeration, the username robin was discovered. Testing revealed that the password matches the username pattern (i.e., robin:robin).

Security Note: Using usernames as passwords constitutes a severe security risk and facilitates unauthorized access.

Step 3: Service-Specific Enumeration and Flag Retrieval 📧

Q1: Exact Organization Name from SSL Certificate  
The certificate revealed the organization as Inlane*** Ltd. This name was extracted directly from the SSL cert’s organization field.

Q2: FQDN Assigned to IMAP and POP3 Services  
The SSL certificate’s Common Name field disclosed the FQDN: ***.inlanefreight.htb (partially redacted).

Q3: IMAP Enumeration and Flag Extraction  
Using OpenSSL to securely connect:

```
openssl s_client -connect 10.129.xxx.xxx:143
```

IMAP commands executed:

- Login with credentials robin:robin.  
- Listed mailboxes; found one named DEV.DEPARTMENT.INT.  
- Selected this mailbox and fetched the single email.  
- Retrieved a flag in the format HTB{r***************3zhrj} (redacted).

Q4: Customized POP3 Server Version  
Secure connection to POP3S:

```
openssl s_client -connect 10.129.xxx.xxx:995
```

Banner revealed a custom POP3 version:  
InF****** POP3 v9.1** (partially redacted).

Q5: Admin Email Address and Additional Flag  
Logged into IMAP and inspected email headers, revealing:

From: CTO <***@inlanefr******.htb>  
To: Robin <robin@inlanefr******.htb>

An email contained the flag:  
HTB{9***********************io} (redacted).

🧩 Summary of Findings

- Organization Name: Inlane*** Ltd  
- IMAP/POP3 Server FQDN: dev.inlanefr******.htb  
- IMAP Flag: HTB{r***************3zhrj}  
- POP3 Server Version: InF****** POP3 v9.1**  
- Admin Email Address & Flag: devadmin@inlanefr******.htb, HTB{9***********************io}

🔎 Detailed Methodology

1. Scanning and Enumeration  
   - Target scanned with Nmap to identify open services.  
   - SSL certificates extracted for organizational info.  
   - Credentials derived from SMTP user enumeration and tested on IMAP/POP3.

2. IMAP and POP3 Exploration  
   - Authenticated login with partially censored credentials.  
   - Mailboxes listed and explored.  
   - Messages fetched to extract flags, which have been redacted.

⚠️ Security Implications & Recommendations

- Credential Hygiene: Avoid username-based or weak passwords.  
- Password Policy: Enforce complex passwords and multi-factor authentication.  
- Mail Server Security: Monitor and restrict access.  
- Certificate Management: Use trusted CA-signed certificates.  
- User Awareness: Educate users on credential safety.

Closing Remarks ✍️  
This exercise highlights the risks posed by weak credential policies and exposed mail services. Improving these areas will significantly reduce attack surfaces and strengthen organizational security posture.

---

SNMP & MySQL Enumeration on Target 10.129.86.xxx

Target: 10.129.86.xxx  
Objective: Enumerate SNMP and MySQL services, extract sensitive info, and submit flags or answers.

Step 1: SNMP Service Enumeration — Finding the Admin Email  
What I Did:  
I started by scanning for open UDP services, especially port 161 (SNMP):

```
sudo nmap -p161 -sU -sC -sV 10.129.86.xxx
```

Output showed SNMP running, so I moved on to enumerate community strings (kind of like passwords for SNMP) using onesixtyone, a lightweight SNMP scanner:

```
onesixtyone -c /path/to/snmp_communities.txt 10.129.86.xxx
```

The tool reported public as a valid community string — this is a very common default string, often left unchanged by mistake.

Extracting Info with SNMPwalk  
Using the public string, I ran an SNMP walk to query all accessible data:

```
snmpwalk -v2c -c public 10.129.86.xxx
```

Among the results, I found:

- System description showing the OS and kernel version.  
- Administrator contact info:  
  SNMPv2-MIB::sysContact.0 = STRING: xxx <xxx@inlanefr******.htb>

This gave me the admin email address, answering the first question.

Step 2: Customized SNMP Server Version  
Within the same SNMP walk output, I noticed a key indicating the SNMP server version, hidden inside the system location field:

```
SNMPv2-MIB::sysLocation.0 = STRING: InFreight SNMP vXXX
```

This revealed the customized SNMP server version running on the target.

Step 3: Extracting a Hidden Flag from SNMP Custom Script  
Digging deeper into the SNMP MIB tree, I queried for any custom scripts or hidden strings. I discovered a suspicious MIB entry returning a string resembling a flag:

```
HOST-RESOURCES-MIB::hrxxx.x.x.x.x.x..x = STRING: "HTB{*********************}"
```

This appeared to be a challenge flag embedded in the SNMP data, giving us another point.

Step 4: MySQL Service Enumeration & Credential Testing

Scanning MySQL Service  
Next, I checked the MySQL service on port 3306:

```
sudo nmap -sC -sV -p3306 10.129.86.xxx
```

It revealed:

3306/tcp open mysql MySQL XXXX-0ubuntu0.20.04.1

So the target runs MySQL version XXX — another answer confirmed.

Using Discovered Credentials  
Earlier enumeration had exposed weak credentials for user robin (password likely similar to username). I tried these creds to connect to MySQL:

```
mysql -u robin -pro*** -h 10.129.86.xxx
```

Login succeeded immediately, confirming the weak credentials vulnerability.

Database Exploration  
Once logged in, I listed the databases:

```
SHOW DATABASES;
```

Result showed multiple databases, including one named customers.

Switching to customers:

```
USE customers;
SHOW TABLES;
```

There was a single table called myTable. I inspected its structure:

```
SHOW COLUMNS FROM myTable;
```

Columns included id, name, email, and other personal data fields.

Extracting Customer Email  
I ran a simple SQL query to get the email of a specific customer named “Otto Lang”:

```
SELECT email FROM myTable WHERE name = 'Otto Lang';
```

Output:

```
+-------------------------+
| email                   |
+-------------------------+
| ultricr********@google.htb |
+-------------------------+
```

This gave me the customer’s email address, another required answer.

Summary of Answers (Redacted)

- Admin Email (SNMP): XXXX@inlanefr******.htb  
- Customized SNMP Version: InFreight SNMP v0xxxx  
- Embedded Flag: HTB{-***********}  
- MySQL Version: MySQL XXX  
- Customer Email for “Otto Lang” (MySQL): ultricr********@google.htb

Recommendations 💡

- Change default SNMP community strings to strong, unique values. Avoid “public” or other well-known defaults.  
- Restrict SNMP access to authorized hosts only, preferably with SNMPv3 using authentication and encryption.  
- Enforce strong MySQL credentials and avoid password reuse, especially where username equals password.  
- Encrypt sensitive data such as customer personal and payment information at rest and in transit.  
- Monitor and audit SNMP queries and MySQL logins to detect suspicious activities early.  
- Regularly patch and update MySQL and OS to mitigate known vulnerabilities.

Final Thoughts  
This challenge highlights how default credentials and misconfigured services can expose critical data easily. SNMP is often overlooked, but as demonstrated, it can leak admin contacts, version info, and even secret flags. Similarly, weak database credentials can lead to unauthorized data access, risking privacy violations.

Always remember: Security starts with proper configuration and strong credentials! 🔐

Thanks for reading! If you found this helpful, consider following for more lab breakdowns and security analysis. 👾

— Muhammed Kir Ahmet
