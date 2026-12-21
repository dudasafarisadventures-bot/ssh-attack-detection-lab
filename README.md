3113Tech SSH Attack Detection Lab

Finding signs of attack in Linux SSH logs. A home lab by Wilson Marco Kundya, 3113Tech Solutions.

Skills: Linux log analysis, SSH, journalctl, grep, alert triage

Home lab only. I generated all activity myself on my own virtual machine. No client, school or production system was involved.

Lab setup

Item 	Detail
Host 	Windows laptop running Oracle VirtualBox
Target 	Kali Linux 2026.3 VM with OpenSSH server
Log source 	systemd journal (sshd and sshd-session)
Source IP 	127.0.0.1 (activity simulated from the same machine)
Time zone 	East Africa Time (UTC+3)
Date 	21 December 2026

Timeline

Time 	Event
11:03 to 11:05 	Unknown user mgeni ("guest" in Swahili), connection timed out
11:07 	Unknown user admin, 3 failed passwords
11:10 	2 successful logins as kali
11:13 to 11:14 	Unknown user roo, 3 failed passwords
11:14:40 	Successful login as kali, about 30 seconds after the last failure

Five indicators of attack

# 	Indicator 	Log text 	Severity 	Possible false positive
1 	Login attempt for a user that does not exist 	Invalid user 	Low 	A typo (I typed roo instead of root)
2 	Repeated failed passwords (brute force, MITRE ATT&CK T1110.001) 	Failed password 	Medium 	A user who forgot their password
3 	Several usernames tried from one IP 	Invalid user with different names, same IP 	Medium 	Many users behind one shared address
4 	Connection that never finishes logging in 	Timeout before authentication 	Low 	A slow user (in this lab, me)
5 	Successful login after failures from the same IP (MITRE ATT&CK T1078) 	Accepted password after Failed password 	High 	A user who finally typed the password correctly

Indicator 5 matters most because it can mean the guessing worked. Match events by source IP, not only by username.

Log evidence

![Failed and Invalid SSH Attempts](detection1.jpg)
![Accepted SSH Logins](det2.jpg)

SSH log evidence

Key lines from the journal:

Dec 21 11:05:01 kali sshd[763]: Timeout before authentication for connection from 127.0.0.1 to 127.0.0.1, pid = 13667
Dec 21 11:07:21 kali sshd-session[15596]: Failed password for invalid user admin from 127.0.0.1 port 50834 ssh2
Dec 21 11:13:27 kali sshd-session[18956]: Invalid user roo from 127.0.0.1 port 37800
Dec 21 11:14:07 kali sshd-session[18956]: Connection closed by invalid user roo 127.0.0.1 port 37800 [preauth]
Dec 21 11:14:40 kali sshd-session[19511]: Accepted password for kali from 127.0.0.1 port 35406 ssh2

How to reproduce

sudo systemctl enable --now ssh
ssh admin@127.0.0.1     # enter a wrong password 3 times
ssh kali@127.0.0.1      # enter the correct password, then type: exit
sudo journalctl --since today -t sshd -t sshd-session | grep -iE "invalid|failed|accepted|timeout"

Response in a real case

1. Ask the account owner whether the successful login was theirs.
2. If it was not, disable the account, change its password and block the source IP.
3. Check what was done during that session.
4. Harden SSH: use keys instead of passwords, disable root login and consider fail2ban.

What I learned

* journalctl -u ssh showed the failed attempts but not the successful logins. Searching the whole journal found them. Filtering only by service could hide a compromise.
* A near-empty result does not prove nothing happened. A misspelled name in my filter (ssh-session instead of sshd-session) hid most events.
* Check the time zone first. My VM showed times 8 hours behind.

Next

A short script that filters these events and reduces false positives.

Author: Wilson Marco Kundya, 3113Tech Solutions
