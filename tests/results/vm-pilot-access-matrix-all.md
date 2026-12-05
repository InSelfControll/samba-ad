### adpilot-rocky (Rocky Linux 9.9 (Blue Onyx); SSSD 2.9.9; OpenSSH_9.9p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.5: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interac |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-ubuntu-20.04 (Ubuntu 20.04.6 LTS; SSSD 2.2.3; OpenSSH_8.2p1 Ubuntu-4ubuntu0.13; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.6: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-suse (openSUSE Leap 15.6; SSSD 2.10.2; OpenSSH_9.6p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.33: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-u24 (Ubuntu 24.04.5 LTS; SSSD 2.9.4; OpenSSH_9.6p1 Ubuntu-3ubuntu13.20; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.35: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adpilot-u26 (Ubuntu 26.04.1 LTS; SSSD 2.12.0; OpenSSH_10.2p1 Ubuntu-2ubuntu3.8; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.36: Permission denied (publickey,keyboard-interactive). |
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)

### adnix-client (NixOS 25.11 (Xantusia); SSSD 2.13.0; OpenSSH_10.3p1; access_provider=ad)

| user | method | account state | result | last line |
|---|---|---|---|---|
| alice | password | allowed (linux-login-production) | **allow** | LOGIN-OK |
| erin | password | no login group | **deny** | erin@10.0.11.32's password:  |
| erin | key | no login group | **deny** |  |
| gina | password | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| gina | key | nested group only (linux-login-nested in linux-login-all) | **allow** | LOGIN-OK |
| hank | password | accountExpires in the past | **deny** | hank@10.0.11.32's password:  |
| hank | key | accountExpires in the past | **deny** |  |
| dave | password | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | key | enabled (linux-login-all) | **allow** | LOGIN-OK |
| dave | password | DISABLED | **deny** | dave@10.0.11.32's password:  |
| dave | key | DISABLED | **allow** | LOGIN-OK |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user hank: 13 (User account has expired)

ALL-DONE
