### adnix-client (NixOS 25.11), after the revocation settings (NixOS 25.11 (Xantusia); SSSD 2.13.0; OpenSSH_10.3p1; access_provider=ad)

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
| dave | key | DISABLED | **deny** |  |
| dave | password | re-enabled | **allow** | LOGIN-OK |

server side: pam_sss(sshd:account): Access denied for user dave: 6 (Permission denied)
RC=0
