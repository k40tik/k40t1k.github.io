+++
date = '2026-12-09T07:10:00+03:00'
draft = false
title = 'Incognito Travel — HackSmarter'
tags = ["HackSmarter", "AWS", "Cloud", "Cloud Security", "Amazon Cognito", "OAuth2", "Web Application", "Authentication Bypass", "Account Takeover", "Email Case Sensitivity", "Burp Suite", "AWS CLI", "CTF Writeup"]
feature = 'feature.png'
showTableOfContents = true
+++

## Overview

Incognito Travel is a cloud-focused lab from HackSmarter in which the client is rolling out a new authentication flow for their flagship travel application and wants it tested before production. The application delegates identity and access management to Amazon Cognito, which handles registration, sign-in, and token issuance over OAuth2.

I was given only the URL and no further information. After enumerating the application, I found a self-service "request access" flow that let me register a throwaway account and obtain valid JWTs. The weakness was in how the application tied Cognito identities back to its own user records: Cognito enforces uniqueness on the `email` attribute case-sensitively, while the application resolves users by email case-insensitively. By changing my own email attribute to `cOry@hacksmarter.hsm` — the same address as Cory, a privileged internal user, with only the first letter capitalised — and signing in with my own password, I was dropped straight into Cory's account and retrieved the flag.

## Step 1: Reconnaissance and Enumeration

The client provided only a URL, so I started by browsing the landing page and interacting with the application as a normal visitor.

![](landing-page.png)

The site advertises "exclusive travel experiences" and offers a single call to action that pushes visitors towards registration. From the response headers and Burp history I could already see the architecture: the front end is a static site served from an S3 website endpoint (`incognito-travel-frontend-833319601310.s3-website-us-east-1.amazonaws.com`), and every authentication call goes cross-origin to an API Gateway stage (`o5lwyqrxl7.execute-api.us-east-1.amazonaws.com`).

The **About** page turned out to be the interesting part. It introduced the company's "visionary" along with a direct inquiries address.

![](about-page-email.png)

```
"Boundaries are just maps waiting to be redrawn."

Direct Inquiries: cory@hacksmarter.hsm
```

That gave me a target identity. Clicking **Login** opened the authentication modal, which uses travel-themed labels for the standard fields: an agent identifier (email) and a security token (password), plus a **Request Access** option for users without an account.

![](login-page.png)

**Key Findings:**

- The front end is a static S3-hosted site; authentication is handled by a backend API in front of Amazon Cognito.
- The About page leaks the email address of an internal user, `cory@hacksmarter.hsm`, who is later shown to be an administrator.
- The login modal exposes a self-service access request, which means anyone can obtain a valid identity in the user pool.
- Cognito configuration is shipped to the browser, so the pool and client identifiers are recoverable from the front-end JavaScript.

## Step 2: Creating an Account and Capturing the Authentication Flow

Before registering, I started **Burp Suite** so that every request from the sign-up and login flows would be captured. I then used **Request Access** to create a test account.

```
email: test@hacksmarter.hsm
password: <REDACTED>
```

The registration request is a JSON `POST /register` and comes back with nothing more than an acknowledgement.

![](registration-success.png)

```
{
    "message": "Registration Successful."
}
```

At this point I had an account but no session. Signing in through the modal sent a `POST /login` with the same credentials, and this time the response contained the two JWTs Cognito issues on a successful authentication.

![](burp-token-capture.png)

```
{
    "message": "Login Successful",
    "tokens": {
        "id_token": "<redacted>",
        "access_token": "<redacted>"
    }
}
```

Reading through the front-end JavaScript and the captured requests confirmed the technology in play: Amazon Cognito, with the pool identifiers exposed in the client bundle.

```
userPoolId = us-east-1_RuFyhPRQf
clientId   = fuldsgu8u7b1b371bui39gamq
```

Neither value is a secret — they are routinely shipped to the browser — so the real question became what an authenticated, low-privileged identity was allowed to do with them.

My working checklist for a successful takeover looked like this:

- **Cognito Client ID:** `fuldsgu8u7b1b371bui39gamq`
- **User Pool ID:** `us-east-1_RuFyhPRQf`
- **Victim email:** `cory@hacksmarter.hsm`
- **My email:** `test@hacksmarter.hsm`
- **My password:** `<REDACTED>`

## Step 3: Validating the Access Token

I exported the access token captured in Burp as a shell variable so that I could query the pool directly from the CLI.

```
export access_token='<access_token>'
```

![](access-token.png)

Then I confirmed the token was valid and that it belonged to the account I had just created.

```
aws cognito-idp get-user --region us-east-1 --access-token $access_token
```

![](token-verification.png)

```
{
    "Username": "74c8a428-f001-708d-9c30-eacf415c5a3b",
    "UserAttributes": [
        {
            "Name": "email",
            "Value": "test@hacksmarter.hsm"
        },
        {
            "Name": "sub",
            "Value": "74c8a428-f001-708d-9c30-eacf415c5a3b"
        }
    ]
}
```

The token was fully functional and my account was allowed to modify its own attributes. That is the intended behaviour for a self-service profile, but it also means the `email` attribute is attacker-controlled input that the application later trusts.

## Step 4: Exploiting the Email Case-Sensitivity Flaw

The application matches a Cognito identity to its own user record by email address. Cognito enforces uniqueness on the `email` attribute case-sensitively, while the application's lookup is case-insensitive. That gives two systems two different answers to the question "who is `cOry@hacksmarter.hsm`?"

Using my access token, I changed my own email attribute to a case-variant of Cory's address.

```
aws cognito-idp update-user-attributes \
  --region us-east-1 \
  --access-token $access_token \
  --user-attributes Name=email,Value=cOry@hacksmarter.hsm
```

The update was accepted, and Cognito queued a verification email to the destination — which is exactly where the ambiguity shows up, because the masked destination `c***@h***` can no longer be distinguished from the existing user's mailbox.

![](update-email-response.png)

```
{
    "CodeDeliveryDetailsList": [
        {
            "Destination": "c***@h***",
            "DeliveryMedium": "EMAIL",
            "AttributeName": "email"
        }
    ]
}
```

The application never required that verification code to be entered, and it never checked the `email_verified` claim before trusting the attribute. The address therefore became usable immediately, even though the mailbox was not mine.

## Step 5: Account Takeover

The final step was to authenticate with the case-variant address and my own password. The backend looked the email up case-insensitively, resolved it to Cory's application profile, while the credential itself was my own.

I sent the login request to **Burp Repeater** and replayed it with the new address.

```
email: cOry@hacksmarter.hsm
password: <REDACTED>
```

![](burp-repeater-login.png)

The backend returned `Login Successful` with a fresh pair of tokens, and the application resolved the authenticated identity back to its own records by email. Because that lookup ignores case, it returned Cory's profile rather than mine.

Logging in through the browser with the same credentials dropped me onto Cory's dashboard. The page greeted me as `Cory (Admin)`, listed the secure itineraries, and displayed a system notification banner — followed by the flag, which I have masked in the screenshot.

![](dashboard-flag.png)

## Conclusion

This lab demonstrated an account takeover caused by two systems disagreeing about identity normalisation. Cognito treats email addresses as case-sensitive for uniqueness, the application treats them as case-insensitive for lookup, and nothing forced verification of the email attribute before it was used to resolve a user.

1. The About page leaked an internal administrator's email address.
2. A self-service access request created a valid low-privileged identity in the Cognito user pool.
3. Burp Suite captured the tokens issued by `POST /login`, and the pool and client IDs were recovered from the front-end JavaScript.
4. `aws cognito-idp get-user` confirmed that the token could read and update my own attributes.
5. `update-user-attributes` set my email to a case-variant of the victim's address, which Cognito accepted as unique and left unverified.
6. Signing in with the case-variant email and my own password resolved to Cory's application profile, completing the takeover.

To secure the environment, the following remediations are recommended:

- **Normalise emails before storage and lookup:** lowercase addresses consistently in both Cognito and the application so no two records can collide.
- **Require email verification:** refuse to use an address until `email_verified` is true, and re-verify after any change.
- **Bind sessions to the immutable `sub` claim:** resolve application users by Cognito's `sub` rather than by a mutable, user-controlled attribute like email.
- **Restrict self-service attribute changes:** rate-limit and monitor `UpdateUserAttributes`, and reject changes that duplicate an existing address under any casing.
- **Protect directory-style data:** avoid publishing staff email addresses on public pages, and do not expose more pool configuration than the front end genuinely needs.
