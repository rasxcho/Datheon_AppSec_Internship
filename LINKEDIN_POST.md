# LinkedIn post (attach a 45-60 s screen recording; edit anything you cannot back up)

I just completed my Application Security internship project with @Datheon.

I built a small API lab, attacked it, fixed it, and automated the checks:

1. Found it: an unauthenticated IDOR let anyone read other people's records by changing one URL parameter. I documented it in a disclosure report with a CVSS 3.1 score of 7.5 (High).
2. Fixed it: authentication plus owner-scoped queries, with the same 404 for "missing" and "not yours". Merged through a pull request with 13 integration tests.
3. Secured sessions: signed HttpOnly SameSite cookies, 15-minute expiry, token rotation, server-side logout, and a sliding-window rate limiter that returns 429.
4. Shielded the public endpoint: masked name, email and phone, strict security headers on every response (including 404s), and a GitHub Actions pipeline with gitleaks, Spectral and OWASP ZAP. I also broke a header on purpose to prove the gate turns the build red.

50 automated tests. All data is fictional and everything was tested only on a local lab.

Biggest lesson: being logged in is not the same as being allowed, and a security control that nothing tests will quietly disappear.

Code and reports: https://github.com/rasxcho/Datheon_AppSec_Internship

#ApplicationSecurity #OWASP #APISecurity #IDOR #DevSecOps #NodeJS #TypeScript #CyberSecurity #Datheon

## Video outline (about 60 s)
1. (0-15 s) Open the lab dashboard page, change the id in the URL, and show another person's record appearing; then the probe: "5 of 10 ids returned personal data"
2. (15-30 s) Run the probe against the fixed route: all 401. Show Alice getting her own record and a 404 for Bob's
3. (30-45 s) Login: show the HttpOnly cookie, then the 6th wrong login getting 429
4. (45-60 s) Show the masked public response, the red pipeline from the negative test, the green pipeline on main, then the repo link
