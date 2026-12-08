# LinkedIn Launch Posts for `secprobe`

## Post 1 — Product Launch (Engineering Focus)

I just shipped **secprobe** (`v0.1.0`), an async OWASP Web AppSec & API vulnerability scanner built with Python 3.11+, FastAPI, HTTPX, and Pydantic v2.

What it includes out of the box:
- 5 concurrent, non-destructive probe modules: Security Headers, CORS misconfigurations, Cookie/CSRF flags, Injection/XSS/Open-Redirect canaries, and Exposed Access Control paths (`/.env`, `/.git/HEAD`, `/actuator`, `/swagger.json`, `/debug`, `/admin`)
- Both a CLI (`secprobe scan <url>`) and a dark/light Executive Web GUI (`secprobe serve`)
- SQLite scan history + 1-click **SARIF 2.1.0** and **HTML** report exports for CI/CD and audit trails
- A built-in `/demo-target` sandbox so anyone can test a live scan in one click

Check it out and let me know what rules you'd add next:
https://aman179102.netlify.app/ | https://github.com/aman179102

#AppSec #OWASP #Python #FastAPI #DevSecOps #CyberSecurity

---

## Post 2 — CI/CD & SARIF 2.1.0 Focus

Security checks shouldn't wait for a quarterly pentest.

With `secprobe`, you can run a fast OWASP Top 10 sanity check directly in your pull request pipeline and export SARIF 2.1.0 for GitHub Code Scanning:

```bash
secprobe scan http://127.0.0.1:8770/demo-target --sarif report.sarif --html report.html
```

Every finding maps to an OWASP Top 10 (2021) category, deterministic `rule_id`, severity score, concrete HTTP evidence, and remediation guidance.

More details: https://aman179102.netlify.app/

#DevSecOps #SARIF #AppSec #OpenSource #Python
