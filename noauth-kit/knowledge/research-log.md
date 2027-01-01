# Research log (newest at the bottom). Each entry: date, what, safe detection, false positives, source.

## 2027-01-01 seed
- PortSwigger Top 10 web hacking techniques of 2025: error-based SSTI; ORM leaks via search/filter; SSRF made
  visible with redirect loops; Unicode normalisation; .NET SOAP client proxy flaws (SOAPwn); ETag length leak;
  Next.js internal cache poisoning; XSS-Leak of redirects; HTTP/2 CONNECT; parser differentials.
  https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- CISA added 22 exploited CVEs on 2026-12-16, including Next.js CVE-2025-29927 and SAP NetWeaver CVE-2026-120017.
  https://www.cisa.gov/news-events/alerts/2026/12/16/cisa-adds-22-known-exploited-vulnerabilities-catalog
- NemesIIS CVE-2026-142748 (ASP.NET Framework on IIS, pre-auth RCE, exploited). Detection from outside only shows
  the technology, not the patch. Not testable safely; do not attempt.
  https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- OWASP Top 10 for LLM Applications 2026 released 2026-08-04; prompt injection still first.
  https://owasp.org/www-project-top-10-for-large-language-model-applications/
