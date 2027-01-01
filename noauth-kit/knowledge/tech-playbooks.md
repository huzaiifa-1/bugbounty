# Per-technology checks (no login). Run `noauth.py cve` for the CVE list; these are the manual parts.
Confirm each with the evidence rules. Do not run public RCE exploits.

- **WordPress:** core version; plugin and theme versions from readme.txt under /wp-content/; /wp-json/ routes that
  answer guests; xmlrpc.php present (usually informative alone); public uploads and backups.
- **Next.js / React:** version from bundles; middleware-protected routes (CVE-2025-29927 class: compare behaviour,
  use a harmless protected page); /_next/image as a fetch proxy; cache poisoning with a cache buster;
  data in __NEXT_DATA__; server actions reachable by guests; source maps.
- **Spring Boot:** actuator endpoints and path variants; OpenAPI; verbose error pages. Never download a full heapdump.
- **ASP.NET / IIS:** trace.axd, elmah.axd, detailed errors, SOAP/WSDL services. The patch level is not visible
  remotely, so a banner alone is never a finding. NemesIIS (CVE-2026-142748) is remote code execution: do not try it.
- **PHP / Laravel / Symfony:** debug mode, _ignition, _profiler, telescope, .env, composer files.
- **Django / Flask:** debug traceback on a missing page; exposed admin is not a finding by itself.
- **Node / Express:** stack traces, prototype pollution in query parsing, source maps.
- **GraphQL:** introspection, suggestions, guest access to private types, aliases (do not use for flooding).
- **Drupal / TYPO3 / Liferay / AEM:** version, guest-reachable admin and JSON views, open redirects.
- **Jenkins / TeamCity / GitLab / Gitea:** anonymous read of jobs or projects, signup open, version advisories.
- **SAP:** public ICF services and logon pages, /sap/public/info; check SAP notes for the release.
- **AI apps (Langflow, LiteLLM, n8n, Flowise):** unauthenticated consoles and APIs; these appear often in KEV.
