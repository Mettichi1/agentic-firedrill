# Response playbook

For the moment a detection turns out to be real. Agents work fast, so decide early and keep the evidence.

## First 15 minutes
1. **Save the logs** for the source, 24 hours before and after. Copy them off the server.
2. **Ask one question: did anything succeed?** Look for a 200 or 302 on logins, uploads, admin pages and customer data.
3. **Pivot.** Search the same user agent, made-up paths and targeted accounts from other addresses.
4. **Choose a level:**

| Evidence | Level | Action |
|---|---|---|
| Only 4xx answers | Attempt | Rate-limit or block, keep watching for 24 hours |
| Data pages answered 200 (D7) | Possible breach | Stop the session, list the records read, involve legal |
| Login after many failures (D8) | Account takeover | End sessions, reset credentials, check transactions |
| Script answering in an upload folder (D8) | Server compromise | Isolate the server. Do not reboot or delete the file yet |

## First hour
- **Check outbound traffic** from the targeted server: new destinations, tunnels, webhook sites, or AI model APIs it has no reason to call.
- **Check the host:** new files in web folders, new accounts, scheduled tasks, and shells started by the web server process.
- **Rotate secrets** the server could read: database, cloud, API and signing keys.
- **Do not rely on blocking addresses.** Fix the entry point, then block.

## Afterwards
- Write down the first missed signal and add a rule for it.
- Run the fire drill again to prove the rule works.
- Report to your national CERT and your regulator if your sector requires it.
- Share indicators without client names or personal data.
