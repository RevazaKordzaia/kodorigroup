# Salve Space CRM

Personal CRM: login, pipeline, tasks, companies and contacts, documents, and an Integrations page
where sources (EEN first, then any listing page) refresh on a schedule.

## Deploy on Render
1. Put these files in a GitHub repo (in its own folder, e.g. `crm/`, if the repo already holds a website).
2. Render > New > Blueprint > pick the repo (set the root directory to the folder if you used one).
3. When asked, enter OWNER_EMAIL and OWNER_PASSWORD. They create your single login on first start.
   Type the password only in Render, never in chat.
4. Open the onrender.com address and sign in.

Notes: the free Render database expires after 30 days, so use a paid database for real use.
To change the password later set OWNER_PASSWORD and RESET_OWNER_PASSWORD=1, deploy, then remove that variable.
