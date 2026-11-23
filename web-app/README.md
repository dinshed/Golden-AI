# Harbour AI — landing page

A static landing page with **Sign in with Google** (Firebase Authentication) and a
**Talk to an assistant** button that opens the n8n chat. Hosted on **Firebase Hosting**
(Google Cloud).

```
golden-ai-site/
├── firebase.json        hosting config + security headers
├── .firebaserc          your Firebase project ID
└── public/
    ├── index.html       landing + chat views
    ├── styles.css
    ├── app.js           auth, routing, n8n embed
    └── config.js        ← the only file you need to edit
```

Open `public/index.html` through any local server before configuring and it runs in
**preview mode** (sign-in is simulated) so you can see the design.

---

## 1. Create the Firebase project

1. Go to <https://console.firebase.google.com> → **Add project** (Google Analytics optional).
2. **Build → Authentication → Get started → Sign-in method → Google → Enable.**
   Set the project support email and save.
3. **Project settings (⚙) → General → Your apps → Web (`</>`)** → register an app
   (tick *Also set up Firebase Hosting*). Copy `apiKey`, `authDomain`, `projectId`, `appId`
   into `public/config.js`.
4. Put your project ID in `.firebaserc`.

## 2. Get the n8n chat link

In your workflow's **Chat Trigger** node, turn on **Make Chat Publicly Available**, then:

| Mode in n8n   | What to copy          | `config.js`         |
|---------------|-----------------------|---------------------|
| Embedded Chat | the **Chat URL** (webhook) | `mode: "widget"` (recommended) |
| Hosted Chat   | the hosted chat page URL   | `mode: "iframe"`    |

In the Chat Trigger's **Allowed Origins (CORS)** set your site URL, e.g.
`https://YOUR_PROJECT_ID.web.app` — not `*`.

## 3. Deploy

```bash
npm install -g firebase-tools
firebase login
firebase deploy --only hosting
```

The site is live at `https://YOUR_PROJECT_ID.web.app`. That domain is already on
Firebase Auth's authorised list; if you add a custom domain, add it under
**Authentication → Settings → Authorized domains**.

To test locally: `firebase serve` (or `firebase emulators:start --only hosting`) and
open `http://localhost:5000`.

---

## Security notes (worth including in the project report)

**The login on the page is not, by itself, an access control.** It hides the chat
from people who aren't signed in, but the n8n webhook URL is visible in the page
source, so anyone could call it directly. To make Google sign-in actually protect
the chatbot:

- **Verify the token in n8n.** In widget mode every message carries
  `metadata.idToken` (a Firebase ID token, valid for 1 hour). Add a step at the start
  of the workflow that verifies it — e.g. in your Python security filter with
  `firebase_admin.auth.verify_id_token(token)` — and reject the request if it fails.
  Use the verified `uid` (never the `email`/`uid` sent by the browser) as the key for
  chat memory. This directly addresses the "one user retrieves another user's data"
  threat: memory is scoped by a server-verified identity, not by anything the
  client claims.
- **Restrict CORS** on the Chat Trigger to your site's origin.
- **Optional domain lock**: set `allowedEmailDomain` in `config.js` (e.g.
  `uel.ac.uk`) *and* check the verified token's `email` claim in n8n — the
  front-end check alone can be bypassed.
- `firebase.json` sets HSTS, `X-Frame-Options: DENY` (anti-clickjacking),
  `nosniff`, a strict referrer policy and a Permissions-Policy. A Content Security
  Policy is the next hardening step; it needs to allow `gstatic.com`,
  `apis.google.com`, `cdn.jsdelivr.net`, `fonts.googleapis.com`/`fonts.gstatic.com`,
  your `*.firebaseapp.com` auth domain and your n8n host.
- The Firebase web config in `config.js` is meant to be public; it isn't a secret.

CIA mapping: token verification + CORS → **confidentiality**; per-user memory keyed
by verified `uid` → **confidentiality/integrity**; Firebase Hosting CDN → **availability**.
