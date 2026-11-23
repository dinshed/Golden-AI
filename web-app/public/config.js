// ─────────────────────────────────────────────────────────────
// Harbour AI – site configuration
// Fill these in, then deploy. Nothing here is secret: Firebase web
// config is public by design (access is controlled by Auth rules
// and authorised domains, not by hiding these values).
// ─────────────────────────────────────────────────────────────

export const firebaseConfig = {
  apiKey: "AIzaSyDG93caquRaoFoDW3dZ9P0dNZ_Vq4tru_U",
  authDomain: "golden-ai-1996b.firebaseapp.com",
  projectId: "golden-ai-1996b",
  storageBucket: "golden-ai-1996b.firebasestorage.app",
  messagingSenderId: "462344643957",
  appId: "1:462344643957:web:d379ec27f48ae7fe5a5f3c",
  // measurementId (Google Analytics) deliberately left out: no tracking
  // on a mental-health service.
};

export const n8n = {
  // "widget"  → paste the Chat Trigger's *webhook URL* (Embedded Chat mode).
  //             Recommended: the signed-in user's identity is sent to n8n
  //             with every message as metadata.
  // "iframe"  → paste n8n's *hosted chat URL* (Hosted Chat mode).
  mode: "widget",
  url: "https://harbourai.app.n8n.cloud/webhook/9900006e-cfd8-488c-a46d-38648a253706/chat",
};

// Optional: only allow accounts from one email domain, e.g. "uel.ac.uk".
// Leave empty to allow any Google account. (Enforce this in n8n too –
// a client-side check alone is not a security control.)
export const allowedEmailDomain = "";
