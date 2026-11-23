import { firebaseConfig, n8n, allowedEmailDomain } from "./config.js";

const FIREBASE_VERSION = "10.12.2";
const N8N_CHAT_CSS = "https://cdn.jsdelivr.net/npm/@n8n/chat/dist/style.css";
const N8N_CHAT_JS = "https://cdn.jsdelivr.net/npm/@n8n/chat/dist/chat.bundle.es.js";

const $ = (id) => document.getElementById(id);
const els = {
  home: $("homeView"), chat: $("chatView"), mount: $("chatMount"),
  signIn: $("signInBtn"), signOut: $("signOutBtn"), talk: $("talkBtn"),
  chip: $("userChip"), avatar: $("userAvatar"), name: $("userName"),
  msg: $("authMsg"), demo: $("demoBanner"),
};
$("year").textContent = new Date().getFullYear();

/* ───────────── Greeting that follows the clock ───────────── */

function setGreeting() {
  const now = new Date();
  const h = now.getHours();
  const time = now.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }).toLowerCase();
  let mood;
  if (h < 5 || h >= 23) mood = "Can't sleep?";
  else if (h < 12) mood = "How are you, really?";
  else if (h < 18) mood = "How's today going?";
  else mood = "What's on your mind?";
  $("clockLine").textContent = `It's ${time}.`;
  $("moodLine").textContent = mood;
}
setGreeting();
setInterval(setGreeting, 30_000);

const isConfigured = (v) => v && !v.startsWith("YOUR_") && !v.includes("YOUR-");
const demoMode = !isConfigured(firebaseConfig.apiKey);

let currentUser = null;
let chatLoaded = false;
let auth, fb; // Firebase handles (real mode only)

/* ───────────── Auth ───────────── */

async function initAuth() {
  if (demoMode) {
    els.demo.hidden = false;
    renderUser(null);
    route();
    return;
  }
  const base = `https://www.gstatic.com/firebasejs/${FIREBASE_VERSION}`;
  const [{ initializeApp }, authMod] = await Promise.all([
    import(`${base}/firebase-app.js`),
    import(`${base}/firebase-auth.js`),
  ]);
  fb = authMod;
  auth = fb.getAuth(initializeApp(firebaseConfig));
  await fb.setPersistence(auth, fb.browserLocalPersistence);

  // Completes a redirect sign-in if the popup was blocked earlier.
  fb.getRedirectResult(auth).catch(showAuthError);

  fb.onAuthStateChanged(auth, async (user) => {
    if (user && !emailAllowed(user.email)) {
      els.msg.textContent = `Please sign in with your @${allowedEmailDomain} account.`;
      await fb.signOut(auth);
      return;
    }
    renderUser(user);
    if (user && sessionStorage.getItem("openChatAfterLogin")) {
      sessionStorage.removeItem("openChatAfterLogin");
      location.hash = "chat";
    }
    route();
  });
}

function emailAllowed(email) {
  if (!allowedEmailDomain) return true;
  return (email || "").toLowerCase().endsWith("@" + allowedEmailDomain.toLowerCase());
}

async function signIn() {
  els.msg.textContent = "";
  if (demoMode) {
    renderUser({ displayName: "Demo Student", email: "demo@example.com", photoURL: "" });
    return true;
  }
  const provider = new fb.GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account", ...(allowedEmailDomain && { hd: allowedEmailDomain }) });
  try {
    await fb.signInWithPopup(auth, provider);
    return true;
  } catch (err) {
    if (err.code === "auth/popup-blocked" || err.code === "auth/operation-not-supported-in-this-environment") {
      await fb.signInWithRedirect(auth, provider); // page navigates away
      return false;
    }
    showAuthError(err);
    return false;
  }
}

async function signOut() {
  if (demoMode) renderUser(null);
  else await fb.signOut(auth);
  resetChat();
  location.hash = "";
}

function showAuthError(err) {
  if (!err || err.code === "auth/popup-closed-by-user" || err.code === "auth/cancelled-popup-request") return;
  console.error(err);
  els.msg.textContent = "Sign-in didn't complete. Please try again.";
}

function renderUser(user) {
  currentUser = user;
  els.signIn.hidden = !!user;
  els.chip.hidden = !user;
  if (user) {
    els.name.textContent = user.displayName || user.email;
    if (user.photoURL) els.avatar.src = user.photoURL; else els.avatar.removeAttribute("src");
  }
}

/* ───────────── Views ───────────── */

function route() {
  const wantsChat = location.hash === "#chat";
  if (wantsChat && !currentUser) { location.hash = ""; return; }
  els.home.hidden = wantsChat;
  els.chat.hidden = !wantsChat;
  if (wantsChat) loadChat();
  window.scrollTo(0, 0);
}

async function onTalk() {
  if (!currentUser) {
    sessionStorage.setItem("openChatAfterLogin", "1"); // survives a redirect sign-in
    const ok = await signIn();
    if (!ok) return;
    if (demoMode) sessionStorage.removeItem("openChatAfterLogin");
  }
  location.hash = "chat";
}

/* ───────────── n8n chat ───────────── */

async function loadChat() {
  if (chatLoaded) return;
  chatLoaded = true;

  if (!isConfigured(n8n.url)) {
    els.mount.innerHTML = `<div class="demo-chat"><p>The n8n chat will appear here.<br>
      Add your n8n chat link to <code>config.js</code>.</p></div>`;
    return;
  }

  if (n8n.mode === "iframe") {
    const frame = document.createElement("iframe");
    frame.src = n8n.url;
    frame.title = "Harbour AI chat";
    frame.allow = "clipboard-write";
    els.mount.replaceChildren(frame);
    return;
  }

  // Embedded widget: identity travels with every message as metadata, so the
  // n8n workflow can verify the Firebase ID token and scope memory per user.
  const link = Object.assign(document.createElement("link"), { rel: "stylesheet", href: N8N_CHAT_CSS });
  document.head.appendChild(link);
  const { createChat } = await import(N8N_CHAT_JS);

  const idToken = demoMode ? "" : await auth.currentUser.getIdToken(/* forceRefresh */ true);
  createChat({
    webhookUrl: n8n.url,
    target: "#chatMount",
    mode: "fullscreen",
    loadPreviousSession: true,
    showWelcomeScreen: false,
    metadata: {
      uid: currentUser.uid || "demo",
      email: currentUser.email,
      idToken,
    },
    initialMessages: [
      `Hi ${(currentUser.displayName || "there").split(" ")[0]} 👋`,
      "I'm Harbour AI. What's on your mind today?",
    ],
    i18n: {
      en: {
        title: "Harbour AI",
        subtitle: "Your student wellbeing assistant",
        inputPlaceholder: "Type how you're feeling…",
        getStarted: "New conversation",
        footer: "",
        closeButtonTooltip: "Close",
      },
    },
  });
}

function resetChat() {
  chatLoaded = false;
  els.mount.replaceChildren();
}

/* ───────────── Wire up ───────────── */

els.signIn.addEventListener("click", signIn);
els.signOut.addEventListener("click", signOut);
els.talk.addEventListener("click", onTalk);
document.querySelectorAll("[data-nav='home']").forEach((a) =>
  a.addEventListener("click", (e) => { e.preventDefault(); location.hash = ""; })
);
window.addEventListener("hashchange", route);

initAuth().catch((err) => {
  console.error(err);
  els.msg.textContent = "Couldn't start sign-in. Check config.js.";
});
