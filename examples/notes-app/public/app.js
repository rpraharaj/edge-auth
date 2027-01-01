// Plain browser JavaScript: every call goes to this app's own origin.
// /api/auth/* is proxied to edge-auth, so the session cookie is first-party here.

const $ = (id) => document.getElementById(id);
let mode = "sign-in";

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

function setMode(next) {
  mode = next;
  for (const tab of document.querySelectorAll("[data-mode]")) {
    tab.setAttribute("aria-selected", String(tab.dataset.mode === next));
  }
  $("name-field").hidden = next !== "sign-up";
  $("auth-submit").textContent = next === "sign-up" ? "Create account" : "Sign in";
  $("auth-error").hidden = true;
}

async function render() {
  const me = await api("/api/me");
  const signedIn = me.ok;
  $("auth-view").hidden = signedIn;
  $("notes-view").hidden = !signedIn;
  $("sign-out").hidden = !signedIn;
  if (!signedIn) return;

  $("who").textContent = me.data.email ?? me.data.userId;
  const { data } = await api("/api/notes");
  const list = $("notes");
  list.replaceChildren(
    ...(data.notes ?? []).map((note) => {
      const li = document.createElement("li");
      const text = document.createElement("span");
      text.textContent = note.body; // textContent, never innerHTML: notes are user input
      const del = document.createElement("button");
      del.className = "ghost";
      del.textContent = "Delete";
      del.setAttribute("aria-label", `Delete note: ${note.body}`);
      del.onclick = async () => {
        await api(`/api/notes/${encodeURIComponent(note.id)}`, { method: "DELETE" });
        await render();
      };
      li.append(text, del);
      return li;
    }),
  );
  list.hidden = list.children.length === 0;
  $("empty").hidden = list.children.length > 0;
}

for (const tab of document.querySelectorAll("[data-mode]")) {
  tab.onclick = () => setMode(tab.dataset.mode);
}

$("auth-form").onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  const body = {
    email: form.get("email"),
    password: form.get("password"),
    ...(mode === "sign-up" ? { name: form.get("name") || form.get("email") } : {}),
  };
  const path = mode === "sign-up" ? "/api/auth/sign-up/email" : "/api/auth/sign-in/email";
  const res = await api(path, { method: "POST", body: JSON.stringify(body) });
  if (!res.ok) {
    $("auth-error").textContent =
      res.data.message ?? "That did not work. Check your email and password.";
    $("auth-error").hidden = false;
    return;
  }
  await render();
};

$("note-form").onsubmit = async (event) => {
  event.preventDefault();
  const input = event.target.elements.body;
  const res = await api("/api/notes", {
    method: "POST",
    body: JSON.stringify({ body: input.value }),
  });
  if (res.ok) input.value = "";
  await render();
};

$("sign-out").onclick = async () => {
  await api("/api/auth/sign-out", { method: "POST", body: "{}" });
  await render();
};

render();
