// No network requests. Only the explicitly supported sharing kinds can open the app.
"use strict";
(function () {
  const raw = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const get = id => document.getElementById(id);
  const heading = document.querySelector("main h1");
  const status = get("link-status");

  function read() {
    if (!raw || raw.includes("#")) return;
    const split = raw.indexOf("?");
    const path = split < 0 ? raw : raw.slice(0, split);
    const params = new URLSearchParams(split < 0 ? "" : raw.slice(split + 1));
    const parts = path.split("/");
    const kind = parts[0];
    const invite = kind === "invite";
    const contact = kind === "contact";
    if (!invite && !contact && kind !== "channel" && kind !== "local-channel") return;
    if (parts.length !== (invite ? 1 : 3)) return;
    const allowed = invite ? ["domain", "server", "code"] :
      contact ? ["t"] : ["by", "guest", "listen", "k"];
    const clean = text => text && !/[\u0000-\u001f\u007f-\u009f\ufffd]/u.test(text);
    for (const [key, value] of params) {
      if (!allowed.includes(key) || params.getAll(key).length !== 1 || !clean(value)) return;
    }
    const domain = invite ? params.get("domain") : decodeURIComponent(parts[1]);
    if (!clean(domain) || /[\s\\/@:?#]/u.test(domain) || !new URL("https://" + domain).hostname) return;
    let title, fragment = "";
    if (invite) {
      const code = params.get("code");
      if (!code || !/^[a-zA-Z0-9_-]{16,64}$/.test(code)) return;
      if (params.has("server") && !/^wss?:\/\/./.test(params.get("server"))) return;
      title = "Invitation to " + domain;
    } else {
      const name = decodeURIComponent(parts[2]);
      if (!clean(name) || !name.trim() || name === "." || name === ".." || Array.from(name).length > 64) return;
      if (contact) {
        if (!/^[\w-]{22}$/.test(params.get("t") || "")) return;
        title = "Contact " + name + " on " + domain;
        fragment = "#" + params.get("t");
        params.delete("t");
      } else {
        const key = params.get("k");
        if (key && !/^[\w-]{43}(?:\.[\w-]{22}\.[\w-]+)?$/.test(key)) return;
        if ((params.has("guest") || params.has("listen")) && !key?.includes(".")) return;
        if (params.has("listen") && params.get("listen") !== "1") return;
        if (params.has("guest") && !/^[1-9]\d*$/.test(params.get("guest"))) return;
        title = (key ? "Private channel " : "Channel ") + name + " on " + domain;
        if (key) fragment = "#" + key;
        params.delete("k");
      }
    }
    const app = new URL("hermod://" + path);
    app.search = params.toString();
    app.hash = fragment;
    return { title, link: app.href, code: invite && params.get("code"), domain };
  }

  let result;
  try { result = read(); } catch { /* Malformed URL or percent encoding. */ }
  if (!result) {
    heading.textContent = "Invalid Hermod link";
    status.textContent = "Ask for the complete link and try again.";
    return;
  }
  heading.textContent = result.title;
  const open = get("open-app");
  open.disabled = false;
  open.addEventListener("click", () => location.assign(result.link));
  const copy = get("copy-link");
  copy.disabled = false;
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(result.link);
      status.textContent = "App link copied. Paste it into Hermod.";
    } catch {
      status.textContent = "Could not copy. Copy the original link and paste it into Hermod.";
    }
  });
  const signup = get("signup-here");
  if (result.code && result.domain.toLowerCase() === signup.dataset.domain.toLowerCase()) {
    signup.href = "/signup#invite=" + result.code;
    signup.hidden = false;
  }
  // One attempt. If the browser blocks it the two buttons remain usable.
  try { location.assign(result.link); } catch { status.textContent = "Use Open in Hermod to try again."; }
})();
