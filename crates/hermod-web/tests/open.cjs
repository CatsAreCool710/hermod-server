// No browser or network. Exercise the shipped scripts with just their DOM inputs.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { runInNewContext } = require("node:vm");
const path = require("node:path");

function run(hash, signup = false, blocked = false) {
  const opened = [], cleaned = [], elements = {};
  function get(id) {
    return elements[id] ??= {
      hidden: true, disabled: true, dataset: { domain: "example.org" },
      addEventListener(name, handler) { this[name] = handler; },
      set innerHTML(_) { throw new Error("Markup is not allowed"); },
    };
  }
  const context = {
    URL, URLSearchParams, window: {},
    location: {
      pathname: signup ? "/signup" : "/open", hash, search: "?code=ignored",
      assign(link) {
        opened.push(link);
        if (blocked) throw new Error("No handler");
      },
    },
    history: { replaceState(_state, _title, address) { cleaned.push(address); } },
    document: {
      getElementById: signup ? () => null : get, querySelectorAll: () => [],
      querySelector: () => get(signup ? "invite" : "heading"),
    },
    navigator: { clipboard: { writeText: text => { elements.copied = text; } } },
  };
  const script = signup ? "password.js" : "open.js";
  runInNewContext(readFileSync(path.join(__dirname, "../src", script), "utf8"), context);
  if (hash || !signup) assert.deepEqual(cleaned, [context.location.pathname]);
  return { opened, elements };
}

(async () => {
  for (const raw of ["", "#login?token=x", "#unknown", "#invite?code=bad",
    "#invite?domain=example.org&code=abcdefghijklmnop&code=abcdefghijklmnop",
    "#contact/example.net/kim?t=short", "#channel/example.org/%FF",
    "#channel/example.org/a?k=bad", "#login@channel/example.org/a",
    "#channel/example.org/a#secret", "#channel/example.org/a?redirect=x"]) {
    assert.equal(run(raw).opened.length, 0);
  }
  const name = encodeURIComponent("<b>Book club</b>");
  const page = run("#channel/example.net/" + name + "?by=kim%40example.org");
  assert.equal(page.elements.heading.textContent, "Channel <b>Book club</b> on example.net");
  assert.deepEqual(page.opened, ["hermod://channel/example.net/" + name + "?by=kim%40example.org"]);
  page.elements["open-app"].click();
  assert.equal(page.opened.length, 2);
  const key = "A".repeat(43), ticket = "A".repeat(22);
  for (const [web, app] of [
    ["contact/example.org/kim?t=" + ticket, "contact/example.org/kim#" + ticket],
    ["local-channel/example.org/Book?k=" + key, "local-channel/example.org/Book#" + key],
    ["channel/example.org/Book?guest=90&listen=1&k=" + key + "." + ticket + ".pin",
     "channel/example.org/Book?guest=90&listen=1#" + key + "." + ticket + ".pin"],
  ]) {
    const { opened, elements } = run("#" + web, false, true);
    assert.deepEqual(opened, ["hermod://" + app]);
    assert.equal(elements["open-app"].disabled, false);
    await elements["copy-link"].click();
    assert.equal(elements.copied, opened[0]);
  }
  const invite = run("#invite?domain=example.org&code=abcdefghijklmnop");
  const signup = invite.elements["signup-here"].href;
  assert.equal(signup, "/signup#invite=abcdefghijklmnop");
  assert.equal(run(new URL(signup, "https://example.org").hash, true).elements.invite.value, "abcdefghijklmnop");
  assert.equal(run("", true).elements.invite.value, undefined);
  assert.equal(run("#invite?domain=example.net&code=abcdefghijklmnop").elements["signup-here"].hidden, true);
})().catch(error => { console.error(error.message); process.exitCode = 1; });
