# ACDS Tor browser v16.1

v16.1 = v16 plus the header controls and the floating assistant below. Nothing else was touched, except that Ctrl+Shift+V and F9 no longer pop the assistant open (they only control the microphone).

## What is new in v16.1
1. **Header bar controls** (left of the title): **AI on/off** (coloured dot: grey off, amber loading or no model, green ready, red error), **Hands-free**, **Mic**, **Hold to talk**, **Speak**, **Assistant** (show/hide the chat panel), a **mic signal meter** (8 rising bars, green when loud enough to count as speech, orange mark = threshold) and **Vol** (popover: speaker slider and Mute, uses `pactl set-sink-volume @DEFAULT_SINK@`; greyed out when `pactl` is missing). Every control has a tooltip and an accessible name for screen readers.
2. **Hands-free driving** (button, or Ctrl+Shift+H): starts the AI if needed, turns the microphone and speech on, turns Talk>Type off, and says what you can say. Then just talk: "open a new tab", "go to example.com", "read this page", "go back", "scroll down", "what time is it", "hide the assistant", "stop listening". Turning the mic off any other way also ends hands-free. Without a speech engine built in (whisper) the mic cannot hear you; the status line in the panel says so.
3. **Clocks** (right of the title): RUNNING (time since the browser started), EXIT (only on a Tor tab: the time in the exit node's country, using that country's main time zone), a zone you choose (click it: presets, or type any name such as Europe/Paris; default UTC; saved in `ui.conf` `[clock] zone`) and LOCAL. "What time is it" speaks all of them.
4. **Assistant panel**: the AI page is now a floating panel over the page. Drag its title bar to move it, drag the corner grip to resize, **Hide** to get it out of the way (the AI keeps running), **Dock** to put it back in the drawer, **Window** to pop it into its own window (closing that window returns it to the floating panel, hidden). Ctrl+Shift+A, the header **Assistant** button, the toolbar AI button and the tool/voice command "show the assistant" all show or hide it. Position, size, mode and shown/hidden are remembered (`ui.conf` `[aipanel]`). On first run it starts visible at the bottom right.
5. The AI page is more compact: **Start-up and browser control** options sit in a collapsed section, so the chat, mic row and entry fit without scrolling.

# v16 (below)

v16 = v15 plus the changes below; nothing else was touched. Everything after this section is v15 text and still applies.

## What is new in v16
1. **AI Start / Stop and autostart** (AI page, top). **Stop AI** cancels running work, closes the control socket and unloads the voice/LLM models; **Start AI** loads them again. The toolbar button reads `AI (off)` while stopped. The checkbox **Start the AI when the browser starts** is remembered (`autostart` in `ai.conf`; the old v15 `enabled` key is honoured once). A stopped AI loads no models at startup.
2. **New AI tools**: `new_tab{url?, route?, profile?}` (blank tab when no url; route direct, isolated or tor), `switch_tab{tab: id|next|previous}`, `panel{page}`, `bookmark`, `bookmarks`, `history`, `zoom{level}`, `find{text}`, `security`. **Typed/spoken commands work even without a model**: "new tab", "new tor tab", "open a new tab with example.com", "open github", "go to example.com", "search for ...", "back", "forward", "reload", "close tab", "next tab", "list tabs", "bookmark this page", "show bookmarks", "zoom in", "scroll down", "show the security tab", "is this site safe". Anything else goes to the model. Commands still go through per-site policy and approvals.
3. **Site page -> "My user agents"**: add, update, duplicate, delete (click Delete, then Sure?), import/export a text file, "Add popular set", "From current tab". Saved in `~/.config/acds_browser/user_agents.conf`. They appear in the Browser identity list as "name (mine)". Deleting one switches saved site rules that used it back to the WebKit default.
4. **Cookies page** (Ctrl+Shift+C): the jar of the current tab, filter, "only this site", masked values, a Problems column (expired, long-lived, SameSite=None without Secure, login-like cookie without HttpOnly/Secure, `__Host-`/`__Secure-` rule breaks, third party, known trackers), delete selected, clear site, clear all (both ask Sure?), clear site storage, **Record changes** (SET / CHANGED / REMOVED lines; Direct tabs also append to `~/.local/share/acds_browser/cookies_record.log`, 0600), save snapshot (Netscape cookies.txt, 0600), and an accept policy (always / no third party / never, saved in `cookies.conf`).
5. **Security page** (Ctrl+Shift+E, with a `Security (n)` badge): anomalies per site: bad or odd cookies, date problems (server clock skew, invalid dates), certificates (expired, expiring, changed, TLS failures), scripts that throw or hang, lookups of things that do not exist (missing elements and resources), timers/requests that time out, HTTP errors (401/403/404/429/5xx), mixed content, login/logout loops and password boxes on http, popups, permission requests, fingerprinting-style API use, crashed web processes. Filter by site, category and level; copy or save a report. Direct tabs are also logged to `~/.local/share/acds_browser/security_anomalies.log` (0600); Tor and isolated tabs stay in memory only.
6. **Right drawer** slides in over the page (300 ms), has a pull tab on the right edge, a drag grip on its left edge (drag to resize, remembered in `ui.conf`; click the grip to close) and Esc closes it. Same pages and behaviour as before.
7. **Tor profiles are editable**: each profile has "Edit or delete this profile": name, exit countries, strict, dual stack, SOCKS and control port (external profiles: SOCKS port). Saving checks that ports are free (other profiles and, when stopped, the operating system), and a running profile restarts on the new settings. **Reset ports to defaults** puts back `19050 + 2*id` / `+1`. **Delete profile** (Sure?) closes that profile's open tabs, stops Tor and removes it. New profiles take the lowest free id, so ports freed by a deleted profile are reused. Control ports are now saved with the profile. The Tor data folder of a deleted profile is left on disk.



1. **An AI that can drive the browser** (open a page in a Tor, isolated or direct tab, search, read, click, type, sign in).
2. **A login vault**: site logins in an encrypted file you unlock with a passphrase. Save, autofill, generate, edit.
3. **Voice in the browser**: your voice chat (v4), turned into an embeddable panel inside the Assistant drawer page.

## Using it
| Key | What |
|---|---|
| Ctrl+Shift+A / toolbar **AI** | Assistant page: chat box, mic, approvals, "Browser control" options |
| Ctrl+Shift+L / toolbar **Keys** | Login vault page |
| Ctrl+Shift+V | toggle the microphone |
| hold **F9** | push-to-talk |
| Ctrl+Shift+T / S / K / D | Tor, Site, Certs, Downloads pages (as before) |
| Ctrl+Shift+C / E | Cookies, Security pages (new in v16) |

Say or type things like "open google in a tor tab and search for ...", "read this page", "click the second result", "log me in here".
Every AI step is written to the Audit log. At most 12 tool steps run per message; **Stop** cancels.

### AI tools
`tabs`, `open{url, route: direct|isolated|tor}`, `goto`, `search`, `back`, `forward`, `reload`, `close_tab`, `read{max_chars}`,
`click{ref}`, `type{ref,text,submit}`, `select{ref,value}`, `scroll`, `wait`, `login{submit,account}`.
`read` lists the page text and numbered elements (`[3] button "Go"`); `click`/`type` use those numbers.
Navigation, click, type and login return a short read of the resulting page.

### Per-site policy (Site page)
* **AI access**: Off / Read-only (default) / Interact. Click, type and select on a site that is not "Interact" show an approval bar (Allow once / Always on this site / Deny, 120 s).
* **AI may sign in**: off by default. When off, `login` asks first.
* **Logins**: Ask to save (default) / Auto-fill when unlocked / Never offer.

### Login vault (Keys page)
* First use: choose a passphrase (cannot be recovered if forgotten). File: `~/.local/share/acds_browser/logins.acdsl`, mode 0600, `.bak` kept.
* scrypt (N=2^15) derives the key; AES-256-GCM over a compressed container (same container as the download vault); lockout after repeated wrong passphrases.
* After you submit a login on an https page (http only for localhost) a bar offers **Save / Update / Not now / Never for this site**. If the vault is locked it says "Unlock & save".
* **This page** lists matches: **Fill** or **Fill & sign in**. Auto-fill when policy is "Auto-fill", the vault is unlocked and exactly one login matches.
* Add or edit entries, generate a 20-character password, copy (clipboard cleared after 20 s), delete (click twice). Auto-lock after N idle minutes (default 15), change passphrase under "Vault settings".
* A login is saved for the exact host you were on and released only to that host or a true subdomain of it (edit the site to `example.com` to cover subdomains).

### Voice
Settings live on the panel's Settings page (`~/.config/acds_voice/settings.ini`).
* **External AI command**: any program that reads `{"messages":[...]}` JSON on stdin and prints the reply on stdout (a wrapper for a stronger model, an API, ollama...). `tests/fake_llm.py` is a minimal example.
* Built-in local engines are optional: build with `make WHISPER_CFLAGS=... WHISPER_LIBS=... LLAMA_CFLAGS=... LLAMA_LIBS=...`. Without them the panel runs with a stub speech engine and the external command.
* The model asks the browser to act by writing `<<ACTION {"tool":"open","url":"..."}>>`; these are hidden from the chat bubble and from speech.

### Control socket (off by default)
Assistant page -> Browser control -> "Control socket", or `socket=true` in `~/.config/acds_browser/ai.conf` (`[ai]` group).
`$XDG_RUNTIME_DIR/acds_browser_ai.sock`, mode 0600. JSON lines: `{"id":"1","tool":"open","url":"https://example.com"}` -> `{"id":"1","ok":true,"text":"..."}`.
The same tools, the same per-site policy and approvals. `tests/gui/aicli.py` is a client.

### What the AI never gets
* Passwords: not in `read`, not in tool results, not typeable by the AI (password, hidden and file inputs are refused). `login` fills inside the page after a host check.
* But usernames can show as a field `value=` in `read` output, and page text goes to whatever model you configured.

## Safety model (web pages are untrusted)
Page text is sanitised (`<<` becomes `‹‹`) and capped; actions are parsed only from assistant output, never from tool results;
per-site Off/Read-only/Interact; approvals; the step cap; audit log; login only on host match over https.

## Download vault: what happens to a download
1. **Policy.** `Site settings -> Downloads` per site: *Blocked* (default) / *Sealed vault* / *RAM vault*.
   A blocked download is cancelled and shows up in **Downloads** with an "Allow this site & retry" button.
2. **Staging.** An allowed download never touches `~/Downloads`. It lands in a private 0700 tmpfs dir
   (`$XDG_RUNTIME_DIR/acds-vault-UID/stage`, fallback `/dev/shm`) under a random name. The remote file name is never used as a path.
3. **Static scan (pure C, every file, every type).** magic-byte type vs. the name's type, double extensions, RTL-override names,
   executables hidden in non-executables (ELF/PE/Mach-O carved from any offset), data appended after JPEG/PNG end,
   code markers inside images, PDF `/JavaScript /OpenAction /Launch /EmbeddedFile`, ZIP/Office (zip-slip, macros, executables in archives,
   bombs), OLE macros, HTML/script obfuscation (eval/unescape/atob/iframe/…), base64 blobs, entropy.
4. **Seal.** The file goes into `<id>.avault`: zlib-compressed, **AES-256-GCM** encrypted (tamper = refuses to open). The plaintext staging copy is overwritten and deleted.
   Sealed vault: `~/.local/share/acds_browser/vault/`. RAM vault: tmpfs only, wiped at exit.
5. **Ghidra** (executables, and any executable carved out of another file): `analyzeHeadless` + `scripts/AcdsReport.java`,
   inside **bubblewrap** (no network, read-only system, private /tmp, only the work dir writable, no host $HOME, dies with the browser).
   It reports imports by category, unbounded `strcpy/sprintf/gets/…` call sites, `system/popen`, injection/persistence/anti-debug APIs,
   W+X sections, packed sections, interesting strings and **decompiled C of the functions that call the unsafe functions**.
6. **Verdict** CLEAN / INFO / SUSPICIOUS / DANGEROUS / UNINSPECTED with a one-line headline and the findings, **stored back in the vault next to the file**
   (`report.txt`, `analysis.log`, `ghidra_report.json`). An executable that Ghidra could not analyse is UNINSPECTED, never "clean".

## UI (right drawer -> Downloads, Ctrl+Shift+D, or the status-bar button)
List of downloads with verdict dot -> findings -> buttons (Copy out, Save report, Re-inspect, Cancel, Delete) -> **live Ghidra console** with a command line:
`help status where cancel rerun export <path> report <path> set ghidra <dir> | java <dir> | timeout N | maxmb N | sandbox on|off | ghidra_all on|off | gui yes | clear`.
"Copy out" is blocked for DANGEROUS/UNINSPECTED files until you tick "I understand"; copies are written 0600, never executable, never overwrite.
Delete needs a second click and overwrites the vault file. Settings (Ghidra dir, size cap, timeout, sandbox, key) are in *Vault settings*; saved in `~/.config/acds_browser/vault.conf`.

## Build / run
```
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev libjson-glib-dev libssl-dev zlib1g-dev libpulse-dev python3
make                 # builds acds_browser_v16 (-Wall -Wextra clean)
./acds_browser_v16
make check           # engine tests (needs a display for the voice test; uses xvfb-run if DISPLAY is unset)
sh tests/gui/gui_smoke.sh   # GUI smoke test under Xvfb (throwaway HOME)
```
Runtime: bubblewrap, a JDK 17+ and Ghidra only for the Ghidra part; `espeak-ng` (or any TTS command) for speech.

## Honest limits
* v16: the Security page reports what the page and WebKit expose. Cookie problems come from the cookie jar and from scripts that set cookies; WebKit does not appear to hand over raw `Set-Cookie` headers, so cookies the engine rejects outright (for example an already-expired one) may not be listed. It is a diagnostic, not a security guarantee.
* v16: detection of "script timeouts" and "looks for things that do not exist" is heuristic (an unresponsive-page heartbeat, slow/aborted requests, repeated failed lookups); expect some false alarms and misses.
* v16: after a Tor profile's ports change, tabs already open keep the old proxy; close and reopen them (the editor tells you how many).
* The default AI policy is **Read-only on every site, including sites you are logged in to**. Reading happens in your real sessions and the text goes to your model. Set sensitive sites (bank, mail) to **Off**.
* WebKitGTK 4.1 only offers a main-world script handler, so a hostile page could forge a "Save this login?" bar. It still needs your click, and a per-tab nonce makes forging harder, not impossible.
* Forgotten login-vault passphrase = lost logins (by design).
* Logins are stored per exact host. `registrable()` (used for site policies) is naive, not a public-suffix list.
* `login` with several matches picks the first unless `account` is given.
* Reading is text-based: canvas-only or heavily scripted pages, CAPTCHAs and 2FA need you.
* Voice quality depends on your whisper/llama builds or external command; none were available where this was built.

## v17 interface update: sliding panels, split screen, Options drawer, flags

Presentation only; the browsing, security, vault, Tor and AI code is unchanged.

* **Every tab can be a sliding panel.** Right-click a tab: *Open as a sliding panel*, *Split screen beside / below the current tab*,
  *Split screen with...*, *Slide into an edge*, *Arrange all tabs*. Panels have a title-bar handle (drag to move; drop on a screen
  edge to slide into that edge; double-click to maximise; right-click for more), snap-to-half buttons, four slide-into-edge
  buttons, and a handle bar at the bottom to resize. A panel slid into an edge leaves a handle chip there; click it to slide
  back out. Panels stack in layers: click to bring forward, right-click > Send to back.
* **Split screen.** Nav bar button *Split* (Ctrl+\\) shows the current and previous tab side by side with a draggable divider;
  press again to unsplit. The menu button next to it tiles all tabs (columns / rows / grid), floats them all, or returns them.
  Selecting an ordinary tab tucks the split away; selecting a split tab brings it back.
* **The assistant** is a sliding panel too (drag, edges, split *beside the page*, dock into the drawer, pop to a window).
* **Drawers** (right, left, bottom) have wide grab-handle bars (drag to slide wider/taller, click to close) and pull tabs on
  every edge.
* **Options page** (right drawer > Options, Ctrl+Shift+O) replaces the old menu bar: security profile matrix + JavaScript switch,
  session-exempt domains (add / remove / clear; the toolbar Authorize button adds here), country display, panel controls,
  bookmarks / inspector / history log.
* **Flags.** Options > Country display: flags, text (CA, DE...) or both. Applies to the address-bar country chip, tab badges,
  panel title bars and edge handles. Flags are drawn with cairo (acds_flags.inc); countries without a drawn flag fall back to text.
* New files: acds_flags.inc, acds_panels.inc, acds_options.inc (listed in UI_INC in the Makefile). Setting: [ui] flags in ui.conf.

## v18: Freedom Network Navigator, security HUD, per-tab AI bulb and alert counters, Ask AI

* **Header.** The old title area is now the app name and a live security HUD beside the volume control: PAGES, FILES and COOKIES
  indicators (yellow = medium, red = high, green check = clear) and a one-minute intensity strip. Hover for the first details,
  click to open Options. A **date** sits left of the clocks; click it to choose the format and which clock it follows.
* **Every tab** has a light bulb (AI off = dark and crossed, read only = white, interact = yellow; click it or right-click the tab to
  change, and "Save as default for this site" stores it) and two small counters that flash yellow / red on each medium / high
  event and keep the tally. The tab menu also opens that site's events in Options, asks the AI about them, or clears the counters.
* **Balloons.** Each medium / high event pops a balloon for about two seconds: site, category, what happened, why it matters, with
  Ask AI and Details buttons. Hovering keeps it open.
* **Ask AI.** From balloons, HUD indicators, the Options > Security overview card and the tab menu: the event (or the whole list) is
  sent to the assistant, which can also read the same data with its security tool. If the AI is off you are told how to start it.
* Events come from the existing anomaly engine; downloads judged suspicious or dangerous by the vault are now also reported
  (category Downloads). New file: acds_hud.inc. Options page no longer shows a black frame.

## v19: any chat model, logo, About window and Ship's Manifest

* **Models.** The prompt format always comes from the loaded GGUF (llama_model_chat_template + llama_chat_apply_template; ChatML if a
  model has none). New **Thinking mode** in the assistant Settings: Auto (model default) / Off / On. Off adds the closed
  `<think></think>` block only when the model's own template mentions `<think>`; On opens it. Reasoning is filtered out of the reply
  for every backend (built-in llama and the external command), including templates that pre-fill the opening tag, so Qwen3,
  DeepSeek-R1 style and gpt-oss models all show just the answer. Reasoning does not count against the reply length.
  The status line now reports the template found and whether it has thinking tags.
* **Logo.** The application logo is embedded (acds_logo.h): window icon, far-left header icon and a clickable icon right of the
  security HUD. The HUD lost its name text and uses the space for larger indicators.
* **About window** (click the logo): about 30 x 25 cm, sized from the monitor's real dimensions and never larger than the screen,
  scrollable, logo centred, and a parchment scroll with a calligraphy roll of Names and Ranks.
* **Options > Ship's manifest and logo:** add, edit, reorder and remove names and ranks; choose another logo image from disk
  (or go back to the built-in one); choose the font for the names. Stored in ~/.config/acds_browser/manifest.txt and ui.conf [about].
  Calligraphy uses the first installed of Z003, URW Chancery L, Apple Chancery, Lucida Calligraphy, Monotype Corsiva (else a serif italic).
# acds_network_navigator_scout
