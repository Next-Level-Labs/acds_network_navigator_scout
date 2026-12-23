# TEST_PLAN (what was run, what was not)

## Automated: `make check` (23 checks, ASan+UBSan; Ghidra cases skipped unless GHIDRA_INSTALL_DIR is set)
* v14 download scanner and vault container (unchanged logic; the container was refactored to `av_vault_write_ex/read_ex`, re-run: pass).
* `test_cred` (66): create, wrong passphrase, tamper, lockout, `.bak`, 0600, add/edit/delete, host matching (exact, subdomain, look-alikes such as `evil-example.com`, http vs https, localhost), generator, strength labels, change passphrase.
* `test_voice` (25): action parser (partial blocks, quote-aware `>>`, plain `<`), plain turn, action turn that stays busy, stale-generation result ignored, tool result reaches the model, cancel mid-agent, `voice_agent_done`. Uses `tests/fake_llm.py`.

## GUI smoke: `sh tests/gui/gui_smoke.sh` (Xvfb, real WebKit, local HTTP server) - 21 checks pass
v15: tabs, open + auto read, page-text sanitising, type, click, bad ref, unknown tool, login refused while locked.
v16: new_tab (blank / isolated / with url), security lists script error + SameSite=None cookie + HTTP 404, panel (and rejects unknown page), switch_tab, zoom, find, bookmark, bookmarks, history.

## v16 changes: done by hand under Xvfb with xdotool and screenshots (not scripted)
* AI page: Stop AI (socket removed, toolbar `AI (off)`, typed message gets "The AI is stopped"), Start AI (socket back, tools answer), autostart checkbox saved to `ai.conf` and honoured after a restart (started stopped, no socket).
* Typed commands in the chat panel: "open a new tab with example.com", "new tor tab", "show tabs" (handled without the model); an ordinary question went to the (fake) model.
* User agents: Add, Update (name change), Delete (Sure?) persisted in `user_agents.conf`. A layout bug (the armed Delete button changed width and the second click hit Duplicate) was found and fixed in the UA, Cookies and Tor buttons.
* Cookies page lists the jar of a test page with a problem flag; Security page shows the anomalies from the test pages (screenshots checked).
* Tor editor with the real `tor` binary: port conflict refused, edit saved with the control port in `tor_profiles.conf`, Reset ports, delete, new profile reused the freed default ports (19054/19055), **edit of a running profile restarted Tor on the new ports (19200/19201, checked with `ss`)**, delete of a running profile with an open Tor tab closed the tab, stopped Tor and removed the profile.
* Drawer: slides in from the pull tab, grip drag widens and narrows (width saved in `ui.conf`).

## v16.1 changes: done by hand under Xvfb with xdotool and screenshots (not scripted)
* Header: AI toggle (stop, start), Hands-free (AI started, mic ON, Speak ON, spoken/transcript announcement, then off again), Mic/Speak state mirrors the panel, clocks tick, zone picker opens and Asia/Tokyo was saved to `ui.conf`.
* Panel: appears at the bottom right on first run, drag moves it, corner grip resizes (min 520x420), Hide, Ctrl+Shift+A shows it again, Dock puts the chat in the drawer, Window opens it as its own window; mode and geometry saved. Typed "what time is it" and "hide the assistant" worked.
* A repaint streak after moving the panel was fixed; a Dock bug (drawer showed the Tor page) was found and fixed.
* make check 23/23 and gui_smoke 21/21 re-run with all of this built in.

## Done by hand under Xvfb (v15, not scripted)
* Real login fill: server received the stored email and password; the tool result contained no password.
* Host mismatch: creds for `localhost` were refused on `127.0.0.1`.
* Approval bar (Allow once) for click and login on a read-only site.
* Save offer after a real form submit, "Unlock & save", autofill with policy "Auto-fill".
* Assistant chat -> fake AI command -> `open` action -> tab opened -> follow-up reply, in the real panel.
* Screenshots of Keys (locked / unlocked) and Assistant pages.

## NOT tested
* v16.1: the EXIT clock with a real Tor tab (no Tor network here; the country-to-zone table and the clock code are untested against a live exit), the Vol slider and mute (no `pactl` / audio server in the test machine), mic meter with a real microphone, push-to-talk, hands-free with a real speech engine, Window mode with a real window manager (the test display had none), the zone text box with an invalid name, Ctrl+Shift+H.
* v16: Tor bootstrap to a working circuit (no Tor network access here: the real `tor` process started and handshook but no site was loaded through it); a Tor tab continuing after a profile's ports change.
* v16: User-agent import/export/"From current tab"/"Add popular set" buttons, Cookies page delete/clear/record/snapshot/accept-policy/clear site storage, Security page copy/save/filters, certificate and TLS anomalies, login-loop and popup anomalies, slow-load timer, crashed web process, permission-request anomalies.
* v16: that a deleted user agent resets saved site rules (logic written, not clicked).
* v16: raw `Set-Cookie` header checks appear not to receive data (see README limits).
* v16: the in-chat commands other than the three listed above; Start/Stop AI with a real whisper/llama build (only the external-command path was run).
* v16: drawer Esc key and click-grip-to-close; pull tab appearance in other themes.
* Real whisper / llama / PulseAudio, microphone, push-to-talk, TTS.
* Real Google, Tor routing from the AI, real-site logins, 2FA/CAPTCHA pages.
* GUI: create-vault page, change passphrase, generate/copy, auto-lock timer, "Always on this site", "Never for this site", offer "Update" after the last duplicate fix (the logic was changed and rebuilt, not re-clicked), theme change recolouring the voice panel.
* Ghidra pipeline in this environment (needs a JDK and Ghidra).
