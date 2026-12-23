/* acds_comms.h - onion-to-onion encrypted chat ("Comms"), one hidden service
 * per Tor tab that starts a session, passphrase-authenticated, multi-session,
 * multi-tab.  No GTK in here; see acds_comms.inc for the widgets.
 *
 * Design in one paragraph (confirm this matches what you want before relying
 * on it): the HOST tab asks its own Tor profile's control port for a fresh
 * onion service (ADD_ONION) mapping virtual port 9099 -> a local TCP
 * listener. The onion address is shown so the human can copy it into an
 * email along with a passphrase of their choosing. The JOINING human, on any
 * Tor tab, pastes that onion address + the passphrase; their side connects
 * out through that tab's own SOCKS port (plain SOCKS5 CONNECT to the .onion,
 * same as any Tor tab's traffic) and runs a nonce challenge/response proving
 * both sides share the passphrase, WITHOUT ever sending the passphrase
 * itself over the wire. Only after that handshake succeeds does the host
 * get an "incoming chat request" popup to Accept/Deny. Once accepted, every
 * message is additionally AES-256-GCM encrypted with a key derived from the
 * passphrase (on top of Tor's own onion-service encryption) and the session
 * moves into the shared multi-chat window where every tab's sessions are
 * listed together.
 */
#ifndef ACDS_COMMS_H
#define ACDS_COMMS_H
#include <glib.h>
#include <gio/gio.h>

/* BrowserTab and TorNode are NOT separate struct tags in the main browser
 * file - they're each `typedef struct { ... } BrowserTab;` / `TorNode;`
 * (anonymous structs). So they must NOT be forward-declared here as
 * `struct BrowserTab` / `struct TorNode` - that would declare a second,
 * different, incomplete type that only shares the name and conflicts with
 * the real typedef. This header relies on acds_comms.inc / acds_comms_ui.inc
 * only ever being #included AFTER acds_ab_new_browser_v16.c has already
 * typedef'd both (they currently are, right before acds_header.inc) so the
 * real definitions are already in scope by the time this file is read. */

typedef enum {
    COMMS_LISTENING = 0,  /* host: onion is up, nobody has knocked yet */
    COMMS_HELLO_WAIT,     /* a peer passed the passphrase proof; waiting on the human to Accept/Deny */
    COMMS_CONNECTING,     /* joiner: dialing out, handshake in progress */
    COMMS_CONNECTED,      /* full chat, either role */
    COMMS_DENIED,         /* host clicked Deny, or passphrase proof failed */
    COMMS_CLOSED,
    COMMS_ERROR
} CommsState;

typedef struct CommsSession CommsSession;

typedef void (*CommsStateCb)(CommsSession *s, gpointer ud);
typedef void (*CommsMsgCb)(CommsSession *s, gboolean from_me, const char *text, gpointer ud);
typedef void (*CommsLogCb)(CommsSession *s, const char *line, gpointer ud);   /* troubleshooting console */

struct CommsSession {
    guint       id;
    BrowserTab *tab;             /* which tab/onion-circuit this chat rides on */
    gboolean    is_host;         /* TRUE = we created the onion, FALSE = we joined it */
    CommsState  state;

    char       *onion_id;        /* "<56chars>.onion", host-side: ours; joiner-side: the remote one we dialed */
    int         virtual_port;    /* fixed service port, default 9099 */
    int         local_port;      /* host only: 127.0.0.1 port the onion maps to */
    char       *nickname;        /* editable label shown in the session list; defaults to onion_id[0:10] */
    char       *passphrase_hash_hex; /* not the passphrase: sha256(passphrase) kept only to show "set" in UI, never sent */

    /* networking (opaque to the UI) */
    GSocketListener *listener;    /* host only */
    GSocketConnection *conn;      /* the live connection once dialed/accepted */
    GCancellable *cancel;
    GDataInputStream *in;         /* the ONE reader for conn, kept from handshake through chat */
    GPtrArray  *history;          /* chat lines, so a reopened pane can replay them */
    guchar      key[32];          /* PBKDF2-derived session key, held only after a successful handshake */
    gboolean    have_key;

    GPtrArray  *log;              /* char* lines, for the troubleshooting console */
    gint        unread;

    CommsStateCb state_cb; CommsMsgCb msg_cb; CommsLogCb log_cb;
    gpointer    cb_ud;
};

/* Lifecycle --------------------------------------------------------------- */

/* Starts a hidden service on `tab`'s own Tor node and begins listening.
 * On success *out fills in onion_id (copy it to show the human); the session
 * stays in COMMS_LISTENING until a peer's handshake succeeds. */
gboolean comms_host_start(BrowserTab *tab, const char *passphrase, CommsSession **out, char **err);

/* Dials out to onion_id via `tab`'s own SOCKS port and runs the challenge
 * handshake. Moves to COMMS_CONNECTING then either COMMS_CONNECTED (if the
 * remote host already auto-accepts) or waits for the remote human; failures
 * land in COMMS_ERROR/COMMS_DENIED with *err set. */
gboolean comms_join(BrowserTab *tab, const char *onion_id, int virtual_port,
                     const char *passphrase, CommsSession **out, char **err);

/* Host side only: answer an incoming COMMS_HELLO_WAIT session. */
void comms_accept(CommsSession *s);
void comms_deny(CommsSession *s);

/* Send a chat line. Safe to call from the UI thread only. */
gboolean comms_send(CommsSession *s, const char *text);

/* Tears down the socket/listener and, for a host, asks Tor to DEL_ONION. */
void comms_close(CommsSession *s);

/* Registry: every session across every tab, for the multi-chat window. */
GPtrArray *comms_all_sessions(void);     /* CommsSession*, do not free */
guint comms_count_connected(void);
guint comms_count_total(void);

/* Install callbacks once per session (the .inc widget code does this). */
void comms_set_callbacks(CommsSession *s, CommsStateCb on_state, CommsMsgCb on_msg, CommsLogCb on_log, gpointer ud);

#endif
