/* acds_comms.inc - implementation. #include this from the main browser .c,
 * AFTER the TorNode/BrowserTab structs and the static ctl_cmd() helper are
 * defined (ctl_cmd lives around the Tor-engine section of
 * acds_ab_new_browser_v16.c). Needs: <openssl/evp.h> <openssl/rand.h>
 * <openssl/hmac.h> (add these three #includes up top if not already there;
 * EVP/aes_256_gcm is already used by acds_vault.c so openssl is already linked).
 *
 * See acds_comms.h for the one-paragraph protocol summary.
 */
#include "acds_comms.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <glib/gstdio.h>
#include <fcntl.h>
#include <unistd.h>

#define COMMS_VPORT_DEFAULT 9099
#define COMMS_KDF_ITERS 200000

static GPtrArray *g_comms_sessions = NULL;   /* CommsSession* */
static guint g_comms_next_id = 1;

GPtrArray *comms_all_sessions(void) {
    if (!g_comms_sessions) g_comms_sessions = g_ptr_array_new();
    return g_comms_sessions;
}

guint comms_count_total(void) { return comms_all_sessions()->len; }

guint comms_count_connected(void) {
    guint n = 0;
    for (guint i = 0; i < comms_all_sessions()->len; i++) {
        CommsSession *s = g_ptr_array_index(comms_all_sessions(), i);
        if (s->state == COMMS_CONNECTED) n++;
    }
    return n;
}

void comms_set_callbacks(CommsSession *s, CommsStateCb on_state, CommsMsgCb on_msg, CommsLogCb on_log, gpointer ud) {
    s->state_cb = on_state; s->msg_cb = on_msg; s->log_cb = on_log; s->cb_ud = ud;
}

#define COMMS_HANDSHAKE_TIMEOUT 120   /* seconds; onion connects can be slow */

/* Also written to stderr and ~/.local/share/acds-comms.log (mode 0600).
 * Onion addresses are masked there; passphrases and messages are never logged. */
static void comms_log_file(guint id, gboolean host, const char *line) {
    GRegex *re = g_regex_new("[a-z2-7]{16,56}\\.onion|[a-z2-7]{56}", 0, 0, NULL);
    char *safe = g_regex_replace_literal(re, line, -1, 0, "<onion>", 0, NULL);
    GDateTime *now = g_date_time_new_now_local();
    char *ts = g_date_time_format(now, "%F %T");
    char *out = g_strdup_printf("%s comms #%u %s: %s\n", ts, id, host ? "host" : "joiner", safe);
    g_printerr("%s", out);
    char *path = g_build_filename(g_get_user_data_dir(), "acds-comms.log", NULL);
    int fd = g_open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) { if (write(fd, out, strlen(out)) < 0) {} close(fd); }
    g_free(path); g_free(out); g_free(ts); g_date_time_unref(now); g_free(safe); g_regex_unref(re);
}

/* Called from worker threads too, so the UI part is pushed to the main loop. */
typedef struct { CommsSession *s; char *line; } LogIdle;
static gboolean comms_log_idle(gpointer d) {
    LogIdle *l = d;
    if (!l->s->log) l->s->log = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(l->s->log, l->line);
    if (l->s->log_cb) l->s->log_cb(l->s, l->line, l->s->cb_ud);
    g_free(l);
    return G_SOURCE_REMOVE;
}
static void comms_log(CommsSession *s, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char *line = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    comms_log_file(s->id, s->is_host, line);
    LogIdle *l = g_new0(LogIdle, 1);
    l->s = s; l->line = line;
    g_idle_add(comms_log_idle, l);
}

static void comms_set_timeout(GSocketConnection *c, guint secs) {
    g_socket_set_timeout(g_socket_connection_get_socket(c), secs);
}

static GDataInputStream *comms_reader_new(GSocketConnection *c) {
    GDataInputStream *in = g_data_input_stream_new(g_io_stream_get_input_stream(G_IO_STREAM(c)));
    g_data_input_stream_set_newline_type(in, G_DATA_STREAM_NEWLINE_TYPE_LF);
    return in;
}

/* Shut the socket (wakes a blocked reader) and drop the session's references. */
static void comms_drop_conn(CommsSession *s) {
    if (s->conn) g_socket_shutdown(g_socket_connection_get_socket(s->conn), TRUE, TRUE, NULL);
    g_clear_object(&s->in);
    g_clear_object(&s->conn);
}

static void comms_set_state(CommsSession *s, CommsState st) {
    s->state = st;
    if (s->state_cb) s->state_cb(s, s->cb_ud);
}

/* ---------------------------------------------------------------- crypto */

/* key = PBKDF2-HMAC-SHA256(passphrase, salt=onion_id, 200000 iters), 32 bytes.
 * Deliberately NOT sent over the wire; both ends compute it locally from the
 * passphrase the human typed and the onion id they both already have. */
static void comms_derive_key(const char *passphrase, const char *onion_id, guchar out[32]) {
    PKCS5_PBKDF2_HMAC(passphrase, (int) strlen(passphrase),
                       (const unsigned char *) onion_id, (int) strlen(onion_id),
                       COMMS_KDF_ITERS, EVP_sha256(), 32, out);
}

static char *hex_encode(const guchar *buf, gsize len) {
    GString *g = g_string_sized_new(len * 2 + 1);
    for (gsize i = 0; i < len; i++) g_string_append_printf(g, "%02x", buf[i]);
    return g_string_free(g, FALSE);
}

static gboolean hex_decode(const char *hex, guchar *out, gsize outlen) {
    gsize n = strlen(hex);
    if (n != outlen * 2) return FALSE;
    for (gsize i = 0; i < outlen; i++) {
        unsigned int b;
        if (sscanf(hex + 2 * i, "%02x", &b) != 1) return FALSE;
        out[i] = (guchar) b;
    }
    return TRUE;
}

/* HMAC-SHA256(key, "A" nonce_a nonce_b) style mutual proof-of-passphrase */
static char *comms_proof(const guchar key[32], char role, const char *nonce_a, const char *nonce_b) {
    guchar mac[32]; unsigned int mlen = 0;
    GString *msg = g_string_new(NULL);
    g_string_append_c(msg, role);
    g_string_append(msg, nonce_a);
    g_string_append(msg, nonce_b);
    HMAC(EVP_sha256(), key, 32, (const guchar *) msg->str, msg->len, mac, &mlen);
    g_string_free(msg, TRUE);
    return hex_encode(mac, mlen);
}

/* AES-256-GCM, 12-byte random IV prefixed to ciphertext||tag (all hex over the wire). */
static char *comms_encrypt(const guchar key[32], const char *plaintext) {
    guchar iv[12]; RAND_bytes(iv, sizeof iv);
    int len = (int) strlen(plaintext);
    guchar *ct = g_malloc(len);
    guchar tag[16];
    int outl = 0, tmp = 0;
    EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(cx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(cx, NULL, NULL, key, iv);
    EVP_EncryptUpdate(cx, ct, &outl, (const guchar *) plaintext, len);
    tmp = outl;
    EVP_EncryptFinal_ex(cx, ct + tmp, &outl);
    EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(cx);
    GString *packed = g_string_new(NULL);
    char *ivh = hex_encode(iv, 12), *cth = hex_encode(ct, len), *tagh = hex_encode(tag, 16);
    g_string_printf(packed, "%s:%s:%s", ivh, cth, tagh);
    g_free(ivh); g_free(cth); g_free(tagh); g_free(ct);
    return g_string_free(packed, FALSE);
}

static char *comms_decrypt(const guchar key[32], const char *packed) {
    char **parts = g_strsplit(packed, ":", 3);
    if (!parts[0] || !parts[1] || !parts[2]) { g_strfreev(parts); return NULL; }
    guchar iv[12], tag[16];
    gsize ctlen = strlen(parts[1]) / 2;
    guchar *ct = g_malloc(ctlen ? ctlen : 1);
    gboolean ok = hex_decode(parts[0], iv, 12) && hex_decode(parts[2], tag, 16) && hex_decode(parts[1], ct, ctlen);
    char *out = NULL;
    if (ok) {
        guchar *pt = g_malloc(ctlen + 1);
        int outl = 0, pt_len = 0;
        EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
        EVP_DecryptInit_ex(cx, EVP_aes_256_gcm(), NULL, NULL, NULL);
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
        EVP_DecryptInit_ex(cx, NULL, NULL, key, iv);
        EVP_DecryptUpdate(cx, pt, &outl, ct, (int) ctlen);
        pt_len = outl;
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_TAG, 16, tag);
        if (EVP_DecryptFinal_ex(cx, pt + pt_len, &outl) == 1) {
            pt_len += outl;
            pt[pt_len] = 0;
            out = (char *) pt;
        } else {
            g_free(pt);   /* tag mismatch: tampered or wrong key -> reject, do not display */
        }
        EVP_CIPHER_CTX_free(cx);
    }
    g_free(ct);
    g_strfreev(parts);
    return out;
}

/* ------------------------------------------------------- Tor control port */
/* Opens its OWN short-lived authenticated control connection (does not
 * disturb the long-lived poll connection tor_poll_thread keeps). Reuses the
 * same cookie file + AUTHENTICATE + ctl_cmd() the Tor-engine code already
 * uses, so onion creation plays by the same rules as everything else here. */
static gboolean comms_ctl_connect(TorNode *n, GSocketConnection **conn_out, GDataInputStream **in_out,
                                   GOutputStream **out_out, char **err) {
    char *cookie_path = g_build_filename(n->dir, "control_auth_cookie", NULL);
    char *cookie = NULL; gsize len = 0;
    if (!g_file_get_contents(cookie_path, &cookie, &len, NULL) || len != 32) {
        g_free(cookie_path);
        if (err) *err = g_strdup("Tor control cookie not available yet (is this profile's Tor node running?)");
        return FALSE;
    }
    GSocketClient *cl = g_socket_client_new();
    g_socket_client_set_timeout(cl, 4);
    GSocketConnection *conn = g_socket_client_connect_to_host(cl, "127.0.0.1", n->ctrl_port, NULL, NULL);
    g_object_unref(cl);
    g_free(cookie_path);
    if (!conn) { g_free(cookie); if (err) *err = g_strdup("could not reach the Tor control port"); return FALSE; }
    GDataInputStream *in = g_data_input_stream_new(g_io_stream_get_input_stream(G_IO_STREAM(conn)));
    g_data_input_stream_set_newline_type(in, G_DATA_STREAM_NEWLINE_TYPE_CR_LF);
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
    GString *hex = g_string_new("AUTHENTICATE ");
    for (gsize i = 0; i < len; i++) g_string_append_printf(hex, "%02x", (unsigned char) cookie[i]);
    g_free(cookie);
    gboolean ok = ctl_cmd(out, in, hex->str, NULL);
    g_string_free(hex, TRUE);
    if (!ok) {
        g_object_unref(conn);
        if (err) *err = g_strdup("Tor control AUTHENTICATE failed");
        return FALSE;
    }
    *conn_out = conn; *in_out = in; *out_out = out;
    return TRUE;
}

/* ADD_ONION NEW:BEST Flags=DiscardPK Port=<vport>,127.0.0.1:<local_port>
 * Reply line looks like: 250-ServiceID=<56 chars> */
static gboolean comms_add_onion(TorNode *n, int vport, int local_port, char **onion_id_out, char **err) {
    GSocketConnection *conn; GDataInputStream *in; GOutputStream *out;
    if (!comms_ctl_connect(n, &conn, &in, &out, err)) return FALSE;
    GString *body = g_string_new(NULL);
    char *cmd = g_strdup_printf("ADD_ONION NEW:BEST Flags=DiscardPK Port=%d,127.0.0.1:%d", vport, local_port);
    gboolean ok = ctl_cmd(out, in, cmd, body);
    g_free(cmd);
    char *sid = NULL;
    if (ok) {
        char **lines = g_strsplit(body->str, "\n", -1);
        for (int i = 0; lines[i]; i++) {
            char *p = strstr(lines[i], "ServiceID=");
            if (p) { sid = g_strdup(p + strlen("ServiceID=")); g_strchomp(sid); break; }
        }
        g_strfreev(lines);
    }
    g_string_free(body, TRUE);
    g_object_unref(conn);
    if (!sid) { if (err) *err = g_strdup("ADD_ONION did not return a ServiceID"); return FALSE; }
    *onion_id_out = g_strdup_printf("%s.onion", sid);
    g_free(sid);
    return TRUE;
}

static void comms_del_onion(TorNode *n, const char *onion_id) {
    if (!onion_id) return;
    char service[64]; g_strlcpy(service, onion_id, sizeof service);
    char *dot = strstr(service, ".onion"); if (dot) *dot = 0;
    GSocketConnection *conn; GDataInputStream *in; GOutputStream *out; char *err = NULL;
    if (!comms_ctl_connect(n, &conn, &in, &out, &err)) { g_free(err); return; }
    char *cmd = g_strdup_printf("DEL_ONION %s", service);
    ctl_cmd(out, in, cmd, NULL);
    g_free(cmd);
    g_object_unref(conn);
}

/* -------------------------------------------------------------- SOCKS5 */
/* Minimal blocking SOCKS5 CONNECT to an .onion address through a tab's own
 * Tor SOCKS port (same isolation username the tab already uses, so this
 * rides the tab's existing circuit policy, not a new unisolated one). */
static GSocketConnection *comms_socks_connect(int socks_port, const char *user, const char *host, int port, char **err) {
    GSocketClient *cl = g_socket_client_new();
    g_socket_client_set_timeout(cl, COMMS_HANDSHAKE_TIMEOUT);
    GSocketConnection *conn = g_socket_client_connect_to_host(cl, "127.0.0.1", socks_port, NULL, NULL);
    g_object_unref(cl);
    if (!conn) { if (err) *err = g_strdup("could not reach this tab's Tor SOCKS port"); return NULL; }
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
    GInputStream *in = g_io_stream_get_input_stream(G_IO_STREAM(conn));
    gsize ulen = user ? strlen(user) : 0;
    /* greeting: version 5, 1 method, username/password (Tor needs *some* auth
     * byte for IsolateSOCKSAuth to key the circuit on) */
    guchar greet[3] = {0x05, 0x01, 0x02};
    if (!g_output_stream_write_all(out, greet, 3, NULL, NULL, NULL)) goto fail;
    guchar resp[2];
    if (!g_input_stream_read_all(in, resp, 2, NULL, NULL, NULL) || resp[1] != 0x02) goto fail;
    GByteArray *auth = g_byte_array_new();
    guchar v = 0x01; g_byte_array_append(auth, &v, 1);
    guchar ul = (guchar) ulen; g_byte_array_append(auth, &ul, 1);
    if (ulen) g_byte_array_append(auth, (const guchar *) user, (guint) ulen);
    guchar pl = 1; g_byte_array_append(auth, &pl, 1);
    guchar pw = 'x'; g_byte_array_append(auth, &pw, 1);
    gboolean sent = g_output_stream_write_all(out, auth->data, auth->len, NULL, NULL, NULL);
    g_byte_array_free(auth, TRUE);
    if (!sent) goto fail;
    if (!g_input_stream_read_all(in, resp, 2, NULL, NULL, NULL) || resp[1] != 0x00) goto fail;
    /* CONNECT request, address type 3 = domain name (the .onion host) */
    GByteArray *req = g_byte_array_new();
    guchar hdr[4] = {0x05, 0x01, 0x00, 0x03};
    g_byte_array_append(req, hdr, 4);
    guchar hl = (guchar) strlen(host); g_byte_array_append(req, &hl, 1);
    g_byte_array_append(req, (const guchar *) host, hl);
    guchar portb[2] = {(guchar) (port >> 8), (guchar) (port & 0xff)};
    g_byte_array_append(req, portb, 2);
    sent = g_output_stream_write_all(out, req->data, req->len, NULL, NULL, NULL);
    g_byte_array_free(req, TRUE);
    if (!sent) goto fail;
    guchar creply[4];
    if (!g_input_stream_read_all(in, creply, 4, NULL, NULL, NULL) || creply[1] != 0x00) goto fail;
    /* skip the bound address that follows (we don't use it) */
    gsize skip = (creply[3] == 0x01) ? 4 : (creply[3] == 0x04) ? 16 : 0;
    if (creply[3] == 0x03) { guchar l; g_input_stream_read_all(in, &l, 1, NULL, NULL, NULL); skip = l; }
    if (skip) { guchar *junk = g_malloc(skip); g_input_stream_read_all(in, junk, skip, NULL, NULL, NULL); g_free(junk); }
    guchar junk2[2]; g_input_stream_read_all(in, junk2, 2, NULL, NULL, NULL); /* bound port */
    return conn;
fail:
    if (err) *err = g_strdup("SOCKS5 handshake to the onion failed (peer offline, wrong address, or link too slow)");
    g_object_unref(conn);
    return NULL;
}

/* ------------------------------------------------------- line protocol */
/* Every frame is one line of JSON terminated by \n. Kept hand-rolled (no
 * json-glib dependency here) since the shapes are tiny and fixed:
 *   {"t":"hello","n":"<hex nonce>"}
 *   {"t":"challenge","n":"<hex nonce>"}
 *   {"t":"auth","p":"<hex hmac>"}
 *   {"t":"accept"} | {"t":"deny","why":"..."}
 *   {"t":"msg","c":"<iv:ct:tag hex>"}
 *   {"t":"bye"}
 */
static gboolean comms_write_line(GOutputStream *out, const char *line) {
    char *full = g_strdup_printf("%s\n", line);
    gboolean ok = g_output_stream_write_all(out, full, strlen(full), NULL, NULL, NULL);
    g_free(full);
    return ok;
}

static char *comms_read_line(GDataInputStream *in) {
    gsize len = 0; GError *e = NULL;
    char *line = g_data_input_stream_read_line(in, &len, NULL, &e);
    if (e) g_error_free(e);
    return line;   /* NULL on EOF/timeout; caller's job to notice */
}

static char *json_get(const char *json, const char *key) {
    char *needle = g_strdup_printf("\"%s\":\"", key);
    char *p = strstr(json, needle);
    g_free(needle);
    if (!p) return NULL;
    p += strlen(key) + 4;
    char *end = strchr(p, '"');
    if (!end) return NULL;
    return g_strndup(p, end - p);
}

static gboolean json_has(const char *json, const char *tval) {
    char *needle = g_strdup_printf("\"t\":\"%s\"", tval);
    gboolean r = strstr(json, needle) != NULL;
    g_free(needle);
    return r;
}

/* -------------------------------------------------- per-connection pump */
/* One GThread per live session, blocking reads, posting results back to the
 * GTK main loop via g_idle_add (same shape as the Tor poll thread elsewhere
 * in this file) so none of this touches GTK off the main thread. */

typedef struct { CommsSession *s; char *text; gboolean from_me; } MsgIdle;
static gboolean comms_msg_idle(gpointer d) {
    MsgIdle *m = d;
    if (m->s->msg_cb) m->s->msg_cb(m->s, m->from_me, m->text, m->s->cb_ud);
    g_free(m->text); g_free(m);
    return G_SOURCE_REMOVE;
}
static void comms_post_msg(CommsSession *s, gboolean from_me, const char *text) {
    MsgIdle *m = g_new0(MsgIdle, 1);
    m->s = s; m->text = g_strdup(text); m->from_me = from_me;
    g_idle_add(comms_msg_idle, m);
}

typedef struct { CommsSession *s; CommsState st; } StateIdle;
static gboolean comms_state_idle(gpointer d) {
    StateIdle *si = d;
    comms_set_state(si->s, si->st);
    g_free(si);
    return G_SOURCE_REMOVE;
}
static void comms_post_state(CommsSession *s, CommsState st) {
    StateIdle *si = g_new0(StateIdle, 1);
    si->s = s; si->st = st;
    g_idle_add(comms_state_idle, si);
}

/* The pump holds its own references, so closing from the UI cannot free them under it. */
typedef struct { CommsSession *s; GDataInputStream *in; GSocketConnection *conn; } PumpJob;
static gpointer comms_pump_thread(gpointer data) {
    PumpJob *p = data;
    CommsSession *s = p->s;
    GDataInputStream *in = p->in;
    for (;;) {
        char *line = comms_read_line(in);
        if (!line) { comms_log(s, "connection closed"); comms_post_state(s, COMMS_CLOSED); break; }
        if (json_has(line, "msg")) {
            char *c = json_get(line, "c");
            if (c && s->have_key) {
                char *pt = comms_decrypt(s->key, c);
                if (pt) { comms_post_msg(s, FALSE, pt); g_free(pt); }
            }
            g_free(c);
        } else if (json_has(line, "bye")) {
            g_free(line);
            comms_log(s, "the other side ended the chat");
            comms_post_state(s, COMMS_CLOSED);
            break;
        }
        g_free(line);
    }
    g_object_unref(p->in);
    g_object_unref(p->conn);
    g_free(p);
    return NULL;
}

static void comms_start_pump(CommsSession *s) {
    PumpJob *p = g_new0(PumpJob, 1);
    p->s = s; p->in = g_object_ref(s->in); p->conn = g_object_ref(s->conn);
    g_thread_unref(g_thread_new("comms-pump", comms_pump_thread, p));
}

/* -------------------------------------------------------------- host side */
/* Runs on a worker thread: accept one connection, run the challenge, then
 * either wait for the human (posts COMMS_HELLO_WAIT) or, if they already
 * denied/closed before anyone knocked, just drops it. */
typedef struct { CommsSession *s; GSocketConnection *conn; GDataInputStream *in; } AcceptJob;

/* Main thread: attach a proven peer to the session. One peer per onion. */
static gboolean comms_adopt_idle(gpointer d) {
    AcceptJob *job = d;
    CommsSession *s = job->s;
    gboolean avail = s->listener && (s->state == COMMS_LISTENING || s->state == COMMS_DENIED || s->state == COMMS_CLOSED);
    if (avail) {
        comms_drop_conn(s);
        s->conn = job->conn;
        s->in = job->in;
        s->have_key = TRUE;
        comms_log(s, "passphrase proof matched; waiting for you to Accept or Deny");
        comms_set_state(s, COMMS_HELLO_WAIT);
    } else {
        comms_log(s, "turned away a second peer: this chat is already taken (Start another for them)");
        g_object_unref(job->in);
        g_object_unref(job->conn);
    }
    g_free(job);
    return G_SOURCE_REMOVE;
}

static gpointer comms_host_handshake_thread(gpointer data) {
    AcceptJob *job = data;
    CommsSession *s = job->s;
    comms_set_timeout(job->conn, COMMS_HANDSHAKE_TIMEOUT);
    GDataInputStream *in = comms_reader_new(job->conn);
    comms_log(s, "incoming connection, checking passphrase");
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(job->conn));

    char *hello = comms_read_line(in);
    if (!hello || !json_has(hello, "hello")) { g_free(hello); g_object_unref(in); g_object_unref(job->conn); g_free(job); return NULL; }
    char *client_nonce = json_get(hello, "n");
    g_free(hello);

    guchar sn[16]; RAND_bytes(sn, sizeof sn);
    char *server_nonce = hex_encode(sn, sizeof sn);
    char *chal = g_strdup_printf("{\"t\":\"challenge\",\"n\":\"%s\"}", server_nonce);
    comms_write_line(out, chal);
    g_free(chal);

    char *authline = comms_read_line(in);
    gboolean ok = FALSE;
    if (authline && json_has(authline, "auth") && client_nonce) {
        char *proof = json_get(authline, "p");
        char *expect = comms_proof(s->key, 'C', client_nonce, server_nonce);
        ok = proof && g_strcmp0(proof, expect) == 0;
        g_free(proof); g_free(expect);
    }
    g_free(authline);

    if (!ok) {
        comms_write_line(out, "{\"t\":\"deny\",\"why\":\"passphrase did not match\"}");
        comms_log(s, "rejected an incoming connection: passphrase proof did not match");
        g_free(client_nonce); g_free(server_nonce);
        g_object_unref(in); g_object_unref(job->conn); g_free(job);
        return NULL;
    }
    /* Prove ourselves back so the joiner also knows we hold the passphrase. */
    char *our_proof = comms_proof(s->key, 'S', client_nonce, server_nonce);
    char *okline = g_strdup_printf("{\"t\":\"ok\",\"p\":\"%s\"}", our_proof);
    comms_write_line(out, okline);
    g_free(okline); g_free(our_proof); g_free(client_nonce); g_free(server_nonce);

    comms_set_timeout(job->conn, 0);   /* no time limit while the human decides or between messages */
    job->in = in;
    g_idle_add(comms_adopt_idle, job);
    /* The chat thread starts once the human clicks Accept (comms_accept). */
    return NULL;
}

static void comms_accept_cb(GObject *src, GAsyncResult *res, gpointer ud) {
    CommsSession *s = ud;
    GError *e = NULL;
    GSocketConnection *conn = g_socket_listener_accept_finish(G_SOCKET_LISTENER(src), res, NULL, &e);
    if (!conn) {
        if (e) { comms_log(s, "accept error: %s", e->message); g_error_free(e); }
        return;
    }
    AcceptJob *job = g_new0(AcceptJob, 1);
    job->s = s; job->conn = conn;
    GThread *th = g_thread_new("comms-handshake", comms_host_handshake_thread, job);
    g_thread_unref(th);
    /* keep listening for further knocks on the same onion (host can run more
     * than one guest requesting the same address, each gets its own proof) */
    g_socket_listener_accept_async(s->listener, s->cancel, comms_accept_cb, s);
}

gboolean comms_host_start(BrowserTab *tab, const char *passphrase, CommsSession **out, char **err) {
    if (!tab->node) { if (err) *err = g_strdup("this tab is not a Tor tab"); return FALSE; }
    GSocketListener *listener = g_socket_listener_new();
    GError *e = NULL;
    GInetAddress *addr = g_inet_address_new_from_string("127.0.0.1");
    GSocketAddress *sa = g_inet_socket_address_new(addr, 0);
    g_object_unref(addr);
    if (!g_socket_listener_add_address(listener, sa, G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_TCP, NULL,
                                        &sa, &e)) {
        if (err) *err = g_strdup(e ? e->message : "could not open a local listener");
        if (e) g_error_free(e);
        g_object_unref(listener);
        return FALSE;
    }
    int local_port = g_inet_socket_address_get_port(G_INET_SOCKET_ADDRESS(sa));
    g_object_unref(sa);

    char *onion_id = NULL, *aerr = NULL;
    if (!comms_add_onion(tab->node, COMMS_VPORT_DEFAULT, local_port, &onion_id, &aerr)) {
        g_object_unref(listener);
        if (err) *err = aerr ? aerr : g_strdup("ADD_ONION failed");
        return FALSE;
    }

    CommsSession *s = g_new0(CommsSession, 1);
    s->id = g_comms_next_id++;
    s->tab = tab;
    s->is_host = TRUE;
    s->onion_id = onion_id;
    s->virtual_port = COMMS_VPORT_DEFAULT;
    s->local_port = local_port;
    s->nickname = g_strndup(onion_id, 10);
    s->listener = listener;
    s->cancel = g_cancellable_new();
    comms_derive_key(passphrase, onion_id, s->key);
    s->have_key = FALSE;   /* only set TRUE once a connecting peer proves they share it */
    guchar phash[32]; EVP_Digest(passphrase, strlen(passphrase), phash, NULL, EVP_sha256(), NULL);
    s->passphrase_hash_hex = hex_encode(phash, 32);
    comms_set_state(s, COMMS_LISTENING);
    comms_log(s, "onion service up: %s (local port %d) — copy the address and the passphrase to your contact", onion_id, local_port);

    g_ptr_array_add(comms_all_sessions(), s);
    g_socket_listener_accept_async(listener, s->cancel, comms_accept_cb, s);
    *out = s;
    return TRUE;
}

void comms_accept(CommsSession *s) {
    if (s->state != COMMS_HELLO_WAIT || !s->conn) return;
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(s->conn));
    if (!comms_write_line(out, "{\"t\":\"accept\"}")) {
        comms_log(s, "could not send the accept: the peer is gone");
        comms_drop_conn(s);
        comms_set_state(s, COMMS_CLOSED);
        return;
    }
    comms_log(s, "accepted — chat is live");
    comms_start_pump(s);
    comms_set_state(s, COMMS_CONNECTED);
}

void comms_deny(CommsSession *s) {
    /* Quiet drop: no "deny" message is sent back, nothing about the knock is
     * written anywhere except this one local, non-identifying line - the
     * socket is simply closed. The joiner's side (comms_join_thread) already
     * treats "no verdict line before the connection closes" the same way it
     * treats an explicit deny, so the other end still learns it was refused
     * without us having sent anything to prove who refused or why. */
    if (s->state != COMMS_HELLO_WAIT || !s->conn) return;
    comms_drop_conn(s);
    comms_set_state(s, COMMS_DENIED);
    comms_log(s, "declined an incoming request");
}

/* -------------------------------------------------------------- join side */
typedef struct { BrowserTab *tab; char *onion_id; int vport; char *passphrase; CommsSession *s; char *err; } JoinJob;

static gpointer comms_join_thread(gpointer data) {
    JoinJob *j = data;
    CommsSession *s = j->s;
    const char *user = s->tab->socks_user ? s->tab->socks_user : "acds-comms";
    char *err = NULL;
    comms_log(s, "dialing the onion through Tor (can take a minute or two)");
    GSocketConnection *conn = comms_socks_connect(s->tab->node->socks_port, user, j->onion_id, j->vport, &err);
    if (!conn) {
        comms_log(s, "%s", err ? err : "connection failed");
        g_free(err);
        comms_post_state(s, COMMS_ERROR);
        return NULL;
    }
    comms_log(s, "reached the onion, starting handshake");
    GDataInputStream *in = comms_reader_new(conn);
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));

    guchar cn[16]; RAND_bytes(cn, sizeof cn);
    char *client_nonce = hex_encode(cn, sizeof cn);
    char *hello = g_strdup_printf("{\"t\":\"hello\",\"n\":\"%s\"}", client_nonce);
    comms_write_line(out, hello);
    g_free(hello);

    char *chal = comms_read_line(in);
    if (!chal || !json_has(chal, "challenge")) {
        comms_log(s, "no response from the onion (peer offline, or still bootstrapping Tor)");
        g_free(chal); g_free(client_nonce);
        g_object_unref(in); g_object_unref(conn);
        comms_post_state(s, COMMS_ERROR);
        return NULL;
    }
    char *server_nonce = json_get(chal, "n");
    g_free(chal);
    char *proof = comms_proof(s->key, 'C', client_nonce, server_nonce);
    char *authline = g_strdup_printf("{\"t\":\"auth\",\"p\":\"%s\"}", proof);
    comms_write_line(out, authline);
    g_free(authline); g_free(proof);

    char *resp = comms_read_line(in);
    gboolean proven = FALSE;
    if (resp && json_has(resp, "ok")) {
        char *their_proof = json_get(resp, "p");
        char *expect = comms_proof(s->key, 'S', client_nonce, server_nonce);
        proven = their_proof && g_strcmp0(their_proof, expect) == 0;
        g_free(their_proof); g_free(expect);
    }
    g_free(resp); g_free(client_nonce); g_free(server_nonce);

    if (!proven) {
        comms_log(s, "the remote side could not prove it holds the same passphrase — stopped here, nothing sent");
        g_object_unref(in); g_object_unref(conn);
        comms_post_state(s, COMMS_ERROR);
        return NULL;
    }

    comms_set_timeout(conn, 0);   /* the host's human may take a while */
    s->conn = conn;
    s->in = in;
    s->have_key = TRUE;
    comms_log(s, "passphrase confirmed both ways; waiting for the host to accept");
    /* the host now either sends {"t":"accept"} or {"t":"deny",...} */
    char *verdict = comms_read_line(in);
    if (verdict && json_has(verdict, "accept")) {
        g_free(verdict);
        comms_log(s, "host accepted — chat is live");
        comms_post_state(s, COMMS_CONNECTED);
        comms_start_pump(s);
    } else {
        comms_log(s, "not accepted (the host declined, or the connection dropped)");
        g_free(verdict);
        comms_drop_conn(s);
        comms_post_state(s, COMMS_DENIED);
    }
    return NULL;
}

gboolean comms_join(BrowserTab *tab, const char *onion_id, int virtual_port,
                     const char *passphrase, CommsSession **out, char **err) {
    if (!tab->node) { if (err) *err = g_strdup("this tab is not a Tor tab"); return FALSE; }
    CommsSession *s = g_new0(CommsSession, 1);
    s->id = g_comms_next_id++;
    s->tab = tab;
    s->is_host = FALSE;
    s->onion_id = g_strdup(onion_id);
    s->virtual_port = virtual_port > 0 ? virtual_port : COMMS_VPORT_DEFAULT;
    s->nickname = g_strndup(onion_id, 10);
    s->cancel = g_cancellable_new();
    comms_derive_key(passphrase, onion_id, s->key);
    comms_set_state(s, COMMS_CONNECTING);
    g_ptr_array_add(comms_all_sessions(), s);

    JoinJob *j = g_new0(JoinJob, 1);
    j->tab = tab; j->onion_id = s->onion_id; j->vport = s->virtual_port; j->passphrase = g_strdup(passphrase); j->s = s;
    GThread *th = g_thread_new("comms-join", comms_join_thread, j);
    g_thread_unref(th);
    *out = s;
    return TRUE;
}

/* ------------------------------------------------------------------ send */
gboolean comms_send(CommsSession *s, const char *text) {
    if (s->state != COMMS_CONNECTED || !s->conn || !s->have_key) return FALSE;
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(s->conn));
    char *ct = comms_encrypt(s->key, text);
    char *line = g_strdup_printf("{\"t\":\"msg\",\"c\":\"%s\"}", ct);
    gboolean ok = comms_write_line(out, line);
    g_free(line); g_free(ct);
    if (ok) comms_post_msg(s, TRUE, text);
    return ok;
}

void comms_close(CommsSession *s) {
    if (s->conn) {
        GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(s->conn));
        comms_write_line(out, "{\"t\":\"bye\"}");
        comms_drop_conn(s);
    }
    if (s->cancel) g_cancellable_cancel(s->cancel);
    if (s->listener) { g_object_unref(s->listener); s->listener = NULL; }
    if (s->is_host && s->onion_id && s->tab && s->tab->node) comms_del_onion(s->tab->node, s->onion_id);
    comms_set_state(s, COMMS_CLOSED);
}
