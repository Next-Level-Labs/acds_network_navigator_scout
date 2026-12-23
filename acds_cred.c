/* acds_cred.c - see acds_cred.h */
#define _GNU_SOURCE
#include "acds_cred.h"
#include "acds_vault.h"
#include <json-glib/json-glib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

static guint32 g_log2n = 15;
void cred_set_kdf_cost(guint32 l) { if (l >= 8 && l <= 22) g_log2n = l; }

struct CredStore {
    char *path;
    gboolean unlocked;
    guint8 key[32], salt[16];
    guint32 N, r, p;
    GPtrArray *entries;
    int fails; gint64 lock_until_us, last_touch_us;
};

static const char MAGIC[8] = { 'A','C','D','S','L','G','N','1' };
#define HDR 36

static void entry_wipe(gpointer p) {
    CredEntry *e = p; if (!e) return;
    char *f[] = { e->id, e->site, e->label, e->username, e->password, e->notes, e->login_url };
    for (guint i = 0; i < G_N_ELEMENTS(f); i++) if (f[i]) { OPENSSL_cleanse(f[i], strlen(f[i])); g_free(f[i]); }
    g_free(e);
}
CredStore *cred_new(const char *path) {
    CredStore *s = g_new0(CredStore, 1);
    s->path = g_strdup(path);
    s->entries = g_ptr_array_new_with_free_func(entry_wipe);
    return s;
}
void cred_free(CredStore *s) { if (!s) return; cred_lock(s); g_ptr_array_free(s->entries, TRUE); g_free(s->path); g_free(s); }
gboolean cred_exists(CredStore *s) { return g_file_test(s->path, G_FILE_TEST_IS_REGULAR); }
gboolean cred_unlocked(CredStore *s) { return s->unlocked; }
void cred_touch(CredStore *s) { s->last_touch_us = g_get_monotonic_time(); }
gboolean cred_idle_expired(CredStore *s, int idle) { return s->unlocked && idle > 0 && g_get_monotonic_time() - s->last_touch_us > (gint64)idle * G_USEC_PER_SEC; }

void cred_lock(CredStore *s) {
    g_ptr_array_set_size(s->entries, 0);        /* free func wipes every string */
    OPENSSL_cleanse(s->key, sizeof s->key);
    munlock(s->key, sizeof s->key);
    s->unlocked = FALSE;
}

static gboolean derive(CredStore *s, const char *pass) {
    mlock(s->key, sizeof s->key);                /* best effort: keep the key out of swap */
    return EVP_PBE_scrypt(pass, strlen(pass), s->salt, sizeof s->salt, s->N, s->r, s->p, 256u * 1024 * 1024, s->key, sizeof s->key) == 1;
}

static char *new_id(void) { guint8 r[8]; RAND_bytes(r, 8); return g_strdup_printf("%02x%02x%02x%02x%02x%02x%02x%02x", r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]); }

static char *entries_to_json(CredStore *s, gsize *len) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b); json_builder_set_member_name(b, "v"); json_builder_add_int_value(b, 1);
    json_builder_set_member_name(b, "entries"); json_builder_begin_array(b);
    for (guint i = 0; i < s->entries->len; i++) {
        CredEntry *e = s->entries->pdata[i];
        json_builder_begin_object(b);
#define S(k, v) json_builder_set_member_name(b, k); json_builder_add_string_value(b, (v) ? (v) : "")
        S("id", e->id); S("site", e->site); S("label", e->label); S("user", e->username); S("pass", e->password); S("notes", e->notes); S("url", e->login_url);
#undef S
        json_builder_set_member_name(b, "created"); json_builder_add_int_value(b, e->created);
        json_builder_set_member_name(b, "modified"); json_builder_add_int_value(b, e->modified);
        json_builder_set_member_name(b, "used"); json_builder_add_int_value(b, e->last_used);
        json_builder_set_member_name(b, "manual"); json_builder_add_boolean_value(b, e->no_autofill);
        json_builder_end_object(b);
    }
    json_builder_end_array(b); json_builder_end_object(b);
    JsonGenerator *g = json_generator_new();
    JsonNode *root = json_builder_get_root(b);
    json_generator_set_root(g, root);
    char *out = json_generator_to_data(g, len);
    json_node_unref(root); g_object_unref(g); g_object_unref(b);
    return out;
}

static gboolean save(CredStore *s, GError **err) {
    gsize jl; char *js = entries_to_json(s, &jl);
    AvEntry e = { (char *)"logins.json", (guint8 *)js, jl };
    guint8 hdr[HDR];
    memcpy(hdr, MAGIC, 8);
    guint32 v[3] = { s->N, s->r, s->p };
    for (int i = 0; i < 3; i++) { hdr[8 + 4 * i] = v[i] >> 24; hdr[9 + 4 * i] = v[i] >> 16; hdr[10 + 4 * i] = v[i] >> 8; hdr[11 + 4 * i] = v[i]; }
    memcpy(hdr + 20, s->salt, 16);
    char *dir = g_path_get_dirname(s->path); g_mkdir_with_parents(dir, 0700); chmod(dir, 0700); g_free(dir);
    if (g_file_test(s->path, G_FILE_TEST_EXISTS)) {            /* keep one previous generation */
        char *bak = g_strdup_printf("%s.bak", s->path);
        gchar *old; gsize ol;
        if (g_file_get_contents(s->path, &old, &ol, NULL)) {
            int fd = open(bak, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) { if (write(fd, old, ol) < 0) { } close(fd); }
            g_free(old);
        }
        g_free(bak);
    }
    gboolean ok = av_vault_write_ex(s->path, s->key, &e, 1, hdr, HDR, err);
    OPENSSL_cleanse(js, jl); g_free(js);
    return ok;
}

static gboolean load_entries(CredStore *s, GPtrArray *a, GError **err) {
    for (guint i = 0; i < a->len; i++) {
        AvEntry *e = a->pdata[i];
        if (strcmp(e->name, "logins.json")) continue;
        JsonParser *p = json_parser_new();
        if (!json_parser_load_from_data(p, (char *)e->data, e->len, NULL)) { g_object_unref(p); break; }
        JsonObject *root = json_node_get_object(json_parser_get_root(p));
        JsonArray *arr = root && json_object_has_member(root, "entries") ? json_object_get_array_member(root, "entries") : NULL;
        for (guint k = 0; arr && k < json_array_get_length(arr); k++) {
            JsonObject *o = json_array_get_object_element(arr, k);
            CredEntry *c = g_new0(CredEntry, 1);
#define G(f, k) c->f = g_strdup(json_object_has_member(o, k) ? json_object_get_string_member(o, k) : "")
            G(id, "id"); G(site, "site"); G(label, "label"); G(username, "user"); G(password, "pass"); G(notes, "notes"); G(login_url, "url");
#undef G
            c->created = json_object_has_member(o, "created") ? json_object_get_int_member(o, "created") : 0;
            c->modified = json_object_has_member(o, "modified") ? json_object_get_int_member(o, "modified") : 0;
            c->last_used = json_object_has_member(o, "used") ? json_object_get_int_member(o, "used") : 0;
            c->no_autofill = json_object_has_member(o, "manual") && json_object_get_boolean_member(o, "manual");
            g_ptr_array_add(s->entries, c);
        }
        g_object_unref(p);
        return TRUE;
    }
    g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "login vault has no data");
    return FALSE;
}

const char *cred_strength(const char *p) {
    size_t n = strlen(p);
    if (n < 10) return "too short";
    int lo = 0, up = 0, dg = 0, sy = 0, sp = 0;
    for (const char *c = p; *c; c++) { if (g_ascii_islower(*c)) lo = 1; else if (g_ascii_isupper(*c)) up = 1; else if (g_ascii_isdigit(*c)) dg = 1; else if (*c == ' ') sp = 1; else sy = 1; }
    int classes = lo + up + dg + sy;
    double bits = n * log2(lo * 26 + up * 26 + dg * 10 + (sy + sp) * 20 + 1);
    char *l = g_ascii_strdown(p, -1);
    gboolean common = strstr(l, "password") || strstr(l, "123456") || strstr(l, "qwerty") || strstr(l, "letmein");
    g_free(l);
    if (common) return "weak";
    if ((n >= 20 && (sp || classes >= 2)) || (n >= 14 && classes >= 3) || bits >= 80) return "strong";
    if (classes >= 2 && bits >= 50) return "fair";
    return "weak";
}

gboolean cred_create(CredStore *s, const char *pass, GError **err) {
    if (cred_exists(s)) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_EXISTS, "a login vault already exists"); return FALSE; }
    if (strlen(pass) < 10) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "passphrase must be at least 10 characters (a few random words work well)"); return FALSE; }
    s->N = 1u << g_log2n; s->r = 8; s->p = 1;
    RAND_bytes(s->salt, 16);
    if (!derive(s, pass)) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "key derivation failed"); return FALSE; }
    g_ptr_array_set_size(s->entries, 0);
    if (!save(s, err)) { OPENSSL_cleanse(s->key, 32); return FALSE; }
    s->unlocked = TRUE; s->fails = 0; cred_touch(s);
    return TRUE;
}

int cred_lockout_seconds(CredStore *s) {
    gint64 left = s->lock_until_us - g_get_monotonic_time();
    return left > 0 ? (int)((left + G_USEC_PER_SEC - 1) / G_USEC_PER_SEC) : 0;
}

gboolean cred_unlock(CredStore *s, const char *pass, GError **err) {
    if (s->unlocked) return TRUE;
    int w = cred_lockout_seconds(s);
    if (w > 0) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_BUSY, "too many wrong attempts: wait %d s", w); return FALSE; }
    gchar *f = NULL; gsize fl = 0;
    if (!g_file_get_contents(s->path, &f, &fl, err)) return FALSE;
    if (fl < HDR + 44 || memcmp(f, MAGIC, 8) != 0) { g_free(f); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "not an ACDS login vault"); return FALSE; }
    guint32 v[3]; for (int i = 0; i < 3; i++) { const guint8 *q = (guint8 *)f + 8 + 4 * i; v[i] = (q[0] << 24) | (q[1] << 16) | (q[2] << 8) | q[3]; }
    if (v[0] < 256 || v[0] > (1u << 22) || v[1] < 1 || v[1] > 32 || v[2] < 1 || v[2] > 16) { g_free(f); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "unsupported key parameters"); return FALSE; }
    s->N = v[0]; s->r = v[1]; s->p = v[2]; memcpy(s->salt, f + 20, 16);
    g_free(f);
    if (!derive(s, pass)) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "key derivation failed (not enough memory?)"); return FALSE; }
    GPtrArray *a = av_vault_read_ex(s->path, s->key, HDR, err);
    if (!a) {
        OPENSSL_cleanse(s->key, 32);
        s->fails++;
        if (s->fails >= 3) s->lock_until_us = g_get_monotonic_time() + (gint64)MIN(1 << (s->fails - 2), 60) * G_USEC_PER_SEC;
        if (err && *err && (*err)->code == G_IO_ERROR_PERMISSION_DENIED) { g_clear_error(err); g_set_error(err, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "wrong passphrase (or the file was altered)"); }
        return FALSE;
    }
    g_ptr_array_set_size(s->entries, 0);
    gboolean ok = load_entries(s, a, err);
    g_ptr_array_free(a, TRUE);
    if (!ok) { OPENSSL_cleanse(s->key, 32); return FALSE; }
    s->unlocked = TRUE; s->fails = 0; cred_touch(s);
    return TRUE;
}

gboolean cred_change_passphrase(CredStore *s, const char *old_pass, const char *new_pass, GError **err) {
    if (!s->unlocked) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "vault is locked"); return FALSE; }
    if (strlen(new_pass) < 10) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "new passphrase must be at least 10 characters"); return FALSE; }
    guint8 chk[32];
    if (EVP_PBE_scrypt(old_pass, strlen(old_pass), s->salt, 16, s->N, s->r, s->p, 256u * 1024 * 1024, chk, 32) != 1 || CRYPTO_memcmp(chk, s->key, 32) != 0) {
        OPENSSL_cleanse(chk, 32); g_set_error(err, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "current passphrase is wrong"); return FALSE;
    }
    OPENSSL_cleanse(chk, 32);
    guint8 oldkey[32], oldsalt[16]; memcpy(oldkey, s->key, 32); memcpy(oldsalt, s->salt, 16);
    guint32 oN = s->N; s->N = 1u << g_log2n;
    RAND_bytes(s->salt, 16);
    gboolean ok = derive(s, new_pass) && save(s, err);
    if (!ok) { memcpy(s->key, oldkey, 32); memcpy(s->salt, oldsalt, 16); s->N = oN; if (err && !*err) g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "could not re-encrypt"); }
    OPENSSL_cleanse(oldkey, 32);
    return ok;
}

GPtrArray *cred_list(CredStore *s) { return s->unlocked ? s->entries : NULL; }
CredEntry *cred_find(CredStore *s, const char *id) {
    if (!s->unlocked) return NULL;
    for (guint i = 0; i < s->entries->len; i++) { CredEntry *e = s->entries->pdata[i]; if (!strcmp(e->id, id)) return e; }
    return NULL;
}

static char *norm_host(const char *h) {
    if (!h) return NULL;
    char *l = g_ascii_strdown(h, -1);
    size_t n = strlen(l);
    while (n && l[n - 1] == '.') l[--n] = 0;
    char *st = l; while (*st == ' ') st++;
    char *r = g_strdup(st); g_free(l);
    return r;
}
static gboolean is_local(const char *h) { return !strcmp(h, "localhost") || !strcmp(h, "127.0.0.1") || !strcmp(h, "::1") || !strcmp(h, "[::1]"); }

gboolean cred_host_matches(const char *site, const char *page_host) {
    char *s = norm_host(site), *h = norm_host(page_host);
    gboolean ok = FALSE;
    if (s && h && *s && *h) {
        for (const char *c = h; *c; c++) if ((guchar)*c > 0x7e || *c == ' ') { g_free(s); g_free(h); return FALSE; }   /* raw IDN / junk never matches */
        if (!strcmp(s, h)) ok = TRUE;
        else {
            size_t sl = strlen(s), hl = strlen(h);
            if (hl > sl + 1 && h[hl - sl - 1] == '.' && !strcmp(h + hl - sl, s) && !g_hostname_is_ip_address(h)) ok = TRUE;   /* real subdomain only */
        }
        if (g_str_has_prefix(h, "xn--") || strstr(h, ".xn--")) ok = ok && !strcmp(s, h);   /* punycode lookalikes: exact only */
    }
    g_free(s); g_free(h);
    return ok;
}

GPtrArray *cred_match(CredStore *s, const char *page_url, gboolean *blocked_insecure) {
    GPtrArray *out = g_ptr_array_new();
    if (blocked_insecure) *blocked_insecure = FALSE;
    if (!s->unlocked || !page_url) return out;
    GUri *u = g_uri_parse(page_url, G_URI_FLAGS_NONE, NULL);
    if (!u) return out;
    const char *scheme = g_uri_get_scheme(u), *host = g_uri_get_host(u);
    char *h = norm_host(host);
    gboolean https = scheme && !strcmp(scheme, "https");
    gboolean http_local = scheme && !strcmp(scheme, "http") && h && is_local(h);
    if (h && (https || http_local)) {
        for (guint i = 0; i < s->entries->len; i++) { CredEntry *e = s->entries->pdata[i]; if (cred_host_matches(e->site, h)) g_ptr_array_add(out, e); }
    } else if (h && scheme && !strcmp(scheme, "http")) {
        if (blocked_insecure) for (guint i = 0; i < s->entries->len; i++) if (cred_host_matches(((CredEntry *)s->entries->pdata[i])->site, h)) *blocked_insecure = TRUE;
    }
    g_free(h); g_uri_unref(u);
    return out;
}

static void set_str(char **dst, const char *v) { if (!v) return; if (*dst) { OPENSSL_cleanse(*dst, strlen(*dst)); g_free(*dst); } *dst = g_strdup(v); }

CredEntry *cred_add(CredStore *s, const char *site, const char *label, const char *user, const char *pass, const char *url, const char *notes, GError **err) {
    if (!s->unlocked) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "vault is locked"); return NULL; }
    char *h = norm_host(site);
    if (!h || !*h || strchr(h, '/') || strchr(h, ' ')) { g_free(h); g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "site must be a host name such as example.com"); return NULL; }
    CredEntry *e = g_new0(CredEntry, 1);
    e->id = new_id(); e->site = h;
    e->label = g_strdup(label && *label ? label : h); e->username = g_strdup(user ? user : ""); e->password = g_strdup(pass ? pass : "");
    e->login_url = g_strdup(url ? url : ""); e->notes = g_strdup(notes ? notes : "");
    e->created = e->modified = time(NULL);
    g_ptr_array_add(s->entries, e);
    if (!save(s, err)) { g_ptr_array_remove(s->entries, e); return NULL; }
    cred_touch(s);
    return e;
}
gboolean cred_update(CredStore *s, const char *id, const char *site, const char *label, const char *user, const char *pass, const char *url, const char *notes, gboolean no_autofill, GError **err) {
    CredEntry *e = cred_find(s, id);
    if (!e) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no such login"); return FALSE; }
    if (site) { char *h = norm_host(site); if (!h || !*h || strchr(h, '/') || strchr(h, ' ')) { g_free(h); g_set_error(err, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "invalid site"); return FALSE; } set_str(&e->site, h); g_free(h); }
    set_str(&e->label, label); set_str(&e->username, user); set_str(&e->password, pass); set_str(&e->login_url, url); set_str(&e->notes, notes);
    e->no_autofill = no_autofill; e->modified = time(NULL);
    cred_touch(s);
    return save(s, err);
}
gboolean cred_delete(CredStore *s, const char *id, GError **err) {
    CredEntry *e = cred_find(s, id);
    if (!e) { g_set_error(err, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no such login"); return FALSE; }
    g_ptr_array_remove(s->entries, e);
    cred_touch(s);
    return save(s, err);
}
void cred_mark_used(CredStore *s, const char *id) { CredEntry *e = cred_find(s, id); if (e) { e->last_used = time(NULL); cred_touch(s); } }

char *cred_generate(int len, gboolean symbols) {
    len = CLAMP(len, 8, 128);
    const char *lo = "abcdefghijkmnopqrstuvwxyz", *up = "ABCDEFGHJKLMNPQRSTUVWXYZ", *dg = "23456789", *sy = "!@#$%^&*-_=+?";
    GString *all = g_string_new(NULL);
    g_string_append(all, lo); g_string_append(all, up); g_string_append(all, dg); if (symbols) g_string_append(all, sy);
    char *out = g_malloc(len + 1);
    for (;;) {
        for (int i = 0; i < len; i++) {
            guint8 b; do { RAND_bytes(&b, 1); } while (b >= 256 - (256 % all->len));     /* no modulo bias */
            out[i] = all->str[b % all->len];
        }
        out[len] = 0;
        int a = 0, b2 = 0, c = 0, d = !symbols;
        for (int i = 0; i < len; i++) { if (strchr(lo, out[i])) a = 1; else if (strchr(up, out[i])) b2 = 1; else if (strchr(dg, out[i])) c = 1; else d = 1; }
        if (a && b2 && c && d) break;
    }
    g_string_free(all, TRUE);
    return out;
}
