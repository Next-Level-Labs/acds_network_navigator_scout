/* acds_vault.c - see acds_vault.h */
#define _GNU_SOURCE
#include "acds_vault.h"
#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <zlib.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <ctype.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>

static const char VAULT_MAGIC[8] = { 'A','C','D','S','V','L','T','1' };
static guint g_job_seq = 0;

/* ------------------------------------------------------------ config */
AvConfig *av_config_new(void) {
    AvConfig *c = g_new0(AvConfig, 1);
    c->ghidra_dir = av_find_ghidra();
    c->java_home = g_strdup("");
    c->vault_dir = g_build_filename(g_get_user_data_dir(), "acds_browser", "vault", NULL);
    c->require_sandbox = TRUE;
    c->remember_key = TRUE;
    c->ghidra_all = FALSE;
    c->max_bytes = 512LL * 1024 * 1024;
    c->timeout_sec = 300;
    return c;
}
void av_config_free(AvConfig *c) {
    if (!c) return;
    g_free(c->ghidra_dir); g_free(c->java_home); g_free(c->vault_dir); g_free(c);
}
#define SETSTR(f, v) do { g_free(c->f); c->f = (v); } while (0)
void av_config_load(AvConfig *c, const char *path) {
    GKeyFile *kf = g_key_file_new();
    if (g_key_file_load_from_file(kf, path, G_KEY_FILE_NONE, NULL)) {
        char *s;
        if ((s = g_key_file_get_string(kf, "vault", "ghidra_dir", NULL))) { if (*s) SETSTR(ghidra_dir, s); else g_free(s); }
        if ((s = g_key_file_get_string(kf, "vault", "java_home", NULL))) SETSTR(java_home, s);
        if ((s = g_key_file_get_string(kf, "vault", "vault_dir", NULL))) { if (*s) SETSTR(vault_dir, s); else g_free(s); }
        if (g_key_file_has_key(kf, "vault", "require_sandbox", NULL)) c->require_sandbox = g_key_file_get_boolean(kf, "vault", "require_sandbox", NULL);
        if (g_key_file_has_key(kf, "vault", "remember_key", NULL)) c->remember_key = g_key_file_get_boolean(kf, "vault", "remember_key", NULL);
        if (g_key_file_has_key(kf, "vault", "ghidra_all", NULL)) c->ghidra_all = g_key_file_get_boolean(kf, "vault", "ghidra_all", NULL);
        if (g_key_file_has_key(kf, "vault", "max_mb", NULL)) c->max_bytes = (gint64)g_key_file_get_integer(kf, "vault", "max_mb", NULL) * 1024 * 1024;
        if (g_key_file_has_key(kf, "vault", "timeout_sec", NULL)) c->timeout_sec = g_key_file_get_integer(kf, "vault", "timeout_sec", NULL);
    }
    if (c->max_bytes < 1024 * 1024) c->max_bytes = 1024 * 1024;
    if (c->timeout_sec < 10) c->timeout_sec = 10;
    g_key_file_free(kf);
}
gboolean av_config_save(const AvConfig *c, const char *path) {
    GKeyFile *kf = g_key_file_new();
    g_key_file_set_string(kf, "vault", "ghidra_dir", c->ghidra_dir ? c->ghidra_dir : "");
    g_key_file_set_string(kf, "vault", "java_home", c->java_home ? c->java_home : "");
    g_key_file_set_string(kf, "vault", "vault_dir", c->vault_dir ? c->vault_dir : "");
    g_key_file_set_boolean(kf, "vault", "require_sandbox", c->require_sandbox);
    g_key_file_set_boolean(kf, "vault", "remember_key", c->remember_key);
    g_key_file_set_boolean(kf, "vault", "ghidra_all", c->ghidra_all);
    g_key_file_set_integer(kf, "vault", "max_mb", (int)(c->max_bytes / (1024 * 1024)));
    g_key_file_set_integer(kf, "vault", "timeout_sec", c->timeout_sec);
    char *dir = g_path_get_dirname(path);
    g_mkdir_with_parents(dir, 0700); g_free(dir);
    gboolean ok = g_key_file_save_to_file(kf, path, NULL);
    g_key_file_free(kf);
    return ok;
}

char *av_find_ghidra(void) {
    const char *env = g_getenv("GHIDRA_INSTALL_DIR");
    if (env && g_file_test(env, G_FILE_TEST_IS_DIR)) return g_strdup(env);
    const char *roots[] = { "/opt/ghidra", "/opt", "/usr/share/ghidra", "/usr/local", NULL };
    char *home_opt = g_build_filename(g_get_home_dir(), "ghidra", NULL);
    char *found = NULL;
    for (int pass = 0; pass < 6 && !found; pass++) {
        const char *r = pass == 0 ? home_opt : pass == 1 ? g_get_home_dir() : roots[pass - 2];
        if (!r) continue;
        char *direct = g_build_filename(r, "support", "analyzeHeadless", NULL);
        if (g_file_test(direct, G_FILE_TEST_IS_EXECUTABLE)) found = g_strdup(r);
        g_free(direct);
        if (found) break;
        GDir *d = g_dir_open(r, 0, NULL);
        if (!d) continue;
        const char *n;
        while ((n = g_dir_read_name(d))) {
            if (!g_ascii_strncasecmp(n, "ghidra", 6)) {
                char *cand = g_build_filename(r, n, NULL);
                char *ah = g_build_filename(cand, "support", "analyzeHeadless", NULL);
                if (g_file_test(ah, G_FILE_TEST_IS_EXECUTABLE)) { found = cand; cand = NULL; }
                g_free(ah); g_free(cand);
                if (found) break;
            }
        }
        g_dir_close(d);
    }
    g_free(home_opt);
    return found ? found : g_strdup("");
}

gboolean av_sandbox_available(void) {
    static int cached = -1;
    if (cached >= 0) return cached;
    cached = 0;
    char *bw = g_find_program_in_path("bwrap");
    if (!bw) return FALSE;
    g_free(bw);
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    const char *fixed[] = { "bwrap", "--unshare-all", "--die-with-parent", "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev", NULL };
    for (int i = 0; fixed[i]; i++) g_ptr_array_add(a, g_strdup(fixed[i]));
    const char *links[] = { "bin", "sbin", "lib", "lib64", NULL };
    for (int i = 0; links[i]; i++) {
        char *h = g_strdup_printf("/%s", links[i]); char *t = g_file_read_link(h, NULL);
        if (t) { g_ptr_array_add(a, g_strdup("--symlink")); g_ptr_array_add(a, t); g_ptr_array_add(a, h); }
        else if (g_file_test(h, G_FILE_TEST_IS_DIR)) { g_ptr_array_add(a, g_strdup("--ro-bind")); g_ptr_array_add(a, g_strdup(h)); g_ptr_array_add(a, h); }
        else g_free(h);
    }
    g_ptr_array_add(a, g_strdup("/usr/bin/true")); g_ptr_array_add(a, NULL);
    gint st = -1;
    gboolean ok = g_spawn_sync(NULL, (char **)a->pdata, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_STDOUT_TO_DEV_NULL | G_SPAWN_STDERR_TO_DEV_NULL, NULL, NULL, NULL, NULL, &st, NULL);
    g_ptr_array_free(a, TRUE);
    cached = ok && g_spawn_check_wait_status(st, NULL);
    return cached;
}

gboolean av_ghidra_ok(const AvConfig *c, char **why) {
    if (!c->ghidra_dir || !*c->ghidra_dir) { if (why) *why = g_strdup("Ghidra directory is not set"); return FALSE; }
    char *ah = g_build_filename(c->ghidra_dir, "support", "analyzeHeadless", NULL);
    gboolean ok = g_file_test(ah, G_FILE_TEST_IS_EXECUTABLE);
    if (!ok && why) *why = g_strdup_printf("%s not found or not executable", ah);
    g_free(ah);
    if (ok) {
        char *j = g_find_program_in_path("java");
        if (!j && !(c->java_home && *c->java_home)) { ok = FALSE; if (why) *why = g_strdup("java (JDK 17+) not found in PATH"); }
        g_free(j);
    }
    return ok;
}

/* ------------------------------------------------------------ runtime dirs */
static char *g_rt_dir = NULL;
char *av_runtime_dir(void) {
    if (g_rt_dir) return g_strdup(g_rt_dir);
    const char *x = g_getenv("XDG_RUNTIME_DIR");
    char *base = (x && g_file_test(x, G_FILE_TEST_IS_DIR)) ? g_strdup(x) : g_strdup("/dev/shm");
    char *d = g_strdup_printf("%s/acds-vault-%u", base, (unsigned)getuid());
    g_free(base);
    if (g_mkdir_with_parents(d, 0700) != 0 && errno != EEXIST) { g_free(d); return NULL; }
    chmod(d, 0700);
    g_rt_dir = d;
    return g_strdup(d);
}

static void wipe_file(const char *p) {
    struct stat st;
    if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) {
        int fd = open(p, O_WRONLY | O_NOFOLLOW);
        if (fd >= 0) {
            char z[65536]; memset(z, 0, sizeof z);
            off_t left = st.st_size;
            while (left > 0) { ssize_t w = write(fd, z, left > (off_t)sizeof z ? sizeof z : (size_t)left); if (w <= 0) break; left -= w; }
            fsync(fd); close(fd);
        }
    }
    unlink(p);
}
static void wipe_tree(const char *dir) {
    GDir *d = g_dir_open(dir, 0, NULL);
    if (d) {
        const char *n;
        while ((n = g_dir_read_name(d))) {
            char *p = g_build_filename(dir, n, NULL);
            struct stat st;
            if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) wipe_tree(p); else wipe_file(p);
            g_free(p);
        }
        g_dir_close(d);
    }
    rmdir(dir);
}
void av_cleanup_stale(int max_age_sec) {      /* leftovers of a crashed session */
    char *rt = av_runtime_dir();
    if (!rt) return;
    char *sd = g_build_filename(rt, "stage", NULL);
    GDir *d = g_dir_open(sd, 0, NULL);
    if (d) {
        const char *n; time_t now = time(NULL);
        while ((n = g_dir_read_name(d))) {
            char *p = g_build_filename(sd, n, NULL); struct stat st;
            if (lstat(p, &st) == 0 && S_ISREG(st.st_mode) && now - st.st_mtime > max_age_sec) wipe_file(p);
            g_free(p);
        }
        g_dir_close(d);
    }
    g_free(sd); g_free(rt);
}
void av_ram_cleanup(void) {
    char *d = av_runtime_dir();
    if (d) { wipe_tree(d); g_free(d); }
    g_free(g_rt_dir); g_rt_dir = NULL;
}

/* ------------------------------------------------------------ crypto helpers */
static void put64(guint8 *p, guint64 v) { for (int i = 7; i >= 0; i--) { p[i] = v & 0xff; v >>= 8; } }
static guint64 get64(const guint8 *p) { guint64 v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[i]; return v; }

gboolean av_key_get(const AvConfig *c, guint8 key[32]) {
    static guint8 session[32]; static gboolean have = FALSE;
    if (c->remember_key) {
        char *p = g_build_filename(g_get_user_config_dir(), "acds_browser", "vault.key", NULL);
        gchar *buf = NULL; gsize n = 0;
        if (g_file_get_contents(p, &buf, &n, NULL) && n == 32) { memcpy(key, buf, 32); g_free(buf); g_free(p); return TRUE; }
        g_free(buf);
        char *dir = g_path_get_dirname(p); g_mkdir_with_parents(dir, 0700); g_free(dir);
        guint8 k[32];
        if (RAND_bytes(k, 32) != 1) { g_free(p); return FALSE; }
        int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) { g_free(p); return FALSE; }
        gboolean ok = write(fd, k, 32) == 32; close(fd);
        if (!ok) { unlink(p); g_free(p); return FALSE; }
        memcpy(key, k, 32); OPENSSL_cleanse(k, 32); g_free(p);
        return TRUE;
    }
    if (!have) { if (RAND_bytes(session, 32) != 1) return FALSE; have = TRUE; }
    memcpy(key, session, 32);
    return TRUE;
}

/* ------------------------------------------------------------ vault container
 * file:  magic(8) | nonce(12) | tag(16) | ctlen(8, BE) | ciphertext
 * plain: rawlen(8) | zlib( count(4) { namelen(2) name len(8) data }* )        */
void av_entry_free(gpointer p) { AvEntry *e = p; if (!e) return; g_free(e->name); g_free(e->data); g_free(e); }

gboolean av_vault_write_ex(const char *path, const guint8 key[32], AvEntry *e, int n, const guint8 *prefix, gsize plen, GError **err) {
    gsize raw = 4;
    for (int i = 0; i < n; i++) raw += 2 + strlen(e[i].name) + 8 + e[i].len;
    guint8 *buf = g_malloc(raw), *p = buf;
    p[0] = n >> 24; p[1] = n >> 16; p[2] = n >> 8; p[3] = n; p += 4;
    for (int i = 0; i < n; i++) {
        gsize nl = strlen(e[i].name);
        *p++ = nl >> 8; *p++ = nl & 0xff; memcpy(p, e[i].name, nl); p += nl;
        put64(p, e[i].len); p += 8; if (e[i].len) memcpy(p, e[i].data, e[i].len); p += e[i].len;
    }
    uLongf zl = compressBound(raw);
    guint8 *pt = g_malloc(8 + zl);
    put64(pt, raw);
    if (compress2(pt + 8, &zl, buf, raw, 6) != Z_OK) { g_free(buf); g_free(pt); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "compress failed"); return FALSE; }
    g_free(buf);
    gsize ptl = 8 + zl;
    guint8 nonce[12], tag[16];
    RAND_bytes(nonce, 12);
    guint8 *ct = g_malloc(ptl);
    EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0; gboolean ok = FALSE;
    if (EVP_EncryptInit_ex(cx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(cx, NULL, NULL, key, nonce) == 1 &&
        EVP_EncryptUpdate(cx, NULL, &l1, (const guint8 *)VAULT_MAGIC, 8) == 1 &&
        EVP_EncryptUpdate(cx, ct, &l1, pt, ptl) == 1 &&
        EVP_EncryptFinal_ex(cx, ct + l1, &l2) == 1 &&
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1) ok = TRUE;
    EVP_CIPHER_CTX_free(cx);
    OPENSSL_cleanse(pt, ptl); g_free(pt);
    if (!ok) { g_free(ct); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "encryption failed"); return FALSE; }
    char *tmp = g_strdup_printf("%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { g_set_error(err, G_IO_ERROR, g_io_error_from_errno(errno), "%s: %s", tmp, g_strerror(errno)); g_free(tmp); g_free(ct); return FALSE; }
    guint8 lenb[8]; put64(lenb, l1 + l2);
    ok = (plen == 0 || write(fd, prefix, plen) == (ssize_t)plen) && write(fd, VAULT_MAGIC, 8) == 8 && write(fd, nonce, 12) == 12 && write(fd, tag, 16) == 16 && write(fd, lenb, 8) == 8;
    gsize off = 0, tot = l1 + l2;
    while (ok && off < tot) { ssize_t w = write(fd, ct + off, tot - off); if (w <= 0) ok = FALSE; else off += w; }
    if (ok) ok = fsync(fd) == 0;
    close(fd); g_free(ct);
    if (!ok || rename(tmp, path) != 0) { unlink(tmp); g_free(tmp); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "write failed"); return FALSE; }
    g_free(tmp);
    return TRUE;
}

gboolean av_vault_write(const char *path, const guint8 key[32], AvEntry *e, int n, GError **err) { return av_vault_write_ex(path, key, e, n, NULL, 0, err); }
GPtrArray *av_vault_read_ex(const char *path, const guint8 key[32], gsize skip, GError **err);
GPtrArray *av_vault_read(const char *path, const guint8 key[32], GError **err) { return av_vault_read_ex(path, key, 0, err); }
GPtrArray *av_vault_read_ex(const char *path, const guint8 key[32], gsize skip, GError **err) {
    gchar *f = NULL; gsize fl = 0;
    if (!g_file_get_contents(path, &f, &fl, err)) return NULL;
    if (skip) { if (fl <= skip) { g_free(f); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "file too short"); return NULL; } memmove(f, f + skip, fl - skip); fl -= skip; }
    if (fl < 44 || memcmp(f, VAULT_MAGIC, 8) != 0) { g_free(f); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "not an ACDS vault"); return NULL; }
    guint8 *nonce = (guint8 *)f + 8, *tag = (guint8 *)f + 20;
    guint64 ctl = get64((guint8 *)f + 36);
    if (ctl != fl - 44 || ctl < 8) { g_free(f); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "vault truncated"); return NULL; }
    guint8 *pt = g_malloc(ctl);
    EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0; gboolean ok = FALSE;
    if (EVP_DecryptInit_ex(cx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(cx, NULL, NULL, key, nonce) == 1 &&
        EVP_DecryptUpdate(cx, NULL, &l1, (const guint8 *)VAULT_MAGIC, 8) == 1 &&
        EVP_DecryptUpdate(cx, pt, &l1, (guint8 *)f + 44, ctl) == 1 &&
        EVP_CIPHER_CTX_ctrl(cx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
        EVP_DecryptFinal_ex(cx, pt + l1, &l2) == 1) ok = TRUE;
    EVP_CIPHER_CTX_free(cx); g_free(f);
    if (!ok) { g_free(pt); g_set_error(err, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "vault is locked: wrong key or the file was modified"); return NULL; }
    guint64 raw = get64(pt);
    if (raw > (guint64)8 * 1024 * 1024 * 1024) { g_free(pt); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "vault size field absurd"); return NULL; }
    guint8 *buf = g_try_malloc(raw ? raw : 1);
    uLongf dl = raw;
    if (!buf || uncompress(buf, &dl, pt + 8, ctl - 8) != Z_OK || dl != raw) { g_free(buf); g_free(pt); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "decompress failed"); return NULL; }
    OPENSSL_cleanse(pt, ctl); g_free(pt);
    GPtrArray *out = g_ptr_array_new_with_free_func(av_entry_free);
    guint8 *p = buf, *end = buf + raw;
    if (raw < 4) goto bad;
    guint32 n = (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; p += 4;
    for (guint32 i = 0; i < n; i++) {
        if (end - p < 2) goto bad;
        gsize nl = (p[0] << 8) | p[1]; p += 2;
        if ((gsize)(end - p) < nl + 8) goto bad;
        AvEntry *e = g_new0(AvEntry, 1);
        e->name = g_strndup((char *)p, nl); p += nl;
        e->len = get64(p); p += 8;
        if (e->len > (guint64)(end - p)) { av_entry_free(e); goto bad; }
        e->data = g_malloc(e->len ? e->len : 1); memcpy(e->data, p, e->len); p += e->len;
        g_ptr_array_add(out, e);
    }
    OPENSSL_cleanse(buf, raw); g_free(buf);
    return out;
bad:
    g_ptr_array_free(out, TRUE); g_free(buf);
    g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "vault structure damaged");
    return NULL;
}

gboolean av_vault_export(const char *vault, const guint8 key[32], const char *entry, const char *dest, GError **err) {
    GPtrArray *a = av_vault_read(vault, key, err);
    if (!a) return FALSE;
    gboolean ok = FALSE;
    for (guint i = 0; i < a->len; i++) {
        AvEntry *e = a->pdata[i];
        if (strcmp(e->name, entry)) continue;
        int fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);   /* never executable, never overwrites */
        if (fd < 0) { g_set_error(err, G_IO_ERROR, g_io_error_from_errno(errno), "%s: %s", dest, g_strerror(errno)); break; }
        gsize off = 0; ok = TRUE;
        while (off < e->len) { ssize_t w = write(fd, e->data + off, e->len - off); if (w <= 0) { ok = FALSE; break; } off += w; }
        close(fd);
        if (!ok) { unlink(dest); g_set_error(err, G_IO_ERROR, G_IO_ERROR_FAILED, "write failed"); }
        break;
    }
    if (!ok && err && !*err) g_set_error(err, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "no entry '%s' in vault", entry);
    g_ptr_array_free(a, TRUE);
    return ok;
}

/* ------------------------------------------------------------ jobs */
const char *av_verdict_name(AvVerdict v) {
    switch (v) { case AV_V_PENDING: return "PENDING"; case AV_V_CLEAN: return "CLEAN"; case AV_V_INFO: return "INFO";
        case AV_V_SUSPICIOUS: return "SUSPICIOUS"; case AV_V_DANGEROUS: return "DANGEROUS"; default: return "UNINSPECTED"; }
}
const char *av_state_name(AvState s) {
    switch (s) { case AV_S_QUEUED: return "queued"; case AV_S_DOWNLOADING: return "downloading"; case AV_S_SCANNING: return "scanning";
        case AV_S_SEALING: return "sealing vault"; case AV_S_GHIDRA: return "Ghidra analysis"; case AV_S_FINALIZING: return "finalizing";
        case AV_S_DONE: return "done"; case AV_S_FAILED: return "failed"; case AV_S_CANCELLED: return "cancelled"; default: return "blocked"; }
}

AvJob *av_job_new(const char *name, const char *host, const char *url, AvDlMode mode) {
    AvJob *j = g_new0(AvJob, 1);
    j->id = ++g_job_seq;
    /* the on-disk id is random; the remote file name never becomes a path */
    guint8 r[6]; RAND_bytes(r, 6);
    j->vault_id = g_strdup_printf("%02x%02x%02x%02x%02x%02x", r[0], r[1], r[2], r[3], r[4], r[5]);
    char *base = g_path_get_basename(name && *name ? name : "download");
    for (char *p = base; *p; p++) if ((guchar)*p < 0x20 || *p == '/' || *p == '\\') *p = '_';
    if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { g_free(base); base = g_strdup("download"); }
    j->name = base;
    j->host = g_strdup(host ? host : "");
    j->url = g_strdup(url ? url : "");
    j->mode = mode;
    j->findings = g_ptr_array_new();
    j->log = g_string_new(NULL);
    j->summary = g_strdup("");
    g_mutex_init(&j->lock);
    j->t_start = g_get_real_time();
    return j;
}
void av_job_set_name(AvJob *j, const char *name) {
    char *base = g_path_get_basename(name && *name ? name : "download");
    for (char *p = base; *p; p++) if ((guchar)*p < 0x20 || *p == '/' || *p == '\\') *p = '_';
    if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { g_free(base); base = g_strdup("download"); }
    g_free(j->name); j->name = base;
}
void av_vault_destroy(const char *path) { if (path) wipe_file(path); }
void av_job_free(AvJob *j) {
    if (!j) return;
    for (guint i = 0; i < j->findings->len; i++) { AvFinding *f = j->findings->pdata[i]; g_free(f->text); g_free(f); }
    g_ptr_array_free(j->findings, TRUE);
    g_string_free(j->log, TRUE);
    g_free(j->name); g_free(j->host); g_free(j->url); g_free(j->vault_id); g_free(j->staging); g_free(j->vault_path);
    g_free(j->detected); g_free(j->claimed); g_free(j->summary); g_free(j->ghidra_json);
    g_mutex_clear(&j->lock);
    g_free(j);
}
char *av_job_staging_path(AvJob *j, const AvConfig *c) {
    (void)c;
    char *rt = av_runtime_dir();
    if (!rt) return NULL;
    char *sd = g_build_filename(rt, "stage", NULL);
    g_mkdir_with_parents(sd, 0700);
    g_free(j->staging);
    j->staging = g_strdup_printf("%s/%s.part", sd, j->vault_id);
    g_free(sd); g_free(rt);
    return g_strdup(j->staging);
}
void av_job_logf(AvJob *j, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char *s = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    g_mutex_lock(&j->lock);
    g_string_append(j->log, s); g_string_append_c(j->log, '\n');
    g_mutex_unlock(&j->lock);
    if (j->log_cb) j->log_cb(j, s, j->cb_ud);
    g_free(s);
}
static void set_state(AvJob *j, AvState s) {
    j->state = s;
    if (j->state_cb) j->state_cb(j, j->cb_ud);
}
static void add_find(AvJob *j, int sev, const char *fmt, ...) G_GNUC_PRINTF(3, 4);
static void add_find(AvJob *j, int sev, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char *s = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    for (guint i = 0; i < j->findings->len; i++) {            /* dedupe */
        AvFinding *o = j->findings->pdata[i];
        if (!strcmp(o->text, s)) { if (sev > o->sev) o->sev = sev; g_free(s); return; }
    }
    AvFinding *f = g_new0(AvFinding, 1); f->sev = sev; f->text = s;
    g_ptr_array_add(j->findings, f);
    av_job_logf(j, "[%s] %s", sev == 2 ? "DANGER" : sev == 1 ? "WARN " : "info ", s);
}
void av_job_cancel(AvJob *j) {
    g_atomic_int_set(&j->cancel, 1);
    g_mutex_lock(&j->lock);
    if (j->proc) g_subprocess_force_exit((GSubprocess *)j->proc);
    g_mutex_unlock(&j->lock);
}

#include "acds_vault_scan.inc"
#include "acds_vault_run.inc"
