/* acds_cred.h - passphrase-protected login vault (no GTK).
 *
 * File: "ACDSLGN1" | N r p (u32 BE) | salt(16) | <same compressed AES-256-GCM container as the download vault>.
 * Key = scrypt(passphrase, salt).  The passphrase is never stored; forgetting it means the vault cannot be opened.
 * Credentials are only ever released to a page whose host matches the stored site exactly or as a true subdomain. */
#ifndef ACDS_CRED_H
#define ACDS_CRED_H
#include <glib.h>

typedef struct {
    char *id, *site, *label, *username, *password, *notes, *login_url;
    gint64 created, modified, last_used;
    gboolean no_autofill;      /* only fill on explicit request, even if the site policy says auto */
} CredEntry;

typedef struct CredStore CredStore;

CredStore *cred_new(const char *path);
void       cred_free(CredStore *s);
gboolean   cred_exists(CredStore *s);
gboolean   cred_unlocked(CredStore *s);
void       cred_set_kdf_cost(guint32 log2_n);          /* default 15 (32 MiB); tests lower it */

gboolean   cred_create(CredStore *s, const char *pass, GError **err);   /* refuses < 10 characters */
gboolean   cred_unlock(CredStore *s, const char *pass, GError **err);   /* slows down after repeated failures */
void       cred_lock(CredStore *s);                                     /* wipes secrets from memory */
gboolean   cred_change_passphrase(CredStore *s, const char *old_pass, const char *new_pass, GError **err);
int        cred_lockout_seconds(CredStore *s);                          /* >0: unlock attempts refused for this long */
void       cred_touch(CredStore *s);
gboolean   cred_idle_expired(CredStore *s, int idle_seconds);           /* auto-lock helper */

GPtrArray *cred_list(CredStore *s);                                     /* CredEntry*, borrowed, NULL when locked */
CredEntry *cred_find(CredStore *s, const char *id);
CredEntry *cred_add(CredStore *s, const char *site, const char *label, const char *user, const char *pass,
                    const char *login_url, const char *notes, GError **err);
gboolean   cred_update(CredStore *s, const char *id, const char *site, const char *label, const char *user,
                       const char *pass, const char *login_url, const char *notes, gboolean no_autofill, GError **err);
gboolean   cred_delete(CredStore *s, const char *id, GError **err);
void       cred_mark_used(CredStore *s, const char *id);

/* anti-phishing matching: exact host or real subdomain, https only (http only for localhost/127.0.0.1) */
gboolean   cred_host_matches(const char *site, const char *page_host);
GPtrArray *cred_match(CredStore *s, const char *page_url, gboolean *blocked_insecure);   /* new array, borrowed entries */
char      *cred_generate(int len, gboolean symbols);
const char*cred_strength(const char *pass);                              /* "too short" / "weak" / "fair" / "strong" */
#endif
