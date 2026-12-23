/* acds_vault.h - download vault + inspection engine (no GTK).
 *
 * Pipeline per download (runs in ONE worker thread, see av_job_run):
 *   staging file -> static scan -> SEAL into encrypted vault -> extract a private
 *   copy -> Ghidra headless inside bubblewrap -> verdict -> re-seal with logs/report.
 *
 * Honest model: the "vault" is an AES-256-GCM encrypted, zlib-compressed container
 * (a plain gzip is NOT a lock).  The isolation that actually protects the OS is
 * the bubblewrap sandbox around Ghidra and the fact that the file is never given
 * an exec bit nor opened by anything on the host. */
#ifndef ACDS_VAULT_H
#define ACDS_VAULT_H
#include <glib.h>

typedef enum { AV_DL_BLOCKED = 0, AV_DL_SEALED = 1, AV_DL_RAM = 2 } AvDlMode;

typedef enum {
    AV_V_PENDING = 0,   /* not finished yet */
    AV_V_CLEAN,         /* nothing found by any engine that ran */
    AV_V_INFO,          /* notable but normal (an executable, a script in HTML ...) */
    AV_V_SUSPICIOUS,
    AV_V_DANGEROUS,
    AV_V_ERROR          /* could not be inspected: treat as untrusted */
} AvVerdict;

typedef enum {
    AV_S_QUEUED = 0, AV_S_DOWNLOADING, AV_S_SCANNING, AV_S_SEALING, AV_S_GHIDRA,
    AV_S_FINALIZING, AV_S_DONE, AV_S_FAILED, AV_S_CANCELLED, AV_S_BLOCKED
} AvState;

typedef struct { int sev; /* 0 info 1 suspicious 2 dangerous */ char *text; } AvFinding;

typedef struct {
    char *ghidra_dir;      /* directory containing support/analyzeHeadless */
    char *java_home;       /* optional: JDK dir to bind into the sandbox */
    char *vault_dir;       /* where sealed vaults live (disk) */
    gboolean require_sandbox;   /* refuse to run Ghidra without bwrap (default TRUE) */
    gboolean remember_key;      /* store master key 0600 so vaults survive restarts */
    gboolean ghidra_all;        /* also run Ghidra raw (x86-64) on non-executables */
    gint64   max_bytes;         /* download size cap */
    int      timeout_sec;       /* Ghidra wall clock limit */
} AvConfig;

typedef struct AvJob AvJob;
typedef void (*AvLogFn)(AvJob *job, const char *line, gpointer ud);
typedef void (*AvStateFn)(AvJob *job, gpointer ud);

struct AvJob {
    guint     id;
    char     *name, *host, *url, *vault_id;
    AvDlMode  mode;
    char     *staging;       /* plaintext staging path (tmpfs) while downloading/scanning */
    char     *vault_path;    /* sealed file */
    gint64    size;
    char      sha256[65];
    char     *detected, *claimed;
    AvState   state;
    AvVerdict verdict;
    GPtrArray *findings;     /* AvFinding* */
    GString  *log;           /* everything shown in the console */
    char     *summary;       /* one-line outcome, always set when done */
    char     *ghidra_json;   /* raw JSON from AcdsReport.java (may be NULL) */
    gint      cancel;        /* atomic */
    gpointer  proc;          /* GSubprocess* while Ghidra runs */
    GMutex    lock;
    AvLogFn   log_cb;  AvStateFn state_cb;  gpointer cb_ud;
    gint64    t_start;
    gboolean  ghidra_ran, ghidra_ok;
    gpointer  ui;            /* owned by the front-end */
};

/* config */
AvConfig *av_config_new(void);
void      av_config_free(AvConfig *c);
void      av_config_load(AvConfig *c, const char *path);
gboolean  av_config_save(const AvConfig *c, const char *path);
char     *av_find_ghidra(void);              /* best guess, caller frees */
gboolean  av_sandbox_available(void);
gboolean  av_ghidra_ok(const AvConfig *c, char **why);

/* runtime dirs */
char     *av_runtime_dir(void);              /* private 0700 tmpfs dir, caller frees */
void      av_cleanup_stale(int max_age_sec);
void      av_ram_cleanup(void);              /* wipe RAM vaults + staging */

/* jobs */
AvJob    *av_job_new(const char *name, const char *host, const char *url, AvDlMode mode);
void      av_job_free(AvJob *j);
char     *av_job_staging_path(AvJob *j, const AvConfig *c);  /* where the download must land */
void      av_job_cancel(AvJob *j);
void      av_job_set_name(AvJob *j, const char *name);
void      av_vault_destroy(const char *path);   /* overwrite + unlink */
void      av_job_run(AvJob *j, const AvConfig *c);           /* blocking; call in a thread */
const char *av_verdict_name(AvVerdict v);
const char *av_state_name(AvState s);
void      av_job_logf(AvJob *j, const char *fmt, ...) G_GNUC_PRINTF(2, 3);

/* static scanner (also usable alone) */
void      av_static_scan(AvJob *j, const char *path);

/* vault container */
typedef struct { char *name; guint8 *data; gsize len; } AvEntry;
gboolean  av_vault_write(const char *path, const guint8 key[32], AvEntry *e, int n, GError **err);
gboolean  av_vault_write_ex(const char *path, const guint8 key[32], AvEntry *e, int n, const guint8 *prefix, gsize plen, GError **err);
GPtrArray*av_vault_read_ex(const char *path, const guint8 key[32], gsize skip, GError **err);
GPtrArray*av_vault_read(const char *path, const guint8 key[32], GError **err);   /* AvEntry* */
void      av_entry_free(gpointer p);
gboolean  av_key_get(const AvConfig *c, guint8 key[32]);
/* safe export: O_EXCL, 0600, never executable */
gboolean  av_vault_export(const char *vault, const guint8 key[32], const char *entry,
                          const char *dest, GError **err);
#endif
