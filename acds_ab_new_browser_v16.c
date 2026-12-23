#define _GNU_SOURCE
/*
 * ACDS Unified Auditing Navigation Engine  v12
 *
 * v11 + embedded Tor engine + per-tab routing/segregation + ACDS themes,
 * drawers and collapsible panels.
 *
 * Build (WebKitGTK 4.0 or 4.1, either works):
 *   gcc acds_ab_new_browser_v12.c -o acds_ab_new_browser_v12 \
 *       `pkg-config --cflags --libs gtk+-3.0 webkit2gtk-4.0` -pthread -lm
 *   (use webkit2gtk-4.1 on distros that only ship 4.1)
 *
 * Theme file: acds_ab_mossy_green.c (10 themes) must sit next to this file.
 * To use another file name:  -DACDS_THEME_FILE='"my_theme.c"'
 *
 * Tab "containers" (chosen per tab, never mixed):
 *   DIRECT    normal tab, persistent cookies/storage shared by direct tabs
 *   ISOLATED  direct network, but its own web process and throw-away storage
 *   TOR       its own web process, throw-away storage, ALL traffic through
 *             the SOCKS port of a Tor profile, own circuit (SOCKS auth
 *             isolation).  Tor tabs never fall back to a direct connection.
 */
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>
#include <gio/gio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <ctype.h>
#include <openssl/crypto.h>
#include "acds_vault.h"
#include "av_script.h"
#include "acds_cred.h"
#include "acds_voice.h"
#include <json-glib/json-glib.h>
#include <glib/gstdio.h>
#include <gio/gunixsocketaddress.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <libsoup/soup.h>

#ifndef ACDS_THEME_FILE
#define ACDS_THEME_FILE "acds_ab_mossy_green.c"
#endif
#include ACDS_THEME_FILE
#include "acds_flags.inc"      /* v17: vector country flags and the country chip */

#define DEFAULT_URL      "https://google.com"
#define TOR_HOME_URL     "https://duckduckgo.com/"
#define SEARCH_URL       "https://duckduckgo.com/?q="
#ifndef ACDS_BASE_DIR
#define ACDS_BASE_DIR "/home/sysop/AGENTIC-ACDS-2026vQ4/acdscore/base"
#endif
#define HISTORY_FILE     ACDS_BASE_DIR "/browser_history.txt"
#define BOOKMARKS_FILE   ACDS_BASE_DIR "/browser_bookmarks.txt"
#define EXEMPTIONS_FILE  ACDS_BASE_DIR "/auth_exemptions.txt"
#define LOGO_FILE "/home/sysop/AGENTIC-ACDS-2026vQ4/acdscore/acds-web/acdshudlogos/ACDS-AI_25x25.png"
#define MAX_TAB_TITLE_LEN 16
#define TOR_BASE_SOCKS 19050
#define RATE_N 60
#define ZOOM_STEP 1.1

typedef enum { SEC_LEVEL_STRICT, SEC_LEVEL_HARDENED, SEC_LEVEL_STANDARD } SecurityLevel;
typedef enum { ROUTE_DIRECT, ROUTE_ISOLATED, ROUTE_TOR } RouteKind;
typedef enum { TOR_STOPPED, TOR_STARTING, TOR_RUNNING, TOR_FAILED } TorState;

typedef struct BrowserApp BrowserApp;
typedef struct BrowserTab BrowserTab;
typedef struct { BrowserTab *tab; } TabGuard;   /* async jobs hold this; tab_free nulls ->tab */
typedef struct SitePolicy SitePolicy;
typedef struct Panel Panel;           /* v17 sliding panel (acds_panels.inc) */
static gboolean g_engine_dmabuf, g_engine_comp, g_engine_sandbox, g_engine_ip = TRUE;

/* ------------------------------------------------------------ Tor node */
typedef struct {
    BrowserApp *app;
    int id;
    char *name;
    char *countries;           /* "" or "us,de" (validated) */
    gboolean strict, ipv6, external;
    int socks_port, ctrl_port;
    char *dir;

    GSubprocess *proc;
    GCancellable *cancel;
    TorState state;
    gboolean stop_requested;
    int bootstrap;
    char *summary;
    gint poll_gen;
    gboolean ctrl_ok;
    guint64 rd, wr;
    double rate_rd[RATE_N], rate_wr[RATE_N];
    GPtrArray *circuits;       /* char* */
    GString *log;

    /* UI */
    GtkWidget *expander, *exp_label, *lbl_state, *pbar, *lbl_stats, *spark;
    GtkWidget *btn_start, *btn_newnym, *log_view, *circ_view;
    GtkListStore *circ_store;

    /* profile editor */
    gboolean deleted, restart_pending, del_armed;
    GtkWidget *ed_name, *ed_cc, *ed_strict, *ed_ipv6, *ed_sp, *ed_cp, *ed_msg, *ed_del;
} TorNode;

struct BrowserApp {
    GtkWidget *window, *notebook, *url_entry, *status_label, *tor_summary;
    GtkWidget *console_view;
    GtkTextBuffer *console_buf;
    SecurityLevel security_mode;
    gboolean javascript_globally_enabled;
    char *instance_id;

    GtkWidget *overlay;
    GtkWidget *left_rev, *right_rev, *bottom_rev;
    GtkWidget *btn_left, *btn_right, *btn_bottom;
    GtkWidget *zoom_btn, *route_btn;
    GtkWidget *bm_list, *bm_search, *hist_list, *hist_search, *stats_label;
    GtkWidget *tor_box;                  /* container with node expanders */
    GtkWidget *np_name, *np_countries, *np_strict, *np_ipv6, *np_ext, *np_port;
    GtkWidget *theme_menu_btn;
    GSList *theme_items;
    gboolean updating;

    GPtrArray *nodes;                    /* TorNode* */
    WebKitWebContext *direct_ctx;
    WebKitWebsiteDataManager *direct_dm;
    WebKitUserContentFilter *adblock;
    GtkCssProvider *extra_css;
    guint tab_serial;

    /* navigation statistics */
    guint pages[3];
    GHashTable *hosts;
    gint64 started;
    guint stats_timer;

    /* v13 */
    GHashTable *policies;
    SitePolicy *policy_default;
    int policy_rev;
    gboolean ip_lookup;
    BrowserTab *active_tab, *probe_tab, *prev_tab;
    GtkWidget *ip_label, *ip_chip, *right_stack, *right_tabs[10], *sf_dl, *sf_ai, *sf_login, *sf_ailogin;
    GtkWidget *offer_rev, *offer_lbl, *offer_save, *offer_never, *offer_dismiss, *btn_key, *btn_ai;
    GtkWidget *sf_host, *sf_saved, *sf_ua, *sf_ua_custom, *sf_hw, *sf_zoom, *sf_chk[10], *sf_status;
    GtkWidget *probe_view, *env_label, *cert_view, *en_chk[4], *btn_site;
};

struct BrowserTab {
    GtkWidget *web_view, *scrolled_window, *tab_hbox, *tab_label, *badge;
    GtkWidget *page, *ph, *flag_chip;   /* v17: notebook page holder, placeholder while in a panel, country chip */
    Panel *panel;
    GtkWidget *ai_bulb, *ev_med, *ev_high;   /* v18: AI light bulb, medium / high event counters */
    int ai_ovr;                         /* v18: this tab only AI level + 1 (0 = follow the site rule) */
    guint n_med, n_high, flash_src; int flash_left;
    BrowserApp *app;
    RouteKind kind;
    TorNode *node;
    char *pending_url;       /* Tor tab waiting for its node */
    WebKitWebContext *ctx;
    gint64 load_t0;

    /* v13 */
    GtkWidget *event_box;
    WebKitUserContentManager *ucm;
    TabGuard *guard;
    guint serial;
    char *socks_user, *applied_key, *applied_ua, *policy_host;
    gboolean reload_guard;
    char *ip, *country, *ip_status;
    gboolean ip_is_tor, ip_busy;
    gint64 ip_time;
    GTlsCertificate *cert;
    GTlsCertificateFlags tls_flags;
    char *cert_sha, *cert_host, *cert_path, *cert_subject, *cert_issuer, *cert_valid;
    gint64 cert_t0;
    guint cert_pages, cert_uses, pages, res_fail;
    gint64 opened_us, active_acc_us, active_since_us, page_t0_us;
    time_t opened_wall;
    GPtrArray *probe;
    GHashTable *probe_seen;
    char *env_json;
    char *nonce;               /* per page-load secret shared with login.js */
    int login_forms;           /* password fields reported by login.js */
    char *autofilled_uri;
    guint click_timer, pop_timer;
    GtkWidget *popover, *pop_hdr, *pop_ident, *pop_cert, *pop_timing, *pop_policy, *pop_details;
};

/* adblock (v11 rules, now actually attached to every tab) */
static const char *CUSTOM_ADBLOCK_JSON_RULES =
"["
"  { \"trigger\": { \"url-filter\": \".*telemetry.*\" }, \"action\": { \"type\": \"block\" } },"
"  { \"trigger\": { \"url-filter\": \".*analytics.*\" }, \"action\": { \"type\": \"block\" } },"
"  { \"trigger\": { \"url-filter\": \".*doubleclick.*\" }, \"action\": { \"type\": \"block\" } },"
"  { \"trigger\": { \"url-filter\": \".*tracker.*\" }, \"action\": { \"type\": \"block\" } }"
"]";

/* forward declarations */
BrowserTab *create_new_tab(BrowserApp *app, const char *url, RouteKind kind, TorNode *node);
void log_history(const char *url);
void append_security_log(BrowserApp *app, const char *prefix, const char *msg, int write_to_syslog);
void apply_security_profile_to_webview(BrowserTab *tab, gboolean reload);
static void tor_node_start(TorNode *n);
static void tor_node_stop(TorNode *n);
static void bookmarks_reload(BrowserApp *app);
static void history_reload(BrowserApp *app);
static void set_theme(BrowserApp *app, AcdsThemeId id);
static TorNode *default_node(BrowserApp *app);
static void refresh_node_tabs(TorNode *n);
static void tab_load(BrowserTab *t, const char *url);
static void ip_tick(BrowserApp *app);
static void toggle_right_page(BrowserApp *app, const char *page);
static void login_on_message(BrowserTab *t, const char *json);
static void login_tab_changed(BrowserApp *app);
static void ai_tab_event(BrowserTab *t, WebKitLoadEvent ev);
static void ai_tab_closing(BrowserTab *t);
static void ai_tab_failed(BrowserTab *t, const char *msg);
static void voice_palette_from_theme(BrowserApp *app, AcdsThemeId id);
static void login_page_shown(void);
static void on_key_button(GtkWidget *b, gpointer d);
/* v17: panels, options, flags */
static void hud_on_anomaly(BrowserApp *app, gpointer anomaly, guint tab, gboolean fresh);
static GtkWidget *about_logo_button(int px);
static void about_set_window_icon(GtkWindow *w);
static void about_init(BrowserApp *app);
static GtkWidget *about_options_card(void);
static const char *about_css_const(void);
static void hud_tab_decorate(BrowserTab *t);
static void hud_tab_menu_items(GtkWidget *menu, BrowserTab *t);
static void hud_tab_closing(BrowserTab *t);
static GtkWidget *hud_build(BrowserApp *app);
static GtkWidget *hud_options_card(void);
static const char *hud_css_const(void);
static void pn_on_tab_selected(BrowserApp *app, BrowserTab *t);
static void pn_tab_closing(BrowserTab *t);
static void pn_tab_sync(BrowserTab *t);
static void pn_tab_menu_items(GtkWidget *menu, BrowserTab *t);
static GtkWidget *build_options_page(BrowserApp *app);
static void options_page_shown(void);
static void opt_sync_security(void);
static void on_ai_button(GtkWidget *b, gpointer d);
static gboolean aipanel_request(gboolean toggle);
static void aipanel_hide(void);
static void hx_hands_free(gboolean on, gboolean announce);
static char *hx_time_summary(void);
static GtkWidget *build_assistant_page(BrowserApp *app);
static GtkWidget *build_logins_page(BrowserApp *app);
static GtkWidget *build_offer_bar(BrowserApp *app);
static void login_init(BrowserApp *app);
static void login_shutdown(void);
static void ai_init(BrowserApp *app);
static void ai_shutdown(void);
/* security / cookies / user-agent additions (acds_security.inc, acds_cookies_ui.inc, acds_ua_ui.inc) */
static void anomaly_add(BrowserApp *app, const char *host, guint tab, int route, const char *cat, int sev, const char *detail);
static void anomaly_for_tab(BrowserTab *t, const char *cat, int sev, const char *detail);
static void anomaly_tls_failed(BrowserTab *t, const char *host, const char *flags);
static void anomaly_cert_changed(BrowserTab *t, const char *host);
static void anomaly_cert_info(BrowserTab *t, gint64 days_left, gint64 not_before_unix);
static void anomaly_from_js(BrowserTab *t, const char *kind, const char *rest);
static void anomaly_popup(BrowserTab *t, const char *target);
static void anomaly_dialog(BrowserTab *t, const char *what);
static void anomaly_mixed(BrowserTab *t, const char *res_uri);
static void anomaly_load_failed(BrowserTab *t, const char *uri, GError *err);
static void anomaly_res_failed(BrowserTab *t, const char *uri, GError *err);
static void anomaly_load_started(BrowserTab *t);
static void anomaly_load_done(BrowserTab *t);
static void anomaly_tab_closing(BrowserTab *t);
static void anomaly_page_finished(BrowserTab *t);
static void anomaly_check_response(BrowserTab *t);
static void anomaly_tab_changed(BrowserApp *app);
static gboolean on_permission_request(WebKitWebView *wv, WebKitPermissionRequest *req, gpointer data);
static void on_web_process_terminated_ev(WebKitWebView *wv, WebKitWebProcessTerminationReason r, gpointer data);
static void cookies_tab_created(BrowserTab *t);
static void cookies_page_shown(void);
static void cookies_tab_changed(BrowserApp *app);
static void vault_attach_context(BrowserApp *app, WebKitWebContext *ctx);
static void vault_init(BrowserApp *app);
static void vault_shutdown(void);
static GtkWidget *build_vault_page(BrowserApp *app);
static GtkWidget *vault_status_button(BrowserApp *app);

/* ================================================================== util */

static int mkdir_p(const char *path) {
    char tmp[512];
    char *p;
    if (!path || !*path || strlen(path) >= sizeof(tmp)) return -1;
    strcpy(tmp, path);
    for (p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST) return -1;
    return 0;
}

static const char *route_name(RouteKind k) {
    return k == ROUTE_TOR ? "TOR" : k == ROUTE_ISOLATED ? "ISOLATED" : "DIRECT";
}

static char *human_bytes(guint64 b) {
    if (b < 1024) return g_strdup_printf("%" G_GUINT64_FORMAT " B", b);
    if (b < 1024 * 1024) return g_strdup_printf("%.1f KB", b / 1024.0);
    if (b < 1024ULL * 1024 * 1024) return g_strdup_printf("%.1f MB", b / 1048576.0);
    return g_strdup_printf("%.2f GB", b / 1073741824.0);
}

static BrowserTab *tab_at(BrowserApp *app, gint i) {
    GtkWidget *p = gtk_notebook_get_nth_page(GTK_NOTEBOOK(app->notebook), i);
    return p ? g_object_get_data(G_OBJECT(p), "tab_ptr") : NULL;
}

static BrowserTab *current_tab(BrowserApp *app) {
    gint c = gtk_notebook_get_current_page(GTK_NOTEBOOK(app->notebook));
    return c >= 0 ? tab_at(app, c) : NULL;
}

/* Auditing and System Log Orchestrator */
void append_security_log(BrowserApp *app, const char *prefix, const char *msg, int write_to_syslog) {
    if (!msg || !app || !app->console_buf) return;
    time_t now = time(NULL);
    char time_str[32];
    struct tm tmv;
    if (localtime_r(&now, &tmv)) strftime(time_str, sizeof(time_str), "%H:%M:%S", &tmv);
    else g_strlcpy(time_str, "00:00:00", sizeof(time_str));
    char *formatted = g_strdup_printf("[%s] %s: %s\n", time_str, prefix, msg);
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(app->console_buf, &end);
    gtk_text_buffer_insert(app->console_buf, &end, formatted, -1);
    /* keep the console bounded */
    if (gtk_text_buffer_get_line_count(app->console_buf) > 2000) {
        GtkTextIter s, e;
        gtk_text_buffer_get_start_iter(app->console_buf, &s);
        gtk_text_buffer_get_iter_at_line(app->console_buf, &e, 500);
        gtk_text_buffer_delete(app->console_buf, &s, &e);
    }
    GtkTextMark *mark = gtk_text_buffer_get_insert(app->console_buf);
    gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(app->console_view), mark, 0.0, FALSE, 0.0, 1.0);
    if (write_to_syslog) syslog(LOG_WARNING, "ACDS_DEFENSE_BROWSER: %s -> %s", prefix, msg);
    g_free(formatted);
}

/* History Pipeline */
void log_history(const char *url) {
    if (!url || !*url || g_str_has_prefix(url, "about:")) return;
    mkdir_p(ACDS_BASE_DIR);
    FILE *f = fopen(HISTORY_FILE, "a");
    if (f) {
        time_t now = time(NULL);
        char time_str[32];
        struct tm tmv;
        if (localtime_r(&now, &tmv)) strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", &tmv);
        else g_strlcpy(time_str, "2026-00-00", sizeof(time_str));
        fprintf(f, "[%s] %s\n", time_str, url);
        fclose(f);
    }
}

void save_bookmark_to_disk(const char *title, const char *url, const char *abstract) {
    mkdir_p(ACDS_BASE_DIR);
    FILE *f = fopen(BOOKMARKS_FILE, "a");
    if (f) {
        fprintf(f, "TITLE: %s\nURL: %s\nABSTRACT: %s\n========================================\n",
                title ? title : "Unknown", url, abstract ? abstract : "No description provided.");
        fclose(f);
    }
}

/* ============================================================ Tor engine */

static gboolean valid_countries(const char *s, char **out) {
    /* "us, de" -> "us,de"; blank allowed */
    GString *g = g_string_new(NULL);
    char **parts = g_strsplit_set(s ? s : "", ", ;", -1);
    gboolean ok = TRUE;
    for (int i = 0; parts[i]; i++) {
        if (!*parts[i]) continue;
        if (strlen(parts[i]) != 2 || !isalpha((unsigned char)parts[i][0]) || !isalpha((unsigned char)parts[i][1])) {
            ok = FALSE;
            break;
        }
        if (g->len) g_string_append_c(g, ',');
        g_string_append_c(g, g_ascii_tolower(parts[i][0]));
        g_string_append_c(g, g_ascii_tolower(parts[i][1]));
    }
    g_strfreev(parts);
    if (ok && out) *out = g_string_free(g, FALSE);
    else g_string_free(g, TRUE);
    return ok;
}

static char *tor_conf_path(void) {
    return g_build_filename(g_get_user_config_dir(), "acds_browser", "tor_profiles.conf", NULL);
}

static void tor_profiles_save(BrowserApp *app) {
    GKeyFile *kf = g_key_file_new();
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        char g[32];
        g_snprintf(g, sizeof g, "node%d", n->id);
        g_key_file_set_string(kf, g, "name", n->name);
        g_key_file_set_string(kf, g, "countries", n->countries);
        g_key_file_set_boolean(kf, g, "strict", n->strict);
        g_key_file_set_boolean(kf, g, "ipv6", n->ipv6);
        g_key_file_set_boolean(kf, g, "external", n->external);
        g_key_file_set_integer(kf, g, "socks_port", n->socks_port);
        if (!n->external) g_key_file_set_integer(kf, g, "ctrl_port", n->ctrl_port);
    }
    char *p = tor_conf_path();
    char *dir = g_path_get_dirname(p);
    mkdir_p(dir);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(dir); g_free(p);
    g_key_file_free(kf);
}

static TorNode *tor_node_new(BrowserApp *app, int id, const char *name, const char *countries,
                             gboolean strict, gboolean ipv6, gboolean external, int ext_port) {
    TorNode *n = g_new0(TorNode, 1);
    n->app = app;
    n->id = id;
    n->name = g_strdup(name && *name ? name : "Tor");
    n->countries = g_strdup(countries ? countries : "");
    n->strict = strict;
    n->ipv6 = ipv6;
    n->external = external;
    n->socks_port = external ? ext_port : TOR_BASE_SOCKS + 2 * id;
    n->ctrl_port = TOR_BASE_SOCKS + 2 * id + 1;
    n->dir = g_build_filename(g_get_user_data_dir(), "acds_browser_tor", g_strdup_printf("node%d", id), NULL);
    n->summary = g_strdup(external ? "external Tor (SOCKS only)" : "stopped");
    n->circuits = g_ptr_array_new_with_free_func(g_free);
    n->log = g_string_new(NULL);
    if (external) n->state = TOR_RUNNING;
    return n;
}

static TorNode *default_node(BrowserApp *app) {
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        if (n->state == TOR_RUNNING) return n;
    }
    return app->nodes->len ? app->nodes->pdata[0] : NULL;
}

static void tor_profiles_load(BrowserApp *app) {
    GKeyFile *kf = g_key_file_new();
    char *p = tor_conf_path();
    gboolean ok = g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL);
    g_free(p);
    if (ok) {
        gsize ng;
        char **groups = g_key_file_get_groups(kf, &ng);
        for (gsize i = 0; i < ng; i++) {
            if (!g_str_has_prefix(groups[i], "node")) continue;
            int id = atoi(groups[i] + 4);
            char *name = g_key_file_get_string(kf, groups[i], "name", NULL);
            char *cc = g_key_file_get_string(kf, groups[i], "countries", NULL);
            char *clean = NULL;
            if (!valid_countries(cc, &clean)) clean = g_strdup("");
            TorNode *n = tor_node_new(app, id, name, clean,
                g_key_file_get_boolean(kf, groups[i], "strict", NULL),
                g_key_file_get_boolean(kf, groups[i], "ipv6", NULL),
                g_key_file_get_boolean(kf, groups[i], "external", NULL),
                g_key_file_get_integer(kf, groups[i], "socks_port", NULL));
            if (!n->external) {
                int sp = g_key_file_get_integer(kf, groups[i], "socks_port", NULL);
                int cp = g_key_file_get_integer(kf, groups[i], "ctrl_port", NULL);
                if (sp >= 1024 && sp <= 65535) n->socks_port = sp;
                if (cp >= 1024 && cp <= 65535 && cp != n->socks_port) n->ctrl_port = cp;
            }
            g_ptr_array_add(app->nodes, n);
            g_free(name); g_free(cc); g_free(clean);
        }
        g_strfreev(groups);
    }
    g_key_file_free(kf);
    if (!app->nodes->len) {
        g_ptr_array_add(app->nodes, tor_node_new(app, 0, "Tor - any exit", "", FALSE, TRUE, FALSE, 0));
        g_ptr_array_add(app->nodes, tor_node_new(app, 1, "Tor - US exit", "us", TRUE, TRUE, FALSE, 0));
        g_ptr_array_add(app->nodes, tor_node_new(app, 2, "Tor - DE/NL exit", "de,nl", TRUE, TRUE, FALSE, 0));
        tor_profiles_save(app);
    }
}

/* ---- UI refresh for one node ---- */

static gboolean spark_draw(GtkWidget *w, cairo_t *cr, gpointer data) {
    TorNode *n = data;
    const AcdsThemePalette *p = &g_acds_palettes[acds_get_current_theme()];
    int W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w);
    GdkRGBA c;
    gdk_rgba_parse(&c, p->view_bg);
    gdk_cairo_set_source_rgba(cr, &c);
    cairo_paint(cr);
    double mx = 1024;
    for (int i = 0; i < RATE_N; i++) {
        if (n->rate_rd[i] > mx) mx = n->rate_rd[i];
        if (n->rate_wr[i] > mx) mx = n->rate_wr[i];
    }
    for (int pass = 0; pass < 2; pass++) {
        double *v = pass ? n->rate_wr : n->rate_rd;
        gdk_rgba_parse(&c, pass ? p->glow : p->accent);
        gdk_cairo_set_source_rgba(cr, &c);
        cairo_set_line_width(cr, 1.6);
        for (int i = 0; i < RATE_N; i++) {
            double x = W * (double)i / (RATE_N - 1);
            double y = H - 2 - (H - 4) * v[i] / mx;
            if (i == 0) cairo_move_to(cr, x, y); else cairo_line_to(cr, x, y);
        }
        cairo_stroke(cr);
    }
    char *lbl = human_bytes((guint64)mx);
    char *t = g_strdup_printf("peak %s/s", lbl);
    gdk_rgba_parse(&c, p->text_sub);
    gdk_cairo_set_source_rgba(cr, &c);
    cairo_set_font_size(cr, 9);
    cairo_move_to(cr, 4, 11);
    cairo_show_text(cr, t);
    g_free(t); g_free(lbl);
    return FALSE;
}

static const char *state_txt(TorNode *n) {
    switch (n->state) {
        case TOR_STOPPED: return "stopped";
        case TOR_STARTING: return "starting";
        case TOR_RUNNING: return n->external ? "external" : "running";
        default: return "failed";
    }
}

static void tor_node_ui_update(TorNode *n) {
    if (n->deleted || !n->expander) return;
    char *hdr = g_strdup_printf("%s %s   [%s%s%s]", n->state == TOR_RUNNING ? "\xE2\x97\x8F" : n->state == TOR_STARTING ? "\xE2\x97\x90" : "\xE2\x97\x8B",
        n->name, n->external ? "external" : (*n->countries ? "exit " : "any exit"),
        n->external ? "" : n->countries, n->state == TOR_RUNNING ? "" : "");
    gtk_label_set_text(GTK_LABEL(n->exp_label), hdr);
    g_free(hdr);

    char *st = g_strdup_printf("%s - %s  (SOCKS 127.0.0.1:%d)", state_txt(n), n->summary ? n->summary : "", n->socks_port);
    gtk_label_set_text(GTK_LABEL(n->lbl_state), st);
    g_free(st);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(n->pbar), n->state == TOR_RUNNING ? 1.0 : n->bootstrap / 100.0);

    if (n->external) {
        gtk_label_set_text(GTK_LABEL(n->lbl_stats), "Statistics are only available for Tor instances started by the browser.");
    } else {
        char *r = human_bytes(n->rd), *w = human_bytes(n->wr);
        char *rr = human_bytes((guint64)n->rate_rd[RATE_N - 1]), *wr = human_bytes((guint64)n->rate_wr[RATE_N - 1]);
        char *t = g_strdup_printf("Down %s (%s/s)    Up %s (%s/s)    Circuits %u    Control %s",
            r, rr, w, wr, n->circuits->len, n->ctrl_ok ? "connected" : "-");
        gtk_label_set_text(GTK_LABEL(n->lbl_stats), t);
        g_free(t); g_free(r); g_free(w); g_free(rr); g_free(wr);
    }
    gtk_button_set_label(GTK_BUTTON(n->btn_start), (n->state == TOR_STOPPED || n->state == TOR_FAILED) ? "Start" : "Stop");
    gtk_widget_set_sensitive(n->btn_newnym, n->state == TOR_RUNNING && n->ctrl_ok);
    gtk_widget_queue_draw(n->spark);

    gtk_list_store_clear(n->circ_store);
    for (guint i = 0; i < n->circuits->len; i++) {
        GtkTreeIter it;
        gtk_list_store_append(n->circ_store, &it);
        gtk_list_store_set(n->circ_store, &it, 0, n->circuits->pdata[i], -1);
    }
}

static void tor_summary_update(BrowserApp *app) {
    guint run = 0;
    double rd = 0, wr = 0;
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        if (n->state == TOR_RUNNING) run++;
        rd += n->rate_rd[RATE_N - 1];
        wr += n->rate_wr[RATE_N - 1];
    }
    char *a = human_bytes((guint64)rd), *b = human_bytes((guint64)wr);
    char *t = g_strdup_printf("Tor %u/%u up   \xE2\x86\x93 %s/s  \xE2\x86\x91 %s/s", run, app->nodes->len, a, b);
    gtk_label_set_text(GTK_LABEL(app->tor_summary), t);
    g_free(t); g_free(a); g_free(b);
}

/* ---- control-port poller (worker thread) ---- */

typedef struct { TorNode *n; int gen; } PollCtx;
typedef struct {
    TorNode *n; int gen;
    gboolean ctrl_ok, boot_known;
    int boot; char *summary;
    gboolean have_traffic; guint64 rd, wr;
    GPtrArray *circs;   /* char* or NULL */
} Snap;

static gboolean ctl_cmd(GOutputStream *out, GDataInputStream *in, const char *cmd, GString *body) {
    char *line = g_strdup_printf("%s\r\n", cmd);
    gboolean ok = g_output_stream_write_all(out, line, strlen(line), NULL, NULL, NULL);
    g_free(line);
    if (!ok) return FALSE;
    for (;;) {
        char *l = g_data_input_stream_read_line(in, NULL, NULL, NULL);
        if (!l) return FALSE;
        if (strlen(l) < 4 || !isdigit((unsigned char)l[0])) { g_free(l); continue; }
        char sep = l[3];
        if (sep == '-') {
            if (body) { g_string_append(body, l + 4); g_string_append_c(body, '\n'); }
        } else if (sep == '+') {
            if (body) { g_string_append(body, l + 4); g_string_append_c(body, '\n'); }
            for (;;) {
                char *d = g_data_input_stream_read_line(in, NULL, NULL, NULL);
                if (!d) { g_free(l); return FALSE; }
                if (!strcmp(d, ".")) { g_free(d); break; }
                if (body) { g_string_append(body, d); g_string_append_c(body, '\n'); }
                g_free(d);
            }
        } else {
            gboolean good = (l[0] == '2');
            g_free(l);
            return good;
        }
        g_free(l);
    }
}

static gboolean snap_apply(gpointer d);

static void parse_snapshot(const char *txt, Snap *s) {
    char **lines = g_strsplit(txt, "\n", -1);
    gboolean in_circ = FALSE;
    for (int i = 0; lines[i]; i++) {
        const char *l = lines[i];
        if (g_str_has_prefix(l, "traffic/read=")) { s->rd = g_ascii_strtoull(l + 13, NULL, 10); s->have_traffic = TRUE; in_circ = FALSE; }
        else if (g_str_has_prefix(l, "traffic/written=")) { s->wr = g_ascii_strtoull(l + 16, NULL, 10); in_circ = FALSE; }
        else if (g_str_has_prefix(l, "status/bootstrap-phase=")) {
            const char *p = strstr(l, "PROGRESS=");
            if (p) { s->boot = atoi(p + 9); s->boot_known = TRUE; }
            const char *sm = strstr(l, "SUMMARY=\"");
            if (sm) {
                sm += 9;
                const char *e = strchr(sm, '"');
                g_free(s->summary);
                s->summary = e ? g_strndup(sm, e - sm) : g_strdup(sm);
            }
            in_circ = FALSE;
        } else if (g_str_has_prefix(l, "circuit-status=")) {
            in_circ = TRUE;
            s->circs = g_ptr_array_new_with_free_func(g_free);
            l += 15;
            if (!*l) continue;
        }
        if (in_circ && s->circs) {
            /* "<id> BUILT $FP~nick,$FP~nick PURPOSE=GENERAL ..." */
            char **w = g_strsplit(l, " ", -1);
            if (w[0] && w[1] && !strcmp(w[1], "BUILT") && w[2] && strstr(l, "PURPOSE=GENERAL")) {
                GString *g = g_string_new(NULL);
                char **hops = g_strsplit(w[2], ",", -1);
                for (int h = 0; hops[h]; h++) {
                    const char *nick = strchr(hops[h], '~');
                    if (!nick) nick = strchr(hops[h], '=');
                    if (g->len) g_string_append(g, " \xE2\x86\x92 ");
                    g_string_append(g, nick ? nick + 1 : hops[h]);
                }
                g_strfreev(hops);
                g_ptr_array_add(s->circs, g_string_free(g, FALSE));
            }
            g_strfreev(w);
        }
    }
    g_strfreev(lines);
}

static gpointer tor_poll_thread(gpointer data) {
    PollCtx *c = data;
    TorNode *n = c->n;
    GSocketConnection *conn = NULL;
    GDataInputStream *in = NULL;
    GOutputStream *out = NULL;
    char *cookie_path = g_build_filename(n->dir, "control_auth_cookie", NULL);

    while (g_atomic_int_get(&n->poll_gen) == c->gen) {
        Snap *s = g_new0(Snap, 1);
        s->n = n; s->gen = c->gen;
        if (!conn) {
            char *cookie = NULL; gsize len = 0;
            if (g_file_get_contents(cookie_path, &cookie, &len, NULL) && len == 32) {
                GSocketClient *cl = g_socket_client_new();
                g_socket_client_set_timeout(cl, 2);
                conn = g_socket_client_connect_to_host(cl, "127.0.0.1", n->ctrl_port, NULL, NULL);
                g_object_unref(cl);
                if (conn) {
                    g_socket_set_timeout(g_socket_connection_get_socket(conn), 3);
                    in = g_data_input_stream_new(g_io_stream_get_input_stream(G_IO_STREAM(conn)));
                    g_data_input_stream_set_newline_type(in, G_DATA_STREAM_NEWLINE_TYPE_CR_LF);
                    out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
                    GString *hex = g_string_new("AUTHENTICATE ");
                    for (gsize i = 0; i < len; i++) g_string_append_printf(hex, "%02x", (unsigned char)cookie[i]);
                    if (!ctl_cmd(out, in, hex->str, NULL)) {
                        g_clear_object(&in);
                        g_object_unref(conn);
                        conn = NULL;
                    }
                    g_string_free(hex, TRUE);
                }
            }
            g_free(cookie);
        }
        if (conn) {
            GString *body = g_string_new(NULL);
            if (ctl_cmd(out, in, "GETINFO status/bootstrap-phase traffic/read traffic/written circuit-status", body)) {
                s->ctrl_ok = TRUE;
                parse_snapshot(body->str, s);
            } else {
                g_clear_object(&in);
                g_object_unref(conn);
                conn = NULL;
            }
            g_string_free(body, TRUE);
        }
        g_idle_add(snap_apply, s);
        for (int i = 0; i < 10 && g_atomic_int_get(&n->poll_gen) == c->gen; i++) g_usleep(100000);
    }
    if (conn) { g_clear_object(&in); g_object_unref(conn); }
    g_free(cookie_path);
    g_free(c);
    return NULL;
}

static void load_pending_tabs(BrowserApp *app, TorNode *n) {
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    for (gint i = 0; i < total; i++) {
        BrowserTab *t = tab_at(app, i);
        if (t && t->kind == ROUTE_TOR && t->node == n && t->pending_url) {
            char *u = t->pending_url;
            t->pending_url = NULL;
            tab_load(t, u);
            g_free(u);
        }
    }
}

static gboolean snap_apply(gpointer d) {
    Snap *s = d;
    TorNode *n = s->n;
    if (g_atomic_int_get(&n->poll_gen) == s->gen && n->state != TOR_STOPPED) {
        n->ctrl_ok = s->ctrl_ok;
        if (s->boot_known) {
            n->bootstrap = s->boot;
            if (s->summary) { g_free(n->summary); n->summary = g_strdup(s->summary); }
            if (n->state == TOR_STARTING && s->boot >= 100) {
                n->state = TOR_RUNNING;
                char *m = g_strdup_printf("Tor node '%s' bootstrapped, SOCKS 127.0.0.1:%d", n->name, n->socks_port);
                append_security_log(n->app, "TOR ENGINE", m, 1);
                g_free(m);
                load_pending_tabs(n->app, n);
                refresh_node_tabs(n);
            }
        }
        if (s->have_traffic) {
            double dr = n->rd ? (double)(s->rd - n->rd) : 0, dw = n->wr ? (double)(s->wr - n->wr) : 0;
            if (s->rd < n->rd) dr = 0;
            if (s->wr < n->wr) dw = 0;
            memmove(n->rate_rd, n->rate_rd + 1, sizeof(double) * (RATE_N - 1));
            memmove(n->rate_wr, n->rate_wr + 1, sizeof(double) * (RATE_N - 1));
            n->rate_rd[RATE_N - 1] = dr;
            n->rate_wr[RATE_N - 1] = dw;
            n->rd = s->rd; n->wr = s->wr;
        }
        if (s->circs) {
            g_ptr_array_free(n->circuits, TRUE);
            n->circuits = s->circs;
            s->circs = NULL;
        }
        tor_node_ui_update(n);
        tor_summary_update(n->app);
    }
    if (s->circs) g_ptr_array_free(s->circs, TRUE);
    g_free(s->summary);
    g_free(s);
    return G_SOURCE_REMOVE;
}

/* ---- process supervision ---- */

static void tor_log_append(TorNode *n, const char *line) {
    g_string_append(n->log, line);
    g_string_append_c(n->log, '\n');
    if (n->log->len > 60000) g_string_erase(n->log, 0, n->log->len - 40000);
    if (n->log_view) {
        GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(n->log_view));
        GtkTextIter e;
        gtk_text_buffer_get_end_iter(b, &e);
        gtk_text_buffer_insert(b, &e, line, -1);
        gtk_text_buffer_insert(b, &e, "\n", 1);
        gtk_text_buffer_get_end_iter(b, &e);
        GtkTextMark *m = gtk_text_buffer_create_mark(b, NULL, &e, FALSE);
        gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(n->log_view), m, 0, FALSE, 0, 0);
        gtk_text_buffer_delete_mark(b, m);
    }
}

typedef struct { TorNode *n; GCancellable *cancel; GDataInputStream *in; GSubprocess *proc; } ReadCtx;

static void tor_line_cb(GObject *src, GAsyncResult *res, gpointer data) {
    ReadCtx *rc = data;
    GError *err = NULL;
    char *line = g_data_input_stream_read_line_finish(G_DATA_INPUT_STREAM(src), res, NULL, &err);
    if (line) {
        if (rc->proc == rc->n->proc) tor_log_append(rc->n, line);
        g_free(line);
        g_data_input_stream_read_line_async(rc->in, G_PRIORITY_DEFAULT, rc->cancel, tor_line_cb, rc);
        return;
    }
    g_clear_error(&err);
    g_object_unref(rc->in);
    g_object_unref(rc->cancel);
    g_object_unref(rc->proc);
    g_free(rc);
}

static gboolean tor_restart_idle(gpointer data) {
    TorNode *n = data;
    if (!n->deleted && !n->proc && !n->external) tor_node_start(n);
    return G_SOURCE_REMOVE;
}

static void tor_exit_cb(GObject *src, GAsyncResult *res, gpointer data) {
    TorNode *n = data;
    GSubprocess *p = G_SUBPROCESS(src);
    g_subprocess_wait_finish(p, res, NULL);
    if (p != n->proc) { g_object_unref(p); g_object_unref(n->app->window); return; }
    int code = g_subprocess_get_if_exited(p) ? g_subprocess_get_exit_status(p) : -1;
    g_atomic_int_inc(&n->poll_gen);
    n->ctrl_ok = FALSE;
    n->bootstrap = 0;
    if (n->stop_requested) {
        n->state = TOR_STOPPED;
        g_free(n->summary); n->summary = g_strdup("stopped");
    } else {
        n->state = TOR_FAILED;
        g_free(n->summary); n->summary = g_strdup_printf("tor exited (code %d), see log", code);
        char *m = g_strdup_printf("Tor node '%s' exited unexpectedly (code %d)", n->name, code);
        append_security_log(n->app, "TOR ENGINE", m, 1);
        g_free(m);
    }
    g_clear_object(&n->proc);
    if (n->cancel) { g_cancellable_cancel(n->cancel); g_clear_object(&n->cancel); }
    memset(n->rate_rd, 0, sizeof n->rate_rd);
    memset(n->rate_wr, 0, sizeof n->rate_wr);
    n->rd = n->wr = 0;
    g_ptr_array_set_size(n->circuits, 0);
    tor_node_ui_update(n);
    tor_summary_update(n->app);
    if (n->restart_pending) {
        n->restart_pending = FALSE;
        if (!n->deleted) g_idle_add(tor_restart_idle, n);
    }
    g_object_unref(p);
    g_object_unref(n->app->window);
}

static gboolean write_torrc(TorNode *n, char **err) {
    GString *t = g_string_new(NULL);
    g_string_append_printf(t, "DataDirectory %s\n", n->dir);
    g_string_append_printf(t, "SocksPort 127.0.0.1:%d IsolateSOCKSAuth IsolateClientAddr IsolateClientProtocol\n", n->socks_port);
    g_string_append_printf(t, "ControlPort 127.0.0.1:%d\n", n->ctrl_port);
    g_string_append(t, "CookieAuthentication 1\nCookieAuthFileGroupReadable 0\n");
    g_string_append(t, "ClientOnly 1\nSafeSocks 1\nAvoidDiskWrites 1\nLog notice stdout\n");
    g_string_append_printf(t, "ClientUseIPv4 1\nClientUseIPv6 %d\n", n->ipv6 ? 1 : 0);
    if (n->ipv6) g_string_append(t, "ClientPreferIPv6ORPort auto\n");
    g_string_append_printf(t, "__OwningControllerProcess %d\n", (int)getpid());
    if (*n->countries) {
        char **c = g_strsplit(n->countries, ",", -1);
        GString *x = g_string_new(NULL);
        for (int i = 0; c[i]; i++) {
            if (x->len) g_string_append_c(x, ',');
            g_string_append_printf(x, "{%s}", c[i]);
        }
        g_string_append_printf(t, "ExitNodes %s\nStrictNodes %d\n", x->str, n->strict ? 1 : 0);
        g_string_free(x, TRUE);
        g_strfreev(c);
    }
    char *path = g_build_filename(n->dir, "torrc", NULL);
    GError *e = NULL;
    gboolean ok = g_file_set_contents(path, t->str, -1, &e);
    if (!ok && err) { *err = g_strdup(e->message); }
    g_clear_error(&e);
    g_free(path);
    g_string_free(t, TRUE);
    return ok;
}

static void tor_node_start(TorNode *n) {
    BrowserApp *app = n->app;
    if (n->external || n->proc) return;
    char *tor = g_find_program_in_path("tor");
    if (!tor && g_file_test("/usr/sbin/tor", G_FILE_TEST_IS_EXECUTABLE)) tor = g_strdup("/usr/sbin/tor");
    if (!tor) {
        n->state = TOR_FAILED;
        g_free(n->summary); n->summary = g_strdup("tor binary not found (install the 'tor' package)");
        tor_node_ui_update(n);
        append_security_log(app, "TOR ENGINE", "tor binary not found in PATH", 1);
        return;
    }
    mkdir_p(n->dir);
    chmod(n->dir, 0700);
    char *err = NULL;
    if (!write_torrc(n, &err)) {
        n->state = TOR_FAILED;
        g_free(n->summary); n->summary = g_strdup_printf("cannot write torrc: %s", err);
        g_free(err); g_free(tor);
        tor_node_ui_update(n);
        return;
    }
    char *rc = g_build_filename(n->dir, "torrc", NULL);
    char *cookie = g_build_filename(n->dir, "control_auth_cookie", NULL);
    unlink(cookie);   /* never read a stale cookie */
    g_free(cookie);

    GSubprocessLauncher *l = g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_MERGE);
    GError *e = NULL;
    const char *argv[] = { tor, "-f", rc, NULL };
    n->proc = g_subprocess_launcher_spawnv(l, argv, &e);
    g_object_unref(l);
    g_free(rc); g_free(tor);
    if (!n->proc) {
        n->state = TOR_FAILED;
        g_free(n->summary); n->summary = g_strdup(e->message);
        g_error_free(e);
        tor_node_ui_update(n);
        return;
    }
    n->stop_requested = FALSE;
    if (n->expander) gtk_expander_set_expanded(GTK_EXPANDER(n->expander), TRUE);
    n->state = TOR_STARTING;
    n->bootstrap = 0;
    g_free(n->summary); n->summary = g_strdup("starting tor...");
    n->cancel = g_cancellable_new();

    ReadCtx *rc2 = g_new0(ReadCtx, 1);
    rc2->n = n;
    rc2->cancel = g_object_ref(n->cancel);
    rc2->proc = g_object_ref(n->proc);
    rc2->in = g_data_input_stream_new(g_subprocess_get_stdout_pipe(n->proc));
    g_data_input_stream_read_line_async(rc2->in, G_PRIORITY_DEFAULT, rc2->cancel, tor_line_cb, rc2);
    g_object_ref(app->window);
    g_subprocess_wait_async(g_object_ref(n->proc), NULL, tor_exit_cb, n);

    PollCtx *pc = g_new0(PollCtx, 1);
    pc->n = n;
    pc->gen = g_atomic_int_add(&n->poll_gen, 1) + 1;
    g_thread_unref(g_thread_new("tor-poll", tor_poll_thread, pc));

    char *m = g_strdup_printf("Starting Tor node '%s' (SOCKS %d, exit %s)", n->name, n->socks_port, *n->countries ? n->countries : "any");
    append_security_log(app, "TOR ENGINE", m, 1);
    g_free(m);
    tor_node_ui_update(n);
}

static gboolean tor_kill_later(gpointer data) {
    GSubprocess *p = data;
    g_subprocess_force_exit(p);
    g_object_unref(p);
    return G_SOURCE_REMOVE;
}

static void tor_node_stop(TorNode *n) {
    if (n->external || !n->proc) return;
    n->stop_requested = TRUE;
    g_atomic_int_inc(&n->poll_gen);
    g_subprocess_send_signal(n->proc, SIGTERM);
    g_timeout_add_seconds(6, tor_kill_later, g_object_ref(n->proc));
    g_free(n->summary); n->summary = g_strdup("stopping...");
    tor_node_ui_update(n);
}

static void tor_node_newnym(TorNode *n) {
    /* quick one-shot control connection (UI thread, short timeouts) */
    char *cookie = NULL; gsize len = 0;
    char *cp = g_build_filename(n->dir, "control_auth_cookie", NULL);
    gboolean have = g_file_get_contents(cp, &cookie, &len, NULL) && len == 32;
    g_free(cp);
    if (!have) { g_free(cookie); return; }
    GSocketClient *cl = g_socket_client_new();
    g_socket_client_set_timeout(cl, 2);
    GSocketConnection *conn = g_socket_client_connect_to_host(cl, "127.0.0.1", n->ctrl_port, NULL, NULL);
    g_object_unref(cl);
    gboolean ok = FALSE;
    if (conn) {
        g_socket_set_timeout(g_socket_connection_get_socket(conn), 2);
        GDataInputStream *in = g_data_input_stream_new(g_io_stream_get_input_stream(G_IO_STREAM(conn)));
        g_data_input_stream_set_newline_type(in, G_DATA_STREAM_NEWLINE_TYPE_CR_LF);
        GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
        GString *hex = g_string_new("AUTHENTICATE ");
        for (gsize i = 0; i < len; i++) g_string_append_printf(hex, "%02x", (unsigned char)cookie[i]);
        if (ctl_cmd(out, in, hex->str, NULL)) ok = ctl_cmd(out, in, "SIGNAL NEWNYM", NULL);
        g_string_free(hex, TRUE);
        g_object_unref(in);
        g_object_unref(conn);
    }
    g_free(cookie);
    char *m = g_strdup_printf("New identity requested for '%s': %s", n->name, ok ? "ok (new circuits for new connections)" : "failed");
    append_security_log(n->app, "TOR ENGINE", m, 0);
    g_free(m);
    if (ok) refresh_node_tabs(n);
}

/* ================================================================== tabs */

/* ============================================ site policies, probe, identity */

#include "js_strings.h"
#include "js_ai.h"

static void reveal(BrowserApp *app, GtkWidget *rev, gboolean on);
static void show_right_page(BrowserApp *app, const char *page);
static void tab_update_badge(BrowserTab *t);
static void update_nav_state(BrowserApp *app);
static void probe_view_load(BrowserApp *app, BrowserTab *t);
static void site_sync_from_tab(BrowserApp *app);
static void cert_checkin(BrowserTab *t, const char *why);
static void on_close_tab_button_clicked(GtkWidget *button, gpointer data);

static char *tab_host(BrowserTab *t) {
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    if (!uri) return NULL;
    GUri *gu = g_uri_parse(uri, G_URI_FLAGS_NONE, NULL);
    char *h = NULL;
    if (gu) { if (g_uri_get_host(gu)) h = g_strdup(g_uri_get_host(gu)); g_uri_unref(gu); }
    return h;
}

static char *host_of_url(const char *url) {
    if (!url) return NULL;
    GUri *gu = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
    char *h = NULL;
    if (gu) { if (g_uri_get_host(gu)) h = g_strdup(g_uri_get_host(gu)); g_uri_unref(gu); }
    return h;
}

/* "www.youtube.com" -> "youtube.com", "bbc.co.uk" stays three labels */
static char *registrable(const char *host) {
    if (!host || !*host) return g_strdup("*");
    char **l = g_strsplit(host, ".", -1);
    guint n = g_strv_length(l);
    guint keep = 2;
    if (n >= 3 && strlen(l[n - 1]) == 2 &&
        (!strcmp(l[n - 2], "co") || !strcmp(l[n - 2], "com") || !strcmp(l[n - 2], "org") ||
         !strcmp(l[n - 2], "net") || !strcmp(l[n - 2], "gov") || !strcmp(l[n - 2], "ac")))
        keep = 3;
    if (n < keep) keep = n;
    GString *g = g_string_new(NULL);
    for (guint i = n - keep; i < n; i++) {
        if (g->len) g_string_append_c(g, '.');
        g_string_append(g, l[i]);
    }
    g_strfreev(l);
    return g_string_free(g, FALSE);
}

/* ---- user-agent presets ---- */
typedef struct { const char *id, *label, *ua, *platform, *vendor; int touch; } UaPreset;
static const UaPreset UA_PRESETS[] = {
    { "default", "WebKit default (no override)", NULL, NULL, NULL, 0 },
    { "safari-mac", "Safari 17 on macOS",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
      "MacIntel", "Apple Computer, Inc.", 0 },
    { "ipad", "Safari on iPad (mobile UA)",
      "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
      "iPad", "Apple Computer, Inc.", 5 },
    { "firefox-linux", "Firefox 128 on Linux",
      "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
      "Linux x86_64", "", 0 },
    { "chrome-linux", "Chrome 126 on Linux",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
      "Linux x86_64", "Google Inc.", 0 },
    { "chrome-android", "Chrome on Android phone",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
      "Linux armv81", "Google Inc.", 5 },
    { "custom", "Custom (type below)", NULL, NULL, NULL, 0 },
};
#define UA_N (G_N_ELEMENTS(UA_PRESETS))

static GPtrArray *g_user_uas;     /* UaPreset* made by the user (acds_ua_ui.inc), ids "u:<n>" */
static const UaPreset *ua_find(const char *id) {
    if (id && id[0] == 'u' && id[1] == ':' && g_user_uas)
        for (guint i = 0; i < g_user_uas->len; i++) if (!strcmp(((UaPreset *)g_user_uas->pdata[i])->id, id)) return g_user_uas->pdata[i];
    for (guint i = 0; i < UA_N; i++) if (id && !strcmp(UA_PRESETS[i].id, id)) return &UA_PRESETS[i];
    return &UA_PRESETS[0];
}

struct SitePolicy {
    char *host, *ua_id, *ua_custom;
    gboolean js, mse, webgl, webaudio, autoplay, smooth, audit, hover_block, adblock, spoof, builtin;
    int hw;          /* 0 default, 1 never (software), 2 on demand, 3 always */
    double zoom;     /* 0 = leave alone */
    int rev;
    int dl;          /* downloads: 0 blocked (default), 1 sealed vault, 2 RAM vault */
    int ai;          /* AI assistant: 0 off, 1 read-only (default), 2 may click/type */
    gboolean ai_login;   /* AI may use the login vault here without asking each time */
    int login;       /* login vault: 0 manual (default), 1 fill automatically when unlocked, 2 never offer here */
};

static SitePolicy *policy_new(const char *host) {
    SitePolicy *p = g_new0(SitePolicy, 1);
    p->host = g_strdup(host && *host ? host : "*");
    p->ua_id = g_strdup("default");
    p->ua_custom = g_strdup("");
    p->js = p->mse = p->webgl = p->webaudio = p->smooth = p->audit = p->hover_block = p->adblock = TRUE;
    p->autoplay = FALSE;
    p->spoof = TRUE;
    p->ai = 1;
    return p;
}

static void policy_free(gpointer d) {
    SitePolicy *p = d;
    g_free(p->host); g_free(p->ua_id); g_free(p->ua_custom); g_free(p);
}

static void policy_video_preset(SitePolicy *p) {
    g_free(p->ua_id); p->ua_id = g_strdup("safari-mac");
    p->js = p->mse = p->webgl = p->webaudio = p->smooth = p->audit = p->spoof = TRUE;
    p->hover_block = FALSE;     /* players show their controls on mousemove */
    p->adblock = FALSE;         /* native filter can break player/telemetry handshakes */
    p->autoplay = TRUE;
    p->hw = 0;
}

static char *policy_path(void) {
    return g_build_filename(g_get_user_config_dir(), "acds_browser", "site_policies.conf", NULL);
}

static void policies_save(BrowserApp *app) {
    GKeyFile *kf = g_key_file_new();
    GHashTableIter it; gpointer k, v;
    g_hash_table_iter_init(&it, app->policies);
    while (g_hash_table_iter_next(&it, &k, &v)) {
        SitePolicy *p = v;
        const char *g = p->host;
        g_key_file_set_string(kf, g, "ua", p->ua_id);
        g_key_file_set_string(kf, g, "ua_custom", p->ua_custom);
        g_key_file_set_boolean(kf, g, "js", p->js);
        g_key_file_set_boolean(kf, g, "mse", p->mse);
        g_key_file_set_boolean(kf, g, "webgl", p->webgl);
        g_key_file_set_boolean(kf, g, "webaudio", p->webaudio);
        g_key_file_set_boolean(kf, g, "autoplay", p->autoplay);
        g_key_file_set_boolean(kf, g, "smooth", p->smooth);
        g_key_file_set_boolean(kf, g, "audit", p->audit);
        g_key_file_set_boolean(kf, g, "hover_block", p->hover_block);
        g_key_file_set_boolean(kf, g, "adblock", p->adblock);
        g_key_file_set_boolean(kf, g, "spoof", p->spoof);
        g_key_file_set_integer(kf, g, "hw", p->hw);
        g_key_file_set_double(kf, g, "zoom", p->zoom);
        g_key_file_set_integer(kf, g, "dl", p->dl);
        g_key_file_set_integer(kf, g, "ai", p->ai);
        g_key_file_set_boolean(kf, g, "ai_login", p->ai_login);
        g_key_file_set_integer(kf, g, "login", p->login);
    }
    char *path = policy_path();
    char *dir = g_path_get_dirname(path);
    mkdir_p(dir);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(path, data, -1, NULL);
    g_free(data); g_free(dir); g_free(path);
    g_key_file_free(kf);
}

static gboolean kf_bool(GKeyFile *kf, const char *g, const char *k, gboolean def) {
    return g_key_file_has_key(kf, g, k, NULL) ? g_key_file_get_boolean(kf, g, k, NULL) : def;
}

static void policies_load(BrowserApp *app) {
    app->policies = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, policy_free);
    app->policy_default = policy_new("*");
    app->policy_default->builtin = TRUE;
    GKeyFile *kf = g_key_file_new();
    char *path = policy_path();
    gboolean ok = g_key_file_load_from_file(kf, path, G_KEY_FILE_NONE, NULL);
    g_free(path);
    if (ok) {
        gsize n; char **groups = g_key_file_get_groups(kf, &n);
        for (gsize i = 0; i < n; i++) {
            SitePolicy *p = policy_new(groups[i]);
            const char *g = groups[i];
            char *s;
            if ((s = g_key_file_get_string(kf, g, "ua", NULL))) { g_free(p->ua_id); p->ua_id = s; }
            if ((s = g_key_file_get_string(kf, g, "ua_custom", NULL))) { g_free(p->ua_custom); p->ua_custom = s; }
            p->js = kf_bool(kf, g, "js", TRUE);
            p->mse = kf_bool(kf, g, "mse", TRUE);
            p->webgl = kf_bool(kf, g, "webgl", TRUE);
            p->webaudio = kf_bool(kf, g, "webaudio", TRUE);
            p->autoplay = kf_bool(kf, g, "autoplay", FALSE);
            p->smooth = kf_bool(kf, g, "smooth", TRUE);
            p->audit = kf_bool(kf, g, "audit", TRUE);
            p->hover_block = kf_bool(kf, g, "hover_block", TRUE);
            p->adblock = kf_bool(kf, g, "adblock", TRUE);
            p->spoof = kf_bool(kf, g, "spoof", TRUE);
            p->hw = g_key_file_has_key(kf, g, "hw", NULL) ? g_key_file_get_integer(kf, g, "hw", NULL) : 0;
            p->zoom = g_key_file_has_key(kf, g, "zoom", NULL) ? g_key_file_get_double(kf, g, "zoom", NULL) : 0;
            p->dl = g_key_file_has_key(kf, g, "dl", NULL) ? CLAMP(g_key_file_get_integer(kf, g, "dl", NULL), 0, 2) : 0;
            p->ai = g_key_file_has_key(kf, g, "ai", NULL) ? CLAMP(g_key_file_get_integer(kf, g, "ai", NULL), 0, 2) : 1;
            p->ai_login = kf_bool(kf, g, "ai_login", FALSE);
            p->login = g_key_file_has_key(kf, g, "login", NULL) ? CLAMP(g_key_file_get_integer(kf, g, "login", NULL), 0, 2) : 0;
            g_hash_table_replace(app->policies, p->host, p);
        }
        g_strfreev(groups);
    } else {
        /* first run: video sites get a sane preset, everything else keeps v11 behaviour */
        const char *vids[] = { "youtube.com", "tubitv.com", "tubi.tv", "youtube-nocookie.com", NULL };
        for (int i = 0; vids[i]; i++) {
            SitePolicy *p = policy_new(vids[i]);
            policy_video_preset(p);
            g_hash_table_replace(app->policies, p->host, p);
        }
        policies_save(app);
    }
    g_key_file_free(kf);
}

static SitePolicy *policy_lookup(BrowserApp *app, const char *host) {
    const char *p = host;
    while (p && *p) {
        SitePolicy *s = g_hash_table_lookup(app->policies, p);
        if (s) return s;
        const char *d = strchr(p, '.');
        if (!d) break;
        p = d + 1;
    }
    SitePolicy *star = g_hash_table_lookup(app->policies, "*");
    return star ? star : app->policy_default;
}

/* v18: the AI level that applies to a tab: its own override, else the site rule */
static int tab_ai_level(BrowserTab *t) {
    if (t->ai_ovr > 0) return t->ai_ovr - 1;
    return policy_lookup(t->app, t->policy_host)->ai;
}

static const char *policy_ua(const SitePolicy *p) {
    if (!strcmp(p->ua_id, "custom")) return *p->ua_custom ? p->ua_custom : NULL;
    return ua_find(p->ua_id)->ua;
}

static void rebuild_scripts(BrowserTab *t, const SitePolicy *p) {
    WebKitUserContentManager *m = t->ucm;
    webkit_user_content_manager_remove_all_scripts(m);
    struct { const char *src; gboolean on; } list[5];
    const UaPreset *up = ua_find(p->ua_id);
    char *spoof = NULL;
    if (p->spoof && up->platform && strcmp(p->ua_id, "custom"))
        spoof = g_strdup_printf(
            "(function(){var d=function(o,k,v){try{Object.defineProperty(o,k,{get:function(){return v;},configurable:true});}catch(e){}};"
            "d(Navigator.prototype,'platform','%s');d(Navigator.prototype,'vendor','%s');d(Navigator.prototype,'maxTouchPoints',%d);})();",
            up->platform, up->vendor ? up->vendor : "", up->touch);
    list[0].src = JS_PROBE;  list[0].on = TRUE;
    list[1].src = spoof;     list[1].on = spoof != NULL;
    list[2].src = JS_ANOM_SRC;   list[2].on = TRUE;          /* before the audit script: it wraps document.cookie on the prototype */
    list[3].src = JS_AUDIT;  list[3].on = p->audit;
    list[4].src = JS_HOVER;  list[4].on = p->hover_block;
    for (int i = 0; i < 5; i++) {
        if (!list[i].on || !list[i].src) continue;
        WebKitUserScript *s = webkit_user_script_new(list[i].src, WEBKIT_USER_CONTENT_INJECT_ALL_FRAMES,
                                                     WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, NULL, NULL);
        webkit_user_content_manager_add_script(m, s);
        webkit_user_script_unref(s);
    }
    g_free(spoof);
    /* assistant helper (own JS world: the page cannot see or call it) */
    {
        WebKitUserScript *s = webkit_user_script_new_for_world(JS_AI_SRC, WEBKIT_USER_CONTENT_INJECT_TOP_FRAME,
                                                               WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, "acds", NULL, NULL);
        webkit_user_content_manager_add_script(m, s);
        webkit_user_script_unref(s);
    }
    /* login form detection (page world, per-load nonce, top frame only) */
    if (p->login != 2) {
        if (!t->nonce) t->nonce = g_strdup_printf("%08x%08x%08x", g_random_int(), g_random_int(), g_random_int());
        const char *at = strstr(JS_LOGIN_SRC, "@NONCE@");
        char *src = g_strdup_printf("%.*s%s%s", (int)(at - JS_LOGIN_SRC), JS_LOGIN_SRC, t->nonce, at + 7);
        WebKitUserScript *s = webkit_user_script_new(src, WEBKIT_USER_CONTENT_INJECT_TOP_FRAME,
                                                     WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, NULL, NULL);
        webkit_user_content_manager_add_script(m, s);
        webkit_user_script_unref(s);
        g_free(src);
    }
    webkit_user_content_manager_remove_all_filters(m);
    if (p->adblock && t->app->adblock) webkit_user_content_manager_add_filter(m, t->app->adblock);
}

/* settings + scripts for the policy that matches host. Reloads once when the UA changed under a loaded page. */
static void policy_apply(BrowserTab *t, const char *host, gboolean force, gboolean allow_reload) {
    BrowserApp *app = t->app;
    if (host) { g_free(t->policy_host); t->policy_host = g_strdup(host); }
    SitePolicy *p = policy_lookup(app, t->policy_host);
    char *key = g_strdup_printf("%s#%d", p->host, p->rev);
    if (!force && t->applied_key && !strcmp(key, t->applied_key)) { g_free(key); return; }
    WebKitSettings *s = webkit_web_view_get_settings(WEBKIT_WEB_VIEW(t->web_view));
    const char *ua = policy_ua(p);
    gboolean ua_changed = g_strcmp0(ua, t->applied_ua) != 0;
    webkit_settings_set_user_agent(s, ua);
    if (!p->js) {
        webkit_settings_set_enable_javascript(s, FALSE);
    }
    webkit_settings_set_enable_mediasource(s, p->mse);
    webkit_settings_set_enable_webgl(s, p->webgl && !(t->kind == ROUTE_TOR && p->builtin));
    webkit_settings_set_enable_webaudio(s, p->webaudio);
    webkit_settings_set_media_playback_requires_user_gesture(s, !p->autoplay);
    webkit_settings_set_enable_smooth_scrolling(s, p->smooth);
    if (p->hw == 1) webkit_settings_set_hardware_acceleration_policy(s, WEBKIT_HARDWARE_ACCELERATION_POLICY_NEVER);
    else if (p->hw == 2) webkit_settings_set_hardware_acceleration_policy(s, WEBKIT_HARDWARE_ACCELERATION_POLICY_ON_DEMAND);
    else if (p->hw == 3) webkit_settings_set_hardware_acceleration_policy(s, WEBKIT_HARDWARE_ACCELERATION_POLICY_ALWAYS);
    if (p->zoom > 0.1) webkit_web_view_set_zoom_level(WEBKIT_WEB_VIEW(t->web_view), p->zoom);
    if (t->kind == ROUTE_TOR) {
        webkit_settings_set_enable_media_stream(s, FALSE);
#if WEBKIT_CHECK_VERSION(2, 38, 0)
        webkit_settings_set_enable_webrtc(s, FALSE);
#endif
        webkit_settings_set_enable_dns_prefetching(s, FALSE);
        webkit_settings_set_enable_hyperlink_auditing(s, FALSE);
    }
    rebuild_scripts(t, p);
    g_free(t->applied_key); t->applied_key = key;
    g_free(t->applied_ua); t->applied_ua = g_strdup(ua);
    if (allow_reload && ua_changed && !t->reload_guard && webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view)) &&
        !g_str_has_prefix(webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view)), "about:")) {
        t->reload_guard = TRUE;
        webkit_web_view_reload(WEBKIT_WEB_VIEW(t->web_view));
    }
}

/* ------------------------------------------------------------- probe */

static void probe_append_ui(BrowserTab *t, const char *line) {
    BrowserApp *app = t->app;
    if (!app->probe_view || app->probe_tab != t) return;
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->probe_view));
    GtkTextIter e;
    gtk_text_buffer_get_end_iter(b, &e);
    gtk_text_buffer_insert(b, &e, line, -1);
    gtk_text_buffer_insert(b, &e, "\n", 1);
    gtk_text_buffer_get_end_iter(b, &e);
    GtkTextMark *m = gtk_text_buffer_create_mark(b, NULL, &e, FALSE);
    gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(app->probe_view), m, 0, FALSE, 0, 0);
    gtk_text_buffer_delete_mark(b, m);
}

static void probe_add(BrowserTab *t, const char *kind, const char *detail) {
    char *key = g_strdup_printf("%s %s", kind, detail);
    gpointer cnt = g_hash_table_lookup(t->probe_seen, key);
    if (cnt) { g_hash_table_insert(t->probe_seen, key, GINT_TO_POINTER(GPOINTER_TO_INT(cnt) + 1)); return; }
    g_hash_table_insert(t->probe_seen, key, GINT_TO_POINTER(1));
    time_t now = time(NULL); struct tm tmv; char ts[16];
    localtime_r(&now, &tmv); strftime(ts, sizeof ts, "%H:%M:%S", &tmv);
    char *line = g_strdup_printf("%s %-20s %s", ts, kind, detail);
    if (t->probe->len >= 400) g_ptr_array_remove_index(t->probe, 0);
    g_ptr_array_add(t->probe, line);
    probe_append_ui(t, line);
}

static void on_probe_message(WebKitUserContentManager *m, WebKitJavascriptResult *res, gpointer data) {
    TabGuard *g = data;
    BrowserTab *t = g->tab;
    if (!t) return;
    JSCValue *v = webkit_javascript_result_get_js_value(res);
    if (!jsc_value_is_string(v)) return;
    char *s = jsc_value_to_string(v);
    char *bar = strchr(s, '|');
    if (bar) {
        *bar = 0;
        if (!strcmp(s, "env")) {
            g_free(t->env_json); t->env_json = g_strdup(bar + 1);
            if (t->app->probe_tab == t) probe_view_load(t->app, t);
        } else if (!strncmp(s, "anom.", 5)) anomaly_from_js(t, s, bar + 1);
        else probe_add(t, s, bar + 1);
    }
    g_free(s);
}

static void on_res_failed(WebKitWebResource *r, GError *err, gpointer data) {
    TabGuard *g = data;
    if (!g->tab) return;
    char *d = g_strdup_printf("%s  (%s)", webkit_web_resource_get_uri(r), err ? err->message : "?");
    g->tab->res_fail++;
    probe_add(g->tab, "resource.failed", d);
    anomaly_res_failed(g->tab, webkit_web_resource_get_uri(r), err);
    g_free(d);
}

static void on_resource_started(WebKitWebView *v, WebKitWebResource *r, WebKitURIRequest *req, gpointer data) {
    {
        TabGuard *tg = data; const char *pu = webkit_web_view_get_uri(v), *ru = req ? webkit_uri_request_get_uri(req) : NULL;
        if (tg->tab && pu && ru && g_str_has_prefix(pu, "https://") && g_str_has_prefix(ru, "http://")) anomaly_mixed(tg->tab, ru);
    }
    g_signal_connect(r, "failed", G_CALLBACK(on_res_failed), data);
}

/* ---------------------------------------------------- control one-shot */

static gboolean ctl_oneshot(const char *dir, int port, const char *cmd, GString *body) {
    char *cookie = NULL; gsize len = 0;
    char *cp = g_build_filename(dir, "control_auth_cookie", NULL);
    gboolean have = g_file_get_contents(cp, &cookie, &len, NULL) && len == 32;
    g_free(cp);
    if (!have) { g_free(cookie); return FALSE; }
    GSocketClient *cl = g_socket_client_new();
    g_socket_client_set_timeout(cl, 3);
    GSocketConnection *conn = g_socket_client_connect_to_host(cl, "127.0.0.1", port, NULL, NULL);
    g_object_unref(cl);
    gboolean ok = FALSE;
    if (conn) {
        g_socket_set_timeout(g_socket_connection_get_socket(conn), 3);
        GDataInputStream *in = g_data_input_stream_new(g_io_stream_get_input_stream(G_IO_STREAM(conn)));
        g_data_input_stream_set_newline_type(in, G_DATA_STREAM_NEWLINE_TYPE_CR_LF);
        GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
        GString *hex = g_string_new("AUTHENTICATE ");
        for (gsize i = 0; i < len; i++) g_string_append_printf(hex, "%02x", (unsigned char)cookie[i]);
        if (ctl_cmd(out, in, hex->str, NULL)) ok = ctl_cmd(out, in, cmd, body);
        g_string_free(hex, TRUE);
        g_object_unref(in);
        g_object_unref(conn);
    }
    g_free(cookie);
    return ok;
}

/* ---------------------------------------------------------- IP lookup */

static const char *country_name(const char *cc) {
    static const struct { const char *c, *n; } T[] = {
        {"nl","Netherlands"},{"de","Germany"},{"us","United States"},{"gb","United Kingdom"},{"fr","France"},
        {"ca","Canada"},{"se","Sweden"},{"ch","Switzerland"},{"no","Norway"},{"fi","Finland"},{"dk","Denmark"},
        {"at","Austria"},{"be","Belgium"},{"es","Spain"},{"it","Italy"},{"pl","Poland"},{"cz","Czechia"},
        {"ro","Romania"},{"bg","Bulgaria"},{"ua","Ukraine"},{"ru","Russia"},{"lu","Luxembourg"},{"is","Iceland"},
        {"ie","Ireland"},{"pt","Portugal"},{"jp","Japan"},{"sg","Singapore"},{"au","Australia"},{"br","Brazil"},
        {"hk","Hong Kong"},{"md","Moldova"},{"lt","Lithuania"},{"lv","Latvia"},{"ee","Estonia"},{"hu","Hungary"},
        {"sk","Slovakia"},{"rs","Serbia"},{"nz","New Zealand"},{"za","South Africa"},{"in","India"},{"kr","South Korea"} };
    for (guint i = 0; cc && i < G_N_ELEMENTS(T); i++) if (!g_ascii_strcasecmp(cc, T[i].c)) return T[i].n;
    return NULL;
}

typedef struct { TabGuard *g; gboolean tor; char *proxy; char *ctl_dir; int ctl_port; } IpJob;
typedef struct { TabGuard *g; char *ip, *country, *err; gboolean is_tor; } IpRes;

static void ip_job_free(gpointer p) {
    IpJob *j = p;
    g_free(j->proxy); g_free(j->ctl_dir); g_free(j);
}

static char *http_get_tls(const char *host, const char *path, const char *proxy, char **err) {
    GSocketClient *c = g_socket_client_new();
    g_socket_client_set_timeout(c, 25);
    g_socket_client_set_tls(c, TRUE);
    if (proxy) {
        GProxyResolver *r = g_simple_proxy_resolver_new(proxy, NULL);
        g_socket_client_set_proxy_resolver(c, r);
        g_object_unref(r);
        g_socket_client_set_enable_proxy(c, TRUE);
    } else g_socket_client_set_enable_proxy(c, FALSE);
    GError *e = NULL;
    GSocketConnection *conn = g_socket_client_connect_to_host(c, host, 443, NULL, &e);
    g_object_unref(c);
    if (!conn) { if (err) *err = g_strdup(e ? e->message : "connect failed"); g_clear_error(&e); return NULL; }
    GOutputStream *out = g_io_stream_get_output_stream(G_IO_STREAM(conn));
    GInputStream *in = g_io_stream_get_input_stream(G_IO_STREAM(conn));
    char *req = g_strdup_printf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n", path, host);
    gboolean ok = g_output_stream_write_all(out, req, strlen(req), NULL, NULL, &e);
    g_free(req);
    GString *resp = g_string_new(NULL);
    if (ok) {
        char buf[2048]; gssize n;
        while (resp->len < 16384 && (n = g_input_stream_read(in, buf, sizeof buf, NULL, NULL)) > 0)
            g_string_append_len(resp, buf, n);
    }
    g_clear_error(&e);
    g_io_stream_close(G_IO_STREAM(conn), NULL, NULL);
    g_object_unref(conn);
    if (!resp->len) { if (err) *err = g_strdup("empty reply"); g_string_free(resp, TRUE); return NULL; }
    return g_string_free(resp, FALSE);
}

static void ip_thread(GTask *task, gpointer src, gpointer data, GCancellable *c) {
    IpJob *j = data;
    IpRes *r = g_new0(IpRes, 1);
    r->g = j->g;
    char *err = NULL;
    char *body = http_get_tls("check.torproject.org", "/api/ip", j->tor ? j->proxy : NULL, &err);
    if (body) {
        const char *p = strstr(body, "\"IP\":\"");
        if (p) {
            p += 6;
            const char *e = strchr(p, '"');
            if (e && e - p < 64) {
                char *ip = g_strndup(p, e - p);
                if (g_hostname_is_ip_address(ip)) r->ip = ip; else g_free(ip);
            }
        }
        r->is_tor = strstr(body, "\"IsTor\":true") != NULL;
        if (!r->ip) r->err = g_strdup("unexpected reply");
        g_free(body);
    } else r->err = err;
    if (r->ip && j->ctl_dir) {
        GString *b = g_string_new(NULL);
        char *cmd = g_strdup_printf("GETINFO ip-to-country/%s", r->ip);
        if (ctl_oneshot(j->ctl_dir, j->ctl_port, cmd, b)) {
            const char *eq = strchr(b->str, '=');
            if (eq) {
                char cc[4] = {0};
                if (g_ascii_isalpha(eq[1]) && g_ascii_isalpha(eq[2])) { cc[0] = eq[1]; cc[1] = eq[2]; r->country = g_strdup(cc); }
            }
        }
        g_free(cmd); g_string_free(b, TRUE);
    }
    g_task_return_pointer(task, r, NULL);
}

static void ip_ui_update(BrowserTab *t) {
    BrowserApp *app = t->app;
    tab_update_badge(t);
    if (current_tab(app) == t) update_nav_state(app);
}

static void ip_done(GObject *s, GAsyncResult *res, gpointer d) {
    IpRes *r = g_task_propagate_pointer(G_TASK(res), NULL);
    BrowserTab *t = r->g->tab;
    if (t) {
        t->ip_busy = FALSE;
        t->ip_time = g_get_monotonic_time();
        g_free(t->ip); g_free(t->country); g_free(t->ip_status);
        t->ip = r->ip; r->ip = NULL;
        t->country = r->country; r->country = NULL;
        t->ip_is_tor = r->is_tor;
        t->ip_status = r->err; r->err = NULL;
        if (t->ip) {
            char *m = g_strdup_printf("[%s] tab sees %s%s%s%s", route_name(t->kind), t->ip,
                t->country ? " (" : "", t->country ? t->country : "", t->country ? ")" : "");
            char *m2 = g_strdup_printf("%s, Tor exit: %s", m, t->ip_is_tor ? "yes" : "no");
            append_security_log(t->app, "IDENTITY", m2, 0);
            g_free(m); g_free(m2);
        }
        ip_ui_update(t);
    }
    g_free(r->ip); g_free(r->country); g_free(r->err); g_free(r);
}

static void ip_refresh(BrowserTab *t, gboolean force) {
    BrowserApp *app = t->app;
    if (!app->ip_lookup || t->ip_busy) return;
    if (!force && t->ip_time && g_get_monotonic_time() - t->ip_time < 25 * G_USEC_PER_SEC) return;
    if (t->kind == ROUTE_TOR && (!t->node || t->node->state != TOR_RUNNING)) {
        g_free(t->ip_status); t->ip_status = g_strdup("waiting for Tor to bootstrap");
        return;
    }
    IpJob *j = g_new0(IpJob, 1);
    j->g = t->guard;
    j->tor = t->kind == ROUTE_TOR;
    if (j->tor) j->proxy = g_strdup_printf("socks5://%s:x@127.0.0.1:%d", t->socks_user, t->node->socks_port);
    TorNode *cn = NULL;
    if (t->node && !t->node->external && t->node->state == TOR_RUNNING && t->node->ctrl_ok) cn = t->node;
    for (guint i = 0; !cn && i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        if (!n->external && n->state == TOR_RUNNING && n->ctrl_ok) cn = n;
    }
    if (cn) { j->ctl_dir = g_strdup(cn->dir); j->ctl_port = cn->ctrl_port; }
    t->ip_busy = TRUE;
    GTask *task = g_task_new(NULL, NULL, ip_done, NULL);
    g_task_set_task_data(task, j, ip_job_free);
    g_task_run_in_thread(task, ip_thread);
    g_object_unref(task);
}

static void refresh_node_tabs(TorNode *n) {
    BrowserApp *app = n->app;
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    for (gint i = 0; i < total; i++) {
        BrowserTab *t = tab_at(app, i);
        if (t && t->kind == ROUTE_TOR && t->node == n) ip_refresh(t, TRUE);
    }
}

static char *tab_ip_line(BrowserTab *t, gboolean markup) {
    char *r;
    if (!t->ip) r = g_strdup(t->ip_status ? t->ip_status : (t->ip_busy ? "looking up..." : "unknown"));
    else {
        const char *cn = t->country ? country_name(t->country) : NULL;
        char *cc = t->country ? g_ascii_strup(t->country, -1) : NULL;
        r = g_strdup_printf("%s%s%s%s%s", t->ip, cc ? "  " : "", cc ? cc : "", cn ? " " : "", cn ? cn : "");
        g_free(cc);
    }
    if (markup) { char *m = g_markup_escape_text(r, -1); g_free(r); r = m; }
    return r;
}

/* --------------------------------------------------- certificate audit */

static char *audit_log_path(void) {
    return g_build_filename(g_get_user_data_dir(), "acds_browser", "cert_audit.log", NULL);
}

static void audit_write(BrowserApp *app, const char *line) {
    char *p = audit_log_path();
    char *dir = g_path_get_dirname(p);
    mkdir_p(dir);
    FILE *f = fopen(p, "a");
    time_t now = time(NULL); struct tm tmv; char ts[32];
    localtime_r(&now, &tmv); strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S", &tmv);
    if (f) { fprintf(f, "%s %s\n", ts, line); fclose(f); }
    if (app->cert_view) {
        GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->cert_view));
        GtkTextIter e; gtk_text_buffer_get_end_iter(b, &e);
        char *l = g_strdup_printf("%s %s\n", ts, line);
        gtk_text_buffer_insert(b, &e, l, -1);
        g_free(l);
    }
    g_free(dir); g_free(p);
}

static char *tls_flags_str(GTlsCertificateFlags f) {
    if (!f) return g_strdup("none (chain and name verified)");
    GString *g = g_string_new(NULL);
#define F(x, n) if (f & x) { if (g->len) g_string_append(g, ", "); g_string_append(g, n); }
    F(G_TLS_CERTIFICATE_UNKNOWN_CA, "unknown CA")
    F(G_TLS_CERTIFICATE_BAD_IDENTITY, "name mismatch")
    F(G_TLS_CERTIFICATE_NOT_ACTIVATED, "not yet valid")
    F(G_TLS_CERTIFICATE_EXPIRED, "expired")
    F(G_TLS_CERTIFICATE_REVOKED, "revoked")
    F(G_TLS_CERTIFICATE_INSECURE, "insecure algorithm")
    F(G_TLS_CERTIFICATE_GENERIC_ERROR, "generic error")
#undef F
    return g_string_free(g, FALSE);
}

static void cert_clear(BrowserTab *t) {
    g_clear_object(&t->cert);
    g_free(t->cert_sha); t->cert_sha = NULL;
    g_free(t->cert_host); t->cert_host = NULL;
    g_free(t->cert_path); t->cert_path = NULL;
    g_free(t->cert_subject); t->cert_subject = NULL;
    g_free(t->cert_issuer); t->cert_issuer = NULL;
    g_free(t->cert_valid); t->cert_valid = NULL;
}

static void cert_checkin(BrowserTab *t, const char *why) {
    if (!t->cert_sha) return;
    char *line = g_strdup_printf("CHECKIN  sha256=%s host=%s tab=%u route=%s held=%.1fs pages=%u why=%s",
        t->cert_sha, t->cert_host ? t->cert_host : "?", t->serial, route_name(t->kind),
        (g_get_monotonic_time() - t->cert_t0) / 1e6, t->cert_pages, why);
    audit_write(t->app, line);
    g_free(line);
    cert_clear(t);
}

static void cert_capture(BrowserTab *t) {
    WebKitWebView *wv = WEBKIT_WEB_VIEW(t->web_view);
    const char *uri = webkit_web_view_get_uri(wv);
    GTlsCertificate *cert = NULL;
    GTlsCertificateFlags fl = 0;
    if (!uri || !g_str_has_prefix(uri, "https://") || !webkit_web_view_get_tls_info(wv, &cert, &fl) || !cert) {
        cert_checkin(t, "left-https");
        return;
    }
    char *host = host_of_url(uri);
    GByteArray *der = NULL;
    g_object_get(cert, "certificate", &der, NULL);
    if (!der) { g_free(host); return; }
    char *sha = g_compute_checksum_for_data(G_CHECKSUM_SHA256, der->data, der->len);
    if (t->cert_sha && !strcmp(sha, t->cert_sha) && !g_strcmp0(host, t->cert_host)) {
        t->cert_pages++;
        t->tls_flags = fl;
        g_free(sha); g_free(host); g_byte_array_unref(der);
        return;
    }
    char *old_host = g_strdup(t->cert_host); gboolean had_cert = t->cert_sha != NULL;
    cert_checkin(t, "cert-change");
    t->cert = g_object_ref(cert);
    t->tls_flags = fl;
    t->cert_sha = sha;
    t->cert_host = host;
    if (had_cert && old_host && !g_strcmp0(old_host, host)) anomaly_cert_changed(t, host);
    g_free(old_host);
    t->cert_t0 = g_get_monotonic_time();
    t->cert_pages = 1;
    t->cert_uses++;
    g_byte_array_unref(der);
#if GLIB_CHECK_VERSION(2, 70, 0)
    t->cert_subject = g_strdup(g_tls_certificate_get_subject_name(cert));
    t->cert_issuer = g_strdup(g_tls_certificate_get_issuer_name(cert));
    GDateTime *a = g_tls_certificate_get_not_valid_before(cert), *b = g_tls_certificate_get_not_valid_after(cert);
    if (a && b) {
        char *sa = g_date_time_format(a, "%Y-%m-%d"), *sb = g_date_time_format(b, "%Y-%m-%d");
        GDateTime *nowd = g_date_time_new_now_utc();
        gint64 days = (g_date_time_to_unix(b) - g_date_time_to_unix(nowd)) / 86400;
        t->cert_valid = g_strdup_printf("%s to %s  (%" G_GINT64_FORMAT " days left)", sa, sb, days);
        anomaly_cert_info(t, days, g_date_time_to_unix(a));
        g_date_time_unref(nowd); g_free(sa); g_free(sb);
    }
    if (a) g_date_time_unref(a);
    if (b) g_date_time_unref(b);
#endif
    /* keep a copy of the certificate on disk */
    char *pem = NULL;
    g_object_get(cert, "certificate-pem", &pem, NULL);
    char *dir = g_build_filename(g_get_user_data_dir(), "acds_browser", "certs", NULL);
    mkdir_p(dir);
    t->cert_path = g_strdup_printf("%s/%s.pem", dir, t->cert_sha);
    if (pem && !g_file_test(t->cert_path, G_FILE_TEST_EXISTS)) g_file_set_contents(t->cert_path, pem, -1, NULL);
    g_free(pem); g_free(dir);
    char *fs = tls_flags_str(fl);
    char *line = g_strdup_printf("CHECKOUT sha256=%s host=%s tab=%u route=%s tls_errors=%s subject=\"%s\" issuer=\"%s\" file=%s",
        t->cert_sha, t->cert_host, t->serial, route_name(t->kind), fs,
        t->cert_subject ? t->cert_subject : "?", t->cert_issuer ? t->cert_issuer : "?", t->cert_path);
    audit_write(t->app, line);
    g_free(line); g_free(fs);
}

static gboolean on_tls_errors(WebKitWebView *wv, const char *uri, GTlsCertificate *cert, GTlsCertificateFlags errors, gpointer data) {
    TabGuard *g = data;
    if (!g->tab) return FALSE;
    char *host = host_of_url(uri), *fs = tls_flags_str(errors);
    char *line = g_strdup_printf("TLS-FAIL host=%s tab=%u route=%s errors=%s (load refused)", host ? host : uri,
                                 g->tab->serial, route_name(g->tab->kind), fs);
    audit_write(g->tab->app, line);
    append_security_log(g->tab->app, "CERT AUDIT", line, 1);
    anomaly_tls_failed(g->tab, host ? host : uri, fs);
    g_free(line); g_free(fs); g_free(host);
    return FALSE;
}

/* --------------------------------------------------- tab popover */

static char *fmt_dur(gint64 us) {
    gint64 s = us / G_USEC_PER_SEC;
    if (s >= 3600) return g_strdup_printf("%d h %02d m %02d s", (int)(s / 3600), (int)(s / 60 % 60), (int)(s % 60));
    return g_strdup_printf("%d m %02d s", (int)(s / 60), (int)(s % 60));
}

static void popover_refresh(BrowserTab *t) {
    if (!t->pop_ident) return;
    BrowserApp *app = t->app;
    char *host = tab_host(t);
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    char *ipl = tab_ip_line(t, TRUE);
    char *u = g_markup_escape_text(uri ? uri : "", -1);
    char *prof = g_markup_escape_text(t->kind == ROUTE_TOR && t->node ? t->node->name : "-", -1);
    char *ident = g_strdup_printf(
        "<b>URL</b>  %s\n<b>Container</b>  %s   <b>Tor profile</b>  %s\n<b>%s</b>  %s\n<b>Tor exit check</b>  %s",
        u, route_name(t->kind), prof,
        t->kind == ROUTE_TOR ? "Exit IP (what sites see)" : "Your IP (what sites see)", ipl,
        !t->ip ? "-" : (t->ip_is_tor ? "yes, traffic leaves through a Tor exit" : "no, not a Tor exit"));
    gtk_label_set_markup(GTK_LABEL(t->pop_ident), ident);
    g_free(ident); g_free(u); g_free(prof); g_free(ipl);

    GString *c = g_string_new(NULL);
    if (t->cert_sha) {
        char *fs = tls_flags_str(t->tls_flags);
        char *sub = g_markup_escape_text(t->cert_subject ? t->cert_subject : "(n/a on this GLib)", -1);
        char *iss = g_markup_escape_text(t->cert_issuer ? t->cert_issuer : "(n/a on this GLib)", -1);
        char *val = g_markup_escape_text(t->cert_valid ? t->cert_valid : "(n/a)", -1);
        char *held = fmt_dur(g_get_monotonic_time() - t->cert_t0);
        char *path = g_markup_escape_text(t->cert_path ? t->cert_path : "", -1);
        g_string_append_printf(c, "<b>Subject</b>  %s\n<b>Issuer</b>  %s\n<b>Valid</b>  %s\n<b>SHA-256</b>  <tt>%s</tt>\n"
            "<b>TLS errors</b>  %s\n<b>Checked out</b>  %s ago, %u page(s) on this certificate\n<b>Stored at</b>  %s",
            sub, iss, val, t->cert_sha, fs, held, t->cert_pages, path);
        g_free(fs); g_free(sub); g_free(iss); g_free(val); g_free(held); g_free(path);
    } else
        g_string_append(c, "No TLS certificate: this page is not https (or has not loaded yet).");
    gtk_label_set_markup(GTK_LABEL(t->pop_cert), c->str);
    g_string_free(c, TRUE);

    gint64 now = g_get_monotonic_time();
    gint64 active = t->active_acc_us + (t->active_since_us ? now - t->active_since_us : 0);
    char *open_for = fmt_dur(now - t->opened_us), *act = fmt_dur(active), *pg = fmt_dur(t->page_t0_us ? now - t->page_t0_us : 0);
    struct tm tmv; localtime_r(&t->opened_wall, &tmv); char ots[32]; strftime(ots, sizeof ots, "%H:%M:%S", &tmv);
    char *tim = g_strdup_printf(
        "<b>Checked in (opened)</b>  %s\n<b>Open for</b>  %s    <b>Active</b>  %s\n<b>Current page</b>  %s    <b>Pages</b>  %u\n"
        "<b>Certificates used</b>  %u    <b>Failed resources</b>  %u\n<b>Probe events</b>  %u",
        ots, open_for, act, pg, t->pages, t->cert_uses, t->res_fail, t->probe->len);
    gtk_label_set_markup(GTK_LABEL(t->pop_timing), tim);
    g_free(open_for); g_free(act); g_free(pg); g_free(tim);

    SitePolicy *p = policy_lookup(app, host);
    const UaPreset *up = ua_find(p->ua_id);
    char *ph = g_markup_escape_text(p->builtin && !strcmp(p->host, "*") ? "(default, no saved rule)" : p->host, -1);
    char *pol = g_strdup_printf("<b>Rule</b>  %s\n<b>User agent</b>  %s\n<b>JS</b> %s  <b>MSE</b> %s  <b>WebGL</b> %s  <b>autoplay</b> %s\n"
        "<b>hover-block</b> %s  <b>adblock</b> %s  <b>HW accel</b> %s",
        ph, up->label, p->js ? "on" : "off", p->mse ? "on" : "off", p->webgl ? "on" : "off", p->autoplay ? "on" : "off",
        p->hover_block ? "on" : "off", p->adblock ? "on" : "off",
        p->hw == 1 ? "never (software)" : p->hw == 2 ? "on demand" : p->hw == 3 ? "always" : "default");
    gtk_label_set_markup(GTK_LABEL(t->pop_policy), pol);
    g_free(pol); g_free(ph); g_free(host);
}

static gboolean pop_tick(gpointer data) {
    TabGuard *g = data;
    BrowserTab *t = g->tab;
    if (!t || !t->popover || !gtk_widget_get_visible(t->popover)) { if (t) t->pop_timer = 0; return G_SOURCE_REMOVE; }
    popover_refresh(t);
    return G_SOURCE_CONTINUE;
}

static void on_pop_refresh_ip(GtkButton *b, gpointer d) { BrowserTab *t = d; ip_refresh(t, TRUE); popover_refresh(t); }
static void on_pop_edit(GtkButton *b, gpointer d) {
    BrowserTab *t = d;
    gtk_widget_hide(t->popover);
    BrowserApp *app = t->app;
    gtk_notebook_set_current_page(GTK_NOTEBOOK(app->notebook), gtk_notebook_page_num(GTK_NOTEBOOK(app->notebook), t->page));
    show_right_page(app, "site");
    site_sync_from_tab(app);
}
static void on_pop_check_tab(GtkButton *b, gpointer d) {
    BrowserTab *t = d;
    create_new_tab(t->app, "https://check.torproject.org/", t->kind, t->node);
}

static void on_openssl_done(GObject *src, GAsyncResult *res, gpointer data) {
    TabGuard *g = data;
    char *out = NULL, *err = NULL;
    GError *e = NULL;
    g_subprocess_communicate_utf8_finish(G_SUBPROCESS(src), res, &out, &err, &e);
    BrowserTab *t = g->tab;
    if (t && t->pop_details) {
        const char *txt = out && *out ? out : (e ? e->message : (err ? err : "no output"));
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(t->pop_details)), txt, -1);
    }
    g_free(out); g_free(err); g_clear_error(&e);
    g_object_unref(src);
}

static void on_pop_details(GtkButton *b, gpointer d) {
    BrowserTab *t = d;
    if (!t->cert_path) return;
    GError *e = NULL;
    GSubprocess *p = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_MERGE, &e,
        "openssl", "x509", "-in", t->cert_path, "-noout", "-text", "-fingerprint", "-sha256", NULL);
    if (!p) {
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(t->pop_details)),
            e ? e->message : "cannot run openssl (install the openssl command line tool)", -1);
        g_clear_error(&e);
        return;
    }
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(t->pop_details)), "running openssl...", -1);
    g_subprocess_communicate_utf8_async(p, NULL, NULL, on_openssl_done, t->guard);
}

static GtkWidget *pop_section(const char *title, GtkWidget **label_out, gboolean open) {
    GtkWidget *e = gtk_expander_new(title);
    GtkWidget *l = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(l), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(l), 62);
    gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    gtk_expander_set_expanded(GTK_EXPANDER(e), open);
    gtk_container_add(GTK_CONTAINER(e), l);
    *label_out = l;
    return e;
}

static void tab_popover_toggle(BrowserTab *t) {
    if (t->popover && gtk_widget_get_visible(t->popover)) { gtk_popover_popdown(GTK_POPOVER(t->popover)); return; }
    if (!t->popover) {
        t->popover = gtk_popover_new(t->event_box);
        gtk_popover_set_modal(GTK_POPOVER(t->popover), FALSE);      /* non-modal: keep working in the page */
        gtk_popover_set_position(GTK_POPOVER(t->popover), GTK_POS_BOTTOM);
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        gtk_container_set_border_width(GTK_CONTAINER(box), 10);
        GtkWidget *hdr = gtk_label_new("Site data");
        gtk_style_context_add_class(gtk_widget_get_style_context(hdr), "acds-title");
        gtk_label_set_xalign(GTK_LABEL(hdr), 0);
        t->pop_hdr = hdr;
        gtk_box_pack_start(GTK_BOX(box), hdr, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), pop_section("Identity and route", &t->pop_ident, TRUE), FALSE, FALSE, 0);
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *b1 = gtk_button_new_with_label("Refresh IP");
        GtkWidget *b2 = gtk_button_new_with_label("Verify in a new tab");
        g_signal_connect(b1, "clicked", G_CALLBACK(on_pop_refresh_ip), t);
        g_signal_connect(b2, "clicked", G_CALLBACK(on_pop_check_tab), t);
        gtk_box_pack_start(GTK_BOX(row), b1, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(row), b2, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), pop_section("Certificate", &t->pop_cert, TRUE), FALSE, FALSE, 0);
        GtkWidget *b3 = gtk_button_new_with_label("Full certificate (openssl)");
        g_signal_connect(b3, "clicked", G_CALLBACK(on_pop_details), t);
        t->pop_details = gtk_text_view_new();
        gtk_text_view_set_editable(GTK_TEXT_VIEW(t->pop_details), FALSE);
        gtk_text_view_set_monospace(GTK_TEXT_VIEW(t->pop_details), TRUE);
        GtkWidget *dsw = gtk_scrolled_window_new(NULL, NULL);
        gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(dsw), 140);
        gtk_container_add(GTK_CONTAINER(dsw), t->pop_details);
        GtkWidget *dbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
        gtk_box_pack_start(GTK_BOX(dbox), b3, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(dbox), dsw, TRUE, TRUE, 0);
        GtkWidget *dexp = gtk_expander_new("Certificate details");
        gtk_container_add(GTK_CONTAINER(dexp), dbox);
        gtk_box_pack_start(GTK_BOX(box), dexp, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), pop_section("Check-in / check-out and activity", &t->pop_timing, TRUE), FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), pop_section("Site policy", &t->pop_policy, TRUE), FALSE, FALSE, 0);
        GtkWidget *edit = gtk_button_new_with_label("Edit site settings...");
        g_signal_connect(edit, "clicked", G_CALLBACK(on_pop_edit), t);
        gtk_box_pack_start(GTK_BOX(box), edit, FALSE, FALSE, 0);
        gtk_widget_set_size_request(box, 440, -1);
        gtk_container_add(GTK_CONTAINER(t->popover), box);
        gtk_widget_show_all(box);
    }
    char *host = tab_host(t);
    char *h = g_strdup_printf("%s", host ? host : "(no page)");
    gtk_label_set_text(GTK_LABEL(t->pop_hdr), h);
    g_free(h); g_free(host);
    ip_refresh(t, FALSE);
    popover_refresh(t);
    gtk_popover_popup(GTK_POPOVER(t->popover));
    if (!t->pop_timer) t->pop_timer = g_timeout_add_seconds(1, pop_tick, t->guard);
}

static gboolean click_timer_cb(gpointer data) {
    TabGuard *g = data;
    if (g->tab) g->tab->click_timer = 0;      /* single left click: nothing (the popout lives on the right-click menu) */
    return G_SOURCE_REMOVE;
}

static gboolean close_idle_cb(gpointer data) {
    TabGuard *g = data;
    if (g->tab) on_close_tab_button_clicked(NULL, g->tab);
    return G_SOURCE_REMOVE;
}

static gboolean popover_idle_cb(gpointer data) {
    TabGuard *g = data;
    if (g->tab) tab_popover_toggle(g->tab);
    return G_SOURCE_REMOVE;
}
static void tab_menu_info(GtkMenuItem *mi, gpointer d) { TabGuard *g = d; if (g->tab) g_idle_add(popover_idle_cb, g); }
static void tab_menu_close(GtkMenuItem *mi, gpointer d) { TabGuard *g = d; if (g->tab) g_idle_add(close_idle_cb, g); }
static gboolean menu_destroy_idle(gpointer m) { gtk_widget_destroy(GTK_WIDGET(m)); g_object_unref(m); return G_SOURCE_REMOVE; }
static void tab_menu_done(GtkMenuShell *m, gpointer d) { g_object_ref(m); g_idle_add(menu_destroy_idle, m); }

static void tab_context_menu(BrowserTab *t, GdkEventButton *ev) {
    GtkWidget *menu = gtk_menu_new();
    pn_tab_menu_items(menu, t);                    /* v17: split screen, sliding panel, arrange */
    hud_tab_menu_items(menu, t);                   /* v18: AI level for this tab, security events */
    GtkWidget *i1 = gtk_menu_item_new_with_label("Connection info / site data...");
    GtkWidget *i2 = gtk_menu_item_new_with_label("Close tab");
    g_signal_connect(i1, "activate", G_CALLBACK(tab_menu_info), t->guard);
    g_signal_connect(i2, "activate", G_CALLBACK(tab_menu_close), t->guard);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), i1);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), i2);
    g_signal_connect(menu, "deactivate", G_CALLBACK(tab_menu_done), NULL);
    gtk_widget_show_all(menu);
    gtk_menu_popup_at_pointer(GTK_MENU(menu), (GdkEvent *)ev);
}

static gboolean on_tab_press(GtkWidget *w, GdkEventButton *ev, gpointer data) {
    BrowserTab *t = data;
    if (ev->button == 3 && ev->type == GDK_BUTTON_PRESS) { tab_context_menu(t, ev); return TRUE; }
    if (ev->button != 1) return FALSE;
    if (ev->type == GDK_2BUTTON_PRESS || ev->type == GDK_3BUTTON_PRESS) return TRUE;   /* handled on the 2nd plain press */
    if (ev->type != GDK_BUTTON_PRESS) return FALSE;
    if (t->click_timer) {                  /* second press inside the window = double click: close and clean up */
        g_source_remove(t->click_timer);
        t->click_timer = 0;
        g_idle_add(close_idle_cb, t->guard);
        return TRUE;
    }
    guint dc = 400;
    g_object_get(gtk_settings_get_default(), "gtk-double-click-time", &dc, NULL);
    t->click_timer = g_timeout_add(dc + 40, click_timer_cb, t->guard);
    return FALSE;
}

static gboolean on_tab_tooltip(GtkWidget *w, gint x, gint y, gboolean kb, GtkTooltip *tip, gpointer data) {
    BrowserTab *t = data;
    ip_refresh(t, FALSE);
    const char *title = webkit_web_view_get_title(WEBKIT_WEB_VIEW(t->web_view));
    char *ipl = tab_ip_line(t, TRUE);
    char *ti = g_markup_escape_text(title && *title ? title : "(untitled)", -1);
    char *m = g_strdup_printf("<b>%s</b>\n%s tab%s%s\n%s  <b>%s</b>%s\n<i>right-click: connection info    double-click: close</i>",
        ti, route_name(t->kind), t->kind == ROUTE_TOR && t->node ? " via " : "",
        t->kind == ROUTE_TOR && t->node ? t->node->name : "",
        t->kind == ROUTE_TOR ? "Exit IP" : "Your IP", ipl,
        t->ip && t->ip_is_tor ? "  (Tor exit)" : "");
    gtk_tooltip_set_markup(tip, m);
    g_free(ipl); g_free(ti); g_free(m);
    return TRUE;
}

static void tab_load(BrowserTab *t, const char *url) {
    char *h = host_of_url(url);
    policy_apply(t, h, FALSE, FALSE);
    g_free(h);
    webkit_web_view_load_uri(WEBKIT_WEB_VIEW(t->web_view), url);
}

static void ip_tick(BrowserApp *app) {
    BrowserTab *t = current_tab(app);
    if (t) ip_refresh(t, FALSE);
}

static void nav_show_tab(BrowserApp *app, BrowserTab *t);

static void tab_update_badge(BrowserTab *t) {
    GtkStyleContext *sc = gtk_widget_get_style_context(t->badge);
    gtk_style_context_remove_class(sc, "route-direct");
    gtk_style_context_remove_class(sc, "route-iso");
    gtk_style_context_remove_class(sc, "route-tor");
    char *cc = (t->country && strlen(t->country) == 2) ? g_ascii_strup(t->country, -1) : NULL;
    gboolean text_in_badge = g_flag_mode == FLAGS_TEXT;      /* flags / flag+text show the country in the chip instead */
    char *s;
    if (t->kind == ROUTE_TOR) {
        gtk_style_context_add_class(sc, "route-tor");
        if (cc) s = g_strdup(text_in_badge ? "TOR" : "TOR");
        else s = g_strdup_printf("TOR %s", t->node && *t->node->countries ? t->node->countries : "");
        if (cc && text_in_badge) { g_free(s); s = g_strdup_printf("TOR %s", cc); }
        g_strstrip(s);
    } else if (t->kind == ROUTE_ISOLATED) {
        gtk_style_context_add_class(sc, "route-iso");
        s = (cc && text_in_badge) ? g_strdup_printf("ISO %s", cc) : g_strdup("ISO");
    } else {
        gtk_style_context_add_class(sc, "route-direct");
        s = (cc && text_in_badge) ? g_strdup_printf("DIR %s", cc) : g_strdup("DIR");
    }
    gtk_label_set_text(GTK_LABEL(t->badge), s);
    if (t->flag_chip) cc_chip_set(t->flag_chip, cc && !text_in_badge ? t->country : NULL);
    g_free(s); g_free(cc);
    pn_tab_sync(t);
}

static void nav_show_tab(BrowserApp *app, BrowserTab *t) {
    if (!t) return;
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    if (!gtk_widget_has_focus(app->url_entry)) gtk_entry_set_text(GTK_ENTRY(app->url_entry), uri ? uri : "");
    char *z = g_strdup_printf("%d%%", (int)round(webkit_web_view_get_zoom_level(WEBKIT_WEB_VIEW(t->web_view)) * 100));
    gtk_button_set_label(GTK_BUTTON(app->zoom_btn), z);
    g_free(z);
    char *r = t->kind == ROUTE_TOR ? g_strdup_printf("%s: %s", route_name(t->kind), t->node ? t->node->name : "?") : g_strdup(route_name(t->kind));
    gtk_button_set_label(GTK_BUTTON(app->route_btn), r);
    g_free(r);
    GtkStyleContext *sc = gtk_widget_get_style_context(app->route_btn);
    gtk_style_context_remove_class(sc, "route-direct");
    gtk_style_context_remove_class(sc, "route-iso");
    gtk_style_context_remove_class(sc, "route-tor");
    gtk_style_context_add_class(sc, t->kind == ROUTE_TOR ? "route-tor" : t->kind == ROUTE_ISOLATED ? "route-iso" : "route-direct");
    char *ipl = tab_ip_line(t, FALSE);
    const char *cn_ = t->country ? country_name(t->country) : NULL;
    char *lab = t->ip ? g_strdup_printf("IP %s%s%s", t->ip, cn_ ? "  " : "", cn_ ? cn_ : "") : g_strdup_printf("IP %s", t->ip_busy ? "..." : "?");
    if (app->ip_chip) cc_chip_set(app->ip_chip, t->ip ? t->country : NULL);
    gtk_label_set_text(GTK_LABEL(app->ip_label), lab);
    gtk_widget_set_tooltip_text(app->ip_label, t->ip ? "What websites see for the current tab" : ipl);
    g_free(ipl); g_free(lab);
    login_tab_changed(app);
    anomaly_tab_changed(app);
    cookies_tab_changed(app);
}

static void update_nav_state(BrowserApp *app) { nav_show_tab(app, current_tab(app)); }

static void tab_free(BrowserTab *t) {
    BrowserApp *app = t->app;
    if (t->click_timer) g_source_remove(t->click_timer);
    if (t->pop_timer) g_source_remove(t->pop_timer);
    cert_checkin(t, "tab-closed");
    if (app->active_tab == t) app->active_tab = NULL;
    if (app->probe_tab == t) probe_view_load(app, NULL);
    if (t->popover) gtk_widget_destroy(t->popover);
    ai_tab_closing(t);
    anomaly_tab_closing(t);
    t->guard->tab = NULL;           /* in-flight jobs and signals see NULL; the 8-byte guard is intentionally left */
    g_free(t->pending_url); g_free(t->socks_user); g_free(t->applied_key); g_free(t->applied_ua); g_free(t->policy_host);
    g_free(t->ip); g_free(t->country); g_free(t->ip_status); g_free(t->env_json); g_free(t->nonce); g_free(t->autofilled_uri);
    g_ptr_array_free(t->probe, TRUE);
    g_hash_table_destroy(t->probe_seen);
    g_clear_object(&t->ctx);
    g_free(t);
}

static void on_close_tab_button_clicked(GtkWidget *button, gpointer data) {
    BrowserTab *tab = data;
    BrowserApp *app = tab->app;
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    for (gint i = 0; i < total; i++) {
        if (gtk_notebook_get_nth_page(GTK_NOTEBOOK(app->notebook), i) == tab->page) {
            g_signal_handlers_disconnect_by_data(tab->web_view, tab);
            webkit_web_view_stop_loading(WEBKIT_WEB_VIEW(tab->web_view));
            pn_tab_closing(tab);
            hud_tab_closing(tab);
            if (app->prev_tab == tab) app->prev_tab = NULL;
            g_object_set_data(G_OBJECT(tab->page), "tab_ptr", NULL);
            gtk_notebook_remove_page(GTK_NOTEBOOK(app->notebook), i);
            append_security_log(app, "TAB RUNTIME", "Tab closed, its storage context discarded.", 0);
            tab_free(tab);
            if (gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)) == 0)
                create_new_tab(app, DEFAULT_URL, ROUTE_DIRECT, NULL);
            return;
        }
    }
}

static char *normalize_input(const char *in) {
    char *s = g_strstrip(g_strdup(in ? in : ""));
    if (!*s) { g_free(s); return g_strdup("about:blank"); }
    if (g_str_has_prefix(s, "http://") || g_str_has_prefix(s, "https://") || g_str_has_prefix(s, "file://") ||
        g_str_has_prefix(s, "about:")) return s;
    if (!strchr(s, ' ') && (strchr(s, '.') || g_str_has_prefix(s, "localhost"))) {
        char *r = g_strdup_printf("https://%s", s);
        g_free(s);
        return r;
    }
    char *esc = g_uri_escape_string(s, NULL, TRUE);
    char *r = g_strconcat(SEARCH_URL, esc, NULL);
    g_free(esc); g_free(s);
    return r;
}

static void tab_navigate(BrowserTab *t, const char *url) {
    if (t->kind == ROUTE_TOR && t->node && t->node->state != TOR_RUNNING) {
        g_free(t->pending_url);
        t->pending_url = g_strdup(url);
        if (t->node->state != TOR_STARTING) tor_node_start(t->node);
        return;
    }
    tab_load(t, url);
}

static void on_url_activate(GtkEntry *entry, gpointer user_data) {
    BrowserApp *app = user_data;
    BrowserTab *t = current_tab(app);
    if (!t) return;
    char *u = normalize_input(gtk_entry_get_text(entry));
    tab_navigate(t, u);
    g_free(u);
    gtk_widget_grab_focus(t->web_view);
}

static gboolean focus_idle(gpointer data) {
    TabGuard *g = data;
    BrowserTab *t = g->tab;
    if (t && current_tab(t->app) == t && !gtk_widget_has_focus(t->app->url_entry))
        gtk_widget_grab_focus(t->web_view);
    return G_SOURCE_REMOVE;
}

static void on_tab_changed(GtkNotebook *nb, GtkWidget *page, guint page_num, gpointer user_data) {
    BrowserApp *app = user_data;
    BrowserTab *tab = g_object_get_data(G_OBJECT(page), "tab_ptr");
    gint64 now = g_get_monotonic_time();
    if (app->active_tab && app->active_tab->active_since_us) {
        app->active_tab->active_acc_us += now - app->active_tab->active_since_us;
        app->active_tab->active_since_us = 0;
    }
    if (app->active_tab && app->active_tab != tab) app->prev_tab = app->active_tab;
    app->active_tab = tab;
    pn_on_tab_selected(app, tab);
    if (tab) {
        tab->active_since_us = now;
        nav_show_tab(app, tab);
        ip_refresh(tab, FALSE);
        probe_view_load(app, tab);
        g_idle_add(focus_idle, tab->guard);       /* keyboard goes to the page, so player controls work */
    }
}

static void web_view_title_changed(WebKitWebView *web_view, GParamSpec *pspec, gpointer user_data) {
    BrowserTab *tab = user_data;
    const char *title = webkit_web_view_get_title(web_view);
    if (title && *title && tab->tab_label) {
        if (g_utf8_strlen(title, -1) > MAX_TAB_TITLE_LEN) {
            char *cut = g_utf8_substring(title, 0, MAX_TAB_TITLE_LEN);
            char *s = g_strconcat(cut, "...", NULL);
            gtk_label_set_text(GTK_LABEL(tab->tab_label), s);
            g_free(cut); g_free(s);
        } else gtk_label_set_text(GTK_LABEL(tab->tab_label), title);
        pn_tab_sync(tab);
    }
}

static void purge_browser_storage_profiles(WebKitWebView *web_view, BrowserApp *app) {
    WebKitWebsiteDataManager *manager = webkit_web_view_get_website_data_manager(web_view);
    if (webkit_website_data_manager_is_ephemeral(manager)) return;
    webkit_website_data_manager_clear(manager,
        WEBKIT_WEBSITE_DATA_WEBSQL_DATABASES | WEBKIT_WEBSITE_DATA_INDEXEDDB_DATABASES | WEBKIT_WEBSITE_DATA_HSTS_CACHE,
        0, NULL, NULL, NULL);
    append_security_log(app, "STORAGE ENGINE", "Cleared standard tracking storage caches. Active session cookies preserved.", 0);
}

static void web_view_load_changed(WebKitWebView *web_view, WebKitLoadEvent ev, gpointer user_data) {
    BrowserTab *tab = user_data;
    BrowserApp *app = tab->app;
    ai_tab_event(tab, ev);
    if (ev == WEBKIT_LOAD_STARTED) { anomaly_load_started(tab); tab->load_t0 = g_get_monotonic_time(); tab->page_t0_us = tab->load_t0; tab->login_forms = 0; g_clear_pointer(&tab->autofilled_uri, g_free); login_tab_changed(app); }
    if (ev == WEBKIT_LOAD_COMMITTED) {
        char *h = tab_host(tab);
        policy_apply(tab, h, FALSE, TRUE);     /* redirects to another site get that site's rule (one reload at most) */
        g_free(h);
        cert_capture(tab);
        anomaly_check_response(tab);
    }
    if (ev == WEBKIT_LOAD_FINISHED) {
        anomaly_page_finished(tab);
        tab->reload_guard = FALSE;
        const char *uri = webkit_web_view_get_uri(web_view);
        if (uri && !g_str_has_prefix(uri, "about:")) {
            tab->pages++;
            if (tab->kind == ROUTE_DIRECT) log_history(uri);   /* never write Tor/isolated browsing to disk */
            app->pages[tab->kind]++;
            GUri *gu = g_uri_parse(uri, G_URI_FLAGS_NONE, NULL);
            if (gu) {
                const char *h = g_uri_get_host(gu);
                if (h) g_hash_table_add(app->hosts, g_strdup_printf("%s|%s", route_name(tab->kind), h));
                g_uri_unref(gu);
            }
            char *msg = g_strdup_printf("[%s] loaded %s in %.2fs", route_name(tab->kind), uri,
                                        (g_get_monotonic_time() - tab->load_t0) / 1e6);
            append_security_log(app, "NETWORK PIPELINE", msg, 0);
            g_free(msg);
        }
        if (app->security_mode == SEC_LEVEL_STRICT) purge_browser_storage_profiles(web_view, app);
        if (current_tab(app) == tab) {
            if (uri && !gtk_widget_has_focus(app->url_entry)) gtk_entry_set_text(GTK_ENTRY(app->url_entry), uri);
            g_idle_add(focus_idle, tab->guard);
        }
    }
}

static void on_login_script_message(WebKitUserContentManager *m, WebKitJavascriptResult *r, gpointer d) {
    TabGuard *g = d;
    if (!g->tab) return;
    JSCValue *v = webkit_javascript_result_get_js_value(r);
    if (!jsc_value_is_string(v)) return;
    char *s = jsc_value_to_string(v);
    login_on_message(g->tab, s);
    memset(s, 0, strlen(s));          /* the message can hold a typed password */
    g_free(s);
}

static gboolean on_load_failed(WebKitWebView *wv, WebKitLoadEvent ev, const char *uri, GError *err, gpointer data) {
    BrowserTab *tab = data;
    char *m = g_strdup_printf("[%s] load failed %s: %s", route_name(tab->kind), uri, err ? err->message : "?");
    append_security_log(tab->app, "NETWORK PIPELINE", m, 0);
    g_free(m);
    ai_tab_failed(tab, err ? err->message : NULL);
    anomaly_load_failed(tab, uri, err);
    return FALSE;
}

static GtkWidget *on_child_webview_create_requested(WebKitWebView *web_view, WebKitNavigationAction *nav_action, gpointer user_data) {
    BrowserTab *parent = user_data;
    BrowserApp *app = parent->app;
    WebKitURIRequest *request = webkit_navigation_action_get_request(nav_action);
    const char *uri = webkit_uri_request_get_uri(request);
    append_security_log(app, "SANDBOX INTERCEPT", "Popup intercepted. Opening in a new tab of the SAME container.", 1);
    anomaly_popup(parent, uri);
    create_new_tab(app, uri ? uri : "about:blank", parent->kind, parent->node);
    return NULL;
}

static gboolean on_webview_scroll(GtkWidget *w, GdkEventScroll *ev, gpointer data) {
    BrowserTab *tab = data;
    if (!(ev->state & GDK_CONTROL_MASK)) return FALSE;
    double z = webkit_web_view_get_zoom_level(WEBKIT_WEB_VIEW(w));
    if (ev->direction == GDK_SCROLL_UP || (ev->direction == GDK_SCROLL_SMOOTH && ev->delta_y < 0)) z *= ZOOM_STEP;
    else z /= ZOOM_STEP;
    z = CLAMP(z, 0.3, 5.0);
    webkit_web_view_set_zoom_level(WEBKIT_WEB_VIEW(w), z);
    update_nav_state(tab->app);
    return TRUE;
}

static void zoom_by(BrowserApp *app, double factor, gboolean reset) {
    BrowserTab *t = current_tab(app);
    if (!t) return;
    double z = reset ? 1.0 : CLAMP(webkit_web_view_get_zoom_level(WEBKIT_WEB_VIEW(t->web_view)) * factor, 0.3, 5.0);
    webkit_web_view_set_zoom_level(WEBKIT_WEB_VIEW(t->web_view), z);
    update_nav_state(app);
}

/* ===================================================== security matrix */

void apply_security_profile_to_webview(BrowserTab *tab, gboolean reload) {
    WebKitSettings *settings = webkit_web_view_get_settings(WEBKIT_WEB_VIEW(tab->web_view));
    BrowserApp *app = tab->app;
    if (!app->javascript_globally_enabled) {
        webkit_settings_set_enable_javascript(settings, FALSE);
        webkit_settings_set_enable_javascript_markup(settings, FALSE);
        append_security_log(app, "SECURITY PROTOCOL", "JavaScript Engine fully suspended across current sandbox channels.", 1);
    } else {
        switch (app->security_mode) {
        case SEC_LEVEL_STRICT:
            webkit_settings_set_enable_javascript(settings, FALSE);
            webkit_settings_set_enable_javascript_markup(settings, FALSE);
            webkit_settings_set_allow_universal_access_from_file_urls(settings, FALSE);
            webkit_settings_set_allow_top_navigation_to_data_urls(settings, FALSE);
            append_security_log(app, "LEVEL MONITOR", "STRICT Isolation Profile: Active scripting completely dropped.", 1);
            break;
        case SEC_LEVEL_HARDENED:
            webkit_settings_set_enable_javascript(settings, TRUE);
            webkit_settings_set_enable_javascript_markup(settings, TRUE);
            webkit_settings_set_allow_universal_access_from_file_urls(settings, FALSE);
            webkit_settings_set_allow_top_navigation_to_data_urls(settings, FALSE);
            append_security_log(app, "LEVEL MONITOR", "HARDENED Shield Engaged: Active scripting monitored under security isolation layers.", 1);
            break;
        case SEC_LEVEL_STANDARD:
            webkit_settings_set_enable_javascript(settings, TRUE);
            webkit_settings_set_enable_javascript_markup(settings, TRUE);
            webkit_settings_set_allow_universal_access_from_file_urls(settings, TRUE);
            append_security_log(app, "LEVEL MONITOR", "STANDARD Protected parameters deployed.", 1);
            break;
        }
    }
    if (tab->kind == ROUTE_TOR) {
        /* things that can leak the real IP or identity around the proxy */
        webkit_settings_set_enable_media_stream(settings, FALSE);
#if WEBKIT_CHECK_VERSION(2, 38, 0)
        webkit_settings_set_enable_webrtc(settings, FALSE);
#endif
        webkit_settings_set_enable_dns_prefetching(settings, FALSE);
        webkit_settings_set_enable_hyperlink_auditing(settings, FALSE);
    }
    policy_apply(tab, NULL, TRUE, FALSE);      /* per-site rule: identity, MSE, WebGL, scripts ... */
    if (reload && webkit_web_view_get_uri(WEBKIT_WEB_VIEW(tab->web_view)))
        webkit_web_view_reload(WEBKIT_WEB_VIEW(tab->web_view));
    purge_browser_storage_profiles(WEBKIT_WEB_VIEW(tab->web_view), app);
}

static void set_global_security_level(BrowserApp *app, SecurityLevel level) {
    app->security_mode = level;
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    for (gint i = 0; i < total; i++) {
        BrowserTab *tab = tab_at(app, i);
        if (tab) apply_security_profile_to_webview(tab, TRUE);
    }
}

static void on_toggle_javascript_engine(GtkWidget *menu_item, gpointer data) {
    BrowserApp *app = data;
    app->javascript_globally_enabled = !app->javascript_globally_enabled;
    char *status_msg = g_strdup_printf("Global Runtime JavaScript status changed to: %s",
        app->javascript_globally_enabled ? "ACTIVE (Monitored)" : "SUSPENDED");
    append_security_log(app, "MATRIX PROFILE", status_msg, 1);
    g_free(status_msg);
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    for (gint i = 0; i < total; i++) {
        BrowserTab *tab = tab_at(app, i);
        if (tab) apply_security_profile_to_webview(tab, TRUE);
    }
}

static void on_javascript_log_received(WebKitUserContentManager *manager, WebKitJavascriptResult *res, gpointer data) {
    BrowserApp *app = data;
    JSCValue *value = webkit_javascript_result_get_js_value(res);
    if (jsc_value_is_string(value)) {
        gchar *str = jsc_value_to_string(value);
        append_security_log(app, "JS AUDIT VIA IPC", str, 0);
        if (strstr(str, "MUTED") || strstr(str, "POPUP")) {          /* alert / confirm / prompt / popup loops the audit script stopped */
            for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)); i++) {
                BrowserTab *bt = tab_at(app, i);
                if (bt && bt->ucm == manager) { char *d = g_strndup(str, 110); anomaly_dialog(bt, d); g_free(d); break; }
            }
        }
        g_free(str);
    }
}

/* ============================================================ tab maker */



static const char *WAIT_HTML =
"<html><body style='background:#0b0f12;color:#00ff66;font-family:monospace;padding:48px'>"
"<h2>Waiting for Tor...</h2><p>This tab is bound to a Tor profile. No request leaves this machine "
"until that Tor instance has bootstrapped. It never falls back to a direct connection.</p></body></html>";

static void ensure_direct_ctx(BrowserApp *app) {
    if (app->direct_ctx) return;
    char *data = g_strdup_printf("%s/acds_browser_%s", g_get_user_data_dir(), app->instance_id);
    char *cache = g_strdup_printf("%s/acds_browser_%s", g_get_user_cache_dir(), app->instance_id);
    mkdir_p(data);
    mkdir_p(cache);
    app->direct_dm = webkit_website_data_manager_new("base-data-directory", data, "base-cache-directory", cache, NULL);
    app->direct_ctx = webkit_web_context_new_with_website_data_manager(app->direct_dm);
    vault_attach_context(app, app->direct_ctx);
    g_free(data); g_free(cache);
}

static void on_filter_loaded(GObject *src, GAsyncResult *res, gpointer data) {
    BrowserApp *app = data;
    GError *err = NULL;
    WebKitUserContentFilter *f = webkit_user_content_filter_store_load_finish(WEBKIT_USER_CONTENT_FILTER_STORE(src), res, &err);
    if (f) {
        app->adblock = f;
        append_security_log(app, "ADBLOCK", "Native content filter compiled and active for tabs opened from now on.", 0);
    } else {
        append_security_log(app, "ADBLOCK", err ? err->message : "filter load failed", 0);
        g_clear_error(&err);
    }
}

static void on_filter_saved(GObject *src, GAsyncResult *res, gpointer data) {
    BrowserApp *app = data;
    GError *err = NULL;
    WebKitUserContentFilter *f = webkit_user_content_filter_store_save_finish(WEBKIT_USER_CONTENT_FILTER_STORE(src), res, &err);
    if (f) app->adblock = f;
    else { append_security_log(app, "ADBLOCK", err ? err->message : "compile failed", 0); g_clear_error(&err); }
}

BrowserTab *create_new_tab(BrowserApp *app, const char *url, RouteKind kind, TorNode *node) {
    if (kind == ROUTE_TOR && !node) node = default_node(app);
    if (kind == ROUTE_TOR && !node) kind = ROUTE_ISOLATED;

    BrowserTab *tab = g_new0(BrowserTab, 1);
    tab->app = app;
    tab->kind = kind;
    tab->node = node;
    tab->scrolled_window = gtk_scrolled_window_new(NULL, NULL);
    tab->page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);        /* v17: the notebook page; the scrolled window can leave it for a panel */
    app->tab_serial++;
    tab->serial = app->tab_serial;
    tab->guard = g_new0(TabGuard, 1);
    tab->guard->tab = tab;
    tab->probe = g_ptr_array_new_with_free_func(g_free);
    tab->probe_seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    tab->opened_us = g_get_monotonic_time();
    tab->opened_wall = time(NULL);
    tab->page_t0_us = tab->opened_us;

    WebKitUserContentManager *manager = webkit_user_content_manager_new();
    if (kind == ROUTE_DIRECT) {
        ensure_direct_ctx(app);
        tab->ctx = g_object_ref(app->direct_ctx);
    } else {
        WebKitWebsiteDataManager *dm = webkit_website_data_manager_new_ephemeral();
        if (kind == ROUTE_TOR) {
            /* own SOCKS credentials per tab => Tor gives each tab its own circuit */
            tab->socks_user = g_strdup_printf("acds%u-%08x", app->tab_serial, g_random_int());
            char *proxy = g_strdup_printf("socks5://%s:x@127.0.0.1:%d", tab->socks_user, node->socks_port);
            WebKitNetworkProxySettings *ps = webkit_network_proxy_settings_new(proxy, NULL);
            webkit_website_data_manager_set_network_proxy_settings(dm, WEBKIT_NETWORK_PROXY_MODE_CUSTOM, ps);
            webkit_network_proxy_settings_free(ps);
            g_free(proxy);
        }
        tab->ctx = webkit_web_context_new_with_website_data_manager(dm);
        vault_attach_context(app, tab->ctx);
        g_object_unref(dm);
    }
    tab->web_view = g_object_new(WEBKIT_TYPE_WEB_VIEW, "web-context", tab->ctx, "user-content-manager", manager, NULL);

    tab->ucm = manager;
    WebKitSettings *settings = webkit_web_view_get_settings(WEBKIT_WEB_VIEW(tab->web_view));
    webkit_settings_set_enable_javascript(settings, app->javascript_globally_enabled);
    webkit_settings_set_enable_developer_extras(settings, TRUE);
    webkit_settings_set_enable_webgl(settings, kind != ROUTE_TOR);

    g_signal_connect(tab->web_view, "create", G_CALLBACK(on_child_webview_create_requested), tab);
    g_signal_connect(tab->web_view, "scroll-event", G_CALLBACK(on_webview_scroll), tab);
    g_signal_connect(tab->web_view, "load-failed", G_CALLBACK(on_load_failed), tab);
    g_signal_connect(tab->web_view, "load-failed-with-tls-errors", G_CALLBACK(on_tls_errors), tab->guard);
    g_signal_connect(tab->web_view, "resource-load-started", G_CALLBACK(on_resource_started), tab->guard);
    g_signal_connect(tab->web_view, "permission-request", G_CALLBACK(on_permission_request), tab->guard);
    g_signal_connect(tab->web_view, "web-process-terminated", G_CALLBACK(on_web_process_terminated_ev), tab->guard);
    cookies_tab_created(tab);

    webkit_user_content_manager_register_script_message_handler(manager, "auditLogger");
    g_signal_connect(manager, "script-message-received::auditLogger", G_CALLBACK(on_javascript_log_received), app);
    webkit_user_content_manager_register_script_message_handler(manager, "acdsProbe");
    g_signal_connect(manager, "script-message-received::acdsProbe", G_CALLBACK(on_probe_message), tab->guard);
    webkit_user_content_manager_register_script_message_handler(manager, "acdsLogin");
    g_signal_connect(manager, "script-message-received::acdsLogin", G_CALLBACK(on_login_script_message), tab->guard);
    g_object_unref(manager);      /* the web view keeps it alive; tab->ucm is a borrowed pointer */

    gtk_container_add(GTK_CONTAINER(tab->scrolled_window), tab->web_view);
    gtk_box_pack_start(GTK_BOX(tab->page), tab->scrolled_window, TRUE, TRUE, 0);

    /* tab header: [route badge] title [x] */
    tab->tab_hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    tab->badge = gtk_label_new("");
    gtk_style_context_add_class(gtk_widget_get_style_context(tab->badge), "route-badge");
    tab->tab_label = gtk_label_new("New tab");
    gtk_label_set_width_chars(GTK_LABEL(tab->tab_label), 12);
    gtk_label_set_ellipsize(GTK_LABEL(tab->tab_label), PANGO_ELLIPSIZE_END);
    GtkWidget *close_btn = gtk_button_new_with_label("\xC3\x97");
    gtk_button_set_relief(GTK_BUTTON(close_btn), GTK_RELIEF_NONE);
    gtk_widget_set_focus_on_click(close_btn, FALSE);
    g_signal_connect(close_btn, "clicked", G_CALLBACK(on_close_tab_button_clicked), tab);
    tab->flag_chip = cc_chip_new(21, 14);
    gtk_box_pack_start(GTK_BOX(tab->tab_hbox), tab->badge, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(tab->tab_hbox), tab->flag_chip, FALSE, FALSE, 0);
    hud_tab_decorate(tab);                                     /* v18: AI bulb and medium / high counters */
    gtk_box_pack_start(GTK_BOX(tab->tab_hbox), tab->tab_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tab->tab_hbox), close_btn, FALSE, FALSE, 0);
    tab_update_badge(tab);
    tab->event_box = gtk_event_box_new();
    gtk_event_box_set_visible_window(GTK_EVENT_BOX(tab->event_box), FALSE);
    gtk_container_add(GTK_CONTAINER(tab->event_box), tab->tab_hbox);
    gtk_widget_add_events(tab->event_box, GDK_BUTTON_PRESS_MASK);
    gtk_widget_set_has_tooltip(tab->event_box, TRUE);
    g_signal_connect(tab->event_box, "button-press-event", G_CALLBACK(on_tab_press), tab);
    g_signal_connect(tab->event_box, "query-tooltip", G_CALLBACK(on_tab_tooltip), tab);
    gtk_widget_show_all(tab->event_box);

    gint page_num = gtk_notebook_append_page(GTK_NOTEBOOK(app->notebook), tab->page, tab->event_box);
    GtkWidget *page = gtk_notebook_get_nth_page(GTK_NOTEBOOK(app->notebook), page_num);
    g_object_set_data(G_OBJECT(page), "tab_ptr", tab);
    gtk_notebook_set_tab_reorderable(GTK_NOTEBOOK(app->notebook), page, TRUE);

    g_signal_connect(tab->web_view, "notify::title", G_CALLBACK(web_view_title_changed), tab);
    g_signal_connect(tab->web_view, "load-changed", G_CALLBACK(web_view_load_changed), tab);

    char *u = (url && *url) ? g_strdup(url) : g_strdup(kind == ROUTE_TOR ? TOR_HOME_URL : DEFAULT_URL);
    tab->policy_host = host_of_url(u);
    apply_security_profile_to_webview(tab, FALSE);
    gtk_widget_show_all(tab->page);
    gtk_notebook_set_current_page(GTK_NOTEBOOK(app->notebook), page_num);
    update_nav_state(app);
    if (kind != ROUTE_TOR || node->state == TOR_RUNNING) ip_refresh(tab, TRUE);
    if (kind == ROUTE_TOR && node->state != TOR_RUNNING) {
        webkit_web_view_load_html(WEBKIT_WEB_VIEW(tab->web_view), WAIT_HTML, "about:blank");
        tab->pending_url = u;
        if (node->state != TOR_STARTING) tor_node_start(node);
    } else {
        tab_load(tab, u);
        g_free(u);
    }
    char *m = g_strdup_printf("New %s tab%s%s", route_name(kind), kind == ROUTE_TOR ? " via " : "", kind == ROUTE_TOR ? node->name : "");
    append_security_log(app, "TAB RUNTIME", m, 0);
    g_free(m);
    return tab;
}

/* ========================================================= drawers/panels */

static void on_child_revealed(GObject *rev, GParamSpec *ps, gpointer data) {
    if (!gtk_revealer_get_reveal_child(GTK_REVEALER(rev)) && !gtk_revealer_get_child_revealed(GTK_REVEALER(rev)))
        gtk_widget_hide(GTK_WIDGET(rev));
}

static GtkWidget *make_revealer(GtkRevealerTransitionType t, GtkAlign h, GtkAlign v) {
    GtkWidget *r = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(r), t);
    gtk_revealer_set_transition_duration(GTK_REVEALER(r), 280);
    gtk_widget_set_halign(r, h);
    gtk_widget_set_valign(r, v);
    g_signal_connect(r, "notify::child-revealed", G_CALLBACK(on_child_revealed), NULL);
    return r;
}

static void sync_toggle_buttons(BrowserApp *app) {
    app->updating = TRUE;
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->btn_left), gtk_revealer_get_reveal_child(GTK_REVEALER(app->left_rev)));
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->btn_right), gtk_revealer_get_reveal_child(GTK_REVEALER(app->right_rev)));
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->btn_bottom), gtk_revealer_get_reveal_child(GTK_REVEALER(app->bottom_rev)));
    app->updating = FALSE;
}

static void reveal(BrowserApp *app, GtkWidget *rev, gboolean on) {
    if (on) {
        gtk_widget_show(rev);
        gtk_revealer_set_reveal_child(GTK_REVEALER(rev), TRUE);
    } else {
        GtkWidget *f = gtk_window_get_focus(GTK_WINDOW(app->window));
        if (f && gtk_widget_is_ancestor(f, rev)) {
            BrowserTab *t = current_tab(app);
            if (t) gtk_widget_grab_focus(t->web_view);
        }
        gtk_revealer_set_reveal_child(GTK_REVEALER(rev), FALSE);
    }
    sync_toggle_buttons(app);
}

static void toggle_rev(BrowserApp *app, GtkWidget *rev) {
    reveal(app, rev, !gtk_revealer_get_reveal_child(GTK_REVEALER(rev)));
}

static void on_toggle_left(GtkToggleButton *b, gpointer d) { BrowserApp *a = d; if (!a->updating) reveal(a, a->left_rev, gtk_toggle_button_get_active(b)); }
static void on_toggle_right(GtkToggleButton *b, gpointer d) { BrowserApp *a = d; if (!a->updating) reveal(a, a->right_rev, gtk_toggle_button_get_active(b)); }
static void on_toggle_bottom(GtkToggleButton *b, gpointer d) { BrowserApp *a = d; if (!a->updating) reveal(a, a->bottom_rev, gtk_toggle_button_get_active(b)); }

static gboolean on_drawer_key(GtkWidget *w, GdkEventKey *ev, gpointer data) {
    GtkWidget *rev = data;
    BrowserApp *app = g_object_get_data(G_OBJECT(rev), "app");
    if (ev->keyval == GDK_KEY_Escape) { reveal(app, rev, FALSE); return TRUE; }
    return FALSE;
}

static GtkWidget *drawer_frame(BrowserApp *app, GtkWidget *rev, const char *title, const char *cls, GtkWidget **body_out) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *t = gtk_label_new(title);
    GtkWidget *x = gtk_button_new_with_label("\xE2\x9C\x95");
    gtk_style_context_add_class(gtk_widget_get_style_context(box), "acds-drawer");
    gtk_style_context_add_class(gtk_widget_get_style_context(box), cls);
    gtk_style_context_add_class(gtk_widget_get_style_context(t), "acds-title");
    gtk_container_set_border_width(GTK_CONTAINER(box), 8);
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    g_object_set_data(G_OBJECT(rev), "app", app);
    g_signal_connect(box, "key-press-event", G_CALLBACK(on_drawer_key), rev);
    gtk_box_pack_start(GTK_BOX(bar), t, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(bar), x, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), bar, FALSE, FALSE, 0);
    g_object_set_data(G_OBJECT(x), "rev", rev);
    *body_out = box;
    return x;
}

static void on_drawer_close_clicked(GtkButton *b, gpointer data) {
    BrowserApp *app = data;
    reveal(app, g_object_get_data(G_OBJECT(b), "rev"), FALSE);
}

/* ---- bookmarks ---- */

typedef struct { char *title, *url, *abs; } Bm;

static GPtrArray *bookmarks_parse(void) {
    GPtrArray *a = g_ptr_array_new();
    FILE *f = fopen(BOOKMARKS_FILE, "r");
    if (!f) return a;
    char line[2048];
    Bm *cur = NULL;
    while (fgets(line, sizeof line, f)) {
        g_strchomp(line);
        if (g_str_has_prefix(line, "TITLE: ")) { cur = g_new0(Bm, 1); cur->title = g_strdup(line + 7); }
        else if (cur && g_str_has_prefix(line, "URL: ")) cur->url = g_strdup(line + 5);
        else if (cur && g_str_has_prefix(line, "ABSTRACT: ")) cur->abs = g_strdup(line + 10);
        else if (cur && g_str_has_prefix(line, "=====")) {
            if (cur->url) g_ptr_array_add(a, cur);
            else { g_free(cur->title); g_free(cur->abs); g_free(cur); }
            cur = NULL;
        }
    }
    if (cur) { g_free(cur->title); g_free(cur->abs); g_free(cur->url); g_free(cur); }
    fclose(f);
    return a;
}

static void bm_free(gpointer p) { Bm *b = p; g_free(b->title); g_free(b->url); g_free(b->abs); g_free(b); }

static void bookmarks_reload(BrowserApp *app) {
    GList *kids = gtk_container_get_children(GTK_CONTAINER(app->bm_list));
    for (GList *k = kids; k; k = k->next) gtk_widget_destroy(k->data);
    g_list_free(kids);
    const char *flt = gtk_entry_get_text(GTK_ENTRY(app->bm_search));
    GPtrArray *a = bookmarks_parse();
    for (guint i = 0; i < a->len; i++) {
        Bm *b = a->pdata[i];
        if (*flt && !g_strstr_len(b->title, -1, flt) && !g_strstr_len(b->url, -1, flt) && !(b->abs && g_strstr_len(b->abs, -1, flt))) continue;
        GtkWidget *row = gtk_list_box_row_new();
        GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
        GtkWidget *l1 = gtk_label_new(b->title);
        GtkWidget *l2 = gtk_label_new(b->url);
        gtk_label_set_xalign(GTK_LABEL(l1), 0); gtk_label_set_xalign(GTK_LABEL(l2), 0);
        gtk_label_set_ellipsize(GTK_LABEL(l1), PANGO_ELLIPSIZE_END);
        gtk_label_set_ellipsize(GTK_LABEL(l2), PANGO_ELLIPSIZE_END);
        gtk_label_set_max_width_chars(GTK_LABEL(l1), 40);
        gtk_label_set_max_width_chars(GTK_LABEL(l2), 40);
        gtk_widget_set_opacity(l2, 0.65);
        gtk_box_pack_start(GTK_BOX(box), l1, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), l2, FALSE, FALSE, 0);
        gtk_container_add(GTK_CONTAINER(row), box);
        if (b->abs) gtk_widget_set_tooltip_text(row, b->abs);
        g_object_set_data_full(G_OBJECT(row), "url", g_strdup(b->url), g_free);
        gtk_list_box_insert(GTK_LIST_BOX(app->bm_list), row, -1);
    }
    g_ptr_array_free(a, TRUE);
    gtk_widget_show_all(app->bm_list);
}

static void bookmark_delete(const char *url) {
    GPtrArray *a = bookmarks_parse();
    GString *out = g_string_new(NULL);
    for (guint i = 0; i < a->len; i++) {
        Bm *b = a->pdata[i];
        if (!strcmp(b->url, url)) continue;
        g_string_append_printf(out, "TITLE: %s\nURL: %s\nABSTRACT: %s\n========================================\n",
            b->title, b->url, b->abs ? b->abs : "No description provided.");
    }
    g_file_set_contents(BOOKMARKS_FILE, out->str, -1, NULL);
    g_string_free(out, TRUE);
    for (guint i = 0; i < a->len; i++) bm_free(a->pdata[i]);
    g_ptr_array_free(a, TRUE);
}

static void open_url_in(BrowserApp *app, const char *url, RouteKind k, TorNode *n) {
    create_new_tab(app, url, k, n);
}

static void open_here_kind(BrowserApp *app, const char *url) {
    BrowserTab *t = current_tab(app);
    open_url_in(app, url, t ? t->kind : ROUTE_DIRECT, t ? t->node : NULL);
}

static void on_bm_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    open_here_kind(data, g_object_get_data(G_OBJECT(row), "url"));
}

typedef struct { BrowserApp *app; char *url; int mode; TorNode *node; GtkWidget *list; } MenuCtx;
static void menu_ctx_free(gpointer p, GClosure *c) { MenuCtx *m = p; g_free(m->url); g_free(m); }
static void on_row_menu(GtkMenuItem *mi, gpointer data) {
    MenuCtx *m = data;
    if (m->mode == 0) open_url_in(m->app, m->url, ROUTE_DIRECT, NULL);
    else if (m->mode == 1) open_url_in(m->app, m->url, ROUTE_ISOLATED, NULL);
    else if (m->mode == 2) open_url_in(m->app, m->url, ROUTE_TOR, m->node);
    else if (m->mode == 3) { bookmark_delete(m->url); bookmarks_reload(m->app); }
}

static void add_menu_item(GtkWidget *menu, const char *label, BrowserApp *app, const char *url, int mode, TorNode *node) {
    GtkWidget *mi = gtk_menu_item_new_with_label(label);
    MenuCtx *m = g_new0(MenuCtx, 1);
    m->app = app; m->url = g_strdup(url); m->mode = mode; m->node = node;
    g_signal_connect_data(mi, "activate", G_CALLBACK(on_row_menu), m, menu_ctx_free, 0);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
}

static gboolean on_list_button(GtkWidget *list, GdkEventButton *ev, gpointer data) {
    BrowserApp *app = data;
    if (ev->type != GDK_BUTTON_PRESS || ev->button != 3) return FALSE;
    GtkListBoxRow *row = gtk_list_box_get_row_at_y(GTK_LIST_BOX(list), (gint)ev->y);
    if (!row) return FALSE;
    const char *url = g_object_get_data(G_OBJECT(row), "url");
    if (!url) return FALSE;
    GtkWidget *menu = gtk_menu_new();
    add_menu_item(menu, "Open in Direct tab", app, url, 0, NULL);
    add_menu_item(menu, "Open in Isolated tab", app, url, 1, NULL);
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        char *l = g_strdup_printf("Open in Tor tab: %s", n->name);
        add_menu_item(menu, l, app, url, 2, n);
        g_free(l);
    }
    if (list == app->bm_list) {
        gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
        add_menu_item(menu, "Delete bookmark", app, url, 3, NULL);
    }
    gtk_widget_show_all(menu);
    gtk_menu_popup_at_pointer(GTK_MENU(menu), (GdkEvent *)ev);
    return TRUE;
}

static void on_bm_search(GtkSearchEntry *e, gpointer d) { bookmarks_reload(d); }
static void on_hist_search(GtkSearchEntry *e, gpointer d) { history_reload(d); }

/* ---- history (direct-tab history only; Tor/isolated tabs are never written) ---- */
static void history_reload(BrowserApp *app) {
    GList *kids = gtk_container_get_children(GTK_CONTAINER(app->hist_list));
    for (GList *k = kids; k; k = k->next) gtk_widget_destroy(k->data);
    g_list_free(kids);
    const char *flt = gtk_entry_get_text(GTK_ENTRY(app->hist_search));
    char *content = NULL;
    if (!g_file_get_contents(HISTORY_FILE, &content, NULL, NULL)) return;
    char **lines = g_strsplit(content, "\n", -1);
    guint n = g_strv_length(lines), shown = 0;
    for (gint i = (gint)n - 1; i >= 0 && shown < 300; i--) {
        if (!*lines[i]) continue;
        if (*flt && !g_strstr_len(lines[i], -1, flt)) continue;
        char *url = strstr(lines[i], "] ");
        GtkWidget *row = gtk_list_box_row_new();
        GtkWidget *l = gtk_label_new(lines[i]);
        gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
        gtk_label_set_max_width_chars(GTK_LABEL(l), 44);
        gtk_container_add(GTK_CONTAINER(row), l);
        gtk_widget_set_tooltip_text(row, lines[i]);
        g_object_set_data_full(G_OBJECT(row), "url", g_strdup(url ? url + 2 : lines[i]), g_free);
        gtk_list_box_insert(GTK_LIST_BOX(app->hist_list), row, -1);
        shown++;
    }
    g_strfreev(lines);
    g_free(content);
    gtk_widget_show_all(app->hist_list);
}

static void on_hist_activated(GtkListBox *b, GtkListBoxRow *row, gpointer data) {
    open_url_in(data, g_object_get_data(G_OBJECT(row), "url"), ROUTE_DIRECT, NULL);
}

/* ---- statistics ---- */
static gboolean stats_tick(gpointer data) {
    ip_tick((BrowserApp *)data);
    BrowserApp *app = data;
    guint hosts[3] = {0, 0, 0};
    GHashTableIter it; gpointer k;
    g_hash_table_iter_init(&it, app->hosts);
    while (g_hash_table_iter_next(&it, &k, NULL)) {
        const char *s = k;
        if (g_str_has_prefix(s, "TOR|")) hosts[2]++;
        else if (g_str_has_prefix(s, "ISOLATED|")) hosts[1]++;
        else hosts[0]++;
    }
    guint64 rd = 0, wr = 0;
    guint circs = 0, running = 0;
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        rd += n->rd; wr += n->wr; circs += n->circuits->len;
        if (n->state == TOR_RUNNING) running++;
    }
    char *a = human_bytes(rd), *b = human_bytes(wr);
    gint64 up = (g_get_monotonic_time() - app->started) / 1000000;
    char *t = g_strdup_printf(
        "Session uptime       %02d:%02d:%02d\n"
        "Tabs open            %d\n"
        "Pages loaded         Direct %u   Isolated %u   Tor %u\n"
        "Unique hosts         Direct %u   Isolated %u   Tor %u\n"
        "Tor nodes up         %u / %u   circuits %u\n"
        "Tor traffic (all)    down %s   up %s",
        (int)(up / 3600), (int)(up / 60 % 60), (int)(up % 60),
        gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)),
        app->pages[0], app->pages[1], app->pages[2], hosts[0], hosts[1], hosts[2],
        running, app->nodes->len, circs, a, b);
    gtk_label_set_text(GTK_LABEL(app->stats_label), t);
    g_free(t); g_free(a); g_free(b);
    return G_SOURCE_CONTINUE;
}

static GtkWidget *expander_panel(const char *title, GtkWidget *child, gboolean open) {
    GtkWidget *e = gtk_expander_new(title);
    gtk_expander_set_expanded(GTK_EXPANDER(e), open);
    gtk_container_add(GTK_CONTAINER(e), child);
    return e;
}

static GtkWidget *scrolled_with(GtkWidget *w, int h) {
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(sw), h);
    gtk_container_add(GTK_CONTAINER(sw), w);
    return sw;
}

/* v17: handle bar on the free edge of the left and bottom drawers: drag to slide them wider / taller, click to close */
static void pn_cursor_name(GtkWidget *w, gpointer d) {
    GdkCursor *c = gdk_cursor_new_from_name(gtk_widget_get_display(w), (const char *)d);
    if (c) { gdk_window_set_cursor(gtk_widget_get_window(w), c); g_object_unref(c); }
}
static struct { gboolean down, moved; double p0; int s0; } g_eg;
static gboolean on_eg_press(GtkWidget *w, GdkEventButton *ev, gpointer d) {
    if (ev->button != 1) return FALSE;
    GtkWidget *c = g_object_get_data(G_OBJECT(w), "content");
    gboolean vert = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(w), "vert"));
    g_eg.down = TRUE; g_eg.moved = FALSE; g_eg.p0 = vert ? ev->y_root : ev->x_root;
    g_eg.s0 = vert ? gtk_widget_get_allocated_height(c) : gtk_widget_get_allocated_width(c);
    return TRUE;
}
static gboolean on_eg_motion(GtkWidget *w, GdkEventMotion *ev, gpointer d) {
    if (!g_eg.down) return FALSE;
    BrowserApp *app = d;
    GtkWidget *c = g_object_get_data(G_OBJECT(w), "content");
    gboolean vert = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(w), "vert"));
    double dd = vert ? g_eg.p0 - ev->y_root : ev->x_root - g_eg.p0;
    if (fabs(dd) > 3) g_eg.moved = TRUE;
    if (!g_eg.moved) return TRUE;
    int maxs = (vert ? gtk_widget_get_allocated_height(app->overlay) : gtk_widget_get_allocated_width(app->overlay)) - 80;
    int ns = CLAMP(g_eg.s0 + (int)dd, vert ? 110 : 260, MAX(vert ? 110 : 260, maxs));
    if (vert) gtk_widget_set_size_request(c, 100, ns); else gtk_widget_set_size_request(c, ns, -1);
    return TRUE;
}
static gboolean on_eg_release(GtkWidget *w, GdkEventButton *ev, gpointer d) {
    if (!g_eg.down) return FALSE;
    g_eg.down = FALSE;
    if (!g_eg.moved) reveal(d, g_object_get_data(G_OBJECT(w), "rev"), FALSE);
    return TRUE;
}
static GtkWidget *edge_grip_new(BrowserApp *app, GtkWidget *rev, GtkWidget *content, gboolean vert) {
    GtkWidget *grip = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(grip), "acds-grip");
    if (vert) gtk_widget_set_size_request(grip, -1, 16); else gtk_widget_set_size_request(grip, 16, -1);
    gtk_container_add(GTK_CONTAINER(grip), gtk_label_new(vert ? "\xE2\x8B\xAF" : "\xE2\x8B\xAE"));
    gtk_widget_set_tooltip_text(grip, "Grab and drag to slide the drawer bigger or smaller. Click to close.");
    gtk_widget_add_events(grip, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK | GDK_BUTTON1_MOTION_MASK);
    g_object_set_data(G_OBJECT(grip), "content", content);
    g_object_set_data(G_OBJECT(grip), "rev", rev);
    g_object_set_data(G_OBJECT(grip), "vert", GINT_TO_POINTER(vert));
    g_signal_connect(grip, "realize", G_CALLBACK(pn_cursor_name), (gpointer)(vert ? "row-resize" : "col-resize"));
    g_signal_connect(grip, "button-press-event", G_CALLBACK(on_eg_press), NULL);
    g_signal_connect(grip, "motion-notify-event", G_CALLBACK(on_eg_motion), app);
    g_signal_connect(grip, "button-release-event", G_CALLBACK(on_eg_release), app);
    return grip;
}

static GtkWidget *build_left_drawer(BrowserApp *app) {
    GtkWidget *box;
    GtkWidget *x = drawer_frame(app, app->left_rev, "Library", "acds-drawer-left", &box);
    g_signal_connect(x, "clicked", G_CALLBACK(on_drawer_close_clicked), app);

    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    GtkWidget *bm = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    app->bm_search = gtk_search_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->bm_search), "filter bookmarks");
    gtk_entry_set_width_chars(GTK_ENTRY(app->bm_search), 8);
    app->bm_list = gtk_list_box_new();
    g_signal_connect(app->bm_search, "search-changed", G_CALLBACK(on_bm_search), app);
    g_signal_connect(app->bm_list, "row-activated", G_CALLBACK(on_bm_row_activated), app);
    g_signal_connect(app->bm_list, "button-press-event", G_CALLBACK(on_list_button), app);
    gtk_box_pack_start(GTK_BOX(bm), app->bm_search, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bm), scrolled_with(app->bm_list, 160), TRUE, TRUE, 0);
    GtkWidget *hint = gtk_label_new("Click opens in the current container. Right-click: open in Direct / Isolated / any Tor profile.");
    gtk_label_set_line_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(hint), 40);
    gtk_label_set_xalign(GTK_LABEL(hint), 0);
    gtk_widget_set_opacity(hint, 0.6);
    gtk_box_pack_start(GTK_BOX(bm), hint, FALSE, FALSE, 0);

    GtkWidget *hi = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    app->hist_search = gtk_search_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->hist_search), "filter history (direct tabs only)");
    gtk_entry_set_width_chars(GTK_ENTRY(app->hist_search), 8);
    app->hist_list = gtk_list_box_new();
    g_signal_connect(app->hist_search, "search-changed", G_CALLBACK(on_hist_search), app);
    g_signal_connect(app->hist_list, "row-activated", G_CALLBACK(on_hist_activated), app);
    g_signal_connect(app->hist_list, "button-press-event", G_CALLBACK(on_list_button), app);
    gtk_box_pack_start(GTK_BOX(hi), app->hist_search, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hi), scrolled_with(app->hist_list, 140), TRUE, TRUE, 0);

    app->stats_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->stats_label), 0);
    gtk_label_set_selectable(GTK_LABEL(app->stats_label), TRUE);
    PangoAttrList *al = pango_attr_list_new();
    pango_attr_list_insert(al, pango_attr_family_new("Monospace"));
    gtk_label_set_attributes(GTK_LABEL(app->stats_label), al);
    pango_attr_list_unref(al);

    gtk_box_pack_start(GTK_BOX(content), expander_panel("Bookmarks", bm, TRUE), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("History", hi, FALSE), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Navigation statistics", app->stats_label, TRUE), FALSE, FALSE, 0);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), content);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);
    gtk_widget_set_size_request(box, 340, -1);
    GtkWidget *wrap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(wrap), box, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(wrap), edge_grip_new(app, app->left_rev, box, FALSE), FALSE, FALSE, 0);
    return wrap;
}

/* ---- Tor drawer ---- */

/* ---- Tor profile editor: ports, edit, delete ---- */

static GPtrArray *g_retired_nodes;   /* deleted nodes stay allocated: async callbacks may still hold them */

static void tor_defaults_for(int id, int *sp, int *cp) { *sp = TOR_BASE_SOCKS + 2 * id; *cp = TOR_BASE_SOCKS + 2 * id + 1; }

/* returns the profile name that already uses this port, or NULL.  External
 * profiles only point at someone else's SOCKS port, so two of them may share it. */
static const char *tor_port_owner(BrowserApp *app, TorNode *skip, int port, gboolean as_external_socks) {
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *o = app->nodes->pdata[i];
        if (o == skip) continue;
        if (o->external) { if (!as_external_socks && o->socks_port == port) return o->name; continue; }
        if (o->socks_port == port || o->ctrl_port == port) return o->name;
    }
    return NULL;
}

static gboolean tor_port_bindable(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return TRUE;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    gboolean ok = bind(fd, (struct sockaddr *)&a, sizeof a) == 0;
    close(fd);
    return ok;
}

/* lowest id whose default port pair is free (so ports freed by a deleted profile are reused) */
static int tor_next_id(BrowserApp *app) {
    for (int id = 0; id < 400; id++) {
        gboolean used = FALSE;
        for (guint i = 0; i < app->nodes->len; i++) if (((TorNode *)app->nodes->pdata[i])->id == id) used = TRUE;
        if (used) continue;
        int sp, cp;
        tor_defaults_for(id, &sp, &cp);
        if (!tor_port_owner(app, NULL, sp, FALSE) && !tor_port_owner(app, NULL, cp, FALSE)) return id;
    }
    return 400;
}

static void tor_ed_msg(TorNode *n, const char *m) {
    if (n->ed_msg) gtk_label_set_text(GTK_LABEL(n->ed_msg), m);
}

static guint tor_node_tab_count(TorNode *n) {
    guint c = 0;
    gint total = gtk_notebook_get_n_pages(GTK_NOTEBOOK(n->app->notebook));
    for (gint i = 0; i < total; i++) { BrowserTab *t = tab_at(n->app, i); if (t && t->kind == ROUTE_TOR && t->node == n) c++; }
    return c;
}

static void on_node_save(GtkButton *b, gpointer data) {
    TorNode *n = data;
    BrowserApp *app = n->app;
    const char *name = gtk_entry_get_text(GTK_ENTRY(n->ed_name));
    char *cc = NULL;
    if (!*name) { tor_ed_msg(n, "Give the profile a name."); return; }
    if (!n->external && !valid_countries(gtk_entry_get_text(GTK_ENTRY(n->ed_cc)), &cc)) {
        tor_ed_msg(n, "Exit countries must be 2-letter codes like: us, de, nl");
        return;
    }
    int sp = (int)gtk_spin_button_get_value(GTK_SPIN_BUTTON(n->ed_sp));
    int cp = n->external ? 0 : (int)gtk_spin_button_get_value(GTK_SPIN_BUTTON(n->ed_cp));
    const char *own;
    gboolean running = !n->external && n->proc != NULL;
    if (!n->external && sp == cp) { g_free(cc); tor_ed_msg(n, "SOCKS and control ports must differ."); return; }
    if ((own = tor_port_owner(app, n, sp, n->external)) || (!n->external && (own = tor_port_owner(app, n, cp, FALSE)))) {
        char *m = g_strdup_printf("Port already used by profile '%s'. Pick another or use 'Reset ports'.", own);
        tor_ed_msg(n, m); g_free(m); g_free(cc);
        return;
    }
    if (!n->external && !running) {
        int bad = !tor_port_bindable(sp) ? sp : (!tor_port_bindable(cp) ? cp : 0);
        if (bad) {
            char *m = g_strdup_printf("Port %d is in use by another program on this computer.", bad);
            tor_ed_msg(n, m); g_free(m); g_free(cc);
            return;
        }
    }
    gboolean ports_changed = sp != n->socks_port || (!n->external && cp != n->ctrl_port);
    gboolean changed = ports_changed || strcmp(name, n->name) ||
        (!n->external && (strcmp(cc, n->countries) ||
            gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(n->ed_strict)) != n->strict ||
            gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(n->ed_ipv6)) != n->ipv6));
    if (!changed) { g_free(cc); tor_ed_msg(n, "Nothing changed."); return; }

    g_free(n->name); n->name = g_strdup(name);
    if (!n->external) {
        g_free(n->countries); n->countries = cc; cc = NULL;
        n->strict = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(n->ed_strict));
        n->ipv6 = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(n->ed_ipv6));
        n->ctrl_port = cp;
    }
    n->socks_port = sp;
    g_free(cc);
    tor_profiles_save(app);

    char *m = g_strdup_printf("Saved '%s'.", n->name);
    char *msg = m;
    if (running) {
        n->restart_pending = TRUE;
        tor_node_stop(n);
        msg = g_strdup_printf("%s Restarting Tor with the new settings.", m);
        g_free(m);
    }
    if (ports_changed) {
        guint tabs = tor_node_tab_count(n);
        if (tabs) {
            char *m2 = g_strdup_printf("%s %u open tab(s) still use the old port: close and reopen them.", msg, tabs);
            g_free(msg); msg = m2;
        }
    }
    tor_ed_msg(n, msg);
    g_free(msg);
    char *lg = g_strdup_printf("Tor profile '%s' edited (SOCKS %d, exit %s)", n->name, n->socks_port, *n->countries ? n->countries : "any");
    append_security_log(app, "TOR ENGINE", lg, 1);
    g_free(lg);
    tor_node_ui_update(n);
    tor_summary_update(app);
}

static void on_node_reset_ports(GtkButton *b, gpointer data) {
    TorNode *n = data;
    if (n->external) { tor_ed_msg(n, "External profiles use the port of the Tor you started yourself (usually 9050)."); return; }
    int sp, cp;
    tor_defaults_for(n->id, &sp, &cp);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(n->ed_sp), sp);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(n->ed_cp), cp);
    tor_ed_msg(n, "Default ports filled in. Press Save changes to apply.");
}

static gboolean node_del_disarm(gpointer data) {
    TorNode *n = data;
    n->del_armed = FALSE;
    if (!n->deleted && n->ed_del) gtk_button_set_label(GTK_BUTTON(n->ed_del), "Delete profile");
    return G_SOURCE_REMOVE;
}

static void on_node_delete(GtkButton *b, gpointer data) {
    TorNode *n = data;
    BrowserApp *app = n->app;
    guint tabs = tor_node_tab_count(n);
    if (!n->del_armed) {
        n->del_armed = TRUE;
        gtk_button_set_label(GTK_BUTTON(n->ed_del), "Sure?");
        char *l = tabs ? g_strdup_printf("Press Sure? again to delete this profile. It will close %u open tab%s.", tabs, tabs == 1 ? "" : "s")
                       : g_strdup("Press Sure? again to delete this profile.");
        tor_ed_msg(n, l);
        g_free(l);
        g_timeout_add_seconds(4, node_del_disarm, n);
        return;
    }
    /* close every tab that goes through this node so none keeps a dangling pointer */
    for (gint i = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)) - 1; i >= 0; i--) {
        BrowserTab *t = tab_at(app, i);
        if (t && t->kind == ROUTE_TOR && t->node == n) on_close_tab_button_clicked(NULL, t);
    }
    char *lg = g_strdup_printf("Tor profile '%s' deleted (ports %d/%d freed; its data folder was left on disk)", n->name, n->socks_port, n->ctrl_port);
    append_security_log(app, "TOR ENGINE", lg, 1);
    g_free(lg);
    n->deleted = TRUE;
    n->restart_pending = FALSE;
    if (n->proc) tor_node_stop(n);
    g_ptr_array_remove(app->nodes, n);
    if (!g_retired_nodes) g_retired_nodes = g_ptr_array_new();
    g_ptr_array_add(g_retired_nodes, n);
    GtkWidget *ex = n->expander;
    n->expander = n->exp_label = n->lbl_state = n->pbar = n->lbl_stats = n->spark = NULL;
    n->btn_start = n->btn_newnym = n->log_view = n->circ_view = NULL;
    n->ed_name = n->ed_cc = n->ed_strict = n->ed_ipv6 = n->ed_sp = n->ed_cp = n->ed_msg = n->ed_del = NULL;
    if (ex) gtk_widget_destroy(ex);
    tor_profiles_save(app);
    tor_summary_update(app);
}

static GtkWidget *tor_node_edit_panel(TorNode *n) {
    GtkWidget *g = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(g), 5);
    gtk_grid_set_column_spacing(GTK_GRID(g), 6);
    n->ed_name = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(n->ed_name), n->name);
    n->ed_cc = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(n->ed_cc), n->countries);
    gtk_entry_set_placeholder_text(GTK_ENTRY(n->ed_cc), "exit countries: us, de, nl (blank = any)");
    n->ed_strict = gtk_check_button_new_with_label("Strict (fail rather than use another exit)");
    n->ed_ipv6 = gtk_check_button_new_with_label("Dual stack (IPv4 + IPv6)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(n->ed_strict), n->strict);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(n->ed_ipv6), n->ipv6);
    n->ed_sp = gtk_spin_button_new_with_range(n->external ? 1 : 1024, 65535, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(n->ed_sp), n->socks_port);
    n->ed_cp = gtk_spin_button_new_with_range(1024, 65535, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(n->ed_cp), n->external ? 0 : n->ctrl_port);
    GtkWidget *bs = gtk_button_new_with_label("Save changes");
    GtkWidget *br = gtk_button_new_with_label("Reset ports to defaults");
    n->ed_del = gtk_button_new_with_label("Delete profile");
    n->ed_msg = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(n->ed_msg), 0);
    gtk_label_set_line_wrap(GTK_LABEL(n->ed_msg), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(n->ed_msg), 42);
    g_signal_connect(bs, "clicked", G_CALLBACK(on_node_save), n);
    g_signal_connect(br, "clicked", G_CALLBACK(on_node_reset_ports), n);
    g_signal_connect(n->ed_del, "clicked", G_CALLBACK(on_node_delete), n);
    gtk_widget_set_hexpand(n->ed_name, TRUE);
    int r = 0;
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("name"), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(g), n->ed_name, 1, r++, 1, 1);
    if (!n->external) {
        gtk_grid_attach(GTK_GRID(g), gtk_label_new("exits"), 0, r, 1, 1);
        gtk_grid_attach(GTK_GRID(g), n->ed_cc, 1, r++, 1, 1);
        gtk_grid_attach(GTK_GRID(g), n->ed_strict, 0, r++, 2, 1);
        gtk_grid_attach(GTK_GRID(g), n->ed_ipv6, 0, r++, 2, 1);
    }
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("SOCKS port"), 0, r, 1, 1);
    gtk_grid_attach(GTK_GRID(g), n->ed_sp, 1, r++, 1, 1);
    if (!n->external) {
        gtk_grid_attach(GTK_GRID(g), gtk_label_new("control port"), 0, r, 1, 1);
        gtk_grid_attach(GTK_GRID(g), n->ed_cp, 1, r++, 1, 1);
    }
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_box_pack_start(GTK_BOX(row), bs, FALSE, FALSE, 0);
    if (!n->external) gtk_box_pack_start(GTK_BOX(row), br, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), n->ed_del, FALSE, FALSE, 0);
    gtk_grid_attach(GTK_GRID(g), row, 0, r++, 2, 1);
    gtk_grid_attach(GTK_GRID(g), n->ed_msg, 0, r++, 2, 1);
    return g;
}

static void on_node_start_stop(GtkButton *b, gpointer data) {
    TorNode *n = data;
    if (n->state == TOR_STOPPED || n->state == TOR_FAILED) tor_node_start(n); else tor_node_stop(n);
}
static void on_node_newnym(GtkButton *b, gpointer data) { tor_node_newnym(data); }
static void on_node_newtab(GtkButton *b, gpointer data) { TorNode *n = data; create_new_tab(n->app, NULL, ROUTE_TOR, n); }
static void on_node_check(GtkButton *b, gpointer data) { TorNode *n = data; create_new_tab(n->app, "https://check.torproject.org/", ROUTE_TOR, n); }

static void tor_node_build_ui(BrowserApp *app, TorNode *n) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_container_set_border_width(GTK_CONTAINER(box), 4);
    n->lbl_state = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(n->lbl_state), 0);
    gtk_label_set_ellipsize(GTK_LABEL(n->lbl_state), PANGO_ELLIPSIZE_END);
    n->pbar = gtk_progress_bar_new();
    n->lbl_stats = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(n->lbl_stats), 0);
    gtk_label_set_line_wrap(GTK_LABEL(n->lbl_stats), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(n->lbl_stats), 42);
    n->spark = gtk_drawing_area_new();
    gtk_widget_set_size_request(n->spark, -1, 54);
    g_signal_connect(n->spark, "draw", G_CALLBACK(spark_draw), n);

    GtkWidget *btns = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(btns), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(btns), 5);
    n->btn_start = gtk_button_new_with_label("Start");
    n->btn_newnym = gtk_button_new_with_label("New identity");
    GtkWidget *bt = gtk_button_new_with_label("New tab via this");
    GtkWidget *bc = gtk_button_new_with_label("Check exit IP");
    g_signal_connect(n->btn_start, "clicked", G_CALLBACK(on_node_start_stop), n);
    g_signal_connect(n->btn_newnym, "clicked", G_CALLBACK(on_node_newnym), n);
    g_signal_connect(bt, "clicked", G_CALLBACK(on_node_newtab), n);
    g_signal_connect(bc, "clicked", G_CALLBACK(on_node_check), n);
    g_object_ref_sink(n->btn_start);
    g_object_ref_sink(n->btn_newnym);
    if (!n->external) {
        gtk_container_add(GTK_CONTAINER(btns), n->btn_start);
        gtk_container_add(GTK_CONTAINER(btns), n->btn_newnym);
    }
    gtk_container_add(GTK_CONTAINER(btns), bt);
    gtk_container_add(GTK_CONTAINER(btns), bc);

    n->circ_store = gtk_list_store_new(1, G_TYPE_STRING);
    n->circ_view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(n->circ_store));
    gtk_tree_view_set_headers_visible(GTK_TREE_VIEW(n->circ_view), TRUE);
    GtkCellRenderer *r = gtk_cell_renderer_text_new();
    g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
    gtk_tree_view_insert_column_with_attributes(GTK_TREE_VIEW(n->circ_view), -1, "Live circuits (guard \xE2\x86\x92 middle \xE2\x86\x92 exit)", r, "text", 0, NULL);
    GtkWidget *circ_sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(circ_sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(circ_sw), 70);
    gtk_container_add(GTK_CONTAINER(circ_sw), n->circ_view);

    n->log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(n->log_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(n->log_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(n->log_view), GTK_WRAP_WORD_CHAR);
    GtkWidget *log_sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(log_sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(log_sw), 90);
    gtk_container_add(GTK_CONTAINER(log_sw), n->log_view);
    GtkWidget *logexp = expander_panel("Tor log", log_sw, FALSE);

    gtk_box_pack_start(GTK_BOX(box), n->lbl_state, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), n->pbar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), n->lbl_stats, FALSE, FALSE, 0);
    g_object_ref_sink(n->spark); g_object_ref_sink(circ_sw); g_object_ref_sink(logexp);
    if (!n->external) gtk_box_pack_start(GTK_BOX(box), n->spark, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), btns, FALSE, FALSE, 0);
    if (!n->external) {
        gtk_box_pack_start(GTK_BOX(box), circ_sw, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(box), logexp, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(box), expander_panel("Edit or delete this profile", tor_node_edit_panel(n), FALSE), FALSE, FALSE, 0);

    n->exp_label = gtk_label_new("");
    n->expander = gtk_expander_new(NULL);
    gtk_expander_set_label_widget(GTK_EXPANDER(n->expander), n->exp_label);
    gtk_expander_set_expanded(GTK_EXPANDER(n->expander), n->external || n->state != TOR_STOPPED);
    gtk_container_add(GTK_CONTAINER(n->expander), box);
    gtk_box_pack_start(GTK_BOX(app->tor_box), n->expander, FALSE, FALSE, 0);
    gtk_widget_show_all(n->expander);
    tor_node_ui_update(n);
}

static void on_add_profile(GtkButton *b, gpointer data) {
    BrowserApp *app = data;
    const char *name = gtk_entry_get_text(GTK_ENTRY(app->np_name));
    const char *cc = gtk_entry_get_text(GTK_ENTRY(app->np_countries));
    gboolean ext = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->np_ext));
    int port = (int)gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->np_port));
    char *clean = NULL;
    if (!valid_countries(cc, &clean)) {
        append_security_log(app, "TOR ENGINE", "Exit countries must be 2-letter codes like: us, de, nl", 0);
        gtk_widget_grab_focus(app->np_countries);
        return;
    }
    int id = tor_next_id(app);
    TorNode *n = tor_node_new(app, id, name, clean, gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->np_strict)),
                              gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->np_ipv6)), ext, port);
    g_free(clean);
    g_ptr_array_add(app->nodes, n);
    tor_profiles_save(app);
    tor_node_build_ui(app, n);
    gtk_entry_set_text(GTK_ENTRY(app->np_name), "");
}

static void on_start_all(GtkButton *b, gpointer data) {
    BrowserApp *app = data;
    for (guint i = 0; i < app->nodes->len; i++) tor_node_start(app->nodes->pdata[i]);
}
static void on_stop_all(GtkButton *b, gpointer data) {
    BrowserApp *app = data;
    for (guint i = 0; i < app->nodes->len; i++) tor_node_stop(app->nodes->pdata[i]);
}

static GtkWidget *build_tor_page(BrowserApp *app) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);

    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget *sa = gtk_button_new_with_label("Start all");
    GtkWidget *so = gtk_button_new_with_label("Stop all");
    g_signal_connect(sa, "clicked", G_CALLBACK(on_start_all), app);
    g_signal_connect(so, "clicked", G_CALLBACK(on_stop_all), app);
    gtk_box_pack_start(GTK_BOX(bar), sa, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), so, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), bar, FALSE, FALSE, 0);

    app->tor_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    for (guint i = 0; i < app->nodes->len; i++) tor_node_build_ui(app, app->nodes->pdata[i]);

    GtkWidget *np = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(np), 5);
    gtk_grid_set_column_spacing(GTK_GRID(np), 6);
    app->np_name = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->np_name), "profile name");
    gtk_entry_set_width_chars(GTK_ENTRY(app->np_name), 8);
    app->np_countries = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->np_countries), "exit countries: us, de, nl (blank = any)");
    gtk_entry_set_width_chars(GTK_ENTRY(app->np_countries), 8);
    app->np_strict = gtk_check_button_new_with_label("Strict (fail rather than use another exit)");
    app->np_ipv6 = gtk_check_button_new_with_label("Dual stack (IPv4 + IPv6)");
    app->np_ext = gtk_check_button_new_with_label("Use an already running Tor (SOCKS port only)");
    app->np_port = gtk_spin_button_new_with_range(1, 65535, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->np_port), 9050);
    GtkWidget *add = gtk_button_new_with_label("Add profile");
    g_signal_connect(add, "clicked", G_CALLBACK(on_add_profile), app);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->np_strict), TRUE);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->np_ipv6), TRUE);
    gtk_grid_attach(GTK_GRID(np), app->np_name, 0, 0, 2, 1);
    gtk_grid_attach(GTK_GRID(np), app->np_countries, 0, 1, 2, 1);
    gtk_grid_attach(GTK_GRID(np), app->np_strict, 0, 2, 2, 1);
    gtk_grid_attach(GTK_GRID(np), app->np_ipv6, 0, 3, 2, 1);
    gtk_grid_attach(GTK_GRID(np), app->np_ext, 0, 4, 2, 1);
    gtk_grid_attach(GTK_GRID(np), gtk_label_new("external SOCKS port"), 0, 5, 1, 1);
    gtk_grid_attach(GTK_GRID(np), app->np_port, 1, 5, 1, 1);
    gtk_grid_attach(GTK_GRID(np), add, 0, 6, 2, 1);
    gtk_widget_set_hexpand(app->np_name, TRUE);
    gtk_widget_set_hexpand(app->np_countries, TRUE);

    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_box_pack_start(GTK_BOX(content), app->tor_box, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Add exit profile", np, FALSE), FALSE, FALSE, 0);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), content);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);
    return box;
}


/* ====================================================== site settings page */

#include "acds_ua_ui.inc"

static const char *SF_NAMES[10] = { "JavaScript", "Media Source (MSE: YouTube needs it)", "WebGL", "WebAudio",
    "Autoplay without a click", "Smooth scrolling", "Audit script (alert/cookie/console hooks)",
    "Block hover/mouse listeners (breaks player controls)", "Native ad/tracker filter",
    "Spoof navigator.platform/vendor/touch to match the UA" };

static gboolean sf_get(const SitePolicy *p, int i) {
    gboolean v[10] = { p->js, p->mse, p->webgl, p->webaudio, p->autoplay, p->smooth, p->audit, p->hover_block, p->adblock, p->spoof };
    return v[i];
}

static void site_fill_form(BrowserApp *app, const SitePolicy *p) {
    for (int i = 0; i < 10; i++) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->sf_chk[i]), sf_get(p, i));
    gtk_combo_box_set_active_id(GTK_COMBO_BOX(app->sf_ua), p->ua_id);
    if (gtk_combo_box_get_active(GTK_COMBO_BOX(app->sf_ua)) < 0) gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_ua), 0);
    gtk_entry_set_text(GTK_ENTRY(app->sf_ua_custom), p->ua_custom);
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_hw), p->hw);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->sf_zoom), p->zoom);
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_dl), CLAMP(p->dl, 0, 2));
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_ai), CLAMP(p->ai, 0, 2));
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_login), CLAMP(p->login, 0, 2));
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->sf_ailogin), p->ai_login);
}

static SitePolicy *site_read_form(BrowserApp *app) {
    const char *h = gtk_entry_get_text(GTK_ENTRY(app->sf_host));
    char *host = g_ascii_strdown(g_strstrip(g_strdup(h)), -1);
    SitePolicy *p = policy_new(*host ? host : "*");
    g_free(host);
    gboolean *dst[10] = { &p->js, &p->mse, &p->webgl, &p->webaudio, &p->autoplay, &p->smooth, &p->audit, &p->hover_block, &p->adblock, &p->spoof };
    for (int i = 0; i < 10; i++) *dst[i] = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->sf_chk[i]));
    const char *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(app->sf_ua));
    g_free(p->ua_id); p->ua_id = g_strdup(id ? id : "default");
    g_free(p->ua_custom); p->ua_custom = g_strdup(gtk_entry_get_text(GTK_ENTRY(app->sf_ua_custom)));
    p->hw = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(app->sf_hw)));
    p->zoom = gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->sf_zoom));
    p->dl = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(app->sf_dl)));
    p->ai = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(app->sf_ai)));
    p->login = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(app->sf_login)));
    p->ai_login = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->sf_ailogin));
    return p;
}

static void site_saved_refresh(BrowserApp *app) {
    app->updating = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(app->sf_saved));
    GList *keys = g_hash_table_get_keys(app->policies);
    keys = g_list_sort(keys, (GCompareFunc)g_strcmp0);
    for (GList *k = keys; k; k = k->next) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_saved), k->data);
    g_list_free(keys);
    app->updating = FALSE;
}

static void on_site_saved_changed(GtkComboBox *c, gpointer d) {
    BrowserApp *app = d;
    if (app->updating) return;
    char *h = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(c));
    if (!h) return;
    SitePolicy *p = g_hash_table_lookup(app->policies, h);
    if (p) { gtk_entry_set_text(GTK_ENTRY(app->sf_host), h); site_fill_form(app, p); }
    g_free(h);
}

static void probe_status(BrowserApp *app, const char *msg) { gtk_label_set_text(GTK_LABEL(app->sf_status), msg); }

static void on_ua_changed(GtkComboBox *c, gpointer d) {
    BrowserApp *app = d;
    const char *id = gtk_combo_box_get_active_id(c);
    gtk_widget_set_sensitive(app->sf_ua_custom, id && !strcmp(id, "custom"));
}

static void probe_view_load(BrowserApp *app, BrowserTab *t) {
    if (!app->probe_view) return;
    app->probe_tab = t;
    GString *g = g_string_new(NULL);
    if (t) for (guint i = 0; i < t->probe->len; i++) { g_string_append(g, t->probe->pdata[i]); g_string_append_c(g, '\n'); }
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->probe_view)), g->str, -1);
    g_string_free(g, TRUE);
    if (t && t->env_json) {
        char *pretty = g_strdup(t->env_json);
        GString *o = g_string_new(NULL);
        for (const char *c = pretty; *c; c++) {
            if (*c == '{' || *c == '}' || *c == '"') continue;
            if (*c == ',') g_string_append_c(o, '\n'); else g_string_append_c(o, *c);
        }
        gtk_label_set_text(GTK_LABEL(app->env_label), o->str);
        g_string_free(o, TRUE); g_free(pretty);
    } else
        gtk_label_set_text(GTK_LABEL(app->env_label), "(no page has reported yet. Load a page in this tab.)");
}

static void site_sync_from_tab(BrowserApp *app) {
    BrowserTab *t = current_tab(app);
    if (!t) return;
    char *host = tab_host(t);
    char *reg = registrable(host);
    SitePolicy *p = policy_lookup(app, host);
    gboolean has_rule = !(p->builtin) && g_hash_table_lookup(app->policies, p->host) == p;
    gtk_entry_set_text(GTK_ENTRY(app->sf_host), has_rule && strcmp(p->host, "*") ? p->host : reg);
    site_fill_form(app, p);
    probe_view_load(app, t);
    char *m = g_strdup_printf("Tab %u (%s) at %s. %s", t->serial, route_name(t->kind), host ? host : "-",
                              has_rule ? "A saved rule applies." : "No saved rule: using the default.");
    probe_status(app, m);
    g_free(m); g_free(host); g_free(reg);
}

static void site_apply_current(BrowserApp *app, gboolean reload) {
    BrowserTab *t = current_tab(app);
    if (!t) return;
    t->ai_ovr = 0;                                   /* v18: the Site form takes over from a per-tab AI choice */
    SitePolicy *p = site_read_form(app);
    if (!strcmp(p->host, "*") && !g_hash_table_lookup(app->policies, "*")) { /* a '*' rule is allowed, it becomes the default for every site */ }
    p->rev = ++app->policy_rev;
    g_hash_table_replace(app->policies, p->host, p);
    site_saved_refresh(app);
    policy_apply(t, NULL, TRUE, FALSE);
    if (reload && webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view))) {
        g_hash_table_remove_all(t->probe_seen);
        g_ptr_array_set_size(t->probe, 0);
        g_free(t->env_json); t->env_json = NULL;
        probe_view_load(app, t);
        webkit_web_view_reload_bypass_cache(WEBKIT_WEB_VIEW(t->web_view));
    }
    char *m = g_strdup_printf("Applied rule '%s' to tab %u%s (in memory; press Save to keep it).", p->host, t->serial,
                              reload ? " and reloaded" : "");
    probe_status(app, m);
    char *l = g_strdup_printf("rule '%s' ua=%s", p->host, p->ua_id);
    append_security_log(app, "SITE POLICY", l, 0);
    g_free(l); g_free(m);
}

static void on_site_apply(GtkButton *b, gpointer d) { site_apply_current(d, TRUE); }
static void on_site_save(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    site_apply_current(app, FALSE);
    policies_save(app);
    probe_status(app, "Saved to ~/.config/acds_browser/site_policies.conf");
}
static void on_site_delete(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    const char *h = gtk_entry_get_text(GTK_ENTRY(app->sf_host));
    char *host = g_ascii_strdown(g_strstrip(g_strdup(h)), -1);
    if (g_hash_table_remove(app->policies, host)) {
        policies_save(app);
        site_saved_refresh(app);
        BrowserTab *t = current_tab(app);
        if (t) { g_free(t->applied_key); t->applied_key = NULL; policy_apply(t, NULL, TRUE, FALSE); }
        probe_status(app, "Rule deleted. Press Apply & reload to see the default behaviour.");
    } else probe_status(app, "No saved rule with that host.");
    g_free(host);
}
static void on_site_video(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    SitePolicy *p = site_read_form(app);
    policy_video_preset(p);
    site_fill_form(app, p);
    policy_free(p);
    probe_status(app, "Video preset loaded into the form: Safari/macOS identity, MSE on, hover listeners allowed, filter off, autoplay on.");
}
static void on_site_use_tab(GtkButton *b, gpointer d) { site_sync_from_tab(d); }
static void on_probe_clear(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    BrowserTab *t = app->probe_tab;
    if (t) { g_hash_table_remove_all(t->probe_seen); g_ptr_array_set_size(t->probe, 0); }
    probe_view_load(app, t);
}
static void on_probe_copy(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    GtkTextBuffer *tb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->probe_view));
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(tb, &s, &e);
    char *txt = gtk_text_buffer_get_text(tb, &s, &e, FALSE);
    char *all = g_strdup_printf("%s\n--- environment ---\n%s\n", txt, gtk_label_get_text(GTK_LABEL(app->env_label)));
    gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), all, -1);
    g_free(txt); g_free(all);
    probe_status(app, "Probe log and environment copied to the clipboard.");
}

/* ---- engine.conf (read before gtk_init, so changes need a restart) ---- */

static char *engine_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "engine.conf", NULL); }

static void engine_load(void) {
    GKeyFile *kf = g_key_file_new();
    char *p = engine_path();
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) {
        g_engine_dmabuf = kf_bool(kf, "engine", "disable_dmabuf", FALSE);
        g_engine_comp = kf_bool(kf, "engine", "disable_compositing", FALSE);
        g_engine_sandbox = kf_bool(kf, "engine", "disable_sandbox", FALSE);
        g_engine_ip = kf_bool(kf, "engine", "ip_lookup", TRUE);
    }
    g_free(p); g_key_file_free(kf);
    if (g_engine_dmabuf) g_setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1", TRUE);
    if (g_engine_comp) g_setenv("WEBKIT_DISABLE_COMPOSITING_MODE", "1", TRUE);
    if (g_engine_sandbox) g_setenv("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1", TRUE);
}

static void on_engine_save(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    GKeyFile *kf = g_key_file_new();
    g_key_file_set_boolean(kf, "engine", "disable_dmabuf", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->en_chk[0])));
    g_key_file_set_boolean(kf, "engine", "disable_compositing", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->en_chk[1])));
    g_key_file_set_boolean(kf, "engine", "disable_sandbox", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->en_chk[2])));
    g_key_file_set_boolean(kf, "engine", "ip_lookup", gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->en_chk[3])));
    app->ip_lookup = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->en_chk[3]));
    char *p = engine_path(), *dir = g_path_get_dirname(p);
    mkdir_p(dir);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(dir); g_free(p); g_key_file_free(kf);
    probe_status(app, "Engine options saved. Restart the browser for the renderer options to take effect.");
}

static GtkWidget *build_site_page(BrowserApp *app) {
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);

    GtkWidget *top = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(top), 5);
    gtk_grid_set_column_spacing(GTK_GRID(top), 6);
    app->sf_host = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->sf_host), "site, e.g. youtube.com (covers subdomains), or * for all");
    app->sf_saved = gtk_combo_box_text_new();
    g_signal_connect(app->sf_saved, "changed", G_CALLBACK(on_site_saved_changed), app);
    app->sf_ua = gtk_combo_box_text_new();
    for (guint i = 0; i < UA_N; i++) gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(app->sf_ua), UA_PRESETS[i].id, UA_PRESETS[i].label);
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_ua), 0);
    app->sf_ua_custom = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->sf_ua_custom), "custom user-agent string");
    g_signal_connect(app->sf_ua, "changed", G_CALLBACK(on_ua_changed), app);
    app->sf_hw = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_hw), "WebKit default");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_hw), "Never (software rendering, like your Orins)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_hw), "On demand");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_hw), "Always (GPU)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_hw), 0);
    app->sf_dl = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_dl), "Blocked (default)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_dl), "Allowed: sealed vault (encrypted file on disk)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_dl), "Allowed: RAM vault (never written to disk)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_dl), 0);
    gtk_widget_set_tooltip_text(app->sf_dl, "Every allowed download is sealed in an AES-256 vault, inspected (type check, embedded code, scripts, Ghidra) and given a verdict. Nothing lands in ~/Downloads.");
    app->sf_ai = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_ai), "Off: the assistant cannot see or touch this site");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_ai), "Read only (default): it may read, clicking and typing asks you");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_ai), "Interact: it may click and type here without asking");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_ai), 1);
    gtk_widget_set_tooltip_text(app->sf_ai, "What the AI assistant may do on pages of this site. It never sees passwords, and password boxes cannot be typed into by it.");
    app->sf_login = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_login), "Manual (default): fill only when you press Keys");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_login), "Fill automatically when the vault is unlocked");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->sf_login), "Never: no fill, no 'save this login?' offers here");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_login), 0);
    gtk_widget_set_tooltip_text(app->sf_login, "Login vault behaviour on this site. Credentials are only ever released to this exact site or its real subdomains over https.");
    app->sf_ailogin = gtk_check_button_new_with_label("Assistant may sign in here without asking");
    gtk_widget_set_tooltip_text(app->sf_ailogin, "Off by default: every sign-in by the assistant needs your approval. It never sees the password either way.");
    app->sf_zoom = gtk_spin_button_new_with_range(0, 5, 0.1);
    gtk_widget_set_tooltip_text(app->sf_zoom, "0 = leave the zoom alone");
    gtk_widget_set_hexpand(app->sf_host, TRUE);
    gtk_widget_set_hexpand(app->sf_ua, TRUE);
    gtk_widget_set_hexpand(app->sf_ai, TRUE);
    gtk_widget_set_hexpand(app->sf_login, TRUE);
    gtk_widget_set_hexpand(app->sf_dl, TRUE);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Site"), 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_host, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Saved"), 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_saved, 1, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Browser identity"), 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_ua, 1, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_ua_custom, 1, 3, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("GPU"), 0, 4, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_hw, 1, 4, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Zoom"), 0, 5, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_zoom, 1, 5, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Downloads"), 0, 6, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_dl, 1, 6, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("AI assistant"), 0, 7, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_ai, 1, 7, 1, 1);
    gtk_grid_attach(GTK_GRID(top), gtk_label_new("Login vault"), 0, 8, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_login, 1, 8, 1, 1);
    gtk_grid_attach(GTK_GRID(top), app->sf_ailogin, 1, 9, 1, 1);
    for (GList *l = gtk_container_get_children(GTK_CONTAINER(top)); l; l = l->next)
        if (GTK_IS_LABEL(l->data)) gtk_label_set_xalign(GTK_LABEL(l->data), 0);
    gtk_box_pack_start(GTK_BOX(content), top, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("My user agents: add, edit, delete, import", build_ua_manager(app), FALSE), FALSE, FALSE, 0);
    ua_combo_refresh(app);

    GtkWidget *cb = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    for (int i = 0; i < 10; i++) {
        app->sf_chk[i] = gtk_check_button_new_with_label(SF_NAMES[i]);
        gtk_box_pack_start(GTK_BOX(cb), app->sf_chk[i], FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(content), expander_panel("What this site is allowed", cb, TRUE), FALSE, FALSE, 0);

    GtkWidget *row = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(row), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(row), 3);
    struct { const char *l; GCallback cb; const char *tip; } B[] = {
        { "Apply & reload", G_CALLBACK(on_site_apply), "Use these settings on the current tab now and reload it" },
        { "Save", G_CALLBACK(on_site_save), "Keep this rule for next time" },
        { "Delete", G_CALLBACK(on_site_delete), "Remove the saved rule for this site" },
        { "Video preset", G_CALLBACK(on_site_video), "Safari/macOS identity, MSE on, hover on, filter off" },
        { "Use current tab", G_CALLBACK(on_site_use_tab), "Load this tab's site and rule into the form" } };
    for (guint i = 0; i < G_N_ELEMENTS(B); i++) {
        GtkWidget *bt = gtk_button_new_with_label(B[i].l);
        gtk_widget_set_tooltip_text(bt, B[i].tip);
        g_signal_connect(bt, "clicked", B[i].cb, app);
        gtk_container_add(GTK_CONTAINER(row), bt);
    }
    gtk_box_pack_start(GTK_BOX(content), row, FALSE, FALSE, 0);
    app->sf_status = gtk_label_new("Open a page, then press Use current tab.");
    gtk_label_set_xalign(GTK_LABEL(app->sf_status), 0);
    gtk_label_set_line_wrap(GTK_LABEL(app->sf_status), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(app->sf_status), 48);
    gtk_box_pack_start(GTK_BOX(content), app->sf_status, FALSE, FALSE, 0);

    /* inline debugger: what the page asks for */
    app->probe_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->probe_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(app->probe_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->probe_view), GTK_WRAP_WORD_CHAR);
    GtkWidget *psw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(psw), 220);
    gtk_container_add(GTK_CONTAINER(psw), app->probe_view);
    GtkWidget *pbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget *pc = gtk_button_new_with_label("Clear"), *pcp = gtk_button_new_with_label("Copy log");
    g_signal_connect(pc, "clicked", G_CALLBACK(on_probe_clear), app);
    g_signal_connect(pcp, "clicked", G_CALLBACK(on_probe_copy), app);
    gtk_box_pack_start(GTK_BOX(pbar), pc, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pbar), pcp, FALSE, FALSE, 0);
    GtkWidget *pbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_box_pack_start(GTK_BOX(pbox), pbar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pbox), psw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("What the site asks for (live probe)", pbox, TRUE), FALSE, FALSE, 0);

    app->env_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->env_label), 0);
    gtk_label_set_selectable(GTK_LABEL(app->env_label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(app->env_label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(app->env_label), 52);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("What the site sees (environment)", app->env_label, FALSE), FALSE, FALSE, 0);

    /* engine options */
    GtkWidget *eb = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);
    const char *en[4] = { "Disable DMABUF renderer (try this on NVIDIA if video spins or flickers)",
        "Disable GPU compositing (full software rendering)",
        "Disable the WebKit sandbox (DANGEROUS, only if the sandbox fails to start)",
        "Look up each tab's public IP (asks check.torproject.org)" };
    gboolean ev[4] = { g_engine_dmabuf, g_engine_comp, g_engine_sandbox, g_engine_ip };
    for (int i = 0; i < 4; i++) {
        app->en_chk[i] = gtk_check_button_new_with_label(en[i]);
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->en_chk[i]), ev[i]);
        gtk_box_pack_start(GTK_BOX(eb), app->en_chk[i], FALSE, FALSE, 0);
    }
    GtkWidget *es = gtk_button_new_with_label("Save engine options");
    g_signal_connect(es, "clicked", G_CALLBACK(on_engine_save), app);
    gtk_box_pack_start(GTK_BOX(eb), es, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Engine (restart needed)", eb, FALSE), FALSE, FALSE, 0);

    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), content);
    site_saved_refresh(app);
    SitePolicy *dp = app->policy_default;
    site_fill_form(app, dp);
    on_ua_changed(GTK_COMBO_BOX(app->sf_ua), app);
    return sw;
}

/* ---- certificate audit page ---- */

static void on_cert_folder(GtkButton *b, gpointer d) {
    char *dir = g_build_filename(g_get_user_data_dir(), "acds_browser", "certs", NULL);
    mkdir_p(dir);
    char *uri = g_filename_to_uri(dir, NULL, NULL);
    if (uri) g_app_info_launch_default_for_uri(uri, NULL, NULL);
    g_free(uri); g_free(dir);
}
static void on_cert_clear_view(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->cert_view)), "", 0);
}

static GtkWidget *build_cert_page(BrowserApp *app) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *info = gtk_label_new("Every https page checks a certificate out when it loads and checks it back in when the tab "
                                    "leaves it or closes. Each certificate is stored once under certs/ by its SHA-256, and every event is "
                                    "appended to cert_audit.log.");
    gtk_label_set_line_wrap(GTK_LABEL(info), TRUE);
    gtk_label_set_xalign(GTK_LABEL(info), 0);
    gtk_label_set_max_width_chars(GTK_LABEL(info), 48);
    gtk_box_pack_start(GTK_BOX(box), info, FALSE, FALSE, 0);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget *b1 = gtk_button_new_with_label("Open certificate folder"), *b2 = gtk_button_new_with_label("Clear view");
    g_signal_connect(b1, "clicked", G_CALLBACK(on_cert_folder), app);
    g_signal_connect(b2, "clicked", G_CALLBACK(on_cert_clear_view), app);
    gtk_box_pack_start(GTK_BOX(bar), b1, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), b2, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), bar, FALSE, FALSE, 0);
    app->cert_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->cert_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(app->cert_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->cert_view), GTK_WRAP_WORD_CHAR);
    char *p = audit_log_path(), *txt = NULL;
    if (g_file_get_contents(p, &txt, NULL, NULL)) {
        char **ln = g_strsplit(txt, "\n", -1);
        guint n = g_strv_length(ln), from = n > 200 ? n - 200 : 0;
        GString *g = g_string_new(NULL);
        for (guint i = from; i < n; i++) if (*ln[i]) { g_string_append(g, ln[i]); g_string_append_c(g, '\n'); }
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->cert_view)), g->str, -1);
        g_string_free(g, TRUE); g_strfreev(ln);
    }
    g_free(txt); g_free(p);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(sw), app->cert_view);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);
    return box;
}

#include "acds_vault_ui.inc"
#include "acds_login_ui.inc"
#include "acds_cookies_ui.inc"
#include "acds_security.inc"
#include "acds_ai.inc"

/* ---- right drawer: Tor / Site / Certificates ---- */

#define RIGHT_N 9
static void on_right_page_toggled(GtkToggleButton *b, gpointer d) {
    BrowserApp *app = d;
    if (!gtk_toggle_button_get_active(b)) return;
    const char *name = g_object_get_data(G_OBJECT(b), "page");
    gtk_stack_set_visible_child_name(GTK_STACK(app->right_stack), name);
    if (!strcmp(name, "site") && !app->updating) site_sync_from_tab(app);
    if (!strcmp(name, "keys")) login_page_shown();
    if (!strcmp(name, "cookies")) cookies_page_shown();
    if (!strcmp(name, "security")) sec_refresh();
    if (!strcmp(name, "opts")) options_page_shown();
}

static void show_right_page(BrowserApp *app, const char *page) {
    if (!strcmp(page, "ai") && aipanel_request(FALSE)) return;
    for (int i = 0; i < RIGHT_N; i++)
        if (!strcmp(g_object_get_data(G_OBJECT(app->right_tabs[i]), "page"), page))
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->right_tabs[i]), TRUE);
    gtk_stack_set_visible_child_name(GTK_STACK(app->right_stack), page);
    reveal(app, app->right_rev, TRUE);
}

static void toggle_right_page(BrowserApp *app, const char *page) {
    if (!strcmp(page, "ai") && aipanel_request(TRUE)) return;
    gboolean open = gtk_revealer_get_reveal_child(GTK_REVEALER(app->right_rev));
    const char *cur = gtk_stack_get_visible_child_name(GTK_STACK(app->right_stack));
    if (open && !g_strcmp0(cur, page)) reveal(app, app->right_rev, FALSE);
    else show_right_page(app, page);
}

/* ---- right drawer: width memory, drag grip, pull tab ---- */
#define DRAWER_MIN_W 560
#define DRAWER_MAX_W 900
static char *ui_conf_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "ui.conf", NULL); }
static int drawer_width_load(void) {
    int w = 580;
    GKeyFile *kf = g_key_file_new(); char *p = ui_conf_path();
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) {
        int v = g_key_file_get_integer(kf, "drawer", "right_width", NULL);
        if (v >= DRAWER_MIN_W && v <= DRAWER_MAX_W) w = v;
    }
    g_key_file_free(kf); g_free(p);
    return w;
}
static void drawer_width_save(int w) {
    GKeyFile *kf = g_key_file_new(); char *p = ui_conf_path(), *d = g_path_get_dirname(p);
    g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL);
    g_key_file_set_integer(kf, "drawer", "right_width", w);
    mkdir_p(d);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(d); g_free(p); g_key_file_free(kf);
}
static struct { gboolean down, moved; double x0; int w0; } g_grip;
static void on_grip_realize(GtkWidget *w, gpointer d) {
    GdkCursor *c = gdk_cursor_new_from_name(gtk_widget_get_display(w), "col-resize");
    if (c) { gdk_window_set_cursor(gtk_widget_get_window(w), c); g_object_unref(c); }
}
static gboolean on_grip_press(GtkWidget *w, GdkEventButton *ev, gpointer d) {
    if (ev->button != 1) return FALSE;
    GtkWidget *box = g_object_get_data(G_OBJECT(w), "content");
    g_grip.down = TRUE; g_grip.moved = FALSE; g_grip.x0 = ev->x_root; g_grip.w0 = gtk_widget_get_allocated_width(box);
    return TRUE;
}
static gboolean on_grip_motion(GtkWidget *w, GdkEventMotion *ev, gpointer d) {
    if (!g_grip.down) return FALSE;
    BrowserApp *app = g_object_get_data(G_OBJECT(w), "app");
    GtkWidget *box = g_object_get_data(G_OBJECT(w), "content");
    double dx = g_grip.x0 - ev->x_root;
    if (fabs(dx) > 3) g_grip.moved = TRUE;
    if (!g_grip.moved) return TRUE;
    int maxw = MIN(DRAWER_MAX_W, gtk_widget_get_allocated_width(app->overlay) - 80);
    int nw = CLAMP(g_grip.w0 + (int)dx, DRAWER_MIN_W, MAX(DRAWER_MIN_W, maxw));
    gtk_scrolled_window_set_min_content_width(GTK_SCROLLED_WINDOW(box), nw);
    return TRUE;
}
static gboolean on_grip_release(GtkWidget *w, GdkEventButton *ev, gpointer d) {
    if (!g_grip.down) return FALSE;
    g_grip.down = FALSE;
    BrowserApp *app = g_object_get_data(G_OBJECT(w), "app");
    GtkWidget *box = g_object_get_data(G_OBJECT(w), "content");
    if (!g_grip.moved) { reveal(app, app->right_rev, FALSE); return TRUE; }
    if (g_grip.x0 - ev->x_root < -60 && gtk_widget_get_allocated_width(box) <= DRAWER_MIN_W) { reveal(app, app->right_rev, FALSE); return TRUE; }   /* dragged right past the minimum: dismiss */
    drawer_width_save(gtk_widget_get_allocated_width(box));
    return TRUE;
}
static void on_pull_left(GtkButton *b, gpointer d) { toggle_rev(d, ((BrowserApp *)d)->left_rev); }
static void on_pull_bottom(GtkButton *b, gpointer d) { toggle_rev(d, ((BrowserApp *)d)->bottom_rev); }
static void on_pulltab_clicked(GtkButton *b, gpointer data) {
    BrowserApp *app = data;
    const char *cur = gtk_stack_get_visible_child_name(GTK_STACK(app->right_stack));
    show_right_page(app, cur ? cur : "ai");
}

static GtkWidget *build_right_drawer(BrowserApp *app) {
    GtkWidget *box;
    GtkWidget *x = drawer_frame(app, app->right_rev, "Navigation engine", "acds-drawer-right", &box);
    g_signal_connect(x, "clicked", G_CALLBACK(on_drawer_close_clicked), app);
    app->right_stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_tor_page(app), "tor");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_site_page(app), "site");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_cert_page(app), "certs");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_vault_page(app), "vault");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_assistant_page(app), "ai");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_logins_page(app), "keys");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_cookies_page(app), "cookies");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_security_page(app), "security");
    gtk_stack_add_named(GTK_STACK(app->right_stack), build_options_page(app), "opts");
    const char *names[RIGHT_N] = { "ai", "keys", "tor", "site", "certs", "cookies", "security", "vault", "opts" },
               *labels[RIGHT_N] = { "AI", "Keys", "Tor", "Site", "Certs", "Cookies", "Security", "Downloads", "Options" };
    GtkWidget *row = gtk_flow_box_new(), *first = NULL;
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(row), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(row), 5);
    gtk_flow_box_set_homogeneous(GTK_FLOW_BOX(row), TRUE);
    for (int i = 0; i < RIGHT_N; i++) {
        GtkWidget *r = gtk_radio_button_new_with_label_from_widget(first ? GTK_RADIO_BUTTON(first) : NULL, labels[i]);
        if (!first) first = r;
        gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(r), FALSE);
        g_object_set_data(G_OBJECT(r), "page", (gpointer)names[i]);
        g_signal_connect(r, "toggled", G_CALLBACK(on_right_page_toggled), app);
        gtk_container_add(GTK_CONTAINER(row), r);
        app->right_tabs[i] = r;
    }
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), app->right_stack, TRUE, TRUE, 0);
    /* the drawer is as wide as the remembered width (not as wide as its widest page), so the grip can resize it both ways */
    GtkWidget *wsw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(wsw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(wsw), FALSE);
    gtk_scrolled_window_set_min_content_width(GTK_SCROLLED_WINDOW(wsw), drawer_width_load());
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(wsw), GTK_SHADOW_NONE);
    gtk_container_add(GTK_CONTAINER(wsw), box);
    /* grip on the left edge: drag to resize, click to close */
    GtkWidget *grip = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(grip), "acds-grip");
    gtk_widget_set_size_request(grip, 16, -1);
    gtk_container_add(GTK_CONTAINER(grip), gtk_label_new("\xE2\x8B\xAE"));
    gtk_widget_set_tooltip_text(grip, "Grab and drag to slide the drawer wider or narrower. Click to close.");
    gtk_widget_add_events(grip, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK);
    g_object_set_data(G_OBJECT(grip), "content", wsw);
    g_object_set_data(G_OBJECT(grip), "app", app);
    g_signal_connect(grip, "realize", G_CALLBACK(on_grip_realize), NULL);
    g_signal_connect(grip, "button-press-event", G_CALLBACK(on_grip_press), NULL);
    g_signal_connect(grip, "motion-notify-event", G_CALLBACK(on_grip_motion), NULL);
    g_signal_connect(grip, "button-release-event", G_CALLBACK(on_grip_release), NULL);
    GtkWidget *wrap = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(wrap), grip, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(wrap), wsw, TRUE, TRUE, 0);
    return wrap;
}

/* ---- audit console drawer ---- */
static void on_console_clear(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    gtk_text_buffer_set_text(app->console_buf, "", 0);
}

static GtkWidget *build_bottom_drawer(BrowserApp *app) {
    GtkWidget *box;
    GtkWidget *x = drawer_frame(app, app->bottom_rev, "Security audit console", "acds-drawer-bottom", &box);
    g_signal_connect(x, "clicked", G_CALLBACK(on_drawer_close_clicked), app);
    GtkWidget *clear = gtk_button_new_with_label("Clear");
    g_signal_connect(clear, "clicked", G_CALLBACK(on_console_clear), app);
    GtkWidget *bar = gtk_widget_get_parent(x);
    gtk_box_pack_end(GTK_BOX(bar), clear, FALSE, FALSE, 0);
    gtk_box_reorder_child(GTK_BOX(bar), x, 0);
    gtk_box_reorder_child(GTK_BOX(bar), clear, 1);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(sw), app->console_view);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);
    gtk_widget_set_size_request(sw, 100, 170);
    GtkWidget *wrap = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_pack_start(GTK_BOX(wrap), edge_grip_new(app, app->bottom_rev, sw, TRUE), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(wrap), box, TRUE, TRUE, 0);
    return wrap;
}

/* ================================================================ themes */

#include "acds_panels.inc"     /* v17: sliding / split / retractable panels */
#include "acds_options.inc"    /* v17: Options page (security matrix, exempt domains, flags, layout) */
#include "acds_comms.inc"       /* onion-to-onion encrypted chat: backend */
#include "acds_comms_ui.inc"    /* onion-to-onion encrypted chat: widgets */
#include "acds_header.inc"
#include "acds_hud.inc"         /* v18: security HUD, tab AI bulb + alert counters, balloons, Ask AI */
#include "acds_about.inc"       /* v19: logo, About window, Ship's Manifest */

static void apply_extra_css(BrowserApp *app, AcdsThemeId id) {
    const AcdsThemePalette *p = &g_acds_palettes[id];
    if (!app->extra_css) {
        app->extra_css = gtk_css_provider_new();
        gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(app->extra_css),
                                                  GTK_STYLE_PROVIDER_PRIORITY_USER + 1);
    }
    char *css = g_strdup_printf(
        "headerbar { background-image: none; background-color: %1$s; color: %2$s; border-bottom: 1px solid %3$s; box-shadow: none; }\n"
        "headerbar .title { font-weight: bold; color: %2$s; }\n"
        "headerbar .subtitle { color: %8$s; }\n"
        "menubar { background-color: %1$s; color: %2$s; }\n"
        "menubar > menuitem { padding: 3px 10px; }\n"
        "menubar > menuitem:hover { background-color: %4$s; }\n"
        ".navbar { background-color: %1$s; border-bottom: 1px solid %3$s; padding: 5px; }\n"
        ".navbar entry { border-radius: 14px; padding: 5px 12px; background-color: %6$s; color: %2$s; border: 1px solid %3$s; }\n"
        ".navbar button { border-radius: 14px; padding: 4px 10px; }\n"
        "notebook > header { background-color: %1$s; }\n"
        "notebook > header tab { padding: 3px 8px; border-radius: 8px 8px 0 0; }\n"
        "notebook > header tab label { color: %2$s; }\n"
        "notebook > header tab:checked label { color: %2$s; font-weight: bold; }\n"
        "notebook > header tab button { padding: 0 4px; min-height: 16px; min-width: 16px; border-radius: 9px; border-color: transparent; background-color: transparent; }\n"
        "notebook > header tab button:hover { background-color: %5$s; color: %7$s; }\n"
        ".route-badge { font-size: 8pt; font-weight: bold; padding: 0 6px; border-radius: 8px; }\n"
        ".route-direct { background-color: %4$s; color: %2$s; }\n"
        ".route-iso { background-color: #d9a400; color: #1b1400; }\n"
        ".route-tor { background-color: #7d4cdb; color: #ffffff; }\n"
        "button.route-direct, button.route-iso, button.route-tor { font-weight: bold; border-radius: 14px; }\n"
        ".statusbar-box { background-color: %1$s; border-top: 1px solid %3$s; padding: 2px 8px; }\n"
        ".statusbar-box label { color: %8$s; }\n"
        ".statusbar-box button { padding: 1px 10px; min-height: 18px; border-radius: 12px; }\n"
        ".statusbar-box button:checked { background-color: %5$s; color: %7$s; }\n"
        ".acds-drawer { background-color: %1$s; border: 1px solid %3$s; box-shadow: 0 0 20px rgba(0,0,0,0.55); }\n"
        ".acds-drawer-left { border-width: 0 2px 0 0; border-color: %5$s; }\n"
        ".acds-drawer-right { border-width: 0 0 0 2px; border-color: %5$s; box-shadow: -10px 0 28px rgba(0,0,0,0.40); }\n"
        ".acds-pulltab { background-color: %1$s; color: %5$s; border: 1px solid %3$s; border-right-width: 0; border-radius: 10px 0 0 10px; padding: 22px 4px; min-width: 14px; box-shadow: -2px 0 8px rgba(0,0,0,0.35); }\n"
        ".acds-pulltab:hover { background-color: %5$s; color: %7$s; }\n"
        ".acds-grip { background-color: %4$s; border-left: 1px solid %3$s; border-right: 1px solid %3$s; min-width: 14px; }\n"
        ".acds-grip label { color: %8$s; font-weight: bold; }\n"
        ".acds-grip:hover { background-color: %5$s; }\n"
        ".acds-grip:hover label { color: %7$s; }\n"
        ".acds-pulltab-left { border-radius: 0 10px 10px 0; border-width: 1px 1px 1px 0; box-shadow: 2px 0 8px rgba(0,0,0,0.35); }\n"
        ".acds-pulltab-bottom { border-radius: 10px 10px 0 0; border-width: 1px 1px 0 1px; padding: 2px 18px; box-shadow: 0 -2px 8px rgba(0,0,0,0.35); }\n"
        ".sec-high { color: #ff6b6b; font-weight: bold; }\n"
        ".acds-float { background-color: %1$s; color: %2$s; border: 2px solid %5$s; border-radius: 8px; box-shadow: 0 10px 34px rgba(0,0,0,0.55); }\n"
        ".acds-float-title { background-color: %5$s; border-radius: 5px 5px 0 0; padding: 4px 6px; }\n"
        ".acds-float-title label { color: %7$s; font-weight: bold; }\n"
        ".acds-float-title button { padding: 1px 8px; min-height: 20px; }\n"
        ".acds-float label { color: %2$s; }\n"
        ".hx-bar button { padding: 2px 8px; min-height: 22px; }\n"
        ".hx-bar button:checked { background-color: %5$s; color: %7$s; }\n"
        ".hx-cap { font-size: 7pt; color: %8$s; }\n"
        ".hx-time { font-weight: bold; font-family: Monospace; font-size: 10pt; color: %2$s; }\n"
        ".acds-drawer-bottom { border-width: 2px 0 0 0; border-color: %5$s; }\n"
        ".acds-drawer .acds-title { font-weight: bold; font-size: 11pt; color: %2$s; }\n"
        ".acds-drawer expander title { padding: 4px 2px; font-weight: bold; }\n"
        ".acds-drawer entry { background-color: %6$s; color: %2$s; border: 1px solid %3$s; border-radius: 6px; }\n"
        ".acds-drawer treeview, .acds-drawer list { background-color: %6$s; color: %2$s; }\n"
        ".acds-drawer treeview:selected, .acds-drawer row:selected { background-color: %5$s; color: %7$s; }\n"
        ".acds-drawer row { padding: 4px 6px; }\n"
        ".acds-drawer textview, .acds-drawer textview text { background-color: %6$s; color: %2$s; font-family: Monospace; font-size: 10pt; }\n"
        ".acds-glow { color: %9$s; }\n"
        "progressbar trough { min-height: 8px; background-color: %6$s; border-radius: 4px; }\n"
        "progressbar progress { min-height: 8px; background-color: %5$s; border-radius: 4px; }\n",
        p->panel_bg, p->text_fg, p->border, p->hover_bg, p->accent, p->view_bg, p->text_on_acc, p->text_sub, p->glow);
    char *pcss = pn_css_for(p), *ocss = opt_css_for(p);
    char *all = g_strconcat(css, pcss, ocss, hud_css_const(), about_css_const(), NULL);
    gtk_css_provider_load_from_data(app->extra_css, all, -1, NULL);
    g_free(css); g_free(pcss); g_free(ocss); g_free(all);
}

static void set_theme(BrowserApp *app, AcdsThemeId id) {
    if (id < 0 || id >= ACDS_THEME_COUNT) id = ACDS_THEME_MOSSY_GREEN;
    acds_apply_theme(id);
    apply_extra_css(app, id);
    voice_palette_from_theme(app, id);
    char *p = g_build_filename(g_get_user_config_dir(), "acds_browser", "theme.conf", NULL);
    char *dir = g_path_get_dirname(p);
    mkdir_p(dir);
    char *s = g_strdup_printf("%d\n", id);
    g_file_set_contents(p, s, -1, NULL);
    g_free(s); g_free(dir); g_free(p);
    app->updating = TRUE;
    for (GSList *l = app->theme_items; l; l = l->next)
        if (GPOINTER_TO_INT(g_object_get_data(G_OBJECT(l->data), "acds-id")) == (int)id)
            gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(l->data), TRUE);
    app->updating = FALSE;
    gtk_widget_queue_draw(app->window);
}

static void on_theme_item(GtkCheckMenuItem *mi, gpointer data) {
    BrowserApp *app = data;
    if (app->updating || !gtk_check_menu_item_get_active(mi)) return;
    set_theme(app, GPOINTER_TO_INT(g_object_get_data(G_OBJECT(mi), "acds-id")));
}

/* ============================================================ callbacks */

static void on_nav_back(GtkWidget *b, gpointer d) { BrowserTab *t = current_tab(d); if (t) webkit_web_view_go_back(WEBKIT_WEB_VIEW(t->web_view)); }
static void on_nav_forward(GtkWidget *b, gpointer d) { BrowserTab *t = current_tab(d); if (t) webkit_web_view_go_forward(WEBKIT_WEB_VIEW(t->web_view)); }
static void on_nav_refresh(GtkWidget *b, gpointer d) { BrowserTab *t = current_tab(d); if (t) webkit_web_view_reload(WEBKIT_WEB_VIEW(t->web_view)); }
static void on_zoom_reset(GtkWidget *b, gpointer d) { zoom_by(d, 1, TRUE); }

static void on_new_tab_menu(GtkMenuItem *mi, gpointer data) {
    BrowserApp *app = data;
    int mode = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(mi), "mode"));
    TorNode *n = g_object_get_data(G_OBJECT(mi), "node");
    create_new_tab(app, NULL, mode == 0 ? ROUTE_DIRECT : mode == 1 ? ROUTE_ISOLATED : ROUTE_TOR, n);
}

static void on_reopen_menu(GtkMenuItem *mi, gpointer data) {
    BrowserApp *app = data;
    BrowserTab *t = current_tab(app);
    if (!t) return;
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    if (!uri || g_str_has_prefix(uri, "about:")) uri = t->pending_url;
    int mode = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(mi), "mode"));
    TorNode *n = g_object_get_data(G_OBJECT(mi), "node");
    create_new_tab(app, uri, mode == 0 ? ROUTE_DIRECT : mode == 1 ? ROUTE_ISOLATED : ROUTE_TOR, n);
}

static GtkWidget *container_menu(BrowserApp *app, GCallback cb, gboolean reopen) {
    GtkWidget *menu = gtk_menu_new();
    const char *pre = reopen ? "Re-open in " : "New ";
    GtkWidget *mi;
    char *l;
    l = g_strdup_printf("%sDirect tab", pre); mi = gtk_menu_item_new_with_label(l); g_free(l);
    g_object_set_data(G_OBJECT(mi), "mode", GINT_TO_POINTER(0));
    g_signal_connect(mi, "activate", cb, app); gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
    l = g_strdup_printf("%sIsolated tab (throw-away storage)", pre); mi = gtk_menu_item_new_with_label(l); g_free(l);
    g_object_set_data(G_OBJECT(mi), "mode", GINT_TO_POINTER(1));
    g_signal_connect(mi, "activate", cb, app); gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        l = g_strdup_printf("%sTor tab: %s%s%s", pre, n->name, *n->countries ? "  exit " : "", n->countries);
        mi = gtk_menu_item_new_with_label(l); g_free(l);
        g_object_set_data(G_OBJECT(mi), "mode", GINT_TO_POINTER(2));
        g_object_set_data(G_OBJECT(mi), "node", n);
        g_signal_connect(mi, "activate", cb, app);
        gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
    }
    gtk_widget_show_all(menu);
    return menu;
}

static void on_add_tab_clicked(GtkWidget *btn, gpointer data) {
    BrowserApp *app = data;
    GtkWidget *menu = container_menu(app, G_CALLBACK(on_new_tab_menu), FALSE);
    gtk_menu_popup_at_widget(GTK_MENU(menu), btn, GDK_GRAVITY_SOUTH_WEST, GDK_GRAVITY_NORTH_WEST, NULL);
}
static void on_route_clicked(GtkWidget *btn, gpointer data) {
    BrowserApp *app = data;
    GtkWidget *menu = container_menu(app, G_CALLBACK(on_reopen_menu), TRUE);
    gtk_menu_popup_at_widget(GTK_MENU(menu), btn, GDK_GRAVITY_SOUTH_WEST, GDK_GRAVITY_NORTH_WEST, NULL);
}

static void on_paste_and_go_clicked(GtkWidget *btn, gpointer data) {
    BrowserApp *app = data;
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gchar *text = gtk_clipboard_wait_for_text(cb);
    if (text) {
        g_strstrip(text);
        gtk_entry_set_text(GTK_ENTRY(app->url_entry), text);
        BrowserTab *t = current_tab(app);
        if (t) { char *u = normalize_input(text); tab_navigate(t, u); g_free(u); }
        g_free(text);
    }
}

static void on_add_bookmark_clicked(GtkWidget *btn, gpointer data) {
    BrowserApp *app = data;
    BrowserTab *tab = current_tab(app);
    if (!tab) return;
    const char *url = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(tab->web_view));
    const char *title = webkit_web_view_get_title(WEBKIT_WEB_VIEW(tab->web_view));
    if (!url || g_str_has_prefix(url, "about:")) return;
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Create Secure Bookmark Record", GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Save to Base System", GTK_RESPONSE_ACCEPT, "Cancel", GTK_RESPONSE_REJECT, NULL);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 6);
    gtk_container_set_border_width(GTK_CONTAINER(grid), 12);
    GtkWidget *lbl = gtk_label_new("Provide a concise site abstract/description:");
    GtkWidget *entry = gtk_entry_new();
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_entry_set_activates_default(GTK_ENTRY(entry), TRUE);
    gtk_grid_attach(GTK_GRID(grid), lbl, 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), entry, 0, 1, 1, 1);
    gtk_container_add(GTK_CONTAINER(content), grid);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog), GTK_RESPONSE_ACCEPT);
    gtk_widget_show_all(dialog);
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        save_bookmark_to_disk(title, url, gtk_entry_get_text(GTK_ENTRY(entry)));
        bookmarks_reload(app);
    }
    gtk_widget_destroy(dialog);
}

static void on_exempt_current_domain_clicked(GtkWidget *btn, gpointer data) { ex_add_current(data); }

static void on_toggle_inspector(GtkWidget *mi, gpointer data) {
    BrowserTab *t = current_tab(data);
    if (!t) return;
    WebKitWebInspector *ins = webkit_web_view_get_inspector(WEBKIT_WEB_VIEW(t->web_view));
    if (webkit_web_inspector_is_attached(ins)) webkit_web_inspector_close(ins); else webkit_web_inspector_show(ins);
}

static gboolean on_window_key_release(GtkWidget *w, GdkEventKey *ev, gpointer data) {
    (void)w; (void)data;
    if (ev->keyval == GDK_KEY_F9) { voice_ptt(FALSE); return TRUE; }
    return FALSE;
}

static gboolean on_window_key(GtkWidget *w, GdkEventKey *ev, gpointer data) {
    BrowserApp *app = data;
    if (ev->keyval == GDK_KEY_F9) { voice_ptt(TRUE); return TRUE; }
    guint m = ev->state & gtk_accelerator_get_default_mod_mask();
    guint k = gdk_keyval_to_lower(ev->keyval);
    if (m == GDK_CONTROL_MASK) {
        switch (k) {
        case GDK_KEY_t: { GtkWidget *menu = container_menu(app, G_CALLBACK(on_new_tab_menu), FALSE);
                          gtk_menu_popup_at_widget(GTK_MENU(menu), app->route_btn, GDK_GRAVITY_SOUTH_WEST, GDK_GRAVITY_NORTH_WEST, NULL); return TRUE; }
        case GDK_KEY_w: { BrowserTab *t = current_tab(app); if (t) on_close_tab_button_clicked(NULL, t); return TRUE; }
        case GDK_KEY_l: gtk_widget_grab_focus(app->url_entry); gtk_editable_select_region(GTK_EDITABLE(app->url_entry), 0, -1); return TRUE;
        case GDK_KEY_backslash: pn_toggle_split(app); return TRUE;
        case GDK_KEY_b: toggle_rev(app, app->left_rev); return TRUE;
        case GDK_KEY_j: toggle_rev(app, app->bottom_rev); return TRUE;
        case GDK_KEY_r: on_nav_refresh(NULL, app); return TRUE;
        case GDK_KEY_plus: case GDK_KEY_equal: zoom_by(app, ZOOM_STEP, FALSE); return TRUE;
        case GDK_KEY_minus: zoom_by(app, 1.0 / ZOOM_STEP, FALSE); return TRUE;
        case GDK_KEY_0: zoom_by(app, 1, TRUE); return TRUE;
        }
    } else if (m == (GDK_CONTROL_MASK | GDK_SHIFT_MASK)) {
        if (k == GDK_KEY_t) { toggle_right_page(app, "tor"); return TRUE; }
        if (k == GDK_KEY_s) { toggle_right_page(app, "site"); return TRUE; }
        if (k == GDK_KEY_k) { toggle_right_page(app, "certs"); return TRUE; }
        if (k == GDK_KEY_d) { toggle_right_page(app, "vault"); return TRUE; }
        if (k == GDK_KEY_a) { toggle_right_page(app, "ai"); return TRUE; }
        if (k == GDK_KEY_l) { toggle_right_page(app, "keys"); return TRUE; }
        if (k == GDK_KEY_c) { toggle_right_page(app, "cookies"); return TRUE; }
        if (k == GDK_KEY_e) { toggle_right_page(app, "security"); return TRUE; }
        if (k == GDK_KEY_o) { toggle_right_page(app, "opts"); return TRUE; }
        if (k == GDK_KEY_v) { if (!voice_is_listening() && !voice_engine_running()) ai_set_running(TRUE); voice_set_listening(!voice_is_listening()); return TRUE; }
        if (k == GDK_KEY_h) { gboolean on = !voice_is_listening(); hx_hands_free(on, TRUE); return TRUE; }
        if (k == GDK_KEY_n) { create_new_tab(app, NULL, ROUTE_TOR, NULL); return TRUE; }
        if (k == GDK_KEY_i) { create_new_tab(app, NULL, ROUTE_ISOLATED, NULL); return TRUE; }
    } else if (m == GDK_MOD1_MASK) {
        if (ev->keyval == GDK_KEY_Left) { on_nav_back(NULL, app); return TRUE; }
        if (ev->keyval == GDK_KEY_Right) { on_nav_forward(NULL, app); return TRUE; }
    }
    return FALSE;
}

static void shutdown_tor(BrowserApp *app) {
    for (guint i = 0; i < app->nodes->len; i++) {
        TorNode *n = app->nodes->pdata[i];
        if (n->proc) { n->stop_requested = TRUE; g_subprocess_send_signal(n->proc, SIGTERM); }
    }
}

static void on_window_destroy(GtkWidget *w, gpointer d) {
    shutdown_tor(d);
    ai_shutdown();
    voice_shutdown();
    login_shutdown();
    vault_shutdown();
    gtk_main_quit();
}

static void on_split_clicked(GtkWidget *b, gpointer d) { pn_toggle_split(d); }

static GtkWidget *tbtn(const char *icon, const char *label, const char *tip, GCallback cb, gpointer d) {
    GtkWidget *b = gtk_button_new_with_label(label);
    (void)icon;
    gtk_widget_set_tooltip_text(b, tip);
    gtk_widget_set_focus_on_click(b, FALSE);
    g_signal_connect(b, "clicked", cb, d);
    return b;
}

/* ================================================================== main */

int main(int argc, char *argv[]) {
    g_setenv("WEBKIT_FORCE_SANDBOX", "0", TRUE);
    engine_load();
    gtk_init(&argc, &argv);

    openlog("ACDS_NAV_ENGINE", LOG_PID | LOG_CONS, LOG_USER);
    BrowserApp *app = g_new0(BrowserApp, 1);
    app->security_mode = SEC_LEVEL_HARDENED;
    app->javascript_globally_enabled = TRUE;
    app->instance_id = "v13";
    app->ip_lookup = g_engine_ip;
    policies_load(app);
    vault_init(app);
    login_init(app);
    app->nodes = g_ptr_array_new();
    app->hosts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    app->started = g_get_monotonic_time();

    app->window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app->window), "Freedom Network Navigator");
    gtk_window_set_default_size(GTK_WINDOW(app->window), 1400, 950);
    about_init(app);
    about_set_window_icon(GTK_WINDOW(app->window));          /* v19: the embedded logo replaces the file-path logo */
    gtk_window_set_wmclass(GTK_WINDOW(app->window), "Freedom Network Navigator", "Freedom Network Navigator");

    GtkWidget *header_bar = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(header_bar), TRUE);
    gtk_header_bar_set_custom_title(GTK_HEADER_BAR(header_bar), gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0));   /* v18: the old title area is the security HUD (next to the volume) */
    GtkWidget *title_icon = about_logo_button(32);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(header_bar), title_icon);
    gtk_window_set_titlebar(GTK_WINDOW(app->window), header_bar);

    /* console must exist before anything logs */
    app->console_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->console_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(app->console_view), FALSE);
    app->console_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->console_view));

    /* theme: saved choice or mossy green */
    AcdsThemeId theme = ACDS_THEME_MOSSY_GREEN;
    {
        char *p = g_build_filename(g_get_user_config_dir(), "acds_browser", "theme.conf", NULL);
        char *s = NULL;
        if (g_file_get_contents(p, &s, NULL, NULL)) { int v = atoi(s); if (v >= 0 && v < ACDS_THEME_COUNT) theme = v; }
        g_free(s); g_free(p);
    }

    tor_profiles_load(app);

    /* theme picker in the header bar */
    GtkWidget *theme_btn = gtk_menu_button_new();
    gtk_button_set_label(GTK_BUTTON(theme_btn), "Theme");
    GtkWidget *theme_menu = gtk_menu_new();
    GSList *grp = NULL;
    for (int i = 0; i < ACDS_THEME_COUNT; i++) {
        GtkWidget *r = gtk_radio_menu_item_new_with_label(grp, acds_get_theme_name(i));
        grp = gtk_radio_menu_item_get_group(GTK_RADIO_MENU_ITEM(r));
        g_object_set_data(G_OBJECT(r), "acds-id", GINT_TO_POINTER(i));
        g_signal_connect(r, "toggled", G_CALLBACK(on_theme_item), app);
        gtk_menu_shell_append(GTK_MENU_SHELL(theme_menu), r);
        app->theme_items = g_slist_append(app->theme_items, r);
    }
    gtk_widget_show_all(theme_menu);
    gtk_menu_button_set_popup(GTK_MENU_BUTTON(theme_btn), theme_menu);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header_bar), theme_btn);
    hx_header_build(app, header_bar);

    g_signal_connect(app->window, "destroy", G_CALLBACK(on_window_destroy), app);
    g_signal_connect(app->window, "key-press-event", G_CALLBACK(on_window_key), app);
    g_signal_connect(app->window, "key-release-event", G_CALLBACK(on_window_key_release), app);

    GtkWidget *main_vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(app->window), main_vbox);

    /* v17: the old menu bar (Browser Options / Security Profiler Matrix) lives on the drawer's Options page (Ctrl+Shift+O) */

    /* navigation ribbon */
    GtkWidget *nav = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    gtk_style_context_add_class(gtk_widget_get_style_context(nav), "navbar");
    app->route_btn = gtk_button_new_with_label("DIRECT");
    gtk_widget_set_tooltip_text(app->route_btn, "Container of this tab. Click to re-open the page in another container.");
    g_signal_connect(app->route_btn, "clicked", G_CALLBACK(on_route_clicked), app);
    app->url_entry = gtk_entry_new();
    gtk_widget_set_hexpand(app->url_entry, TRUE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->url_entry), "address or search   (Ctrl+L)");
    gtk_entry_set_width_chars(GTK_ENTRY(app->url_entry), 8);
    g_signal_connect(app->url_entry, "activate", G_CALLBACK(on_url_activate), app);
    app->zoom_btn = tbtn(NULL, "100%", "Zoom (Ctrl +/-/0, Ctrl+scroll). Click to reset.", G_CALLBACK(on_zoom_reset), app);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\x97\x80", "Back (Alt+Left)", G_CALLBACK(on_nav_back), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\x96\xB6", "Forward (Alt+Right)", G_CALLBACK(on_nav_forward), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\x86\xBB", "Reload (Ctrl+R)", G_CALLBACK(on_nav_refresh), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), app->route_btn, FALSE, FALSE, 0);
    app->ip_label = gtk_label_new("IP -");
    gtk_label_set_ellipsize(GTK_LABEL(app->ip_label), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(app->ip_label), 30);
    app->ip_chip = cc_chip_new(27, 18);
    gtk_widget_set_tooltip_text(app->ip_chip, "Country websites see for this tab (Options > Country display: flags or text)");
    gtk_box_pack_start(GTK_BOX(nav), app->ip_chip, FALSE, FALSE, 2);
    gtk_box_pack_start(GTK_BOX(nav), app->ip_label, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(nav), app->url_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(nav), app->zoom_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "Paste & Go", "Paste clipboard and navigate", G_CALLBACK(on_paste_and_go_clicked), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\x9C\x94 Authorize", "Authorize this domain for session storage", G_CALLBACK(on_exempt_current_domain_clicked), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\x98\x86", "Bookmark this page", G_CALLBACK(on_add_bookmark_clicked), app), FALSE, FALSE, 0);
    app->btn_key = tbtn(NULL, "Keys", "Login vault: fill this site's saved login, or open the vault (Ctrl+Shift+L)", G_CALLBACK(on_key_button), app);
    app->btn_ai = tbtn(NULL, "AI", "Assistant: chat, voice and browser control (Ctrl+Shift+A, mic: Ctrl+Shift+V, hold F9 to talk)", G_CALLBACK(on_ai_button), app);
    gtk_box_pack_start(GTK_BOX(nav), app->btn_key, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), app->btn_ai, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "\xE2\xA7\x89 Split", "Split screen: this tab and the previous one side by side; press again to unsplit (Ctrl+\\)", G_CALLBACK(on_split_clicked), app), FALSE, FALSE, 0);
    {
        GtkWidget *mb = gtk_menu_button_new();
        gtk_button_set_label(GTK_BUTTON(mb), "\xE2\x8A\x9E");
        gtk_widget_set_tooltip_text(mb, "Arrange: tile, float or return all tabs; slide panels back out");
        gtk_menu_button_set_popup(GTK_MENU_BUTTON(mb), pn_arrange_menu(app));
        gtk_box_pack_start(GTK_BOX(nav), mb, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(nav), tbtn(NULL, "+ Tab", "New tab: choose Direct / Isolated / Tor profile (Ctrl+T)", G_CALLBACK(on_add_tab_clicked), app), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main_vbox), nav, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main_vbox), build_offer_bar(app), FALSE, FALSE, 0);

    /* notebook inside an overlay that hosts the three drawers */
    app->notebook = gtk_notebook_new();
    gtk_notebook_set_scrollable(GTK_NOTEBOOK(app->notebook), TRUE);
    g_signal_connect(app->notebook, "switch-page", G_CALLBACK(on_tab_changed), app);
    app->overlay = gtk_overlay_new();
    gtk_container_add(GTK_CONTAINER(app->overlay), app->notebook);
    gtk_box_pack_start(GTK_BOX(main_vbox), app->overlay, TRUE, TRUE, 0);
    opt_flag_load();
    pn_init(app);                      /* v17: panel layer sits above the page area and below the drawers */

    app->left_rev = make_revealer(GTK_REVEALER_TRANSITION_TYPE_SLIDE_RIGHT, GTK_ALIGN_START, GTK_ALIGN_FILL);
    app->right_rev = make_revealer(GTK_REVEALER_TRANSITION_TYPE_SLIDE_LEFT, GTK_ALIGN_END, GTK_ALIGN_FILL);
    app->bottom_rev = make_revealer(GTK_REVEALER_TRANSITION_TYPE_SLIDE_UP, GTK_ALIGN_FILL, GTK_ALIGN_END);
    gtk_container_add(GTK_CONTAINER(app->left_rev), build_left_drawer(app));
    gtk_container_add(GTK_CONTAINER(app->right_rev), build_right_drawer(app));
    gtk_container_add(GTK_CONTAINER(app->bottom_rev), build_bottom_drawer(app));
    /* slim pull tab on the right edge; added first so the open drawer covers it */
    GtkWidget *pull = gtk_button_new_with_label("\xE2\x80\xB9");
    gtk_style_context_add_class(gtk_widget_get_style_context(pull), "acds-pulltab");
    gtk_widget_set_halign(pull, GTK_ALIGN_END);
    gtk_widget_set_valign(pull, GTK_ALIGN_CENTER);
    gtk_widget_set_focus_on_click(pull, FALSE);
    gtk_widget_set_tooltip_text(pull, "Open the Navigation engine drawer");
    g_signal_connect(pull, "clicked", G_CALLBACK(on_pulltab_clicked), app);
    gtk_revealer_set_transition_duration(GTK_REVEALER(app->right_rev), 300);
    GtkWidget *pull_l = gtk_button_new_with_label("\xE2\x80\xBA"), *pull_b = gtk_button_new_with_label("\xEF\xB8\xBF");
    gtk_style_context_add_class(gtk_widget_get_style_context(pull_l), "acds-pulltab");
    gtk_style_context_add_class(gtk_widget_get_style_context(pull_l), "acds-pulltab-left");
    gtk_style_context_add_class(gtk_widget_get_style_context(pull_b), "acds-pulltab");
    gtk_style_context_add_class(gtk_widget_get_style_context(pull_b), "acds-pulltab-bottom");
    gtk_widget_set_halign(pull_l, GTK_ALIGN_START); gtk_widget_set_valign(pull_l, GTK_ALIGN_CENTER);
    gtk_widget_set_halign(pull_b, GTK_ALIGN_CENTER); gtk_widget_set_valign(pull_b, GTK_ALIGN_END);
    gtk_widget_set_focus_on_click(pull_l, FALSE); gtk_widget_set_focus_on_click(pull_b, FALSE);
    gtk_widget_set_tooltip_text(pull_l, "Slide out the Library (bookmarks, history) - Ctrl+B");
    gtk_widget_set_tooltip_text(pull_b, "Slide up the Security audit console - Ctrl+J");
    g_signal_connect(pull_l, "clicked", G_CALLBACK(on_pull_left), app);
    g_signal_connect(pull_b, "clicked", G_CALLBACK(on_pull_bottom), app);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), pull_l);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), pull_b);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), app->left_rev);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), pull);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), app->right_rev);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), app->bottom_rev);
    aipanel_init(app);

    /* status strip */
    GtkWidget *sb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(sb), "statusbar-box");
    app->status_label = gtk_label_new("Ready");
    gtk_label_set_xalign(GTK_LABEL(app->status_label), 0);
    app->tor_summary = gtk_label_new("");
    app->btn_left = gtk_toggle_button_new_with_label("Library");
    app->btn_right = gtk_toggle_button_new_with_label("Engine");
    app->btn_bottom = gtk_toggle_button_new_with_label("Audit log");
    gtk_widget_set_tooltip_text(app->btn_left, "Bookmarks, history, statistics (Ctrl+B)");
    gtk_widget_set_tooltip_text(app->btn_right, "Assistant, logins, Tor engine, site settings, certificates, downloads (Ctrl+Shift+A / L / T / S / K / D)");
    gtk_widget_set_tooltip_text(app->btn_bottom, "Security audit console (Ctrl+J)");
    g_signal_connect(app->btn_left, "toggled", G_CALLBACK(on_toggle_left), app);
    g_signal_connect(app->btn_right, "toggled", G_CALLBACK(on_toggle_right), app);
    g_signal_connect(app->btn_bottom, "toggled", G_CALLBACK(on_toggle_bottom), app);
    gtk_box_pack_start(GTK_BOX(sb), app->btn_left, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(sb), app->status_label, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(sb), app->btn_bottom, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(sb), app->btn_right, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(sb), vault_status_button(app), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(sb), app->tor_summary, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main_vbox), sb, FALSE, FALSE, 0);

    set_theme(app, theme);

    /* native filter (v11 rules) */
    {
        char *dir = g_build_filename(g_get_user_cache_dir(), "acds_browser_filters", NULL);
        mkdir_p(dir);
        WebKitUserContentFilterStore *store = webkit_user_content_filter_store_new(dir);
        GBytes *rules = g_bytes_new_static(CUSTOM_ADBLOCK_JSON_RULES, strlen(CUSTOM_ADBLOCK_JSON_RULES));
        webkit_user_content_filter_store_save(store, "acds_adblock_rules", rules, NULL, on_filter_saved, app);
        g_bytes_unref(rules);
        g_free(dir);
    }
    (void)on_filter_loaded;

    gtk_widget_show_all(app->window);
    ai_init(app);
    gtk_widget_set_no_show_all(app->left_rev, TRUE);
    gtk_widget_set_no_show_all(app->right_rev, TRUE);
    gtk_widget_set_no_show_all(app->bottom_rev, TRUE);
    gtk_widget_hide(app->left_rev);
    gtk_widget_hide(app->right_rev);
    gtk_widget_hide(app->bottom_rev);

    bookmarks_reload(app);
    history_reload(app);
    tor_summary_update(app);
    app->stats_timer = g_timeout_add_seconds(1, stats_tick, app);
    stats_tick(app);

    append_security_log(app, "ACDS CORE INITIALIZER", "Anti-Hacker Defensive Framework initialized successfully.", 1);
    char *args_url = argc > 1 ? g_strdup(argv[1]) : NULL;
    create_new_tab(app, args_url, ROUTE_DIRECT, NULL);
    g_free(args_url);

    gtk_main();
    closelog();
    return 0;
}
