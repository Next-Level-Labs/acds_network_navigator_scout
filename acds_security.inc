/* acds_security.inc - Security tab: every anomaly seen per website.
 *
 * Sources: TLS refusals and certificate problems (expired, not yet valid, changed), failed loads and resources, mixed content,
 * HTTP errors and 401/403, server clock skew, bad Set-Cookie headers and bad cookies in the jar, scripts that throw or look for
 * things that do not exist, timeouts and hung pages, failed or slow requests, popups and permission requests, login forms that are
 * unsafe or loop, hidden frames, canvas read-back, clipboard writes and similar.  js/anomaly.js reports from inside pages; the rest
 * is detected natively.  Everything is only observed: nothing here changes how a page loads.
 *
 * Kept in memory for every tab.  Direct tabs are also appended to ~/.local/share/acds_browser/security_anomalies.log
 * (Tor and isolated tabs are never written to disk, same rule as history). */

typedef struct {
    gint64 first, last;
    char *host, *cat, *detail;
    int sev;                         /* 0 info, 1 low, 2 medium, 3 high */
    guint count, tab;
    int route;
} Anomaly;

enum { SC_PTR, SC_SEV, SC_SEVTXT, SC_CAT, SC_HOST, SC_DETAIL, SC_COUNT, SC_LAST, SC_TIP, SC_N };

static struct {
    BrowserApp *app;
    GPtrArray *list;                  /* Anomaly*, oldest first */
    GHashTable *idx;                  /* "host|cat|detail" -> Anomaly* */
    GtkWidget *view, *scope, *catf, *sevf, *sum, *status, *detail, *clear_btn;
    GtkListStore *store;
    guint refresh_src;
    GHashTable *load_timers;          /* BrowserTab* -> source id (page still loading) */
} SEC;

static const char *SEC_CATS[][2] = {
    { "all", "All categories" }, { "ssl", "SSL / certificates" }, { "cookie", "Cookies" }, { "date", "Dates and clocks" }, { "script", "Script errors" },
    { "missing", "Things that do not exist" }, { "timeout", "Timeouts and hangs" }, { "timer", "Timers" }, { "net", "Network failures" }, { "http", "HTTP errors" },
    { "resource", "Failed resources" }, { "mixed", "Mixed content" }, { "login", "Login and sign-out" }, { "privacy", "Privacy and permissions" },
    { "browsing", "Browsing oddities" }, { "blocked", "Blocked by the filter" }, { "download", "Downloads" },
};
#define SEC_NCAT G_N_ELEMENTS(SEC_CATS)

static const char *sec_sev_name(int s) { return s >= 3 ? "HIGH" : s == 2 ? "MEDIUM" : s == 1 ? "low" : "info"; }
static const char *sec_cat_label(const char *c) { for (guint i = 0; i < SEC_NCAT; i++) if (!strcmp(SEC_CATS[i][0], c)) return SEC_CATS[i][1]; return c; }

static void anomaly_free(gpointer d) { Anomaly *a = d; g_free(a->host); g_free(a->cat); g_free(a->detail); g_free(a); }

static char *sec_log_path(void) { return g_build_filename(g_get_user_data_dir(), "acds_browser", "security_anomalies.log", NULL); }

static void sec_schedule_refresh(void);
static void sec_update_badge(void);

static void anomaly_add(BrowserApp *app, const char *host_in, guint tab, int route, const char *cat, int sev, const char *detail) {
    if (!SEC.list || !detail || !*detail) return;
    gboolean fresh_ = FALSE;
    char *host = g_ascii_strdown(host_in && *host_in ? host_in : "(no site)", -1);
    char *key = g_strdup_printf("%s|%s|%s", host, cat, detail);
    Anomaly *a = g_hash_table_lookup(SEC.idx, key);
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    if (a) {
        a->count++; a->last = now; if (sev > a->sev) a->sev = sev;
        g_free(key); g_free(host);
    } else {
        fresh_ = TRUE;
        a = g_new0(Anomaly, 1);
        a->first = a->last = now; a->host = host; a->cat = g_strdup(cat); a->detail = g_strdup(detail);
        a->sev = CLAMP(sev, 0, 3); a->count = 1; a->tab = tab; a->route = route;
        g_ptr_array_add(SEC.list, a);
        g_hash_table_insert(SEC.idx, key, a);
        if (SEC.list->len > 3000) {                       /* drop the oldest 200 */
            for (int i = 0; i < 200; i++) {
                Anomaly *o = SEC.list->pdata[i];
                char *k = g_strdup_printf("%s|%s|%s", o->host, o->cat, o->detail);
                g_hash_table_remove(SEC.idx, k); g_free(k);
            }
            g_ptr_array_remove_range(SEC.list, 0, 200);   /* frees them */
        }
        if (route == ROUTE_DIRECT) {
            char *dir = g_build_filename(g_get_user_data_dir(), "acds_browser", NULL), *p = sec_log_path();
            mkdir_p(dir);
            FILE *f = fopen(p, "a");
            if (f) {
                struct tm tmv; time_t t = (time_t)now; localtime_r(&t, &tmv); char ts[32]; strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);
                fprintf(f, "%s\t%s\t%s\t%s\t%s\n", ts, sec_sev_name(a->sev), cat, a->host, detail);
                fclose(f); chmod(p, 0600);
            }
            g_free(p); g_free(dir);
        }
        if (a->sev >= 2 && app) {
            char *m = g_strdup_printf("[%s] %s: %s", a->host, sec_cat_label(cat), detail);
            append_security_log(app, "ANOMALY", m, 0); g_free(m);
        }
    }
    hud_on_anomaly(app, a, tab, fresh_);           /* v18: HUD, tab counters, balloons */
    sec_schedule_refresh();
}

/* ---- the table ---- */
static BrowserTab *sec_cur(void) { return SEC.app ? current_tab(SEC.app) : NULL; }

static gboolean sec_site_match(const Anomaly *a, const char *reg) {
    if (!reg) return FALSE;
    char *r = registrable(a->host); gboolean m = r && !strcmp(r, reg); g_free(r);
    return m;
}

static void sec_clear_store(void) { gtk_list_store_clear(SEC.store); }

static void sec_refresh(void) {
    if (!SEC.view) return;
    BrowserTab *t = sec_cur(); char *host = t ? tab_host(t) : NULL, *reg = host ? registrable(host) : NULL;
    gboolean all_sites = gtk_combo_box_get_active(GTK_COMBO_BOX(SEC.scope)) == 1;
    int ci = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(SEC.catf)));
    int minsev = MAX(0, gtk_combo_box_get_active(GTK_COMBO_BOX(SEC.sevf)));
    guint n[4] = { 0, 0, 0, 0 }, shown = 0;
    sec_clear_store();
    for (gint i = (gint)SEC.list->len - 1; i >= 0; i--) {
        Anomaly *a = SEC.list->pdata[i];
        if (!all_sites && !sec_site_match(a, reg)) continue;
        n[a->sev]++;
        if (ci > 0 && strcmp(a->cat, SEC_CATS[ci][0])) continue;
        if (a->sev < minsev) continue;
        if (shown >= 600) continue;
        struct tm tmv; time_t tt = (time_t)a->last; localtime_r(&tt, &tmv); char ts[32]; strftime(ts, sizeof ts, "%H:%M:%S", &tmv);
        char *tip = g_markup_printf_escaped("%s  [%s]\n%s\n\nseen %u time%s, tab %u (%s)", a->host, sec_cat_label(a->cat), a->detail, a->count, a->count == 1 ? "" : "s", a->tab,
                                            a->route == ROUTE_TOR ? "Tor" : a->route == ROUTE_ISOLATED ? "isolated" : "direct");
        GtkTreeIter it;
        gtk_list_store_append(SEC.store, &it);
        gtk_list_store_set(SEC.store, &it, SC_PTR, a, SC_SEV, a->sev, SC_SEVTXT, sec_sev_name(a->sev), SC_CAT, sec_cat_label(a->cat), SC_HOST, a->host,
                           SC_DETAIL, a->detail, SC_COUNT, a->count, SC_LAST, ts, SC_TIP, tip, -1);
        g_free(tip); shown++;
    }
    char *s = g_markup_printf_escaped("<b>%s</b>   <span foreground='#d9381e'><b>%u</b> high</span>   <span foreground='#e08a00'><b>%u</b> medium</span>   %u low   %u info",
        all_sites ? "All sites" : (reg ? reg : "(no site)"), n[3], n[2], n[1], n[0]);
    gtk_label_set_markup(GTK_LABEL(SEC.sum), s);
    g_free(s); g_free(host); g_free(reg);
    sec_update_badge();
}
static gboolean sec_refresh_cb(gpointer d) { SEC.refresh_src = 0; sec_refresh(); return G_SOURCE_REMOVE; }
static void sec_schedule_refresh(void) { if (!SEC.refresh_src) SEC.refresh_src = g_timeout_add(350, sec_refresh_cb, NULL); }

/* the Security tab label shows how many problems (medium and high) the current site has */
static void sec_update_badge(void) {
    if (!SEC.app) return;
    BrowserTab *t = sec_cur(); char *host = t ? tab_host(t) : NULL, *reg = host ? registrable(host) : NULL;
    guint bad = 0, high = 0;
    for (guint i = 0; i < SEC.list->len; i++) {
        Anomaly *a = SEC.list->pdata[i];
        if (a->sev >= 2 && sec_site_match(a, reg)) { bad++; if (a->sev >= 3) high++; }
    }
    for (int i = 0; i < 9; i++) {
        GtkWidget *b = SEC.app->right_tabs[i];
        if (b && !strcmp(g_object_get_data(G_OBJECT(b), "page"), "security")) {
            char *l = bad ? g_strdup_printf("Security (%u)", bad) : g_strdup("Security");
            gtk_button_set_label(GTK_BUTTON(b), l); g_free(l);
            GtkStyleContext *sc = gtk_widget_get_style_context(b);
            if (high) gtk_style_context_add_class(sc, "sec-high"); else gtk_style_context_remove_class(sc, "sec-high");
        }
    }
    g_free(host); g_free(reg);
}
static void anomaly_tab_changed(BrowserApp *app) { sec_schedule_refresh(); }

static void on_sec_filter_changed(GtkComboBox *c, gpointer d) { sec_refresh(); }

static void on_sec_row_changed(GtkTreeSelection *sel, gpointer d) {
    GtkTreeModel *m; GtkTreeIter it;
    if (gtk_tree_selection_get_selected(sel, &m, &it)) {
        Anomaly *a; gtk_tree_model_get(m, &it, SC_PTR, &a, -1);
        if (a) {
            struct tm f, l; time_t t1 = (time_t)a->first, t2 = (time_t)a->last; localtime_r(&t1, &f); localtime_r(&t2, &l);
            char s1[32], s2[32]; strftime(s1, sizeof s1, "%Y-%m-%d %H:%M:%S", &f); strftime(s2, sizeof s2, "%H:%M:%S", &l);
            char *txt = g_strdup_printf("%s | %s | %s\n%s\nfirst %s, last %s, seen %u time%s", sec_sev_name(a->sev), sec_cat_label(a->cat), a->host, a->detail, s1, s2, a->count, a->count == 1 ? "" : "s");
            gtk_label_set_text(GTK_LABEL(SEC.detail), txt); g_free(txt);
        }
    }
}

static void on_sec_clear(GtkButton *b, gpointer d) {
    BrowserTab *t = sec_cur(); char *host = t ? tab_host(t) : NULL, *reg = host ? registrable(host) : NULL;
    gboolean all_sites = gtk_combo_box_get_active(GTK_COMBO_BOX(SEC.scope)) == 1;
    for (gint i = (gint)SEC.list->len - 1; i >= 0; i--) {
        Anomaly *a = SEC.list->pdata[i];
        if (all_sites || sec_site_match(a, reg)) {
            char *k = g_strdup_printf("%s|%s|%s", a->host, a->cat, a->detail);
            g_hash_table_remove(SEC.idx, k); g_free(k);
            g_ptr_array_remove_index(SEC.list, (guint)i);
        }
    }
    g_free(host); g_free(reg);
    gtk_label_set_text(GTK_LABEL(SEC.detail), "");
    sec_refresh();
    gtk_label_set_text(GTK_LABEL(SEC.status), "Cleared from the view (the log file on disk is kept).");
}

static char *sec_report_text(void) {
    gboolean all_sites = gtk_combo_box_get_active(GTK_COMBO_BOX(SEC.scope)) == 1;
    BrowserTab *t = sec_cur(); char *host = t ? tab_host(t) : NULL, *reg = host ? registrable(host) : NULL;
    GString *g = g_string_new("ACDS browser security report\n");
    g_string_append_printf(g, "scope: %s\n\n", all_sites ? "all sites" : (reg ? reg : "(none)"));
    for (int sev = 3; sev >= 0; sev--)
        for (guint i = 0; i < SEC.list->len; i++) {
            Anomaly *a = SEC.list->pdata[i];
            if (a->sev != sev || (!all_sites && !sec_site_match(a, reg))) continue;
            g_string_append_printf(g, "[%s] %s  %s: %s  (x%u)\n", sec_sev_name(a->sev), a->host, sec_cat_label(a->cat), a->detail, a->count);
        }
    g_free(host); g_free(reg);
    return g_string_free(g, FALSE);
}
static void on_sec_copy(GtkButton *b, gpointer d) {
    char *t = sec_report_text();
    gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), t, -1);
    gtk_label_set_text(GTK_LABEL(SEC.status), "Report copied to the clipboard.");
    g_free(t);
}
static void on_sec_save(GtkButton *b, gpointer d) {
    GtkFileChooserNative *fc = gtk_file_chooser_native_new("Save security report", GTK_WINDOW(SEC.app->window), GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(fc), "acds_security_report.txt");
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(fc), TRUE);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(fc)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(fc)), *t = sec_report_text();
        GError *e = NULL;
        if (g_file_set_contents(fn, t, -1, &e)) { char *m = g_strdup_printf("Saved to %s", fn); gtk_label_set_text(GTK_LABEL(SEC.status), m); g_free(m); }
        else { gtk_label_set_text(GTK_LABEL(SEC.status), e->message); g_error_free(e); }
        g_free(fn); g_free(t);
    }
    g_object_unref(fc);
}

/* ---- native checks ---- */
static void anomaly_for_tab(BrowserTab *t, const char *cat, int sev, const char *detail) {
    char *h = tab_host(t);
    anomaly_add(t->app, h, t->serial, t->kind, cat, sev, detail);
    g_free(h);
}

/* response of the main page: status, clock skew, Set-Cookie header problems */
static void sec_check_set_cookie(BrowserTab *t, const char *host, const char *hdr, gboolean https) {
    char **parts = g_strsplit(hdr, ";", -1);
    if (!parts[0]) { g_strfreev(parts); return; }
    char *nv = g_strstrip(g_strdup(parts[0])), *eq = strchr(nv, '=');
    char *name = eq ? g_strndup(nv, eq - nv) : g_strdup(nv);
    gboolean secure = FALSE, httponly = FALSE; char *samesite = NULL, *domain = NULL, *path = NULL, *expires = NULL; gboolean have_ma = FALSE; double ma = 0;
    for (int i = 1; parts[i]; i++) {
        char *p = g_strstrip(g_strdup(parts[i])), *e = strchr(p, '='); char *k = g_ascii_strdown(e ? g_strndup(p, e - p) : g_strdup(p), -1), *v = e ? g_strstrip(g_strdup(e + 1)) : g_strdup("");
        if (!strcmp(k, "secure")) secure = TRUE; else if (!strcmp(k, "httponly")) httponly = TRUE;
        else if (!strcmp(k, "samesite")) { g_free(samesite); samesite = g_ascii_strdown(v, -1); }
        else if (!strcmp(k, "domain")) { g_free(domain); domain = g_ascii_strdown(*v == '.' ? v + 1 : v, -1); }
        else if (!strcmp(k, "path")) { g_free(path); path = g_strdup(v); }
        else if (!strcmp(k, "expires")) { g_free(expires); expires = g_strdup(v); }
        else if (!strcmp(k, "max-age")) { char *end = NULL; ma = g_ascii_strtod(v, &end); have_ma = TRUE; if (end == v || (end && *end)) { char *m = g_strdup_printf("cookie \"%.40s\" has an invalid Max-Age (%.30s)", name, v); anomaly_for_tab(t, "date", 2, m); g_free(m); have_ma = FALSE; } }
        g_free(p); g_free(k); g_free(v);
    }
    char *m = NULL; gint64 now = g_get_real_time() / G_USEC_PER_SEC;
#define REPORT(cat, sev, ...) do { m = g_strdup_printf(__VA_ARGS__); anomaly_for_tab(t, cat, sev, m); g_free(m); } while (0)
    if (expires) {
        GDateTime *d = soup_date_time_new_from_http_string(expires);
        if (!d) REPORT("date", 2, "cookie \"%.40s\" has an invalid Expires date (%.40s)", name, expires);
        else { gint64 ex = g_date_time_to_unix(d); if (ex - now > 400 * 86400LL) REPORT("cookie", 1, "cookie \"%.40s\" lives more than 400 days", name); g_date_time_unref(d); }
    }
    if (have_ma && ma > 400 * 86400.0) REPORT("cookie", 1, "cookie \"%.40s\" Max-Age is more than 400 days", name);
    if (samesite && !strcmp(samesite, "none") && !secure) REPORT("cookie", 2, "cookie \"%.40s\" is SameSite=None without Secure (browsers reject it)", name);
    if (secure && !https) REPORT("cookie", 1, "cookie \"%.40s\" is marked Secure on a page that is not https", name);
    if (ck_session_like(name)) {
        if (!httponly) REPORT("cookie", 1, "login-like cookie \"%.40s\" has no HttpOnly (scripts can read it)", name);
        if (!secure && https) REPORT("cookie", 2, "login-like cookie \"%.40s\" has no Secure flag on an https site", name);
    }
    if (domain && host && strcmp(domain, host) && !g_str_has_suffix(host, domain)) REPORT("cookie", 2, "cookie \"%.40s\" sets Domain=%s which is not this site (rejected)", name, domain);
    if (g_str_has_prefix(name, "__Secure-") && !secure) REPORT("cookie", 2, "cookie \"%.40s\" has the __Secure- prefix but no Secure flag", name);
    if (g_str_has_prefix(name, "__Host-") && (!secure || !path || strcmp(path, "/") || domain)) REPORT("cookie", 2, "cookie \"%.40s\" breaks the __Host- rules (Secure, Path=/, no Domain)", name);
    if (strlen(hdr) > 4096) REPORT("cookie", 1, "cookie \"%.40s\" is larger than 4096 bytes and will be dropped", name);
#undef REPORT
    g_free(nv); g_free(name); g_free(samesite); g_free(domain); g_free(path); g_free(expires); g_strfreev(parts);
}

static void anomaly_check_response(BrowserTab *t) {
    WebKitWebView *wv = WEBKIT_WEB_VIEW(t->web_view);
    const char *uri = webkit_web_view_get_uri(wv);
    if (!uri || !g_str_has_prefix(uri, "http")) return;
    gboolean https = g_str_has_prefix(uri, "https://");
    char *host = host_of_url(uri);
    WebKitWebResource *r = webkit_web_view_get_main_resource(wv);
    WebKitURIResponse *resp = r ? webkit_web_resource_get_response(r) : NULL;
    if (resp) {
        guint st = webkit_uri_response_get_status_code(resp);
        char *m = NULL;
        if (st >= 500) { m = g_strdup_printf("page answered HTTP %u (server error)", st); anomaly_for_tab(t, "http", 2, m); }
        else if (st == 401 || st == 403) { m = g_strdup_printf("page answered HTTP %u (login needed or access denied)", st); anomaly_for_tab(t, "login", 1, m); }
        else if (st == 429) { m = g_strdup_printf("page answered HTTP 429 (you are being rate limited)"); anomaly_for_tab(t, "http", 1, m); }
        else if (st >= 400) { m = g_strdup_printf("page answered HTTP %u", st); anomaly_for_tab(t, "http", 1, m); }
        g_free(m);
        SoupMessageHeaders *h = webkit_uri_response_get_http_headers(resp);
        if (h) {
            const char *date = soup_message_headers_get_one(h, "Date");
            if (date) {
                GDateTime *d = soup_date_time_new_from_http_string(date);
                if (!d) { m = g_strdup_printf("server sent an invalid Date header (%.40s)", date); anomaly_for_tab(t, "date", 1, m); g_free(m); }
                else {
                    gint64 skew = g_date_time_to_unix(d) - g_get_real_time() / G_USEC_PER_SEC;
                    if (skew > 300 || skew < -300) {
                        m = g_strdup_printf("server clock and yours differ by %" G_GINT64_FORMAT " minutes (if it is YOUR clock, https checks can fail)", skew / 60);
                        anomaly_for_tab(t, "date", 2, m); g_free(m);
                    }
                    g_date_time_unref(d);
                }
            }
            const char *lm = soup_message_headers_get_one(h, "Last-Modified");
            if (lm) { GDateTime *d = soup_date_time_new_from_http_string(lm); if (d) { if (g_date_time_to_unix(d) - g_get_real_time() / G_USEC_PER_SEC > 86400) anomaly_for_tab(t, "date", 1, "Last-Modified is in the future"); g_date_time_unref(d); } }
            SoupMessageHeadersIter it; const char *name, *val; guint n = 0;
            soup_message_headers_iter_init(&it, h);
            while (soup_message_headers_iter_next(&it, &name, &val) && n < 40)
                if (!g_ascii_strcasecmp(name, "Set-Cookie")) { sec_check_set_cookie(t, host, val, https); n++; }
        }
    }
    g_free(host);
}

static void anomaly_cert_info(BrowserTab *t, gint64 days_left, gint64 not_before_unix) {
    char *m = NULL;
    if (days_left < 0) { m = g_strdup_printf("certificate expired %" G_GINT64_FORMAT " days ago", -days_left); anomaly_for_tab(t, "ssl", 3, m); }
    else if (days_left <= 14) { m = g_strdup_printf("certificate expires in %" G_GINT64_FORMAT " days", days_left); anomaly_for_tab(t, "ssl", 2, m); }
    if (not_before_unix > g_get_real_time() / G_USEC_PER_SEC + 3600) { g_free(m); m = g_strdup("certificate is not valid yet (check that your clock is right)"); anomaly_for_tab(t, "ssl", 3, m); }
    g_free(m);
}

static void anomaly_tls_failed(BrowserTab *t, const char *host, const char *flags) {
    char *m = g_strdup_printf("certificate refused: %s", flags);
    anomaly_add(t->app, host, t->serial, t->kind, "ssl", 3, m); g_free(m);
}
static void anomaly_cert_changed(BrowserTab *t, const char *host) {
    char *m = g_strdup_printf("the certificate for %s changed while this tab was on it", host ? host : "this site");
    anomaly_add(t->app, host, t->serial, t->kind, "ssl", 1, m); g_free(m);
}

static void anomaly_from_js(BrowserTab *t, const char *kind_with_prefix, const char *rest) {
    /* kind "anom.<cat>", rest "<sev>|<detail>" */
    const char *cat = kind_with_prefix + 5; char *bar = strchr(rest, '|');
    if (!*cat || !bar) return;
    int sev = atoi(rest);
    anomaly_for_tab(t, cat, sev, bar + 1);
}

static void anomaly_popup(BrowserTab *t, const char *target) {
    char *h = target ? host_of_url(target) : NULL;
    char *m = g_strdup_printf("page opened a popup window%s%s", h ? " to " : "", h ? h : "");
    anomaly_for_tab(t, "browsing", 1, m); g_free(m); g_free(h);
}
static void anomaly_dialog(BrowserTab *t, const char *what) {
    char *m = g_strdup_printf("%s", what);
    anomaly_for_tab(t, "browsing", 1, m); g_free(m);
}

static gboolean on_permission_request(WebKitWebView *wv, WebKitPermissionRequest *req, gpointer data) {
    TabGuard *g = data; if (!g->tab) return FALSE;
    const char *tn = G_OBJECT_TYPE_NAME(req);
    const char *what = strstr(tn, "Geolocation") ? "your location" : strstr(tn, "Notification") ? "to show notifications" : strstr(tn, "UserMedia") ? "the camera or microphone" :
                       strstr(tn, "Clipboard") ? "clipboard access" : strstr(tn, "DeviceInfo") ? "your device list" : strstr(tn, "MediaKey") ? "DRM media keys" : "a permission";
    char *m = g_strdup_printf("site asked for %s", what);
    anomaly_for_tab(g->tab, "privacy", 1, m); g_free(m);
    return FALSE;                    /* not handled: the default answer (deny) is unchanged */
}
static void on_web_process_terminated_ev(WebKitWebView *wv, WebKitWebProcessTerminationReason r, gpointer data) {
    TabGuard *g = data; if (!g->tab) return;
    anomaly_for_tab(g->tab, "browsing", 3, r == WEBKIT_WEB_PROCESS_CRASHED ? "the page's process crashed" : r == WEBKIT_WEB_PROCESS_EXCEEDED_MEMORY_LIMIT ? "the page's process ran out of memory and was stopped" : "the page's process stopped responding");
}

static void anomaly_mixed(BrowserTab *t, const char *res_uri) {
    char *h = host_of_url(res_uri);
    if (h && strcmp(h, "localhost") && strcmp(h, "127.0.0.1")) { char *m = g_strdup_printf("https page loads %s over plain http", h); anomaly_for_tab(t, "mixed", 2, m); g_free(m); }
    g_free(h);
}
static void anomaly_load_failed(BrowserTab *t, const char *uri, GError *err) {
    if (err && err->domain == WEBKIT_NETWORK_ERROR && err->code == WEBKIT_NETWORK_ERROR_CANCELLED) return;
    if (err && err->domain == WEBKIT_POLICY_ERROR) return;
    char *h = uri ? host_of_url(uri) : NULL;
    char *m = g_strdup_printf("page failed to load: %.120s", err && err->message ? err->message : "unknown error");
    anomaly_add(t->app, h && *h ? h : NULL, t->serial, t->kind, "net", 2, m);
    g_free(m); g_free(h);
}
static void anomaly_res_failed(BrowserTab *t, const char *uri, GError *err) {
    if (err && err->domain == WEBKIT_NETWORK_ERROR && err->code == WEBKIT_NETWORK_ERROR_CANCELLED) return;
    const char *msg = err && err->message ? err->message : "failed";
    char *h = host_of_url(uri); char *lm = g_ascii_strdown(msg, -1);
    gboolean blocked = strstr(lm, "block") != NULL;
    char *m = g_strdup_printf("%s %s: %.80s", blocked ? "blocked" : "failed to load from", h ? h : uri, msg);
    anomaly_for_tab(t, blocked ? "blocked" : "resource", blocked ? 0 : 1, m);
    g_free(m); g_free(h); g_free(lm);
}

/* a page that is still loading after 40 s */
static gboolean sec_slow_load(gpointer d) {
    TabGuard *g = d;
    if (g->tab) {
        g_hash_table_remove(SEC.load_timers, g->tab);
        if (!webkit_web_view_is_loading(WEBKIT_WEB_VIEW(g->tab->web_view))) return G_SOURCE_REMOVE;
        const char *u = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(g->tab->web_view));
        if (u && g_str_has_prefix(u, "http")) anomaly_for_tab(g->tab, "timeout", 2, g->tab->kind == ROUTE_TOR ? "page still loading after 40 s (normal for Tor, but slow)" : "page still loading after 40 s");
    }
    return G_SOURCE_REMOVE;
}
static void anomaly_load_started(BrowserTab *t) {
    gpointer old = g_hash_table_lookup(SEC.load_timers, t);
    if (old) g_source_remove(GPOINTER_TO_UINT(old));
    g_hash_table_insert(SEC.load_timers, t, GUINT_TO_POINTER(g_timeout_add_seconds(40, sec_slow_load, t->guard)));
}
static void anomaly_load_done(BrowserTab *t) {
    gpointer old = g_hash_table_lookup(SEC.load_timers, t);
    if (old) { g_source_remove(GPOINTER_TO_UINT(old)); g_hash_table_remove(SEC.load_timers, t); }
}
static void anomaly_tab_closing(BrowserTab *t) { anomaly_load_done(t); }

/* the cookie scan after a page finished */
static void anomaly_page_finished(BrowserTab *t) {
    anomaly_load_done(t);
    anomaly_scan_cookies(t);
}

/* "scan now": re-run the native checks on the current page */
static void on_sec_scan(GtkButton *b, gpointer d) {
    BrowserTab *t = sec_cur();
    if (!t) return;
    anomaly_check_response(t);
    anomaly_scan_cookies(t);
    gtk_label_set_text(GTK_LABEL(SEC.status), "Re-checked headers and cookies for this page. Script and network findings appear as the page runs.");
}

static void sec_cell_sev(GtkTreeViewColumn *col, GtkCellRenderer *r, GtkTreeModel *m, GtkTreeIter *it, gpointer d) {
    int sev; gtk_tree_model_get(m, it, SC_SEV, &sev, -1);
    g_object_set(r, "foreground", sev >= 3 ? "#d9381e" : sev == 2 ? "#e08a00" : sev == 1 ? "#b8a400" : "#7a8a80", "weight", sev >= 2 ? 700 : 400, NULL);
}

static GtkWidget *build_security_page(BrowserApp *app) {
    SEC.app = app;
    if (!SEC.list) {
        SEC.list = g_ptr_array_new_with_free_func(anomaly_free);
        SEC.idx = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        SEC.load_timers = g_hash_table_new(g_direct_hash, g_direct_equal);
    }
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *info = gtk_label_new("Everything odd a website does, per site: bad cookies and dates, invalid or expiring certificates, failed or slow requests, scripts that "
                                    "throw or look for things that do not exist, hung pages, unsafe or looping logins, popups and permission requests.");
    gtk_label_set_line_wrap(GTK_LABEL(info), TRUE); gtk_label_set_xalign(GTK_LABEL(info), 0); gtk_label_set_max_width_chars(GTK_LABEL(info), 48);
    gtk_style_context_add_class(gtk_widget_get_style_context(info), "dim-label");
    gtk_box_pack_start(GTK_BOX(box), info, FALSE, FALSE, 0);
    SEC.sum = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(SEC.sum), 0); gtk_label_set_line_wrap(GTK_LABEL(SEC.sum), TRUE);
    gtk_box_pack_start(GTK_BOX(box), SEC.sum, FALSE, FALSE, 0);

    GtkWidget *fr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    SEC.scope = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.scope), "This site");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.scope), "All sites");
    gtk_combo_box_set_active(GTK_COMBO_BOX(SEC.scope), 0);
    SEC.catf = gtk_combo_box_text_new();
    for (guint i = 0; i < SEC_NCAT; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.catf), SEC_CATS[i][1]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(SEC.catf), 0);
    SEC.sevf = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.sevf), "Everything");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.sevf), "Low and up");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.sevf), "Medium and up");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(SEC.sevf), "High only");
    gtk_combo_box_set_active(GTK_COMBO_BOX(SEC.sevf), 0);
    g_signal_connect(SEC.scope, "changed", G_CALLBACK(on_sec_filter_changed), NULL);
    g_signal_connect(SEC.catf, "changed", G_CALLBACK(on_sec_filter_changed), NULL);
    g_signal_connect(SEC.sevf, "changed", G_CALLBACK(on_sec_filter_changed), NULL);
    gtk_box_pack_start(GTK_BOX(fr), SEC.scope, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(fr), SEC.catf, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(fr), SEC.sevf, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), fr, FALSE, FALSE, 0);

    SEC.store = gtk_list_store_new(SC_N, G_TYPE_POINTER, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_UINT, G_TYPE_STRING, G_TYPE_STRING);
    SEC.view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(SEC.store));
    gtk_tree_view_set_tooltip_column(GTK_TREE_VIEW(SEC.view), SC_TIP);
    const struct { const char *t; int col, w; gboolean exp; } C[] = { { "Level", SC_SEVTXT, 62, FALSE }, { "Time", SC_LAST, 62, FALSE }, { "Type", SC_CAT, 100, FALSE },
        { "Site", SC_HOST, 110, FALSE }, { "What happened", SC_DETAIL, 260, TRUE }, { "x", SC_COUNT, 30, FALSE } };
    for (guint i = 0; i < G_N_ELEMENTS(C); i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new(); g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(C[i].t, r, "text", C[i].col, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE); gtk_tree_view_column_set_min_width(c, 28); gtk_tree_view_column_set_sizing(c, GTK_TREE_VIEW_COLUMN_FIXED);
        gtk_tree_view_column_set_fixed_width(c, C[i].w);
        gtk_tree_view_column_set_sort_column_id(c, C[i].col == SC_SEVTXT ? SC_SEV : C[i].col);
        if (C[i].col == SC_SEVTXT) gtk_tree_view_column_set_cell_data_func(c, r, sec_cell_sev, NULL, NULL);
        gtk_tree_view_append_column(GTK_TREE_VIEW(SEC.view), c);
    }
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(SEC.view)), "changed", G_CALLBACK(on_sec_row_changed), NULL);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(sw), 300);
    gtk_container_add(GTK_CONTAINER(sw), SEC.view);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);

    SEC.detail = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(SEC.detail), 0); gtk_label_set_line_wrap(GTK_LABEL(SEC.detail), TRUE); gtk_label_set_selectable(GTK_LABEL(SEC.detail), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(SEC.detail), 48);
    gtk_box_pack_start(GTK_BOX(box), SEC.detail, FALSE, FALSE, 0);

    GtkWidget *fb = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(fb), GTK_SELECTION_NONE); gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(fb), 4);
    GtkWidget *bscan = gtk_button_new_with_label("Check page now"), *bclr = gtk_button_new_with_label("Clear"),
              *bcp = gtk_button_new_with_label("Copy report"), *bsv = gtk_button_new_with_label("Save report...");
    gtk_widget_set_tooltip_text(bscan, "Re-check this page's headers, cookies and certificate");
    GtkWidget *bs[] = { bscan, bclr, bcp, bsv };
    for (guint i = 0; i < G_N_ELEMENTS(bs); i++) gtk_container_add(GTK_CONTAINER(fb), bs[i]);
    g_signal_connect(bscan, "clicked", G_CALLBACK(on_sec_scan), NULL);
    g_signal_connect(bclr, "clicked", G_CALLBACK(on_sec_clear), NULL);
    g_signal_connect(bcp, "clicked", G_CALLBACK(on_sec_copy), NULL);
    g_signal_connect(bsv, "clicked", G_CALLBACK(on_sec_save), NULL);
    gtk_box_pack_start(GTK_BOX(box), fb, FALSE, FALSE, 0);
    SEC.status = gtk_label_new("Direct tabs are also logged to security_anomalies.log. Tor and isolated tabs stay in memory only.");
    gtk_label_set_xalign(GTK_LABEL(SEC.status), 0); gtk_label_set_line_wrap(GTK_LABEL(SEC.status), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(SEC.status), 48);
    gtk_style_context_add_class(gtk_widget_get_style_context(SEC.status), "dim-label");
    gtk_box_pack_start(GTK_BOX(box), SEC.status, FALSE, FALSE, 0);
    sec_refresh();
    return box;
}
