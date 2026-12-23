/* acds_cookies_ui.inc - Cookies tab (same idea as Certs, for cookies and the other things a site keeps).
 *
 * Shows the cookie jar of the current tab (Direct tabs share one jar; Isolated and Tor tabs each have their own, thrown away with
 * the tab).  Filter, view, flag problems, delete one / this site / all, clear a site's other stored data, set the accept policy,
 * record every change to a log, and save a snapshot.  Problems found here also feed the Security tab. */

enum { CKC_PTR, CKC_DOMAIN, CKC_NAME, CKC_VALUE, CKC_PATH, CKC_EXPIRES, CKC_FLAGS, CKC_ISSUES, CKC_SEV, CKC_TIP, CKC_N };

static struct {
    GtkWidget *view, *filter, *only_site, *show_vals, *status, *scope_lbl, *policy, *rec_btn, *rec_view, *del_btn, *clear_site_btn, *clear_all_btn, *count_lbl;
    GtkListStore *store;
    BrowserApp *app;
    WebKitCookieManager *mgr;                 /* jar being shown (ref held) */
    guint gen;
    gboolean armed_all, armed_site;
    int accept_policy;                         /* 0 always, 1 no third party, 2 never; saved */
    gboolean rec;  WebKitCookieManager *rec_mgr;  gulong rec_sig;  GHashTable *rec_snap;  guint rec_timer;  gboolean rec_direct;
} CK;

static char *ck_conf_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "cookies.conf", NULL); }
static void ck_conf_load(void) {
    GKeyFile *kf = g_key_file_new(); char *p = ck_conf_path();
    CK.accept_policy = 0;
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) CK.accept_policy = CLAMP(g_key_file_get_integer(kf, "cookies", "accept_policy", NULL), 0, 2);
    g_key_file_free(kf); g_free(p);
}
static void ck_conf_save(void) {
    GKeyFile *kf = g_key_file_new(); char *p = ck_conf_path(), *d = g_path_get_dirname(p);
    g_key_file_set_integer(kf, "cookies", "accept_policy", CK.accept_policy);
    mkdir_p(d);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(d); g_free(p); g_key_file_free(kf);
}

static WebKitCookieManager *ck_manager_of(BrowserTab *t) {
    if (!t || !t->ctx) return NULL;
    WebKitWebsiteDataManager *dm = webkit_web_context_get_website_data_manager(t->ctx);
    return dm ? webkit_website_data_manager_get_cookie_manager(dm) : NULL;
}

/* every new tab's jar gets the saved accept policy */
static void cookies_tab_created(BrowserTab *t) {
    WebKitCookieManager *m = ck_manager_of(t);
    if (!m) return;
    WebKitCookieAcceptPolicy pol = CK.accept_policy == 2 ? WEBKIT_COOKIE_POLICY_ACCEPT_NEVER :
                                   CK.accept_policy == 1 ? WEBKIT_COOKIE_POLICY_ACCEPT_NO_THIRD_PARTY : WEBKIT_COOKIE_POLICY_ACCEPT_ALWAYS;
    webkit_cookie_manager_set_accept_policy(m, pol);
}

/* ---- what is wrong with a cookie ---- */
static gboolean ck_session_like(const char *n) {
    char *l = g_ascii_strdown(n ? n : "", -1);
    gboolean r = strstr(l, "sess") || strstr(l, "sid") || strstr(l, "token") || strstr(l, "auth") || strstr(l, "jwt") || strstr(l, "login") || strstr(l, "remember");
    g_free(l);
    return r;
}
static gboolean ck_tracker_name(const char *n) {
    static const char *T[] = { "_ga", "_gid", "_gat", "_fbp", "_fbc", "fr", "IDE", "DSID", "_gcl_au", "_hjid", "_uetsid", "_uetvid", "ajs_anonymous_id", "_pin_unauth", "__utma", "__utmz", NULL };
    for (int i = 0; T[i]; i++) if (!strcmp(n, T[i]) || g_str_has_prefix(n, "_ga_")) return TRUE;
    return FALSE;
}
/* returns a "; "-joined list (or NULL) and the worst severity */
static char *ck_issues(SoupCookie *c, const char *page_reg, gboolean page_https, int *sev) {
    GString *g = g_string_new(NULL); int worst = 0;
    const char *name = soup_cookie_get_name(c), *dom = soup_cookie_get_domain(c);
    GDateTime *ex = soup_cookie_get_expires(c);
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    gboolean ssl = soup_cookie_get_secure(c), ho = soup_cookie_get_http_only(c);
    SoupSameSitePolicy ss = soup_cookie_get_same_site_policy(c);
#define ADD(s, m) do { if (g->len) g_string_append(g, "; "); g_string_append(g, m); if ((s) > worst) worst = (s); } while (0)
    if (ex) {
        gint64 t = g_date_time_to_unix(ex);
        if (t < now) ADD(1, "expired but still stored");
        else if (t - now > 400 * 86400LL) ADD(1, "lives more than 400 days");
    }
    if (ss == SOUP_SAME_SITE_POLICY_NONE && !ssl) ADD(2, "SameSite=None without Secure");
    if (ck_session_like(name)) {
        if (!ho) ADD(1, "login-like cookie readable by scripts (no HttpOnly)");
        if (!ssl && page_https) ADD(2, "login-like cookie without Secure on an https site");
    }
    if (g_str_has_prefix(name, "__Secure-") && !ssl) ADD(2, "__Secure- prefix without Secure");
    if (g_str_has_prefix(name, "__Host-") && (!ssl || strcmp(soup_cookie_get_path(c), "/") || (dom && *dom == '.'))) ADD(2, "breaks the __Host- rules");
    const char *v = soup_cookie_get_value(c);
    if (v && strlen(v) > 4096) ADD(1, "value larger than 4096 bytes");
    if (!*name) ADD(1, "has no name");
    if (dom) {
        const char *d = *dom == '.' ? dom + 1 : dom;
        if (!strchr(d, '.') && strcmp(d, "localhost")) ADD(3, "domain is a bare top-level name");
        if (page_reg && *page_reg) { char *r = registrable(d); if (r && strcmp(r, page_reg)) ADD(0, "third-party"); g_free(r); }
    }
    if (ck_tracker_name(name)) ADD(0, "known tracking cookie");
#undef ADD
    *sev = worst;
    if (!g->len) { g_string_free(g, TRUE); return NULL; }
    return g_string_free(g, FALSE);
}

static char *ck_flags(SoupCookie *c) {
    SoupSameSitePolicy ss = soup_cookie_get_same_site_policy(c);
    return g_strdup_printf("%s%s%s", soup_cookie_get_secure(c) ? "Secure " : "", soup_cookie_get_http_only(c) ? "HttpOnly " : "",
        ss == SOUP_SAME_SITE_POLICY_STRICT ? "SS:Strict" : ss == SOUP_SAME_SITE_POLICY_LAX ? "SS:Lax" : ss == SOUP_SAME_SITE_POLICY_NONE ? "SS:None" : "");
}
static char *ck_expires_text(SoupCookie *c) {
    GDateTime *ex = soup_cookie_get_expires(c);
    if (!ex) return g_strdup("session");
    return g_date_time_format(ex, "%Y-%m-%d %H:%M");
}

/* ---- scan the jar of a loaded page for the Security tab ---- */
typedef struct { TabGuard *g; char *host, *reg; gboolean https; guint serial; int route; } ScanJob;
static void ck_scan_done(GObject *src, GAsyncResult *res, gpointer d) {
    ScanJob *j = d; GError *err = NULL;
    GList *l = webkit_cookie_manager_get_all_cookies_finish(WEBKIT_COOKIE_MANAGER(src), res, &err);
    if (j->g->tab) {
        guint seen = 0;
        for (GList *i = l; i; i = i->next) {
            SoupCookie *c = i->data;
            const char *dom = soup_cookie_get_domain(c); const char *dd = dom && *dom == '.' ? dom + 1 : dom;
            if (!dd) continue;
            gboolean mine = j->host && (!g_ascii_strcasecmp(dd, j->host) || g_str_has_suffix(j->host, dd));
            if (!mine) continue;
            int sev = 0; char *iss = ck_issues(c, j->reg, j->https, &sev);
            seen++;
            if (iss && sev >= 1) { char *m = g_strdup_printf("cookie \"%.40s\": %s", soup_cookie_get_name(c), iss); anomaly_add(j->g->tab->app, j->host, j->serial, j->route, "cookie", sev, m); g_free(m); }
            g_free(iss);
        }
        if (seen > 60) { char *m = g_strdup_printf("this site keeps %u cookies", seen); anomaly_add(j->g->tab->app, j->host, j->serial, j->route, "cookie", 1, m); g_free(m); }
    }
    g_list_free_full(l, (GDestroyNotify)soup_cookie_free);
    g_clear_error(&err);
    g_free(j->host); g_free(j->reg); g_free(j);
}
static void anomaly_scan_cookies(BrowserTab *t) {
    WebKitCookieManager *m = ck_manager_of(t); const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    if (!m || !uri || !g_str_has_prefix(uri, "http")) return;
    ScanJob *j = g_new0(ScanJob, 1);
    j->g = t->guard; j->host = host_of_url(uri); j->reg = registrable(j->host); j->https = g_str_has_prefix(uri, "https://"); j->serial = t->serial; j->route = t->kind;
    webkit_cookie_manager_get_all_cookies(m, NULL, ck_scan_done, j);
}

/* ---- the table ---- */
static void ck_status(const char *m) { gtk_label_set_text(GTK_LABEL(CK.status), m); }

static void ck_clear_store(void) {
    GtkTreeIter it;
    gboolean ok = gtk_tree_model_get_iter_first(GTK_TREE_MODEL(CK.store), &it);
    while (ok) { SoupCookie *c; gtk_tree_model_get(GTK_TREE_MODEL(CK.store), &it, CKC_PTR, &c, -1); if (c) soup_cookie_free(c); ok = gtk_tree_model_iter_next(GTK_TREE_MODEL(CK.store), &it); }
    gtk_list_store_clear(CK.store);
}

static gboolean ck_cookie_is_site(SoupCookie *c, const char *host) {
    const char *dom = soup_cookie_get_domain(c); const char *dd = dom && *dom == '.' ? dom + 1 : dom;
    return dd && host && (!g_ascii_strcasecmp(dd, host) || g_str_has_suffix(host, dd));
}

typedef struct { guint gen; } CkReq;
static void ck_fill(GList *cookies, BrowserTab *t) {
    ck_clear_store();
    char *host = t ? tab_host(t) : NULL, *reg = host ? registrable(host) : NULL;
    const char *uri = t ? webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view)) : NULL;
    gboolean https = uri && g_str_has_prefix(uri, "https://"), only = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(CK.only_site)),
             vals = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(CK.show_vals));
    const char *flt = gtk_entry_get_text(GTK_ENTRY(CK.filter));
    guint total = 0, shown = 0, bad = 0;
    for (GList *l = cookies; l; l = l->next) {
        SoupCookie *c = l->data; total++;
        if (only && !ck_cookie_is_site(c, host)) continue;
        const char *dom = soup_cookie_get_domain(c), *nm = soup_cookie_get_name(c);
        if (*flt && !g_strstr_len(dom, -1, flt) && !g_strstr_len(nm, -1, flt)) continue;
        int sev = 0; char *iss = ck_issues(c, reg, https, &sev);
        char *fl = ck_flags(c), *ex = ck_expires_text(c);
        const char *v = soup_cookie_get_value(c);
        char *vs = vals ? g_strndup(v, 60) : g_strdup(*v ? "\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2" : "");
        char *tip = g_markup_printf_escaped("%s  %s\npath %s   expires %s\n%s%s", dom, nm, soup_cookie_get_path(c), ex, iss ? "Notes: " : "", iss ? iss : "none");
        GtkTreeIter it;
        gtk_list_store_append(CK.store, &it);
        gtk_list_store_set(CK.store, &it, CKC_PTR, soup_cookie_copy(c), CKC_DOMAIN, dom, CKC_NAME, nm, CKC_VALUE, vs, CKC_PATH, soup_cookie_get_path(c),
                           CKC_EXPIRES, ex, CKC_FLAGS, fl, CKC_ISSUES, iss ? iss : "", CKC_SEV, sev, CKC_TIP, tip, -1);
        shown++; if (iss && sev >= 1) bad++;
        g_free(iss); g_free(fl); g_free(ex); g_free(vs); g_free(tip);
    }
    char *m = g_strdup_printf("%u shown of %u in this jar, %u with problems", shown, total, bad);
    gtk_label_set_text(GTK_LABEL(CK.count_lbl), m); g_free(m);
    g_free(host); g_free(reg);
}

static void ck_got_all(GObject *src, GAsyncResult *res, gpointer d) {
    guint gen = GPOINTER_TO_UINT(d); GError *err = NULL;
    GList *l = webkit_cookie_manager_get_all_cookies_finish(WEBKIT_COOKIE_MANAGER(src), res, &err);
    if (gen == CK.gen && CK.mgr == WEBKIT_COOKIE_MANAGER(src)) ck_fill(l, current_tab(CK.app));
    g_list_free_full(l, (GDestroyNotify)soup_cookie_free);
    if (err) { ck_status(err->message); g_error_free(err); }
}

static void ck_refresh(void) {
    BrowserTab *t = current_tab(CK.app);
    WebKitCookieManager *m = ck_manager_of(t);
    if (!m) { ck_clear_store(); gtk_label_set_text(GTK_LABEL(CK.scope_lbl), "No tab."); return; }
    if (CK.mgr != m) { if (CK.mgr) g_object_unref(CK.mgr); CK.mgr = g_object_ref(m); }
    char *s = g_strdup_printf("Jar of tab %u (%s): %s", t->serial, route_name(t->kind),
                              t->kind == ROUTE_DIRECT ? "shared by all Direct tabs, kept on disk" : "private to this tab, discarded when it closes");
    gtk_label_set_text(GTK_LABEL(CK.scope_lbl), s); g_free(s);
    CK.gen++;
    webkit_cookie_manager_get_all_cookies(m, NULL, ck_got_all, GUINT_TO_POINTER(CK.gen));
    /* the accept-policy combo mirrors the jar */
}

static void cookies_page_shown(void) { if (CK.app) ck_refresh(); }
static void cookies_tab_changed(BrowserApp *app) {
    if (CK.app && gtk_revealer_get_reveal_child(GTK_REVEALER(app->right_rev)) && !g_strcmp0(gtk_stack_get_visible_child_name(GTK_STACK(app->right_stack)), "cookies")) ck_refresh();
}
static void on_ck_refresh(GtkButton *b, gpointer d) { CK.armed_all = CK.armed_site = FALSE; gtk_button_set_label(GTK_BUTTON(CK.clear_all_btn), "Clear all"); gtk_button_set_label(GTK_BUTTON(CK.clear_site_btn), "Clear this site"); ck_refresh(); }
static void on_ck_filter(GtkEditable *e, gpointer d) { ck_refresh(); }
static void on_ck_toggle(GtkToggleButton *b, gpointer d) { ck_refresh(); }

static guint ck_refresh_src;
static gboolean ck_refresh_later_cb(gpointer d) { ck_refresh_src = 0; ck_refresh(); return G_SOURCE_REMOVE; }
static void ck_refresh_later(void) { if (!ck_refresh_src) ck_refresh_src = g_timeout_add(300, ck_refresh_later_cb, NULL); }
static void ck_deleted(GObject *src, GAsyncResult *res, gpointer d) {
    GError *err = NULL;
    webkit_cookie_manager_delete_cookie_finish(WEBKIT_COOKIE_MANAGER(src), res, &err);
    g_clear_error(&err);
    ck_refresh_later();
}

static void on_ck_delete_selected(GtkButton *b, gpointer d) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(CK.view));
    GList *rows = gtk_tree_selection_get_selected_rows(sel, NULL);
    guint n = 0;
    for (GList *r = rows; r; r = r->next) {
        GtkTreeIter it; SoupCookie *c = NULL;
        if (gtk_tree_model_get_iter(GTK_TREE_MODEL(CK.store), &it, r->data)) gtk_tree_model_get(GTK_TREE_MODEL(CK.store), &it, CKC_PTR, &c, -1);
        if (c && CK.mgr) { webkit_cookie_manager_delete_cookie(CK.mgr, c, NULL, ck_deleted, NULL); n++; }
    }
    g_list_free_full(rows, (GDestroyNotify)gtk_tree_path_free);
    char *m = n ? g_strdup_printf("Deleted %u cookie%s.", n, n == 1 ? "" : "s") : g_strdup("Select one or more cookies first (Ctrl/Shift for several).");
    ck_status(m); g_free(m);
    if (n) { char *l = g_strdup_printf("deleted %u cookie(s) by hand", n); append_security_log(CK.app, "COOKIES", l, 0); g_free(l); }
}

static gboolean ck_disarm_cb(gpointer d) {
    CK.armed_site = CK.armed_all = FALSE;
    gtk_button_set_label(GTK_BUTTON(CK.clear_site_btn), "Clear this site");
    gtk_button_set_label(GTK_BUTTON(CK.clear_all_btn), "Clear all");
    return G_SOURCE_REMOVE;
}
static void on_ck_clear_site(GtkButton *b, gpointer d) {
    if (!CK.armed_site) { CK.armed_site = TRUE; gtk_button_set_label(GTK_BUTTON(CK.clear_site_btn), "Sure?"); ck_status("Press Sure? again to remove this site's cookies."); g_timeout_add_seconds(4, ck_disarm_cb, NULL); return; }
    CK.armed_site = FALSE; gtk_button_set_label(GTK_BUTTON(CK.clear_site_btn), "Clear this site");
    BrowserTab *t = current_tab(CK.app); char *host = t ? tab_host(t) : NULL;
    GtkTreeIter it; guint n = 0;
    gboolean ok = gtk_tree_model_get_iter_first(GTK_TREE_MODEL(CK.store), &it);
    while (ok) {
        SoupCookie *c; gtk_tree_model_get(GTK_TREE_MODEL(CK.store), &it, CKC_PTR, &c, -1);
        if (c && host && ck_cookie_is_site(c, host) && CK.mgr) { webkit_cookie_manager_delete_cookie(CK.mgr, c, NULL, ck_deleted, NULL); n++; }
        ok = gtk_tree_model_iter_next(GTK_TREE_MODEL(CK.store), &it);
    }
    char *m = g_strdup_printf("Cleared %u cookie%s for %s.", n, n == 1 ? "" : "s", host ? host : "this site");
    ck_status(m); append_security_log(CK.app, "COOKIES", m, 0); g_free(m); g_free(host);
    ck_refresh();
}
static void on_ck_clear_all(GtkButton *b, gpointer d) {
    if (!CK.armed_all) { CK.armed_all = TRUE; gtk_button_set_label(GTK_BUTTON(CK.clear_all_btn), "Sure?"); ck_status("Press Sure? again to delete EVERY cookie in this jar."); g_timeout_add_seconds(4, ck_disarm_cb, NULL); return; }
    CK.armed_all = FALSE; gtk_button_set_label(GTK_BUTTON(CK.clear_all_btn), "Clear all");
    if (CK.mgr) webkit_cookie_manager_delete_all_cookies(CK.mgr);
    ck_status("Cleared every cookie in this jar."); append_security_log(CK.app, "COOKIES", "cleared the whole cookie jar", 0);
    ck_refresh_later();
}

/* other stored data of this site (local storage, IndexedDB, caches, service workers) */
static void ck_storage_removed(GObject *src, GAsyncResult *res, gpointer d) {
    GError *err = NULL;
    gboolean ok = webkit_website_data_manager_remove_finish(WEBKIT_WEBSITE_DATA_MANAGER(src), res, &err);
    ck_status(ok ? "Cleared this site's stored data (storage, databases, caches)." : (err ? err->message : "could not clear"));
    g_clear_error(&err);
}
static void ck_storage_fetched(GObject *src, GAsyncResult *res, gpointer d) {
    char *host = d; GError *err = NULL;
    GList *l = webkit_website_data_manager_fetch_finish(WEBKIT_WEBSITE_DATA_MANAGER(src), res, &err), *keep = NULL;
    for (GList *i = l; i; i = i->next) {
        const char *n = webkit_website_data_get_name(i->data);
        if (n && host && (!g_ascii_strcasecmp(n, host) || g_str_has_suffix(host, n) || g_str_has_suffix(n, host))) keep = g_list_append(keep, i->data);
    }
    WebKitWebsiteDataTypes ty = WEBKIT_WEBSITE_DATA_LOCAL_STORAGE | WEBKIT_WEBSITE_DATA_SESSION_STORAGE | WEBKIT_WEBSITE_DATA_INDEXEDDB_DATABASES |
        WEBKIT_WEBSITE_DATA_DISK_CACHE | WEBKIT_WEBSITE_DATA_MEMORY_CACHE | WEBKIT_WEBSITE_DATA_SERVICE_WORKER_REGISTRATIONS | WEBKIT_WEBSITE_DATA_DOM_CACHE;
    if (keep) webkit_website_data_manager_remove(WEBKIT_WEBSITE_DATA_MANAGER(src), ty, keep, NULL, ck_storage_removed, NULL);
    else ck_status("Nothing else is stored for this site.");
    g_list_free(keep); g_list_free_full(l, (GDestroyNotify)webkit_website_data_unref);
    g_clear_error(&err); g_free(host);
}
static void on_ck_clear_storage(GtkButton *b, gpointer d) {
    BrowserTab *t = current_tab(CK.app); if (!t) return;
    char *host = tab_host(t);
    if (!host) { ck_status("Open a page first."); return; }
    WebKitWebsiteDataManager *dm = webkit_web_context_get_website_data_manager(t->ctx);
    WebKitWebsiteDataTypes ty = WEBKIT_WEBSITE_DATA_LOCAL_STORAGE | WEBKIT_WEBSITE_DATA_SESSION_STORAGE | WEBKIT_WEBSITE_DATA_INDEXEDDB_DATABASES |
        WEBKIT_WEBSITE_DATA_DISK_CACHE | WEBKIT_WEBSITE_DATA_MEMORY_CACHE | WEBKIT_WEBSITE_DATA_SERVICE_WORKER_REGISTRATIONS | WEBKIT_WEBSITE_DATA_DOM_CACHE;
    webkit_website_data_manager_fetch(dm, ty, NULL, ck_storage_fetched, host);
    ck_status("Looking for this site's stored data...");
}

static void on_ck_policy_changed(GtkComboBox *c, gpointer d) {
    if (CK.app && CK.app->updating) return;
    CK.accept_policy = MAX(0, gtk_combo_box_get_active(c));
    ck_conf_save();
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(CK.app->notebook)); i++) { BrowserTab *t = tab_at(CK.app, i); if (t) cookies_tab_created(t); }
    ck_status("Accept policy saved and applied to every open tab and every new tab.");
}

/* ---- recording ---- */
static char *ck_key(SoupCookie *c) { return g_strdup_printf("%s\t%s\t%s", soup_cookie_get_domain(c), soup_cookie_get_path(c), soup_cookie_get_name(c)); }
static char *ck_sig(SoupCookie *c) { char *e = ck_expires_text(c), *f = ck_flags(c); char *s = g_strdup_printf("%s|%s|%s", soup_cookie_get_value(c), e, f); g_free(e); g_free(f); return s; }

static void ck_rec_log(const char *line) {
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(CK.rec_view)); GtkTextIter e;
    time_t now = time(NULL); struct tm tmv; char ts[24]; localtime_r(&now, &tmv); strftime(ts, sizeof ts, "%H:%M:%S ", &tmv);
    gtk_text_buffer_get_end_iter(b, &e);
    gtk_text_buffer_insert(b, &e, ts, -1); gtk_text_buffer_insert(b, &e, line, -1); gtk_text_buffer_insert(b, &e, "\n", 1);
    if (CK.rec_direct) {
        char *dir = g_build_filename(g_get_user_data_dir(), "acds_browser", NULL), *p = g_build_filename(dir, "cookies_record.log", NULL);
        mkdir_p(dir);
        FILE *f = fopen(p, "a");
        if (f) { char full[32]; strftime(full, sizeof full, "%Y-%m-%d %H:%M:%S", &tmv); fprintf(f, "%s %s\n", full, line); fclose(f); chmod(p, 0600); }
        g_free(p); g_free(dir);
    }
}

static void ck_rec_diff(GObject *src, GAsyncResult *res, gpointer d) {
    GError *err = NULL;
    GList *l = webkit_cookie_manager_get_all_cookies_finish(WEBKIT_COOKIE_MANAGER(src), res, &err);
    if (CK.rec && CK.rec_mgr == WEBKIT_COOKIE_MANAGER(src)) {
        GHashTable *now = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        for (GList *i = l; i; i = i->next) {
            char *k = ck_key(i->data), *sg = ck_sig(i->data);
            char *old = g_hash_table_lookup(CK.rec_snap, k);
            if (!old) { char *m = g_strdup_printf("SET     %s  %s (%s)", soup_cookie_get_domain(i->data), soup_cookie_get_name(i->data), (sg + strlen(soup_cookie_get_value(i->data)) + 1)); ck_rec_log(m); g_free(m); }
            else if (strcmp(old, sg)) { char *m = g_strdup_printf("CHANGED %s  %s", soup_cookie_get_domain(i->data), soup_cookie_get_name(i->data)); ck_rec_log(m); g_free(m); }
            g_hash_table_insert(now, k, sg);
        }
        GHashTableIter hi; gpointer k, v;
        g_hash_table_iter_init(&hi, CK.rec_snap);
        while (g_hash_table_iter_next(&hi, &k, &v)) if (!g_hash_table_contains(now, k)) {
            char **p = g_strsplit(k, "\t", 3); char *m = g_strdup_printf("REMOVED %s  %s", p[0], p[2] ? p[2] : ""); ck_rec_log(m); g_free(m); g_strfreev(p);
        }
        g_hash_table_destroy(CK.rec_snap); CK.rec_snap = now;
    }
    g_list_free_full(l, (GDestroyNotify)soup_cookie_free);
    g_clear_error(&err);
}
static gboolean ck_rec_tick(gpointer d) { CK.rec_timer = 0; if (CK.rec && CK.rec_mgr) webkit_cookie_manager_get_all_cookies(CK.rec_mgr, NULL, ck_rec_diff, NULL); return G_SOURCE_REMOVE; }
static void on_ck_jar_changed(WebKitCookieManager *m, gpointer d) { if (CK.rec && !CK.rec_timer) CK.rec_timer = g_timeout_add(400, ck_rec_tick, NULL); }
static void ck_rec_first(GObject *src, GAsyncResult *res, gpointer d) {
    GError *err = NULL;
    GList *l = webkit_cookie_manager_get_all_cookies_finish(WEBKIT_COOKIE_MANAGER(src), res, &err);
    if (CK.rec && CK.rec_mgr == WEBKIT_COOKIE_MANAGER(src)) {
        for (GList *i = l; i; i = i->next) g_hash_table_insert(CK.rec_snap, ck_key(i->data), ck_sig(i->data));
        char *m = g_strdup_printf("RECORDING started: %u cookies already in the jar", g_list_length(l)); ck_rec_log(m); g_free(m);
    }
    g_list_free_full(l, (GDestroyNotify)soup_cookie_free);
    g_clear_error(&err);
}
static void ck_rec_stop(void) {
    if (CK.rec_mgr && CK.rec_sig) g_signal_handler_disconnect(CK.rec_mgr, CK.rec_sig);
    if (CK.rec_timer) { g_source_remove(CK.rec_timer); CK.rec_timer = 0; }
    g_clear_object(&CK.rec_mgr); CK.rec_sig = 0; CK.rec = FALSE;
    if (CK.rec_snap) { g_hash_table_destroy(CK.rec_snap); CK.rec_snap = NULL; }
}
static void on_ck_record(GtkToggleButton *b, gpointer d) {
    if (CK.app->updating) return;
    if (gtk_toggle_button_get_active(b)) {
        BrowserTab *t = current_tab(CK.app); WebKitCookieManager *m = ck_manager_of(t);
        if (!m) { gtk_toggle_button_set_active(b, FALSE); return; }
        CK.rec_mgr = g_object_ref(m); CK.rec = TRUE; CK.rec_direct = t->kind == ROUTE_DIRECT;
        CK.rec_snap = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
        CK.rec_sig = g_signal_connect(m, "changed", G_CALLBACK(on_ck_jar_changed), NULL);
        webkit_cookie_manager_get_all_cookies(m, NULL, ck_rec_first, NULL);
        gtk_button_set_label(GTK_BUTTON(b), "Recording... (stop)");
        ck_status(CK.rec_direct ? "Recording changes to this jar. Also written to cookies_record.log." : "Recording this private jar (shown here only, never written to disk).");
    } else { ck_rec_stop(); gtk_button_set_label(GTK_BUTTON(b), "Record changes"); ck_status("Stopped recording."); }
}
static void on_ck_rec_clear(GtkButton *b, gpointer d) { gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(CK.rec_view)), "", 0); }

static void on_ck_export(GtkButton *b, gpointer d) {
    GtkFileChooserNative *fc = gtk_file_chooser_native_new("Save a snapshot of these cookies", GTK_WINDOW(CK.app->window), GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(fc), "cookies_snapshot.txt");
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(fc), TRUE);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(fc)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(fc));
        GString *g = g_string_new("# Netscape HTTP Cookie File\n# Contains login cookies: keep this file private.\n");
        GtkTreeIter it; gboolean ok = gtk_tree_model_get_iter_first(GTK_TREE_MODEL(CK.store), &it); guint n = 0;
        while (ok) {
            SoupCookie *c; gtk_tree_model_get(GTK_TREE_MODEL(CK.store), &it, CKC_PTR, &c, -1);
            if (c) {
                GDateTime *ex = soup_cookie_get_expires(c);
                g_string_append_printf(g, "%s%s\t%s\t%s\t%s\t%" G_GINT64_FORMAT "\t%s\t%s\n", soup_cookie_get_http_only(c) ? "#HttpOnly_" : "", soup_cookie_get_domain(c),
                    *soup_cookie_get_domain(c) == '.' ? "TRUE" : "FALSE", soup_cookie_get_path(c), soup_cookie_get_secure(c) ? "TRUE" : "FALSE",
                    ex ? g_date_time_to_unix(ex) : (gint64)0, soup_cookie_get_name(c), soup_cookie_get_value(c));
                n++;
            }
            ok = gtk_tree_model_iter_next(GTK_TREE_MODEL(CK.store), &it);
        }
        GError *e = NULL;
        if (g_file_set_contents(fn, g->str, -1, &e)) { chmod(fn, 0600); char *m = g_strdup_printf("Saved %u cookies to %s (mode 0600)", n, fn); ck_status(m); g_free(m); }
        else { ck_status(e->message); g_error_free(e); }
        g_string_free(g, TRUE); g_free(fn);
    }
    g_object_unref(fc);
}

static void ck_cell_sev(GtkTreeViewColumn *col, GtkCellRenderer *r, GtkTreeModel *m, GtkTreeIter *it, gpointer d) {
    int sev; gtk_tree_model_get(m, it, CKC_SEV, &sev, -1);
    g_object_set(r, "foreground", sev >= 3 ? "#d9381e" : sev == 2 ? "#e08a00" : sev == 1 ? "#b8a400" : NULL, "foreground-set", sev >= 1, NULL);
}

static GtkWidget *build_cookies_page(BrowserApp *app) {
    CK.app = app; ck_conf_load();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    CK.scope_lbl = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(CK.scope_lbl), 0); gtk_label_set_line_wrap(GTK_LABEL(CK.scope_lbl), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(CK.scope_lbl), 48);
    gtk_box_pack_start(GTK_BOX(box), CK.scope_lbl, FALSE, FALSE, 0);

    GtkWidget *fr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    CK.filter = gtk_search_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(CK.filter), "filter by site or name");
    gtk_widget_set_hexpand(CK.filter, TRUE);
    g_signal_connect(CK.filter, "changed", G_CALLBACK(on_ck_filter), NULL);
    GtkWidget *rf = gtk_button_new_with_label("Refresh");
    g_signal_connect(rf, "clicked", G_CALLBACK(on_ck_refresh), NULL);
    gtk_box_pack_start(GTK_BOX(fr), CK.filter, TRUE, TRUE, 0); gtk_box_pack_start(GTK_BOX(fr), rf, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), fr, FALSE, FALSE, 0);
    GtkWidget *ck_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    CK.only_site = gtk_check_button_new_with_label("Only this site");
    CK.show_vals = gtk_check_button_new_with_label("Show values");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(CK.only_site), TRUE);
    g_signal_connect(CK.only_site, "toggled", G_CALLBACK(on_ck_toggle), NULL);
    g_signal_connect(CK.show_vals, "toggled", G_CALLBACK(on_ck_toggle), NULL);
    CK.count_lbl = gtk_label_new(""); gtk_style_context_add_class(gtk_widget_get_style_context(CK.count_lbl), "dim-label");
    gtk_box_pack_start(GTK_BOX(ck_row), CK.only_site, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(ck_row), CK.show_vals, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(ck_row), CK.count_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), ck_row, FALSE, FALSE, 0);

    CK.store = gtk_list_store_new(CKC_N, G_TYPE_POINTER, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING);
    CK.view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(CK.store));
    gtk_tree_selection_set_mode(gtk_tree_view_get_selection(GTK_TREE_VIEW(CK.view)), GTK_SELECTION_MULTIPLE);
    gtk_tree_view_set_tooltip_column(GTK_TREE_VIEW(CK.view), CKC_TIP);
    const struct { const char *t; int col, w; } C[] = { { "Site", CKC_DOMAIN, 120 }, { "Name", CKC_NAME, 100 }, { "Value", CKC_VALUE, 90 }, { "Expires", CKC_EXPIRES, 110 },
        { "Flags", CKC_FLAGS, 90 }, { "Problems", CKC_ISSUES, 160 }, { "Path", CKC_PATH, 50 } };
    for (guint i = 0; i < G_N_ELEMENTS(C); i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new(); g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(C[i].t, r, "text", C[i].col, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE); gtk_tree_view_column_set_min_width(c, 40); gtk_tree_view_column_set_fixed_width(c, C[i].w);
        gtk_tree_view_column_set_sizing(c, GTK_TREE_VIEW_COLUMN_FIXED);
        gtk_tree_view_column_set_sort_column_id(c, C[i].col);
        if (C[i].col == CKC_ISSUES) gtk_tree_view_column_set_cell_data_func(c, r, ck_cell_sev, NULL, NULL);
        gtk_tree_view_append_column(GTK_TREE_VIEW(CK.view), c);
    }
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(sw), 230);
    gtk_container_add(GTK_CONTAINER(sw), CK.view);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);

    GtkWidget *fb = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(fb), GTK_SELECTION_NONE); gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(fb), 4);
    CK.del_btn = gtk_button_new_with_label("Delete selected");
    CK.clear_site_btn = gtk_button_new_with_label("Clear this site");
    CK.clear_all_btn = gtk_button_new_with_label("Clear all");
    GtkWidget *bst = gtk_button_new_with_label("Clear site storage"), *bex = gtk_button_new_with_label("Save snapshot...");
    CK.rec_btn = gtk_toggle_button_new_with_label("Record changes");
    gtk_widget_set_tooltip_text(bst, "Local storage, IndexedDB, caches and service workers of this site (cookies are separate)");
    gtk_widget_set_tooltip_text(bex, "Netscape cookies.txt of what is listed. It contains login cookies: keep it private.");
    gtk_widget_set_tooltip_text(CK.rec_btn, "Logs every cookie that is set, changed or removed in this jar while on");
    GtkWidget *bs[] = { CK.del_btn, CK.clear_site_btn, CK.clear_all_btn, bst, CK.rec_btn, bex };
    for (guint i = 0; i < G_N_ELEMENTS(bs); i++) gtk_container_add(GTK_CONTAINER(fb), bs[i]);
    g_signal_connect(CK.del_btn, "clicked", G_CALLBACK(on_ck_delete_selected), NULL);
    g_signal_connect(CK.clear_site_btn, "clicked", G_CALLBACK(on_ck_clear_site), NULL);
    g_signal_connect(CK.clear_all_btn, "clicked", G_CALLBACK(on_ck_clear_all), NULL);
    g_signal_connect(bst, "clicked", G_CALLBACK(on_ck_clear_storage), NULL);
    g_signal_connect(CK.rec_btn, "toggled", G_CALLBACK(on_ck_record), NULL);
    g_signal_connect(bex, "clicked", G_CALLBACK(on_ck_export), NULL);
    gtk_box_pack_start(GTK_BOX(box), fb, FALSE, FALSE, 0);

    GtkWidget *pr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(pr), gtk_label_new("Accept cookies"), FALSE, FALSE, 0);
    CK.policy = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(CK.policy), "from everyone (default)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(CK.policy), "not from third parties");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(CK.policy), "never (sites cannot log you in)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(CK.policy), CK.accept_policy);
    g_signal_connect(CK.policy, "changed", G_CALLBACK(on_ck_policy_changed), NULL);
    gtk_widget_set_hexpand(CK.policy, TRUE);
    gtk_box_pack_start(GTK_BOX(pr), CK.policy, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), pr, FALSE, FALSE, 0);

    CK.status = gtk_label_new("Select a row for details; hover for the full explanation.");
    gtk_label_set_xalign(GTK_LABEL(CK.status), 0); gtk_label_set_line_wrap(GTK_LABEL(CK.status), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(CK.status), 48);
    gtk_box_pack_start(GTK_BOX(box), CK.status, FALSE, FALSE, 0);

    CK.rec_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(CK.rec_view), FALSE); gtk_text_view_set_monospace(GTK_TEXT_VIEW(CK.rec_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(CK.rec_view), GTK_WRAP_WORD_CHAR);
    GtkWidget *rsw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(rsw), 110);
    gtk_container_add(GTK_CONTAINER(rsw), CK.rec_view);
    GtkWidget *rb = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4), *rc = gtk_button_new_with_label("Clear log");
    g_signal_connect(rc, "clicked", G_CALLBACK(on_ck_rec_clear), NULL);
    gtk_box_pack_start(GTK_BOX(rb), rc, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(rb), rsw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), expander_panel("Recorded cookie changes", rb, FALSE), FALSE, FALSE, 0);

    GtkWidget *outer = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(outer), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(outer), box);
    return outer;
}
