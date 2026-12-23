/* acds_vault_ui.inc - "Downloads" drawer page: every download -> vault -> inspection -> verdict.
 * Included into the browser after SitePolicy/policy_lookup/host_of_url exist.  Engine: acds_vault.c */

typedef struct {
    AvJob *job;
    GtkWidget *row, *dot, *name, *info, *prog;
    WebKitDownload *dl;          /* weak */
    char *retry_uri, *page_host;
    gboolean dl_failed, dl_cancelled;
    gint64 last_ui_us;
} VRow;

static struct {
    BrowserApp *app;
    AvConfig *cfg;
    GPtrArray *jobs;
    AvJob *sel;
    gboolean del_armed;
    GtkWidget *list, *summary, *findings, *console, *entry, *status_line, *btn_status;
    GtkWidget *b_export, *b_report, *b_delete, *b_cancel, *b_rerun, *b_allow, *ack;
    GtkWidget *s_ghidra, *s_java, *s_sandbox, *s_key, *s_all, *s_size, *s_time, *s_status;
    GtkTextTag *t_danger, *t_warn, *t_info, *t_head;
} V;

static const char *vui_color(AvVerdict v) {
    switch (v) { case AV_V_CLEAN: return "#3fb950"; case AV_V_INFO: return "#58a6ff"; case AV_V_SUSPICIOUS: return "#e3a008";
        case AV_V_DANGEROUS: return "#f85149"; case AV_V_ERROR: return "#c678dd"; default: return "#8b949e"; }
}
static char *vui_size(gint64 n) {
    if (n < 1024) return g_strdup_printf("%" G_GINT64_FORMAT " B", n);
    if (n < 1024 * 1024) return g_strdup_printf("%.1f KB", n / 1024.0);
    if (n < 1024LL * 1024 * 1024) return g_strdup_printf("%.1f MB", n / 1048576.0);
    return g_strdup_printf("%.2f GB", n / 1073741824.0);
}
static gboolean vui_job_alive(AvJob *j) { for (guint i = 0; i < V.jobs->len; i++) if (V.jobs->pdata[i] == j) return TRUE; return FALSE; }
static gboolean vui_final(AvJob *j) { return j->state == AV_S_DONE || j->state == AV_S_FAILED || j->state == AV_S_CANCELLED || j->state == AV_S_BLOCKED; }

static char *vui_cfg_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "vault.conf", NULL); }

static AvConfig *vui_cfg_copy(void) {
    AvConfig *c = g_new0(AvConfig, 1);
    *c = *V.cfg;
    c->ghidra_dir = g_strdup(V.cfg->ghidra_dir); c->java_home = g_strdup(V.cfg->java_home); c->vault_dir = g_strdup(V.cfg->vault_dir);
    return c;
}

static void vui_console_append(const char *line) {
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console));
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(b, &end);
    gtk_text_buffer_insert(b, &end, line, -1);
    gtk_text_buffer_insert(b, &end, "\n", 1);
    if (gtk_text_buffer_get_line_count(b) > 6000) {
        GtkTextIter s, e; gtk_text_buffer_get_start_iter(b, &s); gtk_text_buffer_get_iter_at_line(b, &e, 1500);
        gtk_text_buffer_delete(b, &s, &e);
    }
    GtkTextMark *m = gtk_text_buffer_get_mark(b, "end");
    gtk_text_buffer_get_end_iter(b, &end);
    if (!m) m = gtk_text_buffer_create_mark(b, "end", &end, FALSE); else gtk_text_buffer_move_mark(b, m, &end);
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(V.console), m);
}
static void vui_say(const char *fmt, ...) G_GNUC_PRINTF(1, 2);
static void vui_say(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char *s = g_strdup_vprintf(fmt, ap); va_end(ap);
    if (V.sel) av_job_logf(V.sel, "%s", s); else vui_console_append(s);
    g_free(s);
}

/* ---- rows ---- */
static void vui_row_refresh(AvJob *j) {
    VRow *r = j->ui;
    if (!r) return;
    const char *col = vui_color(j->verdict);
    char *m = g_markup_printf_escaped("<span foreground=\"%s\" size=\"large\">●</span>", col);
    gtk_label_set_markup(GTK_LABEL(r->dot), m); g_free(m);
    gtk_label_set_text(GTK_LABEL(r->name), j->name);
    char *sz = vui_size(j->size > 0 ? j->size : (r->dl ? (gint64)webkit_download_get_received_data_length(r->dl) : 0));
    char *info;
    if (vui_final(j) || j->state >= AV_S_SCANNING)
        info = g_strdup_printf("%s · %s · %s%s%s", j->host, sz, j->state == AV_S_DONE ? av_verdict_name(j->verdict) : av_state_name(j->state),
                               *j->summary ? " — " : "", j->summary);
    else info = g_strdup_printf("%s · %s · %s", j->host, sz, av_state_name(j->state));
    gtk_label_set_text(GTK_LABEL(r->info), info);
    g_free(sz); g_free(info);
    gtk_widget_set_visible(r->prog, j->state == AV_S_DOWNLOADING || (j->state >= AV_S_SCANNING && !vui_final(j)));
}

static void vui_update_button(void) {
    guint att = 0, run = 0;
    for (guint i = 0; i < V.jobs->len; i++) { AvJob *j = V.jobs->pdata[i]; if (!vui_final(j)) run++; else if (j->verdict >= AV_V_SUSPICIOUS) att++; }
    char *s = g_strdup_printf("Downloads%s%s", run ? " ⟳" : "", att ? " ⚠" : "");
    gtk_button_set_label(GTK_BUTTON(V.btn_status), s); g_free(s);
}

static gboolean vui_scroll_idle(gpointer d) {
    (void)d;
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console));
    GtkTextMark *m = gtk_text_buffer_get_mark(b, "end");
    if (m) gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(V.console), m, 0.0, TRUE, 0.0, 1.0);
    return G_SOURCE_REMOVE;
}
static void vui_show_detail(AvJob *j) {
    GtkTextBuffer *fb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.findings));
    gtk_text_buffer_set_text(fb, "", 0);
    GtkTextBuffer *cb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console));
    gtk_text_buffer_set_text(cb, "", 0);
    V.del_armed = FALSE;
    gtk_button_set_label(GTK_BUTTON(V.b_delete), "Delete");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(V.ack), FALSE);
    if (!j) {
        gtk_label_set_markup(GTK_LABEL(V.summary), "<i>Select a download to see what was found.\nEvery download is sealed, inspected and given an outcome.</i>");
        gtk_widget_set_sensitive(V.b_export, FALSE); gtk_widget_set_sensitive(V.b_report, FALSE); gtk_widget_set_sensitive(V.b_delete, FALSE);
        gtk_widget_set_sensitive(V.b_cancel, FALSE); gtk_widget_set_sensitive(V.b_rerun, FALSE); gtk_widget_hide(V.b_allow); gtk_widget_hide(V.ack);
        return;
    }
    char *m = g_markup_printf_escaped("<span foreground=\"%s\" weight=\"bold\" size=\"large\">%s</span>\n<b>%s</b>\n%s", vui_color(j->verdict),
        j->state == AV_S_BLOCKED ? "BLOCKED" : (vui_final(j) || j->verdict != AV_V_PENDING) ? av_verdict_name(j->verdict) : av_state_name(j->state), j->name,
        *j->summary ? j->summary : av_state_name(j->state));
    gtk_label_set_markup(GTK_LABEL(V.summary), m); g_free(m);
    for (int sev = 2; sev >= 0; sev--)
        for (guint i = 0; i < j->findings->len; i++) {
            AvFinding *f = j->findings->pdata[i];
            if (f->sev != sev) continue;
            GtkTextIter e; gtk_text_buffer_get_end_iter(fb, &e);
            char *l = g_strdup_printf("%s %s\n", sev == 2 ? "✖" : sev == 1 ? "▲" : "•", f->text);
            gtk_text_buffer_insert_with_tags(fb, &e, l, -1, sev == 2 ? V.t_danger : sev == 1 ? V.t_warn : V.t_info, NULL);
            g_free(l);
        }
    if (!j->findings->len) { GtkTextIter e; gtk_text_buffer_get_end_iter(fb, &e); gtk_text_buffer_insert(fb, &e, vui_final(j) ? "No findings.\n" : "Waiting for results…\n", -1); }
    g_mutex_lock(&j->lock);
    gtk_text_buffer_set_text(cb, j->log->str, -1);
    g_mutex_unlock(&j->lock);
    GtkTextIter e; gtk_text_buffer_get_end_iter(cb, &e);
    GtkTextMark *mk = gtk_text_buffer_get_mark(cb, "end");
    if (!mk) mk = gtk_text_buffer_create_mark(cb, "end", &e, FALSE); else gtk_text_buffer_move_mark(cb, mk, &e);
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(V.console), mk);
    g_idle_add(vui_scroll_idle, NULL);
    gboolean fin = vui_final(j), have_vault = j->vault_path && g_file_test(j->vault_path, G_FILE_TEST_EXISTS);
    gboolean danger = j->verdict == AV_V_DANGEROUS || j->verdict == AV_V_ERROR;
    gtk_widget_set_visible(V.ack, have_vault && danger && fin);
    gtk_widget_set_sensitive(V.b_export, have_vault && fin && (!danger || FALSE));
    gtk_widget_set_sensitive(V.b_report, have_vault && fin);
    gtk_widget_set_sensitive(V.b_delete, fin);
    gtk_widget_set_sensitive(V.b_cancel, !fin);
    gtk_widget_set_sensitive(V.b_rerun, have_vault && fin && j->state != AV_S_BLOCKED);
    gtk_widget_set_visible(V.b_allow, j->state == AV_S_BLOCKED);
}

static void on_vui_ack(GtkToggleButton *t, gpointer d) {
    (void)d;
    if (V.sel) gtk_widget_set_sensitive(V.b_export, gtk_toggle_button_get_active(t) && V.sel->vault_path);
}

/* v18: a finished download with a bad verdict is a security event for the HUD (Files indicator) */
static GHashTable *V_reported;
static void vui_report_anomaly(AvJob *j) {
    if (!V_reported) V_reported = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (g_hash_table_contains(V_reported, j)) return;
    g_hash_table_add(V_reported, j);
    int sev = j->verdict == AV_V_DANGEROUS ? 3 : (j->verdict == AV_V_SUSPICIOUS || j->verdict == AV_V_ERROR) ? 2 : 0;
    if (!sev) return;
    char *m = g_strdup_printf("%s: %s", j->name ? j->name : "file", j->summary ? j->summary : av_verdict_name(j->verdict));
    anomaly_add(V.app, j->host ? j->host : "(download)", 0, ROUTE_DIRECT, "download", sev, m);
    g_free(m);
}

typedef struct { AvJob *job; char *line; int kind; } VMsg;
static gboolean vui_idle(gpointer p) {
    VMsg *m = p;
    if (vui_job_alive(m->job)) {
        AvJob *j = m->job;
        if (m->kind == 0) { if (j == V.sel) vui_console_append(m->line); }
        else {
            vui_row_refresh(j);
            vui_update_button();
            if (vui_final(j)) {
                vui_report_anomaly(j);
                char *l = g_strdup_printf("%s: %s", j->name, j->summary);
                append_security_log(V.app, "DOWNLOAD VERDICT", l, 1);
                g_free(l);
                char *st = g_strdup_printf("Download %s: %s — %s", j->name, av_verdict_name(j->verdict), j->summary);
                gtk_label_set_ellipsize(GTK_LABEL(V.app->status_label), PANGO_ELLIPSIZE_END);
                gtk_label_set_text(GTK_LABEL(V.app->status_label), st); g_free(st);
            }
            if (j == V.sel) { gint64 keep = gtk_text_buffer_get_char_count(gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console))); (void)keep;
                /* refresh findings/buttons without wiping the console */
                GtkTextBuffer *fb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.findings)); gtk_text_buffer_set_text(fb, "", 0);
                AvJob *s = V.sel; V.sel = NULL; GtkTextBuffer *cb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console));
                gtk_text_buffer_set_text(cb, "", 0); vui_show_detail(s); V.sel = s; }
        }
    }
    g_free(m->line); g_free(m);
    return G_SOURCE_REMOVE;
}
static void vui_log_cb(AvJob *j, const char *line, gpointer ud) { (void)ud; VMsg *m = g_new0(VMsg, 1); m->job = j; m->line = g_strdup(line); m->kind = 0; g_idle_add(vui_idle, m); }
static void vui_state_cb(AvJob *j, gpointer ud) { (void)ud; VMsg *m = g_new0(VMsg, 1); m->job = j; m->kind = 1; g_idle_add(vui_idle, m); }

/* ---- worker thread ---- */
typedef struct { AvJob *job; AvConfig *cfg; char *from_vault; } VWork;
static gpointer vui_worker(gpointer p) {
    VWork *w = p;
    if (w->from_vault) {            /* re-run: unseal into private staging first */
        guint8 key[32]; GError *err = NULL;
        gboolean ok = FALSE;
        if (av_key_get(w->cfg, key)) {
            GPtrArray *a = av_vault_read(w->from_vault, key, &err);
            if (a) {
                for (guint i = 0; i < a->len; i++) {
                    AvEntry *e = a->pdata[i];
                    if (!strcmp(e->name, "file")) { g_file_set_contents(w->job->staging, (gchar *)e->data, e->len, NULL); chmod(w->job->staging, 0600); ok = TRUE; }
                }
                g_ptr_array_free(a, TRUE);
            }
        }
        if (!ok) { av_job_logf(w->job, "cannot open vault: %s", err ? err->message : "no file entry"); g_clear_error(&err); }
    }
    av_job_run(w->job, w->cfg);
    av_config_free(w->cfg); g_free(w->from_vault); g_free(w);
    return NULL;
}
static void vui_start(AvJob *j, const char *from_vault) {
    VWork *w = g_new0(VWork, 1);
    w->job = j; w->cfg = vui_cfg_copy(); w->from_vault = g_strdup(from_vault);
    GThread *t = g_thread_new("av-job", vui_worker, w);
    g_thread_unref(t);
}

/* ---- creating rows ---- */
static void on_vui_row_sel(GtkListBox *lb, GtkListBoxRow *row, gpointer d) {
    (void)lb; (void)d;
    AvJob *j = row ? g_object_get_data(G_OBJECT(row), "job") : NULL;
    V.sel = j;
    vui_show_detail(j);
}

static AvJob *vui_add_job(const char *name, const char *host, const char *url, AvDlMode mode) {
    AvJob *j = av_job_new(name, host, url, mode);
    j->log_cb = vui_log_cb; j->state_cb = vui_state_cb;
    VRow *r = g_new0(VRow, 1);
    r->job = j; j->ui = r;
    r->page_host = g_strdup(host);
    GtkWidget *row = gtk_list_box_row_new();
    GtkWidget *hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *vb = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    r->dot = gtk_label_new(NULL); r->name = gtk_label_new(""); r->info = gtk_label_new("");
    r->prog = gtk_progress_bar_new(); gtk_widget_set_no_show_all(r->prog, TRUE);
    gtk_label_set_xalign(GTK_LABEL(r->name), 0); gtk_label_set_xalign(GTK_LABEL(r->info), 0);
    gtk_label_set_ellipsize(GTK_LABEL(r->name), PANGO_ELLIPSIZE_MIDDLE); gtk_label_set_ellipsize(GTK_LABEL(r->info), PANGO_ELLIPSIZE_END);
    gtk_widget_set_opacity(r->info, 0.75);
    gtk_box_pack_start(GTK_BOX(vb), r->name, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vb), r->info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vb), r->prog, FALSE, FALSE, 2);
    gtk_box_pack_start(GTK_BOX(hb), r->dot, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(hb), vb, TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(row), hb);
    g_object_set_data(G_OBJECT(row), "job", j);
    gtk_container_set_border_width(GTK_CONTAINER(hb), 4);
    r->row = row;
    g_ptr_array_add(V.jobs, j);
    gtk_list_box_insert(GTK_LIST_BOX(V.list), row, 0);
    gtk_widget_show_all(row);
    gtk_widget_hide(r->prog);
    vui_row_refresh(j);
    vui_update_button();
    gtk_list_box_select_row(GTK_LIST_BOX(V.list), GTK_LIST_BOX_ROW(row));
    return j;
}

/* ---- WebKit download hooks ---- */
static gboolean on_dl_decide_dest(WebKitDownload *d, const char *suggested, gpointer data) {
    AvJob *j = data;
    if (suggested && *suggested) av_job_set_name(j, suggested);
    WebKitURIResponse *rs = webkit_download_get_response(d);
    gint64 cl = rs ? (gint64)webkit_uri_response_get_content_length(rs) : 0;
    if (cl > V.cfg->max_bytes) {
        char *sz = vui_size(cl), *cap = vui_size(V.cfg->max_bytes);
        av_job_logf(j, "refused: size %s exceeds the cap of %s (change it in Vault settings)", sz, cap); g_free(sz); g_free(cap);
        j->verdict = AV_V_ERROR; j->state = AV_S_FAILED; g_free(j->summary); j->summary = g_strdup("Refused: larger than the size cap");
        vui_state_cb(j, NULL);
        webkit_download_cancel(d);
        return TRUE;
    }
    char *st = av_job_staging_path(j, V.cfg);
    if (!st) { webkit_download_cancel(d); return TRUE; }
    char *u = g_filename_to_uri(st, NULL, NULL);
    webkit_download_set_allow_overwrite(d, TRUE);
    webkit_download_set_destination(d, u);
    g_free(u); g_free(st);
    ((VRow *)j->ui)->dl = d;
    g_object_add_weak_pointer(G_OBJECT(d), (gpointer *)&((VRow *)j->ui)->dl);
    j->state = AV_S_DOWNLOADING;
    av_job_logf(j, "download -> private staging (tmpfs), never ~/Downloads: %s", j->name);
    vui_state_cb(j, NULL);
    return TRUE;
}
static void on_dl_received(WebKitDownload *d, guint64 n, gpointer data) {
    (void)n;
    AvJob *j = data; VRow *r = j->ui;
    guint64 got = webkit_download_get_received_data_length(d);
    if ((gint64)got > V.cfg->max_bytes) {
        av_job_logf(j, "size cap exceeded while downloading: aborting");
        webkit_download_cancel(d); return;
    }
    gint64 now = g_get_monotonic_time();
    if (now - r->last_ui_us < 200000) return;
    r->last_ui_us = now;
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(r->prog), webkit_download_get_estimated_progress(d));
    j->size = got;
    vui_row_refresh(j);
}
static void on_dl_failed(WebKitDownload *d, GError *err, gpointer data) {
    (void)d;
    AvJob *j = data; VRow *r = j->ui;
    r->dl_failed = TRUE;
    r->dl_cancelled = err && err->domain == WEBKIT_DOWNLOAD_ERROR && err->code == WEBKIT_DOWNLOAD_ERROR_CANCELLED_BY_USER;
    av_job_logf(j, "download %s: %s", r->dl_cancelled ? "cancelled" : "failed", err ? err->message : "?");
}
static void on_dl_finished(WebKitDownload *d, gpointer data) {
    (void)d;
    AvJob *j = data; VRow *r = j->ui;
    if (r->dl) { g_object_remove_weak_pointer(G_OBJECT(r->dl), (gpointer *)&r->dl); r->dl = NULL; }
    if (r->dl_failed || j->state == AV_S_FAILED) {
        if (j->staging) av_vault_destroy(j->staging);
        if (j->state != AV_S_FAILED) {
            j->state = r->dl_cancelled ? AV_S_CANCELLED : AV_S_FAILED; j->verdict = AV_V_ERROR;
            g_free(j->summary); j->summary = g_strdup(r->dl_cancelled ? "Download cancelled: nothing was kept" : "Download failed: nothing was kept");
        }
        vui_state_cb(j, NULL);
        return;
    }
    av_job_logf(j, "download complete: inspecting");
    j->state = AV_S_SCANNING; vui_state_cb(j, NULL);
    vui_start(j, NULL);
}

static void on_ctx_download_started(WebKitWebContext *ctx, WebKitDownload *d, gpointer data) {
    (void)ctx;
    BrowserApp *app = data;
    WebKitURIRequest *rq = webkit_download_get_request(d);
    const char *uri = rq ? webkit_uri_request_get_uri(rq) : NULL;
    WebKitWebView *view = webkit_download_get_web_view(d);
    char *host = host_of_url(view ? webkit_web_view_get_uri(view) : NULL);
    if (!host) host = host_of_url(uri);
    if (!host) host = g_strdup("(unknown site)");
    SitePolicy *p = policy_lookup(app, host);
    char *base = uri ? g_path_get_basename(uri) : g_strdup("download");
    char *q = strchr(base, '?'); if (q) *q = 0;
    if (!*base) { g_free(base); base = g_strdup("download"); }
    if (!p->dl) {
        webkit_download_cancel(d);
        AvJob *j = vui_add_job(base, host, uri, AV_DL_BLOCKED);
        VRow *r = j->ui; r->retry_uri = g_strdup(uri);
        j->state = AV_S_BLOCKED; j->verdict = AV_V_PENDING;
        g_free(j->summary); j->summary = g_strdup("Blocked by site policy: downloads are off for this site");
        av_job_logf(j, "BLOCKED: %s may not download files. Press 'Allow this site and retry', or set Downloads in Site settings.", host);
        vui_state_cb(j, NULL);
        char *l = g_strdup_printf("blocked download from %s (%s)", host, base);
        append_security_log(app, "DOWNLOAD POLICY", l, 1); g_free(l);
        show_right_page(app, "vault");
    } else {
        AvJob *j = vui_add_job(base, host, uri, p->dl == 2 ? AV_DL_RAM : AV_DL_SEALED);
        j->state = AV_S_DOWNLOADING;
        char *l = g_strdup_printf("%s from %s -> %s vault, inspection queued", base, host, p->dl == 2 ? "RAM" : "sealed");
        append_security_log(app, "DOWNLOAD", l, 1); g_free(l);
        g_signal_connect(d, "decide-destination", G_CALLBACK(on_dl_decide_dest), j);
        g_signal_connect(d, "received-data", G_CALLBACK(on_dl_received), j);
        g_signal_connect(d, "failed", G_CALLBACK(on_dl_failed), j);
        g_signal_connect(d, "finished", G_CALLBACK(on_dl_finished), j);
        vui_state_cb(j, NULL);
        show_right_page(app, "vault");
    }
    g_free(base); g_free(host);
}

static void vault_attach_context(BrowserApp *app, WebKitWebContext *ctx) {
    g_signal_connect(ctx, "download-started", G_CALLBACK(on_ctx_download_started), app);
}

/* ---- buttons ---- */
static void on_vui_cancel(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    if (!V.sel) return;
    VRow *r = V.sel->ui;
    if (r->dl) webkit_download_cancel(r->dl);
    av_job_cancel(V.sel);
}

static void vui_export_entry(const char *entry, const char *defname) {
    if (!V.sel || !V.sel->vault_path) return;
    GtkFileChooserNative *fc = gtk_file_chooser_native_new("Save a copy out of the vault", GTK_WINDOW(V.app->window), GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(fc), defname);
    char *dl = g_build_filename(g_get_home_dir(), "Downloads", NULL);
    if (g_file_test(dl, G_FILE_TEST_IS_DIR)) gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(fc), dl);
    g_free(dl);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(fc)) == GTK_RESPONSE_ACCEPT) {
        char *dest = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(fc));
        guint8 key[32]; GError *err = NULL;
        if (av_key_get(V.cfg, key) && av_vault_export(V.sel->vault_path, key, entry, dest, &err))
            vui_say("exported '%s' to %s (mode 0600, not executable)", entry, dest);
        else { vui_say("export failed: %s", err ? err->message : "no key"); g_clear_error(&err); }
        OPENSSL_cleanse(key, 32);
        char *l = g_strdup_printf("%s exported (%s) verdict %s", V.sel->name, entry, av_verdict_name(V.sel->verdict));
        append_security_log(V.app, "VAULT EXPORT", l, 1); g_free(l);
        g_free(dest);
    }
    g_object_unref(fc);
}
static void on_vui_export(GtkButton *b, gpointer d) { (void)b; (void)d; if (V.sel) vui_export_entry("file", V.sel->name); }
static void on_vui_report(GtkButton *b, gpointer d) { (void)b; (void)d; if (V.sel) { char *n = g_strdup_printf("%s.report.txt", V.sel->name); vui_export_entry("report.txt", n); g_free(n); } }

static void vui_remove_job(AvJob *j) {
    VRow *r = j->ui;
    if (V.sel == j) { V.sel = NULL; }
    gtk_widget_destroy(r->row);
    g_ptr_array_remove(V.jobs, j);
    g_free(r->retry_uri); g_free(r->page_host); g_free(r);
    j->ui = NULL;
    av_job_free(j);
    vui_update_button();
    vui_show_detail(NULL);
}
static void on_vui_delete(GtkButton *b, gpointer d) {
    (void)d;
    if (!V.sel || !vui_final(V.sel)) return;
    if (!V.del_armed) { V.del_armed = TRUE; gtk_button_set_label(b, "Click again to destroy"); return; }
    AvJob *j = V.sel;
    if (j->vault_path) av_vault_destroy(j->vault_path);
    if (j->staging) av_vault_destroy(j->staging);
    char *l = g_strdup_printf("%s: vault destroyed", j->name);
    append_security_log(V.app, "VAULT", l, 0); g_free(l);
    vui_remove_job(j);
}
static void on_vui_rerun(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    AvJob *o = V.sel;
    if (!o || !o->vault_path || !vui_final(o)) return;
    AvJob *j = vui_add_job(o->name, o->host, o->url, o->mode);
    j->state = AV_S_SCANNING;
    g_free(j->vault_id); j->vault_id = g_strdup(o->vault_id);   /* same sealed file is rewritten in place */
    char *st = av_job_staging_path(j, V.cfg); g_free(st);
    av_job_logf(j, "re-running inspection from the sealed vault");
    char *vp = g_strdup(o->vault_path);
    vui_start(j, vp); g_free(vp);
}
static void on_vui_allow(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    AvJob *j = V.sel;
    if (!j || j->state != AV_S_BLOCKED) return;
    VRow *r = j->ui;
    BrowserApp *app = V.app;
    char *reg = g_hostname_is_ip_address(r->page_host) ? g_strdup(r->page_host) : registrable(r->page_host);
    SitePolicy *np = g_hash_table_lookup(app->policies, reg);
    if (!np) {
        SitePolicy *eff = policy_lookup(app, r->page_host);
        np = policy_new(reg);
        char *h = np->host, *u = np->ua_id, *c = np->ua_custom;
        *np = *eff;
        np->host = h; np->ua_id = u; np->ua_custom = c;
        g_free(np->ua_id); np->ua_id = g_strdup(eff->ua_id);
        g_free(np->ua_custom); np->ua_custom = g_strdup(eff->ua_custom);
        np->builtin = FALSE;
        g_hash_table_insert(app->policies, np->host, np);
    }
    np->dl = 1;
    policies_save(app);
    site_saved_refresh(app);
    char *l = g_strdup_printf("downloads allowed for %s (sealed vault)", reg);
    append_security_log(app, "DOWNLOAD POLICY", l, 1); g_free(l);
    vui_say("downloads allowed for %s — restarting the download", reg);
    BrowserTab *t = current_tab(app);
    if (t && r->retry_uri) webkit_web_view_download_uri(WEBKIT_WEB_VIEW(t->web_view), r->retry_uri);
    g_free(reg);
}

/* ---- settings ---- */
static void vui_status_refresh(void) {
    char *why = NULL;
    gboolean g = av_ghidra_ok(V.cfg, &why);
    gboolean sb = av_sandbox_available();
    char *rt = av_runtime_dir();
    char *m = g_markup_printf_escaped("Ghidra: <b>%s</b>%s%s   Sandbox (bwrap): <b>%s</b>   RAM vault: <b>%s</b>",
        g ? "ready" : "NOT READY", g ? "" : " — ", g ? "" : why, sb ? "ready" : "unavailable", rt ? "ready" : "unavailable");
    gtk_label_set_markup(GTK_LABEL(V.status_line), m);
    gtk_label_set_markup(GTK_LABEL(V.s_status), m);
    g_free(m); g_free(rt); g_free(why);
}
static void on_vui_settings_save(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    g_free(V.cfg->ghidra_dir); V.cfg->ghidra_dir = g_strdup(gtk_entry_get_text(GTK_ENTRY(V.s_ghidra)));
    g_free(V.cfg->java_home); V.cfg->java_home = g_strdup(gtk_entry_get_text(GTK_ENTRY(V.s_java)));
    V.cfg->require_sandbox = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(V.s_sandbox));
    V.cfg->remember_key = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(V.s_key));
    V.cfg->ghidra_all = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(V.s_all));
    V.cfg->max_bytes = (gint64)gtk_spin_button_get_value(GTK_SPIN_BUTTON(V.s_size)) * 1024 * 1024;
    V.cfg->timeout_sec = (int)gtk_spin_button_get_value(GTK_SPIN_BUTTON(V.s_time));
    char *p = vui_cfg_path(); av_config_save(V.cfg, p); g_free(p);
    vui_status_refresh();
}
static void vui_settings_to_ui(void) {
    gtk_entry_set_text(GTK_ENTRY(V.s_ghidra), V.cfg->ghidra_dir ? V.cfg->ghidra_dir : "");
    gtk_entry_set_text(GTK_ENTRY(V.s_java), V.cfg->java_home ? V.cfg->java_home : "");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(V.s_sandbox), V.cfg->require_sandbox);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(V.s_key), V.cfg->remember_key);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(V.s_all), V.cfg->ghidra_all);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(V.s_size), (double)(V.cfg->max_bytes >> 20));
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(V.s_time), V.cfg->timeout_sec);
}

/* ---- console commands ---- */
static void vui_cmd_help(void) {
    vui_say("commands:\n  status                    show Ghidra / sandbox / vault state\n  cancel                    stop the selected job\n  rerun                     inspect the selected vault again\n"
            "  export <path>             copy the file out of the vault (blocked for dangerous files until you tick the box)\n  report <path>             copy the text report out\n"
            "  set ghidra <dir>          where Ghidra is (folder with support/analyzeHeadless)\n  set java <dir>            JDK folder if java is not on PATH\n"
            "  set timeout <seconds>     Ghidra time limit\n  set maxmb <MB>            download size cap\n  set sandbox on|off        require the bwrap sandbox\n  set ghidra_all on|off     also run Ghidra raw on non-executables\n"
            "  where                     paths used\n  gui yes                   open the file in the Ghidra GUI (NOT sandboxed, untested)\n  clear                     clear this console");
}
static gboolean vui_truthy(const char *s) { return !g_ascii_strcasecmp(s, "on") || !g_ascii_strcasecmp(s, "yes") || !g_ascii_strcasecmp(s, "1") || !g_ascii_strcasecmp(s, "true"); }
static void on_vui_entry(GtkEntry *e, gpointer d) {
    (void)d;
    char *cmd = g_strstrip(g_strdup(gtk_entry_get_text(e)));
    gtk_entry_set_text(e, "");
    if (!*cmd) { g_free(cmd); return; }
    vui_say("> %s", cmd);
    char **w = g_strsplit_set(cmd, " \t", 3);
    const char *c0 = w[0], *a1 = w[1], *a2 = a1 ? w[2] : NULL;
    if (!strcmp(c0, "help") || !strcmp(c0, "?")) vui_cmd_help();
    else if (!strcmp(c0, "clear")) gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.console)), "", 0);
    else if (!strcmp(c0, "status")) {
        char *why = NULL; gboolean g = av_ghidra_ok(V.cfg, &why);
        vui_say("ghidra dir : %s\nghidra     : %s%s%s\nsandbox    : %s (require=%s)\nghidra_all : %s\ntimeout    : %d s   size cap: %d MB\nvault dir  : %s\nkey        : %s",
                V.cfg->ghidra_dir && *V.cfg->ghidra_dir ? V.cfg->ghidra_dir : "(not set)", g ? "ready" : "NOT READY", g ? "" : ": ", why ? why : "",
                av_sandbox_available() ? "bubblewrap ready" : "unavailable", V.cfg->require_sandbox ? "yes" : "no", V.cfg->ghidra_all ? "on" : "off",
                V.cfg->timeout_sec, (int)(V.cfg->max_bytes >> 20), V.cfg->vault_dir, V.cfg->remember_key ? "stored 0600 in ~/.config/acds_browser/vault.key" : "session only (vaults lock for good when the browser exits)");
        g_free(why);
    } else if (!strcmp(c0, "where")) {
        char *rt = av_runtime_dir();
        vui_say("staging + RAM vaults : %s\nsealed vaults        : %s\nconfig               : ~/.config/acds_browser/vault.conf", rt ? rt : "?", V.cfg->vault_dir);
        g_free(rt);
    } else if (!strcmp(c0, "cancel")) on_vui_cancel(NULL, NULL);
    else if (!strcmp(c0, "rerun")) on_vui_rerun(NULL, NULL);
    else if ((!strcmp(c0, "export") || !strcmp(c0, "report")) && a1) {
        const char *rest = a2 ? g_strstrip((char *)a2) : NULL;
        char *dest = rest && *rest ? g_strdup_printf("%s %s", a1, rest) : g_strdup(a1);
        if (!V.sel || !V.sel->vault_path || !vui_final(V.sel)) vui_say("select a finished download first");
        else if (!strcmp(c0, "export") && (V.sel->verdict == AV_V_DANGEROUS || V.sel->verdict == AV_V_ERROR) && !gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(V.ack)))
            vui_say("this file is %s. Tick \"I understand\" under the findings first.", av_verdict_name(V.sel->verdict));
        else {
            guint8 key[32]; GError *err = NULL;
            if (av_key_get(V.cfg, key) && av_vault_export(V.sel->vault_path, key, !strcmp(c0, "export") ? "file" : "report.txt", dest, &err)) vui_say("written to %s", dest);
            else { vui_say("failed: %s", err ? err->message : "no key"); g_clear_error(&err); }
            OPENSSL_cleanse(key, 32);
        }
        g_free(dest);
    } else if (!strcmp(c0, "set") && a1 && a2) {
        const char *v = g_strstrip((char *)a2);
        if (!strcmp(a1, "ghidra")) { g_free(V.cfg->ghidra_dir); V.cfg->ghidra_dir = g_strdup(v); }
        else if (!strcmp(a1, "java")) { g_free(V.cfg->java_home); V.cfg->java_home = g_strdup(v); }
        else if (!strcmp(a1, "timeout")) V.cfg->timeout_sec = MAX(10, atoi(v));
        else if (!strcmp(a1, "maxmb")) V.cfg->max_bytes = (gint64)MAX(1, atoi(v)) * 1024 * 1024;
        else if (!strcmp(a1, "sandbox")) V.cfg->require_sandbox = vui_truthy(v);
        else if (!strcmp(a1, "ghidra_all")) V.cfg->ghidra_all = vui_truthy(v);
        else vui_say("unknown setting '%s' (try: help)", a1);
        char *p = vui_cfg_path(); av_config_save(V.cfg, p); g_free(p);
        vui_settings_to_ui(); vui_status_refresh();
        vui_say("saved. Type 'rerun' to inspect the selected download again.");
    } else if (!strcmp(c0, "gui") && a1 && !strcmp(a1, "yes")) {
        if (!V.sel || !V.sel->vault_path) vui_say("select a finished download first");
        else {
            char *rt = av_runtime_dir(); guint8 key[32]; GError *err = NULL;
            char *dest = g_strdup_printf("%s/gui-%s.bin", rt, V.sel->vault_id);
            char *run = g_build_filename(V.cfg->ghidra_dir, "ghidraRun", NULL);
            if (!rt || !av_key_get(V.cfg, key)) vui_say("no runtime dir or key");
            else if (!g_file_test(run, G_FILE_TEST_IS_EXECUTABLE)) vui_say("%s not found", run);
            else {
                unlink(dest);
                if (av_vault_export(V.sel->vault_path, key, "file", dest, &err)) {
                    char *argv2[] = { run, NULL };
                    GError *e2 = NULL;
                    if (g_spawn_async(NULL, argv2, NULL, G_SPAWN_DEFAULT, NULL, NULL, NULL, &e2))
                        vui_say("WARNING: this Ghidra window is NOT sandboxed.\nCreate a project and import:\n  %s\nThe copy is wiped when the browser exits.", dest);
                    else { vui_say("could not start ghidraRun: %s", e2->message); g_clear_error(&e2); }
                } else { vui_say("export failed: %s", err->message); g_clear_error(&err); }
                OPENSSL_cleanse(key, 32);
            }
            g_free(rt); g_free(dest); g_free(run);
        }
    } else vui_say("unknown command. Type 'help'.");
    g_strfreev(w); g_free(cmd);
}

/* ---- page ---- */
static GtkWidget *vui_wrapchk(const char *label) {
    GtkWidget *c = gtk_check_button_new_with_label(label);
    GtkWidget *l = gtk_bin_get_child(GTK_BIN(c));
    if (GTK_IS_LABEL(l)) { gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(l), 44); gtk_label_set_xalign(GTK_LABEL(l), 0); }
    return c;
}
static GtkWidget *vui_btn(const char *l, GCallback cb, const char *tip) {
    GtkWidget *b = gtk_button_new_with_label(l);
    gtk_widget_set_tooltip_text(b, tip);
    g_signal_connect(b, "clicked", cb, NULL);
    return b;
}
static void on_vui_status_btn(GtkButton *b, gpointer d) { (void)b; toggle_right_page(d, "vault"); }

static GtkWidget *build_vault_page(BrowserApp *app) {
    V.app = app;
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    V.status_line = gtk_label_new(""); gtk_label_set_xalign(GTK_LABEL(V.status_line), 0);
    gtk_label_set_line_wrap(GTK_LABEL(V.status_line), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(V.status_line), 50);
    gtk_box_pack_start(GTK_BOX(content), V.status_line, FALSE, FALSE, 0);

    V.list = gtk_list_box_new();
    g_signal_connect(V.list, "row-selected", G_CALLBACK(on_vui_row_sel), NULL);
    GtkWidget *lsw = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(lsw, -1, 120);
    gtk_container_add(GTK_CONTAINER(lsw), V.list);
    gtk_box_pack_start(GTK_BOX(content), lsw, FALSE, FALSE, 0);
    GtkWidget *empty = gtk_label_new("No downloads yet.\nPer site: Site settings → Downloads.");
    gtk_list_box_set_placeholder(GTK_LIST_BOX(V.list), empty); gtk_widget_show(empty);

    V.summary = gtk_label_new(""); gtk_label_set_xalign(GTK_LABEL(V.summary), 0); gtk_label_set_line_wrap(GTK_LABEL(V.summary), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(V.summary), 50); gtk_label_set_selectable(GTK_LABEL(V.summary), TRUE);
    gtk_box_pack_start(GTK_BOX(content), V.summary, FALSE, FALSE, 0);

    V.findings = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(V.findings), FALSE); gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(V.findings), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(V.findings), FALSE);
    GtkTextBuffer *fb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(V.findings));
    V.t_danger = gtk_text_buffer_create_tag(fb, "danger", "foreground", "#f85149", "weight", PANGO_WEIGHT_BOLD, NULL);
    V.t_warn = gtk_text_buffer_create_tag(fb, "warn", "foreground", "#e3a008", NULL);
    V.t_info = gtk_text_buffer_create_tag(fb, "info", "foreground", "#8b949e", NULL);
    V.t_head = NULL;
    GtkWidget *fsw = gtk_scrolled_window_new(NULL, NULL); gtk_widget_set_size_request(fsw, -1, 130);
    gtk_container_add(GTK_CONTAINER(fsw), V.findings);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Findings", fsw, TRUE), FALSE, FALSE, 0);

    V.ack = vui_wrapchk("I understand this file may be dangerous; allow copying it out");
    gtk_box_pack_start(GTK_BOX(content), V.ack, FALSE, FALSE, 0);
    g_signal_connect(V.ack, "toggled", G_CALLBACK(on_vui_ack), NULL);
    gtk_widget_set_no_show_all(V.ack, TRUE);

    GtkWidget *row = gtk_flow_box_new(); gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(row), GTK_SELECTION_NONE); gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(row), 3);
    V.b_allow = vui_btn("Allow this site & retry", G_CALLBACK(on_vui_allow), "Turn Downloads on (sealed vault) for this site and download again");
    V.b_export = vui_btn("Copy out…", G_CALLBACK(on_vui_export), "Save the file out of the vault (never executable)");
    V.b_report = vui_btn("Save report…", G_CALLBACK(on_vui_report), "Save the text report");
    V.b_rerun = vui_btn("Re-inspect", G_CALLBACK(on_vui_rerun), "Run all checks and Ghidra again from the sealed file");
    V.b_cancel = vui_btn("Cancel", G_CALLBACK(on_vui_cancel), "Stop the download / analysis");
    V.b_delete = vui_btn("Delete", G_CALLBACK(on_vui_delete), "Destroy the vault (click twice)");
    GtkWidget *bs[] = { V.b_allow, V.b_export, V.b_report, V.b_rerun, V.b_cancel, V.b_delete };
    for (guint i = 0; i < G_N_ELEMENTS(bs); i++) gtk_container_add(GTK_CONTAINER(row), bs[i]);
    gtk_box_pack_start(GTK_BOX(content), row, FALSE, FALSE, 0);
    gtk_widget_set_no_show_all(V.b_allow, TRUE);

    V.console = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(V.console), FALSE); gtk_text_view_set_monospace(GTK_TEXT_VIEW(V.console), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(V.console), GTK_WRAP_WORD_CHAR);
    GtkWidget *csw = gtk_scrolled_window_new(NULL, NULL); gtk_widget_set_size_request(csw, -1, 200);
    gtk_container_add(GTK_CONTAINER(csw), V.console);
    V.entry = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(V.entry), "type a command; 'help' lists them");
    g_signal_connect(V.entry, "activate", G_CALLBACK(on_vui_entry), NULL);
    GtkWidget *cbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_box_pack_start(GTK_BOX(cbox), csw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(cbox), V.entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Ghidra console (live)", cbox, TRUE), FALSE, FALSE, 0);

    /* settings */
    GtkWidget *g = gtk_grid_new(); gtk_grid_set_row_spacing(GTK_GRID(g), 4); gtk_grid_set_column_spacing(GTK_GRID(g), 6);
    V.s_ghidra = gtk_entry_new(); V.s_java = gtk_entry_new(); gtk_widget_set_hexpand(V.s_ghidra, TRUE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(V.s_ghidra), "folder containing support/analyzeHeadless");
    gtk_entry_set_placeholder_text(GTK_ENTRY(V.s_java), "optional: JDK folder (only if java is not on PATH)");
    V.s_sandbox = vui_wrapchk("Require the bubblewrap sandbox (refuse to run Ghidra without it)");
    V.s_key = vui_wrapchk("Remember the vault key (0600 file) so vaults open after a restart");
    V.s_all = vui_wrapchk("Also run Ghidra on non-executables (raw x86-64 pass)");
    V.s_size = gtk_spin_button_new_with_range(1, 20000, 16); V.s_time = gtk_spin_button_new_with_range(30, 7200, 30);
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("Ghidra"), 0, 0, 1, 1); gtk_grid_attach(GTK_GRID(g), V.s_ghidra, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("Java"), 0, 1, 1, 1); gtk_grid_attach(GTK_GRID(g), V.s_java, 1, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("Size cap (MB)"), 0, 2, 1, 1); gtk_grid_attach(GTK_GRID(g), V.s_size, 1, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(g), gtk_label_new("Ghidra limit (s)"), 0, 3, 1, 1); gtk_grid_attach(GTK_GRID(g), V.s_time, 1, 3, 1, 1);
    gtk_grid_attach(GTK_GRID(g), V.s_sandbox, 0, 4, 2, 1); gtk_grid_attach(GTK_GRID(g), V.s_key, 0, 5, 2, 1); gtk_grid_attach(GTK_GRID(g), V.s_all, 0, 6, 2, 1);
    GtkWidget *sv = gtk_button_new_with_label("Save & check"); g_signal_connect(sv, "clicked", G_CALLBACK(on_vui_settings_save), NULL);
    gtk_grid_attach(GTK_GRID(g), sv, 0, 7, 2, 1);
    V.s_status = gtk_label_new(""); gtk_label_set_xalign(GTK_LABEL(V.s_status), 0); gtk_label_set_line_wrap(GTK_LABEL(V.s_status), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(V.s_status), 50);
    gtk_grid_attach(GTK_GRID(g), V.s_status, 0, 8, 2, 1);
    for (GList *l = gtk_container_get_children(GTK_CONTAINER(g)); l; l = l->next) if (GTK_IS_LABEL(l->data)) gtk_label_set_xalign(GTK_LABEL(l->data), 0);
    gtk_box_pack_start(GTK_BOX(content), expander_panel("Vault settings", g, FALSE), FALSE, FALSE, 0);

    vui_settings_to_ui(); vui_status_refresh(); vui_show_detail(NULL);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(sw), FALSE);
    gtk_container_set_border_width(GTK_CONTAINER(content), 6);
    gtk_container_add(GTK_CONTAINER(sw), content);
    return sw;
}

static GtkWidget *vault_status_button(BrowserApp *app) {
    V.btn_status = gtk_button_new_with_label("Downloads");
    gtk_widget_set_tooltip_text(V.btn_status, "Downloads: vault, inspection and verdicts (Ctrl+Shift+D)");
    g_signal_connect(V.btn_status, "clicked", G_CALLBACK(on_vui_status_btn), app);
    return V.btn_status;
}

static void vault_init(BrowserApp *app) {
    V.app = app;
    V.cfg = av_config_new();
    char *p = vui_cfg_path(); av_config_load(V.cfg, p);
    if (!g_file_test(p, G_FILE_TEST_EXISTS)) av_config_save(V.cfg, p);
    g_free(p);
    V.jobs = g_ptr_array_new();
    /* install the Ghidra report script next to our data (embedded copy, rewritten at every start) */
    char *dir = g_build_filename(g_get_user_data_dir(), "acds_browser", "scripts", NULL);
    mkdir_p(dir);
    char *f = g_build_filename(dir, "AcdsReport.java", NULL);
    g_file_set_contents(f, ACDS_REPORT_JAVA, -1, NULL);
    g_free(f); g_free(dir);
    g_mkdir_with_parents(V.cfg->vault_dir, 0700);
    av_cleanup_stale(6 * 3600);
}

static void vault_shutdown(void) {
    if (!V.jobs) return;
    for (guint i = 0; i < V.jobs->len; i++) { AvJob *j = V.jobs->pdata[i]; if (!vui_final(j)) av_job_cancel(j); }
    g_usleep(300000);
    av_ram_cleanup();      /* RAM vaults and any staging left behind are overwritten and removed */
}
