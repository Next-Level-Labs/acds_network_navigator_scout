/* acds_login_ui.inc - login vault UI, form fill and "save this login?" offers.  Included by the browser source.
 *
 * Rules this file enforces:
 *   - credentials leave the vault only through login_fill_tab(), and only for a page that cred_match() accepts
 *     (exact host or real subdomain, https, or http on localhost);
 *   - the fill script runs in the browser's private JS world and re-checks location.hostname itself;
 *   - nothing here ever writes a password to the audit log, a label or a file other than the encrypted vault. */

#define LOGIN_OFFER_TTL_S 300

static struct {
    BrowserApp *app;
    CredStore *store;
    GtkWidget *stack, *page_root;
    GtkWidget *n_pass1, *n_pass2, *n_strength, *n_btn, *u_pass, *u_btn, *u_msg;
    GtkWidget *site_list, *site_hint, *all_list, *search;
    GtkWidget *f_site, *f_label, *f_user, *f_pass, *f_url, *f_notes, *f_noauto, *f_show, *f_strength, *b_save, *b_del;
    GtkWidget *s_auto, *c_old, *c_new1, *c_new2, *status;
    char *edit_id;
    gboolean del_armed, updating;
    int auto_min;
    guint idle_timer, clip_timer, del_timer, offer_timer;
    char *clip_val;
    struct { char *host, *url, *user, *pass, *existing; gboolean active, want_save; } offer;
} L;

static void lw_wipe(char *s) { if (s) OPENSSL_cleanse(s, strlen(s)); }

static void login_status(const char *fmt, ...) G_GNUC_PRINTF(1, 2);
static void login_status(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char *m = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    if (L.status) gtk_label_set_text(GTK_LABEL(L.status), m);
    g_free(m);
}

static char *login_path(void) { return g_build_filename(g_get_user_data_dir(), "acds_browser", "logins.acdsl", NULL); }
static char *login_conf_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "login.conf", NULL); }

static void login_conf_load(void) {
    L.auto_min = 15;
    GKeyFile *kf = g_key_file_new(); char *p = login_conf_path();
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL) && g_key_file_has_key(kf, "login", "auto_lock_min", NULL))
        L.auto_min = CLAMP(g_key_file_get_integer(kf, "login", "auto_lock_min", NULL), 0, 600);
    g_key_file_free(kf); g_free(p);
}
static void login_conf_save(void) {
    GKeyFile *kf = g_key_file_new(); char *p = login_conf_path(), *d = g_path_get_dirname(p);
    g_key_file_set_integer(kf, "login", "auto_lock_min", L.auto_min);
    mkdir_p(d);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(d); g_free(p); g_key_file_free(kf);
}

/* ---- small helpers ---- */
static char *js_quote(const char *s) {
    GString *o = g_string_new("\"");
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"') g_string_append(o, "\\\"");
        else if (*p == '\\') g_string_append(o, "\\\\");
        else if (*p == '\n') g_string_append(o, "\\n");
        else if (*p == '\r') g_string_append(o, "\\r");
        else if (*p == '<') g_string_append(o, "\\x3c");
        else if (*p < 0x20) g_string_append_printf(o, "\\u%04x", *p);
        else if (p[0] == 0xE2 && p[1] == 0x80 && (p[2] == 0xA8 || p[2] == 0xA9)) { g_string_append(o, p[2] == 0xA8 ? "\\u2028" : "\\u2029"); p += 2; }
        else g_string_append_c(o, (char)*p);
    }
    g_string_append_c(o, '"');
    return g_string_free(o, FALSE);
}

static char *login_site_from_input(const char *in) {
    char *s = g_ascii_strdown(g_strstrip(g_strdup(in ? in : "")), -1);
    if (strstr(s, "://")) { char *h = host_of_url(s); g_free(s); s = h ? h : g_strdup(""); }
    else { char *slash = strpbrk(s, "/?#"); if (slash) *slash = 0; }
    if (g_str_has_prefix(s, "*.")) memmove(s, s + 2, strlen(s) - 1);
    g_strstrip(s);
    if (strchr(s, ' ')) *s = 0;
    return s;
}

static gboolean login_is_secure_url(const char *uri, const char *host) {
    if (uri && g_str_has_prefix(uri, "https://")) return TRUE;
    return uri && g_str_has_prefix(uri, "http://") && host && (!strcmp(host, "localhost") || !strcmp(host, "127.0.0.1") || !strcmp(host, "::1"));
}

static GPtrArray *login_matches(BrowserTab *t, gboolean *blocked) {
    if (blocked) *blocked = FALSE;
    if (!t || !L.store || !cred_unlocked(L.store)) return NULL;
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    return uri ? cred_match(L.store, uri, blocked) : NULL;
}

/* ---- fill ---- */
typedef void (*LoginFillDone)(gboolean ok, const char *msg, gpointer ud);
typedef struct { TabGuard *g; char *id; LoginFillDone done; gpointer ud; } FillJob;

static void on_fill_result(GObject *src, GAsyncResult *res, gpointer d) {
    FillJob *j = d;
    GError *err = NULL;
    JSCValue *v = webkit_web_view_evaluate_javascript_finish(WEBKIT_WEB_VIEW(src), res, &err);
    gboolean ok = FALSE; char *msg = NULL;
    if (v && jsc_value_is_string(v)) {
        char *js = jsc_value_to_string(v);
        JsonParser *jp = json_parser_new();
        if (json_parser_load_from_data(jp, js, -1, NULL)) {
            JsonObject *o = json_node_get_object(json_parser_get_root(jp));
            if (o && json_object_get_boolean_member_with_default(o, "ok", FALSE)) {
                ok = TRUE;
                JsonArray *a = json_object_get_array_member(o, "filled");
                GString *w = g_string_new(NULL);
                for (guint i = 0; a && i < json_array_get_length(a); i++) g_string_append_printf(w, "%s%s", i ? " and " : "", json_array_get_string_element(a, i));
                msg = g_strdup_printf("filled %s%s%s", w->str, json_object_get_boolean_member_with_default(o, "step_only", FALSE) ? " (first step of a login: fill again on the next step)" : "",
                                      json_object_get_boolean_member_with_default(o, "submitted", FALSE) ? ", form submitted" : "");
                g_string_free(w, TRUE);
            } else msg = g_strdup(o && json_object_has_member(o, "err") ? json_object_get_string_member(o, "err") : "the page did not accept the fill");
        } else msg = g_strdup("unexpected answer from the page");
        g_object_unref(jp); g_free(js);
    } else msg = g_strdup(err ? err->message : "the page script did not answer (page still loading?)");
    if (v) g_object_unref(v);
    g_clear_error(&err);
    if (ok && L.store && j->id) cred_mark_used(L.store, j->id);
    if (j->done) j->done(ok, msg, j->ud);
    g_free(msg); g_free(j->id); g_free(j);
}

static void login_fill_tab(BrowserTab *t, CredEntry *c, gboolean submit, LoginFillDone done, gpointer ud) {
    gboolean blocked = FALSE;
    GPtrArray *m = login_matches(t, &blocked);
    gboolean ok = FALSE;
    for (guint i = 0; m && i < m->len; i++) if (m->pdata[i] == c) ok = TRUE;
    if (m) g_ptr_array_free(m, TRUE);
    if (!ok) { if (done) done(FALSE, blocked ? "refused: this page is not https, so the saved login is not released" : "refused: the saved login does not belong to this page's site", ud); return; }
    char *host = tab_host(t);
    char *hl = g_ascii_strdown(host ? host : "", -1);
    char *qh = js_quote(hl), *qu = js_quote(c->username), *qp = js_quote(c->password);
    char *script = g_strdup_printf("(function(){try{return JSON.stringify(window.__acds?window.__acds.fill(%s,%s,%s,%s):{ok:false,err:'page helper not ready'});}catch(e){return JSON.stringify({ok:false,err:String(e)});}})()",
                                   qh, qu, qp, submit ? "true" : "false");
    FillJob *j = g_new0(FillJob, 1); j->g = t->guard; j->id = g_strdup(c->id); j->done = done; j->ud = ud;
    webkit_web_view_evaluate_javascript(WEBKIT_WEB_VIEW(t->web_view), script, -1, "acds", NULL, NULL, on_fill_result, j);
    lw_wipe(script); lw_wipe(qp); lw_wipe(qu);
    g_free(script); g_free(qp); g_free(qu); g_free(qh); g_free(hl); g_free(host);
    cred_touch(L.store);
}

/* ---- state / toolbar button ---- */
static void login_site_list_refresh(void);
static void login_all_list_refresh(void);

static void login_state_refresh(void) {
    if (!L.stack) return;
    const char *pg = !L.store || !cred_exists(L.store) ? "none" : cred_unlocked(L.store) ? "open" : "locked";
    gtk_stack_set_visible_child_name(GTK_STACK(L.stack), pg);
    login_tab_changed(L.app);
}

static void login_tab_changed(BrowserApp *app) {
    if (!app || !app->btn_key || !L.store) return;
    char *lab;
    if (!cred_exists(L.store)) lab = g_strdup("Keys");
    else if (!cred_unlocked(L.store)) lab = g_strdup("Keys (locked)");
    else {
        BrowserTab *t = current_tab(app);
        GPtrArray *m = login_matches(t, NULL);
        guint n = m ? m->len : 0;
        if (m) g_ptr_array_free(m, TRUE);
        lab = n ? g_strdup_printf("Keys (%u)", n) : g_strdup("Keys");
        if (gtk_stack_get_visible_child_name(GTK_STACK(L.stack)) && !strcmp(gtk_stack_get_visible_child_name(GTK_STACK(L.stack)), "open")) login_site_list_refresh();
    }
    gtk_button_set_label(GTK_BUTTON(app->btn_key), lab);
    g_free(lab);
}

static void login_page_shown(void) {
    if (!L.store) return;
    login_state_refresh();
    if (cred_unlocked(L.store)) { login_site_list_refresh(); login_all_list_refresh(); cred_touch(L.store); }
    else if (cred_exists(L.store)) gtk_widget_grab_focus(L.u_pass);
    else gtk_widget_grab_focus(L.n_pass1);
}

/* ---- clipboard ---- */
static gboolean clip_clear_cb(gpointer d) {
    L.clip_timer = 0;
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    char *cur = gtk_clipboard_wait_for_text(cb);
    if (cur && L.clip_val && !strcmp(cur, L.clip_val)) { gtk_clipboard_set_text(cb, "", -1); gtk_clipboard_clear(cb); }
    lw_wipe(cur); g_free(cur);
    lw_wipe(L.clip_val); g_clear_pointer(&L.clip_val, g_free);
    return G_SOURCE_REMOVE;
}
static void login_copy_secret(const char *v, const char *what) {
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, v, -1);
    if (L.clip_timer) g_source_remove(L.clip_timer);
    lw_wipe(L.clip_val); g_free(L.clip_val);
    L.clip_val = g_strdup(v);
    L.clip_timer = g_timeout_add_seconds(20, clip_clear_cb, NULL);
    login_status("%s copied. The clipboard is cleared in 20 seconds.", what);
}

/* ---- lock / idle ---- */
static void login_editor_clear(void) {
    L.updating = TRUE;
    gtk_entry_set_text(GTK_ENTRY(L.f_site), ""); gtk_entry_set_text(GTK_ENTRY(L.f_label), "");
    gtk_entry_set_text(GTK_ENTRY(L.f_user), ""); gtk_entry_set_text(GTK_ENTRY(L.f_pass), "");
    gtk_entry_set_text(GTK_ENTRY(L.f_url), "");
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(L.f_notes)), "", -1);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(L.f_noauto), FALSE);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(L.f_show), FALSE);
    gtk_entry_set_visibility(GTK_ENTRY(L.f_pass), FALSE);
    gtk_label_set_text(GTK_LABEL(L.f_strength), "");
    L.updating = FALSE;
    g_clear_pointer(&L.edit_id, g_free);
    L.del_armed = FALSE; gtk_button_set_label(GTK_BUTTON(L.b_del), "Delete");
}

static void login_do_lock(const char *why) {
    if (!L.store || !cred_unlocked(L.store)) return;
    cred_lock(L.store);
    login_editor_clear();
    if (L.clip_timer) { g_source_remove(L.clip_timer); clip_clear_cb(NULL); }
    login_state_refresh();
    login_status("Vault locked%s%s.", why ? " (" : "", why ? why : "");
    if (why) { char *m = g_strdup_printf("Login vault locked (%s)", why); append_security_log(L.app, "LOGIN VAULT", m, 0); g_free(m); }
}

static gboolean login_idle_tick(gpointer d) {
    if (L.store && cred_unlocked(L.store) && L.auto_min > 0 && cred_idle_expired(L.store, L.auto_min * 60)) login_do_lock("idle timeout");
    if (L.offer.active && g_get_monotonic_time() / 1000000 > 0) { /* expiry handled by its own timer */ }
    return G_SOURCE_CONTINUE;
}

/* ---- offers ("save this login?") ---- */
static void offer_wipe(void) {
    lw_wipe(L.offer.pass); lw_wipe(L.offer.user);
    g_clear_pointer(&L.offer.host, g_free); g_clear_pointer(&L.offer.url, g_free);
    g_clear_pointer(&L.offer.user, g_free); g_clear_pointer(&L.offer.pass, g_free); g_clear_pointer(&L.offer.existing, g_free);
    L.offer.active = FALSE; L.offer.want_save = FALSE;
    if (L.offer_timer) { g_source_remove(L.offer_timer); L.offer_timer = 0; }
    if (L.app && L.app->offer_rev) gtk_revealer_set_reveal_child(GTK_REVEALER(L.app->offer_rev), FALSE);
}
static gboolean offer_expire(gpointer d) { L.offer_timer = 0; offer_wipe(); return G_SOURCE_REMOVE; }

static void login_refresh_all_lists(void) { login_site_list_refresh(); login_all_list_refresh(); login_tab_changed(L.app); }

static void offer_execute(void) {
    if (!L.offer.active || !L.store || !cred_unlocked(L.store)) return;
    GError *err = NULL; gboolean ok;
    if (!L.offer.existing) {        /* the vault may have been locked when the offer was made: look again now */
        GPtrArray *all = cred_list(L.store);
        for (guint i = 0; all && i < all->len; i++) {
            CredEntry *e = all->pdata[i];
            if (!g_ascii_strcasecmp(e->site, L.offer.host) && !g_ascii_strcasecmp(e->username, L.offer.user)) {
                if (!strcmp(e->password, L.offer.pass)) { login_status("That login is already saved."); offer_wipe(); return; }
                L.offer.existing = g_strdup(e->id);
                break;
            }
        }
    }
    if (L.offer.existing) {
        CredEntry *e = cred_find(L.store, L.offer.existing);
        ok = e && cred_update(L.store, e->id, e->site, e->label, e->username, L.offer.pass, e->login_url, e->notes, e->no_autofill, &err);
        if (ok) login_status("Updated the saved password for %s.", L.offer.host);
    } else {
        char *url = g_strdup(L.offer.url ? L.offer.url : "");
        char *cut = strpbrk(url, "?#"); if (cut) *cut = 0;
        ok = cred_add(L.store, L.offer.host, "", L.offer.user, L.offer.pass, url, "", &err) != NULL;
        g_free(url);
        if (ok) login_status("Saved the login for %s.", L.offer.host);
    }
    if (!ok) login_status("Could not save: %s", err ? err->message : "unknown error");
    else append_security_log(L.app, "LOGIN VAULT", L.offer.existing ? "password updated from a sign-in" : "login saved from a sign-in", 0);
    g_clear_error(&err);
    offer_wipe();
    login_refresh_all_lists();
}

static void offer_show(void) {
    char *m;
    if (L.offer.existing) m = g_strdup_printf("Update the saved password for %s%s%s?", L.offer.host, *L.offer.user ? " as " : "", L.offer.user);
    else m = g_strdup_printf("Save this login for %s%s%s?", L.offer.host, *L.offer.user ? " as " : "", L.offer.user);
    gtk_label_set_text(GTK_LABEL(L.app->offer_lbl), m); g_free(m);
    gboolean unl = L.store && cred_unlocked(L.store);
    gtk_button_set_label(GTK_BUTTON(L.app->offer_save), unl ? (L.offer.existing ? "Update" : "Save") : "Unlock & save");
    gtk_revealer_set_reveal_child(GTK_REVEALER(L.app->offer_rev), TRUE);
    if (L.offer_timer) g_source_remove(L.offer_timer);
    L.offer_timer = g_timeout_add_seconds(LOGIN_OFFER_TTL_S, offer_expire, NULL);
}

static void on_offer_save(GtkButton *b, gpointer d) {
    if (!L.offer.active) return;
    if (!L.store || !cred_unlocked(L.store)) {
        L.offer.want_save = TRUE;
        gtk_revealer_set_reveal_child(GTK_REVEALER(L.app->offer_rev), FALSE);
        show_right_page(L.app, "keys");
        login_page_shown();
        login_status(cred_exists(L.store) ? "Unlock the vault to save the login for %s." : "Create the vault to save the login for %s.", L.offer.host);
        return;
    }
    offer_execute();
}
static void on_offer_dismiss(GtkButton *b, gpointer d) { offer_wipe(); }
static void on_offer_never(GtkButton *b, gpointer d) {
    if (L.offer.active && L.offer.host) {
        char *reg = registrable(L.offer.host);
        SitePolicy *p = g_hash_table_lookup(L.app->policies, reg);
        if (!p) {
            SitePolicy *def = policy_lookup(L.app, L.offer.host);
            p = policy_new(reg);
            if (def && !def->builtin) { p->ai = def->ai; }
            p->rev = ++L.app->policy_rev;
            g_hash_table_replace(L.app->policies, p->host, p);
        }
        p->login = 2; p->rev = ++L.app->policy_rev;
        policies_save(L.app); site_saved_refresh(L.app);
        char *m = g_strdup_printf("Login vault is off for %s (change it in the Site tab)", reg);
        append_security_log(L.app, "LOGIN VAULT", m, 0); g_free(m); g_free(reg);
    }
    offer_wipe();
}

static GtkWidget *build_offer_bar(BrowserApp *app) {
    L.app = app;
    app->offer_rev = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(app->offer_rev), GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(bar), "navbar");
    app->offer_lbl = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->offer_lbl), 0);
    gtk_label_set_ellipsize(GTK_LABEL(app->offer_lbl), PANGO_ELLIPSIZE_END);
    app->offer_save = gtk_button_new_with_label("Save");
    app->offer_dismiss = gtk_button_new_with_label("Not now");
    app->offer_never = gtk_button_new_with_label("Never for this site");
    g_signal_connect(app->offer_save, "clicked", G_CALLBACK(on_offer_save), NULL);
    g_signal_connect(app->offer_dismiss, "clicked", G_CALLBACK(on_offer_dismiss), NULL);
    g_signal_connect(app->offer_never, "clicked", G_CALLBACK(on_offer_never), NULL);
    gtk_box_pack_start(GTK_BOX(bar), app->offer_lbl, TRUE, TRUE, 4);
    gtk_box_pack_end(GTK_BOX(bar), app->offer_never, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), app->offer_dismiss, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), app->offer_save, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(app->offer_rev), bar);
    gtk_widget_show_all(app->offer_rev);
    return app->offer_rev;
}

/* ---- messages from login.js ---- */
static void login_maybe_autofill(BrowserTab *t);

static void login_on_message(BrowserTab *t, const char *json) {
    if (!t->nonce || !json) return;
    JsonParser *jp = json_parser_new();
    if (!json_parser_load_from_data(jp, json, -1, NULL)) { g_object_unref(jp); return; }
    JsonNode *rn = json_parser_get_root(jp);
    JsonObject *o = rn && JSON_NODE_HOLDS_OBJECT(rn) ? json_node_get_object(rn) : NULL;
    if (!o || g_strcmp0(json_object_get_string_member_with_default(o, "n", ""), t->nonce)) { g_object_unref(jp); return; }
    char *th = tab_host(t);
    char *tl = g_ascii_strdown(th ? th : "", -1);
    const char *mh = json_object_get_string_member_with_default(o, "h", "");
    gboolean same = !g_ascii_strcasecmp(mh, tl) && *tl;
    const char *type = json_object_get_string_member_with_default(o, "t", "");
    if (same && !strcmp(type, "forms")) {
        t->login_forms = (int)json_object_get_int_member_with_default(o, "pw", 0);
        if (current_tab(t->app) == t) login_tab_changed(t->app);
        login_maybe_autofill(t);
    } else if (same && !strcmp(type, "submit")) {
        const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
        const char *u = json_object_get_string_member_with_default(o, "u", "");
        const char *p = json_object_get_string_member_with_default(o, "p", "");
        SitePolicy *pol = policy_lookup(t->app, tl);
        if (*p && pol->login != 2 && L.store) {
            if (!login_is_secure_url(uri, tl)) append_security_log(t->app, "LOGIN VAULT", "not offering to save: the page is not https", 0);
            else {
                gboolean skip = FALSE; char *existing = NULL;
                if (cred_unlocked(L.store)) {
                    GPtrArray *all = cred_list(L.store);
                    for (guint i = 0; all && i < all->len; i++) {
                        CredEntry *e = all->pdata[i];
                        if (!g_ascii_strcasecmp(e->site, tl) && !g_ascii_strcasecmp(e->username, u)) {
                            if (!strcmp(e->password, p)) skip = TRUE; else existing = g_strdup(e->id);
                            break;
                        }
                    }
                }
                if (!skip) {
                    offer_wipe();
                    L.offer.active = TRUE; L.offer.host = g_strdup(tl); L.offer.url = g_strdup(uri ? uri : "");
                    L.offer.user = g_strdup(u); L.offer.pass = g_strdup(p); L.offer.existing = existing;
                    offer_show();
                } else g_free(existing);
            }
        }
    }
    g_free(th); g_free(tl);
    g_object_unref(jp);
}

typedef struct { TabGuard *g; char *host; } AutoJob;
static void on_autofill_done(gboolean ok, const char *msg, gpointer ud) {
    AutoJob *a = ud;
    char *m = g_strdup_printf("autofill on %s: %s", a->host, msg);
    append_security_log(L.app, "LOGIN VAULT", m, 0);
    g_free(m); g_free(a->host); g_free(a);
}
static void login_maybe_autofill(BrowserTab *t) {
    if (!L.store || !cred_unlocked(L.store) || t->login_forms <= 0) return;
    char *host = tab_host(t);
    SitePolicy *pol = policy_lookup(t->app, host);
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
    if (pol->login == 1 && uri && g_strcmp0(uri, t->autofilled_uri)) {
        GPtrArray *m = login_matches(t, NULL);
        CredEntry *pick = NULL; guint usable = 0;
        for (guint i = 0; m && i < m->len; i++) { CredEntry *e = m->pdata[i]; if (!e->no_autofill) { pick = e; usable++; } }
        if (m && usable == 1) {
            g_free(t->autofilled_uri); t->autofilled_uri = g_strdup(uri);
            AutoJob *a = g_new0(AutoJob, 1); a->g = t->guard; a->host = g_strdup(host);
            login_fill_tab(t, pick, FALSE, on_autofill_done, a);
        }
        if (m) g_ptr_array_free(m, TRUE);
    }
    g_free(host);
}

/* ---- toolbar key button ---- */
static void on_key_filled(gboolean ok, const char *msg, gpointer ud) {
    char *m = g_strdup_printf("Login vault: %s", msg);
    gtk_label_set_text(GTK_LABEL(L.app->status_label), m);
    login_status("%s", msg);
    g_free(m);
}
static void on_key_button(GtkWidget *b, gpointer d) {
    BrowserApp *app = d;
    if (!L.store || !cred_exists(L.store) || !cred_unlocked(L.store)) { show_right_page(app, "keys"); login_page_shown(); return; }
    BrowserTab *t = current_tab(app);
    GPtrArray *m = login_matches(t, NULL);
    if (m && m->len == 1 && t->login_forms > 0) { login_fill_tab(t, m->pdata[0], FALSE, on_key_filled, NULL); }
    else { show_right_page(app, "keys"); login_page_shown(); }
    if (m) g_ptr_array_free(m, TRUE);
}

/* ---- page: create / unlock ---- */
static void on_new_pass_changed(GtkEditable *e, gpointer d) {
    const char *p = gtk_entry_get_text(GTK_ENTRY(L.n_pass1));
    char *m = g_strdup_printf("Strength: %s (%d characters)", *p ? cred_strength(p) : "-", (int)g_utf8_strlen(p, -1));
    gtk_label_set_text(GTK_LABEL(L.n_strength), m); g_free(m);
}
static void clear_entry(GtkWidget *e) { gtk_entry_set_text(GTK_ENTRY(e), ""); }

static void login_after_unlock(void) {
    login_state_refresh(); login_refresh_all_lists();
    BrowserTab *t = current_tab(L.app);
    if (t) login_maybe_autofill(t);
    if (L.offer.active && L.offer.want_save) offer_execute();
}

static void on_create_vault(GtkButton *b, gpointer d) {
    const char *p1 = gtk_entry_get_text(GTK_ENTRY(L.n_pass1)), *p2 = gtk_entry_get_text(GTK_ENTRY(L.n_pass2));
    if (strcmp(p1, p2)) { login_status("The two passphrases are different."); return; }
    GError *err = NULL;
    if (!cred_create(L.store, p1, &err)) { login_status("%s", err->message); g_error_free(err); return; }
    clear_entry(L.n_pass1); clear_entry(L.n_pass2);
    append_security_log(L.app, "LOGIN VAULT", "vault created (AES-256-GCM, key derived with scrypt from your passphrase)", 0);
    login_status("Vault created and unlocked.");
    login_after_unlock();
}
static void on_unlock_vault(GtkWidget *w, gpointer d) {
    const char *p = gtk_entry_get_text(GTK_ENTRY(L.u_pass));
    GError *err = NULL;
    if (!cred_unlock(L.store, p, &err)) {
        gtk_label_set_text(GTK_LABEL(L.u_msg), err->message);
        g_error_free(err); clear_entry(L.u_pass);
        return;
    }
    clear_entry(L.u_pass);
    gtk_label_set_text(GTK_LABEL(L.u_msg), "");
    append_security_log(L.app, "LOGIN VAULT", "vault unlocked", 0);
    login_status("Vault unlocked.");
    login_after_unlock();
}
static void on_lock_clicked(GtkButton *b, gpointer d) { login_do_lock(NULL); }

/* ---- lists ---- */
static void list_clear(GtkWidget *lb) {
    GList *c = gtk_container_get_children(GTK_CONTAINER(lb));
    for (GList *i = c; i; i = i->next) gtk_widget_destroy(i->data);
    g_list_free(c);
}

static CredEntry *login_entry_of_widget(GtkWidget *w) {
    const char *id = g_object_get_data(G_OBJECT(w), "cid");
    return id && L.store ? cred_find(L.store, id) : NULL;
}

static void on_site_fill_done(gboolean ok, const char *msg, gpointer ud) { login_status("%s%s", ok ? "" : "Not filled: ", msg); on_key_filled(ok, msg, NULL); }
static void on_site_fill(GtkButton *b, gpointer d) {
    CredEntry *e = login_entry_of_widget(GTK_WIDGET(b)); BrowserTab *t = current_tab(L.app);
    if (e && t) login_fill_tab(t, e, GPOINTER_TO_INT(d), on_site_fill_done, NULL);
}

static char *login_row_text(const CredEntry *e) {
    const char *lab = (*e->label && g_ascii_strcasecmp(e->label, e->site)) ? e->label : "";
    return g_strdup_printf("%s%s%s%s%s", e->site, *lab ? "  \xE2\x80\x94  " : "", lab,
                           *e->username ? (*lab ? "  " : "  \xE2\x80\x94  ") : "", e->username);
}

static void login_site_list_refresh(void) {
    if (!L.site_list) return;
    list_clear(L.site_list);
    BrowserTab *t = current_tab(L.app);
    gboolean blocked = FALSE;
    GPtrArray *m = login_matches(t, &blocked);
    if (!m || !m->len) {
        gtk_label_set_text(GTK_LABEL(L.site_hint), blocked ? "This page is not https, so no saved login is offered here." :
                           "No saved login for this page. Sign in once and the browser will offer to save it, or add one below.");
        if (m) g_ptr_array_free(m, TRUE);
        return;
    }
    char *h = g_strdup_printf("%u saved login%s for this page%s", m->len, m->len == 1 ? "" : "s", t && t->login_forms ? "" : " (no login form detected yet)");
    gtk_label_set_text(GTK_LABEL(L.site_hint), h); g_free(h);
    for (guint i = 0; i < m->len; i++) {
        CredEntry *e = m->pdata[i];
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4), *lb = gtk_label_new(NULL);
        char *tx = login_row_text(e);
        gtk_label_set_text(GTK_LABEL(lb), tx); g_free(tx);
        gtk_label_set_xalign(GTK_LABEL(lb), 0); gtk_label_set_ellipsize(GTK_LABEL(lb), PANGO_ELLIPSIZE_END);
        GtkWidget *f1 = gtk_button_new_with_label("Fill"), *f2 = gtk_button_new_with_label("Fill & sign in");
        g_object_set_data_full(G_OBJECT(f1), "cid", g_strdup(e->id), g_free);
        g_object_set_data_full(G_OBJECT(f2), "cid", g_strdup(e->id), g_free);
        g_signal_connect(f1, "clicked", G_CALLBACK(on_site_fill), GINT_TO_POINTER(0));
        g_signal_connect(f2, "clicked", G_CALLBACK(on_site_fill), GINT_TO_POINTER(1));
        gtk_box_pack_start(GTK_BOX(row), lb, TRUE, TRUE, 0);
        gtk_box_pack_end(GTK_BOX(row), f2, FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(row), f1, FALSE, FALSE, 0);
        gtk_list_box_insert(GTK_LIST_BOX(L.site_list), row, -1);
    }
    gtk_widget_show_all(L.site_list);
    g_ptr_array_free(m, TRUE);
}

static gint cred_cmp(gconstpointer a, gconstpointer b) {
    const CredEntry *x = *(CredEntry *const *)a, *y = *(CredEntry *const *)b;
    int c = g_ascii_strcasecmp(x->site, y->site);
    return c ? c : g_ascii_strcasecmp(x->username, y->username);
}

static void login_all_list_refresh(void) {
    if (!L.all_list || !L.store) return;
    list_clear(L.all_list);
    GPtrArray *all = cred_list(L.store);
    if (!all) return;
    GPtrArray *v = g_ptr_array_new();
    const char *flt = gtk_entry_get_text(GTK_ENTRY(L.search));
    char *fl = g_ascii_strdown(flt, -1);
    for (guint i = 0; i < all->len; i++) {
        CredEntry *e = all->pdata[i];
        char *hay = g_ascii_strdown(login_row_text(e), -1);
        if (!*fl || strstr(hay, fl)) g_ptr_array_add(v, e);
        g_free(hay);
    }
    g_free(fl);
    g_ptr_array_sort(v, cred_cmp);
    for (guint i = 0; i < v->len; i++) {
        CredEntry *e = v->pdata[i];
        char *tx = login_row_text(e);
        GtkWidget *lb = gtk_label_new(tx); g_free(tx);
        gtk_label_set_xalign(GTK_LABEL(lb), 0); gtk_label_set_ellipsize(GTK_LABEL(lb), PANGO_ELLIPSIZE_END);
        gtk_widget_set_margin_top(lb, 3); gtk_widget_set_margin_bottom(lb, 3);
        g_object_set_data_full(G_OBJECT(lb), "cid", g_strdup(e->id), g_free);
        gtk_list_box_insert(GTK_LIST_BOX(L.all_list), lb, -1);
    }
    g_ptr_array_free(v, TRUE);
    gtk_widget_show_all(L.all_list);
}

static void on_search_changed(GtkSearchEntry *e, gpointer d) { login_all_list_refresh(); }

static void on_pass_field_changed(GtkEditable *e, gpointer d) {
    if (L.updating) return;
    const char *p = gtk_entry_get_text(GTK_ENTRY(L.f_pass));
    gtk_label_set_text(GTK_LABEL(L.f_strength), *p ? cred_strength(p) : "");
}

static void login_editor_load(CredEntry *e) {
    L.updating = TRUE;
    gtk_entry_set_text(GTK_ENTRY(L.f_site), e->site); gtk_entry_set_text(GTK_ENTRY(L.f_label), e->label);
    gtk_entry_set_text(GTK_ENTRY(L.f_user), e->username); gtk_entry_set_text(GTK_ENTRY(L.f_pass), e->password);
    gtk_entry_set_text(GTK_ENTRY(L.f_url), e->login_url ? e->login_url : "");
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(L.f_notes)), e->notes ? e->notes : "", -1);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(L.f_noauto), e->no_autofill);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(L.f_show), FALSE);
    gtk_entry_set_visibility(GTK_ENTRY(L.f_pass), FALSE);
    gtk_label_set_text(GTK_LABEL(L.f_strength), cred_strength(e->password));
    L.updating = FALSE;
    g_free(L.edit_id); L.edit_id = g_strdup(e->id);
    L.del_armed = FALSE; gtk_button_set_label(GTK_BUTTON(L.b_del), "Delete");
}

static void on_all_row_selected(GtkListBox *lb, GtkListBoxRow *row, gpointer d) {
    if (!row) return;
    CredEntry *e = login_entry_of_widget(gtk_bin_get_child(GTK_BIN(row)));
    if (e) { login_editor_load(e); cred_touch(L.store); }
}

static void on_new_entry(GtkButton *b, gpointer d) {
    login_editor_clear();
    BrowserTab *t = current_tab(L.app);
    char *h = t ? tab_host(t) : NULL;
    if (h && *h && !g_hostname_is_ip_address(h)) gtk_entry_set_text(GTK_ENTRY(L.f_site), h);
    g_free(h);
    gtk_list_box_unselect_all(GTK_LIST_BOX(L.all_list));
    gtk_widget_grab_focus(L.f_user);
}

static void on_show_pass(GtkToggleButton *b, gpointer d) { gtk_entry_set_visibility(GTK_ENTRY(L.f_pass), gtk_toggle_button_get_active(b)); }
static void on_gen_pass(GtkButton *b, gpointer d) {
    char *p = cred_generate(20, TRUE);
    gtk_entry_set_text(GTK_ENTRY(L.f_pass), p);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(L.f_show), TRUE);
    lw_wipe(p); g_free(p);
    login_status("Generated a 20 character password. Press Save to keep it.");
}
static void on_copy_pass(GtkButton *b, gpointer d) { const char *p = gtk_entry_get_text(GTK_ENTRY(L.f_pass)); if (*p) login_copy_secret(p, "Password"); }
static void on_copy_user(GtkButton *b, gpointer d) {
    const char *u = gtk_entry_get_text(GTK_ENTRY(L.f_user));
    if (*u) { gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), u, -1); login_status("Username copied."); }
}
static void on_open_site(GtkButton *b, gpointer d) {
    char *site = login_site_from_input(gtk_entry_get_text(GTK_ENTRY(L.f_site)));
    const char *lu = gtk_entry_get_text(GTK_ENTRY(L.f_url));
    BrowserTab *t = current_tab(L.app);
    if (t && (*lu || *site)) { char *u = *lu ? g_strdup(lu) : g_strdup_printf("https://%s/", site); tab_navigate(t, u); g_free(u); }
    g_free(site);
}

static void on_save_entry(GtkButton *b, gpointer d) {
    if (!L.store || !cred_unlocked(L.store)) { login_status("The vault is locked."); return; }
    char *site = login_site_from_input(gtk_entry_get_text(GTK_ENTRY(L.f_site)));
    const char *label = gtk_entry_get_text(GTK_ENTRY(L.f_label)), *user = gtk_entry_get_text(GTK_ENTRY(L.f_user)),
               *pass = gtk_entry_get_text(GTK_ENTRY(L.f_pass)), *url = gtk_entry_get_text(GTK_ENTRY(L.f_url));
    GtkTextBuffer *nb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(L.f_notes)); GtkTextIter s, e;
    gtk_text_buffer_get_bounds(nb, &s, &e);
    char *notes = gtk_text_buffer_get_text(nb, &s, &e, FALSE);
    gboolean noauto = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(L.f_noauto));
    GError *err = NULL;
    if (!*site) login_status("Enter the site, for example example.com. Subdomains are covered; other sites never are.");
    else if (!*pass) login_status("Enter a password (or press Generate).");
    else {
        gboolean ok; char *saved_id = NULL;
        if (L.edit_id) { ok = cred_update(L.store, L.edit_id, site, label, user, pass, url, notes, noauto, &err); saved_id = g_strdup(L.edit_id); }
        else {
            CredEntry *n = cred_add(L.store, site, label, user, pass, url, notes, &err);
            ok = n != NULL;
            if (n) { saved_id = g_strdup(n->id); if (noauto) cred_update(L.store, saved_id, site, label, user, pass, url, notes, TRUE, NULL); }
        }
        if (ok) {
            login_status("Saved the login for %s.", site);
            login_editor_clear();
            login_refresh_all_lists();
            (void)saved_id;
        } else { login_status("Could not save: %s", err ? err->message : "unknown error"); g_clear_error(&err); }
        g_free(saved_id);
    }
    g_free(site); g_free(notes);
    cred_touch(L.store);
}

static gboolean del_disarm(gpointer d) { L.del_timer = 0; L.del_armed = FALSE; if (L.b_del) gtk_button_set_label(GTK_BUTTON(L.b_del), "Delete"); return G_SOURCE_REMOVE; }
static void on_del_entry(GtkButton *b, gpointer d) {
    if (!L.edit_id) { login_status("Select a login in the list first."); return; }
    if (!L.del_armed) {
        L.del_armed = TRUE; gtk_button_set_label(GTK_BUTTON(L.b_del), "Click again to delete");
        if (L.del_timer) g_source_remove(L.del_timer);
        L.del_timer = g_timeout_add_seconds(4, del_disarm, NULL);
        return;
    }
    GError *err = NULL;
    if (cred_delete(L.store, L.edit_id, &err)) { login_status("Deleted."); login_editor_clear(); login_refresh_all_lists(); }
    else { login_status("Could not delete: %s", err->message); g_error_free(err); }
}

static void on_auto_spin(GtkSpinButton *s, gpointer d) { L.auto_min = gtk_spin_button_get_value_as_int(s); login_conf_save(); }
static void on_change_pass(GtkButton *b, gpointer d) {
    const char *o = gtk_entry_get_text(GTK_ENTRY(L.c_old)), *n1 = gtk_entry_get_text(GTK_ENTRY(L.c_new1)), *n2 = gtk_entry_get_text(GTK_ENTRY(L.c_new2));
    if (strcmp(n1, n2)) { login_status("The new passphrases are different."); return; }
    GError *err = NULL;
    if (cred_change_passphrase(L.store, o, n1, &err)) {
        login_status("Passphrase changed. The vault was re-encrypted.");
        append_security_log(L.app, "LOGIN VAULT", "passphrase changed", 0);
    } else { login_status("%s", err->message); g_error_free(err); }
    clear_entry(L.c_old); clear_entry(L.c_new1); clear_entry(L.c_new2);
}

static GtkWidget *lw_label(const char *t, gboolean dim) {
    GtkWidget *l = gtk_label_new(t);
    gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(l), 48);
    if (dim) gtk_style_context_add_class(gtk_widget_get_style_context(l), "dim-label");
    return l;
}
static GtkWidget *lw_pass_entry(const char *ph) {
    GtkWidget *e = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(e), FALSE);
    gtk_entry_set_input_purpose(GTK_ENTRY(e), GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_placeholder_text(GTK_ENTRY(e), ph);
    return e;
}

static GtkWidget *build_logins_page(BrowserApp *app) {
    L.app = app;
    L.stack = gtk_stack_new();

    /* no vault yet */
    GtkWidget *none = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(none), 4);
    gtk_box_pack_start(GTK_BOX(none), lw_label("Create your login vault", FALSE), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(none), lw_label("Logins are stored in one encrypted, compressed file (AES-256-GCM). The key is made from a passphrase that only you know, using scrypt. It is never stored: if you forget it, the vault cannot be recovered. Use at least 10 characters; a few random words is good.", TRUE), FALSE, FALSE, 0);
    L.n_pass1 = lw_pass_entry("passphrase"); L.n_pass2 = lw_pass_entry("passphrase again");
    L.n_strength = lw_label("Strength: -", TRUE);
    g_signal_connect(L.n_pass1, "changed", G_CALLBACK(on_new_pass_changed), NULL);
    L.n_btn = gtk_button_new_with_label("Create vault");
    g_signal_connect(L.n_btn, "clicked", G_CALLBACK(on_create_vault), NULL);
    g_signal_connect(L.n_pass2, "activate", G_CALLBACK(on_create_vault), NULL);
    gtk_box_pack_start(GTK_BOX(none), L.n_pass1, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(none), L.n_pass2, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(none), L.n_strength, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(none), L.n_btn, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(L.stack), none, "none");

    /* locked */
    GtkWidget *locked = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(locked), 4);
    gtk_box_pack_start(GTK_BOX(locked), lw_label("The login vault is locked", FALSE), FALSE, FALSE, 0);
    L.u_pass = lw_pass_entry("passphrase");
    L.u_btn = gtk_button_new_with_label("Unlock");
    L.u_msg = lw_label("", TRUE);
    g_signal_connect(L.u_pass, "activate", G_CALLBACK(on_unlock_vault), NULL);
    g_signal_connect(L.u_btn, "clicked", G_CALLBACK(on_unlock_vault), NULL);
    gtk_box_pack_start(GTK_BOX(locked), L.u_pass, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(locked), L.u_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(locked), L.u_msg, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(L.stack), locked, "locked");

    /* open */
    GtkWidget *open = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6), *lock = gtk_button_new_with_label("Lock now");
    g_signal_connect(lock, "clicked", G_CALLBACK(on_lock_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(top), lw_label("Vault unlocked", FALSE), TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(top), lock, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(open), top, FALSE, FALSE, 0);

    GtkWidget *sitebox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    L.site_hint = lw_label("", TRUE);
    L.site_list = gtk_list_box_new(); gtk_list_box_set_selection_mode(GTK_LIST_BOX(L.site_list), GTK_SELECTION_NONE);
    gtk_box_pack_start(GTK_BOX(sitebox), L.site_hint, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(sitebox), L.site_list, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(open), expander_panel("This page", sitebox, TRUE), FALSE, FALSE, 0);

    GtkWidget *allbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    L.search = gtk_search_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(L.search), "search saved logins");
    g_signal_connect(L.search, "search-changed", G_CALLBACK(on_search_changed), NULL);
    L.all_list = gtk_list_box_new(); g_signal_connect(L.all_list, "row-selected", G_CALLBACK(on_all_row_selected), NULL);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL); gtk_widget_set_size_request(sw, -1, 130);
    gtk_container_add(GTK_CONTAINER(sw), L.all_list);
    gtk_box_pack_start(GTK_BOX(allbox), L.search, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(allbox), sw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(open), expander_panel("All logins", allbox, TRUE), FALSE, FALSE, 0);

    GtkWidget *ed = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(ed), 4); gtk_grid_set_column_spacing(GTK_GRID(ed), 6);
    L.f_site = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(L.f_site), "example.com (its subdomains are covered)");
    L.f_label = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(L.f_label), "optional name, e.g. Work");
    L.f_user = gtk_entry_new(); L.f_pass = lw_pass_entry("password");
    L.f_url = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(L.f_url), "optional sign-in page address");
    L.f_notes = gtk_text_view_new(); gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(L.f_notes), GTK_WRAP_WORD_CHAR);
    GtkWidget *nsw = gtk_scrolled_window_new(NULL, NULL); gtk_widget_set_size_request(nsw, -1, 50); gtk_container_add(GTK_CONTAINER(nsw), L.f_notes);
    gtk_widget_set_hexpand(L.f_site, TRUE); gtk_widget_set_hexpand(L.f_pass, TRUE);
    L.f_show = gtk_check_button_new_with_label("Show");
    g_signal_connect(L.f_show, "toggled", G_CALLBACK(on_show_pass), NULL);
    g_signal_connect(L.f_pass, "changed", G_CALLBACK(on_pass_field_changed), NULL);
    L.f_strength = lw_label("", TRUE);
    L.f_noauto = gtk_check_button_new_with_label("Never fill this one automatically");
    const char *names[] = { "Site", "Name", "Username", "Password", "", "Sign-in page", "Notes" };
    GtkWidget *w[] = { L.f_site, L.f_label, L.f_user, L.f_pass, L.f_strength, L.f_url, nsw };
    for (int i = 0; i < 7; i++) {
        GtkWidget *l = gtk_label_new(names[i]); gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_grid_attach(GTK_GRID(ed), l, 0, i, 1, 1); gtk_grid_attach(GTK_GRID(ed), w[i], 1, i, 1, 1);
    }
    gtk_grid_attach(GTK_GRID(ed), L.f_show, 2, 3, 1, 1);
    gtk_grid_attach(GTK_GRID(ed), L.f_noauto, 1, 7, 1, 1);
    GtkWidget *bt = gtk_flow_box_new(); gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(bt), GTK_SELECTION_NONE);
    struct { const char *l; GCallback cb; const char *tip; GtkWidget **save; } B[] = {
        { "New", G_CALLBACK(on_new_entry), "Start a blank entry for the current site", NULL },
        { "Save", G_CALLBACK(on_save_entry), "Store this login in the encrypted vault", &L.b_save },
        { "Delete", G_CALLBACK(on_del_entry), "Remove the selected login (click twice)", &L.b_del },
        { "Generate", G_CALLBACK(on_gen_pass), "Random 20 character password", NULL },
        { "Copy password", G_CALLBACK(on_copy_pass), "Clipboard is cleared after 20 seconds", NULL },
        { "Copy username", G_CALLBACK(on_copy_user), "", NULL },
        { "Open site", G_CALLBACK(on_open_site), "Load the sign-in page in this tab", NULL } };
    for (guint i = 0; i < G_N_ELEMENTS(B); i++) {
        GtkWidget *x = gtk_button_new_with_label(B[i].l);
        if (*B[i].tip) gtk_widget_set_tooltip_text(x, B[i].tip);
        g_signal_connect(x, "clicked", B[i].cb, NULL);
        gtk_container_add(GTK_CONTAINER(bt), x);
        if (B[i].save) *B[i].save = x;
    }
    GtkWidget *edbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_pack_start(GTK_BOX(edbox), ed, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(edbox), bt, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(open), expander_panel("Add or edit a login", edbox, FALSE), FALSE, FALSE, 0);

    GtkWidget *set = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4), *ar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    L.s_auto = gtk_spin_button_new_with_range(0, 600, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(L.s_auto), L.auto_min);
    g_signal_connect(L.s_auto, "value-changed", G_CALLBACK(on_auto_spin), NULL);
    gtk_box_pack_start(GTK_BOX(ar), lw_label("Lock after this many idle minutes (0 = only when I lock it)", FALSE), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(ar), L.s_auto, FALSE, FALSE, 0);
    L.c_old = lw_pass_entry("current passphrase"); L.c_new1 = lw_pass_entry("new passphrase"); L.c_new2 = lw_pass_entry("new passphrase again");
    GtkWidget *cp = gtk_button_new_with_label("Change passphrase");
    g_signal_connect(cp, "clicked", G_CALLBACK(on_change_pass), NULL);
    gtk_box_pack_start(GTK_BOX(set), ar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(set), L.c_old, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(set), L.c_new1, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(set), L.c_new2, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(set), cp, FALSE, FALSE, 0);
    char *vp = login_path();
    char *info = g_strdup_printf("Vault file: %s (one older copy is kept next to it as .bak)", vp);
    gtk_box_pack_start(GTK_BOX(set), lw_label(info, TRUE), FALSE, FALSE, 0); g_free(info); g_free(vp);
    gtk_box_pack_start(GTK_BOX(open), expander_panel("Vault settings", set, FALSE), FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(L.stack), open, "open");

    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(scroll), L.stack);
    L.status = lw_label("", TRUE);
    gtk_box_pack_start(GTK_BOX(page), scroll, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(page), L.status, FALSE, FALSE, 0);
    L.page_root = page;
    login_state_refresh();
    return page;
}

static void login_init(BrowserApp *app) {
    L.app = app;
    login_conf_load();
    char *p = login_path(), *d = g_path_get_dirname(p);
    mkdir_p(d); g_chmod(d, 0700);
    L.store = cred_new(p);
    g_free(p); g_free(d);
    L.idle_timer = g_timeout_add_seconds(5, login_idle_tick, NULL);
}

static void login_shutdown(void) {
    if (L.idle_timer) g_source_remove(L.idle_timer);
    if (L.clip_timer) { g_source_remove(L.clip_timer); clip_clear_cb(NULL); }
    offer_wipe();
    if (L.store) { cred_lock(L.store); cred_free(L.store); L.store = NULL; }
}
