/* acds_ua_ui.inc - user-agent manager (Site tab).
 *
 * Built-in identities stay as they are.  Yours are added to the same list the Site tab already uses
 * (ids "u:<n>"), saved in ~/.config/acds_browser/user_agents.conf.  Add, update, duplicate, delete, import / export a text file,
 * add a popular set, or capture what the current tab reports.  Platform and vendor feed the navigator.* spoof, so they are
 * limited to a safe character set (they end up inside a script). */

static struct {
    GtkWidget *view, *name, *ua, *platform, *vendor, *touch, *status, *del_btn, *update_btn, *dup_btn, *use_btn;
    GtkListStore *store;
    char *sel_id;                  /* id of the selected row, NULL for none / new */
    gboolean del_armed;
    int next_id;
} UAM;

static char *ua_conf_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "user_agents.conf", NULL); }

static void ua_free(gpointer d) {
    UaPreset *u = d;
    g_free((char *)u->id); g_free((char *)u->label); g_free((char *)u->ua); g_free((char *)u->platform); g_free((char *)u->vendor); g_free(u);
}

static gboolean ua_safe_token(const char *s) {
    for (; s && *s; s++) if (!(g_ascii_isalnum(*s) || strchr(" ._,;:()/+-", *s))) return FALSE;
    return TRUE;
}
static gboolean ua_safe_string(const char *s) {          /* printable ASCII only: it becomes an HTTP header */
    if (!s || !*s || strlen(s) > 512) return FALSE;
    for (; *s; s++) if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e) return FALSE;
    return TRUE;
}

static UaPreset *ua_user_new(const char *id, const char *label, const char *ua, const char *platform, const char *vendor, int touch) {
    UaPreset *u = g_new0(UaPreset, 1);
    u->id = g_strdup(id); u->label = g_strdup(label); u->ua = g_strdup(ua);
    u->platform = g_strdup(platform && *platform ? platform : NULL);
    u->vendor = g_strdup(vendor ? vendor : "");
    u->touch = CLAMP(touch, 0, 10);
    return u;
}

static void ua_save(void) {
    GKeyFile *kf = g_key_file_new();
    g_key_file_set_integer(kf, "main", "next_id", UAM.next_id);
    for (guint i = 0; g_user_uas && i < g_user_uas->len; i++) {
        UaPreset *u = g_user_uas->pdata[i];
        char g[48]; g_snprintf(g, sizeof g, "ua%s", u->id + 2);
        g_key_file_set_string(kf, g, "label", u->label);
        g_key_file_set_string(kf, g, "ua", u->ua);
        g_key_file_set_string(kf, g, "platform", u->platform ? u->platform : "");
        g_key_file_set_string(kf, g, "vendor", u->vendor ? u->vendor : "");
        g_key_file_set_integer(kf, g, "touch", u->touch);
    }
    char *p = ua_conf_path(), *d = g_path_get_dirname(p);
    mkdir_p(d);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(d); g_free(p); g_key_file_free(kf);
}

static void ua_load(void) {
    if (!g_user_uas) g_user_uas = g_ptr_array_new_with_free_func(ua_free);
    GKeyFile *kf = g_key_file_new(); char *p = ua_conf_path();
    UAM.next_id = 1;
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) {
        if (g_key_file_has_key(kf, "main", "next_id", NULL)) UAM.next_id = MAX(1, g_key_file_get_integer(kf, "main", "next_id", NULL));
        gsize ng; char **gr = g_key_file_get_groups(kf, &ng);
        for (gsize i = 0; i < ng; i++) {
            if (!g_str_has_prefix(gr[i], "ua") || !gr[i][2]) continue;
            char *label = g_key_file_get_string(kf, gr[i], "label", NULL), *ua = g_key_file_get_string(kf, gr[i], "ua", NULL);
            char *pl = g_key_file_get_string(kf, gr[i], "platform", NULL), *vd = g_key_file_get_string(kf, gr[i], "vendor", NULL);
            int touch = g_key_file_get_integer(kf, gr[i], "touch", NULL);
            if (label && *label && ua_safe_string(ua) && ua_safe_token(pl) && ua_safe_token(vd)) {
                char *id = g_strdup_printf("u:%s", gr[i] + 2);
                g_ptr_array_add(g_user_uas, ua_user_new(id, label, ua, pl, vd, touch));
                int n = atoi(gr[i] + 2); if (n >= UAM.next_id) UAM.next_id = n + 1;
                g_free(id);
            }
            g_free(label); g_free(ua); g_free(pl); g_free(vd);
        }
        g_strfreev(gr);
    }
    g_key_file_free(kf); g_free(p);
}

static UaPreset *ua_user_find(const char *id) {
    for (guint i = 0; g_user_uas && id && i < g_user_uas->len; i++)
        if (!strcmp(((UaPreset *)g_user_uas->pdata[i])->id, id)) return g_user_uas->pdata[i];
    return NULL;
}

static void ua_status(const char *m) { gtk_label_set_text(GTK_LABEL(UAM.status), m); }

/* the combo in the form above: built-ins first (but "custom" last), then yours */
static void ua_combo_refresh(BrowserApp *app) {
    char *keep = g_strdup(gtk_combo_box_get_active_id(GTK_COMBO_BOX(app->sf_ua)));
    gboolean was = app->updating; app->updating = TRUE;
    gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(app->sf_ua));
    for (guint i = 0; i < UA_N; i++) {
        if (!strcmp(UA_PRESETS[i].id, "custom")) continue;
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(app->sf_ua), UA_PRESETS[i].id, UA_PRESETS[i].label);
    }
    for (guint i = 0; g_user_uas && i < g_user_uas->len; i++) {
        UaPreset *u = g_user_uas->pdata[i];
        char *l = g_strdup_printf("%s  (mine)", u->label);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(app->sf_ua), u->id, l);
        g_free(l);
    }
    gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(app->sf_ua), "custom", "Custom (type below)");
    if (!keep || !gtk_combo_box_set_active_id(GTK_COMBO_BOX(app->sf_ua), keep)) gtk_combo_box_set_active(GTK_COMBO_BOX(app->sf_ua), 0);
    app->updating = was;
    g_free(keep);
}

static void ua_list_refresh(void) {
    char *keep = g_strdup(UAM.sel_id);                 /* clearing the store clears the selection (and sel_id) */
    gtk_list_store_clear(UAM.store);
    GtkTreeIter it, sel_it; gboolean have_sel = FALSE;
    for (guint i = 0; i < UA_N; i++) {
        if (!strcmp(UA_PRESETS[i].id, "custom") || !UA_PRESETS[i].ua) continue;
        gtk_list_store_append(UAM.store, &it);
        gtk_list_store_set(UAM.store, &it, 0, UA_PRESETS[i].id, 1, UA_PRESETS[i].label, 2, UA_PRESETS[i].ua, 3, TRUE, -1);
    }
    for (guint i = 0; g_user_uas && i < g_user_uas->len; i++) {
        UaPreset *u = g_user_uas->pdata[i];
        gtk_list_store_append(UAM.store, &it);
        gtk_list_store_set(UAM.store, &it, 0, u->id, 1, u->label, 2, u->ua, 3, FALSE, -1);
        if (keep && !strcmp(keep, u->id)) { sel_it = it; have_sel = TRUE; }
    }
    if (have_sel) gtk_tree_selection_select_iter(gtk_tree_view_get_selection(GTK_TREE_VIEW(UAM.view)), &sel_it);
    g_free(keep);
}

static void ua_policies_changed(BrowserApp *app) {      /* make every rule re-apply the (possibly edited) identity */
    GHashTableIter hi; gpointer k, v;
    g_hash_table_iter_init(&hi, app->policies);
    while (g_hash_table_iter_next(&hi, &k, &v)) ((SitePolicy *)v)->rev = ++app->policy_rev;
    app->policy_default->rev = ++app->policy_rev;
}

static void ua_form_clear(void) {
    gtk_entry_set_text(GTK_ENTRY(UAM.name), ""); gtk_entry_set_text(GTK_ENTRY(UAM.ua), "");
    gtk_entry_set_text(GTK_ENTRY(UAM.platform), ""); gtk_entry_set_text(GTK_ENTRY(UAM.vendor), "");
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(UAM.touch), 0);
}

static void ua_buttons_update(void) {
    gboolean mine = UAM.sel_id && ua_user_find(UAM.sel_id);
    gtk_widget_set_sensitive(UAM.update_btn, mine);
    gtk_widget_set_sensitive(UAM.del_btn, mine);
    gtk_widget_set_sensitive(UAM.dup_btn, UAM.sel_id != NULL);
    gtk_widget_set_sensitive(UAM.use_btn, UAM.sel_id != NULL);
    gtk_button_set_label(GTK_BUTTON(UAM.del_btn), "Delete");
    UAM.del_armed = FALSE;
}

static void on_ua_row_selected(GtkTreeSelection *sel, gpointer d) {
    GtkTreeModel *m; GtkTreeIter it;
    g_free(UAM.sel_id); UAM.sel_id = NULL;
    if (gtk_tree_selection_get_selected(sel, &m, &it)) {
        char *id, *label, *ua; gboolean builtin;
        gtk_tree_model_get(m, &it, 0, &id, 1, &label, 2, &ua, 3, &builtin, -1);
        UAM.sel_id = g_strdup(id);
        const UaPreset *p = builtin ? ua_find(id) : ua_user_find(id);
        gtk_entry_set_text(GTK_ENTRY(UAM.name), builtin ? label : (p ? p->label : label));
        gtk_entry_set_text(GTK_ENTRY(UAM.ua), ua);
        gtk_entry_set_text(GTK_ENTRY(UAM.platform), p && p->platform ? p->platform : "");
        gtk_entry_set_text(GTK_ENTRY(UAM.vendor), p && p->vendor ? p->vendor : "");
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(UAM.touch), p ? p->touch : 0);
        ua_status(builtin ? "Built-in identity: it cannot be changed, but Duplicate makes an editable copy." : "Editing one of yours. Change the fields, then Update.");
        g_free(id); g_free(label); g_free(ua);
    }
    ua_buttons_update();
}

/* validate the form; returns FALSE (and says why) when something is wrong */
static gboolean ua_form_read(char **name, char **ua, char **plat, char **vend, int *touch) {
    *name = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(UAM.name))));
    *ua = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(UAM.ua))));
    *plat = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(UAM.platform))));
    *vend = g_strstrip(g_strdup(gtk_entry_get_text(GTK_ENTRY(UAM.vendor))));
    *touch = (int)gtk_spin_button_get_value(GTK_SPIN_BUTTON(UAM.touch));
    const char *err = NULL;
    if (!**name || strlen(*name) > 60) err = "Give it a name (up to 60 characters).";
    else if (!ua_safe_string(*ua)) err = "The user-agent string must be plain printable ASCII, 1 to 512 characters.";
    else if (!ua_safe_token(*plat) || strlen(*plat) > 40) err = "Platform may only use letters, digits, space and . _ , ; : ( ) / + -";
    else if (!ua_safe_token(*vend) || strlen(*vend) > 60) err = "Vendor may only use letters, digits, space and . _ , ; : ( ) / + -";
    if (err) { ua_status(err); g_free(*name); g_free(*ua); g_free(*plat); g_free(*vend); return FALSE; }
    return TRUE;
}

static void ua_after_change(BrowserApp *app, const char *msg) {
    ua_save();
    ua_list_refresh();
    ua_combo_refresh(app);
    ua_policies_changed(app);
    ua_status(msg);
    ua_buttons_update();
}

static void on_ua_add(GtkButton *b, gpointer d) {
    BrowserApp *app = d; char *n, *u, *p, *v; int t;
    if (!ua_form_read(&n, &u, &p, &v, &t)) return;
    char *id = g_strdup_printf("u:%d", UAM.next_id++);
    g_ptr_array_add(g_user_uas, ua_user_new(id, n, u, p, v, t));
    g_free(UAM.sel_id); UAM.sel_id = g_strdup(id);
    ua_after_change(app, "Added. It is now in the Browser identity list above.");
    g_free(id); g_free(n); g_free(u); g_free(p); g_free(v);
}

static void on_ua_update(GtkButton *b, gpointer d) {
    BrowserApp *app = d; char *n, *u, *p, *v; int t;
    UaPreset *old = UAM.sel_id ? ua_user_find(UAM.sel_id) : NULL;
    if (!old) { ua_status("Select one of your identities in the list first."); return; }
    if (!ua_form_read(&n, &u, &p, &v, &t)) return;
    UaPreset *nu = ua_user_new(old->id, n, u, p, v, t);
    for (guint i = 0; i < g_user_uas->len; i++) if (g_user_uas->pdata[i] == old) { g_ptr_array_index(g_user_uas, i) = nu; ua_free(old); break; }
    ua_after_change(app, "Updated. Tabs pick it up on the next load, or press Apply & reload.");
    g_free(n); g_free(u); g_free(p); g_free(v);
}

static void on_ua_dup(GtkButton *b, gpointer d) {
    BrowserApp *app = d; char *n, *u, *p, *v; int t;
    if (!ua_form_read(&n, &u, &p, &v, &t)) return;
    char *nm = g_strdup_printf("%.50s copy", n);
    char *id = g_strdup_printf("u:%d", UAM.next_id++);
    g_ptr_array_add(g_user_uas, ua_user_new(id, nm, u, p, v, t));
    g_free(UAM.sel_id); UAM.sel_id = g_strdup(id);
    ua_after_change(app, "Copied. Edit the copy and press Update.");
    g_free(nm); g_free(id); g_free(n); g_free(u); g_free(p); g_free(v);
}

static void on_ua_delete(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    UaPreset *old = UAM.sel_id ? ua_user_find(UAM.sel_id) : NULL;
    if (!old) return;
    if (!UAM.del_armed) { UAM.del_armed = TRUE; gtk_button_set_label(GTK_BUTTON(UAM.del_btn), "Sure?"); ua_status("Press Sure? again to delete this identity."); return; }
    guint used = 0; GHashTableIter hi; gpointer k, v;
    g_hash_table_iter_init(&hi, app->policies);
    while (g_hash_table_iter_next(&hi, &k, &v)) if (!strcmp(((SitePolicy *)v)->ua_id, old->id)) { used++; g_free(((SitePolicy *)v)->ua_id); ((SitePolicy *)v)->ua_id = g_strdup("default"); }
    g_ptr_array_remove(g_user_uas, old);          /* frees it */
    g_free(UAM.sel_id); UAM.sel_id = NULL;
    ua_form_clear();
    if (used) policies_save(app);
    char *m = used ? g_strdup_printf("Deleted. %u saved site rule%s switched back to the WebKit default.", used, used == 1 ? "" : "s") : g_strdup("Deleted.");
    ua_after_change(app, m); g_free(m);
}

static void on_ua_new(GtkButton *b, gpointer d) {
    gtk_tree_selection_unselect_all(gtk_tree_view_get_selection(GTK_TREE_VIEW(UAM.view)));
    g_free(UAM.sel_id); UAM.sel_id = NULL;
    ua_form_clear(); ua_buttons_update();
    ua_status("Fill in the fields and press Add.");
    gtk_widget_grab_focus(UAM.name);
}

static void on_ua_use(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    if (!UAM.sel_id) return;
    if (gtk_combo_box_set_active_id(GTK_COMBO_BOX(app->sf_ua), UAM.sel_id))
        ua_status("Selected in Browser identity above. Press Apply & reload (or Save) to use it on this site.");
}

static void on_ua_from_tab(GtkButton *b, gpointer d) {
    BrowserApp *app = d; BrowserTab *t = current_tab(app);
    if (!t || !t->env_json) { ua_status("Load a page in the current tab first; the page reports its identity."); return; }
    JsonParser *jp = json_parser_new();
    if (json_parser_load_from_data(jp, t->env_json, -1, NULL) && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(jp))) {
        JsonObject *o = json_node_get_object(json_parser_get_root(jp));
        on_ua_new(NULL, NULL);
        const char *ua = json_object_get_string_member_with_default(o, "ua", "");
        gtk_entry_set_text(GTK_ENTRY(UAM.ua), ua);
        gtk_entry_set_text(GTK_ENTRY(UAM.platform), json_object_get_string_member_with_default(o, "platform", ""));
        gtk_entry_set_text(GTK_ENTRY(UAM.vendor), json_object_get_string_member_with_default(o, "vendor", ""));
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(UAM.touch), (double)json_object_get_int_member_with_default(o, "touch", 0));
        gtk_widget_grab_focus(UAM.name);
        ua_status("Captured from the current tab. Name it and press Add.");
    }
    g_object_unref(jp);
}

/* popular identities, added once (skipped when the same string already exists) */
static const struct { const char *label, *ua, *platform, *vendor; int touch; } UA_POPULAR[] = {
    { "Chrome 126 on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", "Win32", "Google Inc.", 0 },
    { "Edge 126 on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0", "Win32", "Google Inc.", 0 },
    { "Firefox 128 on Windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0", "Win32", "", 0 },
    { "Chrome 126 on macOS", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", "MacIntel", "Google Inc.", 0 },
    { "Firefox 128 on macOS", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0", "MacIntel", "", 0 },
    { "Safari 17 on iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "iPhone", "Apple Computer, Inc.", 5 },
    { "Chrome on iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0.6478.153 Mobile/15E148 Safari/604.1", "iPhone", "Apple Computer, Inc.", 5 },
    { "Firefox on Android", "Mozilla/5.0 (Android 14; Mobile; rv:128.0) Gecko/128.0 Firefox/128.0", "Linux armv81", "", 5 },
    { "Samsung Internet on Android", "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36", "Linux armv81", "Google Inc.", 5 },
    { "Chrome on Android tablet", "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", "Linux armv81", "Google Inc.", 5 },
    { "Chrome OS", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", "Linux x86_64", "Google Inc.", 0 },
    { "Tor Browser (Firefox ESR)", "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0", "Win32", "", 0 },
    { "Smart TV (Tizen)", "Mozilla/5.0 (SMART-TV; Linux; Tizen 7.0) AppleWebKit/537.36 (KHTML, like Gecko) 94.0.4606.31/7.0 TV Safari/537.36", "Linux armv7l", "Google Inc.", 0 },
};
static void on_ua_popular(GtkButton *b, gpointer d) {
    BrowserApp *app = d; guint added = 0;
    for (guint i = 0; i < G_N_ELEMENTS(UA_POPULAR); i++) {
        gboolean have = FALSE;
        for (guint j = 0; j < g_user_uas->len; j++) if (!strcmp(((UaPreset *)g_user_uas->pdata[j])->ua, UA_POPULAR[i].ua)) have = TRUE;
        if (have) continue;
        char *id = g_strdup_printf("u:%d", UAM.next_id++);
        g_ptr_array_add(g_user_uas, ua_user_new(id, UA_POPULAR[i].label, UA_POPULAR[i].ua, UA_POPULAR[i].platform, UA_POPULAR[i].vendor, UA_POPULAR[i].touch));
        g_free(id); added++;
    }
    char *m = g_strdup_printf("Added %u popular identit%s%s.", added, added == 1 ? "y" : "ies", added ? "" : " (you already have them all)");
    ua_after_change(app, m); g_free(m);
}

/* text file format, one per line:   Name | user-agent string | platform | vendor | touch      (lines starting with # are ignored) */
static void on_ua_export(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    GtkFileChooserNative *fc = gtk_file_chooser_native_new("Export my user agents", GTK_WINDOW(app->window), GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(fc), "acds_user_agents.txt");
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(fc), TRUE);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(fc)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(fc));
        GString *g = g_string_new("# ACDS user agents:  name | user-agent | platform | vendor | touch points\n");
        for (guint i = 0; i < g_user_uas->len; i++) {
            UaPreset *u = g_user_uas->pdata[i];
            g_string_append_printf(g, "%s | %s | %s | %s | %d\n", u->label, u->ua, u->platform ? u->platform : "", u->vendor ? u->vendor : "", u->touch);
        }
        GError *e = NULL;
        if (g_file_set_contents(fn, g->str, -1, &e)) { char *m = g_strdup_printf("Exported %u to %s", g_user_uas->len, fn); ua_status(m); g_free(m); }
        else { ua_status(e->message); g_error_free(e); }
        g_string_free(g, TRUE); g_free(fn);
    }
    g_object_unref(fc);
}
static void on_ua_import(GtkButton *b, gpointer d) {
    BrowserApp *app = d;
    GtkFileChooserNative *fc = gtk_file_chooser_native_new("Import user agents", GTK_WINDOW(app->window), GTK_FILE_CHOOSER_ACTION_OPEN, "Open", "Cancel");
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(fc)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(fc)), *txt = NULL; gsize len = 0;
        if (g_file_get_contents(fn, &txt, &len, NULL) && len < 1 << 20) {
            char **ln = g_strsplit(txt, "\n", -1); guint added = 0, bad = 0;
            for (int i = 0; ln[i] && g_user_uas->len < 500; i++) {
                char *l = g_strstrip(ln[i]);
                if (!*l || *l == '#') continue;
                char **f = g_strsplit(l, "|", 5); guint nf = g_strv_length(f);
                if (nf >= 2) {
                    char *nm = g_strstrip(g_strdup(f[0])), *ua = g_strstrip(g_strdup(f[1]));
                    char *pl = nf > 2 ? g_strstrip(g_strdup(f[2])) : g_strdup(""), *vd = nf > 3 ? g_strstrip(g_strdup(f[3])) : g_strdup("");
                    int t = nf > 4 ? atoi(f[4]) : 0;
                    gboolean dup = FALSE;
                    for (guint j = 0; j < g_user_uas->len; j++) if (!strcmp(((UaPreset *)g_user_uas->pdata[j])->ua, ua)) dup = TRUE;
                    if (*nm && strlen(nm) <= 60 && ua_safe_string(ua) && ua_safe_token(pl) && ua_safe_token(vd)) {
                        if (!dup) { char *id = g_strdup_printf("u:%d", UAM.next_id++); g_ptr_array_add(g_user_uas, ua_user_new(id, nm, ua, pl, vd, t)); g_free(id); added++; }
                    } else bad++;
                    g_free(nm); g_free(ua); g_free(pl); g_free(vd);
                } else bad++;
                g_strfreev(f);
            }
            g_strfreev(ln);
            char *m = g_strdup_printf("Imported %u%s.", added, bad ? "; some lines were skipped (bad format or unsafe characters)" : "");
            ua_after_change(app, m); g_free(m);
        } else ua_status("Could not read that file (or it is larger than 1 MB).");
        g_free(txt); g_free(fn);
    }
    g_object_unref(fc);
}

static GtkWidget *build_ua_manager(BrowserApp *app) {
    ua_load();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    UAM.store = gtk_list_store_new(4, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_BOOLEAN);
    UAM.view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(UAM.store));
    GtkCellRenderer *r = gtk_cell_renderer_text_new();
    g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
    GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes("Name", r, "text", 1, NULL);
    gtk_tree_view_column_set_min_width(c, 150);
    gtk_tree_view_append_column(GTK_TREE_VIEW(UAM.view), c);
    GtkCellRenderer *r2 = gtk_cell_renderer_text_new();
    g_object_set(r2, "ellipsize", PANGO_ELLIPSIZE_END, NULL);
    GtkTreeViewColumn *c2 = gtk_tree_view_column_new_with_attributes("User agent", r2, "text", 2, NULL);
    gtk_tree_view_column_set_expand(c2, TRUE);
    gtk_tree_view_append_column(GTK_TREE_VIEW(UAM.view), c2);
    gtk_tree_view_set_tooltip_column(GTK_TREE_VIEW(UAM.view), 2);
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(UAM.view)), "changed", G_CALLBACK(on_ua_row_selected), app);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(sw), 140);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(sw), UAM.view);
    gtk_box_pack_start(GTK_BOX(box), sw, TRUE, TRUE, 0);

    UAM.name = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(UAM.name), "name, e.g. Work laptop Chrome");
    UAM.ua = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(UAM.ua), "full user-agent string");
    UAM.platform = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(UAM.platform), "navigator.platform, e.g. Win32 (blank = leave alone)");
    UAM.vendor = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(UAM.vendor), "navigator.vendor, e.g. Google Inc.");
    UAM.touch = gtk_spin_button_new_with_range(0, 10, 1);
    gtk_widget_set_tooltip_text(UAM.touch, "navigator.maxTouchPoints (0 = desktop, 5 = phone/tablet)");
    GtkWidget *g = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(g), 4); gtk_grid_set_column_spacing(GTK_GRID(g), 6);
    const char *lb[5] = { "Name", "User agent", "Platform", "Vendor", "Touch points" };
    GtkWidget *w[5] = { UAM.name, UAM.ua, UAM.platform, UAM.vendor, UAM.touch };
    for (int i = 0; i < 5; i++) {
        GtkWidget *l = gtk_label_new(lb[i]); gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_grid_attach(GTK_GRID(g), l, 0, i, 1, 1); gtk_grid_attach(GTK_GRID(g), w[i], 1, i, 1, 1);
        gtk_widget_set_hexpand(w[i], TRUE);
    }
    gtk_box_pack_start(GTK_BOX(box), g, FALSE, FALSE, 0);

    GtkWidget *fb = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(fb), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(fb), 4);
    GtkWidget *bnew = gtk_button_new_with_label("New"), *badd = gtk_button_new_with_label("Add");
    UAM.update_btn = gtk_button_new_with_label("Update"); UAM.dup_btn = gtk_button_new_with_label("Duplicate");
    UAM.del_btn = gtk_button_new_with_label("Delete"); UAM.use_btn = gtk_button_new_with_label("Use for this site");
    GtkWidget *btab = gtk_button_new_with_label("From current tab"), *bpop = gtk_button_new_with_label("Add popular set");
    GtkWidget *bimp = gtk_button_new_with_label("Import..."), *bexp = gtk_button_new_with_label("Export...");
    gtk_widget_set_tooltip_text(bpop, "Adds 13 common desktop, phone and tablet browsers (skips ones you already have)");
    gtk_widget_set_tooltip_text(bimp, "Text file, one per line:  name | user agent | platform | vendor | touch");
    GtkWidget *bs[] = { bnew, badd, UAM.update_btn, UAM.dup_btn, UAM.del_btn, UAM.use_btn, btab, bpop, bimp, bexp };
    for (guint i = 0; i < G_N_ELEMENTS(bs); i++) gtk_container_add(GTK_CONTAINER(fb), bs[i]);
    g_signal_connect(bnew, "clicked", G_CALLBACK(on_ua_new), app);
    g_signal_connect(badd, "clicked", G_CALLBACK(on_ua_add), app);
    g_signal_connect(UAM.update_btn, "clicked", G_CALLBACK(on_ua_update), app);
    g_signal_connect(UAM.dup_btn, "clicked", G_CALLBACK(on_ua_dup), app);
    g_signal_connect(UAM.del_btn, "clicked", G_CALLBACK(on_ua_delete), app);
    g_signal_connect(UAM.use_btn, "clicked", G_CALLBACK(on_ua_use), app);
    g_signal_connect(btab, "clicked", G_CALLBACK(on_ua_from_tab), app);
    g_signal_connect(bpop, "clicked", G_CALLBACK(on_ua_popular), app);
    g_signal_connect(bimp, "clicked", G_CALLBACK(on_ua_import), app);
    g_signal_connect(bexp, "clicked", G_CALLBACK(on_ua_export), app);
    gtk_box_pack_start(GTK_BOX(box), fb, FALSE, FALSE, 0);
    UAM.status = gtk_label_new("Pick one to edit, or press New.");
    gtk_label_set_xalign(GTK_LABEL(UAM.status), 0); gtk_label_set_line_wrap(GTK_LABEL(UAM.status), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(UAM.status), 48);
    gtk_box_pack_start(GTK_BOX(box), UAM.status, FALSE, FALSE, 0);
    ua_list_refresh(); ua_buttons_update();
    return box;
}
