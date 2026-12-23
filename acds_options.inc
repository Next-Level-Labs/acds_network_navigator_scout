/* acds_options.inc - v17: the "Options" page of the right-hand drawer.
 *   It replaces the old menu bar:  Browser Options  (history, bookmarks, inspector, session-exempt domains)  and
 *   Security Profiler Matrix  (Strict / Hardened / Standard, JavaScript runtime).  Everything is now a slide-out
 *   page like the other configuration pages, plus the country-display choice and the panel/split controls.
 * Included from acds_ab_new_browser_v16.c after acds_panels.inc. */

static struct {
    BrowserApp *app;
    GtkWidget *sec_radio[3], *js_switch, *sec_note, *ex_entry, *ex_list, *ex_status, *hist_view;
    GtkWidget *flag_radio[3], *flag_prev1, *flag_prev2, *flag_prev3;
    gboolean upd;
    GtkWidget *scroll;
} O;
static GtkWidget *hud_options_card(void);
static GtkWidget *about_options_card(void);
static void hud_options_refresh_now(void);

/* ---------------------------------------------------------------- ui.conf: country display */
static void opt_flag_save(void) {
    GKeyFile *kf = g_key_file_new(); char *p = ui_conf_path(), *d = g_path_get_dirname(p);
    g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL);
    g_key_file_set_integer(kf, "ui", "flags", (int)g_flag_mode);
    mkdir_p(d);
    char *data = g_key_file_to_data(kf, NULL, NULL);
    g_file_set_contents(p, data, -1, NULL);
    g_free(data); g_free(d); g_free(p); g_key_file_free(kf);
}
static void opt_flag_load(void) {
    GKeyFile *kf = g_key_file_new(); char *p = ui_conf_path();
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) {
        int v = g_key_file_get_integer(kf, "ui", "flags", NULL);
        if (v >= 0 && v <= 2) g_flag_mode = (FlagMode)v;
    }
    g_key_file_free(kf); g_free(p);
}

/* ---------------------------------------------------------------- session-exempt domains (auth_exemptions.txt) */
static GPtrArray *ex_read(void) {
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    char *txt = NULL;
    if (g_file_get_contents(EXEMPTIONS_FILE, &txt, NULL, NULL)) {
        char **ln = g_strsplit(txt, "\n", -1);
        for (int i = 0; ln[i]; i++) {
            char *s = g_ascii_strdown(g_strstrip(ln[i]), -1);
            gboolean dup = !*s;
            for (guint k = 0; !dup && k < a->len; k++) if (!strcmp(a->pdata[k], s)) dup = TRUE;
            if (dup) g_free(s); else g_ptr_array_add(a, s);
        }
        g_strfreev(ln);
    }
    g_free(txt);
    return a;
}
static void ex_write(GPtrArray *a) {
    GString *s = g_string_new(NULL);
    for (guint i = 0; i < a->len; i++) g_string_append_printf(s, "%s\n", (char *)a->pdata[i]);
    mkdir_p(ACDS_BASE_DIR);
    g_file_set_contents(EXEMPTIONS_FILE, s->str, -1, NULL);
    g_string_free(s, TRUE);
}
static void ex_msg(const char *m) { if (O.ex_status) gtk_label_set_text(GTK_LABEL(O.ex_status), m); }
static void ex_on_remove(GtkButton *b, gpointer d);
static void ex_refresh(void) {
    if (!O.ex_list) return;
    GList *ch = gtk_container_get_children(GTK_CONTAINER(O.ex_list));
    for (GList *l = ch; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(ch);
    GPtrArray *a = ex_read();
    if (!a->len) {
        GtkWidget *l = gtk_label_new("No domains yet. Press Authorize on a site you are signed in to, or add one above.");
        gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_widget_set_opacity(l, 0.7);
        gtk_list_box_insert(GTK_LIST_BOX(O.ex_list), l, -1);
    }
    for (guint i = 0; i < a->len; i++) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        GtkWidget *l = gtk_label_new(a->pdata[i]), *rm = gtk_button_new_with_label("Remove");
        gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
        g_object_set_data_full(G_OBJECT(rm), "host", g_strdup(a->pdata[i]), g_free);
        g_signal_connect(rm, "clicked", G_CALLBACK(ex_on_remove), NULL);
        gtk_box_pack_start(GTK_BOX(row), l, TRUE, TRUE, 0);
        gtk_box_pack_end(GTK_BOX(row), rm, FALSE, FALSE, 0);
        gtk_list_box_insert(GTK_LIST_BOX(O.ex_list), row, -1);
    }
    g_ptr_array_free(a, TRUE);
    gtk_widget_show_all(O.ex_list);
}
static gboolean ex_add(BrowserApp *app, const char *host_in) {
    char *host = g_ascii_strdown(g_strstrip(g_strdup(host_in ? host_in : "")), -1);
    if (!*host || strchr(host, ' ') || strchr(host, '/')) { g_free(host); ex_msg("Type a plain domain such as example.com"); return FALSE; }
    GPtrArray *a = ex_read();
    for (guint i = 0; i < a->len; i++) if (!strcmp(a->pdata[i], host)) {
        g_ptr_array_free(a, TRUE); ex_msg("Already on the list."); g_free(host); return FALSE;
    }
    g_ptr_array_add(a, g_strdup(host));
    ex_write(a);
    g_ptr_array_free(a, TRUE);
    char *log = g_strdup_printf("EXEMPTION RECORDED: Domain [%s] explicitly white-listed for authentication storage sync.", host);
    append_security_log(app, "AUTHENTICATION HUB", log, 1);
    g_free(log);
    char *m = g_strdup_printf("Added %s", host); ex_msg(m); g_free(m);
    g_free(host);
    ex_refresh();
    return TRUE;
}
static void ex_on_remove(GtkButton *b, gpointer d) {
    const char *host = g_object_get_data(G_OBJECT(b), "host");
    if (!host) return;
    GPtrArray *a = ex_read();
    for (guint i = 0; i < a->len; i++) if (!strcmp(a->pdata[i], host)) { g_ptr_array_remove_index(a, i); break; }
    ex_write(a);
    g_ptr_array_free(a, TRUE);
    char *m = g_strdup_printf("Removed %s", host); ex_msg(m); g_free(m);
    ex_refresh();
}
static char *ex_current_host(BrowserApp *app) {
    BrowserTab *tab = current_tab(app);
    if (!tab) return NULL;
    const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(tab->web_view));
    if (!uri || strlen(uri) < 8) return NULL;
    GUri *gu = g_uri_parse(uri, G_URI_FLAGS_NONE, NULL);
    char *h = (gu && g_uri_get_host(gu)) ? g_strdup(g_uri_get_host(gu)) : NULL;
    if (gu) g_uri_unref(gu);
    return h;
}
/* the toolbar's Authorize button */
static void ex_add_current(BrowserApp *app) {
    char *h = ex_current_host(app);
    if (!h) { ex_msg("Open a page first."); return; }
    if (ex_add(app, h)) {
        BrowserTab *tab = current_tab(app);
        if (tab) apply_security_profile_to_webview(tab, TRUE);
    }
    g_free(h);
}
static void ex_on_add_clicked(GtkWidget *w, gpointer d) {
    if (ex_add(O.app, gtk_entry_get_text(GTK_ENTRY(O.ex_entry)))) gtk_entry_set_text(GTK_ENTRY(O.ex_entry), "");
}
static void ex_on_add_current(GtkWidget *w, gpointer d) { ex_add_current(O.app); }
static void ex_on_clear(GtkWidget *w, gpointer d) {
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    ex_write(a); g_ptr_array_free(a, TRUE);
    ex_msg("List cleared."); ex_refresh();
}

/* ---------------------------------------------------------------- security profile matrix */
static const char *OPT_SEC_NOTE[3] = {
    "Strict: scripting is switched off completely for every tab.",
    "Hardened: scripts run, watched, with spoofing and purging of site storage.",
    "Standard: scripts run with the lowest-risk protections." };
static void opt_sec_toggled(GtkToggleButton *b, gpointer d) {
    if (O.upd || !gtk_toggle_button_get_active(b)) return;
    int lvl = GPOINTER_TO_INT(d);
    set_global_security_level(O.app, lvl == 0 ? SEC_LEVEL_STRICT : lvl == 1 ? SEC_LEVEL_HARDENED : SEC_LEVEL_STANDARD);
    gtk_label_set_text(GTK_LABEL(O.sec_note), OPT_SEC_NOTE[lvl]);
}
static gboolean opt_js_state_set(GtkSwitch *sw, gboolean state, gpointer d) {
    if (O.upd) return FALSE;
    if (state != O.app->javascript_globally_enabled) on_toggle_javascript_engine(NULL, O.app);
    gtk_switch_set_state(sw, state);
    return TRUE;
}
static void opt_sync_security(void) {
    if (!O.sec_radio[0]) return;
    O.upd = TRUE;
    int lvl = O.app->security_mode == SEC_LEVEL_STRICT ? 0 : O.app->security_mode == SEC_LEVEL_HARDENED ? 1 : 2;
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(O.sec_radio[lvl]), TRUE);
    gtk_switch_set_active(GTK_SWITCH(O.js_switch), O.app->javascript_globally_enabled);
    gtk_switch_set_state(GTK_SWITCH(O.js_switch), O.app->javascript_globally_enabled);
    gtk_label_set_text(GTK_LABEL(O.sec_note), OPT_SEC_NOTE[lvl]);
    O.upd = FALSE;
}

/* ---------------------------------------------------------------- country display */
static void opt_flag_toggled(GtkToggleButton *b, gpointer d) {
    if (O.upd || !gtk_toggle_button_get_active(b)) return;
    flags_set_mode((FlagMode)GPOINTER_TO_INT(d));
    opt_flag_save();
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(O.app->notebook)); i++) { BrowserTab *t = tab_at(O.app, i); if (t) tab_update_badge(t); }
    update_nav_state(O.app);
}

/* ---------------------------------------------------------------- history log + tools */
static void opt_hist_refresh(GtkWidget *w, gpointer d) {
    char *txt = NULL;
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(O.hist_view));
    if (g_file_get_contents(HISTORY_FILE, &txt, NULL, NULL)) gtk_text_buffer_set_text(b, txt, -1);
    else gtk_text_buffer_set_text(b, "No history recorded.", -1);
    g_free(txt);
}
static void opt_hist_expanded(GObject *e, GParamSpec *ps, gpointer d) { if (gtk_expander_get_expanded(GTK_EXPANDER(e))) opt_hist_refresh(NULL, NULL); }
static void opt_bookmarks(GtkWidget *w, gpointer d) { reveal(O.app, O.app->left_rev, TRUE); }
static void on_toggle_inspector(GtkWidget *mi, gpointer data);
static void opt_inspector(GtkWidget *w, gpointer d) { on_toggle_inspector(NULL, O.app); }
static void opt_split(GtkWidget *w, gpointer d) { pn_toggle_split(O.app); }
static void opt_tile(GtkWidget *w, gpointer d) { pn_tile_all(O.app, GPOINTER_TO_INT(d)); }
static void opt_float(GtkWidget *w, gpointer d) { pn_float_all(O.app); }
static void opt_return(GtkWidget *w, gpointer d) { pn_return_all(O.app); }
static void opt_expand(GtkWidget *w, gpointer d) { pn_expand_all(O.app); }

/* ---------------------------------------------------------------- page */
static GtkWidget *opt_card(const char *title, const char *sub, GtkWidget **inner_out) {
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_style_context_add_class(gtk_widget_get_style_context(card), "acds-card");
    GtkWidget *t = gtk_label_new(title);
    gtk_style_context_add_class(gtk_widget_get_style_context(t), "acds-card-title");
    gtk_label_set_xalign(GTK_LABEL(t), 0);
    gtk_box_pack_start(GTK_BOX(card), t, FALSE, FALSE, 0);
    if (sub) {
        GtkWidget *s = gtk_label_new(sub);
        gtk_label_set_xalign(GTK_LABEL(s), 0); gtk_label_set_line_wrap(GTK_LABEL(s), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(s), 52);
        gtk_widget_set_opacity(s, 0.75);
        gtk_box_pack_start(GTK_BOX(card), s, FALSE, FALSE, 0);
    }
    gtk_widget_set_margin_start(card, 4); gtk_widget_set_margin_end(card, 4);
    *inner_out = card;
    return card;
}
static GtkWidget *opt_choice(GtkWidget *group_first, const char *title, const char *desc, GtkWidget **out_first) {
    GtkWidget *rb = gtk_radio_button_new_from_widget(group_first ? GTK_RADIO_BUTTON(group_first) : NULL);
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(rb), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(rb), "acds-choice");
    GtkWidget *bx = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    GtkWidget *t = gtk_label_new(title), *s = gtk_label_new(desc);
    gtk_label_set_xalign(GTK_LABEL(t), 0); gtk_label_set_xalign(GTK_LABEL(s), 0);
    gtk_label_set_line_wrap(GTK_LABEL(s), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(s), 46);
    PangoAttrList *al = pango_attr_list_new(); pango_attr_list_insert(al, pango_attr_weight_new(PANGO_WEIGHT_BOLD)); gtk_label_set_attributes(GTK_LABEL(t), al); pango_attr_list_unref(al);
    gtk_box_pack_start(GTK_BOX(bx), t, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bx), s, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(rb), bx);
    if (out_first && !*out_first) *out_first = rb;
    return rb;
}
static GtkWidget *opt_btn(const char *label, const char *tip, GCallback cb, gpointer d) {
    GtkWidget *b = gtk_button_new_with_label(label);
    gtk_widget_set_tooltip_text(b, tip);
    gtk_widget_set_focus_on_click(b, FALSE);
    g_signal_connect(b, "clicked", cb, d);
    return b;
}
static GtkWidget *build_options_page(BrowserApp *app) {
    O.app = app;
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10), *c;

    /* 0. security overview: the events behind the header HUD, with Ask AI */
    gtk_box_pack_start(GTK_BOX(page), hud_options_card(), FALSE, FALSE, 0);

    /* 1. security profile matrix */
    opt_card("Security profile", "How scripts and site storage are treated in every tab. Applies at once and reloads open pages.", &c);
    GtkWidget *first = NULL;
    const char *tt[3] = { "Strict isolation", "Hardened protocol", "Standard, low risk" };
    const char *dd[3] = { "Kills the script engine. Pages are static text and images.", "Scripts run, watched; fingerprint spoofing and storage purge are active.", "Scripts run with the lowest-risk protections." };
    GtkWidget *cards = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    for (int i = 0; i < 3; i++) {
        O.sec_radio[i] = opt_choice(first, tt[i], dd[i], &first);
        g_signal_connect(O.sec_radio[i], "toggled", G_CALLBACK(opt_sec_toggled), GINT_TO_POINTER(i));
        gtk_box_pack_start(GTK_BOX(cards), O.sec_radio[i], FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(c), cards, FALSE, FALSE, 0);
    GtkWidget *jr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    O.js_switch = gtk_switch_new();
    g_signal_connect(O.js_switch, "state-set", G_CALLBACK(opt_js_state_set), NULL);
    GtkWidget *jl = gtk_label_new("JavaScript runtime (all tabs)");
    gtk_label_set_xalign(GTK_LABEL(jl), 0);
    gtk_box_pack_start(GTK_BOX(jr), jl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(jr), O.js_switch, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), jr, FALSE, FALSE, 0);
    O.sec_note = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(O.sec_note), 0); gtk_label_set_line_wrap(GTK_LABEL(O.sec_note), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(O.sec_note), 52);
    gtk_widget_set_opacity(O.sec_note, 0.75);
    gtk_box_pack_start(GTK_BOX(c), O.sec_note, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), c, FALSE, FALSE, 0);

    /* 2. session-exempt domains */
    opt_card("Session-exempt domains", "Sites you have authorised to keep their sign-in session storage. The toolbar Authorize button adds the current site here.", &c);
    GtkWidget *ar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    O.ex_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(O.ex_entry), "example.com");
    gtk_entry_set_width_chars(GTK_ENTRY(O.ex_entry), 10);
    g_signal_connect(O.ex_entry, "activate", G_CALLBACK(ex_on_add_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(ar), O.ex_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(ar), opt_btn("Add", "Add the typed domain", G_CALLBACK(ex_on_add_clicked), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(ar), opt_btn("Add current site", "Authorise the site shown in the current tab", G_CALLBACK(ex_on_add_current), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), ar, FALSE, FALSE, 0);
    O.ex_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(O.ex_list), GTK_SELECTION_NONE);
    gtk_box_pack_start(GTK_BOX(c), scrolled_with(O.ex_list, 120), FALSE, FALSE, 0);
    GtkWidget *er = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    O.ex_status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(O.ex_status), 0); gtk_widget_set_opacity(O.ex_status, 0.75);
    gtk_box_pack_start(GTK_BOX(er), O.ex_status, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(er), opt_btn("Clear all", "Remove every domain from the list", G_CALLBACK(ex_on_clear), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), er, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), c, FALSE, FALSE, 0);

    /* 3. country display */
    opt_card("Country display", "How the country of each connection is shown beside the address bar, on tabs and on panels.", &c);
    GtkWidget *fr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6), *ff = NULL;
    const char *fl[3] = { "Flags", "Text (CA, DE...)", "Flag + text" };
    for (int i = 0; i < 3; i++) {
        O.flag_radio[i] = gtk_radio_button_new_with_label_from_widget(ff ? GTK_RADIO_BUTTON(ff) : NULL, fl[i]);
        if (!ff) ff = O.flag_radio[i];
        gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(O.flag_radio[i]), FALSE);
        gtk_style_context_add_class(gtk_widget_get_style_context(O.flag_radio[i]), "acds-choice");
        g_signal_connect(O.flag_radio[i], "toggled", G_CALLBACK(opt_flag_toggled), GINT_TO_POINTER(i));
        gtk_box_pack_start(GTK_BOX(fr), O.flag_radio[i], TRUE, TRUE, 0);
    }
    gtk_box_pack_start(GTK_BOX(c), fr, FALSE, FALSE, 0);
    GtkWidget *pv = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    const char *cc[6] = { "ca", "de", "us", "gb", "jp", "nl" };
    for (int i = 0; i < 6; i++) { GtkWidget *ch = cc_chip_new(27, 18); cc_chip_set(ch, cc[i]); gtk_box_pack_start(GTK_BOX(pv), ch, FALSE, FALSE, 0); }
    gtk_box_pack_start(GTK_BOX(c), pv, FALSE, FALSE, 2);
    gtk_box_pack_start(GTK_BOX(page), c, FALSE, FALSE, 0);

    /* 4. panels and split screen */
    opt_card("Panels and split screen", "Every tab can slide as a panel. Drag a panel by its title bar; drop it on a screen edge to slide it in; click its edge handle to bring it back.", &c);
    GtkWidget *fb = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(fb), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(fb), 3);
    gtk_flow_box_set_homogeneous(GTK_FLOW_BOX(fb), TRUE);
    struct { const char *l, *t; GCallback cb; int arg; } B[] = {
        { "Split / unsplit", "Show this tab and the previous one side by side (Ctrl+\\)", G_CALLBACK(opt_split), 0 },
        { "Tile columns", "All tabs side by side", G_CALLBACK(opt_tile), PL_COLS },
        { "Tile rows", "All tabs stacked", G_CALLBACK(opt_tile), PL_ROWS },
        { "Tile grid", "All tabs in a grid", G_CALLBACK(opt_tile), PL_GRID },
        { "Float all", "Every tab becomes a movable panel", G_CALLBACK(opt_float), 0 },
        { "Back to tabs", "Return every panel to the tab strip", G_CALLBACK(opt_return), 0 },
        { "Slide edges out", "Bring back every panel that was slid into an edge", G_CALLBACK(opt_expand), 0 } };
    for (guint i = 0; i < G_N_ELEMENTS(B); i++) gtk_container_add(GTK_CONTAINER(fb), opt_btn(B[i].l, B[i].t, B[i].cb, GINT_TO_POINTER(B[i].arg)));
    gtk_box_pack_start(GTK_BOX(c), fb, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), c, FALSE, FALSE, 0);

    /* 4b. ship's manifest and logo (the About window) */
    gtk_box_pack_start(GTK_BOX(page), about_options_card(), FALSE, FALSE, 0);

    /* 5. browser tools (was: Browser Options menu) */
    opt_card("Browser tools", NULL, &c);
    GtkWidget *tr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(tr), opt_btn("Bookmarks drawer", "Open the library drawer (Ctrl+B)", G_CALLBACK(opt_bookmarks), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tr), opt_btn("Developer inspector", "Open or close the inspector for the current tab", G_CALLBACK(opt_inspector), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(c), tr, FALSE, FALSE, 0);
    O.hist_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(O.hist_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(O.hist_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(O.hist_view), GTK_WRAP_WORD_CHAR);
    GtkWidget *hb = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_box_pack_start(GTK_BOX(hb), opt_btn("Refresh", "Reload the log", G_CALLBACK(opt_hist_refresh), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), scrolled_with(O.hist_view, 180), TRUE, TRUE, 0);
    GtkWidget *he = expander_panel("Browsing history log", hb, FALSE);
    g_signal_connect(he, "notify::expanded", G_CALLBACK(opt_hist_expanded), NULL);
    gtk_box_pack_start(GTK_BOX(c), he, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(page), c, FALSE, FALSE, 0);

    O.upd = TRUE;
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(O.flag_radio[g_flag_mode]), TRUE);
    O.upd = FALSE;
    ex_refresh();
    opt_sync_security();
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_style_context_add_class(gtk_widget_get_style_context(sw), "acds-optscroll");
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(sw), GTK_SHADOW_NONE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    O.scroll = sw;
    gtk_container_add(GTK_CONTAINER(sw), page);
    return sw;
}
static void options_page_shown(void) {
    ex_refresh(); opt_sync_security(); hud_options_refresh_now();
    if (O.scroll) gtk_adjustment_set_value(gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(O.scroll)), 0);
}

static char *opt_css_for(const AcdsThemePalette *p) {
    return g_strdup_printf(
        ".acds-card { background-color: %1$s; border: 1px solid %2$s; border-radius: 12px; padding: 10px 12px; }\n"
        ".acds-card-title { font-weight: bold; font-size: 11pt; }\n"
        ".acds-card box, button.acds-choice box, button.acds-choice label, .acds-card list, .acds-card row { background-color: transparent; background-image: none; }\n"
        "button.acds-choice { background-image: none; background-color: %3$s; color: %4$s; border: 1px solid %2$s; border-radius: 10px; padding: 7px 10px; box-shadow: none; }\n"
        "button.acds-choice:hover { background-color: %5$s; }\n"
        "button.acds-choice:checked { background-color: %6$s; border-color: %7$s; }\n"
        "button.acds-choice:checked label { color: %8$s; }\n"
        "switch { background-color: %2$s; border-radius: 14px; }\n"
        "switch:checked { background-color: %6$s; }\n",
        p->view_bg, p->border, p->panel_bg, p->text_fg, p->hover_bg, p->accent, p->accent_hover, p->text_on_acc);
}
