/* acds_hud.inc - v18: security heads-up display, per-tab AI bulb and alert counters, event balloons, Ask AI.
 *
 *   Header bar   : "Freedom Network Navigator" and, under it, three live indicators (Pages, Files, Cookies) that show the
 *                  medium (yellow) and high (red) counts, plus an intensity strip for the last minute.  Hover for the first
 *                  details, click to open the Options page.
 *   Each tab     : a light bulb (AI off = dark, read only = white, interact = yellow) and two small counters that FLASH
 *                  when a medium (yellow) or high (red) event arrives and keep the running tally.
 *   Balloons     : every medium / high event pops a balloon for about two seconds: what it is, why it matters, Ask AI.
 *   Ask AI       : any event, any indicator or the whole list can be put to the assistant, which can also read the
 *                  browser's security data itself through its "security" tool.
 *   Options page : a Security card at the top lists the events with the same explanations.
 * Only observes: nothing here changes how a page loads.  Included after acds_header.inc. */

enum { HG_PAGES = 0, HG_FILES, HG_COOKIES, HG_N };
typedef struct { char *host, *cat, *detail; int sev, route; guint count, tab; gint64 last; } HudEv;

static struct {
    BrowserApp *app;
    GtkWidget *box, *pill[HG_N], *cnt[HG_N], *intensity, *name;
    GtkWidget *pop[HG_N];
    gboolean pop_in[HG_N];
    guint pop_show[HG_N], pop_hide[HG_N];
    guint cn[HG_N][4];
    guint recent_w;                              /* weighted events in the last minute */
    GQueue *queue;                               /* HudEv* waiting for a balloon */
    GtkWidget *bal;
    guint bal_src; gboolean bal_in;
    GHashTable *last_bal;                        /* key -> time of the last balloon for it */
    guint refresh_src;
    char *scope_site;                            /* Options card: NULL = all sites, else registrable domain */
    GtkWidget *oc_list, *oc_sum, *oc_scope_site, *oc_scope_all, *oc_low, *oc_status;
    gboolean upd;
} HUD;

static void hud_refresh(void);
static void hud_options_refresh(void);
static void hud_options_build(void);
static void hud_next_balloon(void);

/* ---------------------------------------------------------------- wording */
static int hud_group(const char *cat) { return !strcmp(cat, "cookie") ? HG_COOKIES : !strcmp(cat, "download") ? HG_FILES : HG_PAGES; }
static const char *hud_group_long(int g) { return g == HG_FILES ? "Downloads" : g == HG_COOKIES ? "Cookies" : "Web pages"; }

/* why it matters, in plain words */
static const char *hud_why_cat(const char *c) {
    static const char *T[][2] = {
        { "ssl", "The site's encryption certificate failed a check (expired, wrong name, untrusted or changed). Someone could be posing as the site or reading your traffic. Do not sign in or pay here." },
        { "cookie", "A cookie lacks safety flags or the site stores unusually many. That lets trackers follow you, or lets other sites read your session." },
        { "date", "The site's dates or clock disagree with yours. Wrong dates break certificates and can point to a fake or misconfigured server." },
        { "script", "A script on the page crashed or misbehaved. Usually just a broken site, but injected code can cause the same errors." },
        { "missing", "The page asked for things that do not exist. Some trackers and exploit kits probe a browser this way." },
        { "timeout", "The page hung or stopped answering. A slow network, or a server that is overloaded or deliberately stalling you." },
        { "timer", "Heavy background timing activity. It can mean mining or tracking loops that drain your computer." },
        { "net", "A network request failed. If it keeps happening it can mean blocking, tampering or a dead server." },
        { "http", "The server answered with an error (refused, forbidden or broken). Access was denied or the server is unhealthy." },
        { "resource", "A file the page needs did not load: an image, script or style. The page may be broken, blocked or altered." },
        { "mixed", "A secure page loaded something over plain http. That part can be read or changed by anyone on the path." },
        { "login", "A login form looks unsafe or loops (not https, repeated sign-ins). Your password could be exposed." },
        { "privacy", "The page asked for a sensitive permission or read hidden data (canvas, clipboard, camera). Common in fingerprinting." },
        { "browsing", "Unusual browsing behaviour such as popups, hidden frames or redirects." },
        { "blocked", "The content filter stopped something from loading. This is the shield working." },
        { "download", "A downloaded file was inspected and judged suspicious or dangerous (disguised type, embedded code, scripts)." },
    };
    for (guint i = 0; i < G_N_ELEMENTS(T); i++) if (!strcmp(T[i][0], c)) return T[i][1];
    return "The browser noticed something unusual on this site.";
}
static char *hud_why(const char *cat, int sev) {
    return g_strdup_printf("%s %s", hud_why_cat(cat), sev >= 3 ? "Rated HIGH: treat it as serious and leave unless you trust the site." : sev == 2 ? "Rated MEDIUM: worth a look, not necessarily dangerous." : "Low: for information.");
}
static const char *hud_sev_color(int s) { return s >= 3 ? "#ff4d4d" : s == 2 ? "#e6a100" : "#58a6ff"; }

static HudEv *hud_ev_copy(const Anomaly *a) {
    HudEv *e = g_new0(HudEv, 1);
    e->host = g_strdup(a->host); e->cat = g_strdup(a->cat); e->detail = g_strdup(a->detail);
    e->sev = a->sev; e->route = a->route; e->count = a->count; e->tab = a->tab; e->last = a->last;
    return e;
}
static HudEv *hud_ev_dup(const HudEv *s) {
    HudEv *e = g_new0(HudEv, 1); *e = *s;
    e->host = g_strdup(s->host); e->cat = g_strdup(s->cat); e->detail = g_strdup(s->detail);
    return e;
}
static void hud_ev_free(gpointer d) { HudEv *e = d; if (!e) return; g_free(e->host); g_free(e->cat); g_free(e->detail); g_free(e); }

/* ---------------------------------------------------------------- Ask AI */
static void hud_ask_ai(const char *prompt) {
    aipanel_show(TRUE);
    if (!A.enabled) { voice_note("The AI is off. Press the AI button (top left) to start it, then press Ask AI again."); return; }
    voice_submit(prompt, FALSE);
}
static void hud_ask_event(const HudEv *e) {
    char *why = hud_why(e->cat, e->sev);
    char *p = g_strdup_printf(
        "Explain this security event from my browser in plain language: what happened, why it is rated %s, whether I should worry, and what I should do. "
        "Site: %s. Category: %s. Event: %s. Seen %u time%s (tab %u, %s). The browser's own note: %s "
        "If you need more, use your security tool to list the alerts for this site.",
        sec_sev_name(e->sev), e->host, sec_cat_label(e->cat), e->detail, e->count, e->count == 1 ? "" : "s", e->tab,
        e->route == ROUTE_TOR ? "Tor" : e->route == ROUTE_ISOLATED ? "isolated" : "direct", why);
    hud_ask_ai(p);
    g_free(p); g_free(why);
}
/* the worst alerts of one site (NULL = all) or one indicator group (g >= 0) as a prompt */
static void hud_ask_scope(const char *site, int g) {
    GString *s = g_string_new(NULL);
    int n = 0;
    for (gint i = (gint)SEC.list->len - 1; i >= 0 && n < 12; i--) {
        Anomaly *a = SEC.list->pdata[i];
        if (a->sev < 2) continue;
        if (site && !sec_site_match(a, site)) continue;
        if (g >= 0 && hud_group(a->cat) != g) continue;
        g_string_append_printf(s, "- [%s] %s, %s: %s (x%u)\n", sec_sev_name(a->sev), a->host, sec_cat_label(a->cat), a->detail, a->count);
        n++;
    }
    char *p;
    if (!n) p = g_strdup_printf("My browser's security HUD shows no medium or high alerts%s%s. Briefly tell me what the Pages, Files and Cookies indicators mean and what I should watch for.",
                                site ? " for " : "", site ? site : "");
    else p = g_strdup_printf("These are the current medium and high security alerts from my browser (%s). Explain in plain language what is going on, say which matter most and why, and what I should do.\n%s"
                             "You can use your security tool for more detail.", site ? site : (g >= 0 ? hud_group_long(g) : "all sites"), s->str);
    hud_ask_ai(p);
    g_free(p); g_string_free(s, TRUE);
}

/* ---------------------------------------------------------------- opening the Options page */
static void hud_open_options(const char *site) {
    g_free(HUD.scope_site); HUD.scope_site = site ? g_strdup(site) : NULL;
    show_right_page(HUD.app, "opts");
    options_page_shown();
}

/* ---------------------------------------------------------------- counting */
static void hud_recount(void) {
    memset(HUD.cn, 0, sizeof HUD.cn);
    HUD.recent_w = 0;
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    if (!SEC.list) return;
    for (guint i = 0; i < SEC.list->len; i++) {
        Anomaly *a = SEC.list->pdata[i];
        int g = hud_group(a->cat);
        HUD.cn[g][CLAMP(a->sev, 0, 3)]++;
        if (a->sev >= 2 && now - a->last < 60) HUD.recent_w += a->sev >= 3 ? 3 : 1;
    }
}
static gboolean hud_intensity_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    int W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w), n = 14;
    double level = MIN(1.0, HUD.recent_w / 12.0);
    int lit = (int)ceil(level * n);
    double sw = (W - (n - 1) * 2.0) / n;
    for (int i = 0; i < n; i++) {
        double f = (double)i / (n - 1), r, g, b;
        if (f < 0.5) { r = 0.25 + f * 2 * 0.75; g = 0.85; b = 0.3; } else { r = 1.0; g = 0.85 - (f - 0.5) * 2 * 0.6; b = 0.25; }
        cairo_set_source_rgba(cr, r, g, b, i < lit ? 1.0 : 0.20);
        cairo_rectangle(cr, i * (sw + 2.0), 0, sw, H); cairo_fill(cr);
    }
    return FALSE;
}
static void hud_update_pill(int g) {
    guint m = HUD.cn[g][2], h = HUD.cn[g][3];
    GtkStyleContext *sc = gtk_widget_get_style_context(HUD.pill[g]);
    gtk_style_context_remove_class(sc, "hud-med"); gtk_style_context_remove_class(sc, "hud-high");
    if (h) gtk_style_context_add_class(sc, "hud-high"); else if (m) gtk_style_context_add_class(sc, "hud-med");
    char *mk = (m || h) ? g_strdup_printf("<span foreground='#ffc83d'>\xE2\x97\x8F</span>%u <span foreground='#ff5a5a'>\xE2\x97\x8F</span>%u", m, h)
                        : g_strdup("<span foreground='#4cd964'>\xE2\x9C\x93</span> 0");
    gtk_label_set_markup(GTK_LABEL(HUD.cnt[g]), mk); g_free(mk);
}
static void hud_refresh(void) {
    if (!HUD.box) return;
    hud_recount();
    for (int g = 0; g < HG_N; g++) hud_update_pill(g);
    char *tip = g_strdup_printf("Last minute: %u weighted medium/high events. Green = quiet, red = busy.", HUD.recent_w);
    gtk_widget_set_tooltip_text(HUD.intensity, tip); g_free(tip);
    gtk_widget_queue_draw(HUD.intensity);
    hud_options_refresh();
}
static gboolean hud_refresh_cb(gpointer d) { HUD.refresh_src = 0; hud_refresh(); return G_SOURCE_REMOVE; }
static void hud_schedule(void) { if (!HUD.refresh_src) HUD.refresh_src = g_timeout_add(250, hud_refresh_cb, NULL); }

/* ---------------------------------------------------------------- pill popovers (hover for the first details) */
static void hud_pop_btn_options(GtkButton *b, gpointer d) { hud_open_options(NULL); }
static void hud_pop_btn_ask(GtkButton *b, gpointer d) { hud_ask_scope(NULL, GPOINTER_TO_INT(d)); }
static GtkWidget *hud_small_btn(const char *l, const char *tip, GCallback cb, gpointer d) {
    GtkWidget *b = gtk_button_new_with_label(l);
    gtk_widget_set_tooltip_text(b, tip); gtk_widget_set_focus_on_click(b, FALSE);
    g_signal_connect(b, "clicked", cb, d);
    return b;
}
static GtkWidget *hud_pop_content(int g) {
    GtkWidget *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_container_set_border_width(GTK_CONTAINER(v), 10);
    char *t = g_markup_printf_escaped("<b>%s</b>   <span foreground='#ff5a5a'><b>%u</b> high</span>   <span foreground='#e6a100'><b>%u</b> medium</span>   %u low",
                                      hud_group_long(g), HUD.cn[g][3], HUD.cn[g][2], HUD.cn[g][1]);
    GtkWidget *h = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(h), t); g_free(t);
    gtk_label_set_xalign(GTK_LABEL(h), 0);
    gtk_box_pack_start(GTK_BOX(v), h, FALSE, FALSE, 0);
    int n = 0;
    for (gint i = (gint)SEC.list->len - 1; i >= 0 && n < 5; i--) {
        Anomaly *a = SEC.list->pdata[i];
        if (a->sev < 2 || hud_group(a->cat) != g) continue;
        char *m = g_markup_printf_escaped("<span foreground='%s'>\xE2\x97\x8F</span> <b>%s</b>  %s", hud_sev_color(a->sev), a->host, a->detail);
        GtkWidget *l = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(l), m); g_free(m);
        gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END); gtk_label_set_max_width_chars(GTK_LABEL(l), 60);
        gtk_box_pack_start(GTK_BOX(v), l, FALSE, FALSE, 0);
        if (n == 0) {
            char *w = hud_why(a->cat, a->sev);
            GtkWidget *wl = gtk_label_new(w); g_free(w);
            gtk_label_set_xalign(GTK_LABEL(wl), 0); gtk_label_set_line_wrap(GTK_LABEL(wl), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(wl), 58);
            gtk_widget_set_opacity(wl, 0.8);
            gtk_box_pack_start(GTK_BOX(v), wl, FALSE, FALSE, 2);
        }
        n++;
    }
    if (!n) {
        GtkWidget *l = gtk_label_new(g == HG_FILES ? "No suspicious downloads. Every file is inspected in the vault." : g == HG_COOKIES ? "No risky cookies seen." : "No medium or high alerts on any page.");
        gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_box_pack_start(GTK_BOX(v), l, FALSE, FALSE, 0);
    }
    GtkWidget *bb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(bb), hud_small_btn("Details in Options", "Open the Options page: every event with explanations", G_CALLBACK(hud_pop_btn_options), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(bb), hud_small_btn("Ask AI", "Ask the assistant to explain these alerts", G_CALLBACK(hud_pop_btn_ask), GINT_TO_POINTER(g)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(v), bb, FALSE, FALSE, 2);
    gtk_widget_show_all(v);
    return v;
}
static gboolean hud_pop_show_cb(gpointer d) {
    int g = GPOINTER_TO_INT(d);
    HUD.pop_show[g] = 0;
    GtkWidget *old = gtk_bin_get_child(GTK_BIN(HUD.pop[g]));
    if (old) gtk_widget_destroy(old);
    hud_recount();
    gtk_container_add(GTK_CONTAINER(HUD.pop[g]), hud_pop_content(g));
    gtk_popover_popup(GTK_POPOVER(HUD.pop[g]));
    return G_SOURCE_REMOVE;
}
static gboolean hud_pop_hide_cb(gpointer d) {
    int g = GPOINTER_TO_INT(d);
    HUD.pop_hide[g] = 0;
    if (!HUD.pop_in[g]) gtk_popover_popdown(GTK_POPOVER(HUD.pop[g]));
    return G_SOURCE_REMOVE;
}
static void hud_pop_cancel(int g) {
    if (HUD.pop_hide[g]) { g_source_remove(HUD.pop_hide[g]); HUD.pop_hide[g] = 0; }
    if (HUD.pop_show[g]) { g_source_remove(HUD.pop_show[g]); HUD.pop_show[g] = 0; }
}
static gboolean hud_pill_enter(GtkWidget *w, GdkEventCrossing *e, gpointer d) {
    int g = GPOINTER_TO_INT(d);
    hud_pop_cancel(g);
    if (!gtk_widget_get_visible(HUD.pop[g])) HUD.pop_show[g] = g_timeout_add(140, hud_pop_show_cb, d);
    return FALSE;
}
static gboolean hud_pill_leave(GtkWidget *w, GdkEventCrossing *e, gpointer d) {
    int g = GPOINTER_TO_INT(d);
    if (HUD.pop_show[g]) { g_source_remove(HUD.pop_show[g]); HUD.pop_show[g] = 0; }
    if (!HUD.pop_hide[g]) HUD.pop_hide[g] = g_timeout_add(450, hud_pop_hide_cb, d);
    return FALSE;
}
static gboolean hud_pop_enter(GtkWidget *w, GdkEventCrossing *e, gpointer d) { int g = GPOINTER_TO_INT(d); HUD.pop_in[g] = TRUE; hud_pop_cancel(g); return FALSE; }
static gboolean hud_pop_leave(GtkWidget *w, GdkEventCrossing *e, gpointer d) {
    int g = GPOINTER_TO_INT(d);
    if (e->detail == GDK_NOTIFY_INFERIOR) return FALSE;
    HUD.pop_in[g] = FALSE;
    if (!HUD.pop_hide[g]) HUD.pop_hide[g] = g_timeout_add(350, hud_pop_hide_cb, d);
    return FALSE;
}
static gboolean hud_pill_click(GtkWidget *w, GdkEventButton *e, gpointer d) {
    if (e->button != 1) return FALSE;
    hud_pop_cancel(GPOINTER_TO_INT(d));
    gtk_popover_popdown(GTK_POPOVER(HUD.pop[GPOINTER_TO_INT(d)]));
    hud_open_options(NULL);
    return TRUE;
}

/* ---------------------------------------------------------------- balloons (2 seconds, then the next) */
static void hud_bal_hide(void) {
    if (HUD.bal_src) { g_source_remove(HUD.bal_src); HUD.bal_src = 0; }
    if (HUD.bal) gtk_popover_popdown(GTK_POPOVER(HUD.bal));
    hud_next_balloon();
}
static gboolean hud_bal_timeout(gpointer d) { HUD.bal_src = 0; if (HUD.bal_in) return G_SOURCE_REMOVE; hud_bal_hide(); return G_SOURCE_REMOVE; }
static gboolean hud_bal_enter(GtkWidget *w, GdkEventCrossing *e, gpointer d) { HUD.bal_in = TRUE; if (HUD.bal_src) { g_source_remove(HUD.bal_src); HUD.bal_src = 0; } return FALSE; }
static gboolean hud_bal_leave(GtkWidget *w, GdkEventCrossing *e, gpointer d) {
    if (e->detail == GDK_NOTIFY_INFERIOR) return FALSE;
    HUD.bal_in = FALSE;
    if (!HUD.bal_src) HUD.bal_src = g_timeout_add(1200, hud_bal_timeout, NULL);
    return FALSE;
}
static void hud_bal_ask(GtkButton *b, gpointer d) { hud_ask_event(g_object_get_data(G_OBJECT(b), "ev")); hud_bal_hide(); }
static void hud_bal_more(GtkButton *b, gpointer d) { HudEv *e = g_object_get_data(G_OBJECT(b), "ev"); char *r = e ? registrable(e->host) : NULL; hud_bal_hide(); hud_open_options(r); g_free(r); }
static void hud_next_balloon(void) {
    if (HUD.bal_src || !HUD.queue || g_queue_is_empty(HUD.queue) || !HUD.box || !gtk_widget_get_mapped(HUD.box)) return;
    HudEv *e = g_queue_pop_head(HUD.queue);
    if (!HUD.bal) {
        HUD.bal = gtk_popover_new(HUD.box);
        gtk_popover_set_modal(GTK_POPOVER(HUD.bal), FALSE);
        gtk_popover_set_position(GTK_POPOVER(HUD.bal), GTK_POS_BOTTOM);
        gtk_widget_add_events(HUD.bal, GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK);
        g_signal_connect(HUD.bal, "enter-notify-event", G_CALLBACK(hud_bal_enter), NULL);
        g_signal_connect(HUD.bal, "leave-notify-event", G_CALLBACK(hud_bal_leave), NULL);
    }
    GtkWidget *old = gtk_bin_get_child(GTK_BIN(HUD.bal));
    if (old) gtk_widget_destroy(old);
    GtkWidget *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(v), 10);
    char *t = g_markup_printf_escaped("<span foreground='%s'><b>%s</b></span>  <b>%s</b>  \xC2\xB7  %s%s", hud_sev_color(e->sev), e->sev >= 3 ? "HIGH" : "MEDIUM", e->host, sec_cat_label(e->cat),
                                      e->count > 1 ? "  (repeated)" : "");
    GtkWidget *h = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(h), t); g_free(t);
    gtk_label_set_xalign(GTK_LABEL(h), 0);
    GtkWidget *d = gtk_label_new(e->detail);
    gtk_label_set_xalign(GTK_LABEL(d), 0); gtk_label_set_line_wrap(GTK_LABEL(d), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(d), 58);
    char *w = hud_why(e->cat, e->sev);
    GtkWidget *wl = gtk_label_new(w); g_free(w);
    gtk_label_set_xalign(GTK_LABEL(wl), 0); gtk_label_set_line_wrap(GTK_LABEL(wl), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(wl), 58); gtk_widget_set_opacity(wl, 0.8);
    GtkWidget *bb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *ask = hud_small_btn("Ask AI", "Ask the assistant to explain this event", G_CALLBACK(hud_bal_ask), NULL);
    GtkWidget *more = hud_small_btn("Details in Options", "Open the Options page for this site", G_CALLBACK(hud_bal_more), NULL);
    g_object_set_data_full(G_OBJECT(ask), "ev", hud_ev_dup(e), hud_ev_free);
    g_object_set_data_full(G_OBJECT(more), "ev", hud_ev_dup(e), hud_ev_free);
    gtk_box_pack_start(GTK_BOX(bb), ask, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(bb), more, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(v), h, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), d, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(v), wl, FALSE, FALSE, 2); gtk_box_pack_start(GTK_BOX(v), bb, FALSE, FALSE, 2);
    gtk_widget_show_all(v);
    gtk_container_add(GTK_CONTAINER(HUD.bal), v);
    gtk_popover_popup(GTK_POPOVER(HUD.bal));
    HUD.bal_src = g_timeout_add(2000, hud_bal_timeout, NULL);
    hud_ev_free(e);
}
static void hud_balloon_add(const Anomaly *a) {
    if (!HUD.queue) return;
    while (g_queue_get_length(HUD.queue) >= 6) hud_ev_free(g_queue_pop_head(HUD.queue));
    g_queue_push_tail(HUD.queue, hud_ev_copy(a));
    hud_next_balloon();
}

/* ---------------------------------------------------------------- per-tab widgets: AI bulb, medium / high counters */
static BrowserTab *hud_find_tab(guint serial) {
    if (!HUD.app || !HUD.app->notebook || !serial) return NULL;
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(HUD.app->notebook)); i++) { BrowserTab *t = tab_at(HUD.app, i); if (t && t->serial == serial) return t; }
    return NULL;
}
static BrowserTab *hud_find_tab_host(const char *host) {
    char *r = host ? registrable(host) : NULL;
    BrowserTab *hit = NULL;
    if (r) for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(HUD.app->notebook)) && !hit; i++) {
        BrowserTab *t = tab_at(HUD.app, i); if (!t) continue;
        char *h = tab_host(t), *tr = h ? registrable(h) : NULL;
        if (tr && !strcmp(tr, r)) hit = t;
        g_free(h); g_free(tr);
    }
    g_free(r);
    return hit;
}
static const char *hud_ai_name(int l) { return l == 0 ? "off" : l == 1 ? "read only" : "interact"; }
static gboolean hud_bulb_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    int lvl = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(w), "lvl"));
    double W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w);
    double cx = W / 2, cy = H * 0.38, r = MIN(W, H) * 0.34;
    if (lvl == 2) {                                   /* lit: yellow with a glow */
        cairo_pattern_t *g = cairo_pattern_create_radial(cx, cy, r * 0.4, cx, cy, r * 2.0);
        cairo_pattern_add_color_stop_rgba(g, 0, 1, 0.85, 0.1, 0.65); cairo_pattern_add_color_stop_rgba(g, 1, 1, 0.85, 0.1, 0);
        cairo_set_source(cr, g); cairo_paint(cr); cairo_pattern_destroy(g);
    }
    cairo_arc(cr, cx, cy, r, 0, 2 * M_PI);
    if (lvl == 2) cairo_set_source_rgb(cr, 1.0, 0.85, 0.1); else if (lvl == 1) cairo_set_source_rgb(cr, 0.95, 0.96, 0.95); else cairo_set_source_rgba(cr, 0.35, 0.37, 0.39, 0.85);
    cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr, 0, 0, 0, lvl == 0 ? 0.55 : 0.45); cairo_set_line_width(cr, 1.0); cairo_stroke(cr);
    /* neck and base */
    double bw = r * 1.1, by = cy + r * 0.85;
    cairo_set_source_rgba(cr, 0.3, 0.3, 0.3, lvl == 0 ? 0.7 : 0.95);
    cairo_rectangle(cr, cx - bw / 2, by, bw, r * 0.45); cairo_fill(cr);
    cairo_rectangle(cr, cx - bw * 0.35, by + r * 0.6, bw * 0.7, r * 0.3); cairo_fill(cr);
    /* filament */
    cairo_set_source_rgba(cr, 0, 0, 0, lvl == 0 ? 0.35 : 0.5); cairo_set_line_width(cr, 0.9);
    cairo_move_to(cr, cx - r * 0.35, cy + r * 0.55); cairo_line_to(cr, cx - r * 0.2, cy - r * 0.1); cairo_line_to(cr, cx + r * 0.2, cy - r * 0.1); cairo_line_to(cr, cx + r * 0.35, cy + r * 0.55); cairo_stroke(cr);
    if (lvl == 0) {                                   /* off: a slash */
        cairo_set_source_rgba(cr, 0.8, 0.2, 0.2, 0.9); cairo_set_line_width(cr, 1.6);
        cairo_move_to(cr, W * 0.2, H * 0.9); cairo_line_to(cr, W * 0.8, H * 0.1); cairo_stroke(cr);
    }
    return FALSE;
}
static void hud_tab_update_ev(BrowserTab *t) {
    if (!t->ev_med) return;
    char b[16];
    g_snprintf(b, sizeof b, "%u", t->n_med);  gtk_label_set_text(GTK_LABEL(gtk_bin_get_child(GTK_BIN(t->ev_med))), b);
    g_snprintf(b, sizeof b, "%u", t->n_high); gtk_label_set_text(GTK_LABEL(gtk_bin_get_child(GTK_BIN(t->ev_high))), b);
    gtk_widget_set_visible(t->ev_med, t->n_med > 0);
    gtk_widget_set_visible(t->ev_high, t->n_high > 0);
    char *tip = g_strdup_printf("This tab: %u medium and %u high security events. Click to see them in Options.", t->n_med, t->n_high);
    gtk_widget_set_tooltip_text(t->ev_med, tip); gtk_widget_set_tooltip_text(t->ev_high, tip); g_free(tip);
}
static gboolean hud_flash_cb(gpointer d) {
    BrowserTab *t = d;
    t->flash_left--;
    gboolean on = t->flash_left > 0 && (t->flash_left & 1);
    GtkWidget *w[2] = { t->ev_med, t->ev_high };
    for (int i = 0; i < 2; i++) {
        GtkStyleContext *sc = gtk_widget_get_style_context(w[i]);
        if (on) gtk_style_context_add_class(sc, "ev-flash"); else gtk_style_context_remove_class(sc, "ev-flash");
    }
    if (t->flash_left <= 0) { t->flash_src = 0; return G_SOURCE_REMOVE; }
    return G_SOURCE_CONTINUE;
}
static void hud_tab_flash(BrowserTab *t) {
    t->flash_left = 22;
    if (!t->flash_src) t->flash_src = g_timeout_add(280, hud_flash_cb, t);
}
static void hud_tab_closing(BrowserTab *t) { if (t->flash_src) { g_source_remove(t->flash_src); t->flash_src = 0; } }
static void hud_tab_refresh_bulb(BrowserTab *t) {
    if (!t->ai_bulb) return;
    int l = tab_ai_level(t);
    if (GPOINTER_TO_INT(g_object_get_data(G_OBJECT(t->ai_bulb), "lvl")) == l && g_object_get_data(G_OBJECT(t->ai_bulb), "set")) return;
    g_object_set_data(G_OBJECT(t->ai_bulb), "lvl", GINT_TO_POINTER(l));
    g_object_set_data(G_OBJECT(t->ai_bulb), "set", GINT_TO_POINTER(1));
    char *tip = g_strdup_printf("AI assistant on this tab: %s%s. Click to change (right-click the tab for more).", hud_ai_name(l), t->ai_ovr ? " (this tab only; not saved)" : "");
    gtk_widget_set_tooltip_text(t->ai_bulb, tip); g_free(tip);
    gtk_widget_queue_draw(t->ai_bulb);
}

/* the AI group of the tab menu: three check items and Save as default for this site */
static void hud_ai_item(GtkMenuItem *mi, gpointer d) {
    BrowserTab *t = d; int l = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(mi), "lvl"));
    t->ai_ovr = l + 1;
    hud_tab_refresh_bulb(t);
    char *m = g_strdup_printf("AI assistant on tab %u: %s (this tab only until you save it as the site default).", t->serial, hud_ai_name(l));
    append_security_log(t->app, "AI ACCESS", m, 0); g_free(m);
}
static gboolean hud_site_rule(BrowserTab *t, SitePolicy **out) {
    char *h = tab_host(t); SitePolicy *p = policy_lookup(t->app, h); g_free(h);
    gboolean ex = !p->builtin && g_hash_table_lookup(t->app->policies, p->host) == p && strcmp(p->host, "*");
    if (out) *out = p;
    return ex;
}
static void hud_ai_save(GtkMenuItem *mi, gpointer d) {
    BrowserTab *t = d; BrowserApp *app = t->app;
    int l = tab_ai_level(t);
    SitePolicy *p = NULL;
    gboolean saved = hud_site_rule(t, &p) && p->ai == l && l != 1;
    A.app = app;
    p = ai_policy_for_edit(t);
    p->ai = saved ? 1 : l;                                /* checked -> undo: back to the default (read only) */
    p->rev = ++app->policy_rev;
    policies_save(app); site_saved_refresh(app);
    t->ai_ovr = 0;
    g_free(t->applied_key); t->applied_key = NULL; policy_apply(t, NULL, TRUE, FALSE);
    hud_tab_refresh_bulb(t);
    char *m = g_strdup_printf("AI assistant default for %s: %s.", p->host, hud_ai_name(p->ai));
    append_security_log(app, "AI ACCESS", m, 0); g_free(m);
}
static void hud_clear_tally(GtkMenuItem *mi, gpointer d) { BrowserTab *t = d; t->n_med = t->n_high = 0; hud_tab_update_ev(t); }
static void hud_site_events(GtkMenuItem *mi, gpointer d) {
    BrowserTab *t = d; char *h = tab_host(t), *r = h ? registrable(h) : NULL;
    hud_open_options(r); g_free(h); g_free(r);
}
static void hud_ask_site(GtkMenuItem *mi, gpointer d) {
    BrowserTab *t = d; char *h = tab_host(t), *r = h ? registrable(h) : NULL;
    hud_ask_scope(r, -1); g_free(h); g_free(r);
}
static void hud_ai_menu_items(GtkWidget *menu, BrowserTab *t) {
    int cur = tab_ai_level(t);
    GtkWidget *hd = gtk_menu_item_new_with_label("AI assistant on this tab");
    gtk_widget_set_sensitive(hd, FALSE);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), hd);
    static const char *L[3] = { "Off: it cannot see or touch this tab", "Read only: it may read, clicking and typing asks you", "Interact: it may click and type here" };
    for (int i = 0; i < 3; i++) {
        GtkWidget *mi = gtk_check_menu_item_new_with_label(L[i]);
        gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(mi), i == cur);
        g_object_set_data(G_OBJECT(mi), "lvl", GINT_TO_POINTER(i));
        g_signal_connect(mi, "activate", G_CALLBACK(hud_ai_item), t);
        gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
    }
    SitePolicy *p = NULL;
    gboolean saved = hud_site_rule(t, &p) && p->ai == cur && cur != 1 && !t->ai_ovr;
    GtkWidget *sv = gtk_check_menu_item_new_with_label("Save as default for this site");
    gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(sv), saved);
    g_signal_connect(sv, "activate", G_CALLBACK(hud_ai_save), t);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), sv);
}
static void hud_tab_menu_items(GtkWidget *menu, BrowserTab *t) {
    hud_ai_menu_items(menu, t);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
    GtkWidget *a = gtk_menu_item_new_with_label("Security events for this site (Options)");
    g_signal_connect(a, "activate", G_CALLBACK(hud_site_events), t); gtk_menu_shell_append(GTK_MENU_SHELL(menu), a);
    GtkWidget *b = gtk_menu_item_new_with_label("Ask AI about this site's alerts");
    g_signal_connect(b, "activate", G_CALLBACK(hud_ask_site), t); gtk_menu_shell_append(GTK_MENU_SHELL(menu), b);
    GtkWidget *c = gtk_menu_item_new_with_label("Clear this tab's alert counters");
    g_signal_connect(c, "activate", G_CALLBACK(hud_clear_tally), t); gtk_menu_shell_append(GTK_MENU_SHELL(menu), c);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
}
static gboolean hud_bulb_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    if (e->button != 1) return FALSE;
    BrowserTab *t = d;
    GtkWidget *m = gtk_menu_new();
    hud_ai_menu_items(m, t);
    g_signal_connect(m, "deactivate", G_CALLBACK(tab_menu_done), NULL);
    gtk_widget_show_all(m);
    gtk_menu_popup_at_widget(GTK_MENU(m), w, GDK_GRAVITY_SOUTH_WEST, GDK_GRAVITY_NORTH_WEST, (GdkEvent *)e);
    return TRUE;
}
static gboolean hud_ev_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    if (e->button != 1) return FALSE;
    BrowserTab *t = d; char *h = tab_host(t), *r = h ? registrable(h) : NULL;
    hud_open_options(r); g_free(h); g_free(r);
    return TRUE;
}
/* called once per tab while its header is built; the widgets sit between the country chip and the title */
static void hud_tab_decorate(BrowserTab *t) {
    GtkWidget *da = gtk_drawing_area_new();
    gtk_widget_set_size_request(da, 15, 20);
    g_signal_connect(da, "draw", G_CALLBACK(hud_bulb_draw), NULL);
    GtkWidget *eb = gtk_event_box_new();
    gtk_event_box_set_visible_window(GTK_EVENT_BOX(eb), FALSE);
    gtk_container_add(GTK_CONTAINER(eb), da);
    gtk_widget_set_valign(eb, GTK_ALIGN_CENTER);
    gtk_widget_add_events(eb, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(eb, "button-press-event", G_CALLBACK(hud_bulb_press), t);
    t->ai_bulb = da;
    g_object_set_data(G_OBJECT(da), "tab", t);
    gtk_widget_show_all(eb);
    gtk_box_pack_start(GTK_BOX(t->tab_hbox), eb, FALSE, FALSE, 0);
    const char *cls[2] = { "tab-ev-med", "tab-ev-high" };
    GtkWidget **slot[2] = { &t->ev_med, &t->ev_high };
    for (int i = 0; i < 2; i++) {
        GtkWidget *e = gtk_event_box_new(), *l = gtk_label_new("0");
        gtk_container_add(GTK_CONTAINER(e), l);
        gtk_style_context_add_class(gtk_widget_get_style_context(e), "tab-ev");
        gtk_style_context_add_class(gtk_widget_get_style_context(e), cls[i]);
        gtk_widget_set_valign(e, GTK_ALIGN_CENTER);
        gtk_widget_add_events(e, GDK_BUTTON_PRESS_MASK);
        g_signal_connect(e, "button-press-event", G_CALLBACK(hud_ev_press), t);
        gtk_widget_show_all(e);
        gtk_widget_set_no_show_all(e, TRUE);
        gtk_widget_hide(e);
        gtk_box_pack_start(GTK_BOX(t->tab_hbox), e, FALSE, FALSE, 0);
        *slot[i] = e;
    }
    hud_tab_refresh_bulb(t);
}

/* ---------------------------------------------------------------- the feed from the anomaly engine */
static void hud_on_anomaly(BrowserApp *app, gpointer ap, guint tab, gboolean fresh) {
    Anomaly *a = ap;
    if (!HUD.box) return;
    if (a->sev >= 2) {
        BrowserTab *t = hud_find_tab(tab);
        if (!t) t = hud_find_tab_host(a->host);
        if (t) { if (a->sev >= 3) t->n_high++; else t->n_med++; hud_tab_update_ev(t); hud_tab_flash(t); }
        gint64 now = g_get_real_time() / G_USEC_PER_SEC;
        char *key = g_strdup_printf("%s|%s|%s", a->host, a->cat, a->detail);
        gint64 last = GPOINTER_TO_SIZE(g_hash_table_lookup(HUD.last_bal, key));
        if (fresh || now - last > 20) { hud_balloon_add(a); g_hash_table_insert(HUD.last_bal, key, GSIZE_TO_POINTER((gsize)now)); }
        else g_free(key);
    }
    hud_schedule();
}

/* ---------------------------------------------------------------- the HUD in the header bar */
static GtkWidget *hud_pill_new(int g) {
    GtkWidget *eb = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(eb), "hud-pill");
    gtk_widget_set_size_request(eb, 88, -1);
    GtkWidget *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *cap = gtk_label_new(g == HG_PAGES ? "PAGES" : g == HG_FILES ? "FILES" : "COOKIES");
    HUD.cnt[g] = gtk_label_new("");
    gtk_label_set_use_markup(GTK_LABEL(HUD.cnt[g]), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(cap), "hud-cap");
    gtk_style_context_add_class(gtk_widget_get_style_context(HUD.cnt[g]), "hud-cnt");
    gtk_box_pack_start(GTK_BOX(v), cap, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(v), HUD.cnt[g], FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(eb), v);
    gtk_widget_add_events(eb, GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK | GDK_BUTTON_PRESS_MASK);
    g_signal_connect(eb, "enter-notify-event", G_CALLBACK(hud_pill_enter), GINT_TO_POINTER(g));
    g_signal_connect(eb, "leave-notify-event", G_CALLBACK(hud_pill_leave), GINT_TO_POINTER(g));
    g_signal_connect(eb, "button-press-event", G_CALLBACK(hud_pill_click), GINT_TO_POINTER(g));
    HUD.pop[g] = gtk_popover_new(eb);
    gtk_popover_set_modal(GTK_POPOVER(HUD.pop[g]), FALSE);
    gtk_popover_set_position(GTK_POPOVER(HUD.pop[g]), GTK_POS_BOTTOM);
    gtk_widget_add_events(HUD.pop[g], GDK_ENTER_NOTIFY_MASK | GDK_LEAVE_NOTIFY_MASK);
    g_signal_connect(HUD.pop[g], "enter-notify-event", G_CALLBACK(hud_pop_enter), GINT_TO_POINTER(g));
    g_signal_connect(HUD.pop[g], "leave-notify-event", G_CALLBACK(hud_pop_leave), GINT_TO_POINTER(g));
    gtk_widget_set_tooltip_text(eb, NULL);
    return eb;
}
static gboolean hud_tick(gpointer d) {
    if (!HUD.app || !HUD.app->notebook) return G_SOURCE_CONTINUE;
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(HUD.app->notebook)); i++) { BrowserTab *t = tab_at(HUD.app, i); if (t) hud_tab_refresh_bulb(t); }
    guint before = HUD.recent_w;
    hud_recount();
    if (before != HUD.recent_w) hud_refresh();
    /* a red indicator breathes while something happened in the last minute */
    for (int g = 0; g < HG_N; g++) {
        GtkStyleContext *sc = gtk_widget_get_style_context(HUD.pill[g]);
        if (HUD.cn[g][3] && HUD.recent_w && (g_get_monotonic_time() / 600000) % 2) gtk_style_context_add_class(sc, "hud-pulse"); else gtk_style_context_remove_class(sc, "hud-pulse");
    }
    hud_next_balloon();
    return G_SOURCE_CONTINUE;
}
static GtkWidget *hud_build(BrowserApp *app) {
    HUD.app = app;
    HUD.queue = g_queue_new();
    HUD.last_bal = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    HUD.box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_valign(HUD.box, GTK_ALIGN_CENTER);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    for (int g = 0; g < HG_N; g++) { HUD.pill[g] = hud_pill_new(g); gtk_box_pack_start(GTK_BOX(row), HUD.pill[g], TRUE, TRUE, 0); }
    HUD.intensity = gtk_drawing_area_new();
    gtk_widget_set_size_request(HUD.intensity, -1, 6);
    g_signal_connect(HUD.intensity, "draw", G_CALLBACK(hud_intensity_draw), NULL);
    gtk_box_pack_start(GTK_BOX(HUD.box), row, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(HUD.box), HUD.intensity, FALSE, FALSE, 1);
    gtk_widget_show_all(HUD.box);
    hud_refresh();
    g_timeout_add(1000, hud_tick, NULL);
    return HUD.box;
}

/* ---------------------------------------------------------------- Options page: Security events card */
static void hud_oc_row_ask(GtkButton *b, gpointer d) { hud_ask_event(g_object_get_data(G_OBJECT(b), "ev")); }
static GtkWidget *hud_oc_row(const Anomaly *a) {
    GtkWidget *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_container_set_border_width(GTK_CONTAINER(v), 6);
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    char *t = g_markup_printf_escaped("<span foreground='%s'><b>%s</b></span>  <b>%s</b>  \xC2\xB7  %s  \xC2\xB7  x%u", hud_sev_color(a->sev), a->sev >= 3 ? "HIGH" : a->sev == 2 ? "MEDIUM" : "low",
                                      a->host, sec_cat_label(a->cat), a->count);
    GtkWidget *l = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(l), t); g_free(t);
    gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
    GtkWidget *ask = hud_small_btn("Ask AI", "Ask the assistant to explain this event", G_CALLBACK(hud_oc_row_ask), NULL);
    g_object_set_data_full(G_OBJECT(ask), "ev", hud_ev_copy(a), hud_ev_free);
    gtk_box_pack_start(GTK_BOX(top), l, TRUE, TRUE, 0); gtk_box_pack_end(GTK_BOX(top), ask, FALSE, FALSE, 0);
    GtkWidget *d = gtk_label_new(a->detail);
    gtk_label_set_xalign(GTK_LABEL(d), 0); gtk_label_set_line_wrap(GTK_LABEL(d), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(d), 52);
    char *w = hud_why(a->cat, a->sev);
    GtkWidget *wl = gtk_label_new(w); g_free(w);
    gtk_label_set_xalign(GTK_LABEL(wl), 0); gtk_label_set_line_wrap(GTK_LABEL(wl), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(wl), 52); gtk_widget_set_opacity(wl, 0.75);
    gtk_box_pack_start(GTK_BOX(v), top, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), d, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), wl, FALSE, FALSE, 0);
    return v;
}
static void hud_options_build(void) {
    if (!HUD.oc_list) return;
    HUD.upd = TRUE;
    gboolean site = HUD.scope_site != NULL;
    if (site) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(HUD.oc_scope_site), TRUE); else gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(HUD.oc_scope_all), TRUE);
    HUD.upd = FALSE;
    char *lbl = g_strdup_printf("This site: %s", HUD.scope_site ? HUD.scope_site : "(pick one with a tab's right-click menu)");
    gtk_button_set_label(GTK_BUTTON(HUD.oc_scope_site), lbl); g_free(lbl);
    GList *ch = gtk_container_get_children(GTK_CONTAINER(HUD.oc_list));
    for (GList *l = ch; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(ch);
    gboolean low = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(HUD.oc_low));
    guint n[4] = { 0, 0, 0, 0 }, shown = 0;
    for (gint i = (gint)SEC.list->len - 1; i >= 0; i--) {
        Anomaly *a = SEC.list->pdata[i];
        if (site && !sec_site_match(a, HUD.scope_site)) continue;
        n[a->sev]++;
        if (a->sev < (low ? 1 : 2) || shown >= 40) continue;
        gtk_list_box_insert(GTK_LIST_BOX(HUD.oc_list), hud_oc_row(a), -1); shown++;
    }
    if (!shown) {
        GtkWidget *l = gtk_label_new(site ? "No events for this site." : "All quiet: no medium or high events so far.");
        gtk_widget_set_margin_top(l, 8); gtk_widget_set_margin_bottom(l, 8);
        gtk_list_box_insert(GTK_LIST_BOX(HUD.oc_list), l, -1);
    }
    char *s = g_markup_printf_escaped("<span foreground='#ff5a5a'><b>%u</b> high</span>   <span foreground='#e6a100'><b>%u</b> medium</span>   %u low   %u info", n[3], n[2], n[1], n[0]);
    gtk_label_set_markup(GTK_LABEL(HUD.oc_sum), s); g_free(s);
    gtk_widget_show_all(HUD.oc_list);
}
/* rebuild only while the Options page is on screen; options_page_shown forces one when it opens */
static void hud_options_refresh(void) {
    if (!HUD.oc_list || !HUD.app) return;
    const char *c = gtk_stack_get_visible_child_name(GTK_STACK(HUD.app->right_stack));
    if (c && !strcmp(c, "opts") && gtk_revealer_get_reveal_child(GTK_REVEALER(HUD.app->right_rev))) hud_options_build();
}
static void hud_options_refresh_now(void) { hud_options_build(); }
static void hud_oc_scope(GtkToggleButton *b, gpointer d) {
    if (HUD.upd || !gtk_toggle_button_get_active(b)) return;
    gboolean site = GPOINTER_TO_INT(d);
    g_free(HUD.scope_site); HUD.scope_site = NULL;
    if (site) { BrowserTab *t = current_tab(HUD.app); char *h = t ? tab_host(t) : NULL; HUD.scope_site = h ? registrable(h) : NULL; g_free(h); }
    hud_options_build();
}
static void hud_oc_low(GtkToggleButton *b, gpointer d) { hud_options_build(); }
static void hud_oc_ask(GtkButton *b, gpointer d) { hud_ask_scope(HUD.scope_site, -1); }
static void hud_oc_table(GtkButton *b, gpointer d) { show_right_page(HUD.app, "security"); }
static void hud_oc_clear(GtkButton *b, gpointer d) {
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(HUD.app->notebook)); i++) { BrowserTab *t = tab_at(HUD.app, i); if (t) { t->n_med = t->n_high = 0; hud_tab_update_ev(t); } }
}
static GtkWidget *hud_options_card(void) {
    GtkWidget *c;
    opt_card("Security overview", "Everything the HUD counts, newest first, with what it means. Ask AI explains any event, or the whole list.", &c);
    HUD.oc_sum = gtk_label_new(""); gtk_label_set_xalign(GTK_LABEL(HUD.oc_sum), 0);
    gtk_box_pack_start(GTK_BOX(c), HUD.oc_sum, FALSE, FALSE, 0);
    GtkWidget *sr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    HUD.oc_scope_all = gtk_radio_button_new_with_label(NULL, "All sites");
    HUD.oc_scope_site = gtk_radio_button_new_with_label_from_widget(GTK_RADIO_BUTTON(HUD.oc_scope_all), "This site");
    for (int i = 0; i < 2; i++) {
        GtkWidget *r = i ? HUD.oc_scope_site : HUD.oc_scope_all;
        gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(r), FALSE);
        gtk_style_context_add_class(gtk_widget_get_style_context(r), "acds-choice");
        g_signal_connect(r, "toggled", G_CALLBACK(hud_oc_scope), GINT_TO_POINTER(i));
        gtk_box_pack_start(GTK_BOX(sr), r, i ? TRUE : FALSE, TRUE, 0);
    }
    gtk_box_pack_start(GTK_BOX(c), sr, FALSE, FALSE, 0);
    HUD.oc_low = gtk_check_button_new_with_label("Include low-level notices");
    g_signal_connect(HUD.oc_low, "toggled", G_CALLBACK(hud_oc_low), NULL);
    gtk_box_pack_start(GTK_BOX(c), HUD.oc_low, FALSE, FALSE, 0);
    HUD.oc_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(HUD.oc_list), GTK_SELECTION_NONE);
    gtk_box_pack_start(GTK_BOX(c), scrolled_with(HUD.oc_list, 260), FALSE, FALSE, 0);
    GtkWidget *bb = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(bb), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(bb), 3);
    gtk_container_add(GTK_CONTAINER(bb), opt_btn("Ask AI about these", "Ask the assistant to explain the alerts above", G_CALLBACK(hud_oc_ask), NULL));
    gtk_container_add(GTK_CONTAINER(bb), opt_btn("Full table", "The detailed Security page with filters and export", G_CALLBACK(hud_oc_table), NULL));
    gtk_container_add(GTK_CONTAINER(bb), opt_btn("Reset tab counters", "Zero the yellow and red counters on every tab", G_CALLBACK(hud_oc_clear), NULL));
    gtk_box_pack_start(GTK_BOX(c), bb, FALSE, FALSE, 0);
    return c;
}

static const char *hud_css_const(void) {
    return
        ".hud-name { font-weight: 800; font-size: 9pt; letter-spacing: 1px; }\n"
        ".hud-pill { background-color: rgba(18,24,22,0.82); border: 2px solid #3fb950; border-radius: 10px; padding: 3px 12px; min-width: 84px; }\n"
        ".hud-pill box { background-color: transparent; background-image: none; }\n"
        ".hud-pill label { color: #f2f5f3; }\n"
        ".hud-pill .hud-cap { font-size: 8pt; font-weight: bold; letter-spacing: 1px; color: #b9c4bf; }\n"
        ".hud-pill .hud-cnt { font-size: 13pt; font-weight: bold; font-family: monospace; }\n"
        ".hud-pill.hud-med { border-color: #ffc83d; }\n"
        ".hud-pill.hud-high { border-color: #ff4d4d; background-color: rgba(70,10,10,0.9); }\n"
        ".hud-pill.hud-pulse { background-color: rgba(150,20,20,0.95); }\n"
        ".hud-pill:hover { background-color: rgba(40,64,54,0.95); }\n"
        ".tab-ev { border-radius: 7px; padding: 0 4px; min-height: 12px; }\n"
        ".tab-ev label { font-size: 7pt; font-weight: bold; }\n"
        ".tab-ev-med { background-color: #ffc83d; } .tab-ev-med label { color: #3a2a00; }\n"
        ".tab-ev-high { background-color: #ff3b3b; } .tab-ev-high label { color: #ffffff; }\n"
        ".tab-ev-med.ev-flash { background-color: #fff6c2; box-shadow: 0 0 7px #ffc83d; }\n"
        ".tab-ev-high.ev-flash { background-color: #ff9a9a; box-shadow: 0 0 7px #ff3b3b; }\n"
        "scrolledwindow.acds-optscroll, scrolledwindow.acds-optscroll:focus, scrolledwindow.acds-optscroll:focus-within, scrolledwindow.acds-optscroll viewport { border: none; border-width: 0; box-shadow: none; outline: none; outline-width: 0; }\n"
        ".acds-optscroll *:focus { outline: none; outline-width: 0; }\n"
        ".acds-optscroll undershoot.top, .acds-optscroll undershoot.bottom, .acds-optscroll overshoot { background-image: none; }\n";
}
