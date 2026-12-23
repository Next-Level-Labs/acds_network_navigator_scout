/* acds_header.inc - v16.1
 *   1. header bar: AI start/stop, hands-free, mic, talk, speak, mic-level signal, speaker volume, clocks
 *   2. the assistant page as a floating panel: drag to move, corner grip to resize, hide / dock / pop out
 * Included from acds_ab_new_browser_v16.c after acds_ai.inc (uses the static state A and the voice API). */

enum { AP_DOCK, AP_FLOAT, AP_WIN };
static gboolean aipanel_is_shown(void);
static void aipanel_on_header_toggled(GtkToggleButton *b, gpointer d);
static GtkWidget *hud_build(BrowserApp *app);
static GtkWidget *about_logo_button(int px);

/* ================================================================ helpers */
static void hx_acc(GtkWidget *w, const char *name, const char *tip) {
    if (tip) gtk_widget_set_tooltip_text(w, tip);
    AtkObject *a = gtk_widget_get_accessible(w);
    if (a) atk_object_set_name(a, name);
}
static GKeyFile *hx_kf_load(void) {
    GKeyFile *kf = g_key_file_new();
    char *p = ui_conf_path();
    g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL);
    g_free(p);
    return kf;
}
static void hx_kf_save(GKeyFile *kf) {
    char *p = ui_conf_path(), *dir = g_path_get_dirname(p);
    g_mkdir_with_parents(dir, 0700);
    g_key_file_save_to_file(kf, p, NULL);
    g_free(dir); g_free(p);
}

/* ================================================================ state */
static struct {
    BrowserApp *app;
    GtkWidget *ai_btn, *ai_lbl, *hf_btn, *mic_btn, *ptt_btn, *speak_btn, *meter, *vol_btn, *vol_scale, *vol_mute, *panel_btn;
    GtkWidget *clk_local, *clk_zone, *clk_zone_cap, *clk_exit_box, *clk_exit, *clk_exit_cap, *clk_up, *zone_entry, *zone_msg;
    gboolean upd, hf_on, have_pactl, muted;
    int vol;
    guint vol_src;
    GTimeZone *tz;
    char *tz_id;
} H;

/* ================================================================ time zones */
static const char *const hx_cc_zone[][2] = {
    {"AD","Europe/Andorra"},{"AE","Asia/Dubai"},{"AF","Asia/Kabul"},{"AL","Europe/Tirane"},{"AM","Asia/Yerevan"},{"AR","America/Argentina/Buenos_Aires"},
    {"AT","Europe/Vienna"},{"AU","Australia/Sydney"},{"AZ","Asia/Baku"},{"BA","Europe/Sarajevo"},{"BD","Asia/Dhaka"},{"BE","Europe/Brussels"},
    {"BG","Europe/Sofia"},{"BR","America/Sao_Paulo"},{"BY","Europe/Minsk"},{"CA","America/Toronto"},{"CH","Europe/Zurich"},{"CL","America/Santiago"},
    {"CN","Asia/Shanghai"},{"CO","America/Bogota"},{"CR","America/Costa_Rica"},{"CY","Asia/Nicosia"},{"CZ","Europe/Prague"},{"DE","Europe/Berlin"},
    {"DK","Europe/Copenhagen"},{"DZ","Africa/Algiers"},{"EC","America/Guayaquil"},{"EE","Europe/Tallinn"},{"EG","Africa/Cairo"},{"ES","Europe/Madrid"},
    {"FI","Europe/Helsinki"},{"FR","Europe/Paris"},{"GB","Europe/London"},{"GE","Asia/Tbilisi"},{"GR","Europe/Athens"},{"HK","Asia/Hong_Kong"},
    {"HR","Europe/Zagreb"},{"HU","Europe/Budapest"},{"ID","Asia/Jakarta"},{"IE","Europe/Dublin"},{"IL","Asia/Jerusalem"},{"IN","Asia/Kolkata"},
    {"IQ","Asia/Baghdad"},{"IR","Asia/Tehran"},{"IS","Atlantic/Reykjavik"},{"IT","Europe/Rome"},{"JP","Asia/Tokyo"},{"KE","Africa/Nairobi"},
    {"KR","Asia/Seoul"},{"KZ","Asia/Almaty"},{"LT","Europe/Vilnius"},{"LU","Europe/Luxembourg"},{"LV","Europe/Riga"},{"MA","Africa/Casablanca"},
    {"MD","Europe/Chisinau"},{"MX","America/Mexico_City"},{"MY","Asia/Kuala_Lumpur"},{"NG","Africa/Lagos"},{"NL","Europe/Amsterdam"},{"NO","Europe/Oslo"},
    {"NZ","Pacific/Auckland"},{"PA","America/Panama"},{"PE","America/Lima"},{"PH","Asia/Manila"},{"PK","Asia/Karachi"},{"PL","Europe/Warsaw"},
    {"PT","Europe/Lisbon"},{"RO","Europe/Bucharest"},{"RS","Europe/Belgrade"},{"RU","Europe/Moscow"},{"SA","Asia/Riyadh"},{"SE","Europe/Stockholm"},
    {"SG","Asia/Singapore"},{"SI","Europe/Ljubljana"},{"SK","Europe/Bratislava"},{"TH","Asia/Bangkok"},{"TR","Europe/Istanbul"},{"TW","Asia/Taipei"},
    {"UA","Europe/Kyiv"},{"US","America/New_York"},{"UY","America/Montevideo"},{"VE","America/Caracas"},{"VN","Asia/Ho_Chi_Minh"},{"ZA","Africa/Johannesburg"},
};
static const char *const hx_zone_presets[] = {
    "UTC", "local", "Europe/London", "Europe/Berlin", "Europe/Moscow", "Africa/Cairo", "Asia/Dubai", "Asia/Kolkata", "Asia/Shanghai", "Asia/Tokyo",
    "Australia/Sydney", "Pacific/Auckland", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "America/Sao_Paulo",
};
static GTimeZone *hx_tz_for_cc(const char *cc) {
    char u[3] = { g_ascii_toupper(cc[0]), cc[0] ? g_ascii_toupper(cc[1]) : 0, 0 };
    for (guint i = 0; i < G_N_ELEMENTS(hx_cc_zone); i++)
        if (!strcmp(hx_cc_zone[i][0], u)) return g_time_zone_new_identifier(hx_cc_zone[i][1]);
    return NULL;
}
static char *hx_fmt_now(GTimeZone *tz, const char *fmt) {
    GDateTime *n = tz ? g_date_time_new_now(tz) : g_date_time_new_now_local();
    char *s = g_date_time_format(n, fmt);
    g_date_time_unref(n);
    return s;
}
static gboolean hx_zone_set(const char *id, gboolean save) {
    GTimeZone *tz = NULL;
    if (!id || !*id) return FALSE;
    if (strcmp(id, "local")) { tz = g_time_zone_new_identifier(id); if (!tz) return FALSE; }
    if (H.tz) g_time_zone_unref(H.tz);
    H.tz = tz; g_free(H.tz_id); H.tz_id = g_strdup(id);
    if (save) { GKeyFile *kf = hx_kf_load(); g_key_file_set_string(kf, "clock", "zone", id); hx_kf_save(kf); g_key_file_free(kf); }
    return TRUE;
}
/* the Tor exit zone of the tab being shown; NULL when the tab is not a Tor tab */
static GTimeZone *hx_exit_zone(BrowserTab **tab_out, const char **cc_out) {
    BrowserTab *t = (H.app && H.app->notebook) ? current_tab(H.app) : NULL;
    if (tab_out) *tab_out = t;
    if (!t || t->kind != ROUTE_TOR) return NULL;
    if (cc_out) *cc_out = t->country;
    return t->country && strlen(t->country) >= 2 ? hx_tz_for_cc(t->country) : NULL;
}
static char *hx_time_summary(void) {
    char *loc = hx_fmt_now(NULL, "%H:%M"), *z = hx_fmt_now(H.tz, "%H:%M %Z");
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "It is %s here", loc);
    if (H.tz) g_string_append_printf(s, ", and %s in your chosen zone", z);
    BrowserTab *t; const char *cc = NULL;
    GTimeZone *xz = hx_exit_zone(&t, &cc);
    if (xz) { char *x = hx_fmt_now(xz, "%H:%M %Z"); g_string_append_printf(s, ". At the Tor exit in %s it is %s", cc, x); g_free(x); g_time_zone_unref(xz); }
    g_string_append_c(s, '.');
    g_free(loc); g_free(z);
    return g_string_free(s, FALSE);
}

static void hx_status(const char *msg) { if (H.app && H.app->status_label) gtk_label_set_text(GTK_LABEL(H.app->status_label), msg); }

/* ================================================================ AI state, volume */
enum { HX_OFF, HX_LOADING, HX_READY, HX_NOMODEL, HX_FAIL };
static int hx_ai_state(void) {
    if (!A.enabled) return HX_OFF;
    const char *bi = voice_backend_info();
    if (bi && g_strstr_len(bi, -1, "Loading")) return HX_LOADING;
    if (bi && g_strstr_len(bi, -1, "LLM stub")) return HX_NOMODEL;
    if (bi && g_strstr_len(bi, -1, "AI stub")) return HX_FAIL;
    return HX_READY;
}
static void hx_pactl(const char *a1, const char *a2, const char *a3) {
    const char *argv[] = { "pactl", a1, "@DEFAULT_SINK@", a3, NULL };
    (void)a2;
    GSubprocess *p = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL);
    if (p) g_object_unref(p);
}
static gboolean hx_vol_apply_cb(gpointer d) {
    H.vol_src = 0;
    char pct[16]; g_snprintf(pct, sizeof pct, "%d%%", H.vol);
    hx_pactl("set-sink-volume", NULL, pct);
    return G_SOURCE_REMOVE;
}
static void hx_vol_label(void) {
    char t[32];
    if (H.muted) g_snprintf(t, sizeof t, "Vol: muted"); else g_snprintf(t, sizeof t, "Vol %d%%", H.vol);
    gtk_button_set_label(GTK_BUTTON(H.vol_btn), t);
}
static void hx_on_vol_changed(GtkRange *r, gpointer d) {
    if (H.upd) return;
    H.vol = (int)gtk_range_get_value(r);
    hx_vol_label();
    if (H.vol_src) g_source_remove(H.vol_src);
    H.vol_src = g_timeout_add(120, hx_vol_apply_cb, NULL);
}
static void hx_on_mute_toggled(GtkToggleButton *b, gpointer d) {
    if (H.upd) return;
    H.muted = gtk_toggle_button_get_active(b);
    hx_pactl("set-sink-mute", NULL, H.muted ? "1" : "0");
    hx_vol_label();
}
static void hx_vol_probe(void) {
    char *out = NULL;
    H.vol = 70; H.muted = FALSE; H.have_pactl = FALSE;
    if (g_spawn_command_line_sync("pactl get-sink-volume @DEFAULT_SINK@", &out, NULL, NULL, NULL) && out) {
        char *pc = strchr(out, '%');
        if (pc) { char *q = pc; while (q > out && g_ascii_isdigit(q[-1])) q--; H.vol = CLAMP(atoi(q), 0, 150); H.have_pactl = TRUE; }
    }
    g_free(out); out = NULL;
    if (H.have_pactl && g_spawn_command_line_sync("pactl get-sink-mute @DEFAULT_SINK@", &out, NULL, NULL, NULL) && out && strstr(out, "yes")) H.muted = TRUE;
    g_free(out);
}

/* ================================================================ header widgets */
static void hx_on_ai_toggled(GtkToggleButton *b, gpointer d) {
    if (H.upd) return;
    ai_set_running(gtk_toggle_button_get_active(b));
}
static void hx_hands_free(gboolean on, gboolean announce) {
    H.hf_on = on;
    if (on) {
        if (!A.enabled) ai_set_running(TRUE);
        voice_set_talk_type(FALSE);
        voice_set_speak(TRUE);
        voice_set_listening(TRUE);
        if (announce) voice_say("Hands-free is on. I am listening. Say things like: open a new tab, read this page, go back, what time is it, or stop listening.");
        hx_status("Hands-free ON: speak commands any time. Say 'stop listening' or press Ctrl+Shift+H to end.");
    } else {
        voice_set_listening(FALSE);
        if (announce) voice_say("Hands-free is off.");
        hx_status("Hands-free off.");
    }
    if (H.hf_btn && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(H.hf_btn)) != on) {
        H.upd = TRUE; gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.hf_btn), on); H.upd = FALSE;
    }
}
static void hx_on_hf_toggled(GtkToggleButton *b, gpointer d) {
    if (H.upd) return;
    hx_hands_free(gtk_toggle_button_get_active(b), TRUE);
}
static void hx_on_mic_toggled(GtkToggleButton *b, gpointer d) {
    if (H.upd) return;
    gboolean on = gtk_toggle_button_get_active(b);
    if (on && !A.enabled) ai_set_running(TRUE);
    voice_set_listening(on);
}
static void hx_on_speak_toggled(GtkToggleButton *b, gpointer d) { if (!H.upd) voice_set_speak(gtk_toggle_button_get_active(b)); }
static gboolean hx_on_ptt_press(GtkWidget *w, GdkEvent *e, gpointer d) {
    if (!A.enabled) { hx_status("The AI is stopped. Press AI in the header to start it, then hold Talk."); return TRUE; }
    voice_ptt(TRUE); return FALSE;
}
static gboolean hx_on_ptt_release(GtkWidget *w, GdkEvent *e, gpointer d) { voice_ptt(FALSE); return FALSE; }

static gboolean hx_draw_meter(GtkWidget *w, cairo_t *cr, gpointer d) {
    int W = gtk_widget_get_allocated_width(w), Hh = gtk_widget_get_allocated_height(w);
    float db, thr; voice_mic_level(&db, &thr);
    if (!voice_is_listening() && !gtk_widget_get_state_flags(H.ptt_btn)) db = -90;
    double f = CLAMP((db + 70.0) / 70.0, 0, 1), tf = CLAMP((thr + 70.0) / 70.0, 0, 1);
    cairo_set_source_rgba(cr, 0.5, 0.5, 0.5, 0.25); cairo_rectangle(cr, 0, 0, W, Hh); cairo_fill(cr);
    /* signal bars: 8 ascending bars, lit up to the current level */
    int n = 8;
    for (int i = 0; i < n; i++) {
        double bw = (double)W / n, bh = Hh * (0.35 + 0.65 * (i + 1) / n), x = i * bw;
        gboolean lit = f * n > i + 0.2;
        if (lit) { if (db >= thr) cairo_set_source_rgb(cr, 0.20, 0.78, 0.35); else cairo_set_source_rgb(cr, 0.60, 0.66, 0.60); }
        else cairo_set_source_rgba(cr, 0.5, 0.5, 0.5, 0.35);
        cairo_rectangle(cr, x + 1, Hh - bh, bw - 2, bh); cairo_fill(cr);
    }
    cairo_set_source_rgb(cr, 0.98, 0.52, 0.08); cairo_rectangle(cr, W * tf - 1, 0, 2, Hh); cairo_fill(cr);
    return FALSE;
}

/* clocks: small caption over a monospace time */
static GtkWidget *hx_clock_box(GtkWidget **cap, GtkWidget **val) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    *cap = gtk_label_new(""); *val = gtk_label_new("--:--:--");
    gtk_style_context_add_class(gtk_widget_get_style_context(*cap), "hx-cap");
    gtk_style_context_add_class(gtk_widget_get_style_context(*val), "hx-time");
    gtk_box_pack_start(GTK_BOX(b), *cap, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(b), *val, FALSE, FALSE, 0);
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    return b;
}
/* v18: the date, beside the clocks.  Format and zone are the human's choice (click it); both are remembered. */
static GtkWidget *hx_date_cap, *hx_date_val;
static int hx_date_fmt = 0, hx_date_src = 0;          /* src 0: the zone chosen for the clock, 1: this computer */
static const char *const HX_DATE_FMT[] = { "%d %b %Y", "%d/%m/%Y", "%m/%d/%Y", "%Y-%m-%d", "%A %d %B %Y" };
static const char *const HX_DATE_DESC[] = { "day month year", "day/month/year", "month/day/year", "year-month-day", "long, with the weekday" };
static void hx_date_save(void) {
    GKeyFile *kf = hx_kf_load();
    g_key_file_set_integer(kf, "clock", "date_fmt", hx_date_fmt); g_key_file_set_integer(kf, "clock", "date_src", hx_date_src);
    hx_kf_save(kf); g_key_file_free(kf);
}
static void hx_date_update(void) {
    if (!hx_date_val) return;
    GTimeZone *tz = hx_date_src == 0 ? H.tz : NULL;
    char *s = hx_fmt_now(tz, HX_DATE_FMT[hx_date_fmt]);
    gtk_label_set_text(GTK_LABEL(hx_date_val), s); g_free(s);
    s = hx_fmt_now(tz, "%A");
    char *u = g_utf8_strup(s, -1), *c = g_strdup_printf("%s \xE2\x96\xBE", u);
    gtk_label_set_text(GTK_LABEL(hx_date_cap), c); g_free(s); g_free(u); g_free(c);
}
static void hx_on_date_fmt(GtkToggleButton *b, gpointer d) {
    if (H.upd || !gtk_toggle_button_get_active(b)) return;
    hx_date_fmt = GPOINTER_TO_INT(d); hx_date_save(); hx_date_update();
}
static void hx_on_date_src(GtkToggleButton *b, gpointer d) {
    if (H.upd || !gtk_toggle_button_get_active(b)) return;
    hx_date_src = GPOINTER_TO_INT(d); hx_date_save(); hx_date_update();
}
static GtkWidget *hx_date_build(void) {
    GKeyFile *kf = hx_kf_load();
    hx_date_fmt = CLAMP(g_key_file_get_integer(kf, "clock", "date_fmt", NULL), 0, (int)G_N_ELEMENTS(HX_DATE_FMT) - 1);
    hx_date_src = CLAMP(g_key_file_get_integer(kf, "clock", "date_src", NULL), 0, 1);
    g_key_file_free(kf);
    GtkWidget *box = hx_clock_box(&hx_date_cap, &hx_date_val);
    GtkWidget *btn = gtk_menu_button_new();
    gtk_button_set_relief(GTK_BUTTON(btn), GTK_RELIEF_NONE);
    gtk_container_add(GTK_CONTAINER(btn), box);
    hx_acc(btn, "Date", "Today's date. Click to choose how it is written and which clock it follows.");
    GtkWidget *pop = gtk_popover_new(btn), *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(v), 10);
    gtk_box_pack_start(GTK_BOX(v), gtk_label_new("How the date is written"), FALSE, FALSE, 0);
    GSList *g1 = NULL;
    for (guint i = 0; i < G_N_ELEMENTS(HX_DATE_FMT); i++) {
        char *now = hx_fmt_now(NULL, HX_DATE_FMT[i]), *l = g_strdup_printf("%s   (%s)", now, HX_DATE_DESC[i]);
        GtkWidget *r = gtk_radio_button_new_with_label(g1, l); g_free(now); g_free(l);
        g1 = gtk_radio_button_get_group(GTK_RADIO_BUTTON(r));
        if ((int)i == hx_date_fmt) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(r), TRUE);
        g_signal_connect(r, "toggled", G_CALLBACK(hx_on_date_fmt), GINT_TO_POINTER(i));
        gtk_box_pack_start(GTK_BOX(v), r, FALSE, FALSE, 0);
    }
    gtk_box_pack_start(GTK_BOX(v), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(v), gtk_label_new("Which date to show"), FALSE, FALSE, 0);
    GtkWidget *s0 = gtk_radio_button_new_with_label(NULL, "Date in the time zone chosen for the clock"),
              *s1 = gtk_radio_button_new_with_label_from_widget(GTK_RADIO_BUTTON(s0), "Date on this computer");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(hx_date_src ? s1 : s0), TRUE);
    g_signal_connect(s0, "toggled", G_CALLBACK(hx_on_date_src), GINT_TO_POINTER(0));
    g_signal_connect(s1, "toggled", G_CALLBACK(hx_on_date_src), GINT_TO_POINTER(1));
    gtk_box_pack_start(GTK_BOX(v), s0, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), s1, FALSE, FALSE, 0);
    gtk_widget_show_all(v);
    gtk_container_add(GTK_CONTAINER(pop), v);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(btn), pop);
    return btn;
}

static void hx_zone_apply_entry(const char *id) {
    if (hx_zone_set(id, TRUE)) gtk_label_set_text(GTK_LABEL(H.zone_msg), "Showing this zone in the header.");
    else gtk_label_set_text(GTK_LABEL(H.zone_msg), "Unknown zone. Use a name like Europe/Paris or Asia/Tokyo.");
}
static void hx_on_zone_preset(GtkToggleButton *b, gpointer d) {
    if (H.upd || !gtk_toggle_button_get_active(b)) return;
    hx_zone_apply_entry(g_object_get_data(G_OBJECT(b), "zone"));
}
static void hx_on_zone_entry(GtkWidget *w, gpointer d) {
    const char *t = gtk_entry_get_text(GTK_ENTRY(H.zone_entry));
    char *s = g_strstrip(g_strdup(t));
    if (*s) hx_zone_apply_entry(s);
    g_free(s);
}

static void hx_clocks_update(void) {
    char *s;
    s = hx_fmt_now(NULL, "%H:%M:%S"); gtk_label_set_text(GTK_LABEL(H.clk_local), s); g_free(s);
    s = hx_fmt_now(H.tz, "%H:%M:%S"); gtk_label_set_text(GTK_LABEL(H.clk_zone), s); g_free(s);
    s = hx_fmt_now(H.tz, "%Z"); { char *c = g_strdup_printf("%s \xE2\x96\xBE", s); gtk_label_set_text(GTK_LABEL(H.clk_zone_cap), c); g_free(c); } g_free(s);
    gint64 up = (g_get_monotonic_time() - H.app->started) / G_USEC_PER_SEC;
    s = up >= 86400 ? g_strdup_printf("%lldd %02lld:%02lld", (long long)(up / 86400), (long long)(up / 3600 % 24), (long long)(up / 60 % 60))
                    : g_strdup_printf("%02lld:%02lld:%02lld", (long long)(up / 3600), (long long)(up / 60 % 60), (long long)(up % 60));
    gtk_label_set_text(GTK_LABEL(H.clk_up), s); g_free(s);
    hx_date_update();
    BrowserTab *t; const char *cc = NULL;
    GTimeZone *xz = hx_exit_zone(&t, &cc);
    gboolean tor = t && t->kind == ROUTE_TOR;
    gtk_widget_set_visible(H.clk_exit_box, tor);
    if (tor) {
        char *cap = g_strdup_printf("EXIT %s", cc ? cc : "??");
        gtk_label_set_text(GTK_LABEL(H.clk_exit_cap), cap); g_free(cap);
        if (xz) { s = hx_fmt_now(xz, "%H:%M:%S"); gtk_label_set_text(GTK_LABEL(H.clk_exit), s); g_free(s); g_time_zone_unref(xz); }
        else gtk_label_set_text(GTK_LABEL(H.clk_exit), "--:--:--");
    }
}

static gboolean hx_tick(gpointer d) {
    H.upd = TRUE;
    int st = hx_ai_state();
    static const char *dot[] = { "<span foreground='#9aa0a6'>\xE2\x97\x8B</span> AI off", "<span foreground='#f5b301'>\xE2\x97\x90</span> AI loading", "<span foreground='#3ddc84'>\xE2\x97\x8F</span> AI on",
                                 "<span foreground='#f5b301'>\xE2\x97\x8F</span> AI: no model", "<span foreground='#ff6b6b'>\xE2\x97\x8F</span> AI error" };
    gtk_label_set_markup(GTK_LABEL(H.ai_lbl), dot[st]);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.ai_btn), A.enabled);
    gboolean lis = voice_is_listening();
    if (H.hf_on && !lis) H.hf_on = FALSE;          /* the mic was switched off some other way: hands-free is over */
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.mic_btn), lis);
    gtk_button_set_label(GTK_BUTTON(H.mic_btn), lis ? "Mic ON" : "Mic off");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.hf_btn), H.hf_on);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.speak_btn), voice_get_speak());
    gtk_button_set_label(GTK_BUTTON(H.speak_btn), voice_get_speak() ? "Speak ON" : "Speak off");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.panel_btn), aipanel_is_shown());
    H.upd = FALSE;
    gtk_widget_queue_draw(H.meter);
    hx_clocks_update();
    return G_SOURCE_CONTINUE;
}

static void hx_header_build(BrowserApp *app, GtkWidget *hb) {
    H.app = app;
    hx_vol_probe();
    { GKeyFile *kf = hx_kf_load(); char *z = g_key_file_get_string(kf, "clock", "zone", NULL); if (!z || !hx_zone_set(z, FALSE)) hx_zone_set("UTC", FALSE); g_free(z); g_key_file_free(kf); }

    GtkWidget *grp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_style_context_add_class(gtk_widget_get_style_context(grp), "linked");
    gtk_style_context_add_class(gtk_widget_get_style_context(grp), "hx-bar");
    H.ai_btn = gtk_toggle_button_new();
    H.ai_lbl = gtk_label_new(""); gtk_label_set_use_markup(GTK_LABEL(H.ai_lbl), TRUE);
    gtk_container_add(GTK_CONTAINER(H.ai_btn), H.ai_lbl);
    hx_acc(H.ai_btn, "AI start or stop", "Start or stop the AI. Stopping unloads the models. Press again to start.");
    g_signal_connect(H.ai_btn, "toggled", G_CALLBACK(hx_on_ai_toggled), NULL);
    H.hf_btn = gtk_toggle_button_new_with_label("Hands-free");
    hx_acc(H.hf_btn, "Hands-free driving", "Hands-free driving (Ctrl+Shift+H): starts the AI, turns the microphone and speech on, and you just talk. Say 'stop listening' to end.");
    g_signal_connect(H.hf_btn, "toggled", G_CALLBACK(hx_on_hf_toggled), NULL);
    H.mic_btn = gtk_toggle_button_new_with_label("Mic off");
    hx_acc(H.mic_btn, "Microphone", "Microphone on or off (Ctrl+Shift+V). While on, the AI hears you whenever you speak.");
    g_signal_connect(H.mic_btn, "toggled", G_CALLBACK(hx_on_mic_toggled), NULL);
    H.ptt_btn = gtk_button_new_with_label("Hold to talk");
    hx_acc(H.ptt_btn, "Push to talk", "Hold this button (or hold F9) while you speak, release to send.");
    g_signal_connect(H.ptt_btn, "button-press-event", G_CALLBACK(hx_on_ptt_press), NULL);
    g_signal_connect(H.ptt_btn, "button-release-event", G_CALLBACK(hx_on_ptt_release), NULL);
    H.speak_btn = gtk_toggle_button_new_with_label("Speak off");
    hx_acc(H.speak_btn, "Speak replies", "Read the AI's replies aloud.");
    g_signal_connect(H.speak_btn, "toggled", G_CALLBACK(hx_on_speak_toggled), NULL);
    H.panel_btn = gtk_toggle_button_new_with_label("Assistant");
    hx_acc(H.panel_btn, "Assistant panel", "Show or hide the assistant panel with the chat window (Ctrl+Shift+A). Drag its title bar to move it.");
    g_signal_connect(H.panel_btn, "toggled", G_CALLBACK(aipanel_on_header_toggled), NULL);
    GtkWidget *wl[] = { H.ai_btn, H.hf_btn, H.mic_btn, H.ptt_btn, H.speak_btn, H.panel_btn };
    for (guint i = 0; i < G_N_ELEMENTS(wl); i++) gtk_box_pack_start(GTK_BOX(grp), wl[i], FALSE, FALSE, 0);

    H.meter = gtk_drawing_area_new();
    gtk_widget_set_size_request(H.meter, 56, 16);
    gtk_widget_set_valign(H.meter, GTK_ALIGN_CENTER);
    hx_acc(H.meter, "Microphone level", "Microphone signal. Green when it is loud enough to count as speech, the orange mark is the threshold.");
    g_signal_connect(H.meter, "draw", G_CALLBACK(hx_draw_meter), NULL);

    /* speaker volume: a popover with a slider and a mute box */
    H.vol_btn = gtk_menu_button_new();
    GtkWidget *pop = gtk_popover_new(H.vol_btn), *pv = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(pv), 10);
    H.vol_scale = gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, 0, 100, 1);
    gtk_scale_set_draw_value(GTK_SCALE(H.vol_scale), TRUE);
    gtk_widget_set_size_request(H.vol_scale, 200, -1);
    gtk_range_set_value(GTK_RANGE(H.vol_scale), MIN(H.vol, 100));
    hx_acc(H.vol_scale, "Speaker volume", "Speaker volume (the system's default output)");
    g_signal_connect(H.vol_scale, "value-changed", G_CALLBACK(hx_on_vol_changed), NULL);
    H.vol_mute = gtk_check_button_new_with_label("Mute speakers");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(H.vol_mute), H.muted);
    g_signal_connect(H.vol_mute, "toggled", G_CALLBACK(hx_on_mute_toggled), NULL);
    gtk_box_pack_start(GTK_BOX(pv), gtk_label_new("Speaker volume"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pv), H.vol_scale, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(pv), H.vol_mute, FALSE, FALSE, 0);
    gtk_widget_show_all(pv);
    gtk_container_add(GTK_CONTAINER(pop), pv);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(H.vol_btn), pop);
    hx_vol_label();
    if (H.have_pactl) hx_acc(H.vol_btn, "Speaker volume", "Speaker volume and mute");
    else { gtk_widget_set_sensitive(H.vol_btn, FALSE); hx_acc(H.vol_btn, "Speaker volume unavailable", "Volume control needs 'pactl' (PulseAudio / PipeWire) which was not found."); }
    GtkWidget *vb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(vb), H.meter, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vb), H.vol_btn, FALSE, FALSE, 0);

    GtkWidget *left = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(left), grp, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), vb, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), hud_build(app), FALSE, FALSE, 6);     /* v18: the security HUD replaces the old title area */
    gtk_box_pack_start(GTK_BOX(left), about_logo_button(50), FALSE, FALSE, 4);   /* v19: the logo, right of the alerts: click for About */
    gtk_box_pack_start(GTK_BOX(left), comms_hud_widget_new(app), FALSE, FALSE, 4);   /* Comms: onion-to-onion chat status chip, right of the logo */
    gtk_style_context_add_class(gtk_widget_get_style_context(left), "hx-bar");
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), left);

    /* clocks, right side: running time | exit-node time | chosen zone | local */
    GtkWidget *cap;
    GtkWidget *cl = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    GtkWidget *b_loc = hx_clock_box(&cap, &H.clk_local); gtk_label_set_text(GTK_LABEL(cap), "LOCAL");
    hx_acc(b_loc, "Local time", "Your computer's time");
    GtkWidget *b_up = hx_clock_box(&cap, &H.clk_up); gtk_label_set_text(GTK_LABEL(cap), "RUNNING");
    hx_acc(b_up, "Running time", "How long the browser has been running");
    H.clk_exit_box = hx_clock_box(&H.clk_exit_cap, &H.clk_exit);
    hx_acc(H.clk_exit_box, "Tor exit time", "Time at the Tor exit node's country for the current tab (main time zone of that country)");
    GtkWidget *zb = hx_clock_box(&H.clk_zone_cap, &H.clk_zone);
    GtkWidget *zbtn = gtk_menu_button_new();
    gtk_button_set_relief(GTK_BUTTON(zbtn), GTK_RELIEF_NONE);
    gtk_container_add(GTK_CONTAINER(zbtn), zb);
    hx_acc(zbtn, "Chosen time zone", "Click to choose the time zone shown here (UTC/GMT by default), or type any zone name");
    GtkWidget *zp = gtk_popover_new(zbtn), *zv = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(zv), 10);
    gtk_box_pack_start(GTK_BOX(zv), gtk_label_new("Show this time zone in the header"), FALSE, FALSE, 0);
    GtkWidget *grid = gtk_grid_new(); gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    GSList *rg = NULL;
    for (guint i = 0; i < G_N_ELEMENTS(hx_zone_presets); i++) {
        const char *z = hx_zone_presets[i];
        GtkWidget *r = gtk_radio_button_new_with_label(rg, !strcmp(z, "UTC") ? "UTC / GMT" : !strcmp(z, "local") ? "My computer's zone" : z);
        rg = gtk_radio_button_get_group(GTK_RADIO_BUTTON(r));
        if (!g_strcmp0(z, H.tz_id)) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(r), TRUE);
        g_object_set_data(G_OBJECT(r), "zone", (gpointer)z);
        g_signal_connect(r, "toggled", G_CALLBACK(hx_on_zone_preset), NULL);
        gtk_grid_attach(GTK_GRID(grid), r, i % 2, i / 2, 1, 1);
    }
    gtk_box_pack_start(GTK_BOX(zv), grid, FALSE, FALSE, 0);
    GtkWidget *er = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    H.zone_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(H.zone_entry), "or type a zone, e.g. Europe/Paris");
    if (H.tz_id) gtk_entry_set_text(GTK_ENTRY(H.zone_entry), H.tz_id);
    g_signal_connect(H.zone_entry, "activate", G_CALLBACK(hx_on_zone_entry), NULL);
    GtkWidget *use = gtk_button_new_with_label("Use");
    g_signal_connect(use, "clicked", G_CALLBACK(hx_on_zone_entry), NULL);
    gtk_box_pack_start(GTK_BOX(er), H.zone_entry, TRUE, TRUE, 0); gtk_box_pack_start(GTK_BOX(er), use, FALSE, FALSE, 0);
    H.zone_msg = gtk_label_new(""); gtk_label_set_xalign(GTK_LABEL(H.zone_msg), 0);
    gtk_box_pack_start(GTK_BOX(zv), er, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(zv), H.zone_msg, FALSE, FALSE, 0);
    gtk_widget_show_all(zv);
    gtk_container_add(GTK_CONTAINER(zp), zv);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(zbtn), zp);
    gtk_box_pack_start(GTK_BOX(cl), b_up, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cl), hx_date_build(), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cl), H.clk_exit_box, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cl), zbtn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cl), b_loc, FALSE, FALSE, 0);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), cl);
    gtk_widget_show_all(left); gtk_widget_show_all(cl);
    gtk_widget_set_no_show_all(H.clk_exit_box, TRUE);
    gtk_widget_hide(H.clk_exit_box);
    hx_clocks_update();
    g_timeout_add(250, hx_tick, NULL);
}

/* ================================================================ floating assistant panel (a sliding panel, see acds_panels.inc) */
static struct {
    BrowserApp *app;
    int mode;                      /* AP_DOCK / AP_FLOAT / AP_WIN */
    gboolean shown;
    GtkWidget *dockbar, *page, *content, *sw, *ph, *win;
    Panel *pn;
    int x, y, w, h;                /* x/y < 0: default corner */
    gboolean defpos;
} P;

static void aipanel_save(void) {
    GKeyFile *kf = hx_kf_load();
    if (P.pn && P.mode == AP_FLOAT) {
        gboolean live = P.pn->state == PS_SHOWN && !P.pn->maximized && P.pn->mode != PM_SPLIT;
        P.x = live ? P.pn->x : P.pn->sx; P.y = live ? P.pn->y : P.pn->sy;
        P.w = live ? P.pn->w : P.pn->sw; P.h = live ? P.pn->h : P.pn->sh;
        P.shown = P.pn->state != PS_HIDDEN;
    }
    g_key_file_set_integer(kf, "aipanel", "mode", P.mode);
    g_key_file_set_integer(kf, "aipanel", "x", P.x); g_key_file_set_integer(kf, "aipanel", "y", P.y);
    g_key_file_set_integer(kf, "aipanel", "w", P.w); g_key_file_set_integer(kf, "aipanel", "h", P.h);
    g_key_file_set_boolean(kf, "aipanel", "shown", P.shown);
    hx_kf_save(kf); g_key_file_free(kf);
}
static gboolean aipanel_is_shown(void) {
    if (P.mode == AP_DOCK) return P.app && gtk_revealer_get_reveal_child(GTK_REVEALER(P.app->right_rev)) && !g_strcmp0(gtk_stack_get_visible_child_name(GTK_STACK(P.app->right_stack)), "ai");
    if (P.mode == AP_FLOAT && P.pn) return pn_is_open(P.pn);
    return P.shown;
}
static void aipanel_set_mode(int m);
static void aipanel_show(gboolean on) {
    if (!P.app) return;
    if (P.mode == AP_DOCK) {
        if (on) show_right_page(P.app, "ai"); else if (aipanel_is_shown()) reveal(P.app, P.app->right_rev, FALSE);
        return;
    }
    P.shown = on;
    if (P.mode == AP_WIN) { if (on) gtk_window_present(GTK_WINDOW(P.win)); else gtk_widget_hide(P.win); aipanel_save(); return; }
    if (on) pn_show(P.pn); else pn_hide(P.pn);
    aipanel_save();
}
static void aipanel_hide(void) { aipanel_show(FALSE); }
/* called by show_right_page / toggle_right_page for the "ai" page; TRUE = handled here */
static gboolean aipanel_request(gboolean toggle) {
    if (!P.app || P.mode == AP_DOCK) return FALSE;
    aipanel_show(toggle ? !aipanel_is_shown() : TRUE);
    return TRUE;
}
static void aipanel_on_header_toggled(GtkToggleButton *b, gpointer d) {
    if (H.upd) return;
    aipanel_show(gtk_toggle_button_get_active(b));
}
static void ap_changed(Panel *p) { aipanel_save(); }
static void ap_on_dock(GtkButton *b, gpointer d) { aipanel_set_mode(AP_DOCK); show_right_page(P.app, "ai"); }
static void ap_on_win(GtkButton *b, gpointer d) { aipanel_set_mode(AP_WIN); }
static void ap_on_split(GtkButton *b, gpointer d) { pn_split_with_panel(P.pn, current_tab(P.app)); }
static void ap_on_show_btn(GtkButton *b, gpointer d) { aipanel_show(TRUE); }
static void ap_on_unwin(GtkButton *b, gpointer d) { aipanel_set_mode(AP_FLOAT); aipanel_show(TRUE); }
static gboolean ap_win_delete(GtkWidget *w, GdkEvent *e, gpointer d) {
    aipanel_set_mode(AP_FLOAT); P.shown = FALSE;
    if (P.pn) { P.pn->state = PS_HIDDEN; gtk_widget_hide(P.pn->frame); }
    aipanel_save(); return TRUE;
}
static void ap_reparent(GtkWidget *to) {
    gtk_widget_set_vexpand(P.page, TRUE);
    GtkWidget *par = gtk_widget_get_parent(P.page);
    if (par == to) return;
    g_object_ref(P.page);
    if (par) gtk_container_remove(GTK_CONTAINER(par), P.page);
    gtk_container_add(GTK_CONTAINER(to), P.page);
    g_object_unref(P.page);
}
static void aipanel_set_mode(int m) {
    if (!P.page) return;
    P.mode = m;
    gboolean was_ai = gtk_stack_get_visible_child(GTK_STACK(P.app->right_stack)) == P.page;
    if (P.dockbar) gtk_widget_set_visible(P.dockbar, m == AP_DOCK);
    GtkWidget *stack = P.app->right_stack;
    if (m != AP_FLOAT && P.pn && P.pn->state != PS_HIDDEN) {          /* leaving the panel: put it away without ceremony */
        if (P.pn->mode == PM_SPLIT) pn_set_mode(P.pn, PM_FLOAT);
        if (P.pn->handle) { gtk_widget_destroy(P.pn->handle); P.pn->handle = NULL; }
        P.pn->edge = PE_NONE; P.pn->state = PS_HIDDEN; gtk_widget_hide(P.pn->frame);
    }
    if (m == AP_DOCK) {
        if (P.ph && gtk_widget_get_parent(P.ph)) gtk_container_remove(GTK_CONTAINER(stack), P.ph);
        P.shown = FALSE;
        if (P.win) gtk_widget_hide(P.win);
        if (gtk_widget_get_parent(P.page) != stack) {
            GtkWidget *par = gtk_widget_get_parent(P.page);
            g_object_ref(P.page);
            if (par) gtk_container_remove(GTK_CONTAINER(par), P.page);
            gtk_stack_add_named(GTK_STACK(stack), P.page, "ai");
            g_object_unref(P.page);
        }
        gtk_widget_show_all(P.page);
    } else {
        if (m == AP_FLOAT) { ap_reparent(P.content); if (P.win) gtk_widget_hide(P.win); }
        else {
            if (!P.win) {
                P.win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
                gtk_window_set_title(GTK_WINDOW(P.win), "ACDS Assistant");
                gtk_window_set_default_size(GTK_WINDOW(P.win), 560, 680);
                gtk_window_set_transient_for(GTK_WINDOW(P.win), GTK_WINDOW(P.app->window));
                g_signal_connect(P.win, "delete-event", G_CALLBACK(ap_win_delete), NULL);
            }
            ap_reparent(P.win);
            gtk_widget_show_all(P.win); P.shown = TRUE;
        }
        if (!gtk_widget_get_parent(P.ph)) {
            gtk_widget_show_all(P.ph);
            gtk_stack_add_named(GTK_STACK(stack), P.ph, "ai");
        }
        if (was_ai) gtk_stack_set_visible_child(GTK_STACK(stack), P.ph);
        if (m == AP_FLOAT) gtk_widget_show_all(P.page);
    }
    aipanel_save();
}

static GtkWidget *ap_btn(const char *label, const char *name, const char *tip, GCallback cb) {
    GtkWidget *b = gtk_button_new_with_label(label);
    gtk_widget_set_focus_on_click(b, FALSE);
    hx_acc(b, name, tip);
    g_signal_connect(b, "clicked", cb, NULL);
    return b;
}
static gboolean ap_place_default(gpointer d) {
    if (!P.defpos || !P.pn) return G_SOURCE_REMOVE;
    int ow, oh; pn_stage(&ow, &oh);
    P.defpos = FALSE;
    int w = CLAMP(P.w, PN_MIN_W, ow), h = CLAMP(P.h, PN_MIN_H, oh);
    P.pn->w = w; P.pn->h = h; P.pn->x = MAX(0, ow - w - 24); P.pn->y = MAX(0, oh - h - 24);
    P.pn->sx = P.pn->x; P.pn->sy = P.pn->y; P.pn->sw = w; P.pn->sh = h;
    gtk_widget_queue_resize(P.pn->frame);
    return G_SOURCE_REMOVE;
}
static void aipanel_init(BrowserApp *app) {
    P.app = app; P.x = P.y = -1; P.w = 560; P.h = 640; P.mode = AP_FLOAT; P.shown = TRUE;
    P.page = gtk_stack_get_child_by_name(GTK_STACK(app->right_stack), "ai");
    if (!P.page) return;
    { GKeyFile *kf = hx_kf_load();
      if (g_key_file_has_group(kf, "aipanel")) {
          P.mode = CLAMP(g_key_file_get_integer(kf, "aipanel", "mode", NULL), 0, 2);
          P.x = g_key_file_get_integer(kf, "aipanel", "x", NULL); P.y = g_key_file_get_integer(kf, "aipanel", "y", NULL);
          P.w = g_key_file_get_integer(kf, "aipanel", "w", NULL); P.h = g_key_file_get_integer(kf, "aipanel", "h", NULL);
          P.shown = g_key_file_get_boolean(kf, "aipanel", "shown", NULL);
          if (P.w < PN_MIN_W + 100) P.w = 560;
          if (P.h < PN_MIN_H + 100) P.h = 640;
      }
      g_key_file_free(kf); }

    P.content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_vexpand(P.content, TRUE);
    gtk_widget_set_margin_start(P.content, 8); gtk_widget_set_margin_end(P.content, 8); gtk_widget_set_margin_top(P.content, 6);
    P.sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(P.sw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(P.sw), GTK_SHADOW_NONE);
    gtk_container_add(GTK_CONTAINER(P.sw), P.content);

    P.pn = pn_generic_new(app, "AI Assistant", P.sw, P.w, P.h);
    P.pn->changed = ap_changed;
    {   GtkWidget *bs = ap_btn("\xE2\x97\xAB", "Split the assistant beside the page", "Show the assistant next to the current page (press again to unsplit)", G_CALLBACK(ap_on_split));
        GtkWidget *bd = ap_btn("\xE2\x87\xA5", "Dock the assistant", "Put the assistant back inside the side drawer", G_CALLBACK(ap_on_dock));
        GtkWidget *bw = ap_btn("\xE2\x96\xAD", "Pop out into a window", "Move the assistant into its own window you can place anywhere", G_CALLBACK(ap_on_win));
        GtkWidget *bt[3] = { bs, bd, bw };
        for (int i = 0; i < 3; i++) { gtk_style_context_add_class(gtk_widget_get_style_context(bt[i]), "acds-pbtn"); gtk_button_set_relief(GTK_BUTTON(bt[i]), GTK_RELIEF_NONE); gtk_box_pack_start(GTK_BOX(P.pn->extra), bt[i], FALSE, FALSE, 0); gtk_widget_show(bt[i]); }
    }
    if (P.x >= 0 && P.y >= 0) {
        P.pn->x = P.pn->sx = P.x; P.pn->y = P.pn->sy = P.y; P.pn->w = P.pn->sw = P.w; P.pn->h = P.pn->sh = P.h;
    } else { P.defpos = TRUE; g_timeout_add(150, ap_place_default, NULL); }

    /* while docked: a bar at the top of the page to get it floating again */
    P.dockbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(P.dockbar), gtk_label_new("Docked in the drawer."), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(P.dockbar), ap_btn("Window", "Pop out into a window", "Move the assistant into its own window", G_CALLBACK(ap_on_win)), FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(P.dockbar), ap_btn("Float", "Float the assistant", "Make the assistant a sliding panel you can drag anywhere", G_CALLBACK(ap_on_unwin)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(P.page), P.dockbar, FALSE, FALSE, 0);
    gtk_box_reorder_child(GTK_BOX(P.page), P.dockbar, 0);
    gtk_widget_show_all(P.dockbar);
    gtk_widget_set_no_show_all(P.dockbar, TRUE);

    /* what the drawer shows while the assistant lives elsewhere */
    P.ph = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(P.ph), 16);
    GtkWidget *pl = gtk_label_new("The assistant is in its own sliding panel or window.");
    gtk_label_set_line_wrap(GTK_LABEL(pl), TRUE); gtk_label_set_xalign(GTK_LABEL(pl), 0);
    gtk_box_pack_start(GTK_BOX(P.ph), pl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(P.ph), ap_btn("Show the assistant panel", "Show the assistant panel", "Bring the sliding assistant forward", G_CALLBACK(ap_on_show_btn)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(P.ph), ap_btn("Dock it here in the drawer", "Dock the assistant", "Move the assistant back into this drawer", G_CALLBACK(ap_on_dock)), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(P.ph), ap_btn("Sliding panel (not a window)", "Sliding panel", "Use the movable sliding panel", G_CALLBACK(ap_on_unwin)), FALSE, FALSE, 0);
    g_object_ref_sink(P.ph);

    gboolean want = P.shown; int m = P.mode;
    P.mode = AP_DOCK;                       /* page is currently in the drawer stack */
    P.pn->state = PS_HIDDEN; gtk_widget_hide(P.pn->frame);
    if (m != AP_DOCK) aipanel_set_mode(m == AP_WIN ? AP_WIN : AP_FLOAT);
    P.shown = want;
    if (P.mode == AP_FLOAT && want) { P.pn->state = PS_SHOWN; gtk_widget_set_opacity(P.pn->frame, 1.0); gtk_widget_show(P.pn->frame); }
}
