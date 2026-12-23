/* acds_flags.inc - v17: small vector country flags (drawn with cairo, no image files) and the "country chip"
 * used beside the address bar, on tabs and in panel title bars.  Display mode (set on the Options page):
 *   FLAGS_ICON  flag only (two-letter code shown only for countries without a drawn flag)
 *   FLAGS_TEXT  two-letter code only, as a neat pill
 *   FLAGS_BOTH  flag and code
 * Included from acds_ab_mossy_green.c's includer before anything that shows a country. Depends on GTK only. */

typedef enum { FLAGS_ICON = 0, FLAGS_TEXT, FLAGS_BOTH } FlagMode;
static FlagMode g_flag_mode = FLAGS_ICON;

typedef struct { const char *cc, *spec; } FlagDef;
/* spec: LAYOUT[;OP;OP...]
 *   LAYOUT  H:col[*w],col[*w]...  horizontal stripes   V:...  vertical stripes   F:col  plain fill
 *   OPS     C:x,y,r,col circle   S:x,y,r,col star   R:x,y,w,h,col rect   T:x,col hoist triangle
 *           X:cx,t,col nordic cross   W:x,y,r,col crescent   D:col diamond   Q:x,y,r,col lower half disc
 *           U:x,y,r,col hexagram     (x,w = fractions of width; y,h,r,t = fractions of height) */
static const FlagDef FLAG_DEFS[] = {
    {"de","H:000000,DD0000,FFCE00"}, {"fr","V:0055A4,FFFFFF,EF4135"}, {"nl","H:AE1C28,FFFFFF,21468B"},
    {"be","V:000000,FAE042,ED2939"}, {"lu","H:ED2939,FFFFFF,00A1DE"}, {"at","H:ED2939,FFFFFF,ED2939"},
    {"ch","F:DA291C;R:0.447,0.2,0.107,0.6,FFFFFF;R:0.3,0.42,0.4,0.16,FFFFFF"},
    {"it","V:009246,FFFFFF,CE2B37"}, {"ie","V:169B62,FFFFFF,FF883E"},
    {"es","H:AA151B*1,F1BF00*2,AA151B*1"},
    {"pt","V:046A38*2,DA291C*3;C:0.4,0.5,0.17,FFE000;C:0.4,0.5,0.1,DA291C"},
    {"is","F:02529C;X:0.36,0.3,FFFFFF;X:0.36,0.15,DC1E35"},
    {"no","F:BA0C2F;X:0.36,0.3,FFFFFF;X:0.36,0.15,00205B"},
    {"se","F:006AA7;X:0.36,0.2,FECC00"}, {"dk","F:C8102E;X:0.36,0.14,FFFFFF"}, {"fi","F:FFFFFF;X:0.36,0.26,003580"},
    {"pl","H:FFFFFF,DC143C"}, {"cz","H:FFFFFF,D7141A;T:0.5,11457E"}, {"sk","H:FFFFFF,0B4EA2,EE1C25;R:0.14,0.25,0.2,0.5,EE1C25"},
    {"hu","H:CE2939,FFFFFF,477050"}, {"ro","V:002B7F,FCD116,CE1126"}, {"bg","H:FFFFFF,00966E,D62612"},
    {"rs","H:C6363C,0C4076,FFFFFF"}, {"hr","H:FF0000,FFFFFF,171796;R:0.44,0.36,0.12,0.28,FF0000"}, {"si","H:FFFFFF,005DA4,ED1C24"},
    {"gr","H:0D5EAF,FFFFFF,0D5EAF,FFFFFF,0D5EAF,FFFFFF,0D5EAF,FFFFFF,0D5EAF;R:0,0,0.37,0.556,0D5EAF;R:0.148,0,0.073,0.556,FFFFFF;R:0,0.2225,0.37,0.11,FFFFFF"},
    {"lt","H:FDB913,006A44,C1272D"}, {"lv","H:9E3039*2,FFFFFF*1,9E3039*2"}, {"ee","H:0072CE,000000,FFFFFF"},
    {"ua","H:005BBB,FFD500"}, {"by","H:C8313E*2,4AA657*1;R:0,0,0.1,1,FFFFFF"}, {"ru","H:FFFFFF,0039A6,D52B1E"},
    {"md","V:0046AE,FFD200,CC092F"}, {"ge","F:FFFFFF;X:0.5,0.22,FF0000"}, {"am","H:D90012,0033A0,F2A800"},
    {"az","H:00B5E2,EF3340,509E2F;W:0.46,0.5,0.14,FFFFFF"},
    {"tr","F:E30A17;W:0.38,0.5,0.25,FFFFFF;S:0.57,0.5,0.11,FFFFFF"},
    {"il","F:FFFFFF;R:0,0.1,1,0.12,0038B8;R:0,0.78,1,0.12,0038B8;U:0.5,0.5,0.2,0038B8"},
    {"sa","F:006C35;R:0.2,0.64,0.6,0.05,FFFFFF;R:0.3,0.38,0.4,0.05,FFFFFF"},
    {"ae","H:00732F,FFFFFF,000000;R:0,0,0.25,1,FF0000"}, {"eg","H:CE1126,FFFFFF,000000;C:0.5,0.5,0.08,C09300"},
    {"ma","F:C1272D;S:0.5,0.52,0.24,006233"}, {"dz","V:006233,FFFFFF;W:0.5,0.5,0.22,D21034;S:0.56,0.5,0.1,D21034"},
    {"tn","F:E70013;C:0.5,0.5,0.26,FFFFFF;W:0.49,0.5,0.18,E70013;S:0.53,0.5,0.08,E70013"},
    {"ng","V:008751,FFFFFF,008751"}, {"ke","H:000000,BB0000,006600;C:0.5,0.5,0.2,FFFFFF;C:0.5,0.5,0.13,BB0000"},
    {"gh","H:CE1126,FCD116,006B3F;S:0.5,0.5,0.17,000000"}, {"sn","V:00853F,FDEF42,E31B23;S:0.5,0.5,0.17,00853F"},
    {"jp","F:FFFFFF;C:0.5,0.5,0.3,BC002D"},
    {"cn","F:DE2910;S:0.17,0.28,0.17,FFDE00;S:0.34,0.1,0.05,FFDE00;S:0.41,0.22,0.05,FFDE00;S:0.41,0.38,0.05,FFDE00;S:0.34,0.5,0.05,FFDE00"},
    {"tw","F:FE0000;R:0,0,0.5,0.5,000095;C:0.25,0.25,0.19,FFFFFF;C:0.25,0.25,0.14,000095;C:0.25,0.25,0.11,FFFFFF"},
    {"hk","F:DE2910;S:0.5,0.5,0.34,FFFFFF"},
    {"kr","F:FFFFFF;C:0.5,0.5,0.28,CD2E3A;Q:0.5,0.5,0.28,0047A0;R:0.1,0.12,0.12,0.04,000000;R:0.1,0.2,0.12,0.04,000000;R:0.78,0.12,0.12,0.04,000000;R:0.78,0.2,0.12,0.04,000000;R:0.1,0.76,0.12,0.04,000000;R:0.1,0.84,0.12,0.04,000000;R:0.78,0.76,0.12,0.04,000000;R:0.78,0.84,0.12,0.04,000000"},
    {"in","H:FF9933,FFFFFF,138808;C:0.5,0.5,0.16,000080;C:0.5,0.5,0.125,FFFFFF;C:0.5,0.5,0.03,000080"},
    {"pk","F:01411C;R:0,0,0.25,1,FFFFFF;W:0.62,0.5,0.24,FFFFFF;S:0.71,0.36,0.09,FFFFFF"}, {"bd","F:006A4E;C:0.45,0.5,0.3,F42A41"},
    {"id","H:FF0000,FFFFFF"}, {"th","H:A51931*1,F4F5F8*1,2D2A4A*2,F4F5F8*1,A51931*1"},
    {"my","H:CC0001,FFFFFF,CC0001,FFFFFF,CC0001,FFFFFF,CC0001,FFFFFF,CC0001,FFFFFF,CC0001,FFFFFF,CC0001,FFFFFF;R:0,0,0.5,0.5,010066;W:0.2,0.25,0.17,FFCC00;S:0.33,0.25,0.09,FFCC00"},
    {"sg","H:ED2939,FFFFFF;W:0.2,0.25,0.17,FFFFFF;S:0.27,0.14,0.05,FFFFFF;S:0.35,0.2,0.05,FFFFFF;S:0.32,0.32,0.05,FFFFFF;S:0.22,0.32,0.05,FFFFFF;S:0.19,0.2,0.05,FFFFFF"},
    {"vn","F:DA251D;S:0.5,0.52,0.3,FFFF00"}, {"ph","H:0038A8,CE1126;T:0.45,FFFFFF;S:0.13,0.5,0.1,FCD116"},
    {"kz","F:00AFCA;C:0.5,0.5,0.2,FEC50C"}, {"ir","H:239F40,FFFFFF,DA0000;C:0.5,0.5,0.1,DA0000"}, {"iq","H:CE1126,FFFFFF,000000"},
    {"br","F:009C3B;D:FFDF00;C:0.5,0.5,0.22,002776"},
    {"ar","H:74ACDF,FFFFFF,74ACDF;C:0.5,0.5,0.09,F6B40E"}, {"mx","V:006847,FFFFFF,CE1126;C:0.5,0.5,0.12,8C6B3A"},
    {"cl","H:FFFFFF,D52B1E;R:0,0,0.33,0.5,0039A6;S:0.165,0.25,0.14,FFFFFF"},
    {"co","H:FCD116*2,003893*1,CE1126*1"}, {"pe","V:D91023,FFFFFF,D91023"}, {"ve","H:FFCF00,00247D,CF142B"},
    {"ec","H:FFDD00*2,034EA2*1,ED1C24*1"},
    {"uy","H:FFFFFF,0038A8,FFFFFF,0038A8,FFFFFF,0038A8,FFFFFF,0038A8,FFFFFF;R:0,0,0.33,0.55,FFFFFF;C:0.165,0.275,0.15,FCD116"},
    {"pa","F:FFFFFF;R:0.5,0,0.5,0.5,D21034;R:0,0.5,0.5,0.5,005293;S:0.25,0.25,0.14,005293;S:0.75,0.75,0.14,D21034"},
    {"cr","H:002B7F*1,FFFFFF*1,CE1126*2,FFFFFF*1,002B7F*1"},
};

static GHashTable *g_fl_cache;

static void fl_rgb(cairo_t *cr, const char *hex) {
    unsigned v = 0; char b[7] = {0};
    for (int i = 0; i < 6 && hex[i]; i++) b[i] = hex[i];
    sscanf(b, "%6x", &v);
    cairo_set_source_rgb(cr, ((v >> 16) & 255) / 255.0, ((v >> 8) & 255) / 255.0, (v & 255) / 255.0);
}
static double fl_n(char **a, int i) { return a[i] ? g_ascii_strtod(a[i], NULL) : 0; }
static void fl_star(cairo_t *cr, double cx, double cy, double R, int n) {
    double in = n == 5 ? 0.382 : 0.46;
    for (int i = 0; i < 2 * n; i++) {
        double ang = -M_PI / 2 + i * M_PI / n, r = (i & 1) ? R * in : R;
        double x = cx + r * cos(ang), y = cy + r * sin(ang);
        if (!i) cairo_move_to(cr, x, y); else cairo_line_to(cr, x, y);
    }
    cairo_close_path(cr); cairo_fill(cr);
}
static void fl_union(cairo_t *cr, double x, double y, double w, double h) {
    cairo_save(cr);
    cairo_rectangle(cr, x, y, w, h); cairo_clip(cr);
    cairo_translate(cr, x, y);
    cairo_set_source_rgb(cr, 0.004, 0.129, 0.412); cairo_paint(cr);
    double u = h;   /* cross thickness is measured against the height */
    cairo_set_source_rgb(cr, 1, 1, 1); cairo_set_line_width(cr, 0.2 * u);
    cairo_move_to(cr, 0, 0); cairo_line_to(cr, w, h); cairo_move_to(cr, w, 0); cairo_line_to(cr, 0, h); cairo_stroke(cr);
    cairo_set_source_rgb(cr, 0.78, 0.063, 0.18); cairo_set_line_width(cr, 0.07 * u);
    cairo_move_to(cr, 0, 0); cairo_line_to(cr, w, h); cairo_move_to(cr, w, 0); cairo_line_to(cr, 0, h); cairo_stroke(cr);
    cairo_set_source_rgb(cr, 1, 1, 1);
    cairo_rectangle(cr, w / 2 - 0.17 * u, 0, 0.34 * u, h); cairo_rectangle(cr, 0, h / 2 - 0.17 * u, w, 0.34 * u); cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.78, 0.063, 0.18);
    cairo_rectangle(cr, w / 2 - 0.1 * u, 0, 0.2 * u, h); cairo_rectangle(cr, 0, h / 2 - 0.1 * u, w, 0.2 * u); cairo_fill(cr);
    cairo_restore(cr);
}
static void fl_maple(cairo_t *cr, double cx, double cy, double s) {
    static const double P[][2] = {
        {0,-1.0},{0.17,-0.64},{0.36,-0.74},{0.33,-0.28},{0.62,-0.46},{0.58,-0.2},{0.95,-0.14},{0.76,0.08},{0.9,0.26},
        {0.5,0.36},{0.55,0.6},{0.1,0.45},{0.06,0.98},
        {-0.06,0.98},{-0.1,0.45},{-0.55,0.6},{-0.5,0.36},{-0.9,0.26},{-0.76,0.08},{-0.95,-0.14},{-0.58,-0.2},{-0.62,-0.46},
        {-0.33,-0.28},{-0.36,-0.74},{-0.17,-0.64} };
    for (guint i = 0; i < G_N_ELEMENTS(P); i++) {
        double x = cx + P[i][0] * s, y = cy + P[i][1] * s;
        if (!i) cairo_move_to(cr, x, y); else cairo_line_to(cr, x, y);
    }
    cairo_close_path(cr); cairo_fill(cr);
}
/* the flags that need real shapes rather than stripes; TRUE when handled */
static gboolean fl_special(cairo_t *cr, const char *cc, double W, double H) {
    if (!g_ascii_strcasecmp(cc, "us")) {
        for (int i = 0; i < 13; i++) { if (i & 1) cairo_set_source_rgb(cr, 1, 1, 1); else fl_rgb(cr, "B22234"); cairo_rectangle(cr, 0, i * H / 13, W, H / 13 + 0.3); cairo_fill(cr); }
        fl_rgb(cr, "3C3B6E"); cairo_rectangle(cr, 0, 0, W * 0.42, H * 7 / 13.0); cairo_fill(cr);
        cairo_set_source_rgb(cr, 1, 1, 1);
        for (int r = 0; r < 4; r++) for (int c = 0; c < 5; c++) {
            double x = W * 0.42 * (c + 0.5 + (r & 1 ? 0.0 : 0.0)) / 5.0, y = H * 7 / 13.0 * (r + 0.5) / 4.0;
            cairo_arc(cr, x, y, H * 0.035, 0, 2 * M_PI); cairo_fill(cr);
        }
        return TRUE;
    }
    if (!g_ascii_strcasecmp(cc, "ca")) {
        fl_rgb(cr, "D52B1E"); cairo_paint(cr);
        cairo_set_source_rgb(cr, 1, 1, 1); cairo_rectangle(cr, W * 0.25, 0, W * 0.5, H); cairo_fill(cr);
        fl_rgb(cr, "D52B1E"); fl_maple(cr, W * 0.5, H * 0.47, H * 0.36);
        return TRUE;
    }
    if (!g_ascii_strcasecmp(cc, "gb") || !g_ascii_strcasecmp(cc, "uk")) { fl_union(cr, 0, 0, W, H); return TRUE; }
    if (!g_ascii_strcasecmp(cc, "au")) {
        fl_rgb(cr, "00247D"); cairo_paint(cr);
        fl_union(cr, 0, 0, W / 2, H / 2);
        cairo_set_source_rgb(cr, 1, 1, 1);
        fl_star(cr, W * 0.25, H * 0.76, H * 0.17, 7);
        double sx[5] = {0.76, 0.65, 0.86, 0.76, 0.81}, sy[5] = {0.12, 0.36, 0.27, 0.68, 0.43}, sr[5] = {0.08,0.08,0.08,0.08,0.05};
        for (int i = 0; i < 5; i++) fl_star(cr, W * sx[i], H * sy[i], H * sr[i], 5);
        return TRUE;
    }
    if (!g_ascii_strcasecmp(cc, "nz")) {
        fl_rgb(cr, "00247D"); cairo_paint(cr);
        fl_union(cr, 0, 0, W / 2, H / 2);
        double sx[4] = {0.76, 0.66, 0.87, 0.76}, sy[4] = {0.22, 0.45, 0.42, 0.78};
        for (int i = 0; i < 4; i++) { cairo_set_source_rgb(cr, 1, 1, 1); fl_star(cr, W * sx[i], H * sy[i], H * 0.1, 5); fl_rgb(cr, "CC142B"); fl_star(cr, W * sx[i], H * sy[i], H * 0.075, 5); }
        return TRUE;
    }
    if (!g_ascii_strcasecmp(cc, "za")) {
        fl_rgb(cr, "DE3831"); cairo_rectangle(cr, 0, 0, W, H / 2); cairo_fill(cr);
        fl_rgb(cr, "002395"); cairo_rectangle(cr, 0, H / 2, W, H / 2); cairo_fill(cr);
        cairo_save(cr);
        cairo_rectangle(cr, 0, 0, W, H); cairo_clip(cr);
        cairo_set_line_cap(cr, CAIRO_LINE_CAP_BUTT);
        for (int pass = 0; pass < 2; pass++) {
            if (pass == 0) { cairo_set_source_rgb(cr, 1, 1, 1); cairo_set_line_width(cr, H * 0.44); }
            else { fl_rgb(cr, "007A4D"); cairo_set_line_width(cr, H * 0.28); }
            cairo_move_to(cr, -W * 0.05, -H * 0.05); cairo_line_to(cr, W * 0.4, H * 0.5); cairo_line_to(cr, W, H * 0.5);
            cairo_move_to(cr, -W * 0.05, H * 1.05); cairo_line_to(cr, W * 0.4, H * 0.5); cairo_stroke(cr);
        }
        cairo_restore(cr);
        fl_rgb(cr, "FFB612"); cairo_move_to(cr, 0, H * 0.1); cairo_line_to(cr, W * 0.34, H * 0.5); cairo_line_to(cr, 0, H * 0.9); cairo_close_path(cr); cairo_fill(cr);
        cairo_set_source_rgb(cr, 0, 0, 0); cairo_move_to(cr, 0, H * 0.2); cairo_line_to(cr, W * 0.25, H * 0.5); cairo_line_to(cr, 0, H * 0.8); cairo_close_path(cr); cairo_fill(cr);
        return TRUE;
    }
    return FALSE;
}
static void fl_draw_spec(cairo_t *cr, const char *spec, double W, double H) {
    char **parts = g_strsplit(spec, ";", -1);
    const char *lay = parts[0];
    if (lay[0] == 'H' || lay[0] == 'V') {
        char **cols = g_strsplit(lay + 2, ",", -1);
        double wts[40], tot = 0; int n = 0;
        for (; cols[n] && n < 40; n++) { char *st = strchr(cols[n], '*'); wts[n] = st ? g_ascii_strtod(st + 1, NULL) : 1; tot += wts[n]; }
        double pos = 0;
        for (int i = 0; i < n; i++) {
            double sz = (lay[0] == 'H' ? H : W) * wts[i] / tot;
            fl_rgb(cr, cols[i]);
            if (lay[0] == 'H') cairo_rectangle(cr, 0, pos, W, sz + 0.3); else cairo_rectangle(cr, pos, 0, sz + 0.3, H);
            cairo_fill(cr); pos += sz;
        }
        g_strfreev(cols);
    } else if (lay[0] == 'F') { fl_rgb(cr, lay + 2); cairo_paint(cr); }
    for (int i = 1; parts[i]; i++) {
        char op = parts[i][0];
        char **a = g_strsplit(parts[i] + 2, ",", -1);
        int na = g_strv_length(a);
        const char *col = na ? a[na - 1] : "FFFFFF";
        switch (op) {
        case 'C': fl_rgb(cr, col); cairo_arc(cr, fl_n(a, 0) * W, fl_n(a, 1) * H, fl_n(a, 2) * H, 0, 2 * M_PI); cairo_fill(cr); break;
        case 'S': fl_rgb(cr, col); fl_star(cr, fl_n(a, 0) * W, fl_n(a, 1) * H, fl_n(a, 2) * H, 5); break;
        case 'R': fl_rgb(cr, col); cairo_rectangle(cr, fl_n(a, 0) * W, fl_n(a, 1) * H, fl_n(a, 2) * W, fl_n(a, 3) * H); cairo_fill(cr); break;
        case 'T': fl_rgb(cr, col); cairo_move_to(cr, 0, 0); cairo_line_to(cr, 0, H); cairo_line_to(cr, fl_n(a, 0) * W, H / 2); cairo_close_path(cr); cairo_fill(cr); break;
        case 'X': { double cx = fl_n(a, 0) * W, t = fl_n(a, 1) * H; fl_rgb(cr, col);
                    cairo_rectangle(cr, cx - t / 2, 0, t, H); cairo_rectangle(cr, 0, H / 2 - t / 2, W, t); cairo_fill(cr); break; }
        case 'W': { double x = fl_n(a, 0) * W, y = fl_n(a, 1) * H, r = fl_n(a, 2) * H;
                    cairo_save(cr);
                    cairo_rectangle(cr, 0, 0, W, H); cairo_arc(cr, x + r * 0.4, y, r * 0.8, 0, 2 * M_PI);
                    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD); cairo_clip(cr);
                    fl_rgb(cr, col); cairo_arc(cr, x, y, r, 0, 2 * M_PI); cairo_fill(cr);
                    cairo_restore(cr); break; }
        case 'D': fl_rgb(cr, col); cairo_move_to(cr, W * 0.5, H * 0.12); cairo_line_to(cr, W * 0.9, H * 0.5); cairo_line_to(cr, W * 0.5, H * 0.88); cairo_line_to(cr, W * 0.1, H * 0.5); cairo_close_path(cr); cairo_fill(cr); break;
        case 'Q': fl_rgb(cr, col); cairo_arc(cr, fl_n(a, 0) * W, fl_n(a, 1) * H, fl_n(a, 2) * H, 0, M_PI); cairo_fill(cr); break;
        case 'U': { double x = fl_n(a, 0) * W, y = fl_n(a, 1) * H, r = fl_n(a, 2) * H; fl_rgb(cr, col); cairo_set_line_width(cr, MAX(0.8, r * 0.28));
                    for (int k = 0; k < 2; k++) { for (int j = 0; j < 3; j++) { double an = (k ? M_PI / 2 : -M_PI / 2) + j * 2 * M_PI / 3;
                        double px = x + r * cos(an), py = y + r * sin(an); if (!j) cairo_move_to(cr, px, py); else cairo_line_to(cr, px, py); }
                        cairo_close_path(cr); cairo_stroke(cr); }
                    break; }
        }
        g_strfreev(a);
    }
    g_strfreev(parts);
}
static void fl_round_rect(cairo_t *cr, double x, double y, double w, double h, double r) {
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -M_PI / 2, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, M_PI / 2);
    cairo_arc(cr, x + r, y + h - r, r, M_PI / 2, M_PI);
    cairo_arc(cr, x + r, y + r, r, M_PI, 3 * M_PI / 2);
    cairo_close_path(cr);
}
static const FlagDef *fl_find(const char *cc) {
    for (guint i = 0; i < G_N_ELEMENTS(FLAG_DEFS); i++) if (!g_ascii_strcasecmp(FLAG_DEFS[i].cc, cc)) return &FLAG_DEFS[i];
    return NULL;
}
static gboolean fl_has(const char *cc) {
    if (!cc || strlen(cc) != 2) return FALSE;
    static const char *sp[] = { "us", "ca", "gb", "uk", "au", "nz", "za" };
    for (guint i = 0; i < G_N_ELEMENTS(sp); i++) if (!g_ascii_strcasecmp(sp[i], cc)) return TRUE;
    return fl_find(cc) != NULL;
}
/* a W x H (logical px) flag, drawn at 2x for sharpness: rounded corners, soft gloss, hairline edge */
static cairo_surface_t *fl_surface(const char *cc, int W, int H) {
    if (!g_fl_cache) g_fl_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)cairo_surface_destroy);
    char *key = g_strdup_printf("%s|%d|%d", cc, W, H);
    cairo_surface_t *s = g_hash_table_lookup(g_fl_cache, key);
    if (s) { g_free(key); return s; }
    s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, W * 2, H * 2);
    cairo_surface_set_device_scale(s, 2, 2);
    cairo_t *cr = cairo_create(s);
    double r = MAX(2.0, H * 0.16);
    cairo_save(cr);
    fl_round_rect(cr, 0.5, 0.5, W - 1, H - 1, r); cairo_clip(cr);
    const FlagDef *d = fl_find(cc);
    cairo_save(cr); cairo_translate(cr, 0.5, 0.5);
    if (!fl_special(cr, cc, W - 1, H - 1)) { if (d) fl_draw_spec(cr, d->spec, W - 1, H - 1); }
    cairo_restore(cr);
    cairo_pattern_t *g = cairo_pattern_create_linear(0, 0, 0, H);
    cairo_pattern_add_color_stop_rgba(g, 0, 1, 1, 1, 0.26);
    cairo_pattern_add_color_stop_rgba(g, 0.45, 1, 1, 1, 0.04);
    cairo_pattern_add_color_stop_rgba(g, 1, 0, 0, 0, 0.18);
    cairo_set_source(cr, g); cairo_paint(cr); cairo_pattern_destroy(g);
    cairo_restore(cr);
    fl_round_rect(cr, 0.5, 0.5, W - 1, H - 1, r);
    cairo_set_source_rgba(cr, 0, 0, 0, 0.5); cairo_set_line_width(cr, 1.0); cairo_stroke(cr);
    cairo_destroy(cr);
    g_hash_table_insert(g_fl_cache, key, s);
    return s;
}

/* ---------------------------------------------------------------- country chip (flag and/or code) */
typedef struct { GtkWidget *img, *lbl; int W, H; char *cc; } CcChip;
static GPtrArray *g_cc_chips;

static void cc_apply(GtkWidget *box, CcChip *c) {
    gboolean any = c->cc && strlen(c->cc) == 2;
    gboolean has = any && fl_has(c->cc);
    if (!any) { gtk_widget_hide(box); return; }
    if (has) gtk_image_set_from_surface(GTK_IMAGE(c->img), fl_surface(c->cc, c->W, c->H));
    char *up = g_ascii_strup(c->cc, -1);
    gtk_label_set_text(GTK_LABEL(c->lbl), up);
    g_free(up);
    gtk_widget_set_visible(c->img, has && g_flag_mode != FLAGS_TEXT);
    gtk_widget_set_visible(c->lbl, g_flag_mode != FLAGS_ICON || !has);
    gtk_widget_show(box);
}
static void cc_chip_destroyed(GtkWidget *w, gpointer d) {
    CcChip *c = d;
    if (g_cc_chips) g_ptr_array_remove(g_cc_chips, w);
    g_free(c->cc); g_free(c);
}
static GtkWidget *cc_chip_new(int W, int H) {
    CcChip *c = g_new0(CcChip, 1);
    c->W = W; c->H = H;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    c->img = gtk_image_new();
    c->lbl = gtk_label_new("");
    gtk_style_context_add_class(gtk_widget_get_style_context(c->lbl), "acds-cc-text");
    gtk_style_context_add_class(gtk_widget_get_style_context(box), "acds-cc");
    gtk_widget_set_valign(c->img, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(box), c->img, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), c->lbl, FALSE, FALSE, 0);
    gtk_widget_set_no_show_all(box, TRUE);
    gtk_widget_set_no_show_all(c->img, TRUE);
    gtk_widget_set_no_show_all(c->lbl, TRUE);
    g_object_set_data(G_OBJECT(box), "cc-chip", c);
    g_signal_connect(box, "destroy", G_CALLBACK(cc_chip_destroyed), c);
    if (!g_cc_chips) g_cc_chips = g_ptr_array_new();
    g_ptr_array_add(g_cc_chips, box);
    return box;
}
static void cc_chip_set(GtkWidget *box, const char *cc) {
    CcChip *c = g_object_get_data(G_OBJECT(box), "cc-chip");
    if (!c) return;
    g_free(c->cc);
    c->cc = (cc && strlen(cc) == 2) ? g_ascii_strdown(cc, -1) : NULL;
    cc_apply(box, c);
}
static void flags_set_mode(FlagMode m) {
    g_flag_mode = m;
    if (!g_cc_chips) return;
    for (guint i = 0; i < g_cc_chips->len; i++) {
        GtkWidget *b = g_cc_chips->pdata[i];
        CcChip *c = g_object_get_data(G_OBJECT(b), "cc-chip");
        if (c) cc_apply(b, c);
    }
}
