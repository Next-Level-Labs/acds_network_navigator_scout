/* acds_about.inc - v19: the application logo, the About window and the Ship's Manifest.
 *
 *   Logo     : embedded (acds_logo.h), shown beside the security HUD and at the far left of the header bar, and as the
 *              window icon.  The human can swap it for any image from disk (Options > Ship's manifest); the choice is kept.
 *   About    : click the logo.  A themed window about 30 x 25 cm (sized from the monitor's real dimensions, never larger
 *              than the screen), scrollable, the logo centred at the top and under it a parchment scroll drawn in code
 *              with a sailor's roll of Names and Ranks in calligraphy.
 *   Manifest : the roll is kept in ~/.config/acds_browser/manifest.txt and edited from the Options page (add, update, move,
 *              remove); the scroll grows with the list and the window scrolls.
 * Included after acds_hud.inc. */

#include "acds_logo.h"

typedef struct { char *rank, *name; } AbEntry;

static struct {
    BrowserApp *app;
    GPtrArray *list;                 /* AbEntry * */
    char *logo_path, *font;          /* custom logo file / chosen name font; NULL = built in */
    GdkPixbuf *logo;
    GPtrArray *imgs;                 /* every GtkImage showing the logo (size in "px" data) */
    GtkWidget *win, *man_da;
    int edit_idx, last_w;
    GtkWidget *o_rank, *o_name, *o_list, *o_add, *o_upd, *o_font;
} AB = { .edit_idx = -1 };

/* ---------------------------------------------------------------- storage */
static char *ab_dir(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", NULL); }
static char *ab_file(void) { return g_build_filename(g_get_user_config_dir(), "acds_browser", "manifest.txt", NULL); }
static void ab_clean(char *s) { for (; s && *s; s++) if (*s == '\t' || *s == '\n' || *s == '\r') *s = ' '; }
static void ab_entry_free(gpointer p) { AbEntry *e = p; g_free(e->rank); g_free(e->name); g_free(e); }
static void ab_add_entry(const char *rank, const char *name) {
    AbEntry *e = g_new0(AbEntry, 1);
    e->rank = g_strstrip(g_strdup(rank ? rank : "")); e->name = g_strstrip(g_strdup(name ? name : ""));
    ab_clean(e->rank); ab_clean(e->name);
    g_ptr_array_add(AB.list, e);
}
static void ab_save_list(void) {
    GString *s = g_string_new(NULL);
    for (guint i = 0; i < AB.list->len; i++) { AbEntry *e = AB.list->pdata[i]; g_string_append_printf(s, "%s\t%s\n", e->rank, e->name); }
    char *d = ab_dir(), *f = ab_file();
    mkdir_p(d);
    g_file_set_contents(f, s->str, -1, NULL);
    g_free(d); g_free(f); g_string_free(s, TRUE);
}
static void ab_conf(gboolean save) {
    GKeyFile *kf = g_key_file_new(); char *p = ui_conf_path(), *d = g_path_get_dirname(p);
    g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL);
    if (save) {
        if (AB.logo_path && *AB.logo_path) g_key_file_set_string(kf, "about", "logo", AB.logo_path); else g_key_file_remove_key(kf, "about", "logo", NULL);
        if (AB.font && *AB.font) g_key_file_set_string(kf, "about", "font", AB.font); else g_key_file_remove_key(kf, "about", "font", NULL);
        mkdir_p(d);
        char *data = g_key_file_to_data(kf, NULL, NULL);
        g_file_set_contents(p, data, -1, NULL); g_free(data);
    } else {
        g_free(AB.logo_path); g_free(AB.font);
        AB.logo_path = g_key_file_get_string(kf, "about", "logo", NULL);
        AB.font = g_key_file_get_string(kf, "about", "font", NULL);
    }
    g_free(d); g_free(p); g_key_file_free(kf);
}
static void ab_ensure(void) {
    if (AB.list) return;
    AB.list = g_ptr_array_new_with_free_func(ab_entry_free);
    AB.imgs = g_ptr_array_new();
    ab_conf(FALSE);
    char *f = ab_file(), *txt = NULL;
    if (g_file_get_contents(f, &txt, NULL, NULL)) {
        char **ln = g_strsplit(txt, "\n", -1);
        for (int i = 0; ln[i]; i++) {
            if (!*ln[i]) continue;
            char **kv = g_strsplit(ln[i], "\t", 2);
            ab_add_entry(kv[0], kv[1] ? kv[1] : "");
            g_strfreev(kv);
        }
        g_strfreev(ln);
    } else {                                            /* first run: a few seats for the human to fill */
        ab_add_entry("Captain", "Your name here");
        ab_add_entry("First Mate", "Your name here");
        ab_add_entry("Navigator", "Your name here");
        ab_save_list();
    }
    g_free(txt); g_free(f);
}

/* ---------------------------------------------------------------- the logo */
static GdkPixbuf *ab_logo_full(void) {
    ab_ensure();
    if (AB.logo) return AB.logo;
    if (AB.logo_path && *AB.logo_path) AB.logo = gdk_pixbuf_new_from_file(AB.logo_path, NULL);
    if (!AB.logo) {
        GdkPixbufLoader *l = gdk_pixbuf_loader_new_with_type("png", NULL);
        if (l) {
            gdk_pixbuf_loader_write(l, ACDS_LOGO_PNG, ACDS_LOGO_PNG_LEN, NULL);
            gdk_pixbuf_loader_close(l, NULL);
            AB.logo = gdk_pixbuf_loader_get_pixbuf(l);
            if (AB.logo) g_object_ref(AB.logo);
            g_object_unref(l);
        }
    }
    return AB.logo;
}
/* scaled to fit a px x px box, aspect kept; caller owns the result */
static GdkPixbuf *ab_logo_scaled(int px) {
    GdkPixbuf *f = ab_logo_full();
    if (!f) return NULL;
    int w = gdk_pixbuf_get_width(f), h = gdk_pixbuf_get_height(f);
    double k = (double)px / MAX(w, h);
    return gdk_pixbuf_scale_simple(f, MAX(1, (int)(w * k)), MAX(1, (int)(h * k)), GDK_INTERP_HYPER);
}
static void ab_img_gone(GtkWidget *w, gpointer d) { if (AB.imgs) g_ptr_array_remove(AB.imgs, w); }
static void ab_img_fill(GtkWidget *img) {
    GdkPixbuf *p = ab_logo_scaled(GPOINTER_TO_INT(g_object_get_data(G_OBJECT(img), "px")));
    if (p) { gtk_image_set_from_pixbuf(GTK_IMAGE(img), p); g_object_unref(p); }
}
static GtkWidget *ab_img_new(int px) {
    ab_ensure();
    GtkWidget *img = gtk_image_new();
    g_object_set_data(G_OBJECT(img), "px", GINT_TO_POINTER(px));
    ab_img_fill(img);
    g_ptr_array_add(AB.imgs, img);
    g_signal_connect(img, "destroy", G_CALLBACK(ab_img_gone), NULL);
    return img;
}
static void about_set_window_icon(GtkWindow *w) {
    GdkPixbuf *p = ab_logo_scaled(128);
    if (p) { gtk_window_set_icon(w, p); g_object_unref(p); }
}
static void ab_logo_changed(void) {
    if (AB.logo) { g_object_unref(AB.logo); AB.logo = NULL; }
    for (guint i = 0; i < AB.imgs->len; i++) ab_img_fill(AB.imgs->pdata[i]);
    if (AB.app && AB.app->window) about_set_window_icon(GTK_WINDOW(AB.app->window));
    if (AB.win) gtk_window_set_icon(GTK_WINDOW(AB.win), NULL);
}

/* ---------------------------------------------------------------- the scroll */
static double ab_unit(double w) { return CLAMP(w / 900.0, 0.65, 1.5); }
static int ab_man_h(double w) { return (int)(ab_unit(w) * (282 + 46 * MAX(1, (int)AB.list->len))); }
static PangoFontDescription *ab_fd(gboolean script, double px, gboolean bold) {
    PangoFontDescription *fd;
    if (script) {
        if (AB.font && *AB.font) fd = pango_font_description_from_string(AB.font);
        else fd = pango_font_description_from_string("Z003, URW Chancery L, Apple Chancery, Lucida Calligraphy, Monotype Corsiva, TeX Gyre Chorus, Purisa, serif Italic");
    } else {
        fd = pango_font_description_from_string("Cinzel, Trajan Pro, Optima, Palatino, serif");
        if (bold) pango_font_description_set_weight(fd, PANGO_WEIGHT_BOLD);
    }
    pango_font_description_set_absolute_size(fd, px * PANGO_SCALE);
    return fd;
}
/* draws text with its top at y; align 0 left, 1 centre, 2 right; returns the width */
static double ab_text(cairo_t *cr, PangoFontDescription *fd, const char *txt, double x, double y, int align, double spacing, double *out_h) {
    PangoLayout *l = pango_cairo_create_layout(cr);
    pango_layout_set_font_description(l, fd);
    pango_layout_set_text(l, txt, -1);
    if (spacing > 0) {
        PangoAttrList *al = pango_attr_list_new();
        pango_attr_list_insert(al, pango_attr_letter_spacing_new((int)(spacing * PANGO_SCALE)));
        pango_layout_set_attributes(l, al); pango_attr_list_unref(al);
    }
    int w, h; pango_layout_get_pixel_size(l, &w, &h);
    double px = align == 1 ? x - w / 2.0 : align == 2 ? x - w : x;
    cairo_move_to(cr, px, y);
    pango_cairo_show_layout(cr, l);
    g_object_unref(l);
    if (out_h) *out_h = h;
    return w;
}
static double ab_wave(double x, double seed) { return 2.6 * sin(x * 0.045 + seed) + 1.6 * sin(x * 0.13 + seed * 2.1) + 0.8 * sin(x * 0.31 + seed * 3.3); }
static void ab_diamond(cairo_t *cr, double x, double y, double r) {
    cairo_move_to(cr, x, y - r); cairo_line_to(cr, x + r * 0.7, y); cairo_line_to(cr, x, y + r); cairo_line_to(cr, x - r * 0.7, y); cairo_close_path(cr); cairo_fill(cr);
}
static void ab_star4(cairo_t *cr, double x, double y, double R, double r) {
    for (int i = 0; i < 8; i++) {
        double a = -M_PI / 2 + i * M_PI / 4, rr = (i & 1) ? r : R;
        if (!i) cairo_move_to(cr, x + rr * cos(a), y + rr * sin(a)); else cairo_line_to(cr, x + rr * cos(a), y + rr * sin(a));
    }
    cairo_close_path(cr); cairo_fill(cr);
}
static void ab_roller(cairo_t *cr, double x, double y0, double y1, double rw, double u) {
    double kw = rw * 0.5, kh = 15 * u, cx = x + rw / 2;
    cairo_pattern_t *g;
    /* knobs, top and bottom */
    for (int k = 0; k < 2; k++) {
        double ky = k ? y1 : y0 - kh;
        g = cairo_pattern_create_linear(cx - kw / 2, 0, cx + kw / 2, 0);
        cairo_pattern_add_color_stop_rgb(g, 0, 0.35, 0.22, 0.09); cairo_pattern_add_color_stop_rgb(g, 0.4, 0.86, 0.68, 0.34); cairo_pattern_add_color_stop_rgb(g, 1, 0.30, 0.18, 0.07);
        cairo_set_source(cr, g); cairo_rectangle(cr, cx - kw / 2, ky, kw, kh); cairo_fill(cr); cairo_pattern_destroy(g);
        cairo_set_source_rgb(cr, 0.80, 0.62, 0.28);
        cairo_arc(cr, cx, k ? y1 + kh : y0 - kh, kw * 0.62, 0, 2 * M_PI); cairo_fill(cr);
        cairo_set_source_rgba(cr, 1, 0.95, 0.75, 0.6); cairo_arc(cr, cx - kw * 0.15, (k ? y1 + kh : y0 - kh) - kw * 0.15, kw * 0.2, 0, 2 * M_PI); cairo_fill(cr);
    }
    /* body */
    g = cairo_pattern_create_linear(x, 0, x + rw, 0);
    cairo_pattern_add_color_stop_rgb(g, 0, 0.36, 0.23, 0.10); cairo_pattern_add_color_stop_rgb(g, 0.22, 0.80, 0.60, 0.30);
    cairo_pattern_add_color_stop_rgb(g, 0.45, 0.96, 0.84, 0.55); cairo_pattern_add_color_stop_rgb(g, 0.78, 0.72, 0.50, 0.22); cairo_pattern_add_color_stop_rgb(g, 1, 0.30, 0.18, 0.07);
    cairo_set_source(cr, g); cairo_rectangle(cr, x, y0, rw, y1 - y0); cairo_fill(cr); cairo_pattern_destroy(g);
    /* gold bands and the ends of the cylinder */
    cairo_set_source_rgba(cr, 0.72, 0.53, 0.17, 0.95);
    cairo_rectangle(cr, x, y0 + 7 * u, rw, 4 * u); cairo_rectangle(cr, x, y1 - 11 * u, rw, 4 * u); cairo_fill(cr);
    cairo_set_source_rgba(cr, 0.25, 0.15, 0.05, 0.55); cairo_set_line_width(cr, 1);
    cairo_rectangle(cr, x + 0.5, y0 + 0.5, rw - 1, y1 - y0 - 1); cairo_stroke(cr);
}
/* the whole parchment scroll */
static gboolean ab_man_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    double W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w), u = ab_unit(W);
    double rw = 30 * u, m = 6 * u, pl = m + rw * 0.5, pr = W - m - rw * 0.5, top = 18 * u, bot = H - 18 * u;
    int n = AB.list->len;
    cairo_pattern_t *g;
    /* soft shadow under the paper */
    cairo_save(cr); cairo_translate(cr, 3 * u, 5 * u);
    cairo_move_to(cr, pl, top); cairo_line_to(cr, pr, top); cairo_line_to(cr, pr, bot); cairo_line_to(cr, pl, bot); cairo_close_path(cr);
    cairo_set_source_rgba(cr, 0, 0, 0, 0.28); cairo_fill(cr); cairo_restore(cr);
    /* paper with wavy top and bottom edges */
    #define PAPER_PATH() do { cairo_new_path(cr); cairo_move_to(cr, pl, top + u * ab_wave(pl, 1)); \
        for (double x = pl; x <= pr; x += 5) cairo_line_to(cr, x, top + u * ab_wave(x, 1)); \
        cairo_line_to(cr, pr, bot + u * ab_wave(pr, 2)); \
        for (double x = pr; x >= pl; x -= 5) cairo_line_to(cr, x, bot + u * ab_wave(x, 2)); \
        cairo_close_path(cr); } while (0)
    PAPER_PATH();
    g = cairo_pattern_create_linear(0, top, 0, bot);
    cairo_pattern_add_color_stop_rgb(g, 0, 0.97, 0.91, 0.74); cairo_pattern_add_color_stop_rgb(g, 0.5, 0.94, 0.85, 0.64); cairo_pattern_add_color_stop_rgb(g, 1, 0.89, 0.76, 0.52);
    cairo_set_source(cr, g); cairo_fill_preserve(cr); cairo_pattern_destroy(g);
    cairo_save(cr); cairo_clip(cr);
    g = cairo_pattern_create_radial(W / 2, H / 2, MIN(W, H) * 0.25, W / 2, H / 2, MAX(W, H) * 0.62);
    cairo_pattern_add_color_stop_rgba(g, 0, 0.35, 0.2, 0.05, 0); cairo_pattern_add_color_stop_rgba(g, 1, 0.35, 0.2, 0.05, 0.42);
    cairo_set_source(cr, g); cairo_paint(cr); cairo_pattern_destroy(g);
    guint32 seed = 12345;                                         /* fixed speckle so the paper never shimmers */
    for (int i = 0; i < (int)(W * H / 700); i++) {
        seed = seed * 1664525u + 1013904223u; double sx = pl + (seed >> 8) % (int)(pr - pl);
        seed = seed * 1664525u + 1013904223u; double sy = top + (seed >> 8) % (int)MAX(1, bot - top);
        seed = seed * 1664525u + 1013904223u; double a = 0.03 + ((seed >> 8) % 100) / 1000.0, r = (0.4 + ((seed >> 8) % 8) / 8.0) * u;
        cairo_set_source_rgba(cr, 0.4, 0.25, 0.08, a); cairo_arc(cr, sx, sy, r, 0, 2 * M_PI); cairo_fill(cr);
    }
    cairo_restore(cr);
    PAPER_PATH(); cairo_set_source_rgba(cr, 0.35, 0.22, 0.07, 0.75); cairo_set_line_width(cr, 1.2); cairo_stroke(cr);
    /* gold double frame with ornaments */
    double fl = pl + 24 * u, fr = pr - 24 * u, ft = top + 24 * u, fb = bot - 24 * u;
    cairo_set_source_rgba(cr, 0.72, 0.53, 0.17, 0.95); cairo_set_line_width(cr, 2.4 * u); cairo_rectangle(cr, fl, ft, fr - fl, fb - ft); cairo_stroke(cr);
    cairo_set_source_rgba(cr, 0.35, 0.24, 0.08, 0.75); cairo_set_line_width(cr, 0.9 * u); cairo_rectangle(cr, fl + 5 * u, ft + 5 * u, fr - fl - 10 * u, fb - ft - 10 * u); cairo_stroke(cr);
    cairo_set_source_rgba(cr, 0.72, 0.53, 0.17, 1);
    double cxs[4] = { fl, fr, fl, fr }, cys[4] = { ft, ft, fb, fb };
    for (int i = 0; i < 4; i++) ab_diamond(cr, cxs[i], cys[i], 7 * u);
    ab_diamond(cr, W / 2, ft, 6 * u); ab_diamond(cr, W / 2, fb, 6 * u);
    /* heading */
    double tl = fl + 34 * u, tr = fr - 34 * u, mid = W / 2, h;
    PangoFontDescription *fd;
    fd = ab_fd(TRUE, 44 * u, FALSE);
    cairo_set_source_rgba(cr, 0.95, 0.88, 0.7, 0.9); ab_text(cr, fd, "Ship's Company", mid + 1, ft + 17 * u, 1, 0, NULL);
    cairo_set_source_rgb(cr, 0.10, 0.22, 0.45); ab_text(cr, fd, "Ship's Company", mid, ft + 16 * u, 1, 0, &h);
    pango_font_description_free(fd);
    fd = ab_fd(FALSE, 11.5 * u, TRUE);
    cairo_set_source_rgb(cr, 0.42, 0.29, 0.12); ab_text(cr, fd, "MANIFEST OF NAMES AND RANKS", mid, ft + 16 * u + h + 4 * u, 1, 3 * u, NULL);
    pango_font_description_free(fd);
    double dy = ft + 98 * u;
    cairo_set_source_rgba(cr, 0.72, 0.53, 0.17, 1); cairo_set_line_width(cr, 1.4 * u);
    cairo_move_to(cr, mid - 190 * u, dy); cairo_line_to(cr, mid - 18 * u, dy); cairo_move_to(cr, mid + 18 * u, dy); cairo_line_to(cr, mid + 190 * u, dy); cairo_stroke(cr);
    ab_star4(cr, mid, dy, 11 * u, 3.5 * u);
    double name_x = tl + (tr - tl) * 0.40;
    fd = ab_fd(FALSE, 10.5 * u, TRUE);
    cairo_set_source_rgb(cr, 0.42, 0.29, 0.12);
    ab_text(cr, fd, "RANK", tl + 6 * u, dy + 16 * u, 0, 2.5 * u, NULL); ab_text(cr, fd, "NAME", name_x, dy + 16 * u, 0, 2.5 * u, NULL);
    pango_font_description_free(fd);
    double ry = dy + 40 * u, rowh = 46 * u;
    cairo_set_source_rgba(cr, 0.35, 0.24, 0.08, 0.5); cairo_set_line_width(cr, 0.9 * u); cairo_move_to(cr, tl, ry - 4 * u); cairo_line_to(cr, tr, ry - 4 * u); cairo_stroke(cr);
    /* the roll */
    if (!n) {
        fd = ab_fd(TRUE, 22 * u, FALSE);
        cairo_set_source_rgba(cr, 0.35, 0.24, 0.08, 0.8);
        ab_text(cr, fd, "No names yet - add the crew in Options", mid, ry + 8 * u, 1, 0, NULL);
        pango_font_description_free(fd);
    }
    PangoFontDescription *fr_ = ab_fd(FALSE, 14 * u, TRUE), *fn = ab_fd(TRUE, 28 * u, FALSE);
    for (int i = 0; i < n; i++) {
        AbEntry *e = AB.list->pdata[i];
        double yy = ry + i * rowh, rh, nh;
        cairo_set_source_rgba(cr, 0.72, 0.53, 0.17, 1); ab_diamond(cr, tl - 10 * u, yy + rowh * 0.5, 4.5 * u);
        cairo_set_source_rgb(cr, 0.10, 0.22, 0.45);
        char *up = g_utf8_strup(e->rank, -1);
        double rwid = ab_text(cr, fr_, up, tl + 6 * u, yy + (rowh - 18 * u) / 2, 0, 1.5 * u, &rh);
        g_free(up);
        cairo_set_source_rgb(cr, 0.16, 0.10, 0.04);
        ab_text(cr, fn, e->name, name_x, yy + (rowh - 34 * u) / 2, 0, 0, &nh);
        if (*e->rank) {                                          /* dotted leader from the rank to the name */
            cairo_set_source_rgba(cr, 0.42, 0.29, 0.12, 0.65);
            for (double x = tl + 6 * u + rwid + 10 * u; x < name_x - 10 * u; x += 7 * u) { cairo_arc(cr, x, yy + rowh * 0.62, 1.05 * u, 0, 2 * M_PI); cairo_fill(cr); }
        }
        cairo_set_source_rgba(cr, 0.35, 0.24, 0.08, 0.18); cairo_set_line_width(cr, 0.8 * u);
        cairo_move_to(cr, name_x, yy + rowh - 5 * u); cairo_line_to(cr, tr, yy + rowh - 5 * u); cairo_stroke(cr);
    }
    pango_font_description_free(fr_); pango_font_description_free(fn);
    fd = ab_fd(TRUE, 19 * u, FALSE);
    cairo_set_source_rgba(cr, 0.42, 0.29, 0.12, 0.9);
    ab_text(cr, fd, "~ Fair winds and following seas ~", mid, fb - 36 * u, 1, 0, NULL);
    pango_font_description_free(fd);
    /* the two rollers over the paper's edges */
    ab_roller(cr, m, 22 * u, H - 22 * u, rw, u);
    ab_roller(cr, W - m - rw, 22 * u, H - 22 * u, rw, u);
    return FALSE;
}
static void ab_man_alloc(GtkWidget *w, GdkRectangle *a, gpointer d) {
    if (a->width == AB.last_w) return;
    AB.last_w = a->width;
    gtk_widget_set_size_request(w, -1, ab_man_h(a->width));
}
static void ab_redraw(void) {
    if (!AB.man_da) return;
    gtk_widget_set_size_request(AB.man_da, -1, ab_man_h(MAX(300, gtk_widget_get_allocated_width(AB.man_da))));
    gtk_widget_queue_draw(AB.man_da);
}

/* ---------------------------------------------------------------- the About window */
static void ab_win_size(int *w, int *h) {
    GdkDisplay *d = gdk_display_get_default();
    GdkMonitor *m = NULL;
    if (AB.app && AB.app->window && gtk_widget_get_window(AB.app->window)) m = gdk_display_get_monitor_at_window(d, gtk_widget_get_window(AB.app->window));
    if (!m) m = gdk_display_get_primary_monitor(d);
    if (!m) m = gdk_display_get_monitor(d, 0);
    GdkRectangle wa = { 0, 0, 1280, 800 }, g = { 0, 0, 1280, 800 };
    double ppcm = 37.8;                                          /* 96 dpi when the monitor does not say */
    if (m) {
        gdk_monitor_get_workarea(m, &wa); gdk_monitor_get_geometry(m, &g);
        int mmw = gdk_monitor_get_width_mm(m);
        if (mmw > 50) ppcm = g.width / (mmw / 10.0);
    }
    ppcm = CLAMP(ppcm, 20, 90);
    *w = MIN((int)(30 * ppcm), (int)(wa.width * 0.92));
    *h = MIN((int)(25 * ppcm), (int)(wa.height * 0.92));
}
static gboolean ab_win_key(GtkWidget *w, GdkEventKey *e, gpointer d) { if (e->keyval == GDK_KEY_Escape) { gtk_widget_destroy(w); return TRUE; } return FALSE; }
static gboolean ab_scroll_top(gpointer d) {
    if (AB.win && GTK_IS_SCROLLED_WINDOW(d)) gtk_adjustment_set_value(gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(d)), 0);
    return G_SOURCE_REMOVE;
}
static void ab_win_gone(GtkWidget *w, gpointer d) { AB.win = NULL; AB.man_da = NULL; AB.last_w = 0; }
static void ab_close_clicked(GtkButton *b, gpointer d) { if (AB.win) gtk_widget_destroy(AB.win); }
static void ab_show_window(void) {
    ab_ensure();
    if (AB.win) { gtk_window_present(GTK_WINDOW(AB.win)); return; }
    int w, h; ab_win_size(&w, &h);
    AB.win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_style_context_add_class(gtk_widget_get_style_context(AB.win), "acds-about");
    gtk_window_set_default_size(GTK_WINDOW(AB.win), w, h);
    if (AB.app && AB.app->window) { gtk_window_set_transient_for(GTK_WINDOW(AB.win), GTK_WINDOW(AB.app->window)); gtk_window_set_position(GTK_WINDOW(AB.win), GTK_WIN_POS_CENTER_ON_PARENT); }
    GtkWidget *hb = gtk_header_bar_new();
    gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "About Freedom Network Navigator");
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    gtk_window_set_titlebar(GTK_WINDOW(AB.win), hb);
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL), *v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    int lp = (int)MIN(h * 0.42, w * 0.5);
    GtkWidget *logo = ab_img_new(lp);
    gtk_widget_set_halign(logo, GTK_ALIGN_CENTER); gtk_widget_set_margin_top(logo, 16);
    gtk_box_pack_start(GTK_BOX(v), logo, FALSE, FALSE, 0);
    GtkWidget *t = gtk_label_new("FREEDOM NETWORK NAVIGATOR"), *s = gtk_label_new("Join the adventure  \xC2\xB7  The C will set you free");
    gtk_style_context_add_class(gtk_widget_get_style_context(t), "ab-title"); gtk_style_context_add_class(gtk_widget_get_style_context(s), "ab-sub");
    gtk_box_pack_start(GTK_BOX(v), t, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), s, FALSE, FALSE, 0);
    AB.man_da = gtk_drawing_area_new();
    gtk_widget_set_hexpand(AB.man_da, TRUE); gtk_widget_set_margin_start(AB.man_da, 16); gtk_widget_set_margin_end(AB.man_da, 16);
    gtk_widget_set_size_request(AB.man_da, 360, ab_man_h(MAX(360, w - 60)));
    g_signal_connect(AB.man_da, "draw", G_CALLBACK(ab_man_draw), NULL);
    g_signal_connect(AB.man_da, "size-allocate", G_CALLBACK(ab_man_alloc), NULL);
    gtk_box_pack_start(GTK_BOX(v), AB.man_da, FALSE, FALSE, 8);
    GtkWidget *hint = gtk_label_new("Add, change or remove names under Options \xE2\x80\xBA Ship's manifest.");
    gtk_style_context_add_class(gtk_widget_get_style_context(hint), "ab-sub");
    GtkWidget *cl = gtk_button_new_with_label("Close");
    gtk_widget_set_halign(cl, GTK_ALIGN_CENTER); gtk_widget_set_margin_bottom(cl, 18);
    g_signal_connect(cl, "clicked", G_CALLBACK(ab_close_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(v), hint, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(v), cl, FALSE, FALSE, 4);
    gtk_container_add(GTK_CONTAINER(sw), v);
    gtk_container_add(GTK_CONTAINER(AB.win), sw);
    g_signal_connect(AB.win, "key-press-event", G_CALLBACK(ab_win_key), NULL);
    g_signal_connect(AB.win, "destroy", G_CALLBACK(ab_win_gone), NULL);
    about_set_window_icon(GTK_WINDOW(AB.win));
    gtk_widget_show_all(AB.win);
    gtk_window_set_focus(GTK_WINDOW(AB.win), NULL);
    g_timeout_add(60, ab_scroll_top, sw);                 /* open at the top, on the logo */
}
static void ab_logo_clicked(GtkButton *b, gpointer d) { ab_show_window(); }
static GtkWidget *about_logo_button(int px) {
    GtkWidget *b = gtk_button_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(b), "ab-logo-btn");
    gtk_button_set_relief(GTK_BUTTON(b), GTK_RELIEF_NONE);
    gtk_container_add(GTK_CONTAINER(b), ab_img_new(px));
    gtk_widget_set_valign(b, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(b, "About Freedom Network Navigator and the Ship's Manifest");
    gtk_widget_set_focus_on_click(b, FALSE);
    g_signal_connect(b, "clicked", G_CALLBACK(ab_logo_clicked), NULL);
    return b;
}
static void about_init(BrowserApp *app) { AB.app = app; ab_ensure(); }

/* ---------------------------------------------------------------- Options: Ship's manifest card */
static void ab_opt_refresh(void);
static void ab_changed(void) { ab_save_list(); ab_opt_refresh(); ab_redraw(); }
static const char *ab_entry_text(GtkWidget *e) { return gtk_entry_get_text(GTK_ENTRY(e)); }
static GtkWidget *ab_rank_entry(void) { return gtk_bin_get_child(GTK_BIN(AB.o_rank)); }
static void ab_clear_fields(void) {
    AB.edit_idx = -1;
    gtk_entry_set_text(GTK_ENTRY(ab_rank_entry()), ""); gtk_entry_set_text(GTK_ENTRY(AB.o_name), "");
    gtk_widget_set_sensitive(AB.o_upd, FALSE);
}
static void ab_on_add(GtkWidget *w, gpointer d) {
    const char *n = ab_entry_text(AB.o_name);
    if (!*n) return;
    ab_add_entry(ab_entry_text(ab_rank_entry()), n);
    ab_clear_fields(); ab_changed();
}
static void ab_on_update(GtkWidget *w, gpointer d) {
    if (AB.edit_idx < 0 || AB.edit_idx >= (int)AB.list->len) return;
    AbEntry *e = AB.list->pdata[AB.edit_idx];
    g_free(e->rank); g_free(e->name);
    e->rank = g_strstrip(g_strdup(ab_entry_text(ab_rank_entry()))); e->name = g_strstrip(g_strdup(ab_entry_text(AB.o_name)));
    ab_clean(e->rank); ab_clean(e->name);
    ab_clear_fields(); ab_changed();
}
static void ab_on_clear(GtkWidget *w, gpointer d) { ab_clear_fields(); }
static void ab_row_edit(GtkButton *b, gpointer d) {
    int i = GPOINTER_TO_INT(d);
    if (i < 0 || i >= (int)AB.list->len) return;
    AbEntry *e = AB.list->pdata[i];
    gtk_entry_set_text(GTK_ENTRY(ab_rank_entry()), e->rank); gtk_entry_set_text(GTK_ENTRY(AB.o_name), e->name);
    AB.edit_idx = i; gtk_widget_set_sensitive(AB.o_upd, TRUE);
    gtk_widget_grab_focus(AB.o_name);
}
static void ab_row_remove(GtkButton *b, gpointer d) {
    int i = GPOINTER_TO_INT(d);
    if (i < 0 || i >= (int)AB.list->len) return;
    g_ptr_array_remove_index(AB.list, i);
    ab_clear_fields(); ab_changed();
}
static void ab_row_move(GtkButton *b, gpointer d) {
    int i = GPOINTER_TO_INT(d), dir = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(b), "dir")), j = i + dir;
    if (i < 0 || j < 0 || i >= (int)AB.list->len || j >= (int)AB.list->len) return;
    gpointer a = AB.list->pdata[i]; AB.list->pdata[i] = AB.list->pdata[j]; AB.list->pdata[j] = a;
    ab_clear_fields(); ab_changed();
}
static GtkWidget *ab_small(const char *l, const char *tip, GCallback cb, int idx, int dir) {
    GtkWidget *b = gtk_button_new_with_label(l);
    gtk_widget_set_tooltip_text(b, tip); gtk_widget_set_focus_on_click(b, FALSE);
    g_object_set_data(G_OBJECT(b), "dir", GINT_TO_POINTER(dir));
    g_signal_connect(b, "clicked", cb, GINT_TO_POINTER(idx));
    return b;
}
static void ab_opt_refresh(void) {
    if (!AB.o_list) return;
    GList *ch = gtk_container_get_children(GTK_CONTAINER(AB.o_list));
    for (GList *l = ch; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(ch);
    if (!AB.list->len) {
        GtkWidget *l = gtk_label_new("The roll is empty.");
        gtk_widget_set_margin_top(l, 8); gtk_widget_set_margin_bottom(l, 8);
        gtk_list_box_insert(GTK_LIST_BOX(AB.o_list), l, -1);
    }
    for (guint i = 0; i < AB.list->len; i++) {
        AbEntry *e = AB.list->pdata[i];
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
        char *t = g_markup_printf_escaped("<b>%s</b>  \xE2\x80\x94  %s", *e->rank ? e->rank : "(no rank)", *e->name ? e->name : "(no name)");
        GtkWidget *l = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(l), t); g_free(t);
        gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
        gtk_box_pack_start(GTK_BOX(row), l, TRUE, TRUE, 4);
        gtk_box_pack_end(GTK_BOX(row), ab_small("\xE2\x9C\x95", "Remove from the roll", G_CALLBACK(ab_row_remove), i, 0), FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(row), ab_small("Edit", "Load into the fields above to change it", G_CALLBACK(ab_row_edit), i, 0), FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(row), ab_small("\xE2\x96\xBC", "Move down", G_CALLBACK(ab_row_move), i, 1), FALSE, FALSE, 0);
        gtk_box_pack_end(GTK_BOX(row), ab_small("\xE2\x96\xB2", "Move up", G_CALLBACK(ab_row_move), i, -1), FALSE, FALSE, 0);
        gtk_list_box_insert(GTK_LIST_BOX(AB.o_list), row, -1);
    }
    gtk_widget_show_all(AB.o_list);
}
static void ab_on_logo_pick(GtkWidget *w, gpointer d) {
    GtkWidget *dlg = gtk_file_chooser_dialog_new("Choose a logo", AB.app ? GTK_WINDOW(AB.app->window) : NULL, GTK_FILE_CHOOSER_ACTION_OPEN,
                                                 "_Cancel", GTK_RESPONSE_CANCEL, "_Use this image", GTK_RESPONSE_ACCEPT, NULL);
    GtkFileFilter *f = gtk_file_filter_new();
    gtk_file_filter_set_name(f, "Images"); gtk_file_filter_add_pixbuf_formats(f);
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dlg), f);
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_ACCEPT) {
        char *fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
        GdkPixbuf *t = fn ? gdk_pixbuf_new_from_file(fn, NULL) : NULL;
        if (t) { g_object_unref(t); g_free(AB.logo_path); AB.logo_path = fn; ab_conf(TRUE); ab_logo_changed(); fn = NULL; }
        g_free(fn);
    }
    gtk_widget_destroy(dlg);
}
static void ab_on_logo_reset(GtkWidget *w, gpointer d) { g_free(AB.logo_path); AB.logo_path = NULL; ab_conf(TRUE); ab_logo_changed(); }
static void ab_on_font_set(GtkFontButton *b, gpointer d) { g_free(AB.font); AB.font = g_strdup(gtk_font_chooser_get_font(GTK_FONT_CHOOSER(b))); ab_conf(TRUE); ab_redraw(); }
static void ab_on_font_reset(GtkWidget *w, gpointer d) { g_free(AB.font); AB.font = NULL; ab_conf(TRUE); ab_redraw(); }
static void ab_on_open(GtkWidget *w, gpointer d) { ab_show_window(); }
static GtkWidget *about_options_card(void) {
    ab_ensure();
    GtkWidget *c;
    opt_card("Ship's manifest and logo", "The roll of names and ranks shown in the About window (click the logo in the header), and the logo itself.", &c);
    GtkWidget *r1 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    AB.o_rank = gtk_combo_box_text_new_with_entry();
    const char *ranks[] = { "Captain", "First Mate", "Navigator", "Helmsman", "Quartermaster", "Boatswain", "Gunner", "Engineer", "Lookout", "Purser", "Surgeon", "Cook", "Able Seaman", "Ordinary Seaman", "Deckhand", "Cabin Boy", NULL };
    for (int i = 0; ranks[i]; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(AB.o_rank), ranks[i]);
    gtk_entry_set_placeholder_text(GTK_ENTRY(ab_rank_entry()), "Rank");
    gtk_entry_set_width_chars(GTK_ENTRY(ab_rank_entry()), 9);
    AB.o_name = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(AB.o_name), "Name");
    g_signal_connect(AB.o_name, "activate", G_CALLBACK(ab_on_add), NULL);
    gtk_box_pack_start(GTK_BOX(r1), AB.o_rank, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(r1), AB.o_name, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(c), r1, FALSE, FALSE, 0);
    GtkWidget *r2 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    AB.o_add = opt_btn("Add to the roll", "Add the rank and name above", G_CALLBACK(ab_on_add), NULL);
    AB.o_upd = opt_btn("Update selected", "Replace the entry you chose with Edit", G_CALLBACK(ab_on_update), NULL);
    gtk_widget_set_sensitive(AB.o_upd, FALSE);
    gtk_box_pack_start(GTK_BOX(r2), AB.o_add, TRUE, TRUE, 0); gtk_box_pack_start(GTK_BOX(r2), AB.o_upd, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(r2), opt_btn("Clear", "Empty the fields", G_CALLBACK(ab_on_clear), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), r2, FALSE, FALSE, 0);
    AB.o_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(AB.o_list), GTK_SELECTION_NONE);
    gtk_box_pack_start(GTK_BOX(c), scrolled_with(AB.o_list, 170), FALSE, FALSE, 0);
    GtkWidget *r3 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *th = ab_img_new(56);
    gtk_box_pack_start(GTK_BOX(r3), th, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(r3), opt_btn("Change logo...", "Pick any image from your computer", G_CALLBACK(ab_on_logo_pick), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(r3), opt_btn("Built-in logo", "Go back to the original logo", G_CALLBACK(ab_on_logo_reset), NULL), TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(c), r3, FALSE, FALSE, 2);
    GtkWidget *r4 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(r4), gtk_label_new("Name font"), FALSE, FALSE, 0);
    AB.o_font = gtk_font_button_new();
    gtk_font_chooser_set_font(GTK_FONT_CHOOSER(AB.o_font), AB.font && *AB.font ? AB.font : "Z003 Italic 14");
    g_signal_connect(AB.o_font, "font-set", G_CALLBACK(ab_on_font_set), NULL);
    gtk_box_pack_start(GTK_BOX(r4), AB.o_font, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(r4), opt_btn("Default", "Use the built-in calligraphy fonts", G_CALLBACK(ab_on_font_reset), NULL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), r4, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(c), opt_btn("Open the About window", "See the logo and the roll", G_CALLBACK(ab_on_open), NULL), FALSE, FALSE, 2);
    ab_opt_refresh();
    return c;
}
static const char *about_css_const(void) {
    return
        "button.ab-logo-btn { background-image: none; background-color: transparent; border: none; box-shadow: none; padding: 2px 5px; border-radius: 14px; }\n"
        "button.ab-logo-btn:hover { background-color: rgba(255,255,255,0.28); }\n"
        ".ab-title { font-weight: 800; font-size: 17pt; letter-spacing: 3px; }\n"
        ".ab-sub { font-style: italic; opacity: 0.8; }\n";
}
