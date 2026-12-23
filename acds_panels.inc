/* acds_panels.inc - v17: sliding panels.
 *   Any tab (and the AI assistant) can become a PANEL: a movable, resizable layer over the page area with a title-bar
 *   handle.  Panels slide (animated) to a half of the screen, to full screen, or INTO any screen edge, where they
 *   leave a small handle chip you click to slide them back out.  Two or more panels can be SPLIT into tiles with
 *   draggable dividers, so pages sit side by side (copy and paste between them without tab switching).
 * Included from acds_ab_new_browser_v16.c before acds_header.inc.  Uses BrowserApp/BrowserTab and acds_flags.inc. */

#define PN_MIN_W 300
#define PN_MIN_H 190
#define PN_GAP   10
#define PN_ANIM  280
enum { PM_TAB = 0, PM_FLOAT, PM_SPLIT };
enum { PS_SHOWN = 0, PS_RETRACTED, PS_HIDDEN };
enum { PE_NONE = 0, PE_L, PE_T, PE_R, PE_B };
enum { PL_COLS = 0, PL_ROWS, PL_GRID };

struct Panel {
    BrowserApp *app;
    BrowserTab *tab;                 /* NULL: a generic panel (the assistant) */
    char *title;
    GtkWidget *content;
    int mode, state, edge;
    GtkWidget *frame, *titlebar, *tlabel, *badge, *chip, *body, *grip, *handle, *extra;
    int x, y, w, h;                  /* geometry as placed on the stage right now */
    int sx, sy, sw, sh;              /* remembered free geometry */
    double frac;                     /* share of the row/column while split */
    gboolean maximized;
    guint tick; gint64 t0; int dur, endact;
    int fx, fy, fw, fh, tx, ty, tw, th; double op0, op1;
    int drag, dx0, dy0, px0, py0, pw0, ph0;
    void (*changed)(Panel *);        /* geometry/state settled: persist it */
    void (*on_close)(Panel *);       /* generic panels: the X button */
    gpointer user;
};
typedef struct { Panel *a, *b; gboolean vert; GtkWidget *w; int d0, a0, b0, ax0, bx0; double p0; } PnSash;

static struct {
    BrowserApp *app;
    GPtrArray *list;                 /* z-order, back to front */
    GPtrArray *sashes;
    GtkWidget *shelf[5];
    int layout, cascade, last_ow, last_oh, top;   /* top: height of the tab strip above the page area */
    gboolean group_shown, relayout_q;
} PN;

static void pn_tile_group(gboolean animate, gboolean from_below);
static void pn_set_mode(Panel *p, int mode);
static void pn_expand(Panel *p);
static void pn_retract(Panel *p, int edge);
static void pn_dock_tab(Panel *p);
static void pn_group_show(gboolean on);

/* ------------------------------------------------------------------ geometry helpers */
/* the stage is the page area: the overlay minus the tab strip.  Panel coordinates are relative to its top-left corner. */
static void pn_stage(int *ow, int *oh) {
    int W = PN.app && PN.app->overlay ? gtk_widget_get_allocated_width(PN.app->overlay) : 1000;
    int H = PN.app && PN.app->overlay ? gtk_widget_get_allocated_height(PN.app->overlay) : 700;
    if (W < 200) W = 1000;
    if (H < 200) H = 700;
    PN.top = 0;
    if (PN.app && PN.app->notebook) {
        GtkNotebook *nb = GTK_NOTEBOOK(PN.app->notebook);
        GtkWidget *pg = gtk_notebook_get_nth_page(nb, gtk_notebook_get_current_page(nb));
        int x = 0, y = 0;
        if (pg && gtk_widget_translate_coordinates(pg, PN.app->overlay, 0, 0, &x, &y)) PN.top = CLAMP(y, 0, 200);
    }
    *ow = W; *oh = H - PN.top;
}
static void pn_overlay_origin(int *ox, int *oy) {
    GtkAllocation a; GdkWindow *gw = gtk_widget_get_window(PN.app->overlay);
    *ox = *oy = 0;
    if (!gw) return;
    gdk_window_get_origin(gw, ox, oy);
    gtk_widget_get_allocation(PN.app->overlay, &a);
    *ox += a.x; *oy += a.y + PN.top;
}
static void pn_clamp_free(Panel *p) {
    int ow, oh; pn_stage(&ow, &oh);
    p->w = CLAMP(p->w, PN_MIN_W, MAX(PN_MIN_W, ow)); p->h = CLAMP(p->h, PN_MIN_H, MAX(PN_MIN_H, oh));
    p->x = CLAMP(p->x, -(p->w - 110), ow - 110); p->y = CLAMP(p->y, 0, MAX(0, oh - 40));
}
static gboolean pn_child_pos(GtkOverlay *o, GtkWidget *w, GdkRectangle *r, gpointer d) {
    Panel *p = g_object_get_data(G_OBJECT(w), "panel");
    if (p) { r->x = p->x; r->y = p->y + PN.top; r->width = MAX(p->w, 120); r->height = MAX(p->h, 90); return TRUE; }
    PnSash *s = g_object_get_data(G_OBJECT(w), "sash");
    if (s) {
        if (s->vert) { r->x = s->a->x + s->a->w; r->y = s->a->y + PN.top; r->width = PN_GAP; r->height = MAX(s->a->h, 20); }
        else { r->x = s->a->x; r->y = s->a->y + s->a->h + PN.top; r->width = MAX(s->a->w, 20); r->height = PN_GAP; }
        return TRUE;
    }
    return FALSE;
}
static void pn_restack(void) {
    GtkOverlay *ov = GTK_OVERLAY(PN.app->overlay);
    int idx = 0;
    for (int i = 1; i <= 4; i++) gtk_overlay_reorder_overlay(ov, PN.shelf[i], idx++);
    for (guint i = 0; i < PN.list->len; i++) gtk_overlay_reorder_overlay(ov, ((Panel *)PN.list->pdata[i])->frame, idx++);
    for (guint i = 0; i < PN.sashes->len; i++) gtk_overlay_reorder_overlay(ov, ((PnSash *)PN.sashes->pdata[i])->w, idx++);
}
static void pn_raise(Panel *p) {
    if (PN.list->len && PN.list->pdata[PN.list->len - 1] == p) return;
    g_ptr_array_remove(PN.list, p); g_ptr_array_add(PN.list, p);
    pn_restack();
}
static void pn_lower(Panel *p) {
    g_ptr_array_remove(PN.list, p); g_ptr_array_insert(PN.list, 0, p);
    pn_restack();
}
static void pn_notify(Panel *p) { if (p->changed) p->changed(p); }

/* ------------------------------------------------------------------ animation */
static void pn_make_handle(Panel *p);
static void pn_anim_done(Panel *p) {
    p->x = p->tx; p->y = p->ty; p->w = p->tw; p->h = p->th;
    gtk_widget_set_opacity(p->frame, p->op1);
    gtk_widget_queue_resize(p->frame);
    if (p->endact == 1 || p->endact == 2) gtk_widget_hide(p->frame);
    if (p->endact == 2) pn_make_handle(p);
    p->endact = 0;
    pn_notify(p);
}
static gboolean pn_tick(GtkWidget *w, GdkFrameClock *fc, gpointer d) {
    Panel *p = d;
    double t = p->dur > 0 ? (g_get_monotonic_time() - p->t0) / (p->dur * 1000.0) : 1;
    if (t >= 1) { p->tick = 0; pn_anim_done(p); return G_SOURCE_REMOVE; }
    double e = 1 - pow(1 - t, 3);
    p->x = p->fx + (int)((p->tx - p->fx) * e); p->y = p->fy + (int)((p->ty - p->fy) * e);
    p->w = p->fw + (int)((p->tw - p->fw) * e); p->h = p->fh + (int)((p->th - p->fh) * e);
    gtk_widget_set_opacity(p->frame, p->op0 + (p->op1 - p->op0) * e);
    gtk_widget_queue_resize(p->frame);
    return G_SOURCE_CONTINUE;
}
/* slide (and fade) a panel to a place; endact 1 = hide when done, 2 = hide and leave an edge handle */
static void pn_animate(Panel *p, int x, int y, int w, int h, int dur, double op1, int endact) {
    if (p->tick) { gtk_widget_remove_tick_callback(p->frame, p->tick); p->tick = 0; }
    p->fx = p->x; p->fy = p->y; p->fw = p->w; p->fh = p->h;
    p->tx = x; p->ty = y; p->tw = w; p->th = h;
    p->op0 = gtk_widget_get_opacity(p->frame); p->op1 = op1; p->endact = endact; p->dur = dur;
    p->t0 = g_get_monotonic_time();
    if (!gtk_widget_get_visible(p->frame) && endact == 0) gtk_widget_show(p->frame);
    if (!gtk_widget_get_mapped(p->frame) || dur <= 0) { pn_anim_done(p); return; }
    p->tick = gtk_widget_add_tick_callback(p->frame, pn_tick, p, NULL);
}

/* ------------------------------------------------------------------ edge handles (the chips a retracted panel leaves) */
static gboolean pn_handle_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    if (e->button != 1) return FALSE;
    pn_expand(d);
    return TRUE;
}
static void pn_make_handle(Panel *p) {
    if (p->handle) { gtk_widget_destroy(p->handle); p->handle = NULL; }
    if (p->edge == PE_NONE) return;
    gboolean side = p->edge == PE_L || p->edge == PE_R;
    GtkWidget *eb = gtk_event_box_new();
    GtkStyleContext *sc = gtk_widget_get_style_context(eb);
    gtk_style_context_add_class(sc, "acds-chip");
    gtk_style_context_add_class(sc, p->edge == PE_L ? "acds-chip-L" : p->edge == PE_R ? "acds-chip-R" : p->edge == PE_T ? "acds-chip-T" : "acds-chip-B");
    GtkWidget *box = gtk_box_new(side ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL, 5);
    GtkWidget *dots = gtk_label_new(side ? "\xE2\x8B\xAF" : "\xE2\x8B\xAE");
    GtkWidget *cc = cc_chip_new(side ? 18 : 20, side ? 12 : 13);
    if (p->tab) cc_chip_set(cc, p->tab->country);
    char *t = g_strdup(p->title && *p->title ? p->title : "panel");
    if (g_utf8_strlen(t, -1) > 18) { char *e = g_utf8_offset_to_pointer(t, 17); *e = 0; char *t2 = g_strconcat(t, "\xE2\x80\xA6", NULL); g_free(t); t = t2; }
    GtkWidget *lbl = gtk_label_new(t);
    g_free(t);
    if (side) gtk_label_set_angle(GTK_LABEL(lbl), p->edge == PE_L ? 90 : 270);
    gtk_box_pack_start(GTK_BOX(box), dots, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), cc, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(eb), box);
    gtk_widget_add_events(eb, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(eb, "button-press-event", G_CALLBACK(pn_handle_press), p);
    gtk_widget_set_tooltip_text(eb, "Click to slide this panel back out");
    gtk_box_pack_start(GTK_BOX(PN.shelf[p->edge]), eb, FALSE, FALSE, 0);
    gtk_widget_show_all(eb);
    if (p->tab && p->tab->country) cc_chip_set(cc, p->tab->country); else gtk_widget_hide(cc);
    p->handle = eb;
}
static void pn_edge_target(Panel *p, int edge, int *x, int *y) {
    int ow, oh; pn_stage(&ow, &oh);
    *x = p->x; *y = p->y;
    switch (edge) { case PE_L: *x = -p->w - 4; break; case PE_R: *x = ow + 4; break; case PE_T: *y = -p->h - 4; break; case PE_B: *y = oh + 4; break; }
}
static void pn_retract(Panel *p, int edge) {
    if (edge == PE_NONE || p->state == PS_HIDDEN) return;
    if (p->mode == PM_SPLIT) pn_set_mode(p, PM_FLOAT);
    if (p->state == PS_SHOWN && !p->maximized) { p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; }
    if (p->handle) { gtk_widget_destroy(p->handle); p->handle = NULL; }
    if (p->maximized) p->maximized = FALSE;
    p->edge = edge; p->state = PS_RETRACTED;
    int x, y; pn_edge_target(p, edge, &x, &y);
    pn_animate(p, x, y, p->w, p->h, PN_ANIM, 1.0, 2);
}
static void pn_expand(Panel *p) {
    if (p->state != PS_RETRACTED) return;
    int edge = p->edge, ow, oh; pn_stage(&ow, &oh);
    if (p->handle) { gtk_widget_destroy(p->handle); p->handle = NULL; }
    p->state = PS_SHOWN; p->edge = PE_NONE;
    int w = CLAMP(p->sw, PN_MIN_W, ow), h = CLAMP(p->sh, PN_MIN_H, oh);
    int x = CLAMP(p->sx, 0, MAX(0, ow - w)), y = CLAMP(p->sy, 0, MAX(0, oh - h));
    p->w = w; p->h = h;
    pn_edge_target(p, edge, &p->x, &p->y);
    gtk_widget_show(p->frame);
    pn_raise(p);
    pn_animate(p, x, y, w, h, PN_ANIM, 1.0, 0);
}
static void pn_hide(Panel *p) {
    if (p->state == PS_HIDDEN) return;
    if (p->mode == PM_SPLIT) pn_set_mode(p, PM_FLOAT);
    if (p->state == PS_RETRACTED) { if (p->handle) { gtk_widget_destroy(p->handle); p->handle = NULL; } p->edge = PE_NONE; }
    else if (!p->maximized) { p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; }
    p->state = PS_HIDDEN;
    pn_animate(p, p->x, p->y + 36, p->w, p->h, 200, 0.0, 1);
}
static void pn_show(Panel *p) {
    if (p->state == PS_RETRACTED) { pn_expand(p); return; }
    if (p->mode == PM_SPLIT) { pn_group_show(TRUE); pn_raise(p); return; }
    if (p->state == PS_HIDDEN) {
        int ow, oh; pn_stage(&ow, &oh);
        p->state = PS_SHOWN;
        p->w = CLAMP(p->sw, PN_MIN_W, ow); p->h = CLAMP(p->sh, PN_MIN_H, oh);
        int x = CLAMP(p->sx, 0, MAX(0, ow - p->w)), y = CLAMP(p->sy, 0, MAX(0, oh - p->h));
        p->x = x; p->y = y + 36;
        gtk_widget_set_opacity(p->frame, 0);
        gtk_widget_show(p->frame);
        pn_animate(p, x, y, p->w, p->h, 240, 1.0, 0);
    }
    pn_raise(p);
}
static gboolean pn_is_open(Panel *p) { return p->state != PS_HIDDEN && (p->mode != PM_SPLIT || PN.group_shown); }

/* ------------------------------------------------------------------ split group */
static GPtrArray *pn_members(void) {
    GPtrArray *m = g_ptr_array_new();
    for (guint i = 0; i < PN.list->len; i++) { Panel *p = PN.list->pdata[i]; if (p->mode == PM_SPLIT) g_ptr_array_add(m, p); }
    return m;
}
static int pn_order_cmp(gconstpointer a, gconstpointer b) {
    Panel *pa = *(Panel **)a, *pb = *(Panel **)b;
    return GPOINTER_TO_INT(g_object_get_data(G_OBJECT(pa->frame), "ord")) - GPOINTER_TO_INT(g_object_get_data(G_OBJECT(pb->frame), "ord"));
}
static void pn_clear_sashes(void) {
    for (guint i = 0; i < PN.sashes->len; i++) { PnSash *s = PN.sashes->pdata[i]; gtk_widget_destroy(s->w); g_free(s); }
    g_ptr_array_set_size(PN.sashes, 0);
}
static void pn_sash_realize(GtkWidget *w, gpointer d) {
    PnSash *s = g_object_get_data(G_OBJECT(w), "sash");
    GdkCursor *c = gdk_cursor_new_from_name(gtk_widget_get_display(w), s && s->vert ? "col-resize" : "row-resize");
    if (c) { gdk_window_set_cursor(gtk_widget_get_window(w), c); g_object_unref(c); }
}
static gboolean pn_sash_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    PnSash *s = d;
    if (e->button != 1) return FALSE;
    s->d0 = s->vert ? (int)e->x_root : (int)e->y_root;
    s->a0 = s->vert ? s->a->w : s->a->h; s->b0 = s->vert ? s->b->w : s->b->h;
    s->bx0 = s->vert ? s->b->x : s->b->y;
    return TRUE;
}
static gboolean pn_sash_motion(GtkWidget *w, GdkEventMotion *e, gpointer d) {
    PnSash *s = d;
    if (!(e->state & GDK_BUTTON1_MASK)) return FALSE;
    int delta = (s->vert ? (int)e->x_root : (int)e->y_root) - s->d0;
    int mn = s->vert ? PN_MIN_W : PN_MIN_H;
    delta = CLAMP(delta, mn - s->a0, s->b0 - mn);
    if (s->vert) { s->a->w = s->a0 + delta; s->b->x = s->bx0 + delta; s->b->w = s->b0 - delta; }
    else { s->a->h = s->a0 + delta; s->b->y = s->bx0 + delta; s->b->h = s->b0 - delta; }
    gtk_widget_queue_resize(s->a->frame); gtk_widget_queue_resize(s->b->frame); gtk_widget_queue_resize(s->w);
    return TRUE;
}
static gboolean pn_sash_release(GtkWidget *w, GdkEventButton *e, gpointer d) {
    GPtrArray *m = pn_members();
    for (guint i = 0; i < m->len; i++) { Panel *p = m->pdata[i]; p->frac = PN.layout == PL_ROWS ? p->h : p->w; }
    g_ptr_array_free(m, TRUE);
    return TRUE;
}
static void pn_add_sash(Panel *a, Panel *b, gboolean vert) {
    PnSash *s = g_new0(PnSash, 1);
    s->a = a; s->b = b; s->vert = vert;
    s->w = gtk_event_box_new();
    GtkWidget *l = gtk_label_new(vert ? "\xE2\x8B\xAE" : "\xE2\x8B\xAF");
    gtk_style_context_add_class(gtk_widget_get_style_context(s->w), "acds-sash");
    gtk_container_add(GTK_CONTAINER(s->w), l);
    gtk_widget_add_events(s->w, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK | GDK_BUTTON1_MOTION_MASK);
    g_object_set_data(G_OBJECT(s->w), "sash", s);
    g_signal_connect(s->w, "realize", G_CALLBACK(pn_sash_realize), NULL);
    g_signal_connect(s->w, "button-press-event", G_CALLBACK(pn_sash_press), s);
    g_signal_connect(s->w, "motion-notify-event", G_CALLBACK(pn_sash_motion), s);
    g_signal_connect(s->w, "button-release-event", G_CALLBACK(pn_sash_release), s);
    gtk_widget_set_tooltip_text(s->w, "Drag to change how much room each page gets");
    gtk_overlay_add_overlay(GTK_OVERLAY(PN.app->overlay), s->w);
    gtk_widget_show_all(s->w);
    g_ptr_array_add(PN.sashes, s);
}
/* arrange every split member in the stage; from_below = slide in from the bottom edge */
static void pn_tile_group(gboolean animate, gboolean from_below) {
    GPtrArray *m = pn_members();
    g_ptr_array_sort(m, pn_order_cmp);
    int n = m->len, ow, oh;
    pn_stage(&ow, &oh);
    pn_clear_sashes();
    if (!n) { g_ptr_array_free(m, TRUE); return; }
    int g = PN_GAP, cols = n, rows = 1;
    if (PN.layout == PL_ROWS) { cols = 1; rows = n; }
    else if (PN.layout == PL_GRID) { cols = (int)ceil(sqrt((double)n)); rows = (n + cols - 1) / cols; }
    double tot = 0;
    if (PN.layout != PL_GRID) for (int i = 0; i < n; i++) { Panel *p = m->pdata[i]; if (p->frac <= 1) p->frac = 1; tot += p->frac; }
    int pos = g;
    for (int i = 0; i < n; i++) {
        Panel *p = m->pdata[i];
        int x, y, w, h;
        if (PN.layout == PL_COLS) { double avail = ow - g * (n + 1); w = (int)(avail * p->frac / (tot > 0 ? tot : 1)); x = pos; pos += w + g; y = g; h = oh - 2 * g; }
        else if (PN.layout == PL_ROWS) { double avail = oh - g * (n + 1); h = (int)(avail * p->frac / (tot > 0 ? tot : 1)); y = pos; pos += h + g; x = g; w = ow - 2 * g; }
        else {
            int r = i / cols, c = i % cols, inrow = (r == rows - 1) ? n - cols * (rows - 1) : cols;
            w = (ow - g * (inrow + 1)) / inrow; h = (oh - g * (rows + 1)) / rows;
            x = g + c * (w + g); y = g + r * (h + g);
        }
        if (animate && p->w > 0 && gtk_widget_get_mapped(p->frame) && !from_below) { /* slide from where it is */ }
        else if (from_below) { p->x = x; p->y = oh + 8; p->w = w; p->h = h; gtk_widget_set_opacity(p->frame, 0.0); }
        else { p->x = x; p->y = y; p->w = w; p->h = h; }
        p->maximized = FALSE;
        gtk_widget_show(p->frame);
        pn_animate(p, x, y, w, h, animate ? PN_ANIM : 0, 1.0, 0);
        gtk_widget_set_visible(p->grip, FALSE);
    }
    if (PN.layout != PL_GRID) for (int i = 0; i + 1 < n; i++) pn_add_sash(m->pdata[i], m->pdata[i + 1], PN.layout == PL_COLS);
    g_ptr_array_free(m, TRUE);
    pn_restack();
}
static void pn_group_show(gboolean on) {
    GPtrArray *m = pn_members();
    if (!m->len) { PN.group_shown = on; g_ptr_array_free(m, TRUE); return; }
    int ow, oh; pn_stage(&ow, &oh);
    if (on) {
        if (!PN.group_shown) { PN.group_shown = TRUE; pn_tile_group(TRUE, TRUE); }
    } else if (PN.group_shown) {
        PN.group_shown = FALSE;
        pn_clear_sashes();
        for (guint i = 0; i < m->len; i++) { Panel *p = m->pdata[i]; pn_animate(p, p->x, oh + 8, p->w, p->h, 220, 0.0, 1); }
    }
    g_ptr_array_free(m, TRUE);
}
/* a split of one makes no sense: put a lone tab back in the strip, let a lone assistant float again */
static void pn_group_cleanup(void) {
    GPtrArray *m = pn_members();
    if (m->len == 1) {
        Panel *p = m->pdata[0];
        if (p->tab) { g_ptr_array_free(m, TRUE); pn_dock_tab(p); return; }
        p->mode = PM_FLOAT; gtk_widget_set_visible(p->grip, TRUE);
        int ow, oh; pn_stage(&ow, &oh);
        pn_animate(p, CLAMP(p->sx, 0, MAX(0, ow - p->sw)), CLAMP(p->sy, 0, MAX(0, oh - p->sh)), CLAMP(p->sw, PN_MIN_W, ow), CLAMP(p->sh, PN_MIN_H, oh), PN_ANIM, 1.0, 0);
        pn_clear_sashes();
    } else if (m->len > 1) pn_tile_group(TRUE, FALSE);
    else pn_clear_sashes();
    g_ptr_array_free(m, TRUE);
}
static void pn_set_mode(Panel *p, int mode) {
    if (p->mode == mode) return;
    int old = p->mode;
    p->mode = mode;
    if (mode == PM_SPLIT) {
        static int ord = 1;
        if (!p->maximized) { p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; }
        g_object_set_data(G_OBJECT(p->frame), "ord", GINT_TO_POINTER(ord++));
        p->frac = 1;
    } else if (old == PM_SPLIT) {
        gtk_widget_set_visible(p->grip, TRUE);
        pn_group_cleanup();
    }
}

/* ------------------------------------------------------------------ title bar and frame behaviour */
static void pn_apply_active_css(void) {
    BrowserTab *cur = PN.app->notebook ? current_tab(PN.app) : NULL;
    for (guint i = 0; i < PN.list->len; i++) {
        Panel *p = PN.list->pdata[i];
        GtkStyleContext *sc = gtk_widget_get_style_context(p->frame);
        gboolean act = (p->tab && p->tab == cur) || (!p->tab && i == PN.list->len - 1);
        if (act) gtk_style_context_add_class(sc, "acds-panel-active"); else gtk_style_context_remove_class(sc, "acds-panel-active");
    }
}
static void pn_select_notebook(Panel *p) {
    if (!p->tab) return;
    BrowserApp *app = p->app;
    if (current_tab(app) != p->tab)
        gtk_notebook_set_current_page(GTK_NOTEBOOK(app->notebook), gtk_notebook_page_num(GTK_NOTEBOOK(app->notebook), p->tab->page));
}
static void pn_focus(Panel *p) { pn_raise(p); pn_select_notebook(p); pn_apply_active_css(); }
static gboolean pn_frame_press(GtkWidget *w, GdkEventButton *e, gpointer d) { pn_focus(d); return FALSE; }
static gboolean pn_wv_focus(GtkWidget *w, GdkEventFocus *e, gpointer d) { BrowserTab *t = d; if (t->panel) pn_focus(t->panel); return FALSE; }

static void pn_snap(Panel *p, int where) {   /* 0 left half, 1 right half, 2 top half, 3 bottom half, 4 maximise toggle */
    int ow, oh; pn_stage(&ow, &oh);
    if (p->mode == PM_SPLIT) pn_set_mode(p, PM_FLOAT);
    if (p->state == PS_RETRACTED) { pn_expand(p); }
    if (!p->maximized) { p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; }
    int g = PN_GAP;
    if (where == 4) {
        if (p->maximized) { p->maximized = FALSE; pn_animate(p, p->sx, p->sy, p->sw, p->sh, PN_ANIM, 1.0, 0); }
        else { p->maximized = TRUE; pn_animate(p, 0, 0, ow, oh, PN_ANIM, 1.0, 0); }
    } else {
        p->maximized = FALSE;
        int x = g, y = g, w = ow - 2 * g, h = oh - 2 * g;
        if (where == 0) w = (ow - 3 * g) / 2;
        else if (where == 1) { w = (ow - 3 * g) / 2; x = g * 2 + w; }
        else if (where == 2) h = (oh - 3 * g) / 2;
        else { h = (oh - 3 * g) / 2; y = g * 2 + h; }
        pn_animate(p, x, y, w, h, PN_ANIM, 1.0, 0);
    }
    pn_raise(p);
}
static void pn_do_close(Panel *p) {
    if (p->tab) { on_close_tab_button_clicked(NULL, p->tab); return; }
    if (p->on_close) p->on_close(p); else pn_hide(p);
}
static void pn_do_dock(Panel *p) { if (p->tab) pn_dock_tab(p); }
static void pn_act(GtkWidget *w, gpointer d) {
    Panel *p = d; int a = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(w), "act"));
    switch (a) {
    case 1: pn_snap(p, 0); break; case 2: pn_snap(p, 1); break; case 3: pn_snap(p, 2); break; case 4: pn_snap(p, 3); break; case 5: pn_snap(p, 4); break;
    case 6: pn_retract(p, PE_L); break; case 7: pn_retract(p, PE_T); break; case 8: pn_retract(p, PE_R); break; case 9: pn_retract(p, PE_B); break;
    case 10: pn_do_dock(p); break; case 11: pn_do_close(p); break; case 12: pn_raise(p); pn_select_notebook(p); break; case 13: pn_lower(p); break;
    }
}
static GtkWidget *pn_btn(Panel *p, const char *glyph, const char *tip, int act) {
    GtkWidget *b = gtk_button_new_with_label(glyph);
    gtk_style_context_add_class(gtk_widget_get_style_context(b), "acds-pbtn");
    gtk_button_set_relief(GTK_BUTTON(b), GTK_RELIEF_NONE);
    gtk_widget_set_focus_on_click(b, FALSE);
    gtk_widget_set_tooltip_text(b, tip);
    g_object_set_data(G_OBJECT(b), "act", GINT_TO_POINTER(act));
    g_signal_connect(b, "clicked", G_CALLBACK(pn_act), p);
    AtkObject *ao = gtk_widget_get_accessible(b); if (ao) atk_object_set_name(ao, tip);
    return b;
}
static void pn_menu_item(GtkWidget *menu, Panel *p, const char *label, int act) {
    GtkWidget *mi = gtk_menu_item_new_with_label(label);
    g_object_set_data(G_OBJECT(mi), "act", GINT_TO_POINTER(act));
    g_signal_connect(mi, "activate", G_CALLBACK(pn_act), p);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
}
static void pn_title_menu(Panel *p, GdkEventButton *e) {
    GtkWidget *m = gtk_menu_new();
    pn_menu_item(m, p, "Bring to front", 12); pn_menu_item(m, p, "Send to back", 13); pn_menu_item(m, p, "Maximise / restore", 5);
    gtk_menu_shell_append(GTK_MENU_SHELL(m), gtk_separator_menu_item_new());
    pn_menu_item(m, p, "Snap to left half", 1); pn_menu_item(m, p, "Snap to right half", 2); pn_menu_item(m, p, "Snap to top half", 3); pn_menu_item(m, p, "Snap to bottom half", 4);
    gtk_menu_shell_append(GTK_MENU_SHELL(m), gtk_separator_menu_item_new());
    pn_menu_item(m, p, "Slide into the left edge", 6); pn_menu_item(m, p, "Slide into the top edge", 7); pn_menu_item(m, p, "Slide into the right edge", 8); pn_menu_item(m, p, "Slide into the bottom edge", 9);
    gtk_menu_shell_append(GTK_MENU_SHELL(m), gtk_separator_menu_item_new());
    if (p->tab) pn_menu_item(m, p, "Return to the tab strip", 10);
    pn_menu_item(m, p, p->tab ? "Close tab" : "Hide", 11);
    g_signal_connect(m, "deactivate", G_CALLBACK(tab_menu_done), NULL);
    gtk_widget_show_all(m);
    gtk_menu_popup_at_pointer(GTK_MENU(m), (GdkEvent *)e);
}
/* title-bar drag: move; drop on a screen edge to slide into it; double-click maximises */
static gboolean pn_title_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    Panel *p = d;
    if (e->button == 3) { pn_focus(p); pn_title_menu(p, e); return TRUE; }
    if (e->button != 1) return FALSE;
    pn_focus(p);
    if (e->type == GDK_2BUTTON_PRESS) { pn_snap(p, 4); return TRUE; }
    if (e->type != GDK_BUTTON_PRESS) return TRUE;
    if (p->tick) { gtk_widget_remove_tick_callback(p->frame, p->tick); p->tick = 0; pn_anim_done(p); }
    p->drag = 1; p->dx0 = (int)e->x_root; p->dy0 = (int)e->y_root; p->px0 = p->x; p->py0 = p->y;
    return TRUE;
}
static int pn_edge_at(int px, int py) {
    int ow, oh, ox, oy; pn_stage(&ow, &oh); pn_overlay_origin(&ox, &oy);
    int rx = px - ox, ry = py - oy;
    if (rx <= 5) return PE_L;
    if (rx >= ow - 5) return PE_R;
    if (ry <= 5) return PE_T;
    if (ry >= oh - 5) return PE_B;
    return PE_NONE;
}
static gboolean pn_title_motion(GtkWidget *w, GdkEventMotion *e, gpointer d) {
    Panel *p = d;
    if (p->drag != 1) return FALSE;
    int dx = (int)e->x_root - p->dx0, dy = (int)e->y_root - p->dy0;
    if (abs(dx) + abs(dy) < 4 && p->mode != PM_SPLIT && !p->maximized) return TRUE;
    if (p->mode == PM_SPLIT || p->maximized) {            /* pull it out of the split / un-maximise under the pointer */
        int ow, oh, ox, oy; pn_stage(&ow, &oh); pn_overlay_origin(&ox, &oy);
        int nw = p->maximized ? p->sw : CLAMP(p->sw > 0 ? p->sw : 640, PN_MIN_W, ow), nh = p->maximized ? p->sh : CLAMP(p->sh > 0 ? p->sh : 480, PN_MIN_H, oh);
        if (p->mode == PM_SPLIT) { nw = CLAMP(p->w * 3 / 4, PN_MIN_W, ow); nh = CLAMP(p->h * 3 / 4, PN_MIN_H, oh); pn_set_mode(p, PM_FLOAT); }
        p->maximized = FALSE;
        p->w = nw; p->h = nh;
        p->x = (int)e->x_root - ox - nw / 2; p->y = (int)e->y_root - oy - 12;
        p->px0 = p->x; p->py0 = p->y; p->dx0 = (int)e->x_root; p->dy0 = (int)e->y_root; dx = dy = 0;
        gtk_widget_set_visible(p->grip, TRUE);
    }
    p->x = p->px0 + dx; p->y = p->py0 + dy;
    pn_clamp_free(p);
    gtk_widget_set_opacity(p->frame, pn_edge_at((int)e->x_root, (int)e->y_root) ? 0.55 : 0.93);
    gtk_widget_queue_resize(p->frame);
    return TRUE;
}
static gboolean pn_title_release(GtkWidget *w, GdkEventButton *e, gpointer d) {
    Panel *p = d;
    if (p->drag != 1) return FALSE;
    p->drag = 0;
    gtk_widget_set_opacity(p->frame, 1.0);
    int edge = pn_edge_at((int)e->x_root, (int)e->y_root);
    if (edge) pn_retract(p, edge);
    else { p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; pn_notify(p); }
    return TRUE;
}
/* bottom handle bar: drag to resize */
static gboolean pn_grip_press(GtkWidget *w, GdkEventButton *e, gpointer d) {
    Panel *p = d;
    if (e->button != 1 || p->mode == PM_SPLIT) return FALSE;
    pn_focus(p);
    p->drag = 2; p->dx0 = (int)e->x_root; p->dy0 = (int)e->y_root; p->pw0 = p->w; p->ph0 = p->h;
    return TRUE;
}
static gboolean pn_grip_motion(GtkWidget *w, GdkEventMotion *e, gpointer d) {
    Panel *p = d;
    if (p->drag != 2) return FALSE;
    int ow, oh; pn_stage(&ow, &oh);
    p->w = CLAMP(p->pw0 + (int)e->x_root - p->dx0, PN_MIN_W, MAX(PN_MIN_W, ow - p->x));
    p->h = CLAMP(p->ph0 + (int)e->y_root - p->dy0, PN_MIN_H, MAX(PN_MIN_H, oh - p->y));
    p->maximized = FALSE;
    gtk_widget_queue_resize(p->frame);
    return TRUE;
}
static gboolean pn_grip_release(GtkWidget *w, GdkEventButton *e, gpointer d) {
    Panel *p = d;
    if (p->drag != 2) return FALSE;
    p->drag = 0; p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h; pn_notify(p);
    return TRUE;
}
static void pn_cursor(GtkWidget *w, gpointer d) {
    GdkCursor *c = gdk_cursor_new_from_name(gtk_widget_get_display(w), (const char *)d);
    if (c) { gdk_window_set_cursor(gtk_widget_get_window(w), c); g_object_unref(c); }
}

static Panel *pn_new(BrowserApp *app, BrowserTab *tab, const char *title, GtkWidget *content, int w, int h) {
    Panel *p = g_new0(Panel, 1);
    p->app = app; p->tab = tab; p->title = g_strdup(title); p->content = content;
    p->mode = PM_FLOAT; p->state = PS_SHOWN; p->frac = 1;
    int ow, oh; pn_stage(&ow, &oh);
    p->w = CLAMP(w, PN_MIN_W, ow); p->h = CLAMP(h, PN_MIN_H, oh);
    int off = 36 + (PN.cascade++ % 8) * 30;
    p->x = CLAMP(off, 0, MAX(0, ow - p->w)); p->y = CLAMP(off - 10, 0, MAX(0, oh - p->h));
    p->sx = p->x; p->sy = p->y; p->sw = p->w; p->sh = p->h;

    p->frame = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(p->frame), "acds-panel");
    gtk_widget_set_size_request(p->frame, 200, 120);
    gtk_widget_add_events(p->frame, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(p->frame, "button-press-event", G_CALLBACK(pn_frame_press), p);
    g_object_set_data(G_OBJECT(p->frame), "panel", p);
    GtkWidget *inner = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(p->frame), inner);

    /* title bar = the handle you grab */
    p->titlebar = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(p->titlebar), "acds-ptitle");
    gtk_widget_add_events(p->titlebar, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK | GDK_BUTTON1_MOTION_MASK);
    g_signal_connect(p->titlebar, "button-press-event", G_CALLBACK(pn_title_press), p);
    g_signal_connect(p->titlebar, "motion-notify-event", G_CALLBACK(pn_title_motion), p);
    g_signal_connect(p->titlebar, "button-release-event", G_CALLBACK(pn_title_release), p);
    g_signal_connect(p->titlebar, "realize", G_CALLBACK(pn_cursor), (gpointer)"grab");
    gtk_widget_set_tooltip_text(p->titlebar, "Drag to move.  Drop on a screen edge to slide it into that edge.  Double-click: maximise.  Right-click: more.");
    GtkWidget *hb = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 5);
    GtkWidget *dots = gtk_label_new("\xE2\xA0\xBF");
    p->badge = gtk_label_new("");
    gtk_style_context_add_class(gtk_widget_get_style_context(p->badge), "route-badge");
    p->chip = cc_chip_new(21, 14);
    p->tlabel = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(p->tlabel), 0);
    gtk_label_set_ellipsize(GTK_LABEL(p->tlabel), PANGO_ELLIPSIZE_END);
    p->extra = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 3);
    gtk_box_pack_start(GTK_BOX(hb), dots, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), p->badge, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), p->chip, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), p->tlabel, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(hb), p->extra, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x97\xA7", "Snap to the left half", 1), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x97\xA8", "Snap to the right half", 2), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x97\x80", "Slide into the left edge", 6), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x96\xB2", "Slide up into the top edge", 7), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x96\xBC", "Slide down into the bottom edge", 9), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x96\xB6", "Slide into the right edge", 8), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x87\xB1", "Maximise or restore", 5), FALSE, FALSE, 0);
    if (tab) gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x9D\x90", "Return this page to the tab strip", 10), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(hb), pn_btn(p, "\xE2\x9C\x95", tab ? "Close this tab" : "Hide", 11), FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(p->titlebar), hb);
    gtk_box_pack_start(GTK_BOX(inner), p->titlebar, FALSE, FALSE, 0);

    p->body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_vexpand(p->body, TRUE);
    gtk_box_pack_start(GTK_BOX(inner), p->body, TRUE, TRUE, 0);
    if (content) {
        GtkWidget *par = gtk_widget_get_parent(content);
        g_object_ref(content);
        if (par) gtk_container_remove(GTK_CONTAINER(par), content);
        gtk_box_pack_start(GTK_BOX(p->body), content, TRUE, TRUE, 0);
        g_object_unref(content);
    }

    /* bottom handle bar */
    p->grip = gtk_event_box_new();
    gtk_style_context_add_class(gtk_widget_get_style_context(p->grip), "acds-pgrip");
    GtkWidget *gl = gtk_label_new("\xE2\x8B\xAF\xE2\x8B\xAF\xE2\x8B\xAF    \xE2\x97\xA2");
    gtk_container_add(GTK_CONTAINER(p->grip), gl);
    gtk_widget_add_events(p->grip, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK | GDK_BUTTON1_MOTION_MASK);
    g_signal_connect(p->grip, "button-press-event", G_CALLBACK(pn_grip_press), p);
    g_signal_connect(p->grip, "motion-notify-event", G_CALLBACK(pn_grip_motion), p);
    g_signal_connect(p->grip, "button-release-event", G_CALLBACK(pn_grip_release), p);
    g_signal_connect(p->grip, "realize", G_CALLBACK(pn_cursor), (gpointer)"se-resize");
    gtk_widget_set_tooltip_text(p->grip, "Drag to resize");
    gtk_box_pack_start(GTK_BOX(inner), p->grip, FALSE, FALSE, 0);

    gtk_widget_show_all(p->frame);
    gtk_widget_set_no_show_all(p->frame, TRUE);
    gtk_widget_set_opacity(p->frame, 0.0);
    gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), p->frame);
    g_ptr_array_add(PN.list, p);
    pn_restack();
    return p;
}
static void pn_free(Panel *p) {
    if (p->handle) gtk_widget_destroy(p->handle);
    g_ptr_array_remove(PN.list, p);
    if (p->tick) gtk_widget_remove_tick_callback(p->frame, p->tick);
    gtk_widget_destroy(p->frame);
    g_free(p->title); g_free(p);
}

/* ------------------------------------------------------------------ tabs <-> panels */
static void pn_ph_back(GtkButton *b, gpointer d) { BrowserTab *t = d; if (t->panel) pn_dock_tab(t->panel); }
static void pn_ph_show(GtkButton *b, gpointer d) { BrowserTab *t = d; if (t->panel) { pn_show(t->panel); pn_raise(t->panel); } }
static void pn_ph_build(BrowserTab *t) {
    if (t->ph) return;
    t->ph = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_valign(t->ph, GTK_ALIGN_CENTER); gtk_widget_set_halign(t->ph, GTK_ALIGN_CENTER);
    GtkWidget *l = gtk_label_new("This page is open in a sliding panel.");
    GtkWidget *b1 = gtk_button_new_with_label("Bring the panel forward"), *b2 = gtk_button_new_with_label("Return it to this tab");
    g_signal_connect(b1, "clicked", G_CALLBACK(pn_ph_show), t);
    g_signal_connect(b2, "clicked", G_CALLBACK(pn_ph_back), t);
    gtk_box_pack_start(GTK_BOX(t->ph), l, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(t->ph), b1, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(t->ph), b2, FALSE, FALSE, 0);
    g_object_ref_sink(t->ph);
    gtk_widget_show_all(t->ph);
}
static void pn_tab_sync(BrowserTab *t) {
    Panel *p = t->panel;
    if (!p) return;
    const char *tt = gtk_label_get_text(GTK_LABEL(t->tab_label));
    char *fb = NULL;
    if (!tt || !*tt || !strcmp(tt, "New tab")) {
        const char *uri = webkit_web_view_get_uri(WEBKIT_WEB_VIEW(t->web_view));
        if (uri && *uri) { GUri *gu = g_uri_parse(uri, G_URI_FLAGS_NONE, NULL);
            if (gu) { const char *h = g_uri_get_host(gu), *pa = g_uri_get_path(gu); const char *bn = pa ? strrchr(pa, '/') : NULL;
                      fb = g_strdup(h && *h ? h : (bn && bn[1] ? bn + 1 : uri)); g_uri_unref(gu); } }
    }
    g_free(p->title); p->title = g_strdup(fb ? fb : (tt && *tt ? tt : "New tab")); g_free(fb);
    gtk_label_set_text(GTK_LABEL(p->tlabel), p->title);
    gtk_label_set_text(GTK_LABEL(p->badge), gtk_label_get_text(GTK_LABEL(t->badge)));
    GtkStyleContext *sc = gtk_widget_get_style_context(p->badge);
    const char *cl[] = { "route-direct", "route-iso", "route-tor" };
    for (int i = 0; i < 3; i++) {
        if (gtk_style_context_has_class(gtk_widget_get_style_context(t->badge), cl[i])) gtk_style_context_add_class(sc, cl[i]);
        else gtk_style_context_remove_class(sc, cl[i]);
    }
    cc_chip_set(p->chip, g_flag_mode == FLAGS_TEXT ? NULL : t->country);
}
static Panel *pn_tab_make(BrowserTab *t) {
    if (t->panel) return t->panel;
    BrowserApp *app = t->app;
    int ow, oh; pn_stage(&ow, &oh);
    pn_ph_build(t);
    Panel *p = pn_new(app, t, "New tab", t->scrolled_window, (int)(ow * 0.56), (int)(oh * 0.72));
    t->panel = p;
    gtk_box_pack_start(GTK_BOX(t->page), t->ph, TRUE, TRUE, 0);
    gtk_widget_show_all(t->ph);
    if (!g_object_get_data(G_OBJECT(t->web_view), "pn-focus")) {
        g_object_set_data(G_OBJECT(t->web_view), "pn-focus", GINT_TO_POINTER(1));
        g_signal_connect(t->web_view, "focus-in-event", G_CALLBACK(pn_wv_focus), t);
    }
    pn_tab_sync(t);
    return p;
}
static void pn_dock_tab(Panel *p) {
    BrowserTab *t = p->tab;
    if (!t) return;
    gboolean was_split = p->mode == PM_SPLIT;
    GtkWidget *c = t->scrolled_window;
    p->mode = PM_FLOAT;
    g_object_ref(c);
    gtk_container_remove(GTK_CONTAINER(p->body), c);
    if (t->ph && gtk_widget_get_parent(t->ph)) gtk_container_remove(GTK_CONTAINER(t->page), t->ph);
    gtk_box_pack_start(GTK_BOX(t->page), c, TRUE, TRUE, 0);
    g_object_unref(c);
    gtk_widget_show_all(c);
    t->panel = NULL;
    pn_free(p);
    pn_restack();
    if (was_split) pn_group_cleanup();
    gtk_notebook_set_current_page(GTK_NOTEBOOK(t->app->notebook), gtk_notebook_page_num(GTK_NOTEBOOK(t->app->notebook), t->page));
    gtk_widget_grab_focus(t->web_view);
}
static void pn_tab_float(BrowserTab *t) {
    Panel *p = pn_tab_make(t);
    p->state = PS_SHOWN;
    int y = p->y;
    p->y = y + 30; gtk_widget_set_opacity(p->frame, 0); gtk_widget_show(p->frame);
    pn_animate(p, p->x, y, p->w, p->h, 260, 1.0, 0);
    pn_raise(p); pn_apply_active_css();
}
static void pn_tab_closing(BrowserTab *t) {
    Panel *p = t->panel;
    if (!p) return;
    gboolean was_split = p->mode == PM_SPLIT;
    t->panel = NULL;
    pn_free(p);
    pn_restack();
    if (was_split) pn_group_cleanup();
}
static void pn_on_tab_selected(BrowserApp *app, BrowserTab *t) {
    if (!PN.list) return;
    if (t && t->panel) {
        Panel *p = t->panel;
        if (p->state == PS_RETRACTED) pn_expand(p);
        else if (p->mode == PM_SPLIT) pn_group_show(TRUE);
        pn_raise(p);
    } else pn_group_show(FALSE);
    pn_apply_active_css();
}
static void pn_split_pair(BrowserTab *a, BrowserTab *b, int layout) {
    if (!a || !b || a == b) return;
    Panel *pa = pn_tab_make(a), *pb = pn_tab_make(b);
    PN.layout = layout;
    PN.group_shown = TRUE;
    GPtrArray *m = pn_members();
    gboolean fresh = m->len == 0;
    g_ptr_array_free(m, TRUE);
    pa->state = pb->state = PS_SHOWN;
    pn_set_mode(pa, PM_SPLIT); pn_set_mode(pb, PM_SPLIT);
    pn_tile_group(TRUE, FALSE);
    (void)fresh;
    pn_raise(pa);
    pn_select_notebook(pb);
    pn_select_notebook(pa);
    pn_apply_active_css();
}
static BrowserTab *pn_other_tab(BrowserApp *app, BrowserTab *not_this) {
    BrowserTab *best = NULL;
    if (app->prev_tab && app->prev_tab != not_this) {          /* the tab you were on before */
        for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)); i++) if (tab_at(app, i) == app->prev_tab) best = app->prev_tab;
    }
    if (!best) for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)); i++) { BrowserTab *t = tab_at(app, i); if (t && t != not_this) { best = t; break; } }
    return best;
}
static void pn_toggle_split(BrowserApp *app) {
    BrowserTab *cur = current_tab(app);
    if (!cur) return;
    if (cur->panel && cur->panel->mode == PM_SPLIT) {        /* unsplit: everything goes back to the tab strip */
        GPtrArray *m = pn_members();
        for (guint i = 0; i < m->len; i++) { Panel *q = m->pdata[i]; if (q->tab) { q->mode = PM_FLOAT; } }
        for (guint i = 0; i < m->len; i++) { Panel *q = m->pdata[i]; if (q->tab) pn_dock_tab(q); else { q->mode = PM_FLOAT; gtk_widget_set_visible(q->grip, TRUE); } }
        g_ptr_array_free(m, TRUE);
        pn_clear_sashes();
        return;
    }
    BrowserTab *other = pn_other_tab(app, cur);
    if (!other) other = create_new_tab(app, NULL, cur->kind, cur->node);
    pn_split_pair(cur, other, PL_COLS);
}
static void pn_tile_all(BrowserApp *app, int layout) {
    PN.layout = layout; PN.group_shown = TRUE;
    BrowserTab *cur = current_tab(app);
    int n = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook));
    if (n < 2) return;
    for (gint i = 0; i < n; i++) { BrowserTab *t = tab_at(app, i); if (!t) continue; Panel *p = pn_tab_make(t); p->state = PS_SHOWN; pn_set_mode(p, PM_SPLIT); }
    pn_tile_group(TRUE, FALSE);
    if (cur && cur->panel) pn_raise(cur->panel);
}
static void pn_float_all(BrowserApp *app) {
    int n = gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)), ow, oh; pn_stage(&ow, &oh);
    PN.cascade = 0;
    for (gint i = 0; i < n; i++) {
        BrowserTab *t = tab_at(app, i); if (!t) continue;
        Panel *p = pn_tab_make(t);
        if (p->mode == PM_SPLIT) pn_set_mode(p, PM_FLOAT);
        p->state = PS_SHOWN;
        int off = 30 + i * 34, w = (int)(ow * 0.56), h = (int)(oh * 0.72);
        int x = CLAMP(off, 0, MAX(0, ow - w)), y = CLAMP(off - 10, 0, MAX(0, oh - h));
        gtk_widget_show(p->frame);
        pn_animate(p, x, y, w, h, PN_ANIM + i * 40, 1.0, 0);
        p->sx = x; p->sy = y; p->sw = w; p->sh = h;
    }
    BrowserTab *cur = current_tab(app);
    if (cur && cur->panel) pn_raise(cur->panel);
}
static void pn_return_all(BrowserApp *app) {
    GPtrArray *all = g_ptr_array_new();
    for (guint i = 0; i < PN.list->len; i++) { Panel *p = PN.list->pdata[i]; if (p->tab) g_ptr_array_add(all, p); }
    for (guint i = 0; i < all->len; i++) { Panel *p = all->pdata[i]; p->mode = PM_FLOAT; }
    for (guint i = 0; i < all->len; i++) pn_dock_tab(all->pdata[i]);
    g_ptr_array_free(all, TRUE);
    pn_clear_sashes();
    PN.group_shown = FALSE;
}
static void pn_expand_all(BrowserApp *app) {
    GPtrArray *all = g_ptr_array_new();
    for (guint i = 0; i < PN.list->len; i++) { Panel *p = PN.list->pdata[i]; if (p->state == PS_RETRACTED) g_ptr_array_add(all, p); }
    for (guint i = 0; i < all->len; i++) pn_expand(all->pdata[i]);
    g_ptr_array_free(all, TRUE);
}

/* ------------------------------------------------------------------ menus */
typedef struct { BrowserApp *app; BrowserTab *a, *b; int what; } PnMenuCtx;
static void pn_menu_free(gpointer d, GClosure *c) { g_free(d); }
static void pn_menu_cb(GtkMenuItem *mi, gpointer d) {
    PnMenuCtx *c = d; BrowserApp *app = c->app;
    switch (c->what) {
    case 1: pn_split_pair(c->b, c->a, PL_COLS); break;       /* tab c->a beside current c->b */
    case 2: pn_split_pair(c->b, c->a, PL_ROWS); break;
    case 3: pn_split_pair(c->a, c->b, PL_COLS); break;
    case 4: if (c->a) pn_tab_float(c->a); break;
    case 5: if (c->a && c->a->panel) pn_dock_tab(c->a->panel); break;
    case 10: pn_tile_all(app, PL_COLS); break; case 11: pn_tile_all(app, PL_ROWS); break; case 12: pn_tile_all(app, PL_GRID); break;
    case 13: pn_float_all(app); break; case 14: pn_return_all(app); break; case 15: pn_expand_all(app); break;
    case 16: pn_toggle_split(app); break;
    case 20: case 21: case 22: case 23: if (c->a) { Panel *p = pn_tab_make(c->a); p->state = PS_SHOWN; gtk_widget_set_opacity(p->frame, 1); gtk_widget_show(p->frame);
                 pn_retract(p, c->what == 20 ? PE_L : c->what == 21 ? PE_T : c->what == 22 ? PE_R : PE_B); } break;
    case 30: if (c->a && c->a->panel) pn_raise(c->a->panel); break;
    case 31: if (c->a && c->a->panel) pn_lower(c->a->panel); break;
    case 40: { BrowserTab *n = create_new_tab(app, NULL, c->a ? c->a->kind : ROUTE_DIRECT, c->a ? c->a->node : NULL); pn_split_pair(c->a, n, PL_COLS); break; }
    }
}
static GtkWidget *pn_mi(GtkWidget *menu, const char *label, BrowserApp *app, BrowserTab *a, BrowserTab *b, int what) {
    GtkWidget *mi = gtk_menu_item_new_with_label(label);
    PnMenuCtx *c = g_new0(PnMenuCtx, 1); c->app = app; c->a = a; c->b = b; c->what = what;
    g_signal_connect_data(mi, "activate", G_CALLBACK(pn_menu_cb), c, pn_menu_free, 0);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi);
    return mi;
}
/* appended to the right-click menu of every tab (before Connection info / Close) */
static void pn_tab_menu_items(GtkWidget *menu, BrowserTab *t) {
    BrowserApp *app = t->app;
    BrowserTab *cur = current_tab(app);
    if (cur && cur != t) {
        pn_mi(menu, "Split screen: show beside the current tab", app, t, cur, 1);
        pn_mi(menu, "Split screen: show below the current tab", app, t, cur, 2);
    }
    GtkWidget *sub = gtk_menu_new(), *subi = gtk_menu_item_new_with_label("Split screen with...");
    for (gint i = 0; i < gtk_notebook_get_n_pages(GTK_NOTEBOOK(app->notebook)); i++) {
        BrowserTab *o = tab_at(app, i);
        if (!o || o == t) continue;
        const char *tt = gtk_label_get_text(GTK_LABEL(o->tab_label));
        pn_mi(sub, tt && *tt ? tt : "New tab", app, t, o, 3);
    }
    pn_mi(sub, "+ a new tab", app, t, NULL, 40);
    gtk_menu_item_set_submenu(GTK_MENU_ITEM(subi), sub);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), subi);
    if (!t->panel) pn_mi(menu, "Open as a sliding panel", app, t, NULL, 4);
    else {
        pn_mi(menu, "Return to the tab strip", app, t, NULL, 5);
        pn_mi(menu, "Bring panel to front", app, t, NULL, 30);
        pn_mi(menu, "Send panel to back", app, t, NULL, 31);
    }
    GtkWidget *es = gtk_menu_new(), *esi = gtk_menu_item_new_with_label("Slide into an edge");
    pn_mi(es, "\xE2\x97\x80  Left", app, t, NULL, 20); pn_mi(es, "\xE2\x96\xB2  Top", app, t, NULL, 21);
    pn_mi(es, "\xE2\x96\xB6  Right", app, t, NULL, 22); pn_mi(es, "\xE2\x96\xBC  Bottom", app, t, NULL, 23);
    gtk_menu_item_set_submenu(GTK_MENU_ITEM(esi), es);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), esi);
    GtkWidget *ts = gtk_menu_new(), *tsi = gtk_menu_item_new_with_label("Arrange all tabs");
    pn_mi(ts, "Tile in columns", app, t, NULL, 10); pn_mi(ts, "Tile in rows", app, t, NULL, 11); pn_mi(ts, "Tile as a grid", app, t, NULL, 12);
    pn_mi(ts, "Float all as panels", app, t, NULL, 13); pn_mi(ts, "Return all to the tab strip", app, t, NULL, 14);
    gtk_menu_item_set_submenu(GTK_MENU_ITEM(tsi), ts);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), tsi);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
}
static GtkWidget *pn_arrange_menu(BrowserApp *app) {
    GtkWidget *m = gtk_menu_new();
    pn_mi(m, "Split / unsplit this tab  (Ctrl+\\)", app, NULL, NULL, 16);
    gtk_menu_shell_append(GTK_MENU_SHELL(m), gtk_separator_menu_item_new());
    pn_mi(m, "Tile all tabs in columns", app, NULL, NULL, 10); pn_mi(m, "Tile all tabs in rows", app, NULL, NULL, 11); pn_mi(m, "Tile all tabs as a grid", app, NULL, NULL, 12);
    gtk_menu_shell_append(GTK_MENU_SHELL(m), gtk_separator_menu_item_new());
    pn_mi(m, "Float all tabs as sliding panels", app, NULL, NULL, 13);
    pn_mi(m, "Slide retracted panels back out", app, NULL, NULL, 15);
    pn_mi(m, "Return everything to the tab strip", app, NULL, NULL, 14);
    gtk_widget_show_all(m);
    return m;
}


/* split a generic panel (the assistant) with a tab: page on the left, assistant on the right; again to unsplit */
static void pn_split_with_panel(Panel *g, BrowserTab *t) {
    if (g->mode == PM_SPLIT) { pn_set_mode(g, PM_FLOAT); return; }
    if (!t) return;
    Panel *pt = pn_tab_make(t);
    if (g->state == PS_RETRACTED && g->handle) { gtk_widget_destroy(g->handle); g->handle = NULL; g->edge = PE_NONE; }
    g->state = PS_SHOWN; pt->state = PS_SHOWN;
    gtk_widget_set_opacity(g->frame, 1.0); gtk_widget_show(g->frame);
    PN.layout = PL_COLS; PN.group_shown = TRUE;
    pn_set_mode(pt, PM_SPLIT); pn_set_mode(g, PM_SPLIT);
    pn_tile_group(TRUE, FALSE);
    pn_select_notebook(pt);
    pn_apply_active_css();
}
/* ------------------------------------------------------------------ generic panels (the assistant) and setup */
static Panel *pn_generic_new(BrowserApp *app, const char *title, GtkWidget *content, int w, int h) {
    Panel *p = pn_new(app, NULL, title, content, w, h);
    gtk_widget_hide(p->badge); gtk_widget_set_no_show_all(p->badge, TRUE);
    return p;
}
static void pn_relayout_cb_run(void) {
    int ow, oh; pn_stage(&ow, &oh);
    PN.last_ow = gtk_widget_get_allocated_width(PN.app->overlay); PN.last_oh = gtk_widget_get_allocated_height(PN.app->overlay);
    gtk_widget_set_margin_top(PN.shelf[PE_T], PN.top);
    gtk_widget_set_margin_top(PN.shelf[PE_L], PN.top + 56);
    gtk_widget_set_margin_top(PN.shelf[PE_R], PN.top + 56);
    if (PN.group_shown) pn_tile_group(FALSE, FALSE);
    for (guint i = 0; i < PN.list->len; i++) {
        Panel *p = PN.list->pdata[i];
        if (p->mode == PM_SPLIT || p->state != PS_SHOWN) {
            if (p->state == PS_RETRACTED) { int x, y; pn_edge_target(p, p->edge, &x, &y); p->x = x; p->y = y; gtk_widget_queue_resize(p->frame); }
            continue;
        }
        if (p->maximized) { p->x = 0; p->y = 0; p->w = ow; p->h = oh; } else pn_clamp_free(p);
        gtk_widget_queue_resize(p->frame);
    }
}
static gboolean pn_relayout_idle(gpointer d) { PN.relayout_q = FALSE; pn_relayout_cb_run(); return G_SOURCE_REMOVE; }
static void pn_overlay_alloc(GtkWidget *w, GdkRectangle *a, gpointer d) {
    if (a->width == PN.last_ow && a->height == PN.last_oh) return;
    if (!PN.relayout_q) { PN.relayout_q = TRUE; g_idle_add(pn_relayout_idle, NULL); }
}
static GtkWidget *pn_shelf(int edge) {
    GtkWidget *b = gtk_box_new(edge == PE_L || edge == PE_R ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(b), "acds-shelf");
    gtk_widget_set_halign(b, edge == PE_L ? GTK_ALIGN_START : edge == PE_R ? GTK_ALIGN_END : GTK_ALIGN_CENTER);
    gtk_widget_set_valign(b, edge == PE_T ? GTK_ALIGN_START : edge == PE_B ? GTK_ALIGN_END : GTK_ALIGN_START);
    if (edge == PE_L || edge == PE_R) gtk_widget_set_margin_top(b, 56);
    if (edge == PE_B) gtk_widget_set_margin_bottom(b, 0);
    return b;
}
static void pn_init(BrowserApp *app) {
    PN.app = app;
    PN.list = g_ptr_array_new();
    PN.sashes = g_ptr_array_new();
    for (int e = 1; e <= 4; e++) { PN.shelf[e] = pn_shelf(e); gtk_overlay_add_overlay(GTK_OVERLAY(app->overlay), PN.shelf[e]); }
    g_signal_connect(app->overlay, "get-child-position", G_CALLBACK(pn_child_pos), NULL);
    g_signal_connect(app->overlay, "size-allocate", G_CALLBACK(pn_overlay_alloc), NULL);
}

/* panel / handle / sash / chip look, from the active theme palette */
static char *pn_css_for(const AcdsThemePalette *p) {
    return g_strdup_printf(
        ".acds-panel { background-color: %1$s; border: 2px solid %5$s; border-radius: 11px; box-shadow: 0 14px 44px rgba(0,0,0,0.50), 0 2px 8px rgba(0,0,0,0.30); }\n"
        ".acds-panel-active { border-color: %9$s; box-shadow: 0 16px 52px rgba(0,0,0,0.58), 0 0 0 1px %9$s; }\n"
        ".acds-ptitle { background-image: linear-gradient(to bottom, %9$s, %5$s); border-radius: 9px 9px 0 0; padding: 4px 7px; }\n"
        ".acds-ptitle label { color: %7$s; font-weight: bold; }\n"
        ".acds-shelf { background-color: transparent; background-image: none; }\n"
        ".acds-ptitle box, .acds-ptitle .acds-cc, .acds-chip box { background-color: transparent; background-image: none; }\n"
        ".acds-pgrip box, .acds-sash box { background-color: transparent; }\n"
        ".acds-ptitle .acds-cc-text { color: %2$s; }\n"
        ".acds-pbtn { background-image: none; background-color: rgba(255,255,255,0.16); color: %7$s; border: none; box-shadow: none; border-radius: 11px; padding: 0 6px; min-height: 22px; min-width: 22px; }\n"
        ".acds-pbtn:hover { background-color: rgba(255,255,255,0.38); }\n"
        ".acds-pgrip { background-color: %6$s; border-top: 1px solid %3$s; border-radius: 0 0 9px 9px; min-height: 16px; }\n"
        ".acds-pgrip label { color: %8$s; font-size: 8pt; }\n"
        ".acds-pgrip:hover { background-color: %4$s; }\n"
        ".acds-sash { background-color: %3$s; border-radius: 5px; }\n"
        ".acds-sash label { color: %8$s; font-size: 8pt; }\n"
        ".acds-sash:hover { background-color: %5$s; }\n"
        ".acds-sash:hover label { color: %7$s; }\n"
        ".acds-chip { background-color: %1$s; color: %2$s; border: 2px solid %5$s; padding: 12px 8px; box-shadow: 0 4px 14px rgba(0,0,0,0.45); }\n"
        ".acds-chip label { color: %2$s; font-weight: bold; font-size: 10pt; }\n"
        ".acds-chip:hover { background-color: %5$s; }\n"
        ".acds-chip:hover label { color: %7$s; }\n"
        ".acds-chip-L { border-left-width: 0; border-radius: 0 12px 12px 0; }\n"
        ".acds-chip-R { border-right-width: 0; border-radius: 12px 0 0 12px; }\n"
        ".acds-chip-T { border-top-width: 0; border-radius: 0 0 12px 12px; padding: 6px 14px; }\n"
        ".acds-chip-B { border-bottom-width: 0; border-radius: 12px 12px 0 0; padding: 6px 14px; }\n"
        ".acds-cc-text { font-size: 8pt; font-weight: bold; padding: 0 6px; border-radius: 8px; background-color: %4$s; color: %2$s; }\n"
        ".acds-cc image { margin: 0; }\n",
        p->panel_bg, p->text_fg, p->border, p->hover_bg, p->accent, p->view_bg, p->text_on_acc, p->text_sub, p->accent_hover);
}
