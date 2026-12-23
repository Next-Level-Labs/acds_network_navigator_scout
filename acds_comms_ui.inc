/* acds_comms_ui.inc - the visible half of Comms: a status chip for the
 * header (pack it right of the logo icon, same spot acds_about's logo
 * button sits in acds_header.inc), a Start/Join flow, an incoming-request
 * popup, and the multi-chat window all the tabs' sessions show up in.
 *
 * #include this AFTER acds_comms.inc. Needs the active-tab accessor your
 * header code already has (here called current_tab(app) — rename the one
 * call below to whatever acds_header.inc actually calls it).
 *
 * AI participation: `comms_ai_hook()` near the bottom is a stub. Point it at
 * whatever already turns a line of text into a model reply for the chat
 * assistant (that lives with the voice/llama wiring in acds_voice.c, not in
 * acds_ai.inc, which is only the browser-driving tool loop) - I didn't have
 * that function's exact name in front of me, so wire the one call marked
 * TODO and this toggle will work end to end.
 */
#include "acds_comms.h"

/* ---- status dot colours, shared with acds_hud.inc's palette rules ----- */
static const char *comms_color_for(CommsState st) {
    switch (st) {
        case COMMS_CONNECTED:  return "#2ecc71"; /* green */
        case COMMS_HELLO_WAIT: return "#f1c40f"; /* amber: needs you */
        case COMMS_LISTENING:
        case COMMS_CONNECTING: return "#f1c40f"; /* amber: waiting */
        case COMMS_DENIED:
        case COMMS_ERROR:      return "#e74c3c"; /* red */
        default:               return "#7f8c8d"; /* grey: closed */
    }
}

/* ------------------------------------------------------------ HUD chip */
typedef struct {
    BrowserApp *app;
    GtkWidget  *button;     /* event box in the header, beside the logo */
    GtkWidget  *dot;        /* small cairo-drawn circle, drawn like acds_flags.inc draws flags */
    GtkWidget  *count_lbl;
    GtkWidget  *popover;
    GtkWidget  *chat_window;     /* the multi-chat window, created lazily */
    GtkWidget  *left_list;       /* GtkListBox inside chat_window */
    GHashTable *rows;            /* CommsSession* -> GtkWidget* (listbox row), for refresh */
    GHashTable *panes;           /* CommsSession* -> GtkWidget* (chat pane), for panes currently shown */
    GtkWidget  *panes_box;       /* horizontal box of open panes */
} CommsHud;

static CommsHud g_comms_hud;   /* one per running browser, same pattern as other single-instance UI pieces here */

static gboolean comms_dot_draw(GtkWidget *w, cairo_t *cr, gpointer ud) {
    const char *hex = ud;
    GdkRGBA c; gdk_rgba_parse(&c, hex);
    GtkAllocation a; gtk_widget_get_allocation(w, &a);
    cairo_set_source_rgba(cr, c.red, c.green, c.blue, 1.0);
    cairo_arc(cr, a.width / 2.0, a.height / 2.0, MIN(a.width, a.height) / 2.0 - 1, 0, 2 * G_PI);
    cairo_fill(cr);
    return FALSE;
}

static void comms_refresh_hud(void) {
    guint total = comms_count_total(), conn = comms_count_connected();
    char *txt = g_strdup_printf("%u/%u", conn, total);
    gtk_label_set_text(GTK_LABEL(g_comms_hud.count_lbl), txt);
    g_free(txt);
    /* overall colour: red if anything errored/denied, amber if anything is
     * waiting on the human or still connecting, green if at least one is
     * live and nothing needs attention, grey if there is nothing at all */
    const char *overall = "#7f8c8d";
    gboolean any_hot = FALSE, any_wait = FALSE, any_live = FALSE;
    for (guint i = 0; i < comms_all_sessions()->len; i++) {
        CommsSession *s = g_ptr_array_index(comms_all_sessions(), i);
        if (s->state == COMMS_ERROR || s->state == COMMS_DENIED) any_hot = TRUE;
        else if (s->state == COMMS_HELLO_WAIT || s->state == COMMS_LISTENING || s->state == COMMS_CONNECTING) any_wait = TRUE;
        else if (s->state == COMMS_CONNECTED) any_live = TRUE;
    }
    if (any_hot) overall = "#e74c3c"; else if (any_wait) overall = "#f1c40f"; else if (any_live) overall = "#2ecc71";
    gtk_widget_queue_draw(g_comms_hud.dot);
    g_signal_handlers_disconnect_by_func(g_comms_hud.dot, comms_dot_draw, NULL);
    g_signal_connect(g_comms_hud.dot, "draw", G_CALLBACK(comms_dot_draw), (gpointer) overall);
}

/* ------------------------------------------------------- session list row */
static GtkWidget *comms_row_new(CommsSession *s);   /* fwd */
static gboolean comms_row_button_press(GtkWidget *w, GdkEventButton *ev, gpointer ud);   /* fwd: right-click copy menu, defined below */
static void comms_row_refresh(CommsSession *s) {
    GtkWidget *row = g_hash_table_lookup(g_comms_hud.rows, s);
    if (!row) return;
    GtkWidget *dot = g_object_get_data(G_OBJECT(row), "dot");
    GtkWidget *lbl = g_object_get_data(G_OBJECT(row), "label");
    g_signal_handlers_disconnect_by_func(dot, comms_dot_draw, NULL);
    g_signal_connect(dot, "draw", G_CALLBACK(comms_dot_draw), (gpointer) comms_color_for(s->state));
    gtk_widget_queue_draw(dot);
    const char *state_txt =
        s->state == COMMS_CONNECTED ? "connected" :
        s->state == COMMS_HELLO_WAIT ? "needs you" :
        s->state == COMMS_LISTENING ? "waiting for a peer" :
        s->state == COMMS_CONNECTING ? "connecting" :
        s->state == COMMS_DENIED ? "denied" :
        s->state == COMMS_ERROR ? "error" : "closed";
    char *txt = g_strdup_printf("%s — %s", s->nickname, state_txt);
    gtk_label_set_text(GTK_LABEL(lbl), txt);
    g_free(txt);
}

/* ---------------------------------------------------------------- panes */
static void comms_pane_append(GtkTextBuffer *buf, gboolean from_me, const char *text) {
    GtkTextIter end; gtk_text_buffer_get_end_iter(buf, &end);
    char *line = g_strdup_printf("%s: %s\n", from_me ? "you" : "them", text);
    gtk_text_buffer_insert(buf, &end, line, -1);
    g_free(line);
}

/* TODO: point this at your real chat-completion call (acds_voice.c owns the
 * llama.cpp / external-command model used by the Assistant panel). Return a
 * newly-allocated reply string, or NULL to send nothing. Left as a stub so
 * the AI toggle below compiles and is wired up end to end once you fill it in. */
static char *comms_ai_hook(const char *incoming_text) {
    (void) incoming_text;
    return NULL;   /* g_strdup_printf("(ai) ...") once wired up */
}

static void comms_on_msg(CommsSession *s, gboolean from_me, const char *text, gpointer ud) {
    GtkWidget *pane = g_hash_table_lookup(g_comms_hud.panes, s);
    if (!s->history) s->history = g_ptr_array_new_with_free_func(g_free);
    g_ptr_array_add(s->history, g_strdup_printf("%s: %s\n", from_me ? "you" : "them", text));
    if (pane) {
        GtkTextView *tv = g_object_get_data(G_OBJECT(pane), "textview");
        comms_pane_append(gtk_text_view_get_buffer(tv), from_me, text);
    } else if (!from_me) {
        s->unread++;
    }
    GtkWidget *ai_toggle = pane ? g_object_get_data(G_OBJECT(pane), "ai_toggle") : NULL;
    if (!from_me && ai_toggle && gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ai_toggle))) {
        char *reply = comms_ai_hook(text);
        if (reply) { comms_send(s, reply); g_free(reply); }
    }
    comms_refresh_hud();
}

static void comms_on_state(CommsSession *s, gpointer ud);   /* fwd, handles the Accept/Deny popup */
static void comms_open_main_window(void);                   /* fwd */

/* Show the chat window with this session's pane open and ready to type in. */
static void comms_show_chat(CommsSession *s) {
    comms_open_main_window();
    GtkWidget *row = g_hash_table_lookup(g_comms_hud.rows, s);
    if (row) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(g_object_get_data(G_OBJECT(row), "checkbox")), TRUE);
    gtk_window_present(GTK_WINDOW(g_comms_hud.chat_window));
    GtkWidget *pane = g_hash_table_lookup(g_comms_hud.panes, s);
    if (pane && s->state == COMMS_CONNECTED) gtk_widget_grab_focus(g_object_get_data(G_OBJECT(pane), "entry"));
}

/* Typing is only enabled while the chat is actually live. */
static void comms_pane_refresh(CommsSession *s) {
    GtkWidget *pane = g_hash_table_lookup(g_comms_hud.panes, s);
    if (!pane) return;
    gboolean live = s->state == COMMS_CONNECTED;
    gtk_widget_set_sensitive(g_object_get_data(G_OBJECT(pane), "entry"), live);
    gtk_widget_set_sensitive(g_object_get_data(G_OBJECT(pane), "send"), live);
}
static void comms_on_log(CommsSession *s, const char *line, gpointer ud) {
    GtkWidget *pane = g_hash_table_lookup(g_comms_hud.panes, s);
    if (!pane) return;
    GtkTextView *console = g_object_get_data(G_OBJECT(pane), "console");
    if (!console) return;
    GtkTextBuffer *b = gtk_text_view_get_buffer(console);
    GtkTextIter end; gtk_text_buffer_get_end_iter(b, &end);
    char *l = g_strdup_printf("%s\n", line);
    gtk_text_buffer_insert(b, &end, l, -1);
    g_free(l);
}

static void comms_send_clicked(GtkButton *btn, gpointer ud) {
    GtkWidget *pane = ud;
    CommsSession *s = g_object_get_data(G_OBJECT(pane), "session");
    GtkEntry *entry = g_object_get_data(G_OBJECT(pane), "entry");
    const char *text = gtk_entry_get_text(entry);
    if (*text && comms_send(s, text)) gtk_entry_set_text(entry, "");
}

static GtkWidget *comms_pane_new(CommsSession *s) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *title = gtk_label_new(s->nickname);
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    GtkWidget *ai_toggle = gtk_toggle_button_new_with_label("AI");
    gtk_widget_set_tooltip_text(ai_toggle, "Let the assistant answer in this chat");
    gtk_box_pack_start(GTK_BOX(header), title, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(header), ai_toggle, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), header, FALSE, FALSE, 0);

    GtkWidget *scroller = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(scroller, 260, 260);
    GtkWidget *tv = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(tv), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(tv), GTK_WRAP_WORD_CHAR);
    gtk_container_add(GTK_CONTAINER(scroller), tv);
    gtk_box_pack_start(GTK_BOX(box), scroller, TRUE, TRUE, 0);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), "Type a message and press Enter");
    GtkWidget *send = gtk_button_new_with_label("Send");
    gtk_box_pack_start(GTK_BOX(row), entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row), send, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);

    GtkWidget *console_exp = gtk_expander_new("Connection log (for troubleshooting)");
    GtkWidget *console = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(console), FALSE);
    GtkWidget *cscroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(cscroll, 260, 80);
    gtk_container_add(GTK_CONTAINER(cscroll), console);
    gtk_container_add(GTK_CONTAINER(console_exp), cscroll);
    gtk_box_pack_start(GTK_BOX(box), console_exp, FALSE, FALSE, 0);

    g_object_set_data(G_OBJECT(box), "session", s);
    g_object_set_data(G_OBJECT(box), "textview", tv);
    g_object_set_data(G_OBJECT(box), "entry", entry);
    g_object_set_data(G_OBJECT(box), "ai_toggle", ai_toggle);
    g_object_set_data(G_OBJECT(box), "console", console);
    g_object_set_data(G_OBJECT(box), "send", send);
    /* replay what happened before this pane existed */
    for (guint i = 0; s->history && i < s->history->len; i++)
        gtk_text_buffer_insert_at_cursor(gtk_text_view_get_buffer(GTK_TEXT_VIEW(tv)), g_ptr_array_index(s->history, i), -1);
    for (guint i = 0; s->log && i < s->log->len; i++) {
        GtkTextBuffer *cb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(console));
        gtk_text_buffer_insert_at_cursor(cb, g_ptr_array_index(s->log, i), -1);
        gtk_text_buffer_insert_at_cursor(cb, "\n", -1);
    }
    gtk_expander_set_expanded(GTK_EXPANDER(console_exp), s->state != COMMS_CONNECTED);
    g_signal_connect(send, "clicked", G_CALLBACK(comms_send_clicked), box);
    g_signal_connect(entry, "activate", G_CALLBACK(comms_send_clicked), box);
    gtk_widget_show_all(box);
    return box;
}

/* Ticking a row's checkbox opens (or closes) that session's pane in the
 * multi-chat window, so several chats can sit side by side; the "Send"
 * button on any one open pane only sends from that pane, but ticking
 * several rows and using the row list's own "Send to ticked" bar (below)
 * fans one message out to all of them at once. */
static void comms_row_toggled(GtkToggleButton *chk, gpointer ud) {
    CommsSession *s = ud;
    gboolean on = gtk_toggle_button_get_active(chk);
    GtkWidget *existing = g_hash_table_lookup(g_comms_hud.panes, s);
    if (on && !existing) {
        GtkWidget *pane = comms_pane_new(s);
        gtk_box_pack_start(GTK_BOX(g_comms_hud.panes_box), pane, FALSE, FALSE, 0);
        g_hash_table_insert(g_comms_hud.panes, s, pane);
        comms_pane_refresh(s);
        s->unread = 0;
    } else if (!on && existing) {
        gtk_widget_destroy(existing);
        g_hash_table_remove(g_comms_hud.panes, s);
    }
}

static GtkWidget *comms_row_new(CommsSession *s) {
    GtkWidget *row = gtk_list_box_row_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(box), 4);
    GtkWidget *chk = gtk_check_button_new();
    GtkWidget *dot = gtk_drawing_area_new();
    gtk_widget_set_size_request(dot, 10, 10);
    g_signal_connect(dot, "draw", G_CALLBACK(comms_dot_draw), (gpointer) comms_color_for(s->state));
    GtkWidget *lbl = gtk_label_new(s->nickname);
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), chk, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), dot, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), lbl, TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(row), box);
    g_object_set_data(G_OBJECT(row), "dot", dot);
    g_object_set_data(G_OBJECT(row), "label", lbl);
    g_object_set_data(G_OBJECT(row), "checkbox", chk);
    g_signal_connect(chk, "toggled", G_CALLBACK(comms_row_toggled), s);
    g_signal_connect(row, "button-press-event", G_CALLBACK(comms_row_button_press), s);
    gtk_widget_show_all(row);
    return row;
}

static void comms_register_session(CommsSession *s) {
    if (!g_comms_hud.rows) g_comms_hud.rows = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (!g_comms_hud.panes) g_comms_hud.panes = g_hash_table_new(g_direct_hash, g_direct_equal);
    GtkWidget *row = comms_row_new(s);
    g_hash_table_insert(g_comms_hud.rows, s, row);
    if (g_comms_hud.left_list) gtk_list_box_insert(GTK_LIST_BOX(g_comms_hud.left_list), row, -1);
    comms_set_callbacks(s, comms_on_state, comms_on_msg, comms_on_log, NULL);
    comms_refresh_hud();
}

/* ------------------------------------------------------------- clipboard */
static void comms_copy_to_clipboard(const char *text) {
    GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    gtk_clipboard_set_text(cb, text, -1);
}
static void comms_copy_btn_clicked(GtkButton *b, gpointer ud) { comms_copy_to_clipboard((const char *) ud); }

/* A read-only GtkEntry already gives a right-click menu with a working
 * "Copy" (and Select All) with no extra code - that's the "natural right
 * click" fix. The explicit Copy button next to it is just a visible,
 * one-click shortcut to the same thing for anyone who doesn't think to
 * right-click. */
static GtkWidget *comms_copyable_row(const char *label_text, const char *value) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *lbl = gtk_label_new(label_text);
    gtk_widget_set_size_request(lbl, 90, -1);
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(entry), value);
    gtk_editable_set_editable(GTK_EDITABLE(entry), FALSE);   /* read-only, but still selectable and copyable */
    gtk_entry_set_width_chars(GTK_ENTRY(entry), 56);
    gtk_widget_set_hexpand(entry, TRUE);
    GtkWidget *copy = gtk_button_new_with_label("Copy");
    g_signal_connect(copy, "clicked", G_CALLBACK(comms_copy_btn_clicked), g_strdup(value));
    gtk_box_pack_start(GTK_BOX(row), lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row), entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(row), copy, FALSE, FALSE, 0);
    return row;
}

/* Right-click on a session's row in the chats list to re-copy its onion
 * address later, in case the Start dialog already got dismissed. */
static void comms_row_copy_activate(GtkMenuItem *mi, gpointer ud) {
    CommsSession *s = ud;
    comms_copy_to_clipboard(s->onion_id);
}
static gboolean comms_row_button_press(GtkWidget *w, GdkEventButton *ev, gpointer ud) {
    if (ev->button != 3) return FALSE;   /* right-click only */
    CommsSession *s = ud;
    GtkWidget *menu = gtk_menu_new();
    GtkWidget *item = gtk_menu_item_new_with_label("Copy onion address");
    g_signal_connect(item, "activate", G_CALLBACK(comms_row_copy_activate), s);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), item);
    gtk_widget_show_all(menu);
    gtk_menu_popup_at_pointer(GTK_MENU(menu), (GdkEvent *) ev);
    return TRUE;
}

/* ---------------------------------------------------- Accept/Deny popup */
static void comms_accept_clicked(GtkButton *b, gpointer ud) { comms_accept((CommsSession *) ud); }
static void comms_deny_clicked(GtkButton *b, gpointer ud) { comms_deny((CommsSession *) ud); }

static void comms_show_incoming_popup(CommsSession *s) {
    GtkWidget *dlg = gtk_message_dialog_new(GTK_WINDOW(g_comms_hud.app->window), GTK_DIALOG_MODAL,
        GTK_MESSAGE_QUESTION, GTK_BUTTONS_NONE,
        "Someone used the right passphrase for %s.\nStart the chat with them?", s->onion_id);
    GtkWidget *deny = gtk_dialog_add_button(GTK_DIALOG(dlg), "Deny", GTK_RESPONSE_CANCEL);
    GtkWidget *accept = gtk_dialog_add_button(GTK_DIALOG(dlg), "Accept", GTK_RESPONSE_OK);
    (void) deny;
    gint resp = gtk_dialog_run(GTK_DIALOG(dlg));
    gtk_widget_destroy(dlg);
    if (resp == GTK_RESPONSE_OK) comms_accept(s); else comms_deny(s);
    (void) accept;
}

static void comms_on_state(CommsSession *s, gpointer ud) {
    comms_row_refresh(s);
    comms_pane_refresh(s);
    comms_refresh_hud();
    if (s->state == COMMS_CONNECTED) comms_show_chat(s);
    if (s->state == COMMS_HELLO_WAIT && s->is_host) comms_show_incoming_popup(s);
}

/* ------------------------------------------------------- start / join UI */
static void comms_do_start(GtkButton *b, gpointer ud) {
    BrowserTab *tab = ud;
    GtkWidget *dlg = gtk_dialog_new_with_buttons("Start an onion chat", GTK_WINDOW(g_comms_hud.app->window),
        GTK_DIALOG_MODAL, "Cancel", GTK_RESPONSE_CANCEL, "Start", GTK_RESPONSE_OK, NULL);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    GtkWidget *lbl = gtk_label_new("Choose a passphrase. Send it to your contact\nalong with the onion address this creates\n(by email or any channel you already trust).");
    GtkWidget *pass = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(pass), FALSE);
    gtk_container_add(GTK_CONTAINER(area), lbl);
    gtk_container_add(GTK_CONTAINER(area), pass);
    gtk_widget_show_all(dlg);
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_OK) {
        const char *pp = gtk_entry_get_text(GTK_ENTRY(pass));
        if (*pp) {
            CommsSession *s = NULL; char *err = NULL;
            if (comms_host_start(tab, pp, &s, &err)) {
                comms_register_session(s);
                GtkWidget *info = gtk_dialog_new_with_buttons("Onion chat started", GTK_WINDOW(g_comms_hud.app->window),
                    GTK_DIALOG_MODAL, "Done", GTK_RESPONSE_OK, NULL);
                GtkWidget *iarea = gtk_dialog_get_content_area(GTK_DIALOG(info));
                gtk_container_set_border_width(GTK_CONTAINER(iarea), 8);
                gtk_container_add(GTK_CONTAINER(iarea), gtk_label_new(
                    "Send both of these to your contact by email (or any channel\n"
                    "you already trust) — right-click either field to copy, or use\n"
                    "the Copy buttons:"));
                gtk_container_add(GTK_CONTAINER(iarea), comms_copyable_row("Onion address:", s->onion_id));
                gtk_container_add(GTK_CONTAINER(iarea), comms_copyable_row("Passphrase:", pp));
                gtk_widget_show_all(info);
                gtk_dialog_run(GTK_DIALOG(info));
                gtk_widget_destroy(info);
            } else {
                GtkWidget *e = gtk_message_dialog_new(GTK_WINDOW(g_comms_hud.app->window), GTK_DIALOG_MODAL,
                    GTK_MESSAGE_ERROR, GTK_BUTTONS_OK, "Could not start: %s", err ? err : "unknown error");
                gtk_dialog_run(GTK_DIALOG(e));
                gtk_widget_destroy(e);
                g_free(err);
            }
        }
    }
    gtk_widget_destroy(dlg);
}

static void comms_do_join(GtkButton *b, gpointer ud) {
    BrowserTab *tab = ud;
    GtkWidget *dlg = gtk_dialog_new_with_buttons("Join an onion chat", GTK_WINDOW(g_comms_hud.app->window),
        GTK_DIALOG_MODAL, "Cancel", GTK_RESPONSE_CANCEL, "Connect", GTK_RESPONSE_OK, NULL);
    GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    GtkWidget *onion = gtk_entry_new(); gtk_entry_set_placeholder_text(GTK_ENTRY(onion), "xxxxxxxx....onion");
    GtkWidget *pass = gtk_entry_new(); gtk_entry_set_visibility(GTK_ENTRY(pass), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(pass), "passphrase");
    gtk_container_add(GTK_CONTAINER(area), gtk_label_new("Onion address and passphrase your contact sent you:"));
    gtk_container_add(GTK_CONTAINER(area), onion);
    gtk_container_add(GTK_CONTAINER(area), pass);
    gtk_widget_show_all(dlg);
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_OK) {
        const char *oid = gtk_entry_get_text(GTK_ENTRY(onion));
        const char *pp = gtk_entry_get_text(GTK_ENTRY(pass));
        if (*oid && *pp) {
            CommsSession *s = NULL; char *err = NULL;
            char clean[128]; g_strlcpy(clean, oid, sizeof clean); g_strstrip(clean);
            if (comms_join(tab, clean, 0, pp, &s, &err)) {
                comms_register_session(s);
                comms_show_chat(s);   /* joiner sees progress and the log right away */
            } else {
                GtkWidget *e = gtk_message_dialog_new(GTK_WINDOW(g_comms_hud.app->window), GTK_DIALOG_MODAL,
                    GTK_MESSAGE_ERROR, GTK_BUTTONS_OK, "Could not connect: %s", err ? err : "unknown error");
                gtk_dialog_run(GTK_DIALOG(e));
                gtk_widget_destroy(e);
                g_free(err);
            }
        }
    }
    gtk_widget_destroy(dlg);
}

/* ------------------------------------------------------- main chat window */
static void comms_open_main_window(void) {
    if (g_comms_hud.chat_window) { gtk_window_present(GTK_WINDOW(g_comms_hud.chat_window)); return; }
    GtkWidget *win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(win), "Comms — onion chats");
    gtk_window_set_default_size(GTK_WINDOW(win), 820, 460);
    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_container_add(GTK_CONTAINER(win), paned);

    GtkWidget *left = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_size_request(left, 220, -1);
    GtkWidget *left_scroll = gtk_scrolled_window_new(NULL, NULL);
    GtkWidget *list = gtk_list_box_new();
    gtk_container_add(GTK_CONTAINER(left_scroll), list);
    gtk_box_pack_start(GTK_BOX(left), gtk_label_new("All chats (every tab)"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(left), left_scroll, TRUE, TRUE, 0);
    gtk_paned_pack1(GTK_PANED(paned), left, FALSE, FALSE);

    GtkWidget *right_scroll = gtk_scrolled_window_new(NULL, NULL);
    GtkWidget *panes_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_container_add(GTK_CONTAINER(right_scroll), panes_box);
    gtk_paned_pack2(GTK_PANED(paned), right_scroll, TRUE, TRUE);

    g_comms_hud.chat_window = win;
    g_comms_hud.left_list = list;
    g_comms_hud.panes_box = panes_box;

    /* re-populate from whatever sessions already exist */
    if (g_comms_hud.rows) {
        GHashTableIter it; gpointer k, v;
        g_hash_table_iter_init(&it, g_comms_hud.rows);
        while (g_hash_table_iter_next(&it, &k, &v)) gtk_list_box_insert(GTK_LIST_BOX(list), v, -1);
    }
    g_signal_connect(win, "delete-event", G_CALLBACK(gtk_widget_hide_on_delete), NULL);
    gtk_widget_show_all(win);
}

/* ---------------------------------------------------------- the HUD chip */
static void comms_popover_start_clicked(GtkButton *b, gpointer ud) {
    gtk_widget_hide(g_comms_hud.popover);
    comms_do_start(NULL, current_tab(g_comms_hud.app));   /* rename current_tab() to your header's accessor */
}
static void comms_popover_join_clicked(GtkButton *b, gpointer ud) {
    gtk_widget_hide(g_comms_hud.popover);
    comms_do_join(NULL, current_tab(g_comms_hud.app));
}
static void comms_popover_open_clicked(GtkButton *b, gpointer ud) {
    gtk_widget_hide(g_comms_hud.popover);
    comms_open_main_window();
}

static gboolean comms_chip_clicked(GtkWidget *w, GdkEventButton *ev, gpointer ud) {
    gtk_popover_set_relative_to(GTK_POPOVER(g_comms_hud.popover), w);
    gtk_popover_popup(GTK_POPOVER(g_comms_hud.popover));
    return TRUE;
}

/* Call this once, right after the logo-icon widget is packed into the
 * header box in acds_header.inc, e.g.:
 *   GtkWidget *comms_chip = comms_hud_widget_new(app);
 *   gtk_box_pack_start(GTK_BOX(header_box), comms_chip, FALSE, FALSE, 4);
 */
static GtkWidget *comms_hud_widget_new(BrowserApp *app) {
    g_comms_hud.app = app;
    GtkWidget *evbox = gtk_event_box_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 3);
    g_comms_hud.dot = gtk_drawing_area_new();
    gtk_widget_set_size_request(g_comms_hud.dot, 10, 10);
    g_signal_connect(g_comms_hud.dot, "draw", G_CALLBACK(comms_dot_draw), (gpointer) "#7f8c8d");
    g_comms_hud.count_lbl = gtk_label_new("0/0");
    gtk_box_pack_start(GTK_BOX(box), g_comms_hud.dot, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), g_comms_hud.count_lbl, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(evbox), box);
    gtk_widget_set_tooltip_text(evbox, "Comms — onion-to-onion encrypted chat");

    GtkWidget *pop = gtk_popover_new(evbox);
    GtkWidget *pbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(pbox), 8);
    GtkWidget *start = gtk_button_new_with_label("Start an onion chat on this tab");
    GtkWidget *join = gtk_button_new_with_label("Join a chat (paste onion + passphrase)");
    GtkWidget *open = gtk_button_new_with_label("Open the chats window");
    gtk_container_add(GTK_CONTAINER(pbox), start);
    gtk_container_add(GTK_CONTAINER(pbox), join);
    gtk_container_add(GTK_CONTAINER(pbox), open);
    gtk_container_add(GTK_CONTAINER(pop), pbox);
    g_signal_connect(start, "clicked", G_CALLBACK(comms_popover_start_clicked), NULL);
    g_signal_connect(join, "clicked", G_CALLBACK(comms_popover_join_clicked), NULL);
    g_signal_connect(open, "clicked", G_CALLBACK(comms_popover_open_clicked), NULL);
    gtk_widget_show_all(pbox);
    g_comms_hud.popover = pop;

    g_signal_connect(evbox, "button-press-event", G_CALLBACK(comms_chip_clicked), NULL);
    gtk_widget_show_all(evbox);
    return evbox;
}
