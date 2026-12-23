#include <gtk/gtk.h>

typedef enum {
    ACDS_THEME_MOSSY_GREEN = 0,
    ACDS_THEME_NIGHT_GREEN,
    ACDS_THEME_MILITARY_RED,
    ACDS_THEME_NIGHT_RED,
    ACDS_THEME_NIGHT_MAGENTA,
    ACDS_THEME_NIGHT_AMBER,
    ACDS_THEME_SUN_ORANGE,
    ACDS_THEME_FUCHSIA,
    ACDS_THEME_NVG_GREEN,
    ACDS_THEME_NVG_WHITE,
    ACDS_THEME_COUNT
} AcdsThemeId;

typedef struct {
    const char *name;
    const char *base_bg;      /* window, stack, box, notebook body */
    const char *panel_bg;     /* headerbar, notebook header, sidebar, troughs */
    const char *view_bg;      /* textview, treeview, entry, inactive tabs */
    const char *hover_bg;     /* hover highlights */
    const char *accent;       /* active tabs, checked buttons, sliders, selection */
    const char *accent_hover; /* active/hover slider & button border */
    const char *border;       /* standard structural border */
    const char *border_dark;  /* high-contrast slider & checked button border */
    const char *text_fg;      /* primary text */
    const char *text_sub;     /* subtitle / secondary text */
    const char *text_disabled;/* disabled text */
    const char *text_on_acc;  /* text on active accent controls */
    const char *paned_bg;     /* offset sage/tactical paned separator */
    const char *glow;         /* progressbar max glow */
} AcdsThemePalette;

static const AcdsThemePalette g_acds_palettes[ACDS_THEME_COUNT] = {
    [ACDS_THEME_MOSSY_GREEN] = {
        .name = "Mossy Green",
        .base_bg = "#d8f3dc", .panel_bg = "#b7e4c7", .view_bg = "#c7f9cc",
        .hover_bg = "#95d5b2", .accent = "#52b788", .accent_hover = "#40916c",
        .border = "#74c69d", .border_dark = "#2d6a4f",
        .text_fg = "#1b4332", .text_sub = "#2d6a4f", .text_disabled = "#74c69d",
        .text_on_acc = "#ffffff", .paned_bg = "#5ea882", .glow = "#4ade80"
    },
    [ACDS_THEME_NIGHT_GREEN] = {
        .name = "Night Ops Green",
        .base_bg = "#0b1911", .panel_bg = "#12291c", .view_bg = "#0f2217",
        .hover_bg = "#1b4332", .accent = "#2d8a4e", .accent_hover = "#38b000",
        .border = "#24553a", .border_dark = "#52b788",
        .text_fg = "#b7e4c7", .text_sub = "#74c69d", .text_disabled = "#3b6e52",
        .text_on_acc = "#ffffff", .paned_bg = "#1f4d34", .glow = "#4ade80"
    },
    [ACDS_THEME_MILITARY_RED] = {
        .name = "Military Red",
        .base_bg = "#fae0e4", .panel_bg = "#f7cad0", .view_bg = "#ffccd5",
        .hover_bg = "#ffb3c1", .accent = "#c9184a", .accent_hover = "#a4133c",
        .border = "#ff758f", .border_dark = "#800f2f",
        .text_fg = "#590d22", .text_sub = "#800f2f", .text_disabled = "#ff8fa3",
        .text_on_acc = "#ffffff", .paned_bg = "#b53358", .glow = "#ff4d6d"
    },
    [ACDS_THEME_NIGHT_RED] = {
        .name = "Night Military Red",
        .base_bg = "#16070a", .panel_bg = "#260c11", .view_bg = "#1d090d",
        .hover_bg = "#47131d", .accent = "#a4133c", .accent_hover = "#d90429",
        .border = "#591824", .border_dark = "#ff4d6d",
        .text_fg = "#ffb3c1", .text_sub = "#ff758f", .text_disabled = "#6e2532",
        .text_on_acc = "#ffffff", .paned_bg = "#4a1520", .glow = "#ff4d6d"
    },
    [ACDS_THEME_NIGHT_MAGENTA] = {
        .name = "Night Magenta",
        .base_bg = "#17081a", .panel_bg = "#280e2e", .view_bg = "#1f0b24",
        .hover_bg = "#461752", .accent = "#b5179e", .accent_hover = "#f72585",
        .border = "#5c1d6b", .border_dark = "#f72585",
        .text_fg = "#f3c4fb", .text_sub = "#e0aaff", .text_disabled = "#6b2d7a",
        .text_on_acc = "#ffffff", .paned_bg = "#4f195c", .glow = "#f72585"
    },
    [ACDS_THEME_NIGHT_AMBER] = {
        .name = "Night Amber Ops",
        .base_bg = "#171107", .panel_bg = "#261c0b", .view_bg = "#1f1609",
        .hover_bg = "#453212", .accent = "#c97a16", .accent_hover = "#f59e0b",
        .border = "#5c4216", .border_dark = "#fbbf24",
        .text_fg = "#fde68a", .text_sub = "#fcd34d", .text_disabled = "#73531d",
        .text_on_acc = "#000000", .paned_bg = "#4d3712", .glow = "#fbbf24"
    },
    [ACDS_THEME_SUN_ORANGE] = {
        .name = "Radiant Sun",
        .base_bg = "#fff3e0",
        .panel_bg = "#ffd8a8",
        .view_bg = "#ffe8c2",
        .hover_bg = "#ffc078",
        .accent = "#e8590c",
        .accent_hover = "#d9480f",
        .border = "#ffa94d",
        .border_dark = "#a63c06",
        .text_fg = "#4a1e03",
        .text_sub = "#8a3b0b",
        .text_disabled = "#d99a62",
        .text_on_acc = "#ffffff",
        .paned_bg = "#f08c3a",
        .glow = "#ffb703"
    },
    [ACDS_THEME_FUCHSIA] = {
        .name = "Fuchsia Bloom",
        .base_bg = "#fff0f8",
        .panel_bg = "#fcd0ea",
        .view_bg = "#ffe3f3",
        .hover_bg = "#f8a8d8",
        .accent = "#c2187a",
        .accent_hover = "#a01263",
        .border = "#ee7fc0",
        .border_dark = "#7a0c4c",
        .text_fg = "#4a0630",
        .text_sub = "#8c1259",
        .text_disabled = "#cf7fae",
        .text_on_acc = "#ffffff",
        .paned_bg = "#d6479b",
        .glow = "#ff2fa8"
    },
    [ACDS_THEME_NVG_GREEN] = {
        .name = "Spec Ops NVG Green",
        .base_bg = "#020803",
        .panel_bg = "#07170a",
        .view_bg = "#041006",
        .hover_bg = "#0f2e14",
        .accent = "#1f7a2e",
        .accent_hover = "#39ff14",
        .border = "#164a20",
        .border_dark = "#39ff14",
        .text_fg = "#7dff6b",
        .text_sub = "#4fcf45",
        .text_disabled = "#245c2a",
        .text_on_acc = "#eaffe6",
        .paned_bg = "#103b18",
        .glow = "#39ff14"
    },
    [ACDS_THEME_NVG_WHITE] = {
        .name = "Spec Ops White Phosphor",
        .base_bg = "#05090b",
        .panel_bg = "#0e171b",
        .view_bg = "#091013",
        .hover_bg = "#1c2e35",
        .accent = "#4f7f8c",
        .accent_hover = "#a8e6f0",
        .border = "#2b454e",
        .border_dark = "#9fd8e3",
        .text_fg = "#dcf4f7",
        .text_sub = "#a3c9d1",
        .text_disabled = "#4a646b",
        .text_on_acc = "#031013",
        .paned_bg = "#22373e",
        .glow = "#c9fbff"
    }
};

static GtkCssProvider *g_acds_theme_provider = NULL;
static AcdsThemeId     g_current_theme_id    = ACDS_THEME_MOSSY_GREEN;

const char *acds_get_theme_name(AcdsThemeId id) {
    if (id < 0 || id >= ACDS_THEME_COUNT) id = ACDS_THEME_MOSSY_GREEN;
    return g_acds_palettes[id].name;
}

AcdsThemeId acds_get_current_theme(void) {
    return g_current_theme_id;
}

void acds_apply_theme(AcdsThemeId id) {
    if (id < 0 || id >= ACDS_THEME_COUNT) id = ACDS_THEME_MOSSY_GREEN;
    g_current_theme_id = id;
    const AcdsThemePalette *p = &g_acds_palettes[id];

    GdkDisplay *display = gdk_display_get_default();
    GdkScreen *screen = gdk_display_get_default_screen(display);

    if (!g_acds_theme_provider) {
        g_acds_theme_provider = gtk_css_provider_new();
        gtk_style_context_add_provider_for_screen(
            screen,
            GTK_STYLE_PROVIDER(g_acds_theme_provider),
            GTK_STYLE_PROVIDER_PRIORITY_USER
        );
    }

    gchar *css = g_strdup_printf(
        /* 1. Global background panels, boxes, and file lists */
        "window, list, stack, box {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "label {\n"
        "  color: %s;\n"
        "}\n"

        /* 2. ListBox Row Entries */
        "row {\n"
        "  background-color: transparent;\n"
        "  background-image: none;\n"
        "  padding: 8px 12px;\n"
        "  color: %s;\n"
        "  border-radius: 6px;\n"
        "  margin: 2px 5px;\n"
        "}\n"
        "row:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "row:selected {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        ".sidebar {\n"
        "  background-color: %s;\n"
        "  border-right: 1px solid %s;\n"
        "}\n"

        /* 3. Text Areas & Packet Log Views */
        "textview, textview text {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "textview text selection {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"

        /* 3b. TreeViews / Packet Flow Tables */
        "treeview.view {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border-color: %s;\n"
        "}\n"
        "treeview.view:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "treeview.view:selected {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "treeview.view header button {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  font-weight: bold;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 0px;\n"
        "  padding: 5px 8px;\n"
        "}\n"
        "treeview.view header button:hover {\n"
        "  background-color: %s;\n"
        "}\n"

        /* 4. Notebook Widgets and Tab Headers */
        "notebook {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "}\n"
        "notebook header {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  padding: 4px;\n"
        "  border-bottom: 1px solid %s;\n"
        "}\n"
        "notebook tab {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px 6px 0 0;\n"
        "  padding: 6px 12px;\n"
        "  margin: 0 2px;\n"
        "}\n"
        "notebook tab:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "notebook tab:checked {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  border-bottom-color: %s;\n"
        "  font-weight: bold;\n"
        "}\n"
        "notebook tab:checked label {\n"
        "  color: %s;\n"
        "}\n"

        /* 5. Buttons, Toggle Buttons, ComboBoxes & SpinButtons */
        "button, togglebutton, combobox button, spinbutton button {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 5px;\n"
        "  padding: 5px 10px;\n"
        "  box-shadow: none;\n"
        "  text-shadow: none;\n"
        "  font-weight: 500;\n"
        "}\n"
        "button label, togglebutton label, combobox button label {\n"
        "  color: inherit;\n"
        "}\n"
        "button:hover, togglebutton:hover, combobox button:hover, spinbutton button:hover {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border-color: %s;\n"
        "}\n"
        "button:active, button:checked, togglebutton:active, togglebutton:checked {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border-color: %s;\n"
        "  font-weight: bold;\n"
        "}\n"
        "button:disabled, togglebutton:disabled {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  color: %s;\n"
        "  border-color: %s;\n"
        "}\n"

        /* 5b. Checkbuttons & Radio Buttons */
        "checkbutton check, radiobutton radio {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  border: 1px solid %s;\n"
        "  color: %s;\n"
        "}\n"
        "checkbutton check:checked, radiobutton radio:checked {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"

        /* 6. Headerbars */
        "headerbar {\n"
        "  background-color: %s;\n"
        "  background-image: none;\n"
        "  border-bottom: 1px solid %s;\n"
        "  padding: 6px;\n"
        "}\n"
        "headerbar title, headerbar .title {\n"
        "  color: %s;\n"
        "  font-weight: bold;\n"
        "}\n"
        "headerbar subtitle, headerbar .subtitle {\n"
        "  color: %s;\n"
        "}\n"

/* 7. Text Entries & SpinButtons */
"dialog entry, entry, spinbutton {\n"
"  background-color: %s;\n"
"  background-image: none;\n"
"  color: %s;\n"
"  border: 1px solid %s;\n"
"  border-radius: 4px;\n"
"  padding: 4px 8px;\n"
"}\n"
"entry:focus {\n"
"  background-color: %s;\n"
"  border-color: %s;\n"
"}\n"
/* 8. Frames, Scrollers & 6px Crisscross Paned Sliders */
"dialog, scrolledwindow, viewport {\n"
"  background-color: %s;\n"
"}\n"
"frame > border {\n"
"  border: 1px solid %s;\n"
"  border-radius: 6px;\n"
"  background-color: %s;\n"
"}\n"
"frame > label {\n"
"  color: %s;\n"
"  font-weight: bold;\n"
"  padding: 0 6px;\n"
"}\n"
"paned.horizontal > separator {\n"
"  min-width: 6px;\n"
"  background-color: %s;\n"
"  background-image: repeating-linear-gradient(\n"
"    45deg,\n"
"    rgba(0, 0, 0, 0.28) 0px,\n"
"    rgba(0, 0, 0, 0.28) 2px,\n"
"    transparent 2px,\n"
"    transparent 5px\n"
"  ),\n"
"  repeating-linear-gradient(\n"
"    -45deg,\n"
"    rgba(255, 255, 255, 0.22) 0px,\n"
"    rgba(255, 255, 255, 0.22) 2px,\n"
"    transparent 2px,\n"
"    transparent 5px\n"
"  );\n"
"  border-left: 1px solid %s;\n"
"  border-right: 1px solid %s;\n"
"}\n"
"paned.vertical > separator {\n"
"  min-height: 6px;\n"
"  background-color: %s;\n"
"  background-image: repeating-linear-gradient(\n"
"    45deg,\n"
"    rgba(0, 0, 0, 0.28) 0px,\n"
"    rgba(0, 0, 0, 0.28) 2px,\n"
"    transparent 2px,\n"
"    transparent 5px\n"
"  ),\n"
"  repeating-linear-gradient(\n"
"    -45deg,\n"
"    rgba(255, 255, 255, 0.22) 0px,\n"
"    rgba(255, 255, 255, 0.22) 2px,\n"
"    transparent 2px,\n"
"    transparent 5px\n"
"  );\n"
"  border-top: 1px solid %s;\n"
"  border-bottom: 1px solid %s;\n"
"}\n"
"paned > separator:hover, paned > separator:active {\n"
"  background-color: %s;\n"
"}\n"
/* 8b. Sleek Rounded Scrollbars (10px trough, 8px pill slider) */
"scrollbar {\n"
"  background-color: %s;\n"
"  background-image: none;\n"
"  border: 1px solid %s;\n"
"  border-radius: 8px;\n"
"}\n"
"scrollbar.vertical trough {\n"
"  min-width: 10px;\n"
"  background-color: %s;\n"
"  border-radius: 8px;\n"
"}\n"
"scrollbar.horizontal trough {\n"
"  min-height: 10px;\n"
"  background-color: %s;\n"
"  border-radius: 8px;\n"
"}\n"
"scrollbar.vertical slider {\n"
"  background-color: %s;\n"
"  background-image: none;\n"
"  border: 1px solid %s;\n"
"  border-radius: 8px;\n"
"  min-width: 8px;\n"
"  min-height: 28px;\n"
"  margin: 1px;\n"
"}\n"
"scrollbar.horizontal slider {\n"
"  background-color: %s;\n"
"  background-image: none;\n"
"  border: 1px solid %s;\n"
"  border-radius: 8px;\n"
"  min-width: 28px;\n"
"  min-height: 8px;\n"
"  margin: 1px;\n"
"}\n"
"scrollbar slider:hover, scrollbar slider:active {\n"
"  background-color: %s;\n"
"}\n"
/* 9. Menus, Popovers & Progressbars */
"menu, popover {\n"
"  background-color: %s;\n"
"  padding: 4px;\n"
"  border: 1px solid %s;\n"
"}\n"
"menu separator {\n"
"  background-color: %s;\n"
"  margin: 4px 0;\n"
"}\n"
"menu menuitem:nth-child(odd) {\n"
"  background-color: %s;\n"
"  color: %s;\n"
"}\n"
"menu menuitem:nth-child(even) {\n"
"  background-color: %s;\n"
"  color: %s;\n"
"}\n"
"menu menuitem:hover {\n"
"  background-color: %s;\n"
"  color: %s;\n"
"}\n"
"progressbar trough {\n"
"  background-color: %s;\n"
"  border: 1px solid %s;\n"
"  border-radius: 4px;\n"
"}\n"
"progressbar progress {\n"
"  background-color: %s;\n"
"  border-radius: 3px;\n"
"}\n"
"progressbar:checked progress, progressbar progress:hover {\n"
"  background-color: %s;\n"
"  box-shadow: 0 0 12px %s, 0 0 4px %s;\n"
"}\n",
 p->base_bg, p->text_fg, p->text_fg,
 p->text_fg, p->panel_bg, p->accent, p->text_on_acc, p->panel_bg, p->border,
 p->view_bg, p->text_fg, p->accent, p->text_on_acc,
 p->view_bg, p->text_fg, p->border, p->panel_bg, p->accent, p->text_on_acc,
p->panel_bg, p->text_fg, p->border, p->hover_bg,
 p->base_bg, p->border, p->panel_bg, p->border, p->view_bg, p->text_fg, p->border,
p->panel_bg, p->accent, p->text_on_acc, p->accent, p->text_on_acc,
 p->panel_bg, p->text_fg, p->accent, p->hover_bg, p->text_fg, p->accent_hover,
p->accent, p->text_on_acc, p->border_dark, p->base_bg, p->text_disabled, p->panel_bg,
 p->view_bg, p->accent, p->text_fg, p->accent, p->text_on_acc,
p->panel_bg, p->border, p->text_fg, p->text_sub,
 p->view_bg, p->text_fg, p->border, p->base_bg, p->accent_hover,
 p->base_bg, p->border, p->base_bg, p->text_fg,
p->paned_bg, p->border_dark, p->border_dark,
p->paned_bg, p->border_dark, p->border_dark, p->accent_hover,
p->view_bg, p->border, p->view_bg, p->view_bg,
p->accent, p->accent_hover, p->accent, p->accent_hover, p->accent_hover,
 p->base_bg, p->border, p->border, p->view_bg, p->text_fg, p->panel_bg, p->text_fg,
p->accent, p->text_on_acc, p->panel_bg, p->border, p->accent,
p->glow, p->glow, p->accent_hover
);
/* 10. Toolbars and the launcher strip */
gchar *bar_css = g_strdup_printf(
"toolbar, .primary-toolbar {\n"
"  background-color: %s;\n"
"  background-image: none;\n"
"  color: %s;\n"
"  border-color: %s;\n"
"}\n"
".primary-toolbar box {\n"
"  background-color: transparent;\n"
"}\n"
"toolbar button {\n"
"  background-color: transparent;\n"
"  background-image: none;\n"
"  color: %s;\n"
"  border-color: transparent;\n"
"  box-shadow: none;\n"
"}\n"
"toolbar button:hover {\n"
"  background-color: %s;\n"
"  border-color: %s;\n"
"}\n"
"toolbar button:active {\n"
"  background-color: %s;\n"
"  color: %s;\n"
"}\n",
p->panel_bg, p->text_fg, p->border,
p->text_fg,
p->hover_bg, p->accent_hover,
p->accent, p->text_on_acc);

gchar *all_css = g_strconcat(css, bar_css, NULL);
gtk_css_provider_load_from_data(g_acds_theme_provider, all_css, -1, NULL);
g_free(all_css);
g_free(bar_css);
g_free(css);
}
void init_global_grassy_green_theme(void) {
acds_apply_theme(ACDS_THEME_MOSSY_GREEN);
}
