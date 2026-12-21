// TypeVault: chip-bound encrypted vault -> pick an entry -> types it over USB HID.
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/elements.h>
#include "vault.h"

#define COLS 4
#define ROWS 3 // visible at once

typedef struct {
    ViewDispatcher* vd;
    View* grid;
    TvVault vault;
} TvApp;

typedef struct {
    const TvVault* vault;
    const char* msg; // shown instead of the selected name until the next key
    int sel;
} TvGrid;

static int tv_type(const TvEntry* e) { // returns keys sent, -1 if no USB host
    int sent = 0;
    FuriHalUsbInterface* prev = furi_hal_usb_get_config();
    furi_hal_usb_unlock();
    furi_hal_usb_set_config(&usb_hid, NULL);

    for(int i = 0; i < 100 && !furi_hal_hid_is_connected(); i++) furi_delay_ms(100);

    if(furi_hal_hid_is_connected()) {
        furi_delay_ms(500); // host may not be listening right after enumeration
        for(const char* p = e->secret; *p; p++) {
            uint16_t code;
            if(!tv_keymap(e->layout, *p, &code)) continue; // validated by the PC tool at add time
            if(furi_hal_hid_kb_press(code)) sent++;
            furi_delay_ms(15);
            furi_hal_hid_kb_release_all();
            furi_delay_ms(15);
        }
        furi_hal_hid_kb_press(HID_KEYBOARD_RETURN);
        furi_delay_ms(15);
        furi_hal_hid_kb_release_all();
    } else {
        sent = -1;
    }

    furi_hal_usb_set_config(prev, NULL);
    return sent;
}

static void tv_draw(Canvas* canvas, void* model) {
    const TvGrid* g = model;
    const TvVault* v = g->vault;
    canvas_set_font(canvas, FontSecondary);
    // Full name on top: tells apart entries whose first 4 letters match.
    canvas_draw_str(canvas, 1, 9, g->msg ? g->msg : v->n ? v->e[g->sel].name : "TypeVault");

    int rows = (v->n + COLS - 1) / COLS;
    int row = g->sel / COLS;
    int top = row < ROWS ? 0 : row - ROWS + 1;
    for(int i = top * COLS; i < v->n && i < (top + ROWS) * COLS; i++) {
        int x = (i % COLS) * 31;
        int y = 13 + (i / COLS - top) * 17;
        char id[5] = {0};
        for(int c = 0; c < 4 && v->e[i].name[c]; c++) {
            id[c] = v->e[i].name[c];
            if(id[c] >= 'a' && id[c] <= 'z') id[c] -= 'a' - 'A'; // toupper is not exported to apps
        }
        if(i == g->sel) {
            canvas_draw_rbox(canvas, x, y, 30, 16, 3);
            canvas_set_color(canvas, ColorWhite);
        } else {
            canvas_draw_rframe(canvas, x, y, 30, 16, 3);
        }
        canvas_draw_str_aligned(canvas, x + 15, y + 8, AlignCenter, AlignCenter, id);
        canvas_set_color(canvas, ColorBlack);
    }
    if(rows > ROWS) elements_scrollbar_pos(canvas, 128, 13, 51, row, rows);
}

static int tv_move(int sel, int n, InputKey key) {
    if(key == InputKeyLeft) return (sel + n - 1) % n;
    if(key == InputKeyRight) return (sel + 1) % n;
    if(key == InputKeyUp) return sel >= COLS ? sel - COLS : sel;
    // Down: a short last row is still reachable from any column
    if(sel / COLS < (n - 1) / COLS) return MIN(sel + COLS, n - 1);
    return sel;
}

static void tv_show(TvApp* app, const char* msg) {
    with_view_model(app->grid, TvGrid * g, { g->msg = msg; }, true);
}

static bool tv_input(InputEvent* ev, void* ctx) {
    TvApp* app = ctx;
    if(ev->key == InputKeyBack || app->vault.n == 0) return false;

    if(ev->key == InputKeyOk) {
        if(ev->type != InputTypeShort) return false;
        int sel = 0;
        with_view_model(app->grid, TvGrid * g, { sel = g->sel; }, false);
        int n = tv_type(&app->vault.e[sel]);
        static char msg[32];
        snprintf(msg, sizeof(msg), n < 0 ? "Sin host USB" : "Enviadas %d teclas", n);
        tv_show(app, msg);
        return true;
    }
    if(ev->type != InputTypeShort && ev->type != InputTypeRepeat) return false;
    with_view_model(
        app->grid,
        TvGrid * g,
        {
            g->sel = tv_move(g->sel, app->vault.n, ev->key);
            g->msg = NULL;
        },
        true);
    return true;
}

// No PIN: the vault key comes only from this Flipper's chip key (empty PIN is passed to the KDF).
static void tv_load(TvApp* app) {
    TvResult r = tv_vault_open(&app->vault, "");
    const char* note = NULL;

    if(r == TvBadPin || r == TvIoError) {
        tv_show(app, "Boveda danada"); // also: vault made with an old PIN, re-import
        return;
    }
    if(tv_import_exists()) {
        TvResult ri = tv_vault_import(&app->vault, "");
        note = (ri == TvOk)        ? "Importado OK" :
               (ri == TvBadPin)    ? "Import: datos danados" :
               (ri == TvErrRead)   ? "Import: no se lee" :
               (ri == TvErrParse)  ? "Import: datos mal" :
               (ri == TvErrCrypto) ? "Import: clave chip" :
               (ri == TvErrWrite)  ? "Import: no escribe" :
                                     "Import fallo";
    } else if(r == TvNoVault) {
        note = "Sin boveda: importa";
    }
    tv_show(app, note);
}

static uint32_t tv_exit(void* ctx) {
    UNUSED(ctx);
    return VIEW_NONE;
}

int32_t typevault_app(void* p) {
    UNUSED(p);
    TvApp* app = calloc(1, sizeof(TvApp));
    app->vd = view_dispatcher_alloc();
    app->grid = view_alloc();
    view_allocate_model(app->grid, ViewModelTypeLocking, sizeof(TvGrid));
    with_view_model(app->grid, TvGrid * g, { g->vault = &app->vault; }, false);
    view_set_context(app->grid, app);
    view_set_draw_callback(app->grid, tv_draw);
    view_set_input_callback(app->grid, tv_input);
    view_set_previous_callback(app->grid, tv_exit);
    view_dispatcher_add_view(app->vd, 0, app->grid);
    Gui* gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->vd, gui, ViewDispatcherTypeFullscreen);
    tv_load(app);
    view_dispatcher_switch_to_view(app->vd, 0);
    view_dispatcher_run(app->vd);

    view_dispatcher_remove_view(app->vd, 0);
    view_free(app->grid);
    view_dispatcher_free(app->vd);
    furi_record_close(RECORD_GUI);
    memset(app, 0, sizeof(*app));
    free(app);
    return 0;
}
