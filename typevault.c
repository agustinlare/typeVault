// TypeVault: PIN -> chip-bound encrypted vault -> pick an entry -> types it over USB HID.
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include "vault.h"

#define PIN_MIN 6
#define PIN_MAX 32

typedef enum {
    ViewList,
    ViewPin,
} TvView;

typedef struct {
    ViewDispatcher* vd;
    Submenu* menu;
    TextInput* pin_input;
    TvVault vault;
    char pin[PIN_MAX + 1];
} TvApp;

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

static void tv_select(void* ctx, uint32_t index) {
    TvApp* app = ctx;
    int n = tv_type(&app->vault.e[index]);
    static char msg[32];
    snprintf(msg, sizeof(msg), n < 0 ? "Sin host USB" : "Enviadas %d teclas", n);
    submenu_set_header(app->menu, msg);
}

static void tv_ask_pin(TvApp* app, const char* header);

static void tv_show_list(TvApp* app, const char* header) {
    submenu_reset(app->menu);
    submenu_set_header(app->menu, header);
    for(int i = 0; i < app->vault.n; i++)
        submenu_add_item(app->menu, app->vault.e[i].name, i, tv_select, app);
    view_dispatcher_switch_to_view(app->vd, ViewList);
}

static void tv_pin_done(void* ctx) {
    TvApp* app = ctx;
    TvResult r = tv_vault_open(&app->vault, app->pin);
    const char* note = "TypeVault";

    if(r == TvBadPin) {
        memset(app->pin, 0, sizeof(app->pin));
        tv_ask_pin(app, "PIN incorrecto");
        return;
    }
    if(r == TvIoError) {
        memset(app->pin, 0, sizeof(app->pin));
        tv_ask_pin(app, "Boveda danada");
        return;
    }
    if(tv_import_exists()) {
        TvResult ri = tv_vault_import(&app->vault, app->pin);
        note = (ri == TvOk)        ? "Importado OK" :
               (ri == TvBadPin)    ? "Import: PIN distinto" :
               (ri == TvErrRead)   ? "Import: no se lee" :
               (ri == TvErrParse)  ? "Import: datos mal" :
               (ri == TvErrCrypto) ? "Import: clave chip" :
               (ri == TvErrWrite)  ? "Import: no escribe" :
                                     "Import fallo";
        if(r == TvNoVault && ri != TvOk) {
            memset(app->pin, 0, sizeof(app->pin));
            tv_ask_pin(app, note);
            return;
        }
    } else if(r == TvNoVault) {
        memset(app->pin, 0, sizeof(app->pin));
        tv_ask_pin(app, "Sin boveda: importa");
        return;
    }
    memset(app->pin, 0, sizeof(app->pin));
    tv_show_list(app, note);
}

static void tv_ask_pin(TvApp* app, const char* header) {
    text_input_reset(app->pin_input);
    text_input_set_header_text(app->pin_input, header);
    text_input_set_minimum_length(app->pin_input, PIN_MIN);
    text_input_set_result_callback(
        app->pin_input, tv_pin_done, app, app->pin, sizeof(app->pin), true);
    view_dispatcher_switch_to_view(app->vd, ViewPin);
}

static uint32_t tv_exit(void* ctx) {
    UNUSED(ctx);
    return VIEW_NONE;
}

int32_t typevault_app(void* p) {
    UNUSED(p);
    TvApp* app = calloc(1, sizeof(TvApp));
    app->vd = view_dispatcher_alloc();
    app->menu = submenu_alloc();
    app->pin_input = text_input_alloc();

    view_set_previous_callback(submenu_get_view(app->menu), tv_exit);
    view_set_previous_callback(text_input_get_view(app->pin_input), tv_exit);
    view_dispatcher_add_view(app->vd, ViewList, submenu_get_view(app->menu));
    view_dispatcher_add_view(app->vd, ViewPin, text_input_get_view(app->pin_input));
    Gui* gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->vd, gui, ViewDispatcherTypeFullscreen);
    tv_ask_pin(app, "PIN (min 6)");
    view_dispatcher_run(app->vd);

    view_dispatcher_remove_view(app->vd, ViewList);
    view_dispatcher_remove_view(app->vd, ViewPin);
    submenu_free(app->menu);
    text_input_free(app->pin_input);
    view_dispatcher_free(app->vd);
    furi_record_close(RECORD_GUI);
    memset(app, 0, sizeof(*app));
    free(app);
    return 0;
}
