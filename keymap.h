#pragma once
#include <furi_hal_usb_hid.h>
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    TvLayoutUS,
    TvLayoutES, // Spanish ISO as on Windows/Linux (AltGr combos differ on macOS)
} TvLayout;

#define S KEY_MOD_LEFT_SHIFT
#define A KEY_MOD_RIGHT_ALT

// Maps a printable ASCII char to a HID keycode (+modifiers) for the layout.
// Returns false when the char cannot be typed reliably (dead keys: ^ and ` on ES).
static inline bool tv_keymap(TvLayout l, char c, uint16_t* out) {
    if(c >= 'a' && c <= 'z') { *out = HID_KEYBOARD_A + (c - 'a'); return true; }
    if(c >= 'A' && c <= 'Z') { *out = (HID_KEYBOARD_A + (c - 'A')) | S; return true; }
    if(c >= '1' && c <= '9') { *out = HID_KEYBOARD_1 + (c - '1'); return true; }
    if(c == '0') { *out = HID_KEYBOARD_0; return true; }
    if(c == ' ') { *out = HID_KEYBOARD_SPACEBAR; return true; }

    // Keys shared by both layouts
    if(c == ',') { *out = HID_KEYBOARD_COMMA; return true; }
    if(c == '.') { *out = HID_KEYBOARD_DOT; return true; }

    if(l == TvLayoutUS) {
        switch(c) {
        case '!': *out = HID_KEYBOARD_1 | S; return true;
        case '@': *out = HID_KEYBOARD_2 | S; return true;
        case '#': *out = HID_KEYBOARD_3 | S; return true;
        case '$': *out = HID_KEYBOARD_4 | S; return true;
        case '%': *out = HID_KEYBOARD_5 | S; return true;
        case '^': *out = HID_KEYBOARD_6 | S; return true;
        case '&': *out = HID_KEYBOARD_7 | S; return true;
        case '*': *out = HID_KEYBOARD_8 | S; return true;
        case '(': *out = HID_KEYBOARD_9 | S; return true;
        case ')': *out = HID_KEYBOARD_0 | S; return true;
        case '-': *out = HID_KEYBOARD_MINUS; return true;
        case '_': *out = HID_KEYBOARD_MINUS | S; return true;
        case '=': *out = HID_KEYBOARD_EQUAL_SIGN; return true;
        case '+': *out = HID_KEYBOARD_EQUAL_SIGN | S; return true;
        case '[': *out = HID_KEYBOARD_OPEN_BRACKET; return true;
        case '{': *out = HID_KEYBOARD_OPEN_BRACKET | S; return true;
        case ']': *out = HID_KEYBOARD_CLOSE_BRACKET; return true;
        case '}': *out = HID_KEYBOARD_CLOSE_BRACKET | S; return true;
        case '\\': *out = HID_KEYBOARD_BACKSLASH; return true;
        case '|': *out = HID_KEYBOARD_BACKSLASH | S; return true;
        case ';': *out = HID_KEYBOARD_SEMICOLON; return true;
        case ':': *out = HID_KEYBOARD_SEMICOLON | S; return true;
        case '\'': *out = HID_KEYBOARD_APOSTROPHE; return true;
        case '"': *out = HID_KEYBOARD_APOSTROPHE | S; return true;
        case '`': *out = HID_KEYBOARD_GRAVE_ACCENT; return true;
        case '~': *out = HID_KEYBOARD_GRAVE_ACCENT | S; return true;
        case '/': *out = HID_KEYBOARD_SLASH; return true;
        case '?': *out = HID_KEYBOARD_SLASH | S; return true;
        case '<': *out = HID_KEYBOARD_COMMA | S; return true;
        case '>': *out = HID_KEYBOARD_DOT | S; return true;
        }
        return false;
    }

    switch(c) {
    case '!': *out = HID_KEYBOARD_1 | S; return true;
    case '"': *out = HID_KEYBOARD_2 | S; return true;
    case '#': *out = HID_KEYBOARD_3 | A; return true;
    case '$': *out = HID_KEYBOARD_4 | S; return true;
    case '%': *out = HID_KEYBOARD_5 | S; return true;
    case '&': *out = HID_KEYBOARD_6 | S; return true;
    case '/': *out = HID_KEYBOARD_7 | S; return true;
    case '(': *out = HID_KEYBOARD_8 | S; return true;
    case ')': *out = HID_KEYBOARD_9 | S; return true;
    case '=': *out = HID_KEYBOARD_0 | S; return true;
    case '@': *out = HID_KEYBOARD_2 | A; return true;
    case '|': *out = HID_KEYBOARD_1 | A; return true;
    case '~': *out = HID_KEYBOARD_4 | A; return true;
    case '\'': *out = HID_KEYBOARD_MINUS; return true;
    case '?': *out = HID_KEYBOARD_MINUS | S; return true;
    case '-': *out = HID_KEYBOARD_SLASH; return true;
    case '_': *out = HID_KEYBOARD_SLASH | S; return true;
    case ';': *out = HID_KEYBOARD_COMMA | S; return true;
    case ':': *out = HID_KEYBOARD_DOT | S; return true;
    case '+': *out = HID_KEYBOARD_CLOSE_BRACKET; return true;
    case '*': *out = HID_KEYBOARD_CLOSE_BRACKET | S; return true;
    case '[': *out = HID_KEYBOARD_OPEN_BRACKET | A; return true;
    case ']': *out = HID_KEYBOARD_CLOSE_BRACKET | A; return true;
    case '{': *out = HID_KEYBOARD_APOSTROPHE | A; return true;
    case '}': *out = HID_KEYBOARD_BACKSLASH | A; return true;
    case '\\': *out = HID_KEYBOARD_GRAVE_ACCENT | A; return true;
    case '<': *out = HID_KEYBOARD_NONUS_BACKSLASH; return true;
    case '>': *out = HID_KEYBOARD_NONUS_BACKSLASH | S; return true;
    }
    return false; // '^' and '`' are dead keys on ES
}

#undef S
#undef A
