#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "keymap.h"

#define TV_MAX 32
#define TV_NAME 24
#define TV_SECRET 64

typedef struct {
    char name[TV_NAME];
    char secret[TV_SECRET];
    TvLayout layout;
} TvEntry;

typedef struct {
    TvEntry e[TV_MAX];
    int n;
    uint8_t salt[16];
    bool has_salt;
} TvVault;

typedef enum {
    TvOk,
    TvNoVault, // no vault file yet
    TvBadPin, // wrong PIN or corrupted/tampered file
    TvIoError,
    TvErrRead, // import file missing/too big/bad header
    TvErrParse, // decrypted records malformed or vault full
    TvErrCrypto, // chip key unavailable
    TvErrWrite, // could not write vault to SD
} TvResult;

bool tv_import_exists(void);
TvResult tv_vault_open(TvVault* v, const char* pin);
// Merges /ext/apps_data/typevault/import.tvi into the vault, saves it and wipes the import file.
TvResult tv_vault_import(TvVault* v, const char* pin);
// Entries are stored, and shown, in array order.
TvResult tv_vault_save(TvVault* v, const char* pin);
void tv_vault_wipe(TvVault* v);
