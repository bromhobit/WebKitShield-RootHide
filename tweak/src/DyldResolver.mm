#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "pac_helpers.h"
#include "shield_core.h"

typedef struct {
    const uint8_t *text_base;
    size_t         text_size;
    intptr_t       slide;
} ShieldTextSection;

#ifdef __cplusplus
static thread_local bool tls_in_dyld_add_image_callback = false;
#else
static _Thread_local bool tls_in_dyld_add_image_callback = false;
#endif

static bool path_has_suffix(const char *path, const char *suffix) {
    if (path == NULL || suffix == NULL) {
        return false;
    }
    const size_t path_len   = strlen(path);
    const size_t suffix_len = strlen(suffix);
    if (suffix_len == 0 || path_len < suffix_len) {
        return false;
    }
    return strcmp(path + (path_len - suffix_len), suffix) == 0;
}

void shield_dyld_set_in_callback(bool in_callback) {
    tls_in_dyld_add_image_callback = in_callback;
}

// O(1) image suffix check via dladdr(mh, &info) — safe inside
// _dyld_register_func_for_add_image without looping _dyld_image_count() or calling dlopen.
bool shield_mach_header_matches_suffix(const struct mach_header *mh, const char *suffix) {
    if (mh == NULL || suffix == NULL || suffix[0] == '\0') {
        return false;
    }
    Dl_info info = {};
    if (dladdr((const void *)mh, &info) == 0 || info.dli_fname == NULL) {
        return false;
    }
    return path_has_suffix(info.dli_fname, suffix);
}

bool shield_is_image_loaded(const char *image_suffix) {
    if (image_suffix == NULL || image_suffix[0] == '\0') {
        return false;
    }
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (path_has_suffix(_dyld_get_image_name(i), image_suffix)) {
            return true;
        }
    }
    return false;
}

bool shield_find_image_text_section(const char *image_suffix, ShieldTextSection *out) {
    if (image_suffix == NULL || out == NULL) {
        return false;
    }
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!path_has_suffix(name, image_suffix)) {
            continue;
        }

        const struct mach_header_64 *hdr =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (hdr == NULL || hdr->magic != MH_MAGIC_64) {
            continue;
        }

        unsigned long sect_size = 0;
        uint8_t *sect_data = getsectiondata(hdr, "__TEXT", "__text", &sect_size);
        if (sect_data == NULL || sect_size == 0) {
            continue;
        }

        out->text_base = sect_data;
        out->text_size = (size_t)sect_size;
        out->slide     = _dyld_get_image_vmaddr_slide(i);
        return true;
    }
    return false;
}

void *shield_resolve_exported_symbol_default(const char *symbol_name) {
    if (symbol_name == NULL) {
        return NULL;
    }
    return dlsym(RTLD_DEFAULT, symbol_name);
}

void *shield_resolve_exported_symbol(const char *image_suffix, const char *symbol_name) {
    if (symbol_name == NULL) {
        return NULL;
    }

    // Fast path: search global namespace first without touching _dyld_image_count() or dlopen.
    void *sym = dlsym(RTLD_DEFAULT, symbol_name);
    if (sym != NULL) {
        return sym;
    }

    // Never invoke dlopen (even with RTLD_NOLOAD) inside _dyld_register_func_for_add_image
    // callbacks to avoid dyld loader lock re-entrancy or O(N^2) startup storms.
    if (image_suffix == NULL || tls_in_dyld_add_image_callback) {
        return NULL;
    }

    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!path_has_suffix(name, image_suffix)) {
            continue;
        }
        void *handle = dlopen(name, RTLD_NOLOAD | RTLD_LAZY);
        if (handle != NULL) {
            sym = dlsym(handle, symbol_name);
            dlclose(handle);
            if (sym != NULL) {
                return sym;
            }
        }
        break;
    }
    return NULL;
}
