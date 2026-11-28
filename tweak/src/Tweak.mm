#import <Foundation/Foundation.h>
#include <TargetConditionals.h>
#include <dispatch/dispatch.h>
#include <os/log.h>
#include <stdint.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include "shield_core.h"

extern void shield_install_angle_mitigations(void);
extern void shield_install_jsc_mitigations(void);

os_log_t shield_log(void) {
    static os_log_t logger = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        logger = os_log_create("com.shield.webkit", "roothide");
    });
    return logger;
}

template <size_t Capacity>
static size_t read_system_identifier(const char *key, char (&value)[Capacity]) {
    size_t length = Capacity;
    if (sysctlbyname(key, value, &length, NULL, 0) != 0 ||
        length <= 1 || length > Capacity || value[length - 1] != '\0') {
        value[0] = '\0';
        return 0;
    }
    return length - 1;
}

__attribute__((constructor))
static void webkit_shield_ctor(void) {
    @autoreleasepool {
        NSProcessInfo *process = [NSProcessInfo processInfo];
        NSString *procName = [process processName];
        const char *cName = procName ? [procName UTF8String] : "";

        // Rust core strictly whitelists only WebKit XPC services.
        // If RootHide or another injector ever loads us into Telegram or a banking app,
        // we immediately bail out without installing any hooks or touching any files.
        const uint32_t role = shield_init_for_process(cName);
        if (role == SHIELD_PROC_UNKNOWN || role == SHIELD_PROC_NETWORKING) {
            return;
        }

#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
        const NSOperatingSystemVersion version = [process operatingSystemVersion];
        char build[32] = {};
        const size_t build_len = read_system_identifier("kern.osversion", build);
        if (!shield_is_supported_system(version.majorVersion,
                                        version.minorVersion,
                                        version.patchVersion,
                                        (const uint8_t *)build,
                                        build_len)) {
            os_log(shield_log(),
                   "Startup skipped (target mismatch): os=%ld.%ld.%ld build=%{public}s",
                   (long)version.majorVersion, (long)version.minorVersion, (long)version.patchVersion,
                   build);
            return;
        }
#endif

        // Keep SHIELD_TELEMETRY retained and exported across -Wl,-dead_strip for live inspection.
        (void)shield_telemetry_ptr();

        os_log(shield_log(),
               "Loaded in %{public}s (pid=%d, role=%u) — Dopamine 3 RootHide WebKitShield v0.3.1",
               cName, getpid(), role);

        if (role == SHIELD_PROC_GPU || role == SHIELD_PROC_WEBCONTENT) {
            // CVE-2025-14174 (ANGLE Metal backend): 2D + 3D + RobustANGLE upload guards (ES 3.x scoped).
            shield_install_angle_mitigations();
        }

        if (role == SHIELD_PROC_WEBCONTENT) {
            // CVE-2025-43529 (pre-permanentlyFreeze FTL guard) & CVE-2025-31277 (YarrPattern global-atom guard).
            shield_install_jsc_mitigations();
        }

        const uint32_t mask = shield_active_patches_mask();
        os_log(shield_log(),
               "Init complete for %{public}s (pid=%d, role=%u): active_patch_mask=0x%x "
               "(SHIELD_PATCH_CVE_2025_14174_ANGLE=%d, "
               "SHIELD_PATCH_CVE_2025_43529_FTL_GUARD=%d, "
               "SHIELD_PATCH_CVE_2025_43529_JSC_DSC=%d, "
               "SHIELD_PATCH_CVE_2025_31277_WEBKIT=%d)",
               cName,
               getpid(),
               role,
               mask,
               (mask & SHIELD_PATCH_CVE_2025_14174_ANGLE) != 0,
               (mask & SHIELD_PATCH_CVE_2025_43529_FTL_GUARD) != 0,
               (mask & SHIELD_PATCH_CVE_2025_43529_JSC_DSC) != 0,
               (mask & SHIELD_PATCH_CVE_2025_31277_WEBKIT) != 0);
    }
}
