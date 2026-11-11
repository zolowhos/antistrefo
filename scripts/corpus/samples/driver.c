// driver.c - a WDK DriverEntry. The build is skipped when ntddk.h is absent.
// Module: corpus (C11).
// Owns: DriverEntry and the unload pointer it stores.
// Depends: the WDK headers. The runner does not install them.
#include <ntddk.h>

DRIVER_UNLOAD unload;

void unload(PDRIVER_OBJECT driver) {
    (void)driver;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry) {
    (void)registry;
    driver->DriverUnload = unload;
    return STATUS_SUCCESS;
}
