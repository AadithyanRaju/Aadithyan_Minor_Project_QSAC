/* Host-test stand-in: each randombit read returns one bit from getrandom(). */
#ifndef HOST_SHIM_ROSC_H
#define HOST_SHIM_ROSC_H
#include <stdint.h>
typedef struct { uint32_t randombit; } host_shim_rosc_t;
host_shim_rosc_t *host_shim_rosc(void);
#define rosc_hw (host_shim_rosc())
#endif
