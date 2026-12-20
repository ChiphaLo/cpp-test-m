/* lwIP port: glibc/POSIX types. */
#ifndef MIAOSPEED_LWIP_CC_H
#define MIAOSPEED_LWIP_CC_H

#include <endian.h>
#include <stdio.h>
#include <stdlib.h>

#define LWIP_PLATFORM_DIAG(x) do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "lwip assertion \"%s\" failed at %s:%d\n", x, __FILE__, __LINE__); abort(); } while (0)
#define LWIP_ERR_T int

#endif
