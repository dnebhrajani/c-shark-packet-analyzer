#ifndef CSHARK_COMMON_H
#define CSHARK_COMMON_H

/* Minimal portability typedefs to avoid macOS <pcap.h> u_int / u_char / u_short issues. */
#include <stdint.h>

#ifndef u_int
typedef unsigned int u_int;
#endif
#ifndef u_short
typedef unsigned short u_short;
#endif
#ifndef u_char
typedef unsigned char u_char;
#endif

#endif /* CSHARK_COMMON_H */
