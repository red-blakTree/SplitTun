#include <openconnect.h>
#include <stdarg.h>
#include <stdio.h>

/* Implemented in Rust; formats the variadic progress callback and forwards it. */
extern void splitun_oc_log(void *privdata, int level, const char *message);

void splitun_oc_progress(void *privdata, int level, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    splitun_oc_log(privdata, level, buf);
}
