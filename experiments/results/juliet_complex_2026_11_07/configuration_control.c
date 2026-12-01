/* Tool-configuration control only; not a benchmark view or model input. */
#include <limits.h>
#include <stdio.h>

void macro_limit_control(void)
{
    long long x = LLONG_MAX;
    printf("%lld\n", x * 2);
}

void literal_limit_control(void)
{
    long long x = 9223372036854775807LL;
    printf("%lld\n", x * 2);
}
