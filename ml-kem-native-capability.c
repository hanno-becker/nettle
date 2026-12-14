/* ml-kem-native-capability.c

   CPU capability checks for the mlkem-native backends.

   This file is part of GNU Nettle.

   GNU Nettle is free software: you can redistribute it and/or
   modify it under the terms of either the GNU Lesser General Public
   License as published by the Free Software Foundation, either
   version 3 of the License, or (at your option) any later version, or
   the GNU General Public License as published by the Free Software
   Foundation, either version 2 of the License, or (at your option)
   any later version.
*/

#if HAVE_CONFIG_H
# include "config.h"
#endif

#include "mlkem-native/src/sys.h"

#if defined(NETTLE_MLKEM_NATIVE_AARCH64) && defined(__linux__)
# include <sys/auxv.h>
/* Linux arm64 hardware capability bit for Advanced SIMD. */
# define MLKEM_HWCAP_ASIMD (1UL << 1)
#endif

int _nettle_mlkem_native_check_capability (mlk_sys_cap cap);

int
_nettle_mlkem_native_check_capability (mlk_sys_cap cap)
{
#if defined(NETTLE_MLKEM_NATIVE_X86_64)
  /* The compiler's CPU detection checks OS support for the YMM state.
     The rejection sampler also uses the BMI2 pext instruction. */
  return (cap == MLK_SYS_CAP_X86_64_AVX2
          && __builtin_cpu_supports ("avx2")
          && __builtin_cpu_supports ("bmi2"));
#elif defined(NETTLE_MLKEM_NATIVE_AARCH64)
  if (cap != MLK_SYS_CAP_AARCH64_NEON)
    return 0;
# if defined(__linux__)
  return (getauxval (AT_HWCAP) & MLKEM_HWCAP_ASIMD) != 0;
# else
  /* The Darwin arm64 ABI requires Advanced SIMD. */
  return 1;
# endif
#else
  return 0;
#endif
}
