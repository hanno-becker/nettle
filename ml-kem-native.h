/* ml-kem-native.h

   Nettle adapters for the mlkem-native implementation of FIPS 203.

   Copyright (C) 2024 Red Hat, Inc.
   Copyright (C) 2026 Niels Möller

   This file is part of GNU Nettle.

   GNU Nettle is free software: you can redistribute it and/or
   modify it under the terms of either:

     * the GNU Lesser General Public License as published by the Free
       Software Foundation; either version 3 of the License, or (at your
       option) any later version.

   or

     * the GNU General Public License as published by the Free
       Software Foundation; either version 2 of the License, or (at your
       option) any later version.

   or both in parallel, as here.

   GNU Nettle is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received copies of the GNU General Public License and
   the GNU Lesser General Public License along with this program.  If
   not, see http://www.gnu.org/licenses/.
*/

#if HAVE_CONFIG_H
# include "config.h"
#endif

#include "ml-kem.h"

#define MLK_CONFIG_FILE "mlkem-native/nettle-config.h"
#include "mlkem-native/mlkem_native.h"

#define NETTLE_MLKEM_NAME_(prefix, level, name) prefix ## level ## _ ## name
#define NETTLE_MLKEM_NAME(prefix, level, name) \
  NETTLE_MLKEM_NAME_(prefix, level, name)
#define NETTLE_MLKEM_PUBLIC(name) \
  NETTLE_MLKEM_NAME(ml_kem_, MLK_CONFIG_PARAMETER_SET, name)
#define NETTLE_MLKEM_PRIVATE(name) \
  NETTLE_MLKEM_NAME(MLK_CONFIG_NAMESPACE_PREFIX, MLK_CONFIG_PARAMETER_SET, name)
#define NETTLE_MLKEM_SIZE(name) \
  NETTLE_MLKEM_NAME(ML_KEM_, MLK_CONFIG_PARAMETER_SET, name)
#define NETTLE_MLKEM_ALLOC(name) \
  NETTLE_MLKEM_NAME(MLK_TOTAL_ALLOC_, MLK_CONFIG_PARAMETER_SET, name)

#if NETTLE_MLKEM_SIZE(PUBLIC_KEY_SIZE) != MLKEM_PUBLICKEYBYTES(MLK_CONFIG_PARAMETER_SET) \
  || NETTLE_MLKEM_SIZE(PRIVATE_KEY_SIZE) != MLKEM_SECRETKEYBYTES(MLK_CONFIG_PARAMETER_SET) \
  || NETTLE_MLKEM_SIZE(CIPHERTEXT_SIZE) != MLKEM_CIPHERTEXTBYTES(MLK_CONFIG_PARAMETER_SET) \
  || ML_KEM_SESSION_KEY_SIZE != MLKEM_BYTES \
  || ML_KEM_SEED_SIZE != 2 * MLKEM_SYMBYTES
# error Size mismatch between Nettle and mlkem-native
#endif

/* Save the sizes before the generated compilation unit clears its macros.
   MLK_TOTAL_ALLOC includes padding for each individual allocation. */
enum
{
  ml_kem_align = MLK_DEFAULT_ALIGN,
  ml_kem_keypair_size = NETTLE_MLKEM_ALLOC(KEYPAIR),
  ml_kem_encap_size = NETTLE_MLKEM_ALLOC(ENCAPS),
  ml_kem_decap_size = NETTLE_MLKEM_ALLOC(DECAPS)
};

#include "mlkem-native/mlkem_native.c"

static size_t
ml_kem_workspace_itch (size_t size)
{
  /* Allow for aligning the caller's starting address and round up to
     the units of uint16_t used by the public itch functions. */
  return (size + ml_kem_align - 1 + sizeof (uint16_t) - 1) / sizeof (uint16_t);
}

static struct nettle_mlkem_workspace
ml_kem_workspace_init (void *scratch, size_t size)
{
  struct nettle_mlkem_workspace workspace = { NULL, 0 };

  if (scratch)
    {
      size_t offset = (0 - (uintptr_t) scratch) & (ml_kem_align - 1);
      workspace.next = (uint8_t *) scratch + offset;
      workspace.remaining = size;
    }
  return workspace;
}

size_t
NETTLE_MLKEM_PUBLIC(generate_keypair_itch) (void)
{
  return ml_kem_workspace_itch (ml_kem_keypair_size);
}

int
NETTLE_MLKEM_PUBLIC(generate_keypair) (uint8_t *pub, uint8_t *key,
				     const uint8_t *seed, void *scratch)
{
  struct nettle_mlkem_workspace workspace
    = ml_kem_workspace_init (scratch, ml_kem_keypair_size);

  if (NETTLE_MLKEM_PRIVATE(keypair_derand) (pub, key, seed, &workspace) == 0)
    return 1;

  mlk_zeroize (pub, NETTLE_MLKEM_SIZE(PUBLIC_KEY_SIZE));
  mlk_zeroize (key, NETTLE_MLKEM_SIZE(PRIVATE_KEY_SIZE));
  return 0;
}

size_t
NETTLE_MLKEM_PUBLIC(encap_itch) (void)
{
  return ml_kem_workspace_itch (ml_kem_encap_size);
}

int
NETTLE_MLKEM_PUBLIC(encap) (const uint8_t *pub,
			   uint8_t *secret, uint8_t *ciphertext,
			   void *random_ctx, nettle_random_func *random,
			   void *scratch)
{
  struct nettle_mlkem_workspace workspace
    = ml_kem_workspace_init (scratch, ml_kem_encap_size);
  uint8_t coins[ML_KEM_SESSION_KEY_SIZE];
  int result;

  random (random_ctx, sizeof (coins), coins);
  result = NETTLE_MLKEM_PRIVATE(enc_derand) (ciphertext, secret, pub, coins,
					    &workspace);
  mlk_zeroize (coins, sizeof (coins));
  if (result == 0)
    return 1;

  mlk_zeroize (secret, ML_KEM_SESSION_KEY_SIZE);
  mlk_zeroize (ciphertext, NETTLE_MLKEM_SIZE(CIPHERTEXT_SIZE));
  return 0;
}

size_t
NETTLE_MLKEM_PUBLIC(decap_itch) (void)
{
  return ml_kem_workspace_itch (ml_kem_decap_size);
}

int
NETTLE_MLKEM_PUBLIC(decap) (const uint8_t *key, uint8_t *secret,
			   const uint8_t *ciphertext, void *scratch)
{
  struct nettle_mlkem_workspace workspace
    = ml_kem_workspace_init (scratch, ml_kem_decap_size);

  if (NETTLE_MLKEM_PRIVATE(dec) (secret, ciphertext, key, &workspace) == 0)
    return 1;

  mlk_zeroize (secret, ML_KEM_SESSION_KEY_SIZE);
  return 0;
}
