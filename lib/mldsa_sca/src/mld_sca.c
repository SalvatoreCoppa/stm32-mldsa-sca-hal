/**
 * @file    mld_sca.c
 * @brief   Implementation of 1st-order arithmetic masking and shuffling for ML-DSA.
 *
 * Author: Salvatore Coppa (salvatorecoppa2002@gmail.com)
 */

#include "mld_sca.h"
#include "packing.h"
#include "polyvec_lazy.h"

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O0")
#endif

#if defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)

#include "randombytes.h"
#include "reduce.h"
#include <stdint.h>

/**
 * @brief  Samples a uniform random coefficient in [0, MLDSA_Q - 1] via
 *         23-bit rejection sampling.
 */
static int mld_sca_sample_mod_q(int32_t *out)
{
  uint8_t buf[3];
  uint32_t val;

  do
  {
    if (mld_randombytes(buf, sizeof(buf)) != 0)
    {
      return MLD_ERR_RNG_FAIL;
    }
    val = ((uint32_t)buf[0]) |
          ((uint32_t)buf[1] << 8) |
          (((uint32_t)buf[2] & 0x7FU) << 16); /* 23-bit mask */
  } while (val >= (uint32_t)MLDSA_Q);

  *out = (int32_t)val;
  return 0;
}

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
/**
 * @brief  Generates a random permutation of {0, ..., MLDSA_N - 1} using
 *         the Fisher-Yates shuffle algorithm.
 */
static int mld_sca_gen_perm(uint8_t perm[MLDSA_N])
{
  uint8_t rnd[MLDSA_N];
  unsigned int i;

  if (mld_randombytes(rnd, MLDSA_N) != 0)
  {
    return MLD_ERR_RNG_FAIL;
  }

  for (i = 0; i < MLDSA_N; i++)
  {
    perm[i] = (uint8_t)i;
  }

  for (i = MLDSA_N - 1; i > 0; i--)
  {
    unsigned int j = (unsigned int)rnd[i] % (i + 1U);
    uint8_t tmp = perm[i];
    perm[i] = perm[j];
    perm[j] = tmp;
  }

  mld_zeroize(rnd, sizeof(rnd));
  return 0;
}
#endif /* MLD_SCA_SHUFFLING > 0 */

/**
 * @brief  Splits s_hat into two arithmetic shares (s0 + s1 = s_hat mod q)
 *         using batch DRBG sampling, performs pointwise Montgomery
 *         multiplication with cp on each share, and applies invNTT
 *         independently to both shares.
 */
static int mld_sca_masked_mul_invntt(mld_poly *r0, mld_poly *r1,
                                     const mld_poly *s_hat, const mld_poly *cp)
{
  mld_poly s0, s1;
  uint8_t rnd_buf[MLDSA_N * 3];
  unsigned int k;
  int ret = 0;

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  uint8_t perm[MLDSA_N];
  ret = mld_sca_gen_perm(perm);
  if (ret != 0)
  {
    return ret;
  }
#endif

  /* Single batch DRBG call for all 256 coefficients (768 bytes) */
  if (mld_randombytes(rnd_buf, sizeof(rnd_buf)) != 0)
  {
    ret = MLD_ERR_RNG_FAIL;
    goto cleanup;
  }

  /* 1. Arithmetic splitting: s0[idx] = reduce32(s_hat[idx] - m), s1[idx] = m */
  for (k = 0; k < MLDSA_N; k++)
  {
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
    unsigned int idx = perm[k];
#else
    unsigned int idx = k;
#endif
    uint32_t val = ((uint32_t)rnd_buf[3U * k]) |
                   ((uint32_t)rnd_buf[3U * k + 1U] << 8) |
                   (((uint32_t)rnd_buf[3U * k + 2U] & 0x7FU) << 16);
    int32_t mask;

    if (val < (uint32_t)MLDSA_Q)
    {
      mask = (int32_t)val;
    }
    else
    {
      /* Rare rejection (~0.098%): fallback to single-coefficient sampling */
      ret = mld_sca_sample_mod_q(&mask);
      if (ret != 0)
      {
        goto cleanup;
      }
    }

    s1.coeffs[idx] = mask;
    s0.coeffs[idx] = mld_reduce32(s_hat->coeffs[idx] - mask);
  }

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  /* Fresh permutation for the pointwise multiplication stage */
  ret = mld_sca_gen_perm(perm);
  if (ret != 0)
  {
    goto cleanup;
  }
#endif

  /* 2. Pointwise Montgomery multiplication on independent shares */
  for (k = 0; k < MLDSA_N; k++)
  {
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
    unsigned int idx = perm[k];
#else
    unsigned int idx = k;
#endif
    r0->coeffs[idx] = mld_montgomery_reduce((int64_t)s0.coeffs[idx] * cp->coeffs[idx]);
    r1->coeffs[idx] = mld_montgomery_reduce((int64_t)s1.coeffs[idx] * cp->coeffs[idx]);
  }

  /* 3. Linear inverse NTT applied separately to each share */
  mld_poly_invntt_tomont(r0);
  mld_poly_invntt_tomont(r1);

cleanup:
  mld_zeroize(rnd_buf, sizeof(rnd_buf));
  mld_zeroize(&s0, sizeof(s0));
  mld_zeroize(&s1, sizeof(s1));
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  mld_zeroize(perm, sizeof(perm));
#endif
  return ret;
}

int mld_sca_poly_mul_invntt_add(mld_poly *out, const mld_poly *s_hat,
                                const mld_poly *cp, const mld_poly *addend)
{
  mld_poly r0, r1;
  int ret;

  ret = mld_sca_masked_mul_invntt(&r0, &r1, s_hat, cp);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* Add y to share 0 first so that c*s1 is never recombined in clear */
  mld_poly_add(&r0, addend);
  mld_poly_reduce(&r0);
  mld_poly_add(&r0, &r1);
  mld_poly_reduce(&r0);

  *out = r0;

cleanup:
  mld_zeroize(&r0, sizeof(r0));
  mld_zeroize(&r1, sizeof(r1));
  return ret;
}

int mld_sca_poly_mul_invntt_sub(mld_poly *acc, const mld_poly *s_hat,
                                const mld_poly *cp)
{
  mld_poly r0, r1;
  int ret;

  ret = mld_sca_masked_mul_invntt(&r0, &r1, s_hat, cp);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* Subtract share 0 and share 1 sequentially from w0[k] without recombining c*s2 */
  mld_poly_sub(acc, &r0);
  mld_poly_reduce(acc);
  mld_poly_sub(acc, &r1);
  mld_poly_reduce(acc);

cleanup:
  mld_zeroize(&r0, sizeof(r0));
  mld_zeroize(&r1, sizeof(r1));
  return ret;
}

/* ========================================================================== */
/* Level 2 Implementation: Pre-masking, Share Refreshing & Masked Primitives  */
/* ========================================================================== */

/**
 * @brief  Splits a single polynomial s_hat into two additive shares mod q
 *         using batch DRBG sampling.
 */
static int mld_sca_poly_split(mld_poly *s0, mld_poly *s1, const mld_poly *s_hat)
{
  uint8_t rnd_buf[MLDSA_N * 3];
  unsigned int k;
  int ret = 0;

  if (mld_randombytes(rnd_buf, sizeof(rnd_buf)) != 0)
  {
    ret = MLD_ERR_RNG_FAIL;
    goto cleanup;
  }

  for (k = 0; k < MLDSA_N; k++)
  {
    uint32_t val = ((uint32_t)rnd_buf[3U * k]) |
                   ((uint32_t)rnd_buf[3U * k + 1U] << 8) |
                   (((uint32_t)rnd_buf[3U * k + 2U] & 0x7FU) << 16);
    int32_t mask;

    if (val < (uint32_t)MLDSA_Q)
    {
      mask = (int32_t)val;
    }
    else
    {
      ret = mld_sca_sample_mod_q(&mask);
      if (ret != 0)
      {
        goto cleanup;
      }
    }

    s1->coeffs[k] = mask;
    s0->coeffs[k] = mld_reduce32(s_hat->coeffs[k] - mask);
  }

cleanup:
  mld_zeroize(rnd_buf, sizeof(rnd_buf));
  return ret;
}

/**
 * @brief  Refreshes additive shares (s0, s1) of a single polynomial in place
 *         using batch DRBG sampling and optional Fisher-Yates shuffling.
 */
static int mld_sca_poly_refresh(mld_poly *s0, mld_poly *s1)
{
  uint8_t rnd_buf[MLDSA_N * 3];
  unsigned int k;
  int ret = 0;

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  uint8_t perm[MLDSA_N];
  ret = mld_sca_gen_perm(perm);
  if (ret != 0)
  {
    return ret;
  }
#endif

  if (mld_randombytes(rnd_buf, sizeof(rnd_buf)) != 0)
  {
    ret = MLD_ERR_RNG_FAIL;
    goto cleanup;
  }

  for (k = 0; k < MLDSA_N; k++)
  {
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
    unsigned int idx = perm[k];
#else
    unsigned int idx = k;
#endif
    uint32_t val = ((uint32_t)rnd_buf[3U * k]) |
                   ((uint32_t)rnd_buf[3U * k + 1U] << 8) |
                   (((uint32_t)rnd_buf[3U * k + 2U] & 0x7FU) << 16);
    int32_t r;

    if (val < (uint32_t)MLDSA_Q)
    {
      r = (int32_t)val;
    }
    else
    {
      ret = mld_sca_sample_mod_q(&r);
      if (ret != 0)
      {
        goto cleanup;
      }
    }

    s0->coeffs[idx] = mld_reduce32(s0->coeffs[idx] + r);
    s1->coeffs[idx] = mld_reduce32(s1->coeffs[idx] - r);
  }

cleanup:
  mld_zeroize(rnd_buf, sizeof(rnd_buf));
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  mld_zeroize(perm, sizeof(perm));
#endif
  return ret;
}

int mld_sca_sk_mask(mld_sca_masked_sk_t *msk,
                    const uint8_t sk[MLDSA_CRYPTO_SECRETKEYBYTES])
{
  mld_sk_s1hat s1hat;
  mld_sk_s2hat s2hat;
  mld_sk_t0hat t0hat;
  mld_poly tmp;
  unsigned int i;
  int ret = 0;

  mld_unpack_sk(msk->rho, msk->tr, msk->key, &t0hat, &s1hat, &s2hat, sk);

  for (i = 0; i < MLDSA_K; i++)
  {
    mld_sk_t0hat_get_poly(&msk->t0hat.vec[i], &t0hat, i);
  }

  for (i = 0; i < MLDSA_L; i++)
  {
    mld_sk_s1hat_get_poly(&tmp, &s1hat, i);
    ret = mld_sca_poly_split(&msk->s1hat_0.vec[i], &msk->s1hat_1.vec[i], &tmp);
    if (ret != 0)
    {
      goto cleanup;
    }
  }

  for (i = 0; i < MLDSA_K; i++)
  {
    mld_sk_s2hat_get_poly(&tmp, &s2hat, i);
    ret = mld_sca_poly_split(&msk->s2hat_0.vec[i], &msk->s2hat_1.vec[i], &tmp);
    if (ret != 0)
    {
      goto cleanup;
    }
  }

cleanup:
  mld_zeroize(&tmp, sizeof(tmp));
  mld_zeroize(&s1hat, sizeof(s1hat));
  mld_zeroize(&s2hat, sizeof(s2hat));
  mld_zeroize(&t0hat, sizeof(t0hat));
  if (ret != 0)
  {
    mld_sca_sk_zeroize(msk);
  }
  return ret;
}

int mld_sca_sk_refresh(mld_sca_masked_sk_t *msk)
{
  unsigned int i;
  int ret;

  for (i = 0; i < MLDSA_L; i++)
  {
    ret = mld_sca_poly_refresh(&msk->s1hat_0.vec[i], &msk->s1hat_1.vec[i]);
    if (ret != 0)
    {
      return ret;
    }
  }

  for (i = 0; i < MLDSA_K; i++)
  {
    ret = mld_sca_poly_refresh(&msk->s2hat_0.vec[i], &msk->s2hat_1.vec[i]);
    if (ret != 0)
    {
      return ret;
    }
  }

  return 0;
}

void mld_sca_sk_zeroize(mld_sca_masked_sk_t *msk)
{
  mld_zeroize(msk, sizeof(*msk));
}

/**
 * @brief  Performs pointwise Montgomery multiplication with cp and inverse NTT
 *         directly on pre-masked shares (s0, s1) with optional shuffling.
 */
static int mld_sca_masked_mul_invntt_from_shares(mld_poly *r0, mld_poly *r1,
                                                 const mld_poly *s0,
                                                 const mld_poly *s1,
                                                 const mld_poly *cp)
{
  unsigned int k;
  int ret = 0;

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  uint8_t perm[MLDSA_N];
  ret = mld_sca_gen_perm(perm);
  if (ret != 0)
  {
    return ret;
  }
#endif

  /* 1. Pointwise Montgomery multiplication on pre-masked shares */
  for (k = 0; k < MLDSA_N; k++)
  {
#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
    unsigned int idx = perm[k];
#else
    unsigned int idx = k;
#endif
    r0->coeffs[idx] = mld_montgomery_reduce((int64_t)s0->coeffs[idx] * cp->coeffs[idx]);
    r1->coeffs[idx] = mld_montgomery_reduce((int64_t)s1->coeffs[idx] * cp->coeffs[idx]);
  }

  /* 2. Linear inverse NTT applied independently to each share */
  mld_poly_invntt_tomont(r0);
  mld_poly_invntt_tomont(r1);

#if defined(MLD_SCA_SHUFFLING) && (MLD_SCA_SHUFFLING > 0)
  mld_zeroize(perm, sizeof(perm));
#endif
  return ret;
}

int mld_sca_poly_mul_invntt_add_masked(mld_poly *out, const mld_poly *s0,
                                       const mld_poly *s1, const mld_poly *cp,
                                       const mld_poly *addend)
{
  mld_poly r0, r1;
  int ret;

  ret = mld_sca_masked_mul_invntt_from_shares(&r0, &r1, s0, s1, cp);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* Add y to share 0 first so that c*s1 is never recombined in clear */
  mld_poly_add(&r0, addend);
  mld_poly_reduce(&r0);
  mld_poly_add(&r0, &r1);
  mld_poly_reduce(&r0);

  *out = r0;

cleanup:
  mld_zeroize(&r0, sizeof(r0));
  mld_zeroize(&r1, sizeof(r1));
  return ret;
}

int mld_sca_poly_mul_invntt_sub_masked(mld_poly *acc, const mld_poly *s0,
                                       const mld_poly *s1, const mld_poly *cp)
{
  mld_poly r0, r1;
  int ret;

  ret = mld_sca_masked_mul_invntt_from_shares(&r0, &r1, s0, s1, cp);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* Subtract share 0 and share 1 sequentially from w0[k] without recombining c*s2 */
  mld_poly_sub(acc, &r0);
  mld_poly_reduce(acc);
  mld_poly_sub(acc, &r1);
  mld_poly_reduce(acc);

cleanup:
  mld_zeroize(&r0, sizeof(r0));
  mld_zeroize(&r1, sizeof(r1));
  return ret;
}
#endif /* MLD_SCA_MASKING_ORDER > 0 */
