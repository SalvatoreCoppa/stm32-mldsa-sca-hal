/**
 * @file    mld_sca_sign.c
 * @brief   Level 2 SCA-protected ML-DSA signing using pre-masked secret keys.
 *
 * Implements FIPS 204 ML-DSA signature generation operating directly on
 * pre-masked secret vectors (s1hat, s2hat) stored as two additive shares
 * mod q, with automatic share refreshing prior to each signing operation.
 *
 * Author: Salvatore Coppa (salvatorecoppa2002@gmail.com)
 */

#include "mld_sca.h"

#if defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)

#include "packing.h"
#include "poly.h"
#include "poly_kl.h"
#include "polyvec.h"
#include "polyvec_lazy.h"
#include "randombytes.h"
#include "sign.h"
#include "symmetric.h"

#if defined(MLD_CONFIG_MAX_SIGNING_ATTEMPTS)
#define MLD_SCA_MAX_SIGNING_ATTEMPTS MLD_CONFIG_MAX_SIGNING_ATTEMPTS
#else
#define MLD_SCA_MAX_SIGNING_ATTEMPTS (MLD_MAX_KAPPA / MLDSA_L)
#endif

/**
 * @brief  Applies SHAKE256 to up to three input blocks (mirrors mld_H).
 */
static void mld_sca_H(uint8_t *out, size_t outlen, const uint8_t *in1,
                      size_t in1len, const uint8_t *in2, size_t in2len,
                      const uint8_t *in3, size_t in3len)
{
  mld_shake256ctx state;
  mld_shake256_init(&state);
  mld_shake256_absorb(&state, in1, in1len);
  if (in2len != 0)
  {
    mld_shake256_absorb(&state, in2, in2len);
  }
  if (in3len != 0)
  {
    mld_shake256_absorb(&state, in3, in3len);
  }
  mld_shake256_finalize(&state);
  mld_shake256_squeeze(out, outlen, &state);
  mld_shake256_release(&state);
  mld_zeroize(&state, sizeof(state));
}

/**
 * @brief  Computes z = y + invNTT(cp * (s1_0 + s1_1)), checks the infinity
 *         norm bound, and packs z into the signature buffer.
 */
static int mld_sca_compute_pack_z(uint8_t sig[MLDSA_CRYPTO_BYTES],
                                  const mld_poly *cp,
                                  const mld_sca_masked_sk_t *msk,
                                  const mld_yvec *y, mld_poly *z,
                                  mld_poly *tmp)
{
  unsigned int i;
  uint32_t z_invalid;
  int ret;

  for (i = 0; i < MLDSA_L; i++)
  {
    mld_yvec_get_poly(tmp, y, i);
    ret = mld_sca_poly_mul_invntt_add_masked(
        z, &msk->s1hat_0.vec[i], &msk->s1hat_1.vec[i], cp, tmp);
    if (ret != 0)
    {
      return ret;
    }

    z_invalid = mld_poly_chknorm(z, MLDSA_GAMMA1 - MLDSA_BETA);
    if (z_invalid)
    {
      return MLD_ERR_FAIL; /* reject */
    }

    mld_pack_sig_z(sig, z, i);
  }

  return 0;
}

/**
 * @brief  Executes one rejection-sampling iteration of FIPS 204 Algorithm 7
 *         using pre-masked secret shares.
 */
static int mld_sca_attempt_signature_generation(
    uint8_t sig[MLDSA_CRYPTO_BYTES], const uint8_t mu[MLDSA_CRHBYTES],
    const uint8_t rhoprime[MLDSA_CRHBYTES], uint16_t kappa, mld_polymat *mat,
    const mld_sca_masked_sk_t *msk)
{
  unsigned int k;
  uint32_t w0_invalid, h_invalid;
  int ret;

  typedef union
  {
    mld_yvec_scratch y;
    mld_poly w;
  } scratch_u;

  MLD_ALIGN uint8_t challenge_bytes[MLDSA_CTILDEBYTES];
  mld_yvec y;
  scratch_u scratch;
  MLD_ALIGN uint8_t w1_packed[MLDSA_K * MLDSA_POLYW1_PACKEDBYTES];
  mld_polyveck w0;
  mld_poly cp;
  mld_poly t;

  /* 1. Sample y and compute w = invNTT(A_hat * NTT(y)) */
  mld_yvec_init(&y, rhoprime, kappa);
  mld_polyvec_matrix_pointwise_montgomery_yvec(&w0, mat, &y, &scratch.y);

  /* 2. Decompose w into w1 (packed) and w0 */
  mld_polyveck_caddq(&w0);
  mld_polyveck_decompose_pack_w1(w1_packed, &w0, &scratch.w);

  /* 3. Compute challenge ctilde and c_hat = NTT(SampleInBall(ctilde)) */
  mld_sca_H(challenge_bytes, MLDSA_CTILDEBYTES, mu, MLDSA_CRHBYTES, w1_packed,
            MLDSA_K * MLDSA_POLYW1_PACKEDBYTES, NULL, 0);
  mld_poly_challenge(&cp, challenge_bytes);
  mld_poly_ntt(&cp);

  /* 4. Protected w0 = w0 - invNTT(cp * s2_hat) and low-bits norm check */
  for (k = 0; k < MLDSA_K; k++)
  {
    ret = mld_sca_poly_mul_invntt_sub_masked(
        &w0.vec[k], &msk->s2hat_0.vec[k], &msk->s2hat_1.vec[k], &cp);
    if (ret != 0)
    {
      goto cleanup;
    }

    w0_invalid = mld_poly_chknorm(&w0.vec[k], MLDSA_GAMMA2 - MLDSA_BETA);
    if (w0_invalid)
    {
      ret = MLD_ERR_FAIL; /* reject */
      goto cleanup;
    }
  }

  /* 5. Protected z = y + invNTT(cp * s1_hat), norm check, and pack z */
  ret = mld_sca_compute_pack_z(sig, &cp, msk, &y, &t, &scratch.w);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* 6. Compute ct0 = invNTT(cp * t0_hat), norm check, and update w0 */
  for (k = 0; k < MLDSA_K; k++)
  {
    scratch.w = msk->t0hat.vec[k];
    mld_poly_pointwise_montgomery(&scratch.w, &cp);
    mld_poly_invntt_tomont(&scratch.w);
    mld_poly_reduce(&scratch.w);

    h_invalid = mld_poly_chknorm(&scratch.w, MLDSA_GAMMA2);
    if (h_invalid)
    {
      ret = MLD_ERR_FAIL; /* reject */
      goto cleanup;
    }

    mld_poly_add(&w0.vec[k], &scratch.w);
  }

  /* 7. Pack ctilde and hints h */
  mld_pack_sig_c(sig, challenge_bytes);
  ret = mld_pack_sig_h(sig, &w0, w1_packed, &scratch.w);
  if (ret != 0)
  {
    goto cleanup;
  }

  ret = 0;

cleanup:
  mld_zeroize(&t, sizeof(t));
  mld_zeroize(&cp, sizeof(cp));
  mld_zeroize(&w0, sizeof(w0));
  mld_zeroize(w1_packed, sizeof(w1_packed));
  mld_zeroize(&scratch, sizeof(scratch));
  mld_zeroize(&y, sizeof(y));
  mld_zeroize(challenge_bytes, sizeof(challenge_bytes));
  return ret;
}

int mld_sca_sign_signature_internal(uint8_t sig[MLDSA_CRYPTO_BYTES],
                                    const uint8_t *m, size_t mlen,
                                    const uint8_t *pre, size_t prelen,
                                    const uint8_t rnd[MLDSA_RNDBYTES],
                                    mld_sca_masked_sk_t *msk, int externalmu)
{
  int ret;
  uint16_t attempt;
  MLD_ALIGN uint8_t mu[MLDSA_CRHBYTES];
  MLD_ALIGN uint8_t rhoprime[MLDSA_CRHBYTES];
  mld_polymat mat;

  /* 1. Refresh additive shares of s1hat and s2hat prior to signing */
  ret = mld_sca_sk_refresh(msk);
  if (ret != 0)
  {
    goto cleanup;
  }

  /* 2. Compute message representative mu */
  if (!externalmu)
  {
    mld_sca_H(mu, MLDSA_CRHBYTES, msk->tr, MLDSA_TRBYTES, pre, prelen, m, mlen);
  }
  else
  {
    mld_memcpy(mu, m, MLDSA_CRHBYTES);
  }

  /* 3. Compute rhoprime = H(K || rnd || mu) */
  mld_sca_H(rhoprime, MLDSA_CRHBYTES, msk->key, MLDSA_SEEDBYTES, rnd,
            MLDSA_RNDBYTES, mu, MLDSA_CRHBYTES);

  /* 4. Expand public matrix A_hat from rho */
  mld_polyvec_matrix_expand(&mat, msk->rho);

  /* 5. Rejection-sampling loop */
  for (attempt = 0; attempt < MLD_SCA_MAX_SIGNING_ATTEMPTS; attempt++)
  {
    const uint16_t kappa = (uint16_t)(attempt * MLDSA_L);

    ret = mld_sca_attempt_signature_generation(sig, mu, rhoprime, kappa, &mat,
                                               msk);
    if (ret == 0)
    {
      goto cleanup;
    }
    if (ret != MLD_ERR_FAIL)
    {
      goto cleanup;
    }
  }

  ret = MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED;

cleanup:
  if (ret != 0)
  {
    mld_zeroize(sig, MLDSA_CRYPTO_BYTES);
  }
  mld_zeroize(&mat, sizeof(mat));
  mld_zeroize(rhoprime, sizeof(rhoprime));
  mld_zeroize(mu, sizeof(mu));
  return ret;
}

int mld_sca_sign_signature(uint8_t sig[MLDSA_CRYPTO_BYTES], const uint8_t *m,
                           size_t mlen, const uint8_t *ctx, size_t ctxlen,
                           mld_sca_masked_sk_t *msk)
{
  MLD_ALIGN uint8_t pre[MLD_DOMAIN_SEPARATION_MAX_BYTES];
  MLD_ALIGN uint8_t rnd[MLDSA_RNDBYTES];
  size_t pre_len;
  int ret;

  pre_len = mld_prepare_domain_separation_prefix(pre, NULL, 0, ctx, ctxlen,
                                                 MLD_PREHASH_NONE);
  if (pre_len == 0)
  {
    ret = MLD_ERR_INVALID_ARG;
    goto cleanup;
  }

  if (mld_randombytes(rnd, MLDSA_RNDBYTES) != 0)
  {
    ret = MLD_ERR_RNG_FAIL;
    goto cleanup;
  }

  ret = mld_sca_sign_signature_internal(sig, m, mlen, pre, pre_len, rnd, msk,
                                        0);

cleanup:
  if (ret != 0)
  {
    mld_zeroize(sig, MLDSA_CRYPTO_BYTES);
  }
  mld_zeroize(rnd, sizeof(rnd));
  mld_zeroize(pre, sizeof(pre));
  return ret;
}

#endif /* MLD_SCA_MASKING_ORDER > 0 */
