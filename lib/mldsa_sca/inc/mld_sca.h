/**
 * @file    mld_sca.h
 * @brief   First-order Side-Channel Analysis (SCA) countermeasures for ML-DSA.
 *
 * Provides Level 1 (on-the-fly arithmetic masking mod q + Fisher-Yates
 * shuffling) and Level 2 (pre-masked secret keys in NTT domain with additive
 * share refreshing and end-to-end masked signing) primitives against
 * first-order CPA/DPA and template attacks.
 *
 * Author: Salvatore Coppa (salvatorecoppa2002@gmail.com)
 */

#ifndef MLD_SCA_H
#define MLD_SCA_H

#include <stddef.h>
#include <stdint.h>

#include "common.h"
#include "poly.h"
#include "polyvec.h"

#if defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)

/* ========================================================================== */
/* Level 1 API: On-the-fly arithmetic masking + shuffling                     */
/* ========================================================================== */

/**
 * @brief  Computes out = invNTT(cp * s_hat) + addend using 1st-order arithmetic
 *         masking (mod q) and optional Fisher-Yates index shuffling.
 *
 * Used to protect z = y + c*s1 in mld_compute_pack_z().
 *
 * @param[out] out    Output polynomial (reduced mod q).
 * @param[in]  s_hat  Secret polynomial in NTT domain (e.g., s1hat[i]).
 * @param[in]  cp     Public challenge polynomial in NTT domain.
 * @param[in]  addend Polynomial to add before share recombination (e.g., y[i]).
 * @retval  0         Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_poly_mul_invntt_add(mld_poly *out, const mld_poly *s_hat,
                                const mld_poly *cp, const mld_poly *addend);

/**
 * @brief  Computes acc = acc - invNTT(cp * s_hat) using 1st-order arithmetic
 *         masking (mod q) and optional Fisher-Yates index shuffling.
 *
 * Used to protect w0 = w0 - c*s2 in mld_attempt_signature_generation().
 *
 * @param[in,out] acc   Accumulator polynomial (e.g., w0[k]), updated in place.
 * @param[in]     s_hat Secret polynomial in NTT domain (e.g., s2hat[k]).
 * @param[in]     cp    Public challenge polynomial in NTT domain.
 * @retval  0           Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_poly_mul_invntt_sub(mld_poly *acc, const mld_poly *s_hat,
                                const mld_poly *cp);

/* ========================================================================== */
/* Level 2 API: Pre-masked secret key (NTT domain) & share refreshing         */
/* ========================================================================== */

/**
 * @brief  Pre-masked ML-DSA secret key structure in NTT domain.
 *
 * Secret vectors s1hat and s2hat are permanently stored as two additive
 * shares mod q (s_share0 + s_share1 = s mod q), avoiding clear-text
 * skDecode and NTT(s1, s2) during signature generation.
 */
typedef struct
{
  uint8_t rho[MLDSA_SEEDBYTES];
  uint8_t tr[MLDSA_TRBYTES];
  uint8_t key[MLDSA_SEEDBYTES];
  mld_polyveck t0hat;
  mld_polyvecl s1hat_0;
  mld_polyvecl s1hat_1;
  mld_polyveck s2hat_0;
  mld_polyveck s2hat_1;
} mld_sca_masked_sk_t;

/**
 * @brief  Provisions a pre-masked secret key from a standard FIPS 204 sk.
 *
 * Unpacks sk once, splits s1hat and s2hat into two uniform additive shares
 * mod q, and zeroizes all temporary clear-text buffers.
 *
 * @param[out] msk Pointer to the destination pre-masked secret key structure.
 * @param[in]  sk  Standard FIPS 204 bit-packed secret key.
 * @retval  0               Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_sk_mask(mld_sca_masked_sk_t *msk,
                    const uint8_t sk[MLDSA_CRYPTO_SECRETKEYBYTES]);

/**
 * @brief  Refreshes additive shares of s1hat and s2hat in place.
 *
 * Adds a fresh uniform mask r mod q to share 0 and subtracts r mod q from
 * share 1 for every coefficient, preserving s0 + s1 = s mod q.
 *
 * @param[in,out] msk Pointer to the pre-masked secret key structure.
 * @retval  0               Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_sk_refresh(mld_sca_masked_sk_t *msk);

/**
 * @brief  Securely zeroizes a pre-masked secret key structure.
 *
 * @param[in,out] msk Pointer to the pre-masked secret key structure.
 */
void mld_sca_sk_zeroize(mld_sca_masked_sk_t *msk);

/**
 * @brief  Computes out = invNTT(cp * (s0 + s1)) + addend directly from
 *         pre-masked shares without ever recombining the secret polynomial.
 *
 * @param[out] out    Output polynomial (reduced mod q).
 * @param[in]  s0     Share 0 of secret polynomial in NTT domain.
 * @param[in]  s1     Share 1 of secret polynomial in NTT domain.
 * @param[in]  cp     Public challenge polynomial in NTT domain.
 * @param[in]  addend Polynomial to add before share recombination (e.g., y[i]).
 * @retval  0               Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_poly_mul_invntt_add_masked(mld_poly *out, const mld_poly *s0,
                                       const mld_poly *s1, const mld_poly *cp,
                                       const mld_poly *addend);

/**
 * @brief  Computes acc = acc - invNTT(cp * (s0 + s1)) directly from
 *         pre-masked shares without ever recombining the secret polynomial.
 *
 * @param[in,out] acc Accumulator polynomial (e.g., w0[k]), updated in place.
 * @param[in]     s0  Share 0 of secret polynomial in NTT domain.
 * @param[in]     s1  Share 1 of secret polynomial in NTT domain.
 * @param[in]     cp  Public challenge polynomial in NTT domain.
 * @retval  0               Success.
 * @retval  MLD_ERR_RNG_FAIL Randomness generation failure.
 */
int mld_sca_poly_mul_invntt_sub_masked(mld_poly *acc, const mld_poly *s0,
                                       const mld_poly *s1, const mld_poly *cp);

/**
 * @brief  Computes a FIPS 204 ML-DSA signature (internal interface) using a
 *         pre-masked secret key with automatic share refreshing.
 *
 * @param[out]    sig        Output signature buffer.
 * @param[in]     m          Message (or precomputed mu if externalmu != 0).
 * @param[in]     mlen       Message length in bytes.
 * @param[in]     pre        Domain separation prefix (ignored if externalmu != 0).
 * @param[in]     prelen     Prefix length in bytes.
 * @param[in]     rnd        Random seed (all-zero for deterministic mode).
 * @param[in,out] msk        Pre-masked secret key (shares refreshed in place).
 * @param[in]     externalmu 0 for raw message, non-zero for precomputed mu.
 * @retval  0                Success.
 * @retval  <0               Error code (MLD_ERR_*).
 */
int mld_sca_sign_signature_internal(uint8_t sig[MLDSA_CRYPTO_BYTES],
                                    const uint8_t *m, size_t mlen,
                                    const uint8_t *pre, size_t prelen,
                                    const uint8_t rnd[MLDSA_RNDBYTES],
                                    mld_sca_masked_sk_t *msk, int externalmu);

/**
 * @brief  Computes a randomized FIPS 204 ML-DSA signature using a pre-masked
 *         secret key with automatic share refreshing.
 *
 * @param[out]    sig    Output signature buffer.
 * @param[in]     m      Message buffer.
 * @param[in]     mlen   Message length in bytes.
 * @param[in]     ctx    Context string (may be NULL if ctxlen == 0).
 * @param[in]     ctxlen Context string length (<= 255).
 * @param[in,out] msk    Pre-masked secret key (shares refreshed in place).
 * @retval  0            Success.
 * @retval  <0           Error code (MLD_ERR_*).
 */
int mld_sca_sign_signature(uint8_t sig[MLDSA_CRYPTO_BYTES], const uint8_t *m,
                           size_t mlen, const uint8_t *ctx, size_t ctxlen,
                           mld_sca_masked_sk_t *msk);

#endif /* MLD_SCA_MASKING_ORDER > 0 */

#endif /* MLD_SCA_H */
