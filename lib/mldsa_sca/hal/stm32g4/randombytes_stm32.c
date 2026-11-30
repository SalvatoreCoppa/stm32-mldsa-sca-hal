/**
 * @file randombytes_stm32.c
 * @brief   Hardware-anchored CSPRNG implementation for ML-DSA (FIPS 204).
 *
 * This module implements the entropy acquisition interface required by
 * mldsa-native on STM32G4 microcontrollers. It combines the on-chip True
 * Random Number Generator (TRNG) as a physical entropy source with an
 * AES-256 CTR-DRBG (NIST SP 800-90A) provided by STMicroelectronics
 * X-CUBE-CRYPTOLIB (CMOX).
 *
 * Author: Salvatore Coppa (salvatorecoppa2002@gmail.com)
 */

#include "randombytes.h"
#include "cmox_crypto.h"
#include "drbg/cmox_drbg.h"
#include "drbg/cmox_ctr_drbg.h"
#include "rng.h"

/* Seed length for AES-256 CTR-DRBG without derivation function: 384 bits (48 bytes). */
#define DRBG_ENTROPY_LEN 48U

/* Internal DRBG state handle, encapsulated within this translation unit. */
static cmox_ctr_drbg_handle_t drbg_handle;

/**
 * @brief  Securely clears a memory buffer preventing compiler dead-store elimination.
 * @param  buf Pointer to the memory buffer to be zeroized.
 * @param  len Number of bytes to clear.
 */
static void secure_zeroize(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0U;
    }
}

/**
 * @brief  Initializes and seeds the AES-256 CTR-DRBG using on-chip TRNG entropy.
 *
 * This routine must be invoked once during system initialization, strictly
 * after the hardware RNG peripheral (MX_RNG_Init) has been configured.
 *
 * @retval  0 Success.
 * @retval -1 Initialization, TRNG acquisition, or DRBG instantiation failure.
 */
int init_hardware_drbg(void)
{
    uint8_t entropy_buffer[DRBG_ENTROPY_LEN];
    cmox_drbg_retval_t ret;

    /* 1. Initialize the CMOX cryptographic framework and hardware CRC dependency. */
    if (cmox_initialize(NULL) != CMOX_INIT_SUCCESS) {
        return -1;
    }

    /* 2. Harvest 384 bits of raw physical entropy from the STM32G4 TRNG. */
    for (size_t i = 0; i < DRBG_ENTROPY_LEN; i += 4U) {
        uint32_t rnd_word = 0U;
        if (HAL_RNG_GenerateRandomNumber(&hrng, &rnd_word) != HAL_OK) {
            secure_zeroize(entropy_buffer, sizeof(entropy_buffer));
            return -1;
        }
        entropy_buffer[i]      = (uint8_t)(rnd_word & 0xFFU);
        entropy_buffer[i + 1U] = (uint8_t)((rnd_word >> 8U) & 0xFFU);
        entropy_buffer[i + 2U] = (uint8_t)((rnd_word >> 16U) & 0xFFU);
        entropy_buffer[i + 3U] = (uint8_t)((rnd_word >> 24U) & 0xFFU);
    }

    /* 3. Bind the DRBG handle to the AES-256 CTR-DRBG implementation. */
    if (cmox_ctr_drbg_construct(&drbg_handle, CMOX_CTR_DRBG_AES256) == NULL) {
        secure_zeroize(entropy_buffer, sizeof(entropy_buffer));
        return -1;
    }

    /* 4. Instantiate and seed the DRBG (no personalization string or nonce). */
    ret = cmox_drbg_init((cmox_drbg_handle_t *)&drbg_handle,
                         entropy_buffer, sizeof(entropy_buffer),
                         NULL, 0U,
                         NULL, 0U);

    /* 5. Zeroize raw entropy material from SRAM immediately after seeding. */
    secure_zeroize(entropy_buffer, sizeof(entropy_buffer));

    if (ret != CMOX_DRBG_SUCCESS) {
        return -1;
    }

    return 0;
}

/**
 * @brief  Generates cryptographically secure pseudorandom bytes for mldsa-native.
 * @param  out    Pointer to the destination output buffer.
 * @param  outlen Number of random bytes requested.
 * @retval  0     Success.
 * @retval -1     DRBG generation failure (mapped to MLD_ERR_RNG_FAIL).
 */
int randombytes(uint8_t *out, size_t outlen)
{
    cmox_drbg_retval_t ret;

    ret = cmox_drbg_generate((cmox_drbg_handle_t *)&drbg_handle,
                             NULL, 0U,
                             out, outlen);

    if (ret != CMOX_DRBG_SUCCESS) {
        return -1;
    }

    return 0;
}
