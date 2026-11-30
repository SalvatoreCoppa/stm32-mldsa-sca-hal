/* USER CODE BEGIN Header */
/**
 ******************************************************************************
 * @file           : main.c
 * @brief          : Main program body
 ******************************************************************************
 * @attention
 *
 * Copyright (c) 2026 STMicroelectronics.
 * All rights reserved.
 *
 * This software is licensed under terms that can be found in the LICENSE file
 * in the root directory of this software component.
 * If no LICENSE file comes with this software, it is provided AS-IS.
 *
 ******************************************************************************
 */
/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "main.h"
#include "usart.h"
#include "rng.h"
#include "gpio.h"

/* Private includes ----------------------------------------------------------*/
/* USER CODE BEGIN Includes */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "mldsa_native.h"
#include "mld_sca.h"
/* USER CODE END Includes */

/* Private typedef -----------------------------------------------------------*/
/* USER CODE BEGIN PTD */
typedef struct {
	uint64_t sum;
	uint32_t min;
	uint32_t max;
	uint32_t count;
} perf_stats_t;
/* USER CODE END PTD */

/* Private define ------------------------------------------------------------*/
/* USER CODE BEGIN PD */
#define ENABLE_PROFILING       1  /* 0 = functional test, 1 = DWT cycle profiling */
#define ENABLE_STACK_PROFILING 1  /* 1 = measure peak stack usage via stack painting */
#define TEST_MODE_LEVEL1       1  /* 1 = run Level 1 (or Baseline if MLD_SCA_MASKING_ORDER == 0) */
#define TEST_MODE_LEVEL2       1  /* 1 = run Level 2 (pre-masked secret key) */
#define DET_RUNS               100U
#define NUM_SIGN_RUNS          1000U

#if defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)
#define L1_LABEL "[L1]"
#else
#define L1_LABEL "[Base]"
#endif
/* USER CODE END PD */

/* Private macro -------------------------------------------------------------*/
/* USER CODE BEGIN PM */

/* USER CODE END PM */

/* Private variables ---------------------------------------------------------*/

/* USER CODE BEGIN PV */

/* USER CODE END PV */

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
/* USER CODE BEGIN PFP */
extern int init_hardware_drbg(void);
/* USER CODE END PFP */

/* Private user code ---------------------------------------------------------*/
/* USER CODE BEGIN 0 */
#ifdef __GNUC__
#define PUTCHAR_PROTOTYPE int __io_putchar(int ch)
#else
#define PUTCHAR_PROTOTYPE int fputc(int ch, FILE *f)
#endif

PUTCHAR_PROTOTYPE {
	HAL_UART_Transmit(&hlpuart1, (uint8_t*) &ch, 1, HAL_MAX_DELAY);
	return ch;
}

#if ENABLE_PROFILING
static void print_ms_2dec(uint32_t cycles, uint32_t cycles_per_ms)
{
	uint64_t centi_ms = ((uint64_t)cycles * 100ULL + (cycles_per_ms / 2U)) / cycles_per_ms;
	printf("%lu.%02lu ms", (unsigned long)(centi_ms / 100ULL),
			(unsigned long)(centi_ms % 100ULL));
}

static void stats_init(perf_stats_t *s)
{
	s->sum = 0ULL;
	s->min = 0xFFFFFFFFUL;
	s->max = 0U;
	s->count = 0U;
}

static void stats_add(perf_stats_t *s, uint32_t val)
{
	s->sum += val;
	if (val < s->min) s->min = val;
	if (val > s->max) s->max = val;
	s->count++;
}

static void stats_print(const char *label, const perf_stats_t *s,
                        uint32_t cycles_per_ms)
{
	uint32_t avg = (s->count > 0U) ? (uint32_t)(s->sum / s->count) : 0U;
	printf("%-22s (N=%4lu) | Avg: %10lu cyc (", label,
			(unsigned long)s->count, (unsigned long)avg);
	print_ms_2dec(avg, cycles_per_ms);
	printf(") | Min: %10lu (", (unsigned long)s->min);
	print_ms_2dec(s->min, cycles_per_ms);
	printf(") | Max: %10lu (", (unsigned long)s->max);
	print_ms_2dec(s->max, cycles_per_ms);
	printf(")\r\n");
}
#endif

#if ENABLE_PROFILING && ENABLE_STACK_PROFILING
extern uint32_t _end; /* End of .bss from STM32CubeIDE linker script */
#define STACK_CANARY     0xA5A5A5A5UL
#define STACK_HEAP_GUARD 4096U /* Guard above _end for newlib/stdio */

__attribute__((noinline))
static void stack_paint(void)
{
	uint32_t primask = __get_PRIMASK();
	__disable_irq();

	uint32_t sp_now = __get_MSP();
	uint32_t low = (((uint32_t)(uintptr_t)&_end) + STACK_HEAP_GUARD + 3U) & ~3U;
	uint32_t high = (sp_now - 64U) & ~3U;

	for (volatile uint32_t *p = (volatile uint32_t *)low;
	     p < (volatile uint32_t *)high; p++) {
		*p = STACK_CANARY;
	}

	__set_PRIMASK(primask);
}

__attribute__((noinline))
static uint32_t stack_measure_peak(uint32_t sp_base, int *overflow_flag)
{
	uint32_t primask = __get_PRIMASK();
	__disable_irq();

	uint32_t sp_now = __get_MSP();
	uint32_t low = (((uint32_t)(uintptr_t)&_end) + STACK_HEAP_GUARD + 3U) & ~3U;
	uint32_t high = (sp_now - 64U) & ~3U;

	const volatile uint32_t *p = (const volatile uint32_t *)low;
	while (p < (const volatile uint32_t *)high && *p == STACK_CANARY) {
		p++;
	}

	__set_PRIMASK(primask);

	uint32_t lowest_used = (uint32_t)(uintptr_t)p;
	if (overflow_flag != NULL) {
		*overflow_flag = (lowest_used == low) ? 1 : 0;
	}
	return (sp_base > lowest_used) ? (sp_base - lowest_used) : 0U;
}
#endif
/* USER CODE END 0 */

/**
 * @brief  The application entry point.
 * @retval int
 */
int main(void) {

	/* USER CODE BEGIN 1 */

	/* USER CODE END 1 */

	/* MCU Configuration--------------------------------------------------------*/

	/* Reset of all peripherals, Initializes the Flash interface and the Systick. */
	HAL_Init();

	/* USER CODE BEGIN Init */

	/* USER CODE END Init */

	/* Configure the system clock */
	SystemClock_Config();

	/* USER CODE BEGIN SysInit */

	/* USER CODE END SysInit */

	/* Initialize all configured peripherals */
	MX_GPIO_Init();
	MX_LPUART1_UART_Init();
	MX_RNG_Init();
	/* USER CODE BEGIN 2 */
		/* 1. Initialize hardware-anchored AES-256 CTR-DRBG */
		if (init_hardware_drbg() != 0) {
			printf("Error: Hardware DRBG initialization failed.\r\n");
			Error_Handler();
		}

		/* 2. Static allocation of cryptographic buffers to prevent stack overflow */
		static uint8_t pk[MLDSA44_PUBLICKEYBYTES];
		static uint8_t sk[MLDSA44_SECRETKEYBYTES];
		static uint8_t sig_l1[MLDSA44_BYTES];
	#if (TEST_MODE_LEVEL2) && defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)
		static uint8_t sig_l2[MLDSA44_BYTES];
		static mld_sca_masked_sk_t msk;
	#endif

		const uint8_t msg[] = "test message";
		const size_t msglen = sizeof(msg) - 1U;
		const uint8_t ctx[] = "";
		const size_t ctxlen = 0U;

	#if ENABLE_PROFILING
		printf("\r\n============================================================\r\n");
		printf(" ML-DSA-44 Profiling on STM32G4 (%lu MHz) | Mode: %s\r\n",
				SystemCoreClock / 1000000UL, L1_LABEL);
		printf("============================================================\r\n");

		/* Enable ARM Cortex-M4 DWT cycle counter */
		CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
		DWT->CYCCNT = 0;
		DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

		const uint32_t cycles_per_ms = SystemCoreClock / 1000UL;
		uint32_t start, delta;
		perf_stats_t st;

		static const uint8_t fixed_seed[MLDSA_SEEDBYTES] = {
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
			0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
			0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20
		};
		static const uint8_t fixed_rnd[MLDSA_RNDBYTES] = {0};
		static const uint8_t pure_pre[2] = {0x00, 0x00};

		/* --- KeyGen Profiling (N = DET_RUNS) --- */
		stats_init(&st);
		for (uint32_t i = 0; i < DET_RUNS; i++) {
			start = DWT->CYCCNT;
			if (PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal(pk, sk, fixed_seed) != 0) {
				printf("Error: Deterministic key generation failed.\r\n");
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);
		}
		stats_print("[KeyGen]", &st, cycles_per_ms);

	#if TEST_MODE_LEVEL1
		/* --- Level 1 (or Baseline) Deterministic Sign (N = DET_RUNS) --- */
		stats_init(&st);
		for (uint32_t i = 0; i < DET_RUNS; i++) {
			start = DWT->CYCCNT;
			if (PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(sig_l1, msg, msglen,
					pure_pre, sizeof(pure_pre), fixed_rnd, sk, 0) != 0) {
				printf("Error: %s Deterministic signature failed.\r\n", L1_LABEL);
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);

			if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l1, msg, msglen, ctx, ctxlen, pk) != 0) {
				printf("Error: %s Verification failed.\r\n", L1_LABEL);
				Error_Handler();
			}
		}
		stats_print(L1_LABEL " Sign Det", &st, cycles_per_ms);

		/* --- Verify Profiling (N = DET_RUNS) --- */
		stats_init(&st);
		for (uint32_t i = 0; i < DET_RUNS; i++) {
			start = DWT->CYCCNT;
			if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l1, msg, msglen, ctx, ctxlen, pk) != 0) {
				printf("Error: Verify profiling failed.\r\n");
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);
		}
		stats_print("[Verify]", &st, cycles_per_ms);

		/* --- Level 1 (or Baseline) Randomized Sign (N = NUM_SIGN_RUNS) --- */
		printf("Running %s Sign Rnd (N=%lu)...\r\n", L1_LABEL, (unsigned long)NUM_SIGN_RUNS);
		stats_init(&st);
		for (uint32_t i = 0; i < NUM_SIGN_RUNS; i++) {
			start = DWT->CYCCNT;
			if (PQCP_MLDSA_NATIVE_MLDSA44_signature(sig_l1, msg, msglen, ctx, ctxlen, sk) != 0) {
				printf("Error: %s Randomized signature failed (run %lu).\r\n",
						L1_LABEL, (unsigned long)i);
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);
		}
		stats_print(L1_LABEL " Sign Rnd", &st, cycles_per_ms);
	#endif /* TEST_MODE_LEVEL1 */

	#if (TEST_MODE_LEVEL2) && defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)
		/* --- Level 2 Key Provisioning (N = DET_RUNS) --- */
		stats_init(&st);
		for (uint32_t i = 0; i < DET_RUNS; i++) {
			start = DWT->CYCCNT;
			if (mld_sca_sk_mask(&msk, sk) != 0) {
				printf("Error: [L2] Key masking failed.\r\n");
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);
		}
		stats_print("[L2] Key Prov.", &st, cycles_per_ms);

		/* --- Level 2 Deterministic Sign (N = DET_RUNS) --- */
		stats_init(&st);
		for (uint32_t i = 0; i < DET_RUNS; i++) {
			start = DWT->CYCCNT;
			if (mld_sca_sign_signature_internal(sig_l2, msg, msglen,
					pure_pre, sizeof(pure_pre), fixed_rnd, &msk, 0) != 0) {
				printf("Error: [L2] Deterministic signature failed.\r\n");
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);

			if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l2, msg, msglen, ctx, ctxlen, pk) != 0) {
				printf("Error: [L2] Verification failed.\r\n");
				Error_Handler();
			}
		}
		stats_print("[L2] Sign Det", &st, cycles_per_ms);

	#if TEST_MODE_LEVEL1
		/* Byte-for-byte equivalence check between L1 and L2 deterministic signatures */
		if (PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(sig_l1, msg, msglen,
				pure_pre, sizeof(pure_pre), fixed_rnd, sk, 0) != 0 ||
			memcmp(sig_l1, sig_l2, MLDSA44_BYTES) != 0) {
			printf("Error: [L1 vs L2] Deterministic signatures DO NOT match!\r\n");
			Error_Handler();
		}
		printf("[L1 vs L2] Deterministic equivalence PASSED (byte-for-byte identical).\r\n");
	#endif

		/* --- Level 2 Randomized Sign (N = NUM_SIGN_RUNS) --- */
		printf("Running [L2] Sign Rnd (N=%lu)...\r\n", (unsigned long)NUM_SIGN_RUNS);
		stats_init(&st);
		for (uint32_t i = 0; i < NUM_SIGN_RUNS; i++) {
			start = DWT->CYCCNT;
			if (mld_sca_sign_signature(sig_l2, msg, msglen, ctx, ctxlen, &msk) != 0) {
				printf("Error: [L2] Randomized signature failed (run %lu).\r\n",
						(unsigned long)i);
				Error_Handler();
			}
			delta = DWT->CYCCNT - start;
			stats_add(&st, delta);
		}
		stats_print("[L2] Sign Rnd", &st, cycles_per_ms);
		mld_sca_sk_zeroize(&msk);
	#endif /* TEST_MODE_LEVEL2 */

	#if ENABLE_STACK_PROFILING
		printf("\r\n--- ML-DSA-44 Peak Stack Profiling (bytes) ---\r\n");
		uint32_t sp_base = __get_MSP();
		uint32_t stack_peak;
		int stack_ovf = 0;

		stack_paint();
		if (PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal(pk, sk, fixed_seed) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("[KeyGen]          Peak stack: %lu B%s\r\n",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

	#if TEST_MODE_LEVEL1
		stack_paint();
		if (PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(sig_l1, msg, msglen,
				pure_pre, sizeof(pure_pre), fixed_rnd, sk, 0) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("%-17s Peak stack: %lu B%s\r\n", L1_LABEL " Sign (int)",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

		stack_paint();
		if (PQCP_MLDSA_NATIVE_MLDSA44_signature(sig_l1, msg, msglen, ctx, ctxlen, sk) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("%-17s Peak stack: %lu B%s\r\n", L1_LABEL " Sign (ext)",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

		stack_paint();
		if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l1, msg, msglen, ctx, ctxlen, pk) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("[Verify]          Peak stack: %lu B%s\r\n",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");
	#endif

	#if (TEST_MODE_LEVEL2) && defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)
		stack_paint();
		if (mld_sca_sk_mask(&msk, sk) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("[L2] Prov.        Peak stack: %lu B%s\r\n",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

		stack_paint();
		if (mld_sca_sign_signature_internal(sig_l2, msg, msglen,
				pure_pre, sizeof(pure_pre), fixed_rnd, &msk, 0) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("[L2] Sign (int)   Peak stack: %lu B%s\r\n",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

		stack_paint();
		if (mld_sca_sign_signature(sig_l2, msg, msglen, ctx, ctxlen, &msk) != 0) {
			Error_Handler();
		}
		stack_peak = stack_measure_peak(sp_base, &stack_ovf);
		printf("[L2] Sign (ext)   Peak stack: %lu B%s\r\n",
				(unsigned long)stack_peak, stack_ovf ? " (GUARD HIT!)" : "");

		mld_sca_sk_zeroize(&msk);
	#endif
	#endif /* ENABLE_STACK_PROFILING */
		printf("============================================================\r\n");

	#else /* !ENABLE_PROFILING (Functional Test Mode) */
		printf("\r\n--- ML-DSA-44 Functional Test on STM32G4 ---\r\n");

		if (PQCP_MLDSA_NATIVE_MLDSA44_keypair(pk, sk) != 0) {
			printf("Error: Keypair generation failed.\r\n");
			Error_Handler();
		}
		printf("Keypair generated.\r\n");

	#if TEST_MODE_LEVEL1
		if (PQCP_MLDSA_NATIVE_MLDSA44_signature(sig_l1, msg, msglen, ctx, ctxlen, sk) != 0) {
			printf("Error: %s Signature generation failed.\r\n", L1_LABEL);
			Error_Handler();
		}
		if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l1, msg, msglen, ctx, ctxlen, pk) == 0) {
			printf("%s Verification PASSED.\r\n", L1_LABEL);
		} else {
			printf("%s Verification FAILED.\r\n", L1_LABEL);
		}
	#endif

	#if (TEST_MODE_LEVEL2) && defined(MLD_SCA_MASKING_ORDER) && (MLD_SCA_MASKING_ORDER > 0)
		if (mld_sca_sk_mask(&msk, sk) != 0) {
			printf("Error: [L2] Key masking failed.\r\n");
			Error_Handler();
		}
		if (mld_sca_sign_signature(sig_l2, msg, msglen, ctx, ctxlen, &msk) != 0) {
			printf("Error: [L2] Signature generation failed.\r\n");
			Error_Handler();
		}
		if (PQCP_MLDSA_NATIVE_MLDSA44_verify(sig_l2, msg, msglen, ctx, ctxlen, pk) == 0) {
			printf("[L2] Verification PASSED.\r\n");
		} else {
			printf("[L2] Verification FAILED.\r\n");
		}
		mld_sca_sk_zeroize(&msk);
	#endif
	#endif /* ENABLE_PROFILING */
		/* USER CODE END 2 */

	/* Infinite loop */
	/* USER CODE BEGIN WHILE */
	while (1) {
		/* USER CODE END WHILE */

		/* USER CODE BEGIN 3 */
	}
	/* USER CODE END 3 */
}

/**
 * @brief System Clock Configuration
 * @retval None
 */
void SystemClock_Config(void) {
	RCC_OscInitTypeDef RCC_OscInitStruct = { 0 };
	RCC_ClkInitTypeDef RCC_ClkInitStruct = { 0 };

	HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1_BOOST);

	RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI
			| RCC_OSCILLATORTYPE_HSI48;
	RCC_OscInitStruct.HSIState = RCC_HSI_ON;
	RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
	RCC_OscInitStruct.HSI48State = RCC_HSI48_ON;
	RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
	RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
	RCC_OscInitStruct.PLL.PLLM = RCC_PLLM_DIV4;
	RCC_OscInitStruct.PLL.PLLN = 85;
	RCC_OscInitStruct.PLL.PLLP = RCC_PLLP_DIV2;
	RCC_OscInitStruct.PLL.PLLQ = RCC_PLLQ_DIV2;
	RCC_OscInitStruct.PLL.PLLR = RCC_PLLR_DIV2;
	if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK) {
		Error_Handler();
	}

	RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK
			| RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
	RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
	RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
	RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;
	RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;

	if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_4) != HAL_OK) {
		Error_Handler();
	}
}

/* USER CODE BEGIN 4 */

/* USER CODE END 4 */

void Error_Handler(void) {
	/* USER CODE BEGIN Error_Handler_Debug */
	__disable_irq();
	while (1) {
	}
	/* USER CODE END Error_Handler_Debug */
}
#ifdef USE_FULL_ASSERT
void assert_failed(uint8_t *file, uint32_t line)
{
  /* USER CODE BEGIN 6 */
  /* USER CODE END 6 */
}
#endif /* USE_FULL_ASSERT */
