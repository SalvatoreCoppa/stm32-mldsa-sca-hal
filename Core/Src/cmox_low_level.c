#include "cmox_low_level.h"

#include "stm32g4xx_hal.h" // Modificato specificamente per STM32G4
#include "cmox_init.h"

/**
  * @brief          CMOX library low level initialization
  * @param          pArg User defined parameter that is transmitted from initialize service
  * @retval         Initialization status: CMOX_INIT_SUCCESS / CMOX_INIT_FAIL
  */
cmox_init_retval_t cmox_ll_init(void *pArg)
{
  (void)pArg;

  /* Assicura che il clock del CRC sia abilitato, fondamentale per la X-CUBE-CRYPTOLIB */
  __HAL_RCC_CRC_RELEASE_RESET();
  __HAL_RCC_CRC_CLK_ENABLE();

  return CMOX_INIT_SUCCESS;
}

/**
  * @brief          CMOX library low level de-initialization
  * @param          pArg User defined parameter that is transmitted from finalize service
  * @retval         De-initialization status: CMOX_INIT_SUCCESS / CMOX_INIT_FAIL
  */
cmox_init_retval_t cmox_ll_deInit(void *pArg)
{
  (void)pArg;
  /* Non spegniamo il CRC per evitare effetti collaterali su altre periferiche */
  return CMOX_INIT_SUCCESS;
}
