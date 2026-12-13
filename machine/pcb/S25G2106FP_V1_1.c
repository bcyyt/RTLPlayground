#define MACHINE_CHIPSET RTL8372
#include "machine_defs.h"

__code const struct machine machine = {
	MACHINE_COMMON_SETTING,
	.flash_sio = 1,
	// SDS0 serves the fifth copper port and SDS1 serves the SFP+ cage.
	.log_to_phys_port = {NOP, NOP, NOP, 5, 1, 2, 3, 4, 6},
	.sds_settings[0] = EPHY_RTL8221B(PHY_ADDR_RTL8221B_DEFAULT, GPIO_NA),
	.sds_flags[0] = SDS_SKIP_SGMII_REG04,
	.sds_settings[1].usage = SDS_SFP,
	.sds_settings[1].sds_settings_t.sfp.pin_detect = GPIO50_I2C_SCL2_UART1_TX,
	.sds_settings[1].sds_settings_t.sfp.pin_los = GPIO51_I2C_SDA2_UART1_RX,
	.sds_settings[1].sds_settings_t.sfp.pin_tx_disable = GPIO_NA,
	.sds_settings[1].sds_settings_t.sfp.i2c = I2CBUS(GPIO47_I2C_SDA0, GPIO46_I2C_SCL0),
	.reset_pin = GPIO_NA,
	.high_leds = { .mux = LED_27 | LED_29, .enable = LED_29 },
	.port_led_set = {0, 0, 0, 0, 0, 0, 0, 0, 1},
	.led_sets = {
		// Factory LED registers 0x6548/0x6540, 0x6544/0x653c and 0x6528.
		{0x000f017fUL, LEDS_1G | LEDS_LINK, LEDS_2G5 | LEDS_LINK, 0},
		{0x000f017fUL, LEDS_10G | LEDS_LINK, LEDS_1G | LEDS_LINK, 0},
	},
};

MACHINE_CUSTOM_INIT(
	reg_bit_set(RTL837X_REG_LED_GLB_ACTIVE, 29);

	// The factory init selects the alternate function for pads 0 through 8.
	reg_read_m(RTL837X_REG_LED_GLB_IO_EN);
	sfr_mask_data(0, 0xff, 0);
	sfr_mask_data(1, 0x01, 0);
	reg_write_m(RTL837X_REG_LED_GLB_IO_EN);

	reg_read_m(RTL837X_PIN_MUX_0);
	sfr_mask_data(0, 0xff, 0xff);
	sfr_mask_data(1, 0x01, 0x01);
	reg_write_m(RTL837X_PIN_MUX_0);
)
