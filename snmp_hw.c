#include "rtl837x_common.h"
#include "rtl837x_sfr.h"
#include "rtl837x_regs.h"
#include "rtl837x_port.h"
#include "machine.h"
#include "snmp_hw.h"

#pragma codeseg BANK5
#pragma constseg BANK5

extern __code const struct machine machine;
/* Set when a statistics request timed out: its selector may still be pending.
 * Cleared only after the SFR engine and STAT_GET are observed idle. */
static __xdata uint8_t fault;

void snmp_hw_init(void) __banked
{
	/* Establish the recovery state explicitly, independent of the CRT. */
	fault = 0;
}

/* Learned unicast MAC list on `port` into the module blob; raw 6 bytes per
 * MAC, snmp_mac_blob_len = 6 * MACs. Walks the full L2 table per call. */
__xdata uint8_t snmp_mac_blob[6 * SNMP_PORT_MAC_MAX];
__xdata uint8_t snmp_mac_blob_len;

bool snmp_hw_port_macs(uint8_t port) __banked
{
	__xdata uint8_t n = 0, m[6], i;

	snmp_mac_blob_len = 0;
	if (!port_l2_mac_on_port(port, m))
		return true;
	do {
		for (i = 0; i < 6; ++i)
			snmp_mac_blob[6 * n + i] = m[i];
		++n;
		if (n >= SNMP_PORT_MAC_MAX)
			break;
	} while (port_l2_mac_next(port, m));
	snmp_mac_blob_len = 6 * n;
	return true;
}

#if SNMP_PER_PORT_MAC_CACHE
__xdata uint8_t snmp_mac_buckets[SNMP_MAC_BUCKETS][SNMP_PORT_MAC_MAX][6];
__xdata uint8_t snmp_mac_bucket_count[SNMP_MAC_BUCKETS];
static __xdata uint8_t mac_cache_valid;
/* 32 bits on purpose: the 2 s window is 2 * SYS_TICK_HZ ticks (400 at
 * 200 Hz); an 8-bit wrap check expired it after 0.32 s. */
static __xdata uint32_t mac_cache_tick;

extern volatile __xdata uint32_t ticks;

/* Probe only: full-table walks since boot, so a live switch shows
 * whether each MAC request re-scans or hits the snapshot window. */
__xdata uint16_t snmp_cache_scans;

/* Probe only: snapshot age in ticks, 0xffff when none is held. */
uint16_t snmp_cache_age(void) __banked
{
	if (!mac_cache_valid)
		return 0xffff;
	return (uint16_t)(ticks - mac_cache_tick);
}

void snmp_hw_macs_invalidate(void) __banked
{
	mac_cache_valid = 0;
}

/* One whole-table traversal fills a bucket per chip port. The agent
 * invalidates the cache at the start of every request, so a GETBULK covering
 * all ports costs a single scan rather than one per port. Local state is all
 * XDATA: the banked call path must not grow the internal-RAM overlay. */
bool snmp_hw_all_macs(void) __banked
{
	__xdata uint8_t mac[6], port, i, n;
	__xdata uint32_t now;

	/* Reuse a snapshot for 2 s instead of dropping it per request: net-snmp
	 * walks a column with one GETNEXT per row, so a nine-row walk then costs
	 * one scan instead of nine. The window is 2 * SYS_TICK_HZ ticks (400 at
	 * 200 Hz) and the comparison is 32-bit, so it cannot wrap early. */
	now = ticks;
	if (mac_cache_valid && (uint32_t)(now - mac_cache_tick) < (uint32_t)(2 * SYS_TICK_HZ))
		return true;
	++snmp_cache_scans;
	for (i = 0; i < SNMP_MAC_BUCKETS; i++)
		snmp_mac_bucket_count[i] = 0;
	port_l2_mac_walk_begin();
	while (port_l2_mac_walk_next(mac, &port)) {
		if (port >= SNMP_MAC_BUCKETS)
			continue;
		n = snmp_mac_bucket_count[port];
		if (n >= SNMP_PORT_MAC_MAX)
			continue;
		for (i = 0; i < 6; i++)
			snmp_mac_buckets[port][n][i] = mac[i];
		snmp_mac_bucket_count[port] = n + 1;
	}
	mac_cache_valid = 1;
	mac_cache_tick = ticks;
	return true;
}
#endif

/* The host edge models SFR command completion, including a stuck engine. */
#ifdef RTLP_HOST_TEST
extern void snmp_hw_command(uint16_t reg, uint8_t command);
#endif
static bool access(uint16_t reg, uint8_t command) __reentrant
{
	/* An external MDIO transaction takes longer than an ASIC register access. */
	uint16_t budget = command == SFR_EXEC_READ_SMI ? 4096 : 64;
	/* Never replace a command still in flight. */
	if (fault || SFR_EXEC_STATUS)
		return false;
	SFR_REG_ADDR_U16 = reg;
	SFR_EXEC_GO = command;
#ifdef RTLP_HOST_TEST
	snmp_hw_command(reg, command);
#endif
	do {
		if (!SFR_EXEC_STATUS)
			return true;
	} while (--budget);
	return false;
}

static void copy_word(__xdata uint8_t *__xdata value)
{
	value[0] = SFR_DATA_24;
	value[1] = SFR_DATA_16;
	value[2] = SFR_DATA_8;
	value[3] = SFR_DATA_0;
}

static bool user_port(uint8_t port)
{
#if MACHINE_MIN_PORT >= CPU_LOGICAL_PORT
	return false;
#elif MACHINE_MAX_PORT >= CPU_LOGICAL_PORT
	/* Clip an unusual profile reaching the CPU without redundant comparisons. */
	return (uint8_t)(port - MACHINE_MIN_PORT) < CPU_LOGICAL_PORT - MACHINE_MIN_PORT;
#else
	/* The profile range already excludes the CPU. */
	return MACHINE_PORT_VALID(port);
#endif
}

/* A statistics request may start only when no command is in flight and, after
 * a timeout, STAT_GET proves its selector finished. Read-only probe, no reset. */
static bool stat_ready(void)
{
	if (SFR_EXEC_STATUS) {
		fault = 1;
		return false;
	}
	if (fault) {
		fault = 0;
		/* STAT_GET bit 0 is the selector's busy bit. */
		fault = !access(RTL837X_STAT_GET, SFR_EXEC_READ_REG) || (SFR_DATA_0 & 1);
	}
	return !fault;
}

/* Fill tmp[4..7] (and tmp[0..3] when both halves are read) from one snapshot. */
static bool stat_words(uint8_t port, __xdata uint8_t selector, __xdata bool high,
		       __xdata bool low, __xdata uint8_t *__xdata tmp)
{
	uint8_t budget = 32;
	SFR_DATA_24 = 0;
	SFR_DATA_16 = 0;
	SFR_DATA_8 = selector >> 3;
	SFR_DATA_0 = (selector << 5) | (port << 1) | 1;
	if (!access(RTL837X_STAT_GET, SFR_EXEC_WRITE_REG))
		return false;
	do {
		if (!access(RTL837X_STAT_GET, SFR_EXEC_READ_REG))
			return false;
		if (!(SFR_DATA_0 & 1)) {
			if (high) {
				if (!access(RTL837X_STAT_V_HIGH, SFR_EXEC_READ_REG))
					return false;
				copy_word(low ? tmp : tmp + 4);
			}
			if (low) {
				if (!access(RTL837X_STAT_V_LOW, SFR_EXEC_READ_REG))
					return false;
				copy_word(tmp + 4);
			}
			return true;
		}
	} while (--budget);
	return false;
}

/* The caller's counter changes only after the whole snapshot was read. */
static bool stat_get(uint8_t port, __xdata uint8_t selector, __xdata bool high,
		     __xdata bool low, __xdata struct snmp_counter *__xdata value)
{
	__xdata uint8_t tmp[8];
	uint8_t i;
	if (!user_port(port) || !stat_ready())
		return false;
	for (i = 0; i < 4; i++)
		tmp[i] = 0;
	if (!stat_words(port, selector, high, low, tmp)) {
		fault = 1;
		return false;
	}
	for (i = 0; i < 8; i++)
		value->bytes[i] = tmp[i];
	return true;
}

bool snmp_hw_counter(uint8_t port, __xdata uint8_t selector,
		     __xdata struct snmp_counter *__xdata value) __banked
{
	/* Only the eight native 64-bit interface counters are defined here. */
	return selector <= 7 && stat_get(port, selector, true, true, value);
}

bool snmp_hw_counter32(uint8_t port, __xdata uint8_t selector, __xdata bool high,
		       __xdata struct snmp_counter *__xdata value) __banked
{
	/* Selector 48 is the RX/TX error pair; a 32-bit word is zero-extended. */
	return selector == 48 && stat_get(port, selector, high, !high, value);
}

/* Copper admin state is PHY MMD31.a610 bit 11 (power down); SFP has no switch. */
bool snmp_hw_admin(uint8_t port, __xdata uint8_t *__xdata state) __banked
{
	if (!user_port(port))
		return false;
	if (port_to_sds_usage(port) == SDS_SFP) {
		*state = 1;
		return true;
	}
	/* SMI setup overwrites SFR data, so check idle before touching anything. */
	if (!stat_ready())
		return false;
	SFR_SMI_REG_U16 = 0xa610;
	SFR_SMI_PHY = port;
	SFR_SMI_DEV = (uint8_t)((31U << 3) | 2U);
	if (!access(0xa610, SFR_EXEC_READ_SMI))
		return false;
	*state = (SFR_DATA_8 & 0x08) ? 2 : 1;
	return true;
}

static bool read_links(uint8_t port)
{
	return user_port(port) && stat_ready() &&
	       access(RTL837X_REG_LINKS_STS, SFR_EXEC_READ_REG);
}

bool snmp_hw_link(uint8_t port, __xdata uint32_t *__xdata value) __banked
{
	if (!read_links(port))
		return false;
	/* A5 contains MAC0..7 and A6 contains MAC8. */
	*value = SFR_DATA_16 | ((uint16_t)SFR_DATA_8 << 8);
	return true;
}

/* Return zero when no negotiated speed is available. */
bool snmp_hw_speed(__xdata uint8_t port, __xdata uint16_t *__xdata mbps) __banked
{
	__xdata uint8_t code;
	if (!read_links(port))
		return false;
	*mbps = 0;
	code = port < 8 ? SFR_DATA_16 : SFR_DATA_8;
	if (!(code & (1u << (port & 7))))
		return true;
	if (!access(port < 8 ? RTL837X_REG_LINKS : RTL837X_REG_LINKS_89, SFR_EXEC_READ_REG))
		return false;
	switch ((port & 7) >> 1) {
	case 0:
		code = SFR_DATA_0;
		break;
	case 1:
		code = SFR_DATA_8;
		break;
	case 2:
		code = SFR_DATA_16;
		break;
	default:
		code = SFR_DATA_24;
		break;
	}
	code = (port & 1) ? code >> 4 : code & 15;
	switch (code) {
	case 0:
		*mbps = 10;
		break;
	case 1:
		*mbps = 100;
		break;
	case 2:
		*mbps = 1000;
		break;
	case 4:
		*mbps = 10000;
		break;
	case 5:
		*mbps = 2500;
		break;
	case 6:
		*mbps = 5000;
		break;
	default:
		break;
	}
	return true;
}
