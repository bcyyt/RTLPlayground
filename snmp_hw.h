#ifndef SNMP_HW_H
#define SNMP_HW_H
#include <stdint.h>
#include <stdbool.h>
/* Per-port learned unicast MAC list cap (blob = 6 bytes each). */
#define SNMP_PORT_MAC_MAX 24
/* Native ASIC snapshot, most significant byte first; no software extension. */
struct snmp_counter {
	uint8_t bytes[8];
};
/* Startup only, before the listener is installed. Never reset on a request. */
void snmp_hw_init(void) __banked;
bool snmp_hw_counter(uint8_t port, __xdata uint8_t selector,
		     __xdata struct snmp_counter *__xdata value) __banked;
/* Selector 48 only: high selects the RX error word, else the TX error word.
 * The 32-bit word is zero-extended into bytes[4..7], bytes[0..3] are zero. */
bool snmp_hw_counter32(uint8_t port, __xdata uint8_t selector, __xdata bool high,
		       __xdata struct snmp_counter *__xdata value) __banked;
/* Normalized MAC bitmap, matching the GUI's REG_LINKS_STS byte mapping. */
bool snmp_hw_link(uint8_t port, __xdata uint32_t *__xdata value) __banked;
bool snmp_hw_speed(__xdata uint8_t port, __xdata uint16_t *__xdata mbps) __banked;
/* ifAdminStatus: 1 up, 2 down. Copper reads PHY MMD31.a610 bit 11; SFP is always up. */
bool snmp_hw_admin(uint8_t port, __xdata uint8_t *__xdata state) __banked;
/* Learned unicast MAC list on `port`: raw 6 bytes per MAC into blob.
 * *count receives the total payload bytes (6 * MACs, 0 on idle port).
 * Walks the L2 table; may take ~100ms per call on a full table. */
bool snmp_hw_port_macs(uint8_t port) __banked;
/* Result of the last snmp_hw_port_macs call: raw 6 bytes per learned MAC
 * and the payload length. XDATA statics: zero IRAM footprint. */
extern __xdata uint8_t snmp_mac_blob[6 * SNMP_PORT_MAC_MAX];
extern __xdata uint8_t snmp_mac_blob_len;

/* Bucket cache: one whole-table traversal fills a list per chip port, so a
 * request covering every port costs a single ~100 ms scan instead of one per
 * port. A snapshot is reused for 2 * SYS_TICK_HZ ticks (2 s at 200 Hz):
 * net-snmp walks a column with one GETNEXT per row, so a nine-row walk also
 * costs one scan. Costs 9 * 24 * 6 bytes of XDATA; build with
 * -DSNMP_PER_PORT_MAC_CACHE=0 to fall back to per-port scans. */
#ifndef SNMP_PER_PORT_MAC_CACHE
#define SNMP_PER_PORT_MAC_CACHE 1
#endif
#define SNMP_MAC_BUCKETS 9
#if SNMP_PER_PORT_MAC_CACHE
extern __xdata uint8_t snmp_mac_buckets[SNMP_MAC_BUCKETS][SNMP_PORT_MAC_MAX][6];
extern __xdata uint8_t snmp_mac_bucket_count[SNMP_MAC_BUCKETS];
void snmp_hw_macs_invalidate(void) __banked;
bool snmp_hw_all_macs(void) __banked;
/* Probe only: full-table walks since boot, and the current snapshot age
 * in ticks (0xffff = no snapshot). sysLocation reports them on probe builds. */
extern __xdata uint16_t snmp_cache_scans;
uint16_t snmp_cache_age(void) __banked;
#endif
/* A timed-out statistics request refuses further requests, without touching the
 * engine, until the SFR engine and STAT_GET are both observed idle; the next
 * counter request then recovers. A failed request never alters the caller's counter. */
#endif
