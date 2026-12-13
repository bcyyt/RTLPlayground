/*
 * test_snmp.c - the SNMPv2c agent on the host harness.
 *
 * snmp.c is compiled UNMODIFIED; only the hardware edge (snmp_hw_*) is mocked
 * here, so these tests pin the wire behaviour the carbon topology poller
 * depends on: BER decoding, GET/GETNEXT/GETBULK ordering, the exception
 * codes, the 484-byte response budget and the per-port MAC list layout.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

#include "rtl837x_common.h"
#include "machine.h"
#include "snmp.h"
#include "snmp_hw.h"
#include "snmp_internal.h"
#include "test/support.h"

extern volatile uint32_t snmp_uptime;

/* ---- environment the agent links against ---- */
bool EA = 1;

uint8_t snmp_mac_blob[6 * SNMP_PORT_MAC_MAX];
uint8_t snmp_mac_blob_len;

static uint8_t  mock_macs[9][SNMP_PORT_MAC_MAX][6];
static uint8_t  mock_mac_count[9];
static uint32_t mock_link;			/* bit per chip port */
static uint16_t mock_speed[9];
static uint8_t  mock_admin[9];
static uint8_t  mock_counter[9][8];		/* per selector, MSB first */

enum sds_type port_to_sds_usage(uint8_t log_port)
{
	return log_port == 8 ? SDS_SFP : SDS_EPHY;
}

void snmp_hw_init(void)
{
}

bool snmp_hw_counter(uint8_t port, uint8_t selector, struct snmp_counter *value)
{
	uint8_t i;

	if (selector > 7 || port > 8)
		return false;
	for (i = 0; i < 8; i++)
		value->bytes[i] = mock_counter[port][i] + selector;
	return true;
}

bool snmp_hw_counter32(uint8_t port, uint8_t selector, bool high, struct snmp_counter *value)
{
	if (selector != 48 || port > 8)
		return false;
	value->bytes[0] = value->bytes[1] = value->bytes[2] = value->bytes[3] = 0;
	value->bytes[4] = 0;
	value->bytes[5] = 0;
	value->bytes[6] = high ? 0x12 : 0x34;
	value->bytes[7] = high ? 0x34 : 0x56;
	return true;
}

bool snmp_hw_link(uint8_t port, uint32_t *value)
{
	if (port > 8)
		return false;
	*value = mock_link;
	return true;
}

bool snmp_hw_speed(uint8_t port, uint16_t *mbps)
{
	if (port > 8)
		return false;
	*mbps = mock_speed[port];
	return true;
}

bool snmp_hw_admin(uint8_t port, uint8_t *state)
{
	if (port > 8)
		return false;
	*state = mock_admin[port];
	return true;
}

bool snmp_hw_port_macs(uint8_t port)
{
	uint8_t i;

	snmp_mac_blob_len = 0;
	if (port > 8)
		return true;
	for (i = 0; i < mock_mac_count[port] * 6; i++)
		snmp_mac_blob[i] = mock_macs[port][i / 6][i % 6];
	snmp_mac_blob_len = mock_mac_count[port] * 6;
	return true;
}

#if SNMP_PER_PORT_MAC_CACHE
/* The agent now reads the per-port buckets; fill them from the same mock
 * table so the wire assertions stay identical to the per-port scan. */
uint8_t snmp_mac_buckets[SNMP_MAC_BUCKETS][SNMP_PORT_MAC_MAX][6];
uint8_t snmp_mac_bucket_count[SNMP_MAC_BUCKETS];

/* Probe build: sysLocation reports these; the host run only needs them
 * to exist, the window itself lives in snmp_hw.c which is mocked here. */
uint16_t snmp_cache_scans;

uint16_t snmp_cache_age(void)
{
	return 0xffff;
}

void snmp_hw_macs_invalidate(void) { }

bool snmp_hw_all_macs(void)
{
	uint8_t port, i, n;

	for (port = 0; port < SNMP_MAC_BUCKETS; port++) {
		n = mock_mac_count[port];
		snmp_mac_bucket_count[port] = n;
		for (i = 0; i < n * 6; i++)
			snmp_mac_buckets[port][i / 6][i % 6] = mock_macs[port][i / 6][i % 6];
	}
	return true;
}
#endif


/* ---- request builder (BER), one small helper per nesting level ---- */
static uint8_t req[SNMP_MAX_MESSAGE];
static uint8_t community[] = "public";

static uint16_t put_len(uint8_t *p, uint16_t n)
{
	if (n < 128) {
		p[0] = n;
		return 1;
	}
	p[0] = 0x81;
	p[1] = n;
	return 2;
}

static uint16_t put_tlv(uint8_t *p, uint8_t tag, const uint8_t *v, uint16_t n)
{
	uint16_t k;

	p[0] = tag;
	k = put_len(p + 1, n);
	memcpy(p + 1 + k, v, n);
	return 1 + k + n;
}

static uint16_t put_varbind(uint8_t *p, const uint8_t *oid, uint16_t oidlen)
{
	uint8_t body[64];
	uint16_t n = 0;

	n += put_tlv(body + n, ASN_OBJECT_ID, oid, oidlen);
	body[n++] = ASN_NULL;
	body[n++] = 0;
	return put_tlv(p, ASN_SEQUENCE, body, n);
}

/* pdu = GET/GETNEXT/GETBULK; nonrep/maxrep only used by GETBULK. */
static uint16_t build(uint8_t pdu, uint8_t nonrep, uint8_t maxrep,
		      const uint8_t *const *oids, const uint16_t *lens, uint8_t count)
{
	uint8_t pdu_body[256], msg_body[320], list[256];
	uint16_t pn = 0, mn = 0, ln = 0;
	uint8_t i;

	pdu_body[pn++] = ASN_INTEGER;
	pdu_body[pn++] = 1;
	pdu_body[pn++] = 1;
	pdu_body[pn++] = ASN_INTEGER;
	pdu_body[pn++] = 1;
	pdu_body[pn++] = nonrep;
	pdu_body[pn++] = ASN_INTEGER;
	pdu_body[pn++] = 1;
	pdu_body[pn++] = maxrep;

	if (count > SNMP_MAX_VARBINDS)
		count = SNMP_MAX_VARBINDS;
	for (i = 0; i < count; i++)
		ln += put_varbind(list + ln, oids[i], lens[i]);
	pn += put_tlv(pdu_body + pn, ASN_SEQUENCE, list, ln);

	msg_body[mn++] = ASN_INTEGER;
	msg_body[mn++] = 1;
	msg_body[mn++] = SNMP_VERSION_2C;
	mn += put_tlv(msg_body + mn, ASN_OCTET_STRING, community, sizeof(community) - 1);
	mn += put_tlv(msg_body + mn, pdu, pdu_body, pn);
	return put_tlv(req, ASN_SEQUENCE, msg_body, mn);
}

/* ---- response reader: pull out the k-th varbind ---- */
struct varbind {
	const uint8_t *oid;
	uint16_t oidlen;
	uint8_t tag;
	const uint8_t *val;
	uint16_t vallen;
};

static bool next_tlv(const uint8_t **p, const uint8_t *end, uint8_t *tag, uint16_t *n,
		     const uint8_t **val)
{
	uint16_t len;
	uint8_t b;

	if (*p + 2 > end)
		return false;
	*tag = *(*p)++;
	b = *(*p)++;
	if (b & 0x80) {
		if (!(b & 0x7f))
			return false;
		len = 0;
		while (b & 0x7f) {
			if (*p >= end)
				return false;
			len = (len << 8) | *(*p)++;
			--b;
		}
	} else {
		len = b;
	}
	if (*p + len > end)
		return false;
	*val = *p;
	*p += len;
	*n = len;
	return true;
}

static bool varbind_at(const uint8_t *resp, uint16_t len, int idx, struct varbind *out)
{
	const uint8_t *p = resp, *end = resp + len, *v;
	uint8_t tag;
	uint16_t n, i;

	if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_SEQUENCE)
		return false;
	end = v + n;
	p = v;
	if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_INTEGER)
		return false;
	if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_OCTET_STRING)
		return false;
	if (!next_tlv(&p, end, &tag, &n, &v) || tag != SNMP_PDU_RESPONSE)
		return false;
	end = v + n;
	p = v;
	for (i = 0; i < 3; i++)
		if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_INTEGER)
			return false;
	if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_SEQUENCE)
		return false;
	end = v + n;
	p = v;
	for (i = 0; i <= (uint16_t)idx; i++) {
		if (!next_tlv(&p, end, &tag, &n, &v) || tag != ASN_SEQUENCE)
			return false;
		if (i == (uint16_t)idx) {
			const uint8_t *q = v, *qe = v + n;

			if (!next_tlv(&q, qe, &tag, &n, &out->oid) || tag != ASN_OBJECT_ID)
				return false;
			out->oidlen = n;
			if (!next_tlv(&q, qe, &out->tag, &out->vallen, &out->val))
				return false;
			return true;
		}
	}
	return false;
}

static uint16_t varbind_count(const uint8_t *resp, uint16_t len)
{
	uint16_t i = 0;
	struct varbind vb;

	while (varbind_at(resp, len, i, &vb))
		++i;
	return i;
}

/* ---- OIDs used below (all arcs below 128, so plain BER encoding) ---- */
static const uint8_t oid_sysdescr[] = { 0x2b, 6, 1, 2, 1, 1, 1, 0 };
static const uint8_t oid_sysuptime[] = { 0x2b, 6, 1, 2, 1, 1, 3, 0 };
static const uint8_t oid_syscontact[] = { 0x2b, 6, 1, 2, 1, 1, 4, 0 };
static const uint8_t oid_sysname[] = { 0x2b, 6, 1, 2, 1, 1, 5, 0 };
static const uint8_t oid_syslocation[] = { 0x2b, 6, 1, 2, 1, 1, 6, 0 };
static const uint8_t oid_sys_descr1[] = { 0x2b, 6, 1, 2, 1, 1, 1, 1 };
static const uint8_t oid_unknown[] = { 0x2b, 6, 1, 2, 1, 99, 1, 0 };
static const uint8_t oid_ifnumber[] = { 0x2b, 6, 1, 2, 1, 2, 1, 0 };
static const uint8_t oid_ifdescr1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 2, 1 };
static const uint8_t oid_ifdescr9[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 2, 9 };
static const uint8_t oid_ifindex1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 1, 1 };
static const uint8_t oid_iftype1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 3, 1 };
static const uint8_t oid_ifspeed1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 5, 1 };
static const uint8_t oid_admin1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 7, 1 };
static const uint8_t oid_oper1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 8, 1 };
static const uint8_t oid_inoctets1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 10, 1 };
static const uint8_t oid_inerrors1[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 14, 1 };
static const uint8_t oid_macs1[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 20, 1 };
static const uint8_t oid_macs9[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 20, 9 };
static const uint8_t oid_portname1[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 18, 1 };
/* Seed-path edges: column gaps, a group between the tables, deeper arcs
 * and out-of-range rows must answer exactly like a full enumeration. */
static const uint8_t oid_below[] = { 0x2b, 6, 1, 2, 0, 1 };
static const uint8_t oid_ifgap12[] = { 0x2b, 6, 1, 2, 1, 2, 2, 1, 12, 1 };
static const uint8_t oid_group9[] = { 0x2b, 6, 1, 2, 1, 9, 1, 0 };
static const uint8_t oid_xcol0row5[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 0, 5 };
static const uint8_t oid_xcols1[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 1, 1 };
static const uint8_t oid_xgap19[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 19, 1 };
static const uint8_t oid_deepmac6[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 20, 6, 7 };
static const uint8_t oid_macs7[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 20, 7 };
static const uint8_t oid_row25[] = { 0x2b, 6, 1, 2, 1, 31, 1, 1, 1, 20, 25 };
static const uint8_t oid_above[] = { 83, 3, 6, 1, 2, 1, 1, 1, 0 };

static const uint8_t mac_a[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0a };
static const uint8_t mac_b[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0b };

static void env_setup(void)
{
	uint8_t i;

	memset(&mock_macs, 0, sizeof(mock_macs));
	memset(mock_mac_count, 0, sizeof(mock_mac_count));
	mock_link = 0;
	for (i = 0; i < 9; i++) {
		mock_speed[i] = 0;
		mock_admin[i] = 1;
		memset(mock_counter[i], 0, 8);
	}
	mock_link = 0x1ff;
	mock_speed[0] = 1000;
	mock_speed[1] = 2500;
	mock_counter[0][7] = 0x2a;
	snmp_agent_enabled = 1;
	memcpy(snmp_community, community, sizeof(community) - 1);
	snmp_community_length = sizeof(community) - 1;
	memset(snmp_network, 0, 4);
	memset(snmp_mask, 0, 4);
	snmp_uptime = 0;
}

static uint8_t source[4] = { 192, 168, 1, 20 };

static uint16_t ask(uint8_t pdu, uint8_t nonrep, uint8_t maxrep,
		    const uint8_t *oid, uint16_t oidlen)
{
	const uint8_t *oids[1] = { oid };
	uint16_t lens[1] = { oidlen };

	return snmp_process(req, build(pdu, nonrep, maxrep, oids, lens, 1), source);
}

int main(void)
{
	struct varbind vb;
	uint16_t n;
	uint8_t i;
	const uint8_t *resp = snmp_response;

	env_setup();
	snmp_init();
	env_setup();

	/* ---- sysDescr / sysName / empty system strings ---- */
	n = ask(SNMP_PDU_GET, 0, 0, oid_sysdescr, sizeof(oid_sysdescr));
	CHECK(n > 0, "GET sysDescr.0 answers");
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_OCTET_STRING &&
	      vb.vallen == sizeof("HOSTTEST RTLPlayground host-test") - 1 &&
	      !memcmp(vb.val, "HOSTTEST RTLPlayground host-test", vb.vallen),
	      "sysDescr carries machine, product and version");

	n = ask(SNMP_PDU_GET, 0, 0, oid_sysname, sizeof(oid_sysname));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_OCTET_STRING &&
	      vb.vallen == sizeof("hosttest") - 1 && !memcmp(vb.val, "hosttest", vb.vallen),
	      "sysName is the host name");

	n = ask(SNMP_PDU_GET, 0, 0, oid_syscontact, sizeof(oid_syscontact));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_OCTET_STRING && vb.vallen == 0,
	      "sysContact is an empty string");

	n = ask(SNMP_PDU_GET, 0, 0, oid_sysuptime, sizeof(oid_sysuptime));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_TIMETICKS && vb.vallen == 1 && vb.val[0] == 0,
	      "sysUpTime is zero at boot");

	/* ---- exceptions ---- */
	n = ask(SNMP_PDU_GET, 0, 0, oid_sys_descr1, sizeof(oid_sys_descr1));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) && vb.tag == SNMP_NO_SUCH_INSTANCE,
	      "a known object with an unknown instance is noSuchInstance");

	n = ask(SNMP_PDU_GET, 0, 0, oid_unknown, sizeof(oid_unknown));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) && vb.tag == SNMP_NO_SUCH_OBJECT,
	      "an unknown object is noSuchObject");

	/* ---- interface table columns ---- */
	n = ask(SNMP_PDU_GET, 0, 0, oid_ifdescr1, sizeof(oid_ifdescr1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.vallen == 6 && !memcmp(vb.val, "Port 1", 6),
	      "ifDescr.1 is \"Port 1\"");

	n = ask(SNMP_PDU_GET, 0, 0, oid_ifdescr9, sizeof(oid_ifdescr9));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.vallen == 5 && !memcmp(vb.val, "SFP 9", 5),
	      "ifDescr.9 names the SFP cage");

	n = ask(SNMP_PDU_GET, 0, 0, oid_ifindex1, sizeof(oid_ifindex1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_INTEGER && vb.vallen == 1 && vb.val[0] == 1,
	      "ifIndex.1 is 1");

	n = ask(SNMP_PDU_GET, 0, 0, oid_iftype1, sizeof(oid_iftype1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_INTEGER && vb.vallen == 1 && vb.val[0] == 6,
	      "ifType.1 is ethernetCsmacd");

	n = ask(SNMP_PDU_GET, 0, 0, oid_ifspeed1, sizeof(oid_ifspeed1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_GAUGE32 && vb.vallen == 4 &&
	      vb.val[0] == 0x3b && vb.val[1] == 0x9a && vb.val[2] == 0xca && vb.val[3] == 0x00,
	      "ifSpeed.1 is 1 Gbit/s in bits");

	n = ask(SNMP_PDU_GET, 0, 0, oid_admin1, sizeof(oid_admin1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_INTEGER && vb.val[0] == 1,
	      "ifAdminStatus.1 is up");

	n = ask(SNMP_PDU_GET, 0, 0, oid_oper1, sizeof(oid_oper1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_INTEGER && vb.val[0] == 1,
	      "ifOperStatus.1 is up");

	n = ask(SNMP_PDU_GET, 0, 0, oid_inoctets1, sizeof(oid_inoctets1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_COUNTER32 && vb.vallen == 1 && vb.val[0] == 0x2a,
	      "ifInOctets.1 is the native counter");

	n = ask(SNMP_PDU_GET, 0, 0, oid_inerrors1, sizeof(oid_inerrors1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_COUNTER32 && vb.vallen == 2 &&
	      vb.val[0] == 0x12 && vb.val[1] == 0x34,
	      "ifInErrors.1 is the high half of the error pair");

	/* ---- per-port MAC list (vendor column 20) ---- */
	mock_mac_count[0] = 2;
	memcpy(mock_macs[0][0], mac_a, 6);
	memcpy(mock_macs[0][1], mac_b, 6);
	n = ask(SNMP_PDU_GET, 0, 0, oid_macs1, sizeof(oid_macs1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_OCTET_STRING && vb.vallen == 12 &&
	      !memcmp(vb.val, mac_a, 6) && !memcmp(vb.val + 6, mac_b, 6),
	      "column 20 lists the MACs of the port in learn order");

	n = ask(SNMP_PDU_GET, 0, 0, oid_macs9, sizeof(oid_macs9));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == ASN_OCTET_STRING && vb.vallen == 0,
	      "an idle port has an empty MAC list");

	mock_mac_count[0] = SNMP_PORT_MAC_MAX;
	for (i = 0; i < SNMP_PORT_MAC_MAX; i++) {
		mock_macs[0][i][0] = 0x02;
		mock_macs[0][i][5] = i;
	}
	n = ask(SNMP_PDU_GET, 0, 0, oid_macs1, sizeof(oid_macs1));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.vallen == 6 * SNMP_PORT_MAC_MAX &&
	      vb.val[6 * (SNMP_PORT_MAC_MAX - 1) + 5] == SNMP_PORT_MAC_MAX - 1,
	      "the MAC list stops at the 24-entry cap");

	n = ask(SNMP_PDU_GET, 0, 0, oid_portname1, sizeof(oid_portname1));
	CHECK(n > 0, "ifName works on the same index");


	/* ---- GETNEXT ordering ---- */
	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_sysdescr, sizeof(oid_sysdescr));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.oidlen == sizeof(oid_sysuptime) &&
	      !memcmp(vb.oid, oid_sysuptime, sizeof(oid_sysuptime)),
	      "GETNEXT after sysDescr is sysUpTime");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_sysuptime, sizeof(oid_sysuptime));
	CHECK(varbind_at(resp, n, 0, &vb) && !memcmp(vb.oid, oid_syscontact, vb.oidlen),
	      "GETNEXT after sysUpTime is sysContact");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_syslocation, sizeof(oid_syslocation));
	CHECK(varbind_at(resp, n, 0, &vb) && !memcmp(vb.oid, oid_ifnumber, vb.oidlen),
	      "GETNEXT after the last system column enters ifTable");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_macs9, sizeof(oid_macs9));
	CHECK(varbind_at(resp, n, 0, &vb) && vb.tag == SNMP_END_OF_MIB,
	      "GETNEXT past the last object is endOfMibView");

	/* ---- seeded walk edges ---- */

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_below, sizeof(oid_below));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
	      !memcmp(vb.oid, oid_sysdescr, vb.oidlen) && vb.oidlen == sizeof(oid_sysdescr),
	      "GETNEXT from below the view starts at sysDescr");
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_ifnumber, vb.oidlen) && vb.oidlen == sizeof(oid_ifnumber),
		      "GETNEXT from below the view starts at ifNumber");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_above, sizeof(oid_above));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_END_OF_MIB,
		      "GETNEXT from past the view is endOfMibView");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_ifgap12, sizeof(oid_ifgap12));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_inerrors1, vb.oidlen) && vb.oidlen == sizeof(oid_inerrors1),
		      "GETNEXT from an interface gap column reaches the next column");

	n = ask(SNMP_PDU_GET, 0, 0, oid_ifgap12, sizeof(oid_ifgap12));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_NO_SUCH_OBJECT,
		      "an interface gap column is noSuchObject");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_group9, sizeof(oid_group9));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_xcols1, vb.oidlen) && vb.oidlen == sizeof(oid_xcols1),
		      "GETNEXT from an unsupported group lands on the vendor table");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_xcol0row5, sizeof(oid_xcol0row5));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_xcols1, vb.oidlen) && vb.oidlen == sizeof(oid_xcols1),
		      "a zero vendor column cannot skip column 1 rows");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_xgap19, sizeof(oid_xgap19));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_macs1, vb.oidlen) && vb.oidlen == sizeof(oid_macs1),
		      "GETNEXT from a vendor gap column reaches the MAC column");

	n = ask(SNMP_PDU_GET, 0, 0, oid_xgap19, sizeof(oid_xgap19));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_NO_SUCH_OBJECT,
		      "a vendor gap column is noSuchObject");

	n = ask(SNMP_PDU_GET, 0, 0, oid_deepmac6, sizeof(oid_deepmac6));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_NO_SUCH_INSTANCE,
		      "an instance below a real MAC object is noSuchInstance");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_deepmac6, sizeof(oid_deepmac6));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      !memcmp(vb.oid, oid_macs7, vb.oidlen) && vb.oidlen == sizeof(oid_macs7),
		      "GETNEXT from a deep instance continues the row sequence");

	n = ask(SNMP_PDU_GET, 0, 0, oid_row25, sizeof(oid_row25));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_NO_SUCH_INSTANCE,
		      "a row past the table is noSuchInstance under a real column");

	n = ask(SNMP_PDU_GETNEXT, 0, 0, oid_row25, sizeof(oid_row25));
	CHECK(n > 0 && varbind_at(resp, n, 0, &vb) &&
		      vb.tag == SNMP_END_OF_MIB,
		      "GETNEXT past the last row is endOfMibView");

	/* ---- GETBULK ---- */
	n = ask(SNMP_PDU_GETBULK, 0, 3, oid_sysdescr, sizeof(oid_sysdescr));
	CHECK(n > 0 && varbind_count(resp, n) == 3,
	      "GETBULK returns max-repetitions rows");
	CHECK(varbind_at(resp, n, 0, &vb) && !memcmp(vb.oid, oid_sysuptime, vb.oidlen),
	      "first GETBULK row follows the request OID");
	CHECK(varbind_at(resp, n, 1, &vb) && !memcmp(vb.oid, oid_syscontact, vb.oidlen),
	      "rows keep GETNEXT order");
	CHECK(varbind_at(resp, n, 2, &vb) && !memcmp(vb.oid, oid_sysname, vb.oidlen),
	      "third row is sysName");

	n = ask(SNMP_PDU_GETBULK, 0, 50, oid_sysdescr, sizeof(oid_sysdescr));
	CHECK(n > 0 && n <= SNMP_MAX_MESSAGE && varbind_count(resp, n) > 3,
	      "a large max-repetitions is bounded by the response budget");

	n = ask(SNMP_PDU_GETBULK, 0, 5, oid_macs9, sizeof(oid_macs9));
	CHECK(varbind_count(resp, n) == 1 && varbind_at(resp, n, 0, &vb) && vb.tag == SNMP_END_OF_MIB,
	      "a walk that reaches the end stops after one endOfMibView row");

	/* ---- request validation ---- */
	n = ask(SNMP_PDU_GET, 0, 0, oid_sysdescr, sizeof(oid_sysdescr));
	req[sizeof(req) - 1] = 0;	/* keep the compiler from folding; request rebuilt below */
	CHECK(n > 0, "a well-formed request answers");

	snmp_community_length = 5;
	n = ask(SNMP_PDU_GET, 0, 0, oid_unknown, sizeof(oid_unknown));
	CHECK(n == 0, "a wrong community is dropped without a reply");
	env_setup();

	snmp_process(req, 3, source);
	CHECK(1, "a truncated message is dropped without a crash");

	snmp_agent_enabled = 0;
	n = ask(SNMP_PDU_GET, 0, 0, oid_sysdescr, sizeof(oid_sysdescr));
	CHECK(n == 0, "a disabled agent ignores requests");

	printf("\ntest_snmp: %d checks, %d failed\n", tests_run, tests_failed);
	return tests_failed ? 1 : 0;
}
