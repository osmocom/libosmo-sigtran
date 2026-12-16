#include "config.h"

#include "../src/sccp_instance.h"
#include "../src/sccp_internal.h"
#include "../src/ss7_as.h"
#include "../src/ss7_asp.h"
#include "../src/ss7_link.h"
#include "../src/ss7_linkset.h"
#include "../src/ss7_route.h"
#include "../src/ss7_route_table.h"
#include "../src/ss7_user.h"
#include "../src/xua_internal.h"
#include "../src/xua_asp_fsm.h"
#include "../src/xua_msg.h"

#include <osmocom/sigtran/osmo_ss7.h>
#include <osmocom/sigtran/sccp_helpers.h>
#include <osmocom/sigtran/sccp_sap.h>
#include <osmocom/sigtran/protocol/m3ua.h>
#include <osmocom/sigtran/protocol/sua.h>

#include <osmocom/core/utils.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/logging.h>
#include <osmocom/core/application.h>
#include <osmocom/core/select.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>

static struct osmo_ss7_instance *s7i;

static void test_pc_transcode(uint32_t pc)
{
	const char *pc_str = osmo_ss7_pointcode_print(s7i, pc);
	uint32_t pc_reenc = osmo_ss7_pointcode_parse(s7i, pc_str);

	printf("%s(%u) -> %s -> %u\n", __func__, pc, pc_str, pc_reenc);
	OSMO_ASSERT(pc == pc_reenc);
}

static void test_pc_defaults(void)
{
	/* ensure the default point code format settings apply */
	OSMO_ASSERT(s7i->cfg.pc_fmt.component_len[0] == 3);
	OSMO_ASSERT(s7i->cfg.pc_fmt.component_len[1] == 8);
	OSMO_ASSERT(s7i->cfg.pc_fmt.component_len[2] == 3);
	OSMO_ASSERT(s7i->cfg.pc_fmt.delimiter == '.');
}

static void parse_print_mask(const char *in)
{
	uint32_t mask = osmo_ss7_pointcode_parse_mask_or_len(s7i, in);
	const char *pc_str = osmo_ss7_pointcode_print(s7i, mask);
	printf("mask %s => %u (0x%x) %s\n", in, mask, mask, pc_str);
}

static void test_pc_parser_itu(void)
{
	/* ITU Style */
	printf("Testing ITU-style point code format\n");
	osmo_ss7_instance_set_pc_fmt(s7i, 3, 8, 3);
	test_pc_transcode(0);
	test_pc_transcode(1);
	test_pc_transcode(1 << 3);
	test_pc_transcode(1 << (3+8));
	test_pc_transcode(7 << (3+8));
	test_pc_transcode(100);
	test_pc_transcode(2342);
	test_pc_transcode((1 << 14)-1);

	parse_print_mask("/1");
	parse_print_mask("7.0.0");
	parse_print_mask("/14");
}

static void test_pc_parser_ansi(void)
{
	/* ANSI Style */
	printf("Testing ANSI-style point code format\n");
	osmo_ss7_instance_set_pc_fmt(s7i, 8, 8, 8);
	s7i->cfg.pc_fmt.delimiter = '-';
	test_pc_transcode(0);
	test_pc_transcode(1);
	test_pc_transcode(1 << 8);
	test_pc_transcode(1 << 16);
	test_pc_transcode(1 << (3+8));
	test_pc_transcode((1 << 24)-1);
	test_pc_transcode(100);
	test_pc_transcode(2342);

	parse_print_mask("/1");
	parse_print_mask("/16");
	parse_print_mask("/24");

	/* re-set to default (ITU) */
	osmo_ss7_instance_set_pc_fmt(s7i, 3, 8, 3);
	s7i->cfg.pc_fmt.delimiter = '.';
}

static int test_user_prim_cb(struct osmo_prim_hdr *oph, void *priv)
{
	OSMO_ASSERT(priv == (void *) 0x1234);

	return 23;
}

static void test_user(void)
{
	struct osmo_ss7_user *user, *user2;
	struct osmo_mtp_prim omp = {
		.oph = {
			.sap = MTP_SAP_USER,
			.primitive = OSMO_MTP_PRIM_TRANSFER,
			.operation = PRIM_OP_INDICATION,
		},
		.u.transfer = {
			.sio = 1,
		},
	};

	printf("Testing SS7 user\n");
	user = osmo_ss7_user_create(s7i, "testuser");
	osmo_ss7_user_set_prim_cb(user, test_user_prim_cb);
	osmo_ss7_user_set_priv(user, (void *) 0x1234);

	user2 = osmo_ss7_user_create(s7i, "testuser_notregistered");
	osmo_ss7_user_set_prim_cb(user, test_user_prim_cb);
	osmo_ss7_user_set_priv(user, (void *) 0x1234);

	/* registration */
	OSMO_ASSERT(osmo_ss7_user_register(user, 1) == 0);
	OSMO_ASSERT(osmo_ss7_user_register(user, 1) == -EBUSY);
	OSMO_ASSERT(osmo_ss7_user_register(user, 255) == -EINVAL);

	/* primitive delivery */
	OSMO_ASSERT(ss7_user_mtp_sap_prim_up(user, &omp) == 23);

	/* cleanup */
	OSMO_ASSERT(osmo_ss7_user_unregister(user, 255) == -EINVAL);
	OSMO_ASSERT(osmo_ss7_user_unregister(user, 10) == -ENODEV);
	OSMO_ASSERT(osmo_ss7_user_unregister(user2, 1) == -EINVAL);
	OSMO_ASSERT(osmo_ss7_user_unregister(user, 1) == 0);

	osmo_ss7_user_destroy(user);
	osmo_ss7_user_destroy(user2);
}

#define MTP3_RTLABEL(opc_val, dpc_val, sls_val, sio_val) \
	(struct ss7_mtp3_rtlabel){ \
		.rtlabel = { \
			.opc = (opc_val), \
			.dpc = (dpc_val), \
			.sls = (sls_val) \
		}, \
		.sio = (sio_val), \
	}

static void test_route(void)
{
	struct osmo_ss7_route_table *rtbl;
	struct osmo_ss7_linkset *lset_a, *lset_b;
	struct osmo_ss7_link *l_a, *l_b;
	struct osmo_ss7_route *rt, *rt12, *rtdef;
	struct ss7_mtp3_rtlabel route_label;

	printf("Testing SS7 routing\n");

	/* creation / destruction */
	OSMO_ASSERT(ss7_route_table_find(s7i, "foobar") == NULL);
	rtbl = ss7_route_table_find_or_create(s7i, "foobar");
	OSMO_ASSERT(rtbl);
	OSMO_ASSERT(ss7_route_table_find_or_create(s7i, "foobar") == rtbl);
	ss7_route_table_destroy(rtbl);
	OSMO_ASSERT(ss7_route_table_find(s7i, "foobar") == NULL);

	/* we now work with system route table */
	rtbl = ss7_route_table_find(s7i, "system");
	OSMO_ASSERT(rtbl && rtbl == s7i->rtable_system);

	lset_a = ss7_linkset_find_or_create(s7i, "a", 100);
	OSMO_ASSERT(lset_a);
	l_a = ss7_link_find_or_create(lset_a, 0);
	OSMO_ASSERT(l_a);
	l_a->cfg.adm_state = OSMO_SS7_LS_ENABLED;

	lset_b = ss7_linkset_find_or_create(s7i, "b", 200);
	OSMO_ASSERT(lset_b);
	l_b = ss7_link_find_or_create(lset_b, 0);
	OSMO_ASSERT(l_b);
	l_b->cfg.adm_state = OSMO_SS7_LS_ENABLED;

	/* route with full mask */
	route_label = MTP3_RTLABEL(0, 12, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == NULL);
	rt = ss7_route_create(rtbl, 12, 0xffff, false, "a");
	printf("route with full mask: %s\n", osmo_ss7_route_print(rt));
	OSMO_ASSERT(rt);
	route_label = MTP3_RTLABEL(0, 12, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	ss7_route_destroy(rt);

	/* route with partial mask */
	rt = ss7_route_create(rtbl, 8, 0xfff8, false, "a");
	printf("route with partial mask: %s\n", osmo_ss7_route_print(rt));
	route_label = MTP3_RTLABEL(0, 8, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 9, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 12, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 15, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 16, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == NULL);
	/* insert more specific route for 12, must have higher priority
	 * than existing one */
	rt12 = ss7_route_create(rtbl, 12, 0xffff, false, "b");
	route_label = MTP3_RTLABEL(0, 12, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt12);
	route_label = MTP3_RTLABEL(0, 15, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 16, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == NULL);
	/* add a default route, which should have lowest precedence */
	rtdef = ss7_route_create(rtbl, 0, 0, false, "a");
	route_label = MTP3_RTLABEL(0, 12, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt12);
	route_label = MTP3_RTLABEL(0, 15, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rt);
	route_label = MTP3_RTLABEL(0, 16, 0, MTP_SIO(MTP_SI_SCCP, MTP_NI_INTERNATIONAL));
	OSMO_ASSERT(ss7_route_table_lookup_route(rtbl, &route_label) == rtdef);

	ss7_route_destroy(rtdef);
	ss7_route_destroy(rt12);
	ss7_route_destroy(rt);

	rt = ss7_route_create(rtbl, 8, 0xfff9, false, "a");
	printf("route with non-consecutive mask: %s\n", osmo_ss7_route_print(rt));
	ss7_route_destroy(rt);

	ss7_linkset_destroy(lset_a);
	ss7_linkset_destroy(lset_b);
}

static void test_linkset(void)
{
	struct osmo_ss7_linkset *lset_a, *lset_b;
	struct osmo_ss7_link *l_a1, *l_a2;

	printf("Testing SS7 linkset/link\n");

	OSMO_ASSERT(ss7_linkset_find_by_name(s7i, "a") == NULL);
	OSMO_ASSERT(ss7_linkset_find_by_name(s7i, "b") == NULL);

	lset_a = ss7_linkset_find_or_create(s7i, "a", 100);
	OSMO_ASSERT(lset_a);
	OSMO_ASSERT(ss7_linkset_find_by_name(s7i, "a") == lset_a);

	lset_b = ss7_linkset_find_or_create(s7i, "b", 200);
	OSMO_ASSERT(lset_b);
	OSMO_ASSERT(ss7_linkset_find_by_name(s7i, "b") == lset_b);

	l_a1 = ss7_link_find_or_create(lset_a, 1);
	OSMO_ASSERT(l_a1);
	l_a2 = ss7_link_find_or_create(lset_a, 2);
	OSMO_ASSERT(l_a2);

	/* ID too high */
	OSMO_ASSERT(ss7_link_find_or_create(lset_a, 1000) == NULL);
	/* already exists */
	OSMO_ASSERT(ss7_link_find_or_create(lset_a, 1) == l_a1);

	ss7_link_destroy(l_a1);
	ss7_link_destroy(l_a2);

	ss7_linkset_destroy(lset_a);
	ss7_linkset_destroy(lset_b);
}

static void test_as(void)
{
	struct osmo_ss7_as *as;
	struct osmo_ss7_asp *asp;
	struct xua_msg *xua;
	int rc;

	OSMO_ASSERT(osmo_ss7_as_find_by_name(s7i, "as1") == NULL);
	as = osmo_ss7_as_find_or_create(s7i, "as1", OSMO_SS7_ASP_PROT_M3UA);
	OSMO_ASSERT(as);
	OSMO_ASSERT(osmo_ss7_as_find_by_name(s7i, "as1") == as);
	OSMO_ASSERT(osmo_ss7_as_find_by_rctx(s7i, 2342) == NULL);
	as->cfg.routing_key.context = 2342;
	OSMO_ASSERT(osmo_ss7_as_find_by_rctx(s7i, 2342) == as);
	OSMO_ASSERT(osmo_ss7_as_add_asp(as, "asp1") == -ENODEV);

	asp = osmo_ss7_asp_find_or_create2(s7i, "asp1", 0, M3UA_PORT,
					   IPPROTO_SCTP, OSMO_SS7_ASP_PROT_M3UA);
	OSMO_ASSERT(asp);

	OSMO_ASSERT(osmo_ss7_as_has_asp(as, asp) == false);
	OSMO_ASSERT(ss7_asp_find_as_by_rctx(asp, as->cfg.routing_key.context) == NULL);

	OSMO_ASSERT(osmo_ss7_as_add_asp(as, "asp1") == 0);
	OSMO_ASSERT(osmo_ss7_as_has_asp(as, asp) == true);
	OSMO_ASSERT(ss7_asp_find_as_by_rctx(asp, as->cfg.routing_key.context) == as);

	osmo_ss7_asp_restart(asp);

	/* ask FSM to send ASP-UP.req */
	rc = osmo_fsm_inst_dispatch(asp->fi, XUA_ASP_E_M_ASP_UP_REQ, NULL);
	OSMO_ASSERT(rc == 0);

	xua = xua_msg_alloc();
	xua->hdr = XUA_HDR(SUA_MSGC_ASPSM, SUA_ASPSM_UP_ACK);
	rc = osmo_fsm_inst_dispatch(asp->fi, XUA_ASP_E_ASPSM_ASPUP_ACK, xua);
	xua_msg_free(xua);
	OSMO_ASSERT(rc == 0);

	rc = osmo_fsm_inst_dispatch(asp->fi, XUA_ASP_E_ASPTM_ASPAC_ACK, NULL);
	OSMO_ASSERT(rc == 0);

	OSMO_ASSERT(osmo_ss7_as_del_asp(as, "asp1") == 0);
	OSMO_ASSERT(osmo_ss7_as_del_asp(as, "asp2") == -ENODEV);
	OSMO_ASSERT(osmo_ss7_as_del_asp(as, "asp1") == -EINVAL);

	osmo_ss7_asp_destroy(asp);
	osmo_ss7_as_destroy(as);
	OSMO_ASSERT(osmo_ss7_as_find_by_name(s7i, "as1") == NULL);
}

static void test_asp_peer(void)
{
	struct osmo_ss7_asp_peer peer;
	int rc;
	char buf[1024];

	const char *hosts[] = {
		"127.0.0.1", "::1"
	};

	ss7_asp_peer_init(&peer);

	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.idx_primary == -1);

	peer.port = 2905;
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);

	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, hosts[0], false) == false);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, hosts[1], true) == false);

	rc = ss7_asp_peer_set_hosts2(&peer, s7i, hosts, ARRAY_SIZE(hosts), 0);
	OSMO_ASSERT(rc == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 2);
	OSMO_ASSERT(peer.idx_primary == 0);

	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, hosts[0]) == 0);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, hosts[1]) == 1);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "127.0.0.2") < 0);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "::2") < 0);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, hosts[0], false) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, hosts[1], true) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "127.0.0.2", false) == false);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "::2", true) == false);

	/* These should be no-op since the addresses are already there:*/
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, hosts[0], true) == 0);
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, hosts[1], false) == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 2);
	OSMO_ASSERT(peer.idx_primary == 0);

	/* This removes the primary from idx=0: */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, hosts[0], false) == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 2);
	OSMO_ASSERT(peer.idx_primary == -1);

	/* This adds the primary to idx=1: */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, hosts[1], true) == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 2);
	OSMO_ASSERT(peer.idx_primary == 1);

	OSMO_ASSERT(ss7_asp_peer_del_host(&peer, "127.0.0.1") == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	/* Validate the items in the array moved: */
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "::1") == 0);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == 0);

	/* Adding an ANY_ADDR should fail, because there's already a specific address: */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "0.0.0.0", false) == -EINVAL);
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "::", false) == -EINVAL);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == 0);

	OSMO_ASSERT(ss7_asp_peer_del_host(&peer, "::1") == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 0);
	OSMO_ASSERT(peer.idx_primary == -1);

	/* Test IPv4 ANY_ADDR */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "0.0.0.0", false) == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == -1);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "0.0.0.0") == 0);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "0.0.0.0", false) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "127.0.0.2", false) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "::2", true) == false);

	/* Adding an ANY_ADDR again should fail (be it IPv4 or IPv6), because there's already a specific address: */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "0.0.0.0", false) == -EINVAL);
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "::", false) == -EINVAL);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == -1);

	OSMO_ASSERT(ss7_asp_peer_del_host(&peer, "0.0.0.0") == 0);
	OSMO_ASSERT(peer.host_cnt == 0);
	OSMO_ASSERT(peer.idx_primary == -1);

	/* Test IPv6 ANY_ADDR */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "::", false) == 0);
	OSMO_ASSERT(ss7_asp_peer_snprintf(buf, sizeof(buf), &peer) > 0);
	printf("ss7_asp_peer_snprintf: %s\n", buf);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == -1);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "::") == 0);
	OSMO_ASSERT(ss7_asp_peer_find_host(&peer, "0.0.0.0") < 0);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "0.0.0.0", false) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "127.0.0.2", false) == true);
	OSMO_ASSERT(ss7_asp_peer_match_host(&peer, "::2", true) == true);

	/* Adding an ANY_ADDR again should fail (be it IPv4 or IPv6), because there's already a specific address: */
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "0.0.0.0", false) == -EINVAL);
	OSMO_ASSERT(ss7_asp_peer_add_host2(&peer, s7i, "::", false) == -EINVAL);
	OSMO_ASSERT(peer.host_cnt == 1);
	OSMO_ASSERT(peer.idx_primary == -1);

	OSMO_ASSERT(ss7_asp_peer_del_host(&peer, "::") == 0);
	OSMO_ASSERT(peer.host_cnt == 0);
	OSMO_ASSERT(peer.idx_primary == -1);
}

/* An incoming CR towards an unequipped SSN is refused with a CREF. If the calling party
 * is not reachable, the CREF must be dropped, rather than be responded with another CREF. */
static void test_sccp_cr_unroutable_cref(void)
{
	struct osmo_sccp_instance *sccp;
	struct osmo_sccp_addr called, calling;
	struct xua_msg *xua;

	printf("Testing SCCP CR to unequipped SSN from unreachable PC\n");

	/* avoid pointers and verbose message dumps in the expected output */
	log_set_category_filter(osmo_stderr_target, DLSS7, 1, LOGL_NOTICE);
	log_set_category_filter(osmo_stderr_target, DLSCCP, 1, LOGL_NOTICE);
	log_set_category_filter(osmo_stderr_target, DLSUA, 1, LOGL_NOTICE);

	sccp = osmo_ss7_ensure_sccp(s7i);
	OSMO_ASSERT(sccp);

	osmo_sccp_make_addr_pc_ssn(&called, s7i->cfg.primary_pc, OSMO_SCCP_SSN_BSSAP);
	osmo_sccp_make_addr_pc_ssn(&calling, 99, OSMO_SCCP_SSN_BSSAP);

	xua = xua_msg_alloc();
	OSMO_ASSERT(xua);
	xua->hdr = XUA_HDR(SUA_MSGC_CO, SUA_CO_CORE);
	xua->mtp = MTP3_RTLABEL(calling.pc, called.pc, 0, MTP_SI_SCCP);
	xua_msg_add_u32(xua, SUA_IEI_ROUTE_CTX, 0);
	xua_msg_add_u32(xua, SUA_IEI_PROTO_CLASS, 2);
	xua_msg_add_u32(xua, SUA_IEI_SRC_REF, 0x112233);
	xua_msg_add_sccp_addr(xua, SUA_IEI_DEST_ADDR, &called);
	xua_msg_add_sccp_addr(xua, SUA_IEI_SRC_ADDR, &calling);
	xua_msg_add_u32(xua, SUA_IEI_SEQ_CTRL, 0);

	OSMO_ASSERT(scrc_rx_mtp_xfer_ind_xua(sccp, xua) == 0);
	xua_msg_free(xua);
	OSMO_ASSERT(!llist_empty(&sccp->rout_fail_pending.queue));

	/* Routing Failures are handled asynchronously. Get killed if this never returns. */
	alarm(10);
	osmo_select_main(1);
	alarm(0);
	OSMO_ASSERT(llist_empty(&sccp->rout_fail_pending.queue));

	osmo_sccp_instance_destroy(sccp);

	log_set_category_filter(osmo_stderr_target, DLSS7, 1, LOGL_DEBUG);
	log_set_category_filter(osmo_stderr_target, DLSUA, 1, LOGL_DEBUG);
	log_set_category_filter(osmo_stderr_target, DLSCCP, 1, LOGL_DEBUG);
}

/***********************************************************************
 * Initialization
 ***********************************************************************/

static const struct log_info_cat log_info_cat[] = {
};

static const struct log_info log_info = {
	.cat = log_info_cat,
	.num_cat = ARRAY_SIZE(log_info_cat),
};

static void init_logging(void)
{
	const int log_cats[] = { DLSS7, DLSUA, DLM3UA, DLSCCP, DLINP };
	unsigned int i;
	void *tall_ctx = talloc_named_const(NULL, 1, "example");
	msgb_talloc_ctx_init(tall_ctx, 0);
	osmo_init_logging2(tall_ctx, &log_info);

	log_set_print_category(osmo_stderr_target, 1);
	log_set_print_category_hex(osmo_stderr_target, 0);
	log_set_print_level(osmo_stderr_target, 1);
	log_set_print_filename2(osmo_stderr_target, LOG_FILENAME_NONE);
	log_set_use_color(osmo_stderr_target, 0);

	osmo_fsm_log_addr(false);

	for (i = 0; i < ARRAY_SIZE(log_cats); i++)
		log_set_category_filter(osmo_stderr_target, log_cats[i], 1, LOGL_DEBUG);
}

int main(int argc, char **argv)
{
	init_logging();

	/* init */
	OSMO_ASSERT(osmo_ss7_init() == 0);
	s7i = osmo_ss7_instance_find_or_create(NULL, 0);
	OSMO_ASSERT(osmo_ss7_instance_find(0) == s7i);
	OSMO_ASSERT(osmo_ss7_instance_find(23) == NULL);

	/* test osmo_ss7_pc_is_local() */
	s7i->cfg.primary_pc = 55;
	OSMO_ASSERT(osmo_ss7_pc_is_local(s7i, 55) == true);
	OSMO_ASSERT(osmo_ss7_pc_is_local(s7i, 23) == false);

	/* further tests */
	test_pc_defaults();
	test_pc_parser_itu();
	test_pc_parser_ansi();
	test_user();
	test_route();
	test_linkset();
	test_as();
	test_asp_peer();
	test_sccp_cr_unroutable_cref();

	/* destroy */
	osmo_ss7_instance_destroy(s7i);
	OSMO_ASSERT(osmo_ss7_instance_find(0) == NULL);

	exit(0);
}
