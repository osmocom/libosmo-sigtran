/* TCAP ID based ASP Load-Sharing, ITU-T Q.771-Q.775 */

/* (C) 2025 by sysmocom s.f.m.c. GmbH <info@sysmocom.de>
 * All Rights Reserved
 *
 * SPDX-License-Identifier: GPL-2.0+
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <errno.h>

#include <osmocom/core/bit32gen.h>
#include <osmocom/core/byteswap.h>
#include <osmocom/core/linuxlist.h>
#include <osmocom/core/logging.h>
#include <osmocom/core/rate_ctr.h>
#include <osmocom/core/talloc.h>

#include <osmocom/netif/ipa.h>

#include <osmocom/sccp/sccp_types.h>
#include <osmocom/sigtran/osmo_ss7.h>
#include <osmocom/sigtran/protocol/m3ua.h>
#include <osmocom/sigtran/protocol/sua.h>
#include <osmocom/sigtran/protocol/mtp.h>
#include <osmocom/sigtran/sccp_sap.h>
#include <osmocom/tcap/OCTET_STRING.h>
#include <osmocom/tcap/TCAP_TCMessage.h>
#include <osmocom/tcap/tcap.h>

#include "mtp3_hmrt.h"
#include "ss7_as.h"
#include "sccp_internal.h"
#include "ss7_asp.h"
#include "ss7_internal.h"
#include "ss7_vty.h"
#include "tcap_as_loadshare.h"
#include "tcap_trans_tracking.h"
#include "xua_internal.h"

#define OTID_SET 1 << 0
#define DTID_SET 1 << 1

struct tcap_parsed {
	TCAP_TCMessage_PR present;
	uint32_t otid;
	uint32_t dtid;
};

/* Obtain TID in 32BE format from octetstring.
* returns 0 on success, negative on error. */
static int tcap_id_from_octet_str(uint32_t *tid, const OCTET_STRING_t *src)
{
	switch (src->size) {
	case 4:
		*tid = osmo_load32be(src->buf);
		break;
	case 3:
		*tid = load_24be(src->buf);
		break;
	case 2:
		*tid = osmo_load16be(src->buf);
		break;
	case 1:
		*tid = src->buf[0];
		break;
	default:
		LOGP(DLTCAP, LOGL_NOTICE, "Rx TCAP message with unexpected TID length %zu\n",
		     src->size);
		*tid = 0;
		return -EINVAL;
	}

	return 0;
}

/* returns negative on error, mask with any/both OTID_SET|DTID_SET on success */
static int parse_tcap(struct osmo_ss7_as *as, const uint8_t *data, size_t len, struct tcap_parsed *ids)
{
	int rc;
	struct TCAP_TCMessage tcap;
	struct TCAP_TCMessage *tcapmsg = &tcap;

	OSMO_ASSERT(ids);

	rc = osmo_asn1_tcap_TCMessage_decode(tcapmsg, data, len, as);
	if (rc < 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Error decoding TCAP message rc: %d, message: %s\n",
		       rc, osmo_hexdump(data, len));
		goto free_asn;
	}

	ids->present = tcapmsg->present;
	switch (tcapmsg->present) {
	case TCAP_TCMessage_PR_begin:
	{
		TCAP_Begin_t part = tcapmsg->choice.begin;
		if ((rc = tcap_id_from_octet_str(&ids->otid, &part.otid)) < 0)
			goto free_asn;
		rc = OTID_SET;
		break;
	}
	case TCAP_TCMessage_PR_continue:
	{
		TCAP_Continue_t part = tcapmsg->choice.Continue;
		if ((rc = tcap_id_from_octet_str(&ids->otid, &part.otid)) < 0)
			goto free_asn;
		if ((rc = tcap_id_from_octet_str(&ids->dtid, &part.dtid)) < 0)
			goto free_asn;
		rc = OTID_SET | DTID_SET;
		break;
	}
	case TCAP_TCMessage_PR_end:
	{
		TCAP_End_t part = tcapmsg->choice.end;
		if ((rc = tcap_id_from_octet_str(&ids->dtid, &part.dtid)) < 0)
			goto free_asn;
		rc = DTID_SET;
		break;
	}
	case TCAP_TCMessage_PR_abort:
	{
		TCAP_Abort_t part = tcapmsg->choice.abort;
		if ((rc = tcap_id_from_octet_str(&ids->dtid, &part.dtid)) < 0)
			goto free_asn;
		rc = DTID_SET;
		break;
	}
	/* No TID present */
	case TCAP_TCMessage_PR_unidirectional:
		rc = 0;
		break;
	default:
		rc = -EINVAL;
		break;
	}

free_asn:
	osmo_asn1_tcap_TCMessage_free_contents(tcapmsg);
	return rc;
}

static inline uint32_t tcap_gen_hash(uint32_t pc, uint8_t ssn)
{
	ssn ^= ((pc >> 24) & 0xff);
	return ((uint32_t)ssn << 24) | (pc & 0xffffff);
}

static inline uint64_t tcap_gen_hash_addr(const struct osmo_sccp_addr *addr)
{
	uint8_t ssn = 0;
	uint32_t pc = 0xffffffff;

	if (addr->presence & OSMO_SCCP_ADDR_T_PC)
		pc = addr->pc;

	if (addr->presence & OSMO_SCCP_ADDR_T_SSN)
		ssn = addr->ssn;

	return tcap_gen_hash(pc, ssn);
}

/* TODO: potential optimisation:
 * Use a sorted list under the hash (tid_range{hash(pc, ssn, tcrng_entry)} -> (struct tcrng_entry {hlist, tid_start, tid_end})
 */
static struct osmo_ss7_asp *tcap_hlist_get(const struct osmo_ss7_as *as, uint32_t pc, uint8_t ssn, uint32_t tid)
{
	struct tcap_range *tcrng;
	struct osmo_ss7_asp *asp = NULL;

	hash_for_each_possible(as->tcap.tid_ranges, tcrng, list, tcap_gen_hash(pc, ssn)) {
		if (tcrng->pc != pc || tcrng->ssn != ssn)
			continue;

		if (tcap_range_matches(tcrng, tid)) {
			asp = tcrng->asp;
			break;
		}
	}

	return asp;
}

struct osmo_ss7_asp *tcap_as_asp_find_by_tcap_id(
		struct osmo_ss7_as *as,
		struct osmo_sccp_addr *calling_addr,
		struct osmo_sccp_addr *called_addr,
		uint32_t otid)
{
	struct osmo_ss7_asp *asp = NULL;

	uint8_t ssn = 0;
	uint32_t pc = TCAP_PC_WILDCARD;

	if (called_addr->presence & OSMO_SCCP_ADDR_T_PC)
		pc = called_addr->pc;

	if (called_addr->presence & OSMO_SCCP_ADDR_T_SSN)
		ssn = called_addr->ssn;

	/* check full range of PC/SSN */
	if (as->tcap.contains_pc && as->tcap.contains_ssn) {
		asp = tcap_hlist_get(as, pc, ssn, otid);
		if (asp)
			return asp;
	}

	/* check with PC wildcard */
	if (as->tcap.contains_ssn) {
		asp = tcap_hlist_get(as, TCAP_PC_WILDCARD, ssn, otid);
		if (asp)
			return asp;
	}

	/* check with SSN wildcard */
	if (as->tcap.contains_pc) {
		asp = tcap_hlist_get(as, pc, TCAP_SSN_WILDCARD, otid);
		if (asp)
			return asp;
	}

	/* check with PC/SSN wildcard */
	return tcap_hlist_get(as, TCAP_PC_WILDCARD, TCAP_SSN_WILDCARD, otid);
}

static struct tcap_range *tcap_overlap_tid(struct osmo_ss7_as *as, uint32_t pc, uint8_t ssn,
			      uint32_t tid_start, uint32_t tid_end)
{
	struct tcap_range *tcrng;

	hash_for_each_possible(as->tcap.tid_ranges, tcrng, list, tcap_gen_hash(pc, ssn)) {
		if (tcrng->pc != pc || tcrng->ssn != ssn)
			continue;

		if (tcap_range_overlaps(tcrng, tid_start, tid_end))
			return tcrng;
	}

	return NULL;
}


/* Select a TCAP-enabled ASP in round-robin fashion */
static struct osmo_ss7_asp *select_asp_tcap_enabled_rr(struct osmo_ss7_as *as)
{
	struct ss7_as_asp_assoc *assoc;

	for (unsigned int i = 0; i < as->num_assoc_asps; i++) {
		assoc = ss7_as_asp_assoc_llist_round_robin(as, &as->tcap.last_asp_idx_sent);
		if (assoc && osmo_ss7_asp_active(assoc->asp) &&
		    assoc->asp->tcap.enabled &&
		    assoc->asp->tcap.accept_new_trans)
			return assoc->asp;
	}
	return NULL;
}

static bool ssn_contains_tcap(uint8_t ssn)
{
	switch (ssn) {
	case OSMO_SCCP_SSN_MAP:
	case OSMO_SCCP_SSN_HLR:
	case OSMO_SCCP_SSN_VLR:
	case OSMO_SCCP_SSN_MSC:
	case OSMO_SCCP_SSN_EIR:
	case OSMO_SCCP_SSN_AUC:
	case OSMO_SCCP_SSN_TC_TEST:
	case OSMO_SCCP_SSN_GMLC_MAP:
	case OSMO_SCCP_SSN_CAP:
	case OSMO_SCCP_SSN_gsmSCF_MAP:
	case OSMO_SCCP_SSN_SIWF_MAP:
	case OSMO_SCCP_SSN_SGSN_MAP:
	case OSMO_SCCP_SSN_GGSN_MAP:
		/* SSNs known to use TCAP */
		return true;
	default:
		return false;
	}
}

/** Traffic from the TCAP ASP -> AS -> osmo-stp, only used to update transaction tracking
 *
 * @param as
 * @param asp asp sent the \ref sccp_msg message towards osmo-stp
 * @param opc M3UA opc
 * @param dpc M3UA DPC
 * @param sccp_msg pointer to a msg.
 * @return 0 on successful handling (TCAP fully processed, non-TCAP ignored), < 0 on error cases (missing IE, decoding errors)
 */
int tcap_as_rx_sccp_asp(struct osmo_ss7_as *as, struct osmo_ss7_asp *asp, uint32_t opc, uint32_t dpc, struct msgb *sccp_msg)
{
	struct tcap_parsed parsed = {};
	struct xua_msg_part *ie_data;
	struct osmo_sccp_addr calling_addr, called_addr;
	int rc;
	struct xua_msg *sua = osmo_sccp_to_xua(sccp_msg);
	if (!sua) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP message\n");
		rc = -1;
		goto out;
	}

	/* TCAP uses only connectionless SCCP messages */
	if (sua->hdr.msg_class != SUA_MSGC_CL && sua->hdr.msg_class != SUA_CL_CLDT) {
		rc = 0;
		goto out;
	}

	rc = sua_addr_parse(&calling_addr, sua, SUA_IEI_SRC_ADDR);
	if (rc < 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP Source Address\n");
		rc = -3;
		goto out;
	}

	/* retrieve + decode destination address */
	rc = sua_addr_parse(&called_addr, sua, SUA_IEI_DEST_ADDR);
	if (rc < 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP Destination Address\n");
		rc = -4;
		goto out;
	}

	if (!ssn_contains_tcap(called_addr.ssn)) {
		/* No TCAP */
		rc = 0;
		goto out;
	}

	/* retrieve the SCCP payload (actual encoded TCAP data) */
	ie_data = xua_msg_find_tag(sua, SUA_IEI_DATA);
	if (!ie_data) {
		rc = -6;
		goto out;
	}

	rc = parse_tcap(as, ie_data->dat, ie_data->len, &parsed);
	if (rc <= 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Failed get TCAP otid/dtid.\n");
		rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_DECODE_FAILURE);
		rc = -7;
		goto out;
	}

	rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_DECODE_SUCCESS);
	LOGPAS(as, DLTCAP, LOGL_INFO, "Looking up transaction for type 0x%02x, otid=%u dtid=%u\n", parsed.present, parsed.otid, parsed.dtid);
	/* TCAP messages towards the IPAC nodes */
	switch (parsed.present) {
	case TCAP_TCMessage_PR_begin:
		if (!(rc & OTID_SET)) {
			/* FIXME: failure case */
			rc = -8;
			goto out;
		}

		tcap_trans_track_begin(as, asp, &calling_addr, &parsed.otid, &called_addr, NULL);
		break;
	case TCAP_TCMessage_PR_continue:
		if (!((rc & OTID_SET) && (rc & DTID_SET))) {
			/* FIXME: failure case */
			rc = -8;
			goto out;
		}

		/* only hit/update the transaction tracking */
		tcap_trans_track_continue(as, &calling_addr, &parsed.otid, &called_addr, &parsed.dtid);
		break;
	case TCAP_TCMessage_PR_abort:
	case TCAP_TCMessage_PR_end:
		if (!(rc & DTID_SET)) {
			/* FIXME: failure case */
			rc = -8;
			goto out;
		}

		/* only hit/update the transaction tracking */
		tcap_trans_track_end(as, &calling_addr, NULL, &called_addr, &parsed.dtid);
		break;
	case TCAP_TCMessage_PR_unidirectional:
	case TCAP_TCMessage_PR_NOTHING:
	default:
		/* TODO: what to do with those messages? */
		rc = -9;
		goto out;
	}

	rc = 0;

out:
	xua_msg_free(sua);
	return rc;
}

/** Send UDTS to indicate that the originating UDT could not be delivered to its destination
  * @param as
  * @param orig_mtp MTP routing information of the originating message (message that could not be delivered)
  * @param orig_sua Originating message that could not be delivered
  * @param cause_code the return cause of the UDTS
  * @return 0 on success, negative on error
*/
static int send_back_udts(struct osmo_ss7_as *as,
			  const struct ss7_mtp3_rtlabel *orig_mtp3_rtlb,
			  const struct xua_msg *orig_sua,
			  uint8_t cause_code)
{
	struct msgb *msg;
	struct xua_msg *sua;
	int rc = -EINVAL;
	uint32_t spare_proto = 0;
	struct osmo_mtp_transfer_param new_mtp;
	uint32_t rctx;

	if (!xua_msg_get_u32p(orig_sua, SUA_IEI_PROTO_CLASS, &spare_proto))
		return -EINVAL;

	/* Check if Return on Error is set */
	if ((spare_proto & 0xf0) != 0x80)
		return 0;

	struct xua_msg_part *rctx_ie = xua_msg_find_tag(orig_sua, SUA_IEI_ROUTE_CTX);
	if (rctx_ie)
		rctx = xua_msg_part_get_u32(rctx_ie);
	else
		rctx = 0; /* Routing Context should be there as per proto... */

	sua = sua_gen_cldr(orig_sua, rctx, cause_code);
	if (!sua)
		return -ENOMEM;

	LOGPAS(as, DLTCAP, LOGL_INFO, "Tx UDTS: %s\n", xua_msg_dump(sua, &xua_dialect_sua));

	msg = osmo_sua_to_sccp(sua);
	if (!msg) {
		rc = -ENOMEM;
		goto free_sua;
	}

	/* Build MTP3 transfer params with swapped OPC and DPC: */
	new_mtp.opc = orig_mtp3_rtlb->rtlabel.dpc;
	new_mtp.dpc = orig_mtp3_rtlb->rtlabel.opc;
	new_mtp.sls = orig_mtp3_rtlb->rtlabel.sls;
	new_mtp.sio = orig_mtp3_rtlb->sio;
	mtp3_hmrt_mtp_xfer_request_l4_to_l3(as->inst, &new_mtp, msgb_data(msg), msgb_length(msg));
	msgb_free(msg);
free_sua:
	xua_msg_free(sua);
	return rc;
}

/*! When a TCAP message can't be routed by TID or session cache and
 *  unroutable_tcap_msg == SS7_AS_TCPA_UNROUTABLE_ROUTE_FALLBACK, route to a different DPC.
 *
 * \param[in] as
 * \param[in] mtp MTP routing information
 * \param[in] sccp_msg the SCCP message.
 * \return 0 on success or -ENOKEY
 */
static int asp_loadshare_tcap_route_fallback(struct osmo_ss7_as *as,
					     const struct ss7_mtp3_rtlabel *orig_mtp3_rtlb,
					     const struct msgb *sccp_msg)
{
	struct osmo_mtp_transfer_param new_mtp;
	int rc = 0;

	new_mtp.opc = orig_mtp3_rtlb->rtlabel.opc;
	new_mtp.dpc = as->cfg.loadshare.tcap.unroutable_tcap_fallback_dpc;
	new_mtp.sls = orig_mtp3_rtlb->rtlabel.sls;
	new_mtp.sio = orig_mtp3_rtlb->sio;

	/* l2 contains the sccp message */
	rc = mtp3_hmrt_mtp_xfer_request_l4_to_l3(as->inst, &new_mtp, msgb_l2(sccp_msg), msgb_l2len(sccp_msg));
	if (!rc)
		return -ENOKEY;

	return 0;
}

/*! When a TCAP MSU from an ongoing session (TCAP != Begin) could not be routed either by the TCAP session tracking or
 *  by the TID range, such messages will be passed to this function.
 *
 * \param[out] rasp the new ASP where the TCAP MSU should be send out (can be NULL)
 * \param[in] as the AS to which this MSU was routed to
 * \param[in] mtp
 * \param[in] sccp_msg
 * \return 0 on success and asp is set, < 0 on error, > 0 when message is routed elsewhere
 */
static int asp_loadshare_tcap_handle_unroutable(struct osmo_ss7_asp **rasp,
						struct osmo_ss7_as *as,
						const struct ss7_mtp3_rtlabel *mtp3_rtlb,
						const struct msgb *sccp_msg)
{
	struct osmo_ss7_asp *asp = NULL;
	int rc = -ENOKEY;

	OSMO_ASSERT(rasp);

	rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_FALLBACK_HANDLE);

	switch (as->cfg.loadshare.tcap.unroutable_tcap_msg) {
	case SS7_AS_TCAP_UNROUTABLE_LOAD_SHARE_AS:
		/* RFC3868 A.3.1 Connectionless Transport:
		 * "load sharing is only possible for the first message in a
		 * TCAP dialogue (TC_Begin, TC_Query, TC_Unidirectional) [...]
		 * unless the ASPs are able to share state and maintain sequenced
		 * delivery.  To this end, the SGP needs to know the TID
		 * allocation policy of the ASPs in a single AS".
		 *
		 * Hence, if UNROUTABLE_LOAD_SHARE_AS is configured, allocation
		 * policy "State sharing" at the peer is assumed. */
		asp = select_asp_tcap_enabled_rr(as);
		if (asp) {
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_FALLBACK_ROUNDROBIN);
			rc = 0;
		}
		break;
	case SS7_AS_TCAP_UNROUTABLE_ROUTE_FALLBACK:
		/* RFC3868 A.2:
		*  "Replicated relay points: in normal circumstances, the path
		*  from SEP to ASP will always go via the same SGP when
		*  in-sequence-delivery is requested.  However, linkset failures
		*  may cause MTP to reroute to the other SG." */
		/* No ASP selection. Try to route the SCCP msg to the fallback DPC */

		rc = asp_loadshare_tcap_route_fallback(as, mtp3_rtlb, sccp_msg);
		if (!rc) {
			/* asp_loadshare_tcap_route_fallback() returns 0 on success, but rc = 0 would
			 * require a valid asp.
			 * Use rc > 0, so asp_loadshare_tcap_sccp() will drop further handling and free the message. */
			rc = 1;
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_FALLBACK_ROUTE);
		}
		break;
	case SS7_AS_TCAP_UNROUTABLE_REJECT_UDTS:
		/* RFC3868 4.7.3.1 TCAP traffic:
		 * "If an ASP is not available, the SG may generate (X)UDTS
		 * "routing failure", if the return option is used." */
		rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_FALLBACK_UDTS);
		/* fall-through */
	default:
		/* default case, asp stays NULL, will reject when returning -ENOKEY */
		rc = -ENOKEY;
		break;
	}

	*rasp = asp;
	return rc;
}

/*! Traffic STP -> AS -> ASP (Tx path) Loadshare towards the TCAP routing AS
 *
 * \param[out] rasp the selected ASP if any, can be NULL
 * \param[in] as
 * \param[in] opc the OPC from MTP
 * \param[in] dpc the DPC from MTP
 * \param[in] mtp MTP routing information
 * \param[in] sccp_msg the SCCP message. Callee takes ownership.
 * \return 0: on succcess (msg handled by the callee),
 *	   -EPROTONOSUPPORT: let caller (regular loadsharing) handle those.
 */
static int asp_loadshare_tcap_sccp(struct osmo_ss7_asp **rasp, struct osmo_ss7_as *as,
				   const struct ss7_mtp3_rtlabel *mtp3_rtlabel, struct msgb *sccp_msg)
{
	struct tcap_parsed parsed = {};
	struct xua_msg *sua;
	struct xua_msg_part *ie_data;
	struct osmo_sccp_addr calling_addr, called_addr;
	struct osmo_ss7_asp *asp = NULL;
	int rc;

	OSMO_ASSERT(rasp);

	/* decode SCCP and convert to a SUA/xUA representation */
	sua = osmo_sccp_to_xua(sccp_msg);
	if (!sua) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP message\n");
		rc = -EPROTONOSUPPORT;
		goto out_free_msgb;
	}

	/* TCAP uses only connectionless SCCP messages */
	if (sua->hdr.msg_class != SUA_MSGC_CL) {
		/* ignoring packets */
		rc = -EPROTONOSUPPORT;
		goto out_free_sua;
	}

	rc = sua_addr_parse(&calling_addr, sua, SUA_IEI_SRC_ADDR);
	if (rc < 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP Source Address\n");
		goto out_free_sua;
	}

	rc = sua_addr_parse(&called_addr, sua, SUA_IEI_DEST_ADDR);
	if (rc < 0) {
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Unable to parse SCCP Destination Address\n");
		goto out_free_sua;
	}

	if (!(called_addr.presence & OSMO_SCCP_ADDR_T_SSN) || !ssn_contains_tcap(called_addr.ssn)) {
		/* No tcap, return NULL */
		rc = -EPROTONOSUPPORT;
		goto out_free_sua;
	}

	/* retrieve the SCCP payload (TCAP data) */
	ie_data = xua_msg_find_tag(sua, SUA_IEI_DATA);
	if (!ie_data) {
		rc = -ENODATA;
		goto out_free_sua;
	}

	rc = parse_tcap(as, ie_data->dat, ie_data->len, &parsed);
	LOGPAS(as, DLTCAP, LOGL_DEBUG, "TCAP decoded rc=%d, msg=0x%02x, otid=%u dtid=%u\n",
	       rc, parsed.present, parsed.otid, parsed.dtid);

	if (rc <= 0) {
		rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_DECODE_FAILURE);
		LOGPAS(as, DLTCAP, LOGL_NOTICE, "Failed parse TCAP message to retrieve otid/dtid.\n");
		rc = -EINVAL;
		goto out_free_sua;
	}
	rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_DECODE_SUCCESS);

	/* Handle UDTS message */
	if (sua->hdr.msg_type == SUA_CL_CLDR) {
		uint32_t *otid = NULL, *dtid = NULL;
		if (rc & OTID_SET)
			otid = &parsed.otid;
		if (rc & DTID_SET)
			dtid = &parsed.dtid;

		/* Do not error out - either forward the UDTS or drop it */
		rc = 0;

		/* Address/tid needs to be swapped since the UDTS contains the TCAP message we originally forwarded the other way, not an answer */
		struct tcap_trans_track_entry *entry = tcap_trans_track_entry_find(as, &calling_addr, dtid, &called_addr, otid);
		if (entry)
			asp = entry->asp;
		if (!asp && otid)
			asp = tcap_as_asp_find_by_tcap_id(as, &called_addr, &calling_addr, *otid);
		if (!asp)
			LOGPAS(as, DLTCAP, LOGL_NOTICE, "Could not find an ASP for UDTS with otid %u/dtid %u\n", parsed.otid, parsed.dtid);

		goto out_free_sua;
	}

	/* TCAP messages towards the IPA nodes */
	switch (parsed.present) {
	case TCAP_TCMessage_PR_begin:
		if (!(rc & OTID_SET)) {
			rc = -EINVAL;
			goto out_free_sua;
		}

		/* RFC3868 4.7.3.1 TCAP traffic:
		 * "Messages not containing a destination (or "responding") TID, i.e.,
		 * Query, Begin, Unidirectional, are loadshared among the available
		 * ASPs.  Any scheme permitting a fair load distribution among the ASPs
		 * is allowed (e.g., round robin)." */
		asp = select_asp_tcap_enabled_rr(as);
		if (asp) {
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_LOAD_SHARE_SUCCESS);
		} else {
			/* Couldn't find a suitable canditate */
			LOGPAS(as, DLTCAP, LOGL_DEBUG, "Couldn't find a suitable canditate for TCAP Begin otid %u\n", parsed.otid);
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_LOAD_SHARE_FAILURE);
			rc = -ENOKEY;
			goto out_free_sua;
		}

		tcap_trans_track_begin(as, asp, &called_addr, NULL, &calling_addr, &parsed.otid);
		rc = 0;
		break;
	case TCAP_TCMessage_PR_continue:
		if (!((rc & OTID_SET) && (rc & DTID_SET))) {
			rc = -EINVAL;
			goto out_free_sua;
		}

		/* RFC3868 4.7.3.1 TCAP traffic:
		 * "When a destination TID is present, the SG extracts the label and
		 * selects the ASP that corresponds with it." */
		asp = tcap_trans_track_continue(as, &called_addr, &parsed.dtid, &calling_addr, &parsed.otid);
		if (asp)
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_TRACK_HIT);
		else {
			LOGPAS(as, DLTCAP, LOGL_INFO, "Couldn't find cached ASP for TCAP Continue, dtid %u/otid %u, using tcap route", parsed.dtid, parsed.otid);
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_TRACK_MISS);
			asp = tcap_as_asp_find_by_tcap_id(as, &calling_addr, &called_addr, parsed.dtid);
			if (!asp) {
				/* Couldn't find a matching TCAP endpoint for an ongoing session */
				rc = asp_loadshare_tcap_handle_unroutable(&asp, as, mtp3_rtlabel, sccp_msg);
				if (rc)
					goto out_free_sua;

				if (!asp) {
					rc = -ENOKEY;
					goto out_free_sua;
				}
			}

			tcap_trans_track_entry_create(as, asp, &called_addr, &parsed.dtid, &calling_addr, &parsed.otid);
		}

		rc = 0;
		break;
	case TCAP_TCMessage_PR_abort:
	case TCAP_TCMessage_PR_end:
		if (!(rc & DTID_SET)) {
			/* FIXME: failure case */
			rc = -EINVAL;
			goto out_free_sua;
		}

		asp = tcap_trans_track_end(as, &called_addr, &parsed.dtid, &calling_addr, NULL);
		if (asp)
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_TRACK_HIT);
		else {
			LOGPAS(as, DLTCAP, LOGL_INFO, "Couldn't find cached ASP for TCAP End, dtid %u, using tcap route\n", parsed.dtid);
			rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_TRACK_MISS);
			asp = tcap_as_asp_find_by_tcap_id(as, &calling_addr, &called_addr, parsed.dtid);
			if (!asp) {
				/* Couldn't find a matching TCAP endpoint for an ongoing session */
				rc = asp_loadshare_tcap_handle_unroutable(&asp, as, mtp3_rtlabel, sccp_msg);
				if (rc)
					goto out_free_sua;

				if (!asp) {
					rc = -ENOKEY;
					goto out_free_sua;
				}
			}
			/* Don't create an entry for an End */
		}

		rc = 0;
		break;
	case TCAP_TCMessage_PR_unidirectional:
	case TCAP_TCMessage_PR_NOTHING:
	default:
		/* Ignore, let regular loadsharing handle those */
		rc = -EPROTONOSUPPORT;
		break;
	}
out_free_sua:
	if (rc == -ENOKEY)
		rate_ctr_inc2(as->ctrg, SS7_AS_CTR_TCAP_ASP_FAILED);

	/* RFC3868 4.7.3: "If an ASP is not available, the SG may generate (X)UDTS "routing failure",
	 * if the return option is used."
	 * See also ITU Q.714 4.2 */
	if (rc < 0 && rc != -EPROTONOSUPPORT) {
		send_back_udts(as, mtp3_rtlabel, sua, SCCP_RETURN_CAUSE_SUBSYSTEM_FAILURE);
		rc = 0;
	}
	xua_msg_free(sua);
out_free_msgb:
	msgb_free(sccp_msg);
	*rasp = asp;
	return rc;
}

/*! Entrypoint for M3UA messages towards the TCAP nodes
 *
 * @param[out] asp Result pointer of the selected asp. Set to NULL if return code is != 0
 * @param[in] as
 * @param[in] xua
 * @return 0: on succcess (msg handled by the callee),
 *	   -EPROTONOSUPPORT: let caller (regular loadsharing) handle those.
 */
/* return 0 and asp is set */
int tcap_as_select_asp_loadshare(struct osmo_ss7_asp **asp, struct osmo_ss7_as *as, const struct xua_msg *xua)
{
	uint8_t service_ind = MTP_SIO_SI(xua->mtp.sio);
	struct xua_msg_part *m3ua_data_ie;
	struct msgb *sccp_msg;
	uint8_t *cur;

	OSMO_ASSERT(asp);
	*asp = NULL;

	if (service_ind != MTP_SI_SCCP)
		return -EPROTONOSUPPORT;

	/* we only care about actual M3UA data transfer messages */
	if (xua->hdr.msg_class != M3UA_MSGC_XFER || xua->hdr.msg_type != M3UA_XFER_DATA)
		return -EPROTONOSUPPORT;

	/* we only care about SCCP as higher layer protocol.
	 * extract the SCCP payload and convert to a msgb */
	m3ua_data_ie = xua_msg_find_tag(xua, M3UA_IEI_PROT_DATA);
	if (!m3ua_data_ie) {
		LOGPAS(as, DLTCAP, LOGL_ERROR, "Couldn't find M3UA protocol data\n");
		return -EPROTONOSUPPORT;
	}

	sccp_msg = msgb_alloc(m3ua_data_ie->len, "loadshare_tcap");
	if (!sccp_msg) {
		LOGPAS(as, DLTCAP, LOGL_ERROR, "Unable to allocate SCCP message buffer\n");
		return -ENOMEM;
	}
	cur = msgb_put(sccp_msg, m3ua_data_ie->len);
	memcpy(cur, m3ua_data_ie->dat, m3ua_data_ie->len);
	sccp_msg->l2h = cur +  sizeof(struct m3ua_data_hdr);

	return asp_loadshare_tcap_sccp(asp, as, &xua->mtp, sccp_msg);
}

enum ipa_tcap_routing_msg_types {
	MT_TID_ADD_RANGE	= 0x01,
	MT_TID_ACK		= 0x02,
	MT_TID_NACK		= 0x03,
	MT_TID_ACCEPT_NEW_TRANS = 0x04,
};

enum ipa_tcap_routing_nack_error {
	NACK_ERR_SYS_FAILURE	= 0x01, /* system failure */
	NACK_ERR_EALREADY	= 0x72, /* already in use */
};

struct ipa_tcap_routing_hdr {
	uint8_t mt;
	uint32_t seq;
	uint8_t data[0];
} __attribute__((packed));

/* This message is similar to provided "TID Label" in SUA ASP ACTIVATE,
 * since there's no ASP management messages such as ASP ACTIVATE in IPA.
 *
 * RFC3868 A.3.1: "Fixed range of TIDs per ASP in the AS. [...]
 * This information may be provisioned in the SG, or may be dynamically
 * exchanged via the ASP_Active message."
 * See also RFC3868 4.7.2.1. Association Setup, ASP going active
 */
struct ipa_tcap_routing_add_range {
	uint32_t tid_start;
	uint32_t tid_end;
	uint32_t pc;
	uint8_t ssn;
} __attribute__((packed));

struct ipa_tcap_routing_nack {
	uint8_t err;
} __attribute__((packed));

/* Controls if the ASP may receive new transaction (TCAP Begin).
 *
 * When the ASP disabled new transaction, it still receive TCAP transactions which matches
 * the DTID (TCAP Continue/End) or if transaction tracking matches an ongoing transaction. */
struct ipa_tcap_routing_accept_new_trans {
	uint8_t accept;
} __attribute__((packed));

static struct msgb *ipa_tcap_routing_alloc(uint32_t seq_nr, uint8_t mt)
{
	struct ipa_tcap_routing_hdr hdr = {
		.mt = mt,
		.seq = osmo_htonl(seq_nr),
	};

	struct msgb *msg = osmo_ipa_msg_alloc(16);
	if (!msg)
		return NULL;

	void *dst = msgb_put(msg, sizeof(hdr));
	memcpy(dst, &hdr, sizeof(hdr));

	return msg;
}

static int ipa_tx_tcap_routing_ack(struct osmo_ss7_asp *asp, uint32_t seq_nr)
{
	struct msgb *msg = ipa_tcap_routing_alloc(seq_nr, MT_TID_ACK);
	if (!msg)
		return -ENOMEM;

	osmo_ipa_msg_push_headers(msg, IPAC_PROTO_OSMO, IPAC_PROTO_EXT_TCAP_ROUTING);
	return osmo_ss7_asp_send(asp, msg);
}

static int ipa_tx_tcap_routing_nack(struct osmo_ss7_asp *asp, uint32_t seq_nr, uint8_t err_code)
{
	struct msgb *msg = ipa_tcap_routing_alloc(seq_nr, MT_TID_NACK);
	if (!msg)
		return -ENOMEM;

	msgb_put_u8(msg, err_code);

	osmo_ipa_msg_push_headers(msg, IPAC_PROTO_OSMO, IPAC_PROTO_EXT_TCAP_ROUTING);
	return osmo_ss7_asp_send(asp, msg);
}

/** Entrypoint for IPA TCAP Routing messages, parses and handles those
 *
 * @param asp
 * @param msg the message buffer. It is kept owned by the caller.
 * @return 0 on success
 */
int ipa_rx_msg_osmo_ext_tcap_routing(struct osmo_ss7_asp *asp, struct msgb *msg)
{
	int rc = 0;
	struct osmo_ss7_as *as;
	struct ipa_tcap_routing_hdr *hdr;
	enum ipa_tcap_routing_msg_types routing_msg;

	if (cs7_role != CS7_ROLE_SG) {
		LOGPASP(asp, DLTCAP, LOGL_ERROR,
			"Rx unexpected OSMO IPA EXT TCAP ROUTING msg in role != CS7_ROLE_SG! Closing connection.\n");
		rc = -ENOENT;
		goto err_close;
	}

	/* in the IPA case, we assume there is a 1:1 mapping between the
	 * ASP and the AS.  An AS without ASP means there is no
	 * connection, and an ASP without AS means that we don't (yet?)
	 * know the identity of the peer */
	as = ss7_asp_get_first_as(asp);
	if (!as) {
		LOGPASP(asp, DLTCAP, LOGL_ERROR, "Rx message for IPA ASP without AS?! Closing connection.\n");
		rc = -ENOENT;
		goto err_close;
	}

	/* pull the IPA and OSMO_EXT header */
	hdr = (struct ipa_tcap_routing_hdr *) msgb_data(msg);
	if (msgb_length(msg) < sizeof(struct ipa_tcap_routing_hdr)) {
		LOGPASP(asp, DLTCAP, LOGL_ERROR, "TCAP routing message too short. Closing connection.\n");
		rc = -EINVAL;
		goto err_close;
	}

	if (!as->cfg.loadshare.tcap.enabled || as->cfg.mode != OSMO_SS7_AS_TMOD_LOADSHARE)
		LOGPASP(asp, DLTCAP, LOGL_NOTICE, "Wrong traffic mode %s on AS %s will not use TCAP Ranges\n",
			osmo_ss7_as_traffic_mode_name(as->cfg.mode), as->cfg.name);

	routing_msg = (enum ipa_tcap_routing_msg_types) hdr->mt;
	switch (routing_msg) {
	case MT_TID_ADD_RANGE: {
		struct tcap_range *tcrng;
		struct ipa_tcap_routing_add_range tcar = {};

		if (msgb_length(msg) < sizeof(*hdr) + sizeof(struct ipa_tcap_routing_add_range)) {
			LOGPASP(asp, DLTCAP, LOGL_ERROR, "TCAP Add Range message is too small\n");
			rc = -EINVAL;
			goto err_close;
		}

		msgb_pull(msg, sizeof(*hdr));

		tcar.tid_start = msgb_pull_u32(msg);
		tcar.tid_end = msgb_pull_u32(msg);
		tcar.pc = msgb_pull_u32(msg);
		tcar.ssn = msgb_pull_u8(msg);

		LOGPASP(asp, DLTCAP, LOGL_INFO, "Rx: TCAP Add Range command: seq: %u pc: %u ssn: %u [%u-%u]\n", osmo_ntohl(hdr->seq), tcar.pc, tcar.ssn, tcar.tid_start, tcar.tid_end);

		/* RFC3868 4.7.2.1 "The SG has to perform some trivial plausibility checks on the parameters" */
		tcrng = tcap_overlap_tid(as, tcar.pc, tcar.ssn, tcar.tid_start, tcar.tid_end);
		if (tcrng) {
			LOGPASP(asp, DLTCAP, LOGL_ERROR, "New TCAP Range overlaps with existing range to ASP %s [%u-%u]. Rejecting Add Range Command seq: %u pc: %u ssn: %u [%u-%u]\n",
				tcrng->asp->cfg.name, tcrng->tid_start, tcrng->tid_end, osmo_ntohl(hdr->seq), tcar.pc, tcar.ssn, tcar.tid_start, tcar.tid_end);
			rc = ipa_tx_tcap_routing_nack(asp, osmo_ntohl(hdr->seq), NACK_ERR_EALREADY);
			goto out;
		}

		tcrng = tcap_range_alloc(as, asp, tcar.tid_start, tcar.tid_end, tcar.pc, tcar.ssn);
		if (!tcrng) {
			LOGPASP(asp, DLTCAP, LOGL_ERROR, "TCAP Add Range: failed to allocate memory\n");
			rc = ipa_tx_tcap_routing_nack(asp, osmo_ntohl(hdr->seq), NACK_ERR_SYS_FAILURE);
			goto out;
		}

		if (tcar.pc != TCAP_PC_WILDCARD)
			as->tcap.contains_pc = true;

		if (tcar.ssn != TCAP_SSN_WILDCARD)
			as->tcap.contains_ssn = true;

		asp->tcap.enabled = true;
		rc = ipa_tx_tcap_routing_ack(asp, osmo_ntohl(hdr->seq));
		break;
	}
	case MT_TID_ACCEPT_NEW_TRANS:
		if (msgb_length(msg) < sizeof(*hdr) + sizeof(struct ipa_tcap_routing_accept_new_trans)) {
			LOGPASP(asp, DLTCAP, LOGL_ERROR, "TCAP New Transaction message is too small\n");
			rc = -EINVAL;
			goto err_close;
		}

		msgb_pull(msg, sizeof(*hdr));

		asp->tcap.accept_new_trans = msgb_pull_u8(msg) & 0x1;
		if (asp->tcap.accept_new_trans)
			LOGPASP(asp, DLTCAP, LOGL_INFO,
				"TCAP New transaction message: ASP will receive new TCAP transactions\n");
		else
			LOGPASP(asp, DLTCAP, LOGL_INFO,
				"TCAP New transaction message: ASP won't receive new TCAP transactions\n");

		rc = ipa_tx_tcap_routing_ack(asp, osmo_ntohl(hdr->seq));
		break;
	case MT_TID_ACK: /* shouldn't received from other end */
	case MT_TID_NACK: /* shouldn't received from other end */
		LOGPASP(asp, DLTCAP, LOGL_INFO,
			"TCAP ACK / NACK message received, but not valid for this role. Closing connection.\n");
		rc = -EINVAL;
		goto err_close;
		break;
	default:
		LOGPASP(asp, DLTCAP, LOGL_INFO,
			"TCAP unknown routing message received. Closing connection.\n");
		rc = -EINVAL;
		goto err_close;
		break;
	}

out:
	return rc;

err_close:
	osmo_ss7_asp_disconnect(asp);
	return rc;
}

/* update the short cuts contains_pc & contains_ssn */
static void tcap_range_as_update_pc_ssn(struct osmo_ss7_as *as)
{
	int i;
	struct tcap_range *tcrng;
	struct hlist_node *tmp;

	bool check_pc = as->tcap.contains_pc;
	bool found_pc = false;
	bool check_ssn = as->tcap.contains_ssn;
	bool found_ssn = false;

	hash_for_each_safe(as->tcap.tid_ranges, i, tmp, tcrng, list) {
		if (!check_pc && !check_ssn)
			break;

		if (check_pc && tcrng->pc != TCAP_PC_WILDCARD) {
			check_pc = false;
			found_pc = true;
		}

		if (check_ssn && tcrng->ssn != TCAP_SSN_WILDCARD) {
			check_ssn = false;
			found_ssn = true;
		}
	}

	if (as->tcap.contains_pc)
		as->tcap.contains_pc = found_pc;

	if (as->tcap.contains_ssn)
		as->tcap.contains_ssn = found_ssn;
}

/** Create and alloc a new TCAP range entry
 *
 * @param[in] as
 * @param[in] asp
 * @param[in] tid_start
 * @param[in] tid_end
 * @param[in] pc
 * @param[in] ssn
 * @return the TCAP range entry or NULL
 */
struct tcap_range *tcap_range_alloc(struct osmo_ss7_as *as,
				    struct osmo_ss7_asp *asp,
				    uint32_t tid_start, uint32_t tid_end,
				    uint32_t pc,
				    uint8_t ssn)
{
	struct tcap_range *tcrng = talloc_zero(asp, struct tcap_range);

	if (!tcrng)
		return NULL;

	tcrng->asp = asp;
	tcrng->pc = pc;
	tcrng->ssn = ssn;
	tcrng->tid_start = tid_start;
	tcrng->tid_end = tid_end;

	hash_add(as->tcap.tid_ranges, &tcrng->list, tcap_gen_hash(pc, ssn));

	return tcrng;
}

/** Remove and free a single TCAP range entry
 *
 * @param[in] tcrng
 */
void tcap_range_free(struct tcap_range *tcrng)
{
	hash_del(&tcrng->list);
	talloc_free(tcrng);
}

/** Checks if a tid matches to a specific range
 *
 * @param tcrng
 * @param tid
 * @return true if tid is included in the range
 */
bool tcap_range_matches(const struct tcap_range *tcrng, uint32_t tid)
{
	return (tid >= tcrng->tid_start) && (tid <= tcrng->tid_end);
}

/** Checks if a tid range overlaps with another range
 *
 * @param a
 * @param tid_start
 * @param tid_end
 * @return
 */
bool tcap_range_overlaps(const struct tcap_range *a, uint32_t tid_start, uint32_t tid_end)
{
	struct tcap_range b = {
		.tid_start = tid_start,
		.tid_end = tid_end
	};

	return tcap_range_matches(&b, a->tid_start) || tcap_range_matches(&b, a->tid_end)
		|| tcap_range_matches(a, tid_start) || tcap_range_matches(a, tid_end);
}


static void tcap_cleanup_state(struct osmo_ss7_as *as, struct osmo_ss7_asp *asp)
{
	int i;
	struct tcap_range *tcrng;
	struct hlist_node *tmp;

	/* Update round robin state */
	ss7_as_del_asp_update_llist_round_robin(as, asp, &as->tcap.last_asp_idx_sent);

	tcap_trans_track_entries_free_by_asp(as, asp);
	hash_for_each_safe(as->tcap.tid_ranges, i, tmp, tcrng, list) {
		if (tcrng->asp == asp)
			tcap_range_free(tcrng);
	}

	if (as->tcap.contains_pc || as->tcap.contains_ssn)
		tcap_range_as_update_pc_ssn(as);

	/* Reset accept new transaction to default */
	asp->tcap.accept_new_trans = true;
}

/** When the ASP goes down
 *
 * @param[in] as
 * @param[in] asp
 */
void tcap_asp_down(struct osmo_ss7_asp *asp)
{
	struct ss7_as_asp_assoc *assoc;

	if (!asp->tcap.enabled)
		return;

	asp->tcap.enabled = false;

	llist_for_each_entry(assoc, &asp->assoc_as_list, asp_entry)
		tcap_cleanup_state(assoc->as, asp);
}

/** An AS becomes dissassociated from an ASP, ie. an ASP stops serving an AS
 *
 * @param[in] as
 * @param[in] asp
 */
void tcap_as_del_asp(struct osmo_ss7_as *as, struct osmo_ss7_asp *asp)
{
	if (!asp->tcap.enabled)
		return;

	asp->tcap.enabled = false;
	tcap_cleanup_state(as, asp);
}

void tcap_enable(struct osmo_ss7_as *as)
{
	if (as->cfg.loadshare.tcap.enabled)
		return;

	as->cfg.loadshare.tcap.enabled = true;
	tcap_trans_track_garbage_collect_start(as);
}

void tcap_disable(struct osmo_ss7_as *as)
{
	if (!as->cfg.loadshare.tcap.enabled)
		return;

	as->cfg.loadshare.tcap.enabled = false;
	as->tcap.contains_pc = false;
	as->tcap.contains_ssn = false;
	as->tcap.last_asp_idx_sent = NULL;
	tcap_trans_track_garbage_collect_stop(as);
	tcap_trans_track_entries_free_all(as);
}

void tcap_asp_init(struct osmo_ss7_asp *asp)
{
	asp->tcap.accept_new_trans = true;
}
