/* Capstone Disassembly Engine
 * Bounded multi-range data-flow analysis.
 *
 * This module is intentionally a thin streaming state machine over the
 * public Capstone iterator: it owns one detail-enabled handle and one
 * reusable decode scratch instruction, and produces at most one record at
 * a time. All cross-range state lives in the small segment/cursor arrays
 * described in cs_analysis.h.
 */

#include <capstone/cs_analysis.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct cs_analysis_segment {
	uint64_t addr; /* start address in the unified address space */
	const uint8_t *code; /* bytes, owned by one of the input ranges */
	size_t size; /* segment length in bytes */
	size_t range_index; /* input range that owns these bytes */
};

struct cs_analysis_session {
	cs_arch arch;
	cs_mode mode;
	cs_analysis_options opts;

	csh handle;
	cs_insn *insn; /* reused decoder scratch for the main sweep */
	cs_insn *probe; /* scratch for truncated-tail probes */

	cs_analysis_range *ranges;
	size_t nranges;
	size_t cap_ranges;

	struct cs_analysis_segment *segs;
	size_t nsegs;
	int built;

	/* Sweep cursor over segs[seg]. */
	size_t seg;
	const uint8_t *p;
	size_t rem;
	uint64_t addr;

	cs_analysis_record rec;
	uint64_t seq;

	int finished;
	cs_analysis_status err;
	volatile int cancel;
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static int u64_cmp(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a;
	uint64_t y = *(const uint64_t *)b;

	if (x < y)
		return -1;
	if (x > y)
		return 1;
	return 0;
}

static void copy_text(char *dst, size_t dst_size, const char *src)
{
	size_t n;

	if (dst_size == 0)
		return;
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	n = strnlen(src, dst_size - 1);
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static int range_contains(const cs_analysis_range *r, uint64_t lo, uint64_t hi)
{
	return r->addr <= lo && hi <= r->addr + r->size;
}

/* Find the disjoint merged segment containing @target. Returns the segment
 * and its index, or NULL when the address is outside the merged coverage. */
static const struct cs_analysis_segment *
find_segment(const cs_analysis_session *s, uint64_t target, size_t *index_out)
{
	size_t lo = 0, hi = s->nsegs;

	/* lower_bound: first segment whose start is greater than target */
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (s->segs[mid].addr > target)
			hi = mid;
		else
			lo = mid + 1;
	}

	if (lo > 0) {
		const struct cs_analysis_segment *sg = &s->segs[lo - 1];
		if (target < sg->addr + sg->size) {
			if (index_out)
				*index_out = lo - 1;
			return sg;
		}
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* segment construction: merge ranges into disjoint owned segments     */
/* ------------------------------------------------------------------ */

static cs_analysis_status build_segments(cs_analysis_session *s)
{
	size_t i, k, nu;
	uint64_t *bounds;

	free(s->segs);
	s->segs = NULL;
	s->nsegs = 0;
	s->built = 0; /* set by ensure_built() only after a successful build */
	s->seg = 0;
	s->seq = 0;
	s->err = CS_ANALYSIS_DONE;
	s->cancel = 0;
	s->finished = (s->nranges == 0);

	if (s->nranges == 0) {
		s->p = NULL;
		s->rem = 0;
		s->addr = 0;
		return CS_ANALYSIS_DONE;
	}

	for (i = 0; i < s->nranges; i++) {
		const cs_analysis_range *r = &s->ranges[i];
		if (r->size != 0 && r->addr > UINT64_MAX - r->size)
			return CS_ANALYSIS_ERR_BADARG;
	}

	if (s->opts.overlap_policy == CS_ANALYSIS_OVERLAP_ERROR) {
		for (i = 0; i < s->nranges; i++) {
			for (k = i + 1; k < s->nranges; k++) {
				uint64_t ai = s->ranges[i].addr;
				uint64_t bi = ai + s->ranges[i].size;
				uint64_t aj = s->ranges[k].addr;
				uint64_t bj = aj + s->ranges[k].size;
				uint64_t lo = ai > aj ? ai : aj;
				uint64_t hi = bi < bj ? bi : bj;
				if (lo < hi)
					return CS_ANALYSIS_ERR_OVERLAP;
			}
		}
	}

	bounds = (uint64_t *)malloc(2 * s->nranges * sizeof(uint64_t));
	if (bounds == NULL)
		return CS_ANALYSIS_ERR_MEM;

	for (i = 0; i < s->nranges; i++) {
		bounds[2 * i] = s->ranges[i].addr;
		bounds[2 * i + 1] = s->ranges[i].addr + s->ranges[i].size;
	}
	qsort(bounds, 2 * s->nranges, sizeof(uint64_t), u64_cmp);

	/* compact unique boundaries in place */
	nu = 1;
	for (i = 1; i < 2 * s->nranges; i++) {
		if (bounds[i] != bounds[nu - 1])
			bounds[nu++] = bounds[i];
	}

	for (k = 0; k + 1 < nu; k++) {
		uint64_t lo = bounds[k];
		uint64_t hi = bounds[k + 1];
		size_t owner = 0;
		int found = 0;

		if (hi <= lo)
			continue;

		if (s->opts.overlap_policy == CS_ANALYSIS_OVERLAP_LAST) {
			for (i = s->nranges; i-- > 0;) {
				if (range_contains(&s->ranges[i], lo, hi)) {
					owner = i;
					found = 1;
					break;
				}
			}
		} else {
			/* CS_ANALYSIS_OVERLAP_FIRST (and the ERROR case, which
			 * already returned above): submission order wins. */
			for (i = 0; i < s->nranges; i++) {
				if (range_contains(&s->ranges[i], lo, hi)) {
					owner = i;
					found = 1;
					break;
				}
			}
		}

		if (!found)
			continue; /* address gap: no bytes supplied */

		/* merge with the previous piece when the same owner keeps
		 * contiguous ownership across this boundary point */
		if (s->nsegs > 0) {
			struct cs_analysis_segment *prev =
				&s->segs[s->nsegs - 1];
			if (prev->range_index == owner &&
			    prev->addr + prev->size == lo) {
				prev->size += (size_t)(hi - lo);
				continue;
			}
		}

		if (s->nsegs == SIZE_MAX) {
			free(bounds);
			return CS_ANALYSIS_ERR_MEM;
		}
		struct cs_analysis_segment *ng =
			(struct cs_analysis_segment *)realloc(
				s->segs, (s->nsegs + 1) * sizeof(*ng));
		if (ng == NULL) {
			free(bounds);
			return CS_ANALYSIS_ERR_MEM;
		}
		s->segs = ng;
		s->segs[s->nsegs].addr = lo;
		s->segs[s->nsegs].code = s->ranges[owner].code +
					 (size_t)(lo - s->ranges[owner].addr);
		s->segs[s->nsegs].size = (size_t)(hi - lo);
		s->segs[s->nsegs].range_index = owner;
		s->nsegs++;
	}

	free(bounds);

	if (s->nsegs == 0) {
		s->finished = 1;
		s->p = NULL;
		s->rem = 0;
		s->addr = 0;
	} else {
		s->seg = 0;
		s->p = s->segs[0].code;
		s->rem = s->segs[0].size;
		s->addr = s->segs[0].addr;
	}
	return CS_ANALYSIS_DONE;
}

static cs_analysis_status ensure_built(cs_analysis_session *s)
{
	cs_analysis_status rc;

	if (s->built)
		return CS_ANALYSIS_DONE;
	rc = build_segments(s);
	if (rc == CS_ANALYSIS_DONE)
		s->built = 1;
	return rc;
}

static void cursor_at_segment(cs_analysis_session *s, size_t idx)
{
	s->seg = idx;
	if (idx >= s->nsegs) {
		s->finished = 1;
		s->p = NULL;
		s->rem = 0;
		return;
	}
	s->finished = 0;
	s->p = s->segs[idx].code;
	s->rem = s->segs[idx].size;
	s->addr = s->segs[idx].addr;
}

static void advance_segment(cs_analysis_session *s)
{
	cursor_at_segment(s, s->seg + 1);
}

/* ------------------------------------------------------------------ */
/* fact extraction                                                     */
/* ------------------------------------------------------------------ */

static void add_mem(cs_analysis_record *r, uint16_t segment, uint16_t base,
		    uint16_t index, int16_t scale, uint8_t size, uint8_t access,
		    int64_t disp)
{
	cs_analysis_mem *m;

	if (r->mem_count >= CS_ANALYSIS_MAX_MEM_OPS)
		return;
	m = &r->mem[r->mem_count++];
	m->segment = segment;
	m->base = base;
	m->index = index;
	m->scale = scale;
	m->size = size;
	m->access = access;
	m->disp = disp;
}

static void set_direct_target(cs_analysis_record *r, int64_t value)
{
	/* For x86 far JMP/CALL the decoder exposes two immediates (selector
	 * then offset); keeping the last one yields the offset component. */
	r->target = (uint64_t)value;
	r->target_kind = CS_ANALYSIS_TARGET_DIRECT;
}

static void fill_groups_and_flow(cs_analysis_record *r, const cs_detail *d)
{
	uint8_t i;

	if (d == NULL)
		return;

	r->groups_count = d->groups_count;
	if (r->groups_count > CS_ANALYSIS_MAX_GROUPS)
		r->groups_count = CS_ANALYSIS_MAX_GROUPS;
	memcpy(r->groups, d->groups, r->groups_count);

	for (i = 0; i < r->groups_count; i++) {
		/* The first seven group ids are the shared CS_GRP_* numbering
		 * in every architecture header. */
		if (d->groups[i] >= CS_GRP_JUMP &&
		    d->groups[i] <= CS_GRP_BRANCH_RELATIVE) {
			r->flow |= (uint8_t)(1u << (d->groups[i] - 1));
		}
	}
}

static void fill_registers(cs_analysis_session *s, const cs_insn *in,
			   cs_analysis_record *r)
{
	cs_regs read_regs;
	cs_regs write_regs;
	uint8_t nr = 0, nw = 0;
	cs_err rc;

	/* cs_regs_access is the canonical def/use view: implicit lists plus
	 * explicit register operands and memory base/index/segment regs,
	 * deduplicated. Fall back to the raw detail lists in DIET builds. */
	rc = cs_regs_access(s->handle, in, read_regs, &nr, write_regs, &nw);
	if (rc == CS_ERR_OK) {
		if (nr > CS_ANALYSIS_MAX_REGS)
			nr = CS_ANALYSIS_MAX_REGS;
		if (nw > CS_ANALYSIS_MAX_REGS)
			nw = CS_ANALYSIS_MAX_REGS;
		memcpy(r->regs_read, read_regs, nr * sizeof(uint16_t));
		memcpy(r->regs_write, write_regs, nw * sizeof(uint16_t));
		r->regs_read_count = nr;
		r->regs_write_count = nw;
		return;
	}

	if (in->detail != NULL) {
		nr = in->detail->regs_read_count;
		nw = in->detail->regs_write_count;
		if (nr > CS_ANALYSIS_MAX_REGS)
			nr = CS_ANALYSIS_MAX_REGS;
		if (nw > CS_ANALYSIS_MAX_REGS)
			nw = CS_ANALYSIS_MAX_REGS;
		memcpy(r->regs_read, in->detail->regs_read,
		       nr * sizeof(uint16_t));
		memcpy(r->regs_write, in->detail->regs_write,
		       nw * sizeof(uint16_t));
		r->regs_read_count = nr;
		r->regs_write_count = nw;
	}
}

/* Architecture-specific operand facts: memory accesses and direct branch
 * targets. Register def/use and groups are handled generically. */
static void extract_arch_facts(cs_analysis_session *s, const cs_insn *in,
			       cs_analysis_record *r)
{
	const cs_detail *d = in->detail;
	int branch_transfer = (r->flow & (CS_ANALYSIS_FLOW_JUMP |
					  CS_ANALYSIS_FLOW_CALL)) != 0;

	if (d == NULL)
		return;

	switch (s->arch) {
	case CS_ARCH_X86: {
		uint8_t i;
		const cs_x86 *x = &d->x86;
		for (i = 0; i < x->op_count && i < 8; i++) {
			const cs_x86_op *op = &x->operands[i];
			if (op->type == X86_OP_MEM) {
				add_mem(r, (uint16_t)op->mem.segment,
					(uint16_t)op->mem.base,
					(uint16_t)op->mem.index,
					(int16_t)op->mem.scale, op->size,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == X86_OP_IMM && branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_ARM: {
		uint8_t i;
		const cs_arm *a = &d->arm;
		for (i = 0; i < a->op_count && i < 36; i++) {
			const cs_arm_op *op = &a->operands[i];
			if (op->type == ARM_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.index,
					(int16_t)op->mem.scale, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == ARM_OP_IMM && branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_AARCH64: {
#ifdef CAPSTONE_AARCH64_COMPAT_HEADER
		uint8_t i;
		const cs_arm64 *a = &d->arm64;
		for (i = 0; i < a->op_count && i < 8; i++) {
			const cs_arm64_op *op = &a->operands[i];
			if (op->type == ARM64_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.index, 0, op->size,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == ARM64_OP_IMM &&
				   branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
#else
		uint8_t i;
		const cs_aarch64 *a = &d->aarch64;
		for (i = 0; i < a->op_count && i < NUM_AARCH64_OPS; i++) {
			const cs_aarch64_op *op = &a->operands[i];
			if (op->type == AARCH64_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.index, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == AARCH64_OP_IMM &&
				   branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
#endif
		break;
	}
	case CS_ARCH_RISCV: {
		uint8_t i;
		const cs_riscv *rv = &d->riscv;
		for (i = 0; i < rv->op_count && i < NUM_RISCV_OPS; i++) {
			const cs_riscv_op *op = &rv->operands[i];
			if (op->type == RISCV_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base, 0, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == RISCV_OP_IMM &&
				   branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_MIPS: {
		uint8_t i;
		const cs_mips *m = &d->mips;
		for (i = 0; i < m->op_count && i < NUM_MIPS_OPS; i++) {
			const cs_mips_op *op = &m->operands[i];
			if (op->type == MIPS_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base, 0, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == MIPS_OP_IMM && branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_PPC: {
		uint8_t i;
		const cs_ppc *p = &d->ppc;
		for (i = 0; i < p->op_count && i < 8; i++) {
			const cs_ppc_op *op = &p->operands[i];
			if (op->type == PPC_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.offset, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == PPC_OP_IMM && branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_SYSTEMZ: {
		uint8_t i;
		const cs_systemz *z = &d->systemz;
		for (i = 0; i < z->op_count && i < NUM_SYSTEMZ_OPS; i++) {
			const cs_systemz_op *op = &z->operands[i];
			if (op->type == SYSTEMZ_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.index, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == SYSTEMZ_OP_IMM &&
				   branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	case CS_ARCH_SPARC: {
		uint8_t i;
		const cs_sparc *sp = &d->sparc;
		for (i = 0; i < sp->op_count && i < NUM_SPARC_OPS; i++) {
			const cs_sparc_op *op = &sp->operands[i];
			if (op->type == SPARC_OP_MEM) {
				add_mem(r, 0, (uint16_t)op->mem.base,
					(uint16_t)op->mem.index, 0, 0,
					(uint8_t)op->access, op->mem.disp);
			} else if (op->type == SPARC_OP_IMM &&
				   branch_transfer) {
				set_direct_target(r, op->imm);
			}
		}
		break;
	}
	default:
		/* Other architectures still get groups, registers and the
		 * generic indirect-transfer classification. */
		break;
	}

	/* A jump/call without a resolved immediate target is indirect
	 * (register or memory operand). */
	if (branch_transfer && r->target_kind == CS_ANALYSIS_TARGET_NONE) {
		r->target_kind = CS_ANALYSIS_TARGET_INDIRECT;
	}
}

static void resolve_target_location(cs_analysis_session *s,
				    cs_analysis_record *r)
{
	size_t seg_idx = 0;
	const struct cs_analysis_segment *sg;

	r->target_range = UINT64_MAX;
	r->target_segment = UINT64_MAX;

	if (r->target_kind != CS_ANALYSIS_TARGET_DIRECT)
		return;

	sg = find_segment(s, r->target, &seg_idx);
	if (sg != NULL) {
		r->target_segment = (uint64_t)seg_idx;
		r->target_range = (uint64_t)sg->range_index;
	}
}

static void init_record_common(cs_analysis_session *s,
			       const struct cs_analysis_segment *sg,
			       cs_analysis_record *r, uint8_t kind)
{
	memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->seq = s->seq;
	r->address = s->addr;
	r->range_index = (uint64_t)sg->range_index;
	r->segment_index = (uint64_t)(sg - s->segs);
	r->range_offset = s->addr - s->ranges[sg->range_index].addr;
	r->target_range = UINT64_MAX;
	r->target_segment = UINT64_MAX;
}

static void fill_instruction_record(cs_analysis_session *s,
				    const struct cs_analysis_segment *sg,
				    cs_insn *in)
{
	cs_analysis_record *r = &s->rec;

	init_record_common(s, sg, r, CS_ANALYSIS_KIND_INSN);
	r->address = in->address;
	r->size = in->size;
	r->insn_id = in->id;

	{
		size_t n = in->size <= CS_ANALYSIS_MAX_BYTES ?
				   in->size :
				   CS_ANALYSIS_MAX_BYTES;
		memcpy(r->bytes, in->bytes, n);
	}
	copy_text(r->mnemonic, sizeof(r->mnemonic), in->mnemonic);
	copy_text(r->op_str, sizeof(r->op_str), in->op_str);

	fill_groups_and_flow(r, in->detail);
	fill_registers(s, in, r);
	extract_arch_facts(s, in, r);
	resolve_target_location(s, r);
}

static void fill_byte_event(cs_analysis_session *s,
			    const struct cs_analysis_segment *sg, uint8_t kind,
			    uint16_t size, const uint8_t *bytes, size_t nbytes)
{
	cs_analysis_record *r = &s->rec;

	init_record_common(s, sg, r, kind);
	r->size = size;
	if (bytes != NULL && nbytes > 0) {
		size_t n = nbytes <= CS_ANALYSIS_MAX_BYTES ?
				   nbytes :
				   CS_ANALYSIS_MAX_BYTES;
		memcpy(r->bytes, bytes, n);
	}
}

/* Decode a failed tail padded with NOP-ish bytes to decide whether the
 * failure is a genuinely invalid byte or a truncated instruction that needs
 * more bytes than the range still holds. */
static int probe_is_truncated(cs_analysis_session *s, const uint8_t *p,
			      size_t rem)
{
	enum { TAIL_WINDOW = 64, PAD_BYTES = 64 };
	uint8_t buf[TAIL_WINDOW + PAD_BYTES];
	const uint8_t *pc;
	size_t psz;
	uint64_t pa;
	cs_insn *pi;
	size_t decoded_len;

	if (rem > TAIL_WINDOW)
		return 0;

	memcpy(buf, p, rem);
	memset(buf + rem, 0x90, PAD_BYTES);

	pc = buf;
	psz = rem + PAD_BYTES;
	pa = s->addr;
	pi = s->probe;

	if (!cs_disasm_iter(s->handle, &pc, &psz, &pa, pi))
		return 0;

	decoded_len = (size_t)(pc - buf);
	return decoded_len > rem;
}

/* ------------------------------------------------------------------ */
/* public lifecycle API                                                */
/* ------------------------------------------------------------------ */

cs_analysis_status CAPSTONE_API
cs_analysis_open(cs_arch arch, cs_mode mode, const cs_analysis_options *opts,
		 cs_analysis_session **session_out)
{
	cs_analysis_session *s;
	cs_err cerr;

	if (session_out == NULL)
		return CS_ANALYSIS_ERR_BADARG;
	*session_out = NULL;

	s = (cs_analysis_session *)calloc(1, sizeof(*s));
	if (s == NULL)
		return CS_ANALYSIS_ERR_MEM;

	s->arch = arch;
	s->mode = mode;
	s->err = CS_ANALYSIS_DONE;

	if (opts != NULL) {
		size_t copy_size = opts->struct_size;
		if (copy_size == 0)
			copy_size = sizeof(cs_analysis_options);
		if (copy_size > sizeof(s->opts))
			copy_size = sizeof(s->opts);
		memcpy(&s->opts, opts, copy_size);
		if (s->opts.overlap_policy > CS_ANALYSIS_OVERLAP_ERROR ||
		    s->opts.invalid_policy > CS_ANALYSIS_INVALID_STOP ||
		    s->opts.flags != 0) {
			free(s);
			return CS_ANALYSIS_ERR_BADARG;
		}
	} else {
		s->opts.struct_size = sizeof(cs_analysis_options);
		s->opts.overlap_policy = CS_ANALYSIS_OVERLAP_FIRST;
		s->opts.invalid_policy = CS_ANALYSIS_INVALID_SKIP_BYTE;
	}
	if (s->opts.struct_size == 0)
		s->opts.struct_size = sizeof(cs_analysis_options);

	cerr = cs_open(arch, mode, &s->handle);
	if (cerr != CS_ERR_OK) {
		free(s);
		return CS_ANALYSIS_ERR_ARCH;
	}

	cerr = cs_option(s->handle, CS_OPT_DETAIL, CS_OPT_ON);
	if (cerr != CS_ERR_OK) {
		cs_close(&s->handle);
		free(s);
		return CS_ANALYSIS_ERR_ARCH;
	}

	if (s->opts.syntax != 0) {
		cerr = cs_option(s->handle, CS_OPT_SYNTAX,
				 (cs_opt_value)s->opts.syntax);
		if (cerr != CS_ERR_OK) {
			cs_close(&s->handle);
			free(s);
			return CS_ANALYSIS_ERR_BADARG;
		}
	}

	s->insn = cs_malloc(s->handle);
	s->probe = cs_malloc(s->handle);
	if (s->insn == NULL || s->probe == NULL) {
		if (s->insn != NULL)
			cs_free(s->insn, 1);
		if (s->probe != NULL)
			cs_free(s->probe, 1);
		cs_close(&s->handle);
		free(s);
		return CS_ANALYSIS_ERR_MEM;
	}

	*session_out = s;
	return CS_ANALYSIS_DONE;
}

cs_analysis_status CAPSTONE_API
cs_analysis_add_range(cs_analysis_session *s, const cs_analysis_range *range)
{
	cs_analysis_range *nr;

	if (s == NULL || range == NULL)
		return CS_ANALYSIS_ERR_BADARG;
	if (s->built)
		return CS_ANALYSIS_ERR_STATE;
	if (range->size != 0 && range->code == NULL)
		return CS_ANALYSIS_ERR_BADARG;

	if (s->nranges == s->cap_ranges) {
		size_t new_cap = s->cap_ranges == 0 ? 8 : s->cap_ranges * 2;
		nr = (cs_analysis_range *)realloc(s->ranges,
						  new_cap * sizeof(*nr));
		if (nr == NULL)
			return CS_ANALYSIS_ERR_MEM;
		s->ranges = nr;
		s->cap_ranges = new_cap;
	}

	s->ranges[s->nranges++] = *range;
	return CS_ANALYSIS_DONE;
}

cs_analysis_status CAPSTONE_API cs_analysis_reset(cs_analysis_session *s)
{
	if (s == NULL)
		return CS_ANALYSIS_ERR_BADARG;

	s->cancel = 0;
	s->err = CS_ANALYSIS_DONE;
	s->seq = 0;
	if (s->built)
		cursor_at_segment(s, 0);
	else {
		s->finished = (s->nranges == 0);
		s->p = NULL;
		s->rem = 0;
		s->addr = 0;
	}
	return CS_ANALYSIS_DONE;
}

const cs_analysis_record *CAPSTONE_API cs_analysis_next(cs_analysis_session *s)
{
	struct cs_analysis_segment *sg;
	const uint8_t *code;
	size_t sz;
	uint64_t addr;
	bool decoded;

	if (s == NULL)
		return NULL;

	if (!s->built) {
		cs_analysis_status rc = ensure_built(s);
		if (rc != CS_ANALYSIS_DONE) {
			s->err = rc;
			return NULL;
		}
	}

	if (s->finished)
		return NULL;

	/* Halt after an undecodable byte under the STOP policy; the cursor
	 * stays on the bad byte until cs_analysis_skip_invalid(). */
	if (s->err == CS_ANALYSIS_ERR_DECODE)
		return NULL;

	sg = &s->segs[s->seg];

	code = s->p;
	sz = s->rem;
	addr = s->addr;
	decoded = cs_disasm_iter(s->handle, &code, &sz, &addr, s->insn);

	if (decoded) {
		fill_instruction_record(s, sg, s->insn);

		/* The iterator advanced its local copies past the insn. */
		s->p = code;
		s->rem = sz;
		s->addr = addr;
		s->seq++;
		if (s->rem == 0)
			advance_segment(s);
		return &s->rec;
	}

	if (s->opts.invalid_policy == CS_ANALYSIS_INVALID_STOP) {
		s->err = CS_ANALYSIS_ERR_DECODE;
		return NULL;
	}

	if (probe_is_truncated(s, s->p, s->rem)) {
		fill_byte_event(s, sg, CS_ANALYSIS_KIND_TRUNCATED,
				(uint16_t)s->rem, s->p, s->rem);
		s->p += s->rem;
		s->rem = 0;
		s->seq++;
		advance_segment(s);
		return &s->rec;
	}

	/* Genuine undecodable byte: account for exactly one byte and resync
	 * at the following position. */
	fill_byte_event(s, sg, CS_ANALYSIS_KIND_INVALID, 1, s->p, 1);
	s->p += 1;
	s->rem -= 1;
	s->addr += 1;
	s->seq++;
	if (s->rem == 0)
		advance_segment(s);
	return &s->rec;
}

cs_analysis_status CAPSTONE_API cs_analysis_skip_invalid(cs_analysis_session *s)
{
	if (s == NULL)
		return CS_ANALYSIS_ERR_BADARG;
	if (s->err != CS_ANALYSIS_ERR_DECODE)
		return CS_ANALYSIS_ERR_STATE;
	if (s->rem == 0)
		return CS_ANALYSIS_ERR_STATE;

	s->p += 1;
	s->rem -= 1;
	s->addr += 1;
	s->err = CS_ANALYSIS_DONE;
	if (s->rem == 0)
		advance_segment(s);
	return CS_ANALYSIS_DONE;
}

cs_analysis_status CAPSTONE_API cs_analysis_run(cs_analysis_session *s,
						cs_analysis_cb_t cb,
						void *user_data)
{
	if (s == NULL || cb == NULL)
		return CS_ANALYSIS_ERR_BADARG;

	for (;;) {
		const cs_analysis_record *rec;

		if (s->cancel) {
			s->cancel = 0;
			return CS_ANALYSIS_STOPPED;
		}

		rec = cs_analysis_next(s);
		if (rec == NULL) {
			if (s->err == CS_ANALYSIS_ERR_DECODE)
				return CS_ANALYSIS_ERR_DECODE;
			if (s->finished || s->err == CS_ANALYSIS_DONE)
				return CS_ANALYSIS_DONE;
			return s->err;
		}

		if (cb(rec, user_data) != 0)
			return CS_ANALYSIS_STOPPED;
	}
}

void CAPSTONE_API cs_analysis_request_cancel(cs_analysis_session *s)
{
	if (s != NULL)
		s->cancel = 1;
}

cs_analysis_status CAPSTONE_API cs_analysis_get_checkpoint(
	const cs_analysis_session *s, cs_analysis_checkpoint *cp)
{
	cs_analysis_session *mutable_s;

	if (s == NULL || cp == NULL)
		return CS_ANALYSIS_ERR_BADARG;

	/* Building segments only derives state from the immutable range
	 * list; the const cast keeps the public pointer const while the
	 * lazy build is an internal implementation detail. */
	mutable_s = (cs_analysis_session *)s;
	if (!mutable_s->built) {
		cs_analysis_status rc = ensure_built(mutable_s);
		if (rc != CS_ANALYSIS_DONE)
			return rc;
	}

	cp->magic = CS_ANALYSIS_CHECKPOINT_MAGIC;
	cp->version = CS_ANALYSIS_CHECKPOINT_VERSION;
	cp->seq = s->seq;
	cp->segment_index = s->seg;
	cp->byte_offset = (s->p != NULL && s->seg < s->nsegs) ?
				  (size_t)(s->p - s->segs[s->seg].code) :
				  0;
	return CS_ANALYSIS_DONE;
}

cs_analysis_status CAPSTONE_API
cs_analysis_resume(cs_analysis_session *s, const cs_analysis_checkpoint *cp)
{
	if (s == NULL || cp == NULL)
		return CS_ANALYSIS_ERR_BADARG;
	if (cp->magic != CS_ANALYSIS_CHECKPOINT_MAGIC ||
	    cp->version != CS_ANALYSIS_CHECKPOINT_VERSION)
		return CS_ANALYSIS_ERR_BADARG;

	if (!s->built) {
		cs_analysis_status rc = ensure_built(s);
		if (rc != CS_ANALYSIS_DONE)
			return rc;
	}

	if (cp->segment_index > s->nsegs)
		return CS_ANALYSIS_ERR_BADARG;

	s->cancel = 0;
	s->err = CS_ANALYSIS_DONE;
	s->seq = cp->seq;

	if (cp->segment_index == s->nsegs) {
		s->seg = s->nsegs;
		s->finished = 1;
		s->p = NULL;
		s->rem = 0;
		return CS_ANALYSIS_DONE;
	}

	if (cp->byte_offset > s->segs[cp->segment_index].size)
		return CS_ANALYSIS_ERR_BADARG;

	cursor_at_segment(s, cp->segment_index);
	s->p = s->segs[cp->segment_index].code + cp->byte_offset;
	s->rem = s->segs[cp->segment_index].size - cp->byte_offset;
	s->addr = s->segs[cp->segment_index].addr + cp->byte_offset;
	return CS_ANALYSIS_DONE;
}

uint64_t CAPSTONE_API cs_analysis_emitted(const cs_analysis_session *s)
{
	return s == NULL ? 0 : s->seq;
}

int CAPSTONE_API cs_analysis_finished(const cs_analysis_session *s)
{
	return s == NULL ? 1 : (s->finished ? 1 : 0);
}

cs_analysis_status CAPSTONE_API cs_analysis_errno(const cs_analysis_session *s)
{
	return s == NULL ? CS_ANALYSIS_ERR_BADARG : s->err;
}

const char *CAPSTONE_API cs_analysis_strerror(cs_analysis_status status)
{
	switch (status) {
	case CS_ANALYSIS_DONE:
		return "ok";
	case CS_ANALYSIS_STOPPED:
		return "stopped by callback or cancellation";
	case CS_ANALYSIS_ERR_BADARG:
		return "invalid argument";
	case CS_ANALYSIS_ERR_MEM:
		return "out of memory";
	case CS_ANALYSIS_ERR_ARCH:
		return "unsupported architecture or Capstone initialization failed";
	case CS_ANALYSIS_ERR_OVERLAP:
		return "overlapping ranges are rejected by the overlap policy";
	case CS_ANALYSIS_ERR_STATE:
		return "invalid session state for this operation";
	case CS_ANALYSIS_ERR_DECODE:
		return "decode halted at an undecodable byte";
	default:
		return "unknown analysis status";
	}
}

void CAPSTONE_API cs_analysis_close(cs_analysis_session *s)
{
	if (s == NULL)
		return;

	if (s->insn != NULL)
		cs_free(s->insn, 1);
	if (s->probe != NULL)
		cs_free(s->probe, 1);
	if (s->handle != 0)
		cs_close(&s->handle);

	free(s->ranges);
	free(s->segs);
	free(s);
}

cs_analysis_status CAPSTONE_API
cs_analysis_analyze(cs_arch arch, cs_mode mode, const cs_analysis_options *opts,
		    const cs_analysis_range *ranges, size_t range_count,
		    cs_analysis_cb_t cb, void *user_data)
{
	cs_analysis_session *s = NULL;
	cs_analysis_status rc;
	size_t i;

	if (ranges == NULL && range_count != 0)
		return CS_ANALYSIS_ERR_BADARG;
	if (cb == NULL)
		return CS_ANALYSIS_ERR_BADARG;

	rc = cs_analysis_open(arch, mode, opts, &s);
	if (rc != CS_ANALYSIS_DONE)
		return rc;

	for (i = 0; i < range_count; i++) {
		rc = cs_analysis_add_range(s, &ranges[i]);
		if (rc != CS_ANALYSIS_DONE) {
			cs_analysis_close(s);
			return rc;
		}
	}

	rc = cs_analysis_run(s, cb, user_data);
	cs_analysis_close(s);
	return rc;
}
