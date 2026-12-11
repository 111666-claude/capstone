/*
 * Acceptance tests for the bounded multi-range data-flow analysis API
 * (cs_analysis_*).
 *
 * The hand-written expected values below are the independent manifest for
 * the focused scenarios: lengths, register def/use ids, memory facts and
 * branch targets are asserted exactly. Lifecycle tests verify exactly-once
 * delivery across overlap, truncation, cancellation and resume, and the
 * compatibility section checks the legacy entry points are unchanged.
 *
 * Build (against an in-tree build):
 *   gcc -O2 -std=gnu99 -Iinclude tests/unit/analysis.c \
 *       -L. -lcapstone -Wl,-rpath,$PWD -o /tmp/test_analysis
 */

#include <capstone/cs_analysis.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;
static int g_checks;

#define CHECK(cond, ...) \
	do { \
		g_checks++; \
		if (!(cond)) { \
			g_failures++; \
			printf("FAIL %s:%d: ", __FILE__, __LINE__); \
			printf(__VA_ARGS__); \
			printf("\n"); \
		} \
	} while (0)

#define CHECK_EQ_U64(actual, expected, fmt, ...) \
	do { \
		g_checks++; \
		if ((uint64_t)(actual) != (uint64_t)(expected)) { \
			g_failures++; \
			printf("FAIL %s:%d: %s: got %llu expected %llu; " fmt \
			       "\n", \
			       __FILE__, __LINE__, #actual, \
			       (unsigned long long)(actual), \
			       (unsigned long long)(expected), ##__VA_ARGS__); \
		} \
	} while (0)

typedef struct {
	cs_analysis_record *a;
	size_t n;
	size_t cap;
} recvec;

static void vec_push(recvec *v, const cs_analysis_record *r)
{
	if (v->n == v->cap) {
		size_t nc = v->cap == 0 ? 64 : v->cap * 2;
		cs_analysis_record *na =
			(cs_analysis_record *)realloc(v->a, nc * sizeof(*na));
		if (na == NULL) {
			fprintf(stderr, "out of memory in test\n");
			exit(2);
		}
		v->a = na;
		v->cap = nc;
	}
	v->a[v->n++] = *r;
}

static int collect_cb(const cs_analysis_record *r, void *ud)
{
	vec_push((recvec *)ud, r);
	return 0;
}

typedef struct {
	recvec *v;
	size_t left;
} chunk_ctx;

static int chunk_cb(const cs_analysis_record *r, void *ud)
{
	chunk_ctx *c = (chunk_ctx *)ud;
	vec_push(c->v, r);
	if (c->left > 0)
		c->left--;
	return c->left == 0 ? 1 : 0;
}

static cs_analysis_status run_collect(cs_arch arch, cs_mode mode,
				      const cs_analysis_options *opts,
				      const cs_analysis_range *ranges,
				      size_t nranges, recvec *out)
{
	cs_analysis_session *s = NULL;
	cs_analysis_status rc;

	rc = cs_analysis_open(arch, mode, opts, &s);
	if (rc != CS_ANALYSIS_DONE)
		return rc;
	for (size_t i = 0; i < nranges; i++) {
		rc = cs_analysis_add_range(s, &ranges[i]);
		if (rc != CS_ANALYSIS_DONE) {
			cs_analysis_close(s);
			return rc;
		}
	}
	rc = cs_analysis_run(s, collect_cb, out);
	cs_analysis_close(s);
	return rc;
}

/* Compare the fields the acceptance manifest cares about. */
static void assert_record_equal(const cs_analysis_record *got,
				const cs_analysis_record *exp, const char *tag)
{
	CHECK((uint64_t)got->address == (uint64_t)exp->address,
	      "%s address: got %llx expected %llx", tag,
	      (unsigned long long)got->address,
	      (unsigned long long)exp->address);
	CHECK(got->kind == exp->kind, "%s kind %u != %u", tag, got->kind,
	      exp->kind);
	CHECK(got->size == exp->size, "%s size %u != %u", tag, got->size,
	      exp->size);
	CHECK(got->insn_id == exp->insn_id, "%s id %u != %u", tag, got->insn_id,
	      exp->insn_id);
	CHECK(strcmp(got->mnemonic, exp->mnemonic) == 0,
	      "%s mnemonic '%s' != '%s'", tag, got->mnemonic, exp->mnemonic);
	CHECK(strcmp(got->op_str, exp->op_str) == 0, "%s op_str '%s' != '%s'",
	      tag, got->op_str, exp->op_str);
	CHECK(got->regs_read_count == exp->regs_read_count,
	      "%s rcount %u != %u", tag, got->regs_read_count,
	      exp->regs_read_count);
	CHECK(got->regs_write_count == exp->regs_write_count,
	      "%s wcount %u != %u", tag, got->regs_write_count,
	      exp->regs_write_count);
	for (uint8_t i = 0; i < exp->regs_read_count; i++)
		CHECK(got->regs_read[i] == exp->regs_read[i],
		      "%s regs_read[%u] %u != %u", tag, i, got->regs_read[i],
		      exp->regs_read[i]);
	for (uint8_t i = 0; i < exp->regs_write_count; i++)
		CHECK(got->regs_write[i] == exp->regs_write[i],
		      "%s regs_write[%u] %u != %u", tag, i, got->regs_write[i],
		      exp->regs_write[i]);
	CHECK(got->mem_count == exp->mem_count, "%s mem_count %u != %u", tag,
	      got->mem_count, exp->mem_count);
	for (uint8_t i = 0; i < exp->mem_count; i++) {
		const cs_analysis_mem *a = &got->mem[i];
		const cs_analysis_mem *b = &exp->mem[i];
		CHECK(a->base == b->base && a->index == b->index &&
			      a->scale == b->scale && a->disp == b->disp &&
			      a->access == b->access && a->size == b->size,
		      "%s mem[%u] mismatch", tag, i);
	}
	CHECK(got->target_kind == exp->target_kind, "%s target_kind", tag);
	CHECK((uint64_t)got->target == (uint64_t)exp->target,
	      "%s target: got %llx expected %llx", tag,
	      (unsigned long long)got->target, (unsigned long long)exp->target);
	CHECK((uint64_t)got->target_range == (uint64_t)exp->target_range,
	      "%s target_range: got %llu expected %llu", tag,
	      (unsigned long long)got->target_range,
	      (unsigned long long)exp->target_range);
	CHECK((uint64_t)got->target_segment == (uint64_t)exp->target_segment,
	      "%s target_segment: got %llu expected %llu", tag,
	      (unsigned long long)got->target_segment,
	      (unsigned long long)exp->target_segment);
}

/* ------------------------------------------------------------------ */
/* Scenario 1: single range, exact independent manifest               */
/* ------------------------------------------------------------------ */

static void test_single_range_manifest(void)
{
	/* 0x1000: mov rax, rcx
	 * 0x1003: mov rax, [rbx + rcx*4 + 0x10]
	 * 0x1008: jmp 0x100d
	 * 0x100d: nop */
	static const uint8_t code[] = {
		0x48, 0x89, 0xc8, 0x48, 0x8b, 0x44, 0x8b,
		0x10, 0xe9, 0x00, 0x00, 0x00, 0x00, 0x90,
	};
	cs_analysis_range r = { 0x1000, code, sizeof(code) };
	recvec v = { 0 };
	cs_analysis_status rc =
		run_collect(CS_ARCH_X86, CS_MODE_64, NULL, &r, 1, &v);

	CHECK(rc == CS_ANALYSIS_DONE, "single run rc=%d", rc);
	CHECK(v.n == 4, "single count %zu != 4", v.n);
	if (v.n != 4) {
		free(v.a);
		return;
	}

	CHECK_EQ_U64(v.a[0].address, 0x1000, "insn0 addr");
	CHECK(v.a[0].kind == CS_ANALYSIS_KIND_INSN && v.a[0].size == 3,
	      "insn0 kind/size");
	CHECK(strcmp(v.a[0].mnemonic, "mov") == 0, "insn0 mnem");
	CHECK(strstr(v.a[0].op_str, "rax") != NULL &&
		      strstr(v.a[0].op_str, "rcx") != NULL,
	      "insn0 op_str '%s'", v.a[0].op_str);
	/* X86_REG_RAX=35, X86_REG_RCX=38 */
	CHECK(v.a[0].regs_write_count == 1 && v.a[0].regs_write[0] == 35,
	      "insn0 writes RAX (got %u/%u)", v.a[0].regs_write_count,
	      v.a[0].regs_write[0]);
	CHECK(v.a[0].regs_read_count == 1 && v.a[0].regs_read[0] == 38,
	      "insn0 reads RCX (got %u/%u)", v.a[0].regs_read_count,
	      v.a[0].regs_read[0]);

	CHECK_EQ_U64(v.a[1].address, 0x1003, "insn1 addr");
	CHECK(v.a[1].size == 5, "insn1 size %u", v.a[1].size);
	CHECK(v.a[1].mem_count == 1, "insn1 mem_count %u", v.a[1].mem_count);
	if (v.a[1].mem_count == 1) {
		const cs_analysis_mem *m = &v.a[1].mem[0];
		/* X86_REG_RBX=37 base, X86_REG_RCX=38 index, scale 4 */
		CHECK(m->base == 37 && m->index == 38 && m->scale == 4 &&
			      m->disp == 0x10 && m->size == 8 &&
			      (m->access & CS_AC_READ),
		      "insn1 mem base=%u idx=%u scale=%d disp=%lld size=%u "
		      "access=%u",
		      m->base, m->index, m->scale, (long long)m->disp, m->size,
		      m->access);
	}
	CHECK(v.a[1].regs_write_count == 1 && v.a[1].regs_write[0] == 35,
	      "insn1 writes RAX");
	CHECK(v.a[1].regs_read_count >= 2, "insn1 reads base/index");

	CHECK_EQ_U64(v.a[2].address, 0x1008, "insn2 addr");
	CHECK(v.a[2].size == 5 && strcmp(v.a[2].mnemonic, "jmp") == 0,
	      "insn2 jmp");
	CHECK(v.a[2].target_kind == CS_ANALYSIS_TARGET_DIRECT,
	      "insn2 direct kind");
	CHECK_EQ_U64(v.a[2].target, 0x100d, "insn2 target");
	CHECK(v.a[2].flow & CS_ANALYSIS_FLOW_JUMP, "insn2 flow jump");
	CHECK_EQ_U64(v.a[2].target_range, 0, "insn2 target range 0");
	CHECK_EQ_U64(v.a[2].target_segment, 0, "insn2 target seg 0");

	CHECK_EQ_U64(v.a[3].address, 0x100d, "insn3 addr");
	CHECK(v.a[3].size == 1 && strcmp(v.a[3].mnemonic, "nop") == 0,
	      "insn3 nop");

	/* seq and address uniqueness/order */
	for (size_t i = 0; i < v.n; i++) {
		CHECK_EQ_U64(v.a[i].seq, i, "seq %zu", i);
		if (i)
			CHECK(v.a[i].address > v.a[i - 1].address,
			      "address order at %zu", i);
	}
	free(v.a);
}

/* ------------------------------------------------------------------ */
/* Scenario 2: cross-range branch target resolution                   */
/* ------------------------------------------------------------------ */

static void test_cross_range_branch(void)
{
	/* range0 @0x1000: mov rax,rcx; mov rax,[rbx+rcx*4+0x10];
	 *                 jmp 0x2000 (rel32 = 0x2000-0x100d = 0xff3); nop */
	static const uint8_t r0[] = {
		0x48, 0x89, 0xc8, 0x48, 0x8b, 0x44, 0x8b,
		0x10, 0xe9, 0xf3, 0x0f, 0x00, 0x00, 0x90,
	};
	/* range1 @0x2000: xor rax,rax; ret */
	static const uint8_t r1[] = { 0x48, 0x31, 0xc0, 0xc3 };
	cs_analysis_range ranges[2] = {
		{ 0x1000, r0, sizeof(r0) },
		{ 0x2000, r1, sizeof(r1) },
	};
	recvec v = { 0 };
	cs_analysis_status rc =
		run_collect(CS_ARCH_X86, CS_MODE_64, NULL, ranges, 2, &v);

	CHECK(rc == CS_ANALYSIS_DONE, "cross rc=%d", rc);
	/* 4 records in range0 + 2 in range1 */
	CHECK(v.n == 6, "cross count %zu != 6", v.n);
	if (v.n < 6) {
		free(v.a);
		return;
	}

	const cs_analysis_record *jmp = &v.a[2];
	CHECK_EQ_U64(jmp->address, 0x1008, "cross jmp addr");
	CHECK_EQ_U64(jmp->target, 0x2000, "cross jmp target");
	CHECK(jmp->target_kind == CS_ANALYSIS_TARGET_DIRECT, "cross direct");
	CHECK_EQ_U64(jmp->target_range, 1, "cross target range 1");
	CHECK_EQ_U64(jmp->target_segment, 1, "cross target segment 1");

	const cs_analysis_record *xor_ = &v.a[4];
	const cs_analysis_record *ret = &v.a[5];
	CHECK_EQ_U64(xor_->address, 0x2000, "range1 first addr");
	CHECK(strcmp(xor_->mnemonic, "xor") == 0, "xor mnem");
	CHECK_EQ_U64(ret->address, 0x2003, "ret addr");
	CHECK(strcmp(ret->mnemonic, "ret") == 0 &&
		      (ret->flow & CS_ANALYSIS_FLOW_RETURN),
	      "ret flow");

	/* no duplicate addresses across the union */
	for (size_t i = 0; i < v.n; i++)
		for (size_t j = i + 1; j < v.n; j++)
			CHECK(v.a[i].address != v.a[j].address,
			      "duplicate address %llx",
			      (unsigned long long)v.a[i].address);
	free(v.a);
}

/* ------------------------------------------------------------------ */
/* Scenario 3: overlapping ranges, dedup and extension                */
/* ------------------------------------------------------------------ */

static void test_overlap(void)
{
	/* Four aligned 4-byte blocks: mov rax,rcx ; nop, repeated. */
	static const uint8_t full[] = {
		0x48, 0x89, 0xc8, 0x90, 0x48, 0x89, 0xc8, 0x90,
		0x48, 0x89, 0xc8, 0x90, 0x48, 0x89, 0xc8, 0x90,
	};
	static const uint8_t prefix[] = { 0x48, 0x89, 0xc8, 0x90 };

	/* 3a: exact duplicate ranges, FIRST policy -> one stream */
	{
		cs_analysis_range ranges[2] = {
			{ 0x4000, full, sizeof(full) },
			{ 0x4000, full, sizeof(full) },
		};
		recvec v = { 0 };
		cs_analysis_status rc = run_collect(CS_ARCH_X86, CS_MODE_64,
						    NULL, ranges, 2, &v);
		CHECK(rc == CS_ANALYSIS_DONE, "dup rc=%d", rc);
		CHECK(v.n == 8, "dup records %zu != 8", v.n);
		/* each 4-byte block is mov(3) + nop(1):
		 * addresses base + (i/2)*4 + (i odd ? 3 : 0) */
		for (size_t i = 0; i < v.n; i++) {
			uint64_t expect = 0x4000 + (i / 2) * 4 + (i & 1) * 3;
			CHECK_EQ_U64(v.a[i].address, expect, "dup addr[%zu]",
				     i);
			CHECK_EQ_U64(v.a[i].range_index, 0, "dup owner 0");
		}
		free(v.a);
	}

	/* 3b: short prefix range + full range sharing the base.
	 * FIRST owns [0x5000,0x5004); the full range is clipped to
	 * [0x5004,0x500c) and decodes from its aligned offset 4. */
	{
		cs_analysis_range ranges[2] = {
			{ 0x5000, prefix, sizeof(prefix) },
			{ 0x5000, full, sizeof(full) },
		};
		recvec v = { 0 };
		cs_analysis_status rc = run_collect(CS_ARCH_X86, CS_MODE_64,
						    NULL, ranges, 2, &v);
		CHECK(rc == CS_ANALYSIS_DONE, "ext rc=%d", rc);
		CHECK(v.n == 8, "ext records %zu != 8", v.n);
		/* The merged union is the full 16-byte stream decoded in
		 * order: same mov(3)+nop(1) address pattern as the reference. */
		for (size_t i = 0; i < v.n; i++) {
			uint64_t expect = 0x5000 + (i / 2) * 4 + (i & 1) * 3;
			CHECK_EQ_U64(v.a[i].address, expect, "ext addr[%zu]",
				     i);
		}
		CHECK_EQ_U64(v.a[0].range_index, 0, "ext first owner prefix");
		CHECK_EQ_U64(v.a[2].range_index, 1,
			     "ext continuation owner full");
		/* byte span fully accounted, no overlap double decode */
		uint64_t covered = 0;
		for (size_t i = 0; i < v.n; i++)
			covered += v.a[i].size;
		CHECK_EQ_U64(covered, sizeof(full), "ext covered bytes");
		free(v.a);
	}

	/* 3c: LAST policy gives the full range ownership of everything */
	{
		cs_analysis_options opts = { sizeof(opts), 0,
					     CS_ANALYSIS_OVERLAP_LAST,
					     CS_ANALYSIS_INVALID_SKIP_BYTE, 0 };
		cs_analysis_range ranges[2] = {
			{ 0x5000, prefix, sizeof(prefix) },
			{ 0x5000, full, sizeof(full) },
		};
		recvec v = { 0 };
		cs_analysis_status rc = run_collect(CS_ARCH_X86, CS_MODE_64,
						    &opts, ranges, 2, &v);
		CHECK(rc == CS_ANALYSIS_DONE, "last rc=%d", rc);
		CHECK(v.n == 8, "last records %zu != 8", v.n);
		for (size_t i = 0; i < v.n; i++)
			CHECK_EQ_U64(v.a[i].range_index, 1,
				     "last owner full at %zu", i);
		free(v.a);
	}

	/* 3d: ERROR policy rejects intersecting ranges */
	{
		cs_analysis_options opts = { sizeof(opts), 0,
					     CS_ANALYSIS_OVERLAP_ERROR,
					     CS_ANALYSIS_INVALID_SKIP_BYTE, 0 };
		cs_analysis_range ranges[2] = {
			{ 0x6000, full, sizeof(full) },
			{ 0x6002, prefix, sizeof(prefix) },
		};
		recvec v = { 0 };
		cs_analysis_status rc = run_collect(CS_ARCH_X86, CS_MODE_64,
						    &opts, ranges, 2, &v);
		CHECK(rc == CS_ANALYSIS_ERR_OVERLAP, "overlap error rc=%d", rc);
		CHECK(v.n == 0, "overlap error produced records");
		free(v.a);

		/* A failed segment build must stay reportable on repeated
		 * next() calls instead of dereferencing an empty segment. */
		{
			cs_analysis_session *s = NULL;
			cs_analysis_options opts2 = {
				sizeof(opts2), 0, CS_ANALYSIS_OVERLAP_ERROR,
				CS_ANALYSIS_INVALID_SKIP_BYTE, 0
			};
			cs_analysis_range r2[2] = {
				{ 0x6000, full, sizeof(full) },
				{ 0x6002, prefix, sizeof(prefix) },
			};
			rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, &opts2,
					      &s);
			CHECK(rc == CS_ANALYSIS_DONE, "overlap-open");
			CHECK(cs_analysis_add_range(s, &r2[0]) ==
				      CS_ANALYSIS_DONE,
			      "overlap-add0");
			CHECK(cs_analysis_add_range(s, &r2[1]) ==
				      CS_ANALYSIS_DONE,
			      "overlap-add1");
			CHECK(cs_analysis_next(s) == NULL,
			      "overlap first next NULL");
			CHECK(cs_analysis_errno(s) == CS_ANALYSIS_ERR_OVERLAP,
			      "overlap errno");
			CHECK(cs_analysis_next(s) == NULL,
			      "overlap second next NULL (no crash)");
			CHECK(cs_analysis_errno(s) == CS_ANALYSIS_ERR_OVERLAP,
			      "overlap errno stable");
			cs_analysis_close(s);
		}
	}

	/* 3e: disjoint ranges keep independent, ordered segments */
	{
		cs_analysis_range ranges[2] = {
			{ 0x7000, prefix, sizeof(prefix) },
			{ 0x8000, prefix, sizeof(prefix) },
		};
		recvec v = { 0 };
		cs_analysis_status rc = run_collect(CS_ARCH_X86, CS_MODE_64,
						    NULL, ranges, 2, &v);
		CHECK(rc == CS_ANALYSIS_DONE && v.n == 4, "disjoint run");
		CHECK_EQ_U64(v.a[0].address, 0x7000, "disj a0");
		CHECK_EQ_U64(v.a[2].address, 0x8000, "disj a2");
		free(v.a);
	}
}

/* ------------------------------------------------------------------ */
/* Scenario 4: invalid bytes and truncation                           */
/* ------------------------------------------------------------------ */

static void test_invalid_and_truncated(void)
{
	/* 0xce = INTO, undecodable in 64-bit mode; then nop nop ret */
	static const uint8_t bad[] = { 0xce, 0x90, 0x90, 0xc3 };
	cs_analysis_range r = { 0x6000, bad, sizeof(bad) };
	recvec v = { 0 };
	cs_analysis_status rc =
		run_collect(CS_ARCH_X86, CS_MODE_64, NULL, &r, 1, &v);

	CHECK(rc == CS_ANALYSIS_DONE, "invalid rc=%d", rc);
	CHECK(v.n == 4, "invalid count %zu != 4", v.n);
	if (v.n == 4) {
		CHECK(v.a[0].kind == CS_ANALYSIS_KIND_INVALID, "bad kind");
		CHECK_EQ_U64(v.a[0].address, 0x6000, "bad addr");
		CHECK(v.a[0].size == 1 && v.a[0].bytes[0] == 0xce, "bad byte");
		CHECK(v.a[1].kind == CS_ANALYSIS_KIND_INSN &&
			      strcmp(v.a[1].mnemonic, "nop") == 0 &&
			      v.a[1].address == 0x6001,
		      "resync nop1");
		CHECK(v.a[2].address == 0x6002 &&
			      strcmp(v.a[2].mnemonic, "nop") == 0,
		      "resync nop2");
		CHECK(v.a[3].address == 0x6003 &&
			      strcmp(v.a[3].mnemonic, "ret") == 0,
		      "ret after bad");
		uint64_t span = 0;
		for (size_t i = 0; i < v.n; i++)
			span += v.a[i].size;
		CHECK_EQ_U64(span, sizeof(bad), "invalid span accounted");
	}
	free(v.a);

	/* STOP policy halts on the bad byte; skip_invalid resumes */
	{
		cs_analysis_options opts = { sizeof(opts), 0,
					     CS_ANALYSIS_OVERLAP_FIRST,
					     CS_ANALYSIS_INVALID_STOP, 0 };
		cs_analysis_session *s = NULL;
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, &opts, &s);
		CHECK(rc == CS_ANALYSIS_DONE, "stop open");
		rc = cs_analysis_add_range(s, &r);
		CHECK(rc == CS_ANALYSIS_DONE, "stop add");

		const cs_analysis_record *rec = cs_analysis_next(s);
		CHECK(rec == NULL, "stop next should halt");
		CHECK(cs_analysis_errno(s) == CS_ANALYSIS_ERR_DECODE,
		      "stop errno=%d", cs_analysis_errno(s));
		CHECK(!cs_analysis_finished(s), "stop not finished");
		rc = cs_analysis_skip_invalid(s);
		CHECK(rc == CS_ANALYSIS_DONE, "skip rc=%d", rc);

		rec = cs_analysis_next(s);
		CHECK(rec != NULL && strcmp(rec->mnemonic, "nop") == 0 &&
			      rec->address == 0x6001,
		      "after skip nop");
		rec = cs_analysis_next(s);
		CHECK(rec != NULL && rec->address == 0x6002, "nop2");
		rec = cs_analysis_next(s);
		CHECK(rec != NULL && strcmp(rec->mnemonic, "ret") == 0, "ret");
		rec = cs_analysis_next(s);
		CHECK(rec == NULL && cs_analysis_finished(s), "end");
		cs_analysis_close(s);
	}

	/* Truncated tails: incomplete instruction at end of range */
	{
		static const uint8_t tail1[] = { 0x48, 0x89 };
		cs_analysis_range rt = { 0x7000, tail1, sizeof(tail1) };
		recvec vt = { 0 };
		rc = run_collect(CS_ARCH_X86, CS_MODE_64, NULL, &rt, 1, &vt);
		CHECK(rc == CS_ANALYSIS_DONE && vt.n == 1, "tail1 run");
		if (vt.n == 1) {
			CHECK(vt.a[0].kind == CS_ANALYSIS_KIND_TRUNCATED,
			      "tail1 kind %u", vt.a[0].kind);
			CHECK_EQ_U64(vt.a[0].address, 0x7000, "tail1 addr");
			CHECK(vt.a[0].size == 2 && vt.a[0].bytes[0] == 0x48 &&
				      vt.a[0].bytes[1] == 0x89,
			      "tail1 bytes");
		}
		free(vt.a);

		static const uint8_t mid[] = { 0x90, 0x48, 0x89 };
		cs_analysis_range rm = { 0x7100, mid, sizeof(mid) };
		recvec vm = { 0 };
		rc = run_collect(CS_ARCH_X86, CS_MODE_64, NULL, &rm, 1, &vm);
		CHECK(rc == CS_ANALYSIS_DONE && vm.n == 2, "mid tail run");
		if (vm.n == 2) {
			CHECK(vm.a[0].kind == CS_ANALYSIS_KIND_INSN &&
				      vm.a[0].address == 0x7100 &&
				      strcmp(vm.a[0].mnemonic, "nop") == 0,
			      "verified prefix nop preserved");
			CHECK(vm.a[1].kind == CS_ANALYSIS_KIND_TRUNCATED &&
				      vm.a[1].address == 0x7101 &&
				      vm.a[1].size == 2,
			      "truncated after prefix");
		}
		free(vm.a);
	}
}

/* ------------------------------------------------------------------ */
/* Scenario 5: cancel / resume / checkpoint exactly-once               */
/* ------------------------------------------------------------------ */

static void test_cancel_resume(void)
{
	/* 60 instructions: 4-byte blocks */
	static uint8_t code[4 * 60];
	for (int i = 0; i < 60; i++) {
		code[4 * i + 0] = 0x48;
		code[4 * i + 1] = 0x89;
		code[4 * i + 2] = 0xc8;
		code[4 * i + 3] = 0x90;
	}
	cs_analysis_range r = { 0x9000, code, sizeof(code) };

	/* reference one-shot */
	recvec full = { 0 };
	cs_analysis_status rc =
		run_collect(CS_ARCH_X86, CS_MODE_64, NULL, &r, 1, &full);
	CHECK(rc == CS_ANALYSIS_DONE && full.n == 120, "full ref %zu", full.n);

	/* 5a: stop the callback after every K records and resume with a
	 * fresh run on the same session, for several chunk sizes. */
	for (size_t K = 1; K <= 7; K++) {
		cs_analysis_session *s = NULL;
		recvec got = { 0 };
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, NULL, &s);
		CHECK(rc == CS_ANALYSIS_DONE, "chunk open K=%zu", K);
		rc = cs_analysis_add_range(s, &r);
		CHECK(rc == CS_ANALYSIS_DONE, "chunk add");

		for (;;) {
			chunk_ctx ctx = { &got, K };
			cs_analysis_status st =
				cs_analysis_run(s, chunk_cb, &ctx);
			CHECK(st == CS_ANALYSIS_STOPPED ||
				      st == CS_ANALYSIS_DONE,
			      "chunk run status %d K=%zu", st, K);
			if (st == CS_ANALYSIS_DONE)
				break;
		}
		CHECK(got.n == full.n, "chunk K=%zu count %zu != %zu", K, got.n,
		      full.n);
		for (size_t i = 0; i < got.n && i < full.n; i++)
			assert_record_equal(&got.a[i], &full.a[i], "chunk");
		CHECK(cs_analysis_emitted(s) == full.n, "emitted K=%zu", K);
		CHECK(cs_analysis_finished(s), "finished K=%zu", K);
		cs_analysis_close(s);
		free(got.a);
	}

	/* 5b: explicit checkpoint after 13 records, then resume in a fresh
	 * session (process-boundary style) and collect the remainder. */
	{
		cs_analysis_session *s1 = NULL;
		recvec first = { 0 };
		cs_analysis_checkpoint cp;
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, NULL, &s1);
		CHECK(rc == CS_ANALYSIS_DONE, "cp open1");
		rc = cs_analysis_add_range(s1, &r);
		CHECK(rc == CS_ANALYSIS_DONE, "cp add1");
		for (int i = 0; i < 13; i++) {
			const cs_analysis_record *rec = cs_analysis_next(s1);
			CHECK(rec != NULL, "cp step %d", i);
			if (rec)
				vec_push(&first, rec);
		}
		rc = cs_analysis_get_checkpoint(s1, &cp);
		CHECK(rc == CS_ANALYSIS_DONE, "get cp rc=%d", rc);
		CHECK(cp.magic == CS_ANALYSIS_CHECKPOINT_MAGIC &&
			      cp.version == CS_ANALYSIS_CHECKPOINT_VERSION,
		      "cp magic");
		CHECK_EQ_U64(cp.seq, 13, "cp seq");
		cs_analysis_close(s1);

		cs_analysis_session *s2 = NULL;
		recvec rest = { 0 };
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, NULL, &s2);
		CHECK(rc == CS_ANALYSIS_DONE, "cp open2");
		rc = cs_analysis_add_range(s2, &r);
		CHECK(rc == CS_ANALYSIS_DONE, "cp add2");
		rc = cs_analysis_resume(s2, &cp);
		CHECK(rc == CS_ANALYSIS_DONE, "resume rc=%d", rc);
		CHECK_EQ_U64(cs_analysis_emitted(s2), 13, "resume seq base");
		rc = cs_analysis_run(s2, collect_cb, &rest);
		CHECK(rc == CS_ANALYSIS_DONE, "rest run rc=%d", rc);
		CHECK(first.n + rest.n == full.n, "cp concat count %zu+%zu",
		      first.n, rest.n);
		for (size_t i = 0; i < first.n; i++)
			assert_record_equal(&first.a[i], &full.a[i],
					    "cp-first");
		for (size_t i = 0; i < rest.n; i++)
			assert_record_equal(&rest.a[i], &full.a[13 + i],
					    "cp-rest");
		cs_analysis_close(s2);
		free(first.a);
		free(rest.a);

		/* bad checkpoint rejected */
		cs_analysis_session *s3 = NULL;
		cs_analysis_checkpoint bad = cp;
		bad.magic = 0xdeadbeef;
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, NULL, &s3);
		rc = cs_analysis_add_range(s3, &r);
		CHECK(cs_analysis_resume(s3, &bad) == CS_ANALYSIS_ERR_BADARG,
		      "bad cp rejected");
		cs_analysis_close(s3);
	}

	/* 5c: cancel flag stops run at the next item boundary */
	{
		cs_analysis_session *s = NULL;
		recvec got = { 0 };
		rc = cs_analysis_open(CS_ARCH_X86, CS_MODE_64, NULL, &s);
		rc = cs_analysis_add_range(s, &r);
		/* request cancel before running: observed at top of loop */
		cs_analysis_request_cancel(s);
		rc = cs_analysis_run(s, collect_cb, &got);
		CHECK(rc == CS_ANALYSIS_STOPPED, "cancel run rc=%d", rc);
		CHECK(got.n == 0, "cancel before first item got %zu", got.n);
		/* flag was consumed; a normal run now processes everything */
		rc = cs_analysis_run(s, collect_cb, &got);
		CHECK(rc == CS_ANALYSIS_DONE, "post-cancel run rc=%d", rc);
		CHECK(got.n == full.n, "post-cancel count %zu", got.n);
		cs_analysis_close(s);
		free(got.a);
	}

	free(full.a);
}

/* ------------------------------------------------------------------ */
/* Scenario 6: compatibility with the legacy entry points            */
/* ------------------------------------------------------------------ */

static void test_compatibility(void)
{
	/* Same bytes as scenario 1; legacy batch disasm must return all 4
	 * instructions with the same address order and fields. */
	static const uint8_t code[] = {
		0x48, 0x89, 0xc8, 0x48, 0x8b, 0x44, 0x8b,
		0x10, 0xe9, 0x00, 0x00, 0x00, 0x00, 0x90,
	};
	csh h;
	cs_err e = cs_open(CS_ARCH_X86, CS_MODE_64, &h);
	CHECK(e == CS_ERR_OK, "legacy open");
	cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

	cs_insn *legacy = NULL;
	size_t cnt = cs_disasm(h, code, sizeof(code), 0x1000, 0, &legacy);
	CHECK(cnt == 4, "legacy cs_disasm count %zu", cnt);
	if (cnt == 4) {
		static const uint64_t addrs[4] = { 0x1000, 0x1003, 0x1008,
						   0x100d };
		for (size_t i = 0; i < cnt; i++) {
			CHECK_EQ_U64(legacy[i].address, addrs[i],
				     "legacy addr[%zu]", i);
			CHECK(legacy[i].size != 0, "legacy size[%zu]", i);
			CHECK(legacy[i].detail != NULL, "legacy detail[%zu]",
			      i);
		}
		/* legacy illegal-byte behavior is unchanged: batch stops at
		 * the first undecodable byte and returns the prefix. */
		static const uint8_t with_bad[] = { 0x90, 0xce, 0x90 };
		cs_insn *leg2 = NULL;
		size_t c2 = cs_disasm(h, with_bad, sizeof(with_bad), 0x2000, 0,
				      &leg2);
		CHECK(c2 == 1 && leg2[0].address == 0x2000 &&
			      strcmp(leg2[0].mnemonic, "nop") == 0,
		      "legacy stops at invalid (cnt=%zu)", c2);
		cs_free(leg2, c2);
		cs_free(legacy, cnt);
	}

	/* The new one-shot convenience entry agrees with the session API. */
	{
		cs_analysis_range r = { 0x1000, code, sizeof(code) };
		recvec v = { 0 };
		cs_analysis_status rc = cs_analysis_analyze(
			CS_ARCH_X86, CS_MODE_64, NULL, &r, 1, collect_cb, &v);
		CHECK(rc == CS_ANALYSIS_DONE && v.n == 4,
		      "one-shot analyze rc=%d n=%zu", rc, v.n);
		CHECK_EQ_U64(v.a[2].target, 0x100d, "one-shot target");
		free(v.a);
	}

	cs_close(&h);
}

int main(void)
{
	test_single_range_manifest();
	test_cross_range_branch();
	test_overlap();
	test_invalid_and_truncated();
	test_cancel_resume();
	test_compatibility();

	printf("\nanalysis tests: %d checks, %d failures\n", g_checks,
	       g_failures);
	return g_failures == 0 ? 0 : 1;
}
