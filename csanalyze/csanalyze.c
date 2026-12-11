/*
 * csanalyze - command line driver for the bounded multi-range data-flow
 * analysis API (cs_analysis_*).
 *
 * Subcommands:
 *   dump   Analyze a text manifest of address ranges and emit JSONL records.
 *   bench  Fixed-workload throughput / memory gate driver.
 *   help   Show usage.
 *
 * Manifest format (line oriented, '#' comments, blank lines ignored):
 *   arch x86            # x86 | arm | arm64 | riscv | mips | ppc | ...
 *   mode 64             # x86: 16|32|64 ; other archs use numeric cs_mode
 *   syntax intel        # default | intel | att
 *   overlap first       # first | last | error
 *   invalid skip        # skip | stop
 *   range <hex-address> <hex-bytes>   # hex bytes may contain spaces
 *
 * dump options:
 *   --manifest FILE     manifest path (default: stdin)
 *   --out FILE          JSONL output (default: stdout)
 *   --stop-after N      stop after N records (callback cancellation)
 *   --checkpoint FILE   write resume checkpoint JSON after stopping
 *   --resume FILE       restore a checkpoint produced by --checkpoint
 *
 * bench options:
 *   --insns N           target instruction count (default 20000000)
 *   --runs R            timed runs (default 3)
 *   --pattern NAME      dense | alu | mem | branch (default dense)
 *   --threshold-sec S   median time gate (default 8.0)
 *   --mem-mib M         peak RSS gate in MiB (default 128)
 */

#include <capstone/cs_analysis.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>

static void usage(FILE *out)
{
	fprintf(out,
		"usage:\n"
		"  csanalyze dump [--manifest FILE] [--out FILE] "
		"[--format jsonl|text] [--stop-after N] "
		"[--checkpoint FILE] [--resume FILE]\n"
		"  csanalyze bench [--insns N] [--runs R] [--pattern dense|alu|"
		"mem|branch] [--threshold-sec S] [--mem-mib M]\n"
		"  csanalyze help\n");
}

static void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(2);
}

static double now_monotonic(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* ------------------------------------------------------------------ */
/* JSONL output                                                        */
/* ------------------------------------------------------------------ */

static void json_escape(FILE *f, const char *s)
{
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		switch (*p) {
		case '"':
			fputs("\\\"", f);
			break;
		case '\\':
			fputs("\\\\", f);
			break;
		case '\b':
			fputs("\\b", f);
			break;
		case '\f':
			fputs("\\f", f);
			break;
		case '\n':
			fputs("\\n", f);
			break;
		case '\r':
			fputs("\\r", f);
			break;
		case '\t':
			fputs("\\t", f);
			break;
		default:
			if (*p < 0x20)
				fprintf(f, "\\u%04x", *p);
			else
				fputc(*p, f);
		}
	}
}

static const char *kind_name(uint8_t kind)
{
	switch (kind) {
	case CS_ANALYSIS_KIND_INSN:
		return "insn";
	case CS_ANALYSIS_KIND_INVALID:
		return "invalid";
	case CS_ANALYSIS_KIND_TRUNCATED:
		return "truncated";
	default:
		return "unknown";
	}
}

static void write_record_json(FILE *f, const cs_analysis_record *r)
{
	uint8_t i;

	fputc('{', f);
	fprintf(f, "\"seq\":%llu,", (unsigned long long)r->seq);
	fprintf(f, "\"kind\":\"%s\",", kind_name(r->kind));
	fprintf(f, "\"address\":\"0x%llx\",", (unsigned long long)r->address);
	fprintf(f, "\"size\":%u,", r->size);
	fprintf(f, "\"id\":%u,", r->insn_id);

	fputs("\"bytes\":\"", f);
	for (i = 0; i < r->size && i < CS_ANALYSIS_MAX_BYTES; i++)
		fprintf(f, "%02x", r->bytes[i]);
	fputs("\",", f);

	fputs("\"mnemonic\":\"", f);
	json_escape(f, r->mnemonic);
	fputs("\",\"op_str\":\"", f);
	json_escape(f, r->op_str);
	fputs("\",", f);

	fputs("\"groups\":[", f);
	for (i = 0; i < r->groups_count; i++)
		fprintf(f, "%s%u", i ? "," : "", r->groups[i]);
	fputs("],", f);

	fputs("\"flow\":[", f);
	int first = 1;
	struct {
		unsigned bit;
		const char *name;
	} flows[] = {
		{ CS_ANALYSIS_FLOW_JUMP, "jump" },
		{ CS_ANALYSIS_FLOW_CALL, "call" },
		{ CS_ANALYSIS_FLOW_RETURN, "return" },
		{ CS_ANALYSIS_FLOW_INT, "int" },
		{ CS_ANALYSIS_FLOW_IRET, "iret" },
		{ CS_ANALYSIS_FLOW_PRIVILEGE, "privilege" },
		{ CS_ANALYSIS_FLOW_BRANCH_RELATIVE, "branch_relative" },
	};
	for (i = 0; i < sizeof(flows) / sizeof(flows[0]); i++) {
		if (r->flow & flows[i].bit) {
			fprintf(f, "%s\"%s\"", first ? "" : ",", flows[i].name);
			first = 0;
		}
	}
	fputs("],", f);

	fputs("\"regs_read\":[", f);
	for (i = 0; i < r->regs_read_count; i++)
		fprintf(f, "%s%u", i ? "," : "", r->regs_read[i]);
	fputs("],\"regs_write\":[", f);
	for (i = 0; i < r->regs_write_count; i++)
		fprintf(f, "%s%u", i ? "," : "", r->regs_write[i]);
	fputs("],", f);

	fputs("\"mem\":[", f);
	for (i = 0; i < r->mem_count; i++) {
		const cs_analysis_mem *m = &r->mem[i];
		if (i)
			fputc(',', f);
		fprintf(f,
			"{\"segment\":%u,\"base\":%u,\"index\":%u,\"scale\":%d,"
			"\"size\":%u,\"access\":%u,\"disp\":%lld}",
			m->segment, m->base, m->index, (int)m->scale, m->size,
			m->access, (long long)m->disp);
	}
	fputs("],", f);

	const char *tk = "none";
	if (r->target_kind == CS_ANALYSIS_TARGET_DIRECT)
		tk = "direct";
	else if (r->target_kind == CS_ANALYSIS_TARGET_INDIRECT)
		tk = "indirect";
	fprintf(f, "\"target_kind\":\"%s\",", tk);
	fprintf(f, "\"target\":\"0x%llx\",", (unsigned long long)r->target);
	if (r->target_range == UINT64_MAX)
		fputs("\"target_range\":null,", f);
	else
		fprintf(f, "\"target_range\":%llu,",
			(unsigned long long)r->target_range);
	if (r->target_segment == UINT64_MAX)
		fputs("\"target_segment\":null,", f);
	else
		fprintf(f, "\"target_segment\":%llu,",
			(unsigned long long)r->target_segment);
	fprintf(f, "\"range\":%llu,", (unsigned long long)r->range_index);
	fprintf(f, "\"segment\":%llu,", (unsigned long long)r->segment_index);
	fprintf(f, "\"range_offset\":%llu}",
		(unsigned long long)r->range_offset);
	fputc('\n', f);
}

/* ------------------------------------------------------------------ */
/* minimal manifest parsing                                            */
/* ------------------------------------------------------------------ */

typedef struct {
	cs_arch arch;
	cs_mode mode;
	char mode_text[64];
	cs_analysis_options opts;
	cs_analysis_range *ranges;
	size_t nranges;
	size_t cap_ranges;
} manifest;

/* Resolve a human mode token. The manifest uses the familiar bit widths
 * for x86 ("16"/"32"/"64"); other tokens are parsed as raw cs_mode values
 * (decimal or 0x...), and common ARM names are accepted. */
static cs_mode parse_mode(cs_arch arch, const char *s)
{
	if (arch == CS_ARCH_X86) {
		if (!strcmp(s, "16"))
			return CS_MODE_16;
		if (!strcmp(s, "32"))
			return CS_MODE_32;
		if (!strcmp(s, "64"))
			return CS_MODE_64;
	}
	if (!strcmp(s, "arm"))
		return CS_MODE_ARM;
	if (!strcmp(s, "thumb"))
		return CS_MODE_THUMB;
	if (!strcmp(s, "mclass"))
		return CS_MODE_MCLASS;
	if (!strcmp(s, "v8"))
		return CS_MODE_V8;
	return (cs_mode)strtoull(s, NULL, 0);
}

static cs_arch parse_arch(const char *s)
{
	if (!strcmp(s, "x86") || !strcmp(s, "x86_64") || !strcmp(s, "x64"))
		return CS_ARCH_X86;
	if (!strcmp(s, "arm"))
		return CS_ARCH_ARM;
	if (!strcmp(s, "arm64") || !strcmp(s, "aarch64"))
		return CS_ARCH_AARCH64;
	if (!strcmp(s, "riscv"))
		return CS_ARCH_RISCV;
	if (!strcmp(s, "mips"))
		return CS_ARCH_MIPS;
	if (!strcmp(s, "ppc") || !strcmp(s, "powerpc"))
		return CS_ARCH_PPC;
	if (!strcmp(s, "systemz") || !strcmp(s, "sysz"))
		return CS_ARCH_SYSTEMZ;
	if (!strcmp(s, "sparc"))
		return CS_ARCH_SPARC;
	if (!strcmp(s, "m68k"))
		return CS_ARCH_M68K;
	if (!strcmp(s, "m680x"))
		return CS_ARCH_M680X;
	if (!strcmp(s, "tricore"))
		return CS_ARCH_TRICORE;
	if (!strcmp(s, "alpha"))
		return CS_ARCH_ALPHA;
	if (!strcmp(s, "hppa"))
		return CS_ARCH_HPPA;
	if (!strcmp(s, "loongarch"))
		return CS_ARCH_LOONGARCH;
	if (!strcmp(s, "xtensa"))
		return CS_ARCH_XTENSA;
	if (!strcmp(s, "arc"))
		return CS_ARCH_ARC;
	if (!strcmp(s, "bpf"))
		return CS_ARCH_BPF;
	if (!strcmp(s, "wasm"))
		return CS_ARCH_WASM;
	if (!strcmp(s, "evm"))
		return CS_ARCH_EVM;
	if (!strcmp(s, "sh"))
		return CS_ARCH_SH;
	if (!strcmp(s, "xcore"))
		return CS_ARCH_XCORE;
	if (!strcmp(s, "tms320c64x"))
		return CS_ARCH_TMS320C64X;
	if (!strcmp(s, "mos65xx"))
		return CS_ARCH_MOS65XX;
	return (cs_arch)-1;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* Parse a hex string with optional whitespace into a freshly malloc'd
 * buffer. Returns the byte count, or (size_t)-1 on bad hex. */
static size_t parse_hex_bytes(const char *s, uint8_t **out)
{
	size_t cap = strlen(s) / 2 + 1;
	uint8_t *buf = (uint8_t *)malloc(cap);
	size_t n = 0;
	int hi = -1;

	if (buf == NULL)
		die("out of memory");

	for (const char *p = s; *p; p++) {
		if (isspace((unsigned char)*p))
			continue;
		int v = hex_nibble(*p);
		if (v < 0) {
			free(buf);
			return (size_t)-1;
		}
		if (hi < 0) {
			hi = v;
		} else {
			buf[n++] = (uint8_t)((hi << 4) | v);
			hi = -1;
		}
	}
	if (hi >= 0) {
		free(buf);
		return (size_t)-1;
	}
	*out = buf;
	return n;
}

static char *trim(char *s)
{
	while (*s && isspace((unsigned char)*s))
		s++;
	char *end = s + strlen(s);
	while (end > s && isspace((unsigned char)*(end - 1)))
		*--end = '\0';
	return s;
}

static void manifest_push_range(manifest *m, uint64_t addr, uint8_t *bytes,
				size_t n)
{
	if (m->nranges == m->cap_ranges) {
		size_t nc = m->cap_ranges == 0 ? 8 : m->cap_ranges * 2;
		cs_analysis_range *nr = (cs_analysis_range *)realloc(
			m->ranges, nc * sizeof(*nr));
		if (nr == NULL)
			die("out of memory");
		m->ranges = nr;
		m->cap_ranges = nc;
	}
	m->ranges[m->nranges].addr = addr;
	m->ranges[m->nranges].code = bytes; /* ownership transferred */
	m->ranges[m->nranges].size = n;
	m->nranges++;
}

static manifest *parse_manifest(FILE *f)
{
	manifest *m = (manifest *)calloc(1, sizeof(*m));
	char line[1 << 20];
	int lineno = 0;
	int have_arch = 0, have_mode = 0;

	if (m == NULL)
		die("out of memory");
	m->arch = CS_ARCH_X86;
	m->mode = CS_MODE_64;
	strcpy(m->mode_text, "64");
	m->opts.struct_size = sizeof(m->opts);
	m->opts.overlap_policy = CS_ANALYSIS_OVERLAP_FIRST;
	m->opts.invalid_policy = CS_ANALYSIS_INVALID_SKIP_BYTE;

	while (fgets(line, sizeof(line), f) != NULL) {
		char *p;
		lineno++;
		/* Lines longer than the buffer are unsupported; fgets keeps
		 * the remainder for the next iteration and the parse fails
		 * on the malformed token below. */
		p = trim(line);
		if (*p == '\0' || *p == '#')
			continue;

		if (!strncmp(p, "arch", 4) &&
		    (p[4] == ' ' || p[4] == '\t' || p[4] == '=')) {
			char val[64];
			if (sscanf(p + 4, " %63s", val) != 1)
				die("manifest line %d: bad arch", lineno);
			m->arch = parse_arch(val);
			if ((int)m->arch < 0)
				die("manifest line %d: unknown arch '%s'",
				    lineno, val);
			have_arch = 1;
		} else if (!strncmp(p, "mode", 4) &&
			   (p[4] == ' ' || p[4] == '\t' || p[4] == '=')) {
			char val[64];
			if (sscanf(p + 4, " %63s", val) != 1)
				die("manifest line %d: bad mode", lineno);
			snprintf(m->mode_text, sizeof(m->mode_text), "%s", val);
			have_mode = 1;
		} else if (!strncmp(p, "syntax", 6) &&
			   (p[6] == ' ' || p[6] == '\t' || p[6] == '=')) {
			char val[32];
			if (sscanf(p + 6, " %31s", val) != 1)
				die("manifest line %d: bad syntax", lineno);
			if (!strcmp(val, "intel"))
				m->opts.syntax = CS_OPT_SYNTAX_INTEL;
			else if (!strcmp(val, "att"))
				m->opts.syntax = CS_OPT_SYNTAX_ATT;
			else if (!strcmp(val, "default"))
				m->opts.syntax = 0;
			else
				die("manifest line %d: unknown syntax '%s'",
				    lineno, val);
		} else if (!strncmp(p, "overlap", 7) &&
			   (p[7] == ' ' || p[7] == '\t' || p[7] == '=')) {
			char val[32];
			if (sscanf(p + 7, " %31s", val) != 1)
				die("manifest line %d: bad overlap", lineno);
			if (!strcmp(val, "first"))
				m->opts.overlap_policy =
					CS_ANALYSIS_OVERLAP_FIRST;
			else if (!strcmp(val, "last"))
				m->opts.overlap_policy =
					CS_ANALYSIS_OVERLAP_LAST;
			else if (!strcmp(val, "error"))
				m->opts.overlap_policy =
					CS_ANALYSIS_OVERLAP_ERROR;
			else
				die("manifest line %d: unknown overlap '%s'",
				    lineno, val);
		} else if (!strncmp(p, "invalid", 7) &&
			   (p[7] == ' ' || p[7] == '\t' || p[7] == '=')) {
			char val[32];
			if (sscanf(p + 7, " %31s", val) != 1)
				die("manifest line %d: bad invalid policy",
				    lineno);
			if (!strcmp(val, "skip"))
				m->opts.invalid_policy =
					CS_ANALYSIS_INVALID_SKIP_BYTE;
			else if (!strcmp(val, "stop"))
				m->opts.invalid_policy =
					CS_ANALYSIS_INVALID_STOP;
			else
				die("manifest line %d: unknown invalid '%s'",
				    lineno, val);
		} else if (!strncmp(p, "range", 5) &&
			   (p[5] == ' ' || p[5] == '\t' || p[5] == '=')) {
			char addr_tok[32];
			char *hex_start;
			uint64_t addr;
			uint8_t *bytes;
			size_t n;
			/* addr token then the rest is hex */
			if (sscanf(p + 5, " %31s", addr_tok) != 1)
				die("manifest line %d: bad range address",
				    lineno);
			errno = 0;
			addr = strtoull(addr_tok, NULL, 0);
			if (errno != 0)
				die("manifest line %d: bad address '%s'",
				    lineno, addr_tok);
			hex_start = p + 5;
			/* skip the separator after "range", then the address
			 * token, then the separator before the hex bytes */
			while (*hex_start && isspace((unsigned char)*hex_start))
				hex_start++;
			while (*hex_start &&
			       !isspace((unsigned char)*hex_start))
				hex_start++;
			while (*hex_start && isspace((unsigned char)*hex_start))
				hex_start++;
			n = parse_hex_bytes(hex_start, &bytes);
			if (n == (size_t)-1)
				die("manifest line %d: bad hex bytes", lineno);
			manifest_push_range(m, addr, bytes, n);
		} else {
			die("manifest line %d: unrecognized directive '%s'",
			    lineno, p);
		}
	}

	if (!have_arch)
		fprintf(stderr,
			"csanalyze: no arch given, defaulting to x86\n");
	if (!have_mode)
		fprintf(stderr, "csanalyze: no mode given, defaulting to 64\n");
	m->mode = parse_mode(m->arch, m->mode_text);
	if (m->nranges == 0)
		die("manifest contains no ranges");
	return m;
}

static void manifest_free(manifest *m)
{
	if (m == NULL)
		return;
	for (size_t i = 0; i < m->nranges; i++)
		free((void *)m->ranges[i].code);
	free(m->ranges);
	free(m);
}

/* ------------------------------------------------------------------ */
/* dump subcommand                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
	FILE *out;
	uint64_t count;
	uint64_t stop_after;
	int stopped;
	int text; /* 0 = JSONL manifest, 1 = one tab-separated text line */
} dump_ctx;

/* Stable per-instruction text line: address <TAB> bytes <TAB> mnemonic
 * <TAB> operands, plus a direct target annotation. Events use
 * <invalid>/<truncated> in the mnemonic column. */
static void write_record_text(FILE *f, const cs_analysis_record *r)
{
	uint8_t i;

	fprintf(f, "0x%llx\t", (unsigned long long)r->address);
	for (i = 0; i < r->size && i < CS_ANALYSIS_MAX_BYTES; i++)
		fprintf(f, "%02x", r->bytes[i]);
	fputc('\t', f);
	if (r->kind == CS_ANALYSIS_KIND_INSN) {
		fputs(r->mnemonic, f);
		fputc('\t', f);
		fputs(r->op_str, f);
	} else {
		fprintf(f, "<%s>", kind_name(r->kind));
	}
	if (r->target_kind == CS_ANALYSIS_TARGET_DIRECT)
		fprintf(f, "\t-> 0x%llx", (unsigned long long)r->target);
	fputc('\n', f);
}

static int dump_cb(const cs_analysis_record *r, void *ud)
{
	dump_ctx *c = (dump_ctx *)ud;
	if (c->text)
		write_record_text(c->out, r);
	else
		write_record_json(c->out, r);
	c->count++;
	if (c->stop_after != 0 && c->count >= c->stop_after) {
		c->stopped = 1;
		return 1;
	}
	return 0;
}

static void write_checkpoint_json(const char *path,
				  const cs_analysis_checkpoint *cp)
{
	FILE *f = fopen(path, "w");
	if (f == NULL)
		die("cannot write checkpoint '%s': %s", path, strerror(errno));
	fprintf(f,
		"{\"magic\":\"0x%08x\",\"version\":%u,\"seq\":%llu,"
		"\"segment\":%zu,\"offset\":%zu}\n",
		cp->magic, cp->version, (unsigned long long)cp->seq,
		cp->segment_index, cp->byte_offset);
	if (fclose(f) != 0)
		die("cannot close checkpoint '%s': %s", path, strerror(errno));
}

static int read_checkpoint_json(const char *path, cs_analysis_checkpoint *cp)
{
	FILE *f = fopen(path, "r");
	char buf[512];
	if (f == NULL)
		die("cannot open checkpoint '%s': %s", path, strerror(errno));
	if (fgets(buf, sizeof(buf), f) == NULL)
		die("checkpoint '%s' is empty", path);
	fclose(f);

	memset(cp, 0, sizeof(*cp));
	unsigned magic = 0, version = 0;
	unsigned long long seq = 0;
	size_t segment = 0, offset = 0;
	if (sscanf(buf,
		   "{\"magic\":\"0x%x\",\"version\":%u,\"seq\":%llu,"
		   "\"segment\":%zu,\"offset\":%zu}",
		   &magic, &version, &seq, &segment, &offset) != 5)
		die("cannot parse checkpoint '%s'", path);
	cp->magic = (uint32_t)magic;
	cp->version = (uint32_t)version;
	cp->seq = (uint64_t)seq;
	cp->segment_index = segment;
	cp->byte_offset = offset;
	return 0;
}

static int cmd_dump(int argc, char **argv)
{
	const char *manifest_path = NULL;
	const char *out_path = NULL;
	const char *checkpoint_path = NULL;
	const char *resume_path = NULL;
	const char *format = "jsonl";
	uint64_t stop_after = 0;
	FILE *in = stdin;
	FILE *out = stdout;
	manifest *m;
	cs_analysis_session *s = NULL;
	cs_analysis_status rc;
	dump_ctx ctx = { 0 };
	cs_analysis_checkpoint cp;
	int have_cp = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--manifest") && i + 1 < argc)
			manifest_path = argv[++i];
		else if (!strcmp(argv[i], "--out") && i + 1 < argc)
			out_path = argv[++i];
		else if (!strcmp(argv[i], "--format") && i + 1 < argc)
			format = argv[++i];
		else if (!strcmp(argv[i], "--stop-after") && i + 1 < argc)
			stop_after = strtoull(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--checkpoint") && i + 1 < argc)
			checkpoint_path = argv[++i];
		else if (!strcmp(argv[i], "--resume") && i + 1 < argc)
			resume_path = argv[++i];
		else
			die("dump: unknown or incomplete argument '%s'",
			    argv[i]);
	}

	if (strcmp(format, "jsonl") != 0 && strcmp(format, "text") != 0)
		die("dump: --format must be jsonl or text (got '%s')", format);

	if (manifest_path != NULL) {
		in = fopen(manifest_path, "r");
		if (in == NULL)
			die("cannot open manifest '%s': %s", manifest_path,
			    strerror(errno));
	}
	m = parse_manifest(in);
	if (manifest_path != NULL)
		fclose(in);

	if (out_path != NULL) {
		out = fopen(out_path, "w");
		if (out == NULL)
			die("cannot open output '%s': %s", out_path,
			    strerror(errno));
	}

	rc = cs_analysis_open(m->arch, m->mode, &m->opts, &s);
	if (rc != CS_ANALYSIS_DONE)
		die("cs_analysis_open failed: %s", cs_analysis_strerror(rc));

	for (size_t i = 0; i < m->nranges; i++) {
		rc = cs_analysis_add_range(s, &m->ranges[i]);
		if (rc != CS_ANALYSIS_DONE)
			die("add range %zu failed: %s", i,
			    cs_analysis_strerror(rc));
	}

	if (resume_path != NULL) {
		read_checkpoint_json(resume_path, &cp);
		have_cp = 1;
		rc = cs_analysis_resume(s, &cp);
		if (rc != CS_ANALYSIS_DONE)
			die("resume failed: %s", cs_analysis_strerror(rc));
	}

	ctx.out = out;
	ctx.stop_after = stop_after;
	ctx.text = !strcmp(format, "text");
	rc = cs_analysis_run(s, dump_cb, &ctx);

	if (rc == CS_ANALYSIS_ERR_DECODE) {
		fprintf(stderr, "csanalyze: halted at undecodable byte "
				"(invalid=stop policy)\n");
		cs_analysis_close(s);
		manifest_free(m);
		if (out_path != NULL)
			fclose(out);
		return 3;
	}
	if (rc != CS_ANALYSIS_DONE && rc != CS_ANALYSIS_STOPPED)
		die("analysis failed: %s", cs_analysis_strerror(rc));

	if (rc == CS_ANALYSIS_STOPPED && checkpoint_path != NULL) {
		rc = cs_analysis_get_checkpoint(s, &cp);
		if (rc != CS_ANALYSIS_DONE)
			die("checkpoint failed: %s", cs_analysis_strerror(rc));
		write_checkpoint_json(checkpoint_path, &cp);
	}

	cs_analysis_close(s);
	manifest_free(m);
	if (out_path != NULL) {
		if (fclose(out) != 0)
			die("close output failed: %s", strerror(errno));
	}
	(void)have_cp;
	return 0;
}

/* ------------------------------------------------------------------ */
/* bench subcommand                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
	uint64_t checksum;
	uint64_t count;
} bench_sink;

static int bench_cb(const cs_analysis_record *r, void *ud)
{
	bench_sink *b = (bench_sink *)ud;
	b->count++;
	b->checksum ^= r->seq * 0x9e3779b97f4a7c15ULL;
	b->checksum += r->address + r->size + r->insn_id;
	b->checksum += (uint64_t)r->regs_read_count * 131 +
		       (uint64_t)r->regs_write_count * 977 +
		       (uint64_t)r->mem_count * 7919;
	for (uint8_t i = 0; i < r->mem_count; i++)
		b->checksum += (uint64_t)(r->mem[i].base + r->mem[i].index +
					  (uint64_t)(r->mem[i].disp & 0xffff));
	if (r->target_kind == CS_ANALYSIS_TARGET_DIRECT)
		b->checksum += r->target;
	/* Touch the text fields so string extraction is part of the measured
	 * path (the record already carries copied text). */
	for (const char *p = r->op_str; *p; p++)
		b->checksum = b->checksum * 33 + (unsigned char)*p;
	return 0;
}

/* Build a deterministic dense x86-64 buffer. Returns the buffer and the
 * number of instructions it contains (at least @insns). */
static uint8_t *build_workload(const char *pattern, uint64_t insns,
			       size_t *out_bytes, uint64_t *out_count)
{
	static const uint8_t dense_block[] = {
		0x48, 0x01, 0xc8, /* add rax, rcx */
		0x48, 0x8b, 0x44, 0x8b, 0x10, /* mov rax,[rbx+rcx*4+0x10] */
		0x01, 0xc0, /* add eax, eax */
		0x90, /* nop */
		0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00 /* mov rax,1 */
	};
	const uint8_t *block;
	size_t block_len;
	uint64_t block_insns;

	if (!strcmp(pattern, "alu")) {
		static const uint8_t b[] = { 0x01, 0xc0 }; /* add eax,eax */
		block = b;
		block_len = sizeof(b);
		block_insns = 1;
	} else if (!strcmp(pattern, "mem")) {
		static const uint8_t b[] = { 0x8b, 0x00 }; /* mov eax,[rax] */
		block = b;
		block_len = sizeof(b);
		block_insns = 1;
	} else if (!strcmp(pattern, "branch")) {
		static const uint8_t b[] = { 0xeb, 0x00 }; /* jmp next */
		block = b;
		block_len = sizeof(b);
		block_insns = 1;
	} else {
		block = dense_block;
		block_len = sizeof(dense_block);
		block_insns = 5;
	}

	uint64_t blocks = (insns + block_insns - 1) / block_insns;
	size_t total = (size_t)blocks * block_len;
	uint8_t *buf = (uint8_t *)malloc(total);
	if (buf == NULL)
		die("cannot allocate %zu byte workload", total);
	for (uint64_t i = 0; i < blocks; i++)
		memcpy(buf + (size_t)i * block_len, block, block_len);

	*out_bytes = total;
	*out_count = blocks * block_insns;
	return buf;
}

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

/* Authoritative peak RSS from the kernel high-water mark. ru_maxrss can be
 * distorted by unusual spawn/monitoring chains; VmHWM is the same kernel
 * accounting exposed via /proc and matches wait4(2) rusage. */
static long read_vm_hwm_kib(void)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	long hwm = -1;

	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (!strncmp(line, "VmHWM:", 7)) {
			hwm = atol(line + 7);
			break;
		}
	}
	fclose(f);
	return hwm;
}

static int cmd_bench(int argc, char **argv)
{
	uint64_t insns = 20000000;
	int runs = 3;
	const char *pattern = "dense";
	double threshold = 8.0;
	unsigned mem_mib = 128;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--insns") && i + 1 < argc)
			insns = strtoull(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--runs") && i + 1 < argc)
			runs = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--pattern") && i + 1 < argc)
			pattern = argv[++i];
		else if (!strcmp(argv[i], "--threshold-sec") && i + 1 < argc)
			threshold = atof(argv[++i]);
		else if (!strcmp(argv[i], "--mem-mib") && i + 1 < argc)
			mem_mib = (unsigned)atoi(argv[++i]);
		else
			die("bench: unknown or incomplete argument '%s'",
			    argv[i]);
	}
	if (runs < 1)
		die("bench: --runs must be >= 1");

	size_t bytes;
	uint64_t count;
	uint8_t *buf = build_workload(pattern, insns, &bytes, &count);
	cs_analysis_range range = { 0x10000, buf, bytes };

	double *times = (double *)malloc((size_t)runs * sizeof(*times));
	if (times == NULL)
		die("out of memory");
	bench_sink sink = { 0 };

	for (int r = 0; r < runs; r++) {
		bench_sink run_sink = { 0 };
		double t0 = now_monotonic();
		cs_analysis_status rc =
			cs_analysis_analyze(CS_ARCH_X86, CS_MODE_64, NULL,
					    &range, 1, bench_cb, &run_sink);
		double t1 = now_monotonic();
		if (rc != CS_ANALYSIS_DONE)
			die("bench analysis failed: %s",
			    cs_analysis_strerror(rc));
		times[r] = t1 - t0;
		sink.checksum ^= run_sink.checksum;
		sink.count += run_sink.count;
		if (run_sink.count != count)
			die("bench: decoded %llu records, expected %llu",
			    (unsigned long long)run_sink.count,
			    (unsigned long long)count);
	}

	qsort(times, (size_t)runs, sizeof(*times), cmp_double);
	double median = times[runs / 2];
	struct rusage ru;
	getrusage(RUSAGE_SELF, &ru);
	long rss_ru_kib = ru.ru_maxrss; /* Linux: KiB */
	long rss_hwm_kib = read_vm_hwm_kib();
	long rss_kib = rss_hwm_kib > 0 ? rss_hwm_kib : rss_ru_kib;
	long mem_limit_kib = (long)mem_mib * 1024;
	int time_pass = median <= threshold;
	int mem_pass = rss_kib <= mem_limit_kib;

	printf("BENCH pattern=%s target=%" PRIu64 " decoded=%" PRIu64
	       " bytes=%zu runs=%d\n",
	       pattern, insns, count, bytes, runs);
	printf("TIMES");
	for (int r = 0; r < runs; r++)
		printf(" %.3f", times[r]);
	printf(" (s)\n");
	printf("MEDIAN=%.3fs rate=%.2fM/s threshold=%.3fs time_gate=%s\n",
	       median, (double)count / median / 1e6, threshold,
	       time_pass ? "PASS" : "FAIL");
	printf("RSS_GETRUSAGE=%ldKiB RSS_VMHWM=%ldKiB (%.1fMiB) limit=%uMiB "
	       "mem_gate=%s\n",
	       rss_ru_kib, rss_kib, rss_kib / 1024.0, mem_mib,
	       mem_pass ? "PASS" : "FAIL");
	printf("CHECKSUM=%llu\n", (unsigned long long)sink.checksum);
	printf("GATE=%s\n", (time_pass && mem_pass) ? "PASS" : "FAIL");

	free(times);
	free(buf);
	return (time_pass && mem_pass) ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc < 2 || !strcmp(argv[1], "help") || !strcmp(argv[1], "-h") ||
	    !strcmp(argv[1], "--help")) {
		usage(stdout);
		return argc < 2 ? 1 : 0;
	}

	if (!strcmp(argv[1], "dump"))
		return cmd_dump(argc - 1, argv + 1);
	if (!strcmp(argv[1], "bench"))
		return cmd_bench(argc - 1, argv + 1);

	usage(stderr);
	fprintf(stderr, "csanalyze: unknown subcommand '%s'\n", argv[1]);
	return 2;
}
