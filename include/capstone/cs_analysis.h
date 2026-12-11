/* Capstone Disassembly Engine */
/* Bounded multi-range data-flow analysis entry point. */

#ifndef CS_ANALYSIS_H
#define CS_ANALYSIS_H

#include "capstone.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * cs_analysis is a streaming, bounded-memory layer on top of the normal
 * Capstone decoder. It accepts several address ranges (which may overlap),
 * merges them into disjoint coverage segments with a deterministic owner
 * policy, and emits one self-contained data-flow record per item:
 *
 *   - one decoded instruction, or
 *   - one undecodable byte (CS_ANALYSIS_KIND_INVALID, one byte consumed), or
 *   - the trailing bytes of a range that start an instruction the buffer
 *     cannot hold (CS_ANALYSIS_KIND_TRUNCATED).
 *
 * Records are produced one at a time through cs_analysis_next() or a
 * callback. The session never accumulates the whole instruction stream, so
 * peak extra memory is O(number of ranges + one decoder scratch
 * instruction) and is independent of the total number of instructions.
 *
 * State lifecycle:
 *
 *   - Every delivered record has a unique monotonic sequence number and a
 *     unique address inside the merged coverage (overlapping ranges are
 *     deduplicated by the overlap policy).
 *   - Cancellation is supported either by returning non-zero from the
 *     run callback or by calling cs_analysis_request_cancel(). The cursor
 *     already points at the next unproduced item, so calling
 *     cs_analysis_run()/cs_analysis_next() again resumes without
 *     re-emitting the verified prefix.
 *   - A checkpoint can be serialized with cs_analysis_checkpoint() and
 *     restored in another session with cs_analysis_resume(), giving the
 *     same exactly-once guarantee across process boundaries.
 *
 * The legacy cs_disasm()/cs_disasm_iter() entry points and their semantics
 * are untouched; this module is purely additive.
 */

#define CS_ANALYSIS_API_MAJOR 1
#define CS_ANALYSIS_API_MINOR 0

/* Fixed fact array bounds. Register lists match cs_regs (uint16_t[64]). */
#define CS_ANALYSIS_MAX_REGS 64
#define CS_ANALYSIS_MAX_GROUPS 16
#define CS_ANALYSIS_MAX_MEM_OPS 8
#define CS_ANALYSIS_MAX_BYTES 24 /* matches cs_insn.bytes */

/* Item classification. */
typedef enum cs_analysis_kind {
	CS_ANALYSIS_KIND_INSN = 0, /* a fully decoded instruction */
	CS_ANALYSIS_KIND_INVALID = 1, /* an undecodable byte; exactly 1 byte */
	CS_ANALYSIS_KIND_TRUNCATED = 2 /* tail starts an instruction longer
					  than the remaining range bytes */
} cs_analysis_kind;

/* Control-flow fact bitmask (cs_analysis_record.flow). The low values use
 * the same numbering as CS_GRP_JUMP..CS_GRP_BRANCH_RELATIVE so the raw
 * group list stays interpretable. */
#define CS_ANALYSIS_FLOW_JUMP (1u << 0)
#define CS_ANALYSIS_FLOW_CALL (1u << 1)
#define CS_ANALYSIS_FLOW_RETURN (1u << 2)
#define CS_ANALYSIS_FLOW_INT (1u << 3)
#define CS_ANALYSIS_FLOW_IRET (1u << 4)
#define CS_ANALYSIS_FLOW_PRIVILEGE (1u << 5)
#define CS_ANALYSIS_FLOW_BRANCH_RELATIVE (1u << 6)

/* How a branch/call target is represented. */
typedef enum cs_analysis_target_kind {
	CS_ANALYSIS_TARGET_NONE = 0, /* not a control-flow transfer */
	CS_ANALYSIS_TARGET_DIRECT = 1, /* absolute target in record.target */
	CS_ANALYSIS_TARGET_INDIRECT = 2 /* register/memory indirect transfer */
} cs_analysis_target_kind;

/* Ownership policy for overlapping address intervals. */
typedef enum cs_analysis_overlap_policy {
	/* The range added first owns the overlapping bytes (default). */
	CS_ANALYSIS_OVERLAP_FIRST = 0,
	/* The range added last owns the overlapping bytes. */
	CS_ANALYSIS_OVERLAP_LAST = 1,
	/* Adding ranges whose address intervals intersect is an error. */
	CS_ANALYSIS_OVERLAP_ERROR = 2
} cs_analysis_overlap_policy;

/* Policy for a byte the decoder cannot decode. */
typedef enum cs_analysis_invalid_policy {
	/* Emit an INVALID record for the byte and resync at the next byte
	 * (default; the whole byte span is accounted for). */
	CS_ANALYSIS_INVALID_SKIP_BYTE = 0,
	/* Stop the sweep at the bad byte; the cursor keeps its position and
	 * cs_analysis_next() can be used to inspect/resume manually. */
	CS_ANALYSIS_INVALID_STOP = 1
} cs_analysis_invalid_policy;

/* Return status of the session/run functions. */
typedef enum cs_analysis_status {
	CS_ANALYSIS_DONE = 0, /* whole merged coverage was produced */
	CS_ANALYSIS_STOPPED = 1, /* stopped by callback/cancel, cursor intact */
	CS_ANALYSIS_ERR_BADARG = -1,
	CS_ANALYSIS_ERR_MEM = -2,
	CS_ANALYSIS_ERR_ARCH = -3,
	CS_ANALYSIS_ERR_OVERLAP = -4,
	CS_ANALYSIS_ERR_STATE = -5,
	CS_ANALYSIS_ERR_DECODE = -6
} cs_analysis_status;

/* One caller-supplied byte span. @code must remain valid for the lifetime
 * of the session (or until the sweep has consumed it); the engine does not
 * copy range bytes. */
typedef struct cs_analysis_range {
	uint64_t addr; /* address assigned to code[0] */
	const uint8_t *code;
	size_t size;
} cs_analysis_range;

/* Optional engine configuration. Pass NULL for defaults. The structure size
 * field allows forward/backward ABI compatibility. */
typedef struct cs_analysis_options {
	size_t struct_size; /* set to sizeof(cs_analysis_options) */

	/* Assembly syntax for the internal Capstone handle.
	 * Use CS_OPT_SYNTAX_INTEL / CS_OPT_SYNTAX_ATT / ...; 0 keeps the
	 * Capstone default (AT&T for x86). */
	int syntax;

	cs_analysis_overlap_policy overlap_policy;
	cs_analysis_invalid_policy invalid_policy;

	uint32_t flags; /* reserved, must be 0 */
} cs_analysis_options;

/* Compact memory-access fact. Register ids are Capstone architecture
 * register ids (same namespace as cs_detail operands). */
typedef struct cs_analysis_mem {
	uint16_t segment; /* segment register id, 0 when absent */
	uint16_t base; /* base register id, 0 when absent */
	uint16_t index; /* index register id, 0 when absent */
	int16_t scale; /* index scale (1/2/4/8), 0 when there is no index */
	uint8_t size; /* accessed operand size in bytes, 0 if unknown */
	uint8_t access; /* cs_ac_type bitmask: CS_AC_READ/WRITE */
	int64_t disp; /* displacement */
} cs_analysis_mem;

/* One self-contained data-flow record. The pointer returned by
 * cs_analysis_next()/the run callback is owned by the session and remains
 * valid only until the next cs_analysis_next()/run step. Copy the fields
 * out if the record must outlive the step. */
typedef struct cs_analysis_record {
	uint64_t address; /* start address in the merged address space */
	uint64_t target; /* resolved direct branch/call target address */
	uint64_t seq; /* monotonic 0-based item sequence in this session */
	uint64_t range_index; /* input range owning this item's bytes */
	uint64_t segment_index; /* merged disjoint segment index */
	uint64_t range_offset; /* offset of item start inside its input range */
	uint64_t target_range; /* input range containing @target, or UINT64_MAX */
	uint64_t target_segment; /* merged segment containing @target, or MAX */

	uint32_t insn_id; /* Capstone instruction id; 0 for events */
	uint16_t size; /* consumed bytes: insn length / 1 / tail length */
	uint8_t kind; /* cs_analysis_kind */
	uint8_t flow; /* CS_ANALYSIS_FLOW_* bitmask */
	uint8_t target_kind; /* cs_analysis_target_kind */
	uint8_t regs_read_count;
	uint8_t regs_write_count;
	uint8_t mem_count;
	uint8_t groups_count;

	uint8_t bytes[CS_ANALYSIS_MAX_BYTES]; /* machine bytes (prefix truncated) */
	uint16_t regs_read[CS_ANALYSIS_MAX_REGS]; /* def/use via cs_regs_access */
	uint16_t regs_write[CS_ANALYSIS_MAX_REGS];
	uint8_t groups[CS_ANALYSIS_MAX_GROUPS]; /* raw arch group ids */
	cs_analysis_mem mem[CS_ANALYSIS_MAX_MEM_OPS];

	char mnemonic[CS_MNEMONIC_SIZE];
	char op_str[160];
} cs_analysis_record;

/* Opaque streaming session. */
typedef struct cs_analysis_session cs_analysis_session;

/* Callback for cs_analysis_run(). Return 0 to continue; any non-zero value
 * pauses the run with CS_ANALYSIS_STOPPED and keeps the cursor. */
typedef int(CAPSTONE_API *cs_analysis_cb_t)(const cs_analysis_record *rec,
					    void *user_data);

/* Resumable cursor checkpoint. Opaque-ish POD; fields are public so a
 * driver can persist them as binary or JSON. */
typedef struct cs_analysis_checkpoint {
	uint32_t magic; /* CS_ANALYSIS_CHECKPOINT_MAGIC */
	uint32_t version; /* CS_ANALYSIS_CHECKPOINT_VERSION */
	uint64_t seq; /* next sequence number to assign */
	size_t segment_index; /* current merged segment */
	size_t byte_offset; /* byte offset inside that segment */
} cs_analysis_checkpoint;

#define CS_ANALYSIS_CHECKPOINT_MAGIC 0x4353414eu /* 'CSAN' */
#define CS_ANALYSIS_CHECKPOINT_VERSION 1

/* Create a session for @arch/@mode with an internal detail-enabled Capstone
 * handle. @opts may be NULL. Returns CS_ANALYSIS_DONE (0) on success. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API
cs_analysis_open(cs_arch arch, cs_mode mode, const cs_analysis_options *opts,
		 cs_analysis_session **session);

/* Append one range. Ranges must be added before the first step; adding the
 * same span twice is an overlap handled by the configured policy. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API cs_analysis_add_range(
	cs_analysis_session *session, const cs_analysis_range *range);

/* Reset the cursor to the beginning while keeping all ranges and options,
 * so the same input can be analyzed again from a clean prefix. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API
cs_analysis_reset(cs_analysis_session *session);

/* Produce the next record. Returns a session-owned record pointer, or NULL
 * when the merged coverage is exhausted or an error occurred; inspect
 * cs_analysis_errno()/cs_analysis_finished(). */
CAPSTONE_EXPORT const cs_analysis_record *CAPSTONE_API
cs_analysis_next(cs_analysis_session *session);

/* Stream all remaining records through @cb. Stops with
 * CS_ANALYSIS_STOPPED when the callback returns non-zero or
 * cs_analysis_request_cancel() was observed. The cursor is always left at
 * the first unproduced item, so calling run again resumes. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API cs_analysis_run(
	cs_analysis_session *session, cs_analysis_cb_t cb, void *user_data);

/* Request cancellation of an in-progress cs_analysis_run() from another
 * point (e.g. a signal handler or another thread). The flag is observed at
 * the next item boundary and cleared when the run stops. */
CAPSTONE_EXPORT void CAPSTONE_API
cs_analysis_request_cancel(cs_analysis_session *session);

/* Fill @cp with the current cursor. Valid after open/reset and after any
 * number of next()/run() steps. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API cs_analysis_get_checkpoint(
	const cs_analysis_session *session, cs_analysis_checkpoint *cp);

/* Restore a checkpoint previously produced by cs_analysis_checkpoint() on a
 * session with the same range list. The next record continues at the
 * checkpointed position and sequence number. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API cs_analysis_resume(
	cs_analysis_session *session, const cs_analysis_checkpoint *cp);

/* Number of records produced so far (== next sequence number). */
CAPSTONE_EXPORT uint64_t CAPSTONE_API
cs_analysis_emitted(const cs_analysis_session *session);

/* After a CS_ANALYSIS_INVALID_STOP halt (cs_analysis_next() returned NULL
 * with cs_analysis_errno()==CS_ANALYSIS_ERR_DECODE and the cursor still on
 * the bad byte), advance past that one byte and clear the halt. The next
 * cs_analysis_next() continues the sweep. Not needed with the default
 * CS_ANALYSIS_INVALID_SKIP_BYTE policy. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API
cs_analysis_skip_invalid(cs_analysis_session *session);

/* True once every merged segment has been produced. */
CAPSTONE_EXPORT int CAPSTONE_API
cs_analysis_finished(const cs_analysis_session *session);

/* Last session status/error (CS_ANALYSIS_DONE when no error). */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API
cs_analysis_errno(const cs_analysis_session *session);

/* Human-readable description of a status code. */
CAPSTONE_EXPORT const char *CAPSTONE_API
cs_analysis_strerror(cs_analysis_status status);

/* Destroy the session and its internal Capstone handle. */
CAPSTONE_EXPORT void CAPSTONE_API
cs_analysis_close(cs_analysis_session *session);

/* One-shot convenience: open, add @ranges, stream to @cb and close.
 * Equivalent to the explicit open/add/run/close sequence. */
CAPSTONE_EXPORT cs_analysis_status CAPSTONE_API
cs_analysis_analyze(cs_arch arch, cs_mode mode, const cs_analysis_options *opts,
		    const cs_analysis_range *ranges, size_t range_count,
		    cs_analysis_cb_t cb, void *user_data);

#ifdef __cplusplus
}
#endif

#endif /* CS_ANALYSIS_H */
