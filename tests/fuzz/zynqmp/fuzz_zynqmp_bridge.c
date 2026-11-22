/* SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for the ZynqMP endpoint's network path as a LAN peer reaches it: TCP port 7444, the Linux bridge
 * (endpoints/zynqmp/optee/bridge/aegis_tee_bridge.c: its main(), its read_line() framing and its reply handling,
 * unchanged), the trusted application's entry point (endpoints/zynqmp/optee/ta/aegis_ta.c: the copy-in, the reply
 * length) and the Prover SDK's core behind it (sdk/src/aegis_proto.c). OP-TEE is the PC stand-in of the host tests
 * (endpoints/zynqmp/optee/tests/ta_board.c), with two of its functions replaced here so that an input replays
 * exactly: the random generator (a xorshift seeded per input) and the system time (moved by the input).
 * Build and run: ZYNQMP=1 tests/fuzz/run.sh.
 *
 * The bridge's sockets are this harness's: accept() hands out the input's connections one after the other (and
 * leaves the bridge's endless loop through longjmp when there are no more), recv() gives a connection's bytes in
 * pieces whose sizes the input picks, then a timeout, a close or an error, send() collects the reply.
 *
 * The harness also plays the gateway (the verifier) with the test key the build pins in the TA (seed 0x47 x 32, as
 * tests/fuzz/stm32): it asks for quotes and exchanges and finishes them with credentials it signs, so the inputs
 * reach every state of the exchange, and a peer's requests can be put between the gateway's.
 *
 * An input is a list of at most 32 operations, "op | sel << 3" then the op's bytes:
 *   0  a raw connection: 2 bytes length (at most 16400), then that many bytes, sent as they are
 *   1  the gateway's PQKEMINIT; sel bit 0: the nonce is the challenge of the gateway's last PQCHAL (the exchange
 *      continues that quote), else 32 bytes from the input
 *   2  the gateway's PQKEMFIN for its last PQKEMEK; one byte: 0 as the gateway writes it, 1 a ciphertext byte
 *      changed, 2 a credential byte changed, 3 the credential cut short, 4 without the transcript's name, 5 the
 *      gateway's previous credential and ciphertext sent again, 6 the hex in upper case, 7 an extra token
 *   3  PQHB with 32 bytes of nonce from the input
 *   4  the gateway's PQCHAL with 32 bytes of challenge from the input
 *   5  PQSESSION (sel bit 0: PQKEY)
 *   6  the TA's clock forward by 4 bytes of seconds from the input (sel bit 0: backwards)
 *   7  how the next connection is delivered, one byte: bits 0-1 the end (0 nothing more: the bridge's receive
 *      timeout, 1 the peer closes, 2 a receive error, 3 a line end only after the request, as sent), bit 2 "\r\n",
 *      bit 3 bytes after the line end, bit 4 one byte per recv(); bit 5: the secure side reports a reply longer than
 *      the room it was given (TEEC_SUCCESS with a size beyond it), which a real libteec passes on to the bridge:
 *      the bridge must answer "ERR ..." and stay within its buffer
 * The pieces' sizes come from sel and a counter.
 *
 * Seeds g2-*: a peer's request between the gateway's (a PQKEMFIN that uses up the pending exchange, a PQKEMINIT that
 * replaces it, a PQCHAL that takes the quote the exchange was to continue), each of which costs the gateway its
 * session; "ERR bad-request" or "ERR cred no-exchange" to a short PQKEMFIN tells whether an exchange is pending.
 *
 * Checks besides the sanitizers: the bridge sets a send timeout on a connection before it sends; every reply is one
 * line ending in "\n", at most AEGIS_TA_REPLY_MAX + 1 bytes, of printable ASCII; a request longer than AEGIS_TA_LINE_MAX is answered "ERR too-long"; the gateway's own exchange,
 * when nothing came between its PQKEMINIT and its PQKEMFIN and the clock did not run back past the session's start,
 * ends in PQKEMOK.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* the core, included for its SHA3 (the gateway's side); it is not changed */
#include "aegis_proto.c"

#include <tee_client_api.h>
#include <tee_internal_api.h>
#include "aegis_ta.h"

#define DIE(...) do { fprintf(stderr, "ORACLE: " __VA_ARGS__); fputc('\n', stderr); abort(); } while (0)

/* ---- the sockets the bridge sees ---- */
#define FZ_LISTEN 3
#define FZ_CONN   4
#define MAX_REQ   16400u

static struct {
	uint8_t data[MAX_REQ + 64];
	size_t len, at;
	unsigned end;        /* 0 timeout, 1 close, 2 error */
	unsigned piece;      /* seed of the pieces' sizes; 0: as large as asked */
	uint8_t out[AEGIS_TA_REPLY_MAX + 64];
	size_t out_len;
	int pending;         /* a connection waits for accept() */
	int lie;             /* the secure side reports a longer reply than it had room for */
	int sndtimeo;        /* the bridge set a send timeout on this connection */
} S;

static int fz_setsockopt(int fd, int l, int o, const void *v, socklen_t n)
{
	(void)v; (void)n;
	if (fd == FZ_CONN && l == SOL_SOCKET && o == SO_SNDTIMEO)
		S.sndtimeo = 1;
	return 0;
}
static jmp_buf done;
static unsigned piece_ctr;

static int fz_socket(int d, int t, int p) { (void)d; (void)t; (void)p; return FZ_LISTEN; }
static int fz_setsockopt(int fd, int l, int o, const void *v, socklen_t n);
static int fz_bind(int fd, const struct sockaddr *a, socklen_t n) { (void)fd; (void)a; (void)n; return 0; }
static int fz_listen(int fd, int b) { (void)fd; (void)b; return 0; }

static int fz_accept(int fd, struct sockaddr *a, socklen_t *n)
{
	(void)fd; (void)a; (void)n;
	if (!S.pending)
		longjmp(done, 1);
	S.pending = 0;
	return FZ_CONN;
}

static ssize_t fz_recv(int fd, void *buf, size_t n, int flags)
{
	size_t k;

	(void)flags;
	if (fd != FZ_CONN || n == 0)
		DIE("recv(%d, %zu)", fd, n);
	if (S.at == S.len) {
		if (S.end == 1)
			return 0;
		errno = S.end == 2 ? ECONNRESET : EAGAIN;
		return -1;
	}
	k = S.len - S.at;
	if (k > n)
		k = n;
	if (S.piece) {
		size_t p = 1 + (S.piece * 2654435761u + piece_ctr++ * 40503u) % (S.piece == 1 ? 1 : 3000);

		if (k > p)
			k = p;
	}
	memcpy(buf, S.data + S.at, k);
	S.at += k;
	return (ssize_t)k;
}

static ssize_t fz_send(int fd, const void *buf, size_t n, int flags)
{
	(void)flags;
	if (fd != FZ_CONN)
		DIE("send(%d)", fd);
	if (!S.sndtimeo)
		DIE("a reply sent without a send timeout on the connection");
	if (S.out_len + n > AEGIS_TA_REPLY_MAX + 1)
		DIE("the bridge sends %zu bytes, more than its reply buffer", S.out_len + n);
	memcpy(S.out + S.out_len, buf, n);
	S.out_len += n;
	return (ssize_t)n;
}

static int fz_close(int fd)
{
	if (fd != FZ_CONN && fd != FZ_LISTEN)
		DIE("close(%d)", fd);
	return 0;
}

/* the secure side as the bridge calls it: ta_board.c's (renamed at its build), which can be made to lie */
TEEC_Result tb_TEEC_InvokeCommand(TEEC_Session *sess, uint32_t cmd, TEEC_Operation *op, uint32_t *origin);

static TEEC_Result fz_invoke(TEEC_Session *sess, uint32_t cmd, TEEC_Operation *op, uint32_t *origin)
{
	TEEC_Result r = tb_TEEC_InvokeCommand(sess, cmd, op, origin);

	if (S.lie && r == TEEC_SUCCESS)
		op->params[1].tmpref.size = AEGIS_TA_REPLY_MAX + 1 + (size_t)(S.lie - 1) * 64u;
	return r;
}

/* the bridge, unchanged; only the calls above stand in for the system's */
#define socket fz_socket
#define setsockopt fz_setsockopt
#define bind fz_bind
#define listen fz_listen
#define accept fz_accept
#define recv fz_recv
#define send fz_send
#define close fz_close
#define TEEC_InvokeCommand fz_invoke
#define printf(...) 0
#define main bridge_main
#define line br_line
#define reply br_reply
#include "aegis_tee_bridge.c"
#undef socket
#undef setsockopt
#undef bind
#undef listen
#undef accept
#undef recv
#undef send
#undef close
#undef TEEC_InvokeCommand
#undef printf
#undef main
#undef line
#undef reply

/* ---- OP-TEE's generator and clock, for this input ---- */
static uint64_t rng;
static uint32_t secs;

void TEE_GenerateRandom(void *buf, size_t n)
{
	uint8_t *p = buf;

	for (size_t i = 0; i < n; i++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		p[i] = (uint8_t)(rng >> 24);
	}
}

void TEE_GetSystemTime(TEE_Time *t)
{
	t->seconds = secs;
	t->millis = 0;
}

TEE_Result TA_CreateEntryPoint(void);

/* ---- one connection through the bridge ---- */
static void deliver(void)
{
	char *argv[] = {"aegis_tee_bridge", "7444", NULL};

	S.at = 0;
	S.out_len = 0;
	S.sndtimeo = 0;
	S.pending = 1;
	if (!setjmp(done))
		bridge_main(2, argv);
}

/* the reply as a C string, checked: one line, printable, within the bridge's limit */
static char reply_text[AEGIS_TA_REPLY_MAX + 64];
static int trace; /* FZ_TRACE=1: each request and the start of its reply on stderr */

static const char *check_reply(int too_long)
{
	if (S.out_len == 0 || S.out[S.out_len - 1] != '\n')
		DIE("reply of %zu bytes without its line end", S.out_len);
	if (S.out_len > AEGIS_TA_REPLY_MAX + 1)
		DIE("reply of %zu bytes", S.out_len);
	for (size_t i = 0; i + 1 < S.out_len; i++)
		if (S.out[i] < 0x20 || S.out[i] > 0x7e)
			DIE("byte 0x%02x at %zu of the reply", S.out[i], i);
	memcpy(reply_text, S.out, S.out_len - 1);
	reply_text[S.out_len - 1] = '\0';
	if (trace)
		fprintf(stderr, "  %.*s -> %.60s\n", (int)(S.len < 40 ? S.len : 40), (const char *)S.data, reply_text);
	if (too_long && strcmp(reply_text, "ERR too-long"))
		DIE("an over-long request answered %.40s", reply_text);
	return reply_text;
}

/* delivery of the next connection (op 7) */
static struct {
	unsigned end, crlf, trailing, bytewise, lie, set;
} F;

/* send a request line as the delivery says; returns the reply, or NULL if the request did not arrive whole */
static const char *request(const char *text, size_t n, unsigned sel)
{
	int whole = 1, too_long;

	if (n > MAX_REQ)
		n = MAX_REQ;
	memcpy(S.data, text, n);
	S.len = n;
	if (!F.set || F.end == 3) {
		if (F.crlf)
			S.data[S.len++] = '\r';
		S.data[S.len++] = '\n';
		if (F.trailing) {
			memcpy(S.data + S.len, "PQKEY\nx", 7);
			S.len += 7;
		}
		S.end = 1;
	} else {
		S.end = F.end;
		whole = 0;
	}
	S.piece = F.bytewise ? 1 : sel;
	S.lie = (int)F.lie;
	too_long = whole && n > AEGIS_TA_LINE_MAX;
	memset(&F, 0, sizeof(F));
	deliver();
	check_reply(too_long);
	if (S.lie) {
		if (strncmp(reply_text, "ERR ", 4))
			DIE("a reply the secure side over-reported was sent: %.40s", reply_text);
		return NULL;
	}
	return whole ? reply_text : NULL;
}

/* ---- the gateway ---- */
static uint8_t gw_pub[PK_LEN], gw_sec[MLDSA_SECRETKEYBYTES(65)];
static uint8_t dev_pk_sha256[32];
static struct {
	uint8_t ch[32], t1[32];      /* the last quote the gateway asked for */
	int have_quote;
	uint8_t ek[KEM_EK_LEN], nonce[32], t2[32];
	int have_ek, clean;          /* clean: nothing came between the PQKEMEK and now */
	uint32_t start;              /* the clock when the exchange began */
	char prev[2 * (KEM_CT_LEN + AEGIS_CRED_MAX) + 32];
	int have_prev;
} G;
static char req[MAX_REQ + 64];

static char *hexs(char *o, const uint8_t *p, size_t n)
{
	static const char hx[] = "0123456789abcdef";

	for (size_t i = 0; i < n; i++) {
		*o++ = hx[p[i] >> 4];
		*o++ = hx[p[i] & 15];
	}
	*o = '\0';
	return o;
}

static int unhexs(const char *s, uint8_t *o, size_t n)
{
	if (strlen(s) != 2 * n)
		return -1;
	for (size_t i = 0; i < n; i++) {
		int a = unhex(s[2 * i]), b = unhex(s[2 * i + 1]);

		if (a < 0 || b < 0)
			return -1;
		o[i] = (uint8_t)(a << 4 | b);
	}
	return 0;
}

static int fields(char *s, char **f, int max)
{
	int n = 0;

	for (char *t = strtok(s, " "); t && n < max; t = strtok(NULL, " "))
		f[n++] = t;
	return n;
}

static void g_chal(const uint8_t *p, size_t n, unsigned sel)
{
	static uint8_t ev[AEGIS_TA_REPLY_MAX];
	uint8_t ch[32] = {0}, h[32];
	const char *r;
	char *f[8], *o;
	int k;

	memcpy(ch, p, n < 32 ? n : 32);
	o = hexs(req + sprintf(req, "PQCHAL "), ch, 32);
	r = request(req, (size_t)(o - req), sel);
	G.have_quote = 0;
	if (!r || strncmp(r, "PQTOKEN ", 8))
		return;
	k = fields((char *)r, f, 8);
	if (k != 6 || strcmp(f[5], "END"))
		DIE("PQTOKEN of %d fields", k);
	if (unhexs(f[2], ev, strlen(f[2]) / 2) || strtoul(f[1], NULL, 10) != strlen(f[2]) / 2)
		DIE("PQTOKEN evidence");
	sha3_256(ev, strlen(f[2]) / 2, h);
	memcpy(G.ch, ch, 32);
	hash_parts(G.t1, T_QUOTE, G.ch, 32, h, 32, NULL, 0, NULL, 0);
	G.have_quote = 1;
}

static void g_init(const uint8_t *p, size_t n, unsigned sel)
{
	uint8_t nonce[32] = {0};
	const char *r;
	char *f[8], *o;
	int k;

	if ((sel & 1) && G.have_quote)
		memcpy(nonce, G.ch, 32);
	else
		memcpy(nonce, p, n < 32 ? n : 32);
	o = hexs(req + sprintf(req, "PQKEMINIT "), nonce, 32);
	r = request(req, (size_t)(o - req), sel >> 1);
	G.have_ek = G.clean = 0;
	if (!r || strncmp(r, "PQKEMEK ", 8))
		return;
	k = fields((char *)r, f, 8);
	if (k != 6 || strcmp(f[5], "END") || unhexs(f[2], G.ek, KEM_EK_LEN))
		DIE("PQKEMEK reply");
	memcpy(G.nonce, nonce, 32);
	if (G.have_quote)
		hash_parts(G.t2, T_KEM_INIT, G.t1, 32, G.ek, KEM_EK_LEN, NULL, 0, NULL, 0);
	G.have_ek = G.clean = 1;
	G.start = secs;
	if (!memcmp(nonce, G.ch, 32))
		G.have_quote = 0; /* used up by this exchange */
}

static void g_fin(const uint8_t *p, size_t n, unsigned sel)
{
	static uint8_t body[1024], msg[1100], cred[1100 + SIG_LEN];
	const uint8_t pre[2] = {0, 0};
	uint8_t ct[KEM_CT_LEN], k[32], coins[32] = {0}, h_ct[32], h_ek[32], rnd[32] = {0};
	unsigned how = n ? p[0] & 7u : 0u, at = n > 1 ? p[1] : 0u;
	size_t bl = 0, cl;
	char hx[65], *o;
	const char *r;
	int expect;

	if (how == 5 && G.have_prev) {
		r = request(G.prev, strlen(G.prev), sel);
		G.clean = 0;
		if (r && !strncmp(r, "PQKEMOK", 7))
			DIE("a credential sent again was accepted");
		return;
	}
	if (!G.have_ek)
		return;
	memcpy(coins, p, n < 32 ? n : 32);
	if (aegis_mlkem_enc_derand(ct, k, G.ek, coins) != 0)
		DIE("encaps");
	sha3_256(ct, KEM_CT_LEN, h_ct);
	sha3_256(G.ek, KEM_EK_LEN, h_ek);
	bl += (size_t)sprintf((char *)body, "{\"endpoint\":\"zynqmp\",\"endpoint_pq_pk_sha256\":\"%s\"",
			      hexs(hx, dev_pk_sha256, 32) - 64);
	bl += (size_t)sprintf((char *)body + bl, ",\"expires\":1795003600,\"issued\":1795000000");
	bl += (size_t)sprintf((char *)body + bl, ",\"kem_ct_sha3_256\":\"%s\"", hexs(hx, h_ct, 32) - 64);
	bl += (size_t)sprintf((char *)body + bl, ",\"kem_ek_sha3_256\":\"%s\"", hexs(hx, h_ek, 32) - 64);
	if (how != 4)
		bl += (size_t)sprintf((char *)body + bl, ",\"transcript_sha3_256\":\"%s\"", hexs(hx, G.t2, 32) - 64);
	body[bl++] = '}';
	memcpy(msg, CRED_LABEL, sizeof(CRED_LABEL));
	memcpy(msg + sizeof(CRED_LABEL), body, bl);
	if (aegis_mldsa_signature_internal(cred + bl + 1, msg, sizeof(CRED_LABEL) + bl, pre, 2, rnd, gw_sec, 0))
		DIE("gateway sign");
	memcpy(cred, body, bl);
	cred[bl] = '\n';
	cl = bl + 1 + SIG_LEN;
	if (how == 1)
		ct[at % KEM_CT_LEN] ^= 0x10;
	if (how == 2)
		cred[(at * 37u) % cl] ^= 0x10;
	if (how == 3)
		cl = at % cl;
	o = req + sprintf(req, "PQKEMFIN ");
	o = hexs(o, ct, KEM_CT_LEN);
	*o++ = ' ';
	o = hexs(o, cred, cl);
	if (how == 6)
		for (char *s = req + 9; s < o; s++)
			if (*s >= 'a' && *s <= 'f')
				*s = (char)(*s - 'a' + 'A');
	if (how == 7)
		o += sprintf(o, " x");
	/* expected to finish: the gateway's own exchange, nothing between, clock not before the start */
	expect = G.clean && (how == 0 || how == 6) && !F.set && secs >= G.start;
	r = request(req, (size_t)(o - req), sel);
	if (expect && (!r || strncmp(r, "PQKEMOK ", 8)))
		DIE("the gateway's exchange was refused: %.60s", r ? r : "(no reply)");
	if (r && !strncmp(r, "PQKEMOK ", 8)) {
		memcpy(G.prev, req, (size_t)(o - req));
		G.prev[o - req] = '\0';
		G.have_prev = 1;
	}
	G.clean = 0;
	G.have_ek = 0;
}

/* ---- the input ---- */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	uint8_t seed[32];
	const char *r;
	char *f[6];

	(void)argc; (void)argv;
	trace = getenv("FZ_TRACE") != NULL;
	if (!freopen("/dev/null", "w", stdout)) /* the TA's start-up lines */
		abort();
	memset(seed, 0x47, sizeof(seed));
	if (aegis_mldsa_keypair_internal(gw_pub, gw_sec, seed))
		abort();
	rng = 1;
	secs = 1000;
	if (TA_CreateEntryPoint() != TEE_SUCCESS)
		abort();
	r = request("PQKEY", 5, 0);
	if (!r || fields((char *)r, f, 6) != 4) {
		fprintf(stderr, "no PQKEY: %s\n", r ? r : "-");
		abort();
	}
	{
		static uint8_t pk[PK_LEN];

		if (unhexs(f[2], pk, PK_LEN))
			abort();
		aegis_sha256(pk, PK_LEN, dev_pk_sha256);
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
	size_t i = 0;

	rng = 0x9e3779b97f4a7c15ull ^ n;
	secs = 1000;
	piece_ctr = 0;
	memset(&G, 0, sizeof(G));
	memset(&F, 0, sizeof(F));
	if (TA_CreateEntryPoint() != TEE_SUCCESS) /* the TA as after a start */
		abort();
	for (int ops = 0; ops < 32 && i < n; ops++) {
		uint8_t op = d[i++] & 7u, sel = d[i - 1] >> 3;
		size_t left = n - i;

		switch (op) {
		case 0: {
			size_t len = left >= 2 ? ((size_t)d[i] | (size_t)d[i + 1] << 8) % (MAX_REQ + 1) : 0;

			i += left >= 2 ? 2 : left;
			if (len > n - i)
				len = n - i;
			memcpy(req, d + i, len);
			i += len;
			{
				int whole = !F.set || F.end == 3;
				const char *nl = memchr(req, '\n', len);
				size_t line_len = nl ? (size_t)(nl - req) : len;

				if (nl && line_len && req[line_len - 1] == '\r')
					line_len--;
				/* the raw bytes are the whole connection: no line end is added */
				memcpy(S.data, req, len);
				S.len = len;
				S.end = F.set ? (F.end == 3 ? 1 : F.end) : 1;
				S.piece = F.bytewise ? 1 : sel;
				S.lie = (int)F.lie;
				memset(&F, 0, sizeof(F));
				deliver();
				check_reply(whole && nl && line_len > AEGIS_TA_LINE_MAX);
				if (S.lie && strncmp(reply_text, "ERR ", 4))
					DIE("a reply the secure side over-reported was sent: %.40s", reply_text);
			}
			G.clean = 0;
			break;
		}
		case 1:
			g_init(d + i, left, sel);
			i += left < 32 ? left : 32;
			break;
		case 2:
			g_fin(d + i, left, sel);
			i += left < 2 ? left : 2;
			break;
		case 3: {
			uint8_t nonce[32] = {0};
			char *o;

			memcpy(nonce, d + i, left < 32 ? left : 32);
			i += left < 32 ? left : 32;
			o = hexs(req + sprintf(req, "PQHB "), nonce, 32);
			request(req, (size_t)(o - req), sel);
			break;
		}
		case 4:
			g_chal(d + i, left, sel);
			i += left < 32 ? left : 32;
			break;
		case 5:
			if (sel & 1)
				request("PQKEY", 5, sel >> 1);
			else
				request("PQSESSION", 9, sel >> 1);
			break;
		case 6: {
			uint32_t s = 0;

			for (size_t k = 0; k < 4 && k < left; k++)
				s |= (uint32_t)d[i + k] << (8 * k);
			i += left < 4 ? left : 4;
			if (sel & 1)
				secs -= s % (secs + 1u);
			else
				secs += s % 200000u;
			break;
		}
		default:
			if (left) {
				F.set = 1;
				F.end = d[i] & 3u;
				F.crlf = (d[i] >> 2) & 1u;
				F.trailing = (d[i] >> 3) & 1u;
				F.bytewise = (d[i] >> 4) & 1u;
				F.lie = (d[i] >> 5) & 1u ? 1u + ((d[i] >> 6) & 3u) : 0u;
				i++;
			}
			break;
		}
	}
	return 0;
}
